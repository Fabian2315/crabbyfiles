//! Semantic agent API: a UI-free facade over clipboard history
//! for agents and automation, following the suite pattern
//! (crabby-services / crabby-calculator): explicit permissions,
//! confirmation for destructive control actions, and an audit
//! entry for every control attempt and sensitive read.
//!
//! Privacy: sensitive entries are ALWAYS masked in list/search
//! results, even for callers holding `can_read_sensitive`;
//! the only reveal path is `get`, which requires that separate
//! permission and is always audited. (Previously `list`
//! unmasked for sensitive-permitted callers with no audit
//! entry, bypassing that guarantee.) Sensitivity is
//! re-detected from the text, never trusted from the stored
//! flag alone, so a hand-built or hand-edited history cannot
//! smuggle a secret in unmasked or make it searchable.
//! Agents also may not `add` sensitive-looking text: that
//! keeps the facade from planting secrets in history and
//! closes the dedupe oracle (a guessed secret returning the
//! pre-existing entry's id would confirm it was present).
//! Nor may they `pin` an effective-sensitive entry: pinning
//! exempts an entry from the cap, the byte budget and
//! retention pruning, so it would let an agent keep a secret
//! in memory indefinitely (unpinning one stays allowed).
//! An unpin that would make cap/budget enforcement evict
//! entries is refused instead of silently destroying them,
//! and `health` totals cover non-sensitive entries only, so
//! its plain-read classification cannot leak how many
//! sensitive entries exist or how large they are.
//! Audit details never contain entry text. Bulk export is
//! audited and never includes sensitive entries (nor their
//! count, which a plain-read caller must not learn); import
//! is a confirmed control action and sensitive-looking
//! candidates are refused, as with `add`. Library facade
//! only, not a network service.

use crate::analytics::{
    classify_entry, privacy_audit, usage_analytics, Classification, PrivacyAudit, UsageAnalytics,
};
use crate::bundle::{
    pack_bundle, serialize_bundle, validate_recipe, Recipe, RecipeReport, Representation,
    MAX_BUNDLE_ENTRIES,
};
use crate::capture::{simulate_capture, CaptureConfig, CaptureReport, Observation};
use crate::cards::{card_summary_for_entry, CardKind};
use crate::collections::{diff_entries, ranked_search, DiffLine, RankedHit};
use crate::compress::{history_compression_report, HistoryCompressionReport};
use crate::convert::{convert_entry_value, ValueKind};
use crate::dataquery::{query_entry_data, DataQueryOutcome};
use crate::dlp::{preset_policy, simulate_policy, Channel, Destination, DlpSimulation};
use crate::exchange::{export_history, import_into, ExportFormat, ImportReport};
use crate::fingerprint::{dedupe_clusters, ClusterReport, DEFAULT_CLUSTER_THRESHOLD};
use crate::forensics::{reconstruct_timeline, ForensicConfig, TimelineReport};
use crate::frecency::{rank_frecency, FrecencyWeights, RankedEntry};
use crate::fuzzy::{fuzzy_search, FuzzyReport};
use crate::grid::{convert_entry_grid, GridConversion, GridFormat};
use crate::handoff::{plan_handoff, HandoffChannel, HandoffPlan};
use crate::insights::{
    conversion_report_for_entry, explain_match, explain_query, history_report, near_duplicates,
    retention_forecast, ConversionReport, HistoryReport, MatchExplanation, NearDuplicateReport,
    QueryExplanation, RetentionForecast, DEFAULT_SIMILARITY_THRESHOLD,
};
use crate::interchange::{parse_cf_html, CfHtml};
use crate::journal::{plan_bulk, BulkAction, BulkPlan};
use crate::langdetect::{analyze_entry, LanguageReport};
use crate::leap15::{
    containment_clusters, encoding_report as leap15_encoding_report, rhythm_report, topic_report,
    ContainmentReport, EncodingReport, RhythmReport, TopicReport,
};
use crate::leap16::{
    agenda_history, link_census_history, shell_lint_entry, AgendaReport, LinkCensus,
    ShellLintReport,
};
use crate::markdown::{convert_entry_markdown, MarkdownConversion};
use crate::metrics::{entry_metrics, TextMetrics};
use crate::mime::{negotiate_mime, NegotiatedMime};
use crate::model::RetentionPolicy;
use crate::model::{
    looks_sensitive, masked_preview, AddOutcome, Entry, History, HistoryStats, Source,
};
use crate::paste::{
    plan_paste, plan_paste_sequence, PastePlan, PasteSequenceOptions, PasteSequencePlan,
    PasteTarget, SequenceSeparator, MAX_SEQUENCE_ENTRIES,
};
use crate::query::{search_history, QueryReport};
use crate::ranksearch::{bm25_search, Bm25Report};
use crate::schedule::{schedule_report, SchedulePolicy, ScheduleReport};
use crate::share::{
    expand_template, negotiate_format, plan_import_conflicts, redact_entry, ImportCandidate,
    ImportConflictPolicy, ImportPlan, NegotiatedPayload, RedactionPolicy, RedactionReport,
    TargetCaps,
};
use crate::smartpaste::{run_pipeline, PipelineReport, SmartStep};
use crate::storage::{
    plan_quota, plan_storage, ChunkConfig, EvictionPolicy, QuotaPlan, StoragePlan, TierPolicy,
};
use crate::tables::{table_report, TableReport};
use crate::transcribe::{transcribe_entry, TranscribeMode, Transcription};
use crate::transform::{parse_pipeline, preview_pipeline, PipelinePreview};
use crate::vault::{redaction_plan_for_entry, RedactionPlan};

/// Bundle returned by `AgentApi::insights`: detailed report,
/// near-duplicate groups and retention forecast, computed
/// over non-sensitive entries only (see that method).
#[derive(Clone, Debug, PartialEq)]
pub struct InsightsBundle {
    pub report: HistoryReport,
    pub near_duplicates: NearDuplicateReport,
    pub retention: RetentionForecast,
}

/// Leap-17..23 report-only inventory subsystems, wired
/// into the agent facade as `inventory_entry` /
/// `inventory_census` (plus `inventory_schema_*` for
/// JSON-Schema validation, which needs a schema text).
/// Every subsystem excludes effective-sensitive entries
/// before scanning and its summary lines carry counts
/// and kinds only, so these verbs cannot reveal or
/// probe sensitive content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InventoryKind {
    Numeric,
    Identifier,
    Network,
    Geo,
    Env,
    Sql,
    Patch,
    Http,
    JsonSchema,
    Path,
    Css,
    Regex,
    Manifest,
    Ngram,
    Fence,
    Shortcut,
    GitLog,
    Docker,
    Semver,
    Spdx,
    Svg,
    Bib,
    Qr,
    Systemd,
    Crontab,
    Csv,
    Schema,
    Email,
    Ini,
    Make,
    Zone,
    Graphql,
    Proto,
    Prom,
    OpenApi,
    K8s,
    Tf,
    Nginx,
    Pgn,
    Subtitle,
}

impl InventoryKind {
    pub const ALL: [InventoryKind; 40] = [
        InventoryKind::Numeric,
        InventoryKind::Identifier,
        InventoryKind::Network,
        InventoryKind::Geo,
        InventoryKind::Env,
        InventoryKind::Sql,
        InventoryKind::Patch,
        InventoryKind::Http,
        InventoryKind::JsonSchema,
        InventoryKind::Path,
        InventoryKind::Css,
        InventoryKind::Regex,
        InventoryKind::Manifest,
        InventoryKind::Ngram,
        InventoryKind::Fence,
        InventoryKind::Shortcut,
        InventoryKind::GitLog,
        InventoryKind::Docker,
        InventoryKind::Semver,
        InventoryKind::Spdx,
        InventoryKind::Svg,
        InventoryKind::Bib,
        InventoryKind::Qr,
        InventoryKind::Systemd,
        InventoryKind::Crontab,
        InventoryKind::Csv,
        InventoryKind::Schema,
        InventoryKind::Email,
        InventoryKind::Ini,
        InventoryKind::Make,
        InventoryKind::Zone,
        InventoryKind::Graphql,
        InventoryKind::Proto,
        InventoryKind::Prom,
        InventoryKind::OpenApi,
        InventoryKind::K8s,
        InventoryKind::Tf,
        InventoryKind::Nginx,
        InventoryKind::Pgn,
        InventoryKind::Subtitle,
    ];
    pub fn token(self) -> &'static str {
        match self {
            InventoryKind::Numeric => "numeric",
            InventoryKind::Identifier => "identifier",
            InventoryKind::Network => "network",
            InventoryKind::Geo => "geo",
            InventoryKind::Env => "env",
            InventoryKind::Sql => "sql",
            InventoryKind::Patch => "patch",
            InventoryKind::Http => "http",
            InventoryKind::JsonSchema => "json-schema",
            InventoryKind::Path => "path",
            InventoryKind::Css => "css",
            InventoryKind::Regex => "regex",
            InventoryKind::Manifest => "manifest",
            InventoryKind::Ngram => "ngram",
            InventoryKind::Fence => "fence",
            InventoryKind::Shortcut => "shortcut",
            InventoryKind::GitLog => "git-log",
            InventoryKind::Docker => "docker",
            InventoryKind::Semver => "semver",
            InventoryKind::Spdx => "spdx",
            InventoryKind::Svg => "svg",
            InventoryKind::Bib => "bib",
            InventoryKind::Qr => "qr",
            InventoryKind::Systemd => "systemd",
            InventoryKind::Crontab => "crontab",
            InventoryKind::Csv => "csv",
            InventoryKind::Schema => "schema",
            InventoryKind::Email => "email",
            InventoryKind::Ini => "ini",
            InventoryKind::Make => "make",
            InventoryKind::Zone => "zone",
            InventoryKind::Graphql => "graphql",
            InventoryKind::Proto => "proto",
            InventoryKind::Prom => "prom",
            InventoryKind::OpenApi => "openapi",
            InventoryKind::K8s => "k8s",
            InventoryKind::Tf => "tf",
            InventoryKind::Nginx => "nginx",
            InventoryKind::Pgn => "pgn",
            InventoryKind::Subtitle => "subtitle",
        }
    }
    pub fn from_token(token: &str) -> Option<InventoryKind> {
        InventoryKind::ALL
            .into_iter()
            .find(|kind| kind.token() == token)
    }
}

/// Normalised census over one inventory subsystem.
/// `scanned` counts non-sensitive entries examined,
/// uniformly for every kind (Leap-22/23 typed censuses
/// report matched documents only, so the dispatch
/// supplies the visible-entry count itself rather than
/// reporting `scanned == matched`), `matched` entries
/// matched the subsystem shape,
/// `total` is its headline count, and `hits` lists
/// (entry id, per-entry headline count). The total and
/// per-entry metrics are the subsystem's own and can
/// differ in kind (e.g. total identifiers found vs
/// per-entry distinct identifiers; merged JSON paths vs
/// per-document paths); `limit` caps only the hit list,
/// never `total`. No entry text, names or values appear
/// here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryCensus {
    pub kind: InventoryKind,
    pub scanned: usize,
    pub matched: usize,
    pub total: usize,
    pub hits: Vec<(u64, usize)>,
}

impl InventoryCensus {
    /// Content-free summary lines for display/CLI use.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "{}: {} scanned, {} matched, {} total",
            self.kind.token(),
            self.scanned,
            self.matched,
            self.total
        )];
        for (id, count) in &self.hits {
            lines.push(format!("entry {id}: {count}"));
        }
        lines
    }
}

/// In-memory audit bound. Repeated refused calls must not
/// grow memory without limit; when the bound is hit the
/// oldest entries are dropped and counted in
/// `audit_dropped`, so a host that exports the audit can
/// tell it is incomplete instead of silently losing the
/// head of the trail.
pub const MAX_AUDIT_ENTRIES: usize = 1024;
/// Cap on caller-supplied list/search query bytes; real
/// queries are tiny, hostile ones are refused before any
/// parsing/matching work.
pub const MAX_QUERY_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    /// Reveal sensitive entry contents. Separate from can_read
    /// on purpose; every such read is audited.
    pub can_read_sensitive: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_sensitive: false,
            can_control: false,
            require_confirmation: true,
        }
    }
}

/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action_bytes", &self.action.len())
            .field("detail_bytes", &self.detail.len())
            .field("ok", &self.ok)
            .field("undo_note_bytes", &self.undo_note.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .field("requires_confirmation", &self.requires_confirmation)
            .field("reason_bytes", &self.reason.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// What an agent sees of an entry. In list/search `text` is
/// the masked preview for sensitive entries regardless of
/// permissions; only an audited `get` returns full sensitive
/// content.
#[derive(Clone, PartialEq)]
pub struct EntryView {
    pub id: u64,
    pub kind: String,
    pub pinned: bool,
    pub sensitive: bool,
    pub created_unix: i64,
    pub text: String,
}

/// Hand-written `Debug`: view text is clipboard content
/// (an audited `get` carries the full secret) and must
/// not ride a `{:?}` into logs.
impl std::fmt::Debug for EntryView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryView")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("pinned", &self.pinned)
            .field("sensitive", &self.sensitive)
            .field("created_unix", &self.created_unix)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Counts/posture only; see `AgentApi::health`. Deliberately
/// has no sensitive-entry count (that stays behind the
/// sensitive classification of `stats`) and no content/path.
/// The totals below cover *non-sensitive* entries only
/// (effective sensitivity): folding sensitive entries in
/// would let a plain-read caller infer their count and size
/// from the totals, or from how the totals move when a
/// secret is copied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// Non-sensitive entries.
    pub total: usize,
    /// Pinned non-sensitive entries.
    pub pinned: usize,
    /// Text bytes of non-sensitive entries.
    pub total_bytes: usize,
    /// Text bytes of unpinned non-sensitive entries.
    pub unpinned_bytes: usize,
    pub byte_budget: usize,
    pub entry_cap: usize,
    pub audit_dropped: usize,
    /// Sensitive entries are always masked in list/search.
    pub sensitive_masked_in_list: bool,
    /// Sensitive entries are excluded from the on-disk store.
    pub sensitive_never_stored: bool,
}

pub struct AgentApi {
    pub history: History,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

/// Render a caller-supplied token for an error message:
/// bounded and escape-free. Echoing the raw token let a
/// hostile caller plant terminal escapes, newlines or a
/// megabyte of text (possibly a secret they were
/// probing with) into errors hosts log.
fn error_token(token: &str) -> String {
    let cleaned: String = token
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                        | '\u{61c}' | '\u{feff}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .take(32)
        .collect();
    let cleaned = cleaned.trim();
    // Only a short identifier-shaped token is echoed at
    // all (the legitimate case is a typo'd verb name);
    // anything else — long, punctuated, escape-bearing
    // or sensitive-looking — is redacted whole.
    if cleaned.is_empty()
        || token.chars().count() > 32
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || looks_sensitive(token)
    {
        "<redacted>".to_string()
    } else {
        cleaned.to_string()
    }
}

impl AgentApi {
    pub fn new(history: History, permissions: AgentPermissions) -> Self {
        Self {
            history,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() + 1 - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
            self.audit_dropped += excess;
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    /// Effective sensitivity: the stored flag OR re-detection
    /// from the text. The flag alone is never trusted (see
    /// module docs).
    fn effective_sensitive(entry: &Entry) -> bool {
        entry.sensitive || looks_sensitive(&entry.text)
    }

    /// List/search view: sensitive entries are masked
    /// unconditionally; see module docs. Metadata (kind,
    /// pinned, creation time, and the masked preview's
    /// character count) stays visible; content does not.
    fn view(&self, entry: &Entry) -> EntryView {
        let sensitive = Self::effective_sensitive(entry);
        let text = if sensitive {
            masked_preview(&entry.text)
        } else {
            entry.text.clone()
        };
        EntryView {
            id: entry.id,
            kind: entry.kind.label().to_string(),
            pinned: entry.pinned,
            sensitive,
            created_unix: entry.created_unix,
            text,
        }
    }

    /// List/search with the full model grammar (AND terms,
    /// `"quoted phrases"`, `-exclude`, `#pin`, `kind:url` /
    /// `kind:color`, `source:manual`, Unicode
    /// case-insensitive). `History::search` gates on
    /// effective sensitivity, so a secret whose flag was
    /// cleared still cannot be probed by content terms --
    /// only kind/source/pin filters match it.
    pub fn list(&self, query: &str) -> Result<Vec<EntryView>, String> {
        if query.len() > MAX_QUERY_BYTES {
            return Err(format!(
                "query is {} bytes; the limit is {MAX_QUERY_BYTES}",
                query.len()
            ));
        }
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        Ok(self
            .history
            .search(query)
            .into_iter()
            .map(|e| self.view(e))
            .collect())
    }

    /// Read one entry in full. Sensitive entries need the
    /// separate permission and are always audited.
    pub fn get(&mut self, id: u64, now: i64) -> Result<EntryView, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "get",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "get",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        let sensitive = Self::effective_sensitive(&entry);
        if sensitive {
            if !self.permissions.can_read_sensitive {
                self.log(
                    now,
                    "get",
                    format!("entry {id}: sensitive, permission refused"),
                    false,
                    "no state changed",
                );
                return Err("permission denied: sensitive entry needs can_read_sensitive".into());
            }
            self.log(
                now,
                "get",
                format!("entry {id}: sensitive content revealed to agent"),
                true,
                "content was disclosed; rotate the secret if this was unexpected",
            );
        }
        let mut view = self.view(&entry);
        if sensitive {
            // Permitted + audited above; this is the sole reveal.
            view.text = entry.text.clone();
        }
        Ok(view)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed (sensitive entries masked)".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let control_reason = if !self.permissions.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        vec![
            ActionInfo {
                name: "list",
                description: "List/search history (sensitive masked)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "get",
                description: "Read one entry; sensitive needs extra permission",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: if !self.permissions.can_read {
                    // can_read_sensitive alone grants nothing:
                    // it only widens an existing read grant.
                    "permission denied: agent may not read".into()
                } else if self.permissions.can_read_sensitive {
                    "allowed, sensitive reads via get only and audited".into()
                } else {
                    "allowed for non-sensitive; sensitive refused".into()
                },
            },
            ActionInfo {
                name: "add",
                description: "Add an entry to history (sensitive-looking text refused)",
                allowed: self.permissions.can_control,
                requires_confirmation: false,
                reason: if self.permissions.can_control {
                    "allowed; sensitive-looking text is refused".into()
                } else {
                    "permission denied: agent has read-only access".into()
                },
            },
            ActionInfo {
                name: "delete",
                description: "Delete an entry by id",
                allowed: self.permissions.can_control,
                requires_confirmation: self.permissions.require_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "pin",
                description: "Pin or unpin an entry by id (sensitive entries cannot be pinned; an unpin that would evict is refused)",
                allowed: self.permissions.can_control,
                requires_confirmation: false,
                reason: if self.permissions.can_control {
                    "allowed; sensitive entries cannot be pinned".into()
                } else {
                    "permission denied: agent has read-only access".into()
                },
            },
            ActionInfo {
                name: "clear_sensitive",
                description: "Remove every sensitive entry, pinned included",
                allowed: self.permissions.can_control,
                requires_confirmation: self.permissions.require_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "health",
                description: "Non-sensitive counts, caps and masking posture (no content, sensitive entries excluded from totals)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "stats",
                description: "History counts and byte totals (no content)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "export",
                description: "Export history as JSON/CSV/text (sensitive entries never included; audited)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "import",
                description: "Import history from JSON/CSV/text (sensitive-looking candidates refused)",
                allowed: self.permissions.can_control,
                requires_confirmation: self.permissions.require_confirmation,
                reason: control_reason.clone(),
            },
            ActionInfo {
                name: "pipeline_preview",
                description: "Dry-run a transform pipeline over one entry (read-only; sensitive entries and sensitive-producing steps refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "insights",
                description: "Detailed report, near-duplicate groups and retention forecast (non-sensitive entries only; sensitive count withheld)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "explain_query",
                description: "Parse and diagnose a search query (terms, malformed filters, contradictions)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "explain_match",
                description: "Explain why one entry matches a query (metadata and caller terms only; sensitive content never probed)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "conversion_report",
                description: "HTML/RTF conversion-fidelity report for one entry (sensitive entries refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "redact_preview",
                description: "Redact personal-data-shaped spans in one entry for sharing (read-only; sensitive entries refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "negotiate_format",
                description: "Negotiate a plain/HTML/RTF/Markdown payload for one entry under target capabilities (read-only; sensitive entries refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "expand_template",
                description: "Expand a snippet template with caller values, built-ins and non-sensitive entry references (read-only; sensitive output refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "import_plan",
                description: "Dry-run import-conflict plan for candidates against history (read-only; sensitive candidates refused, plan carries no candidate text)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "text_metrics",
                description: "Content-free text metrics for one entry (read-only; sensitive entries refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "ranked_search",
                description: "Ranked search over non-sensitive entries with content-free match reasons (read-only; sensitive entries excluded, never probed)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diff_entries",
                description: "Line diff between two entries (read-only; sensitive entries refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "negotiate_mime",
                description: "Negotiate a MIME format from an Accept header and offered list (read-only; no entry content involved)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "usage_analytics",
                description: "Usage analytics and 7-day forecast (non-sensitive entries only; sensitive count withheld)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "privacy_audit",
                description: "Personal-data shape audit and posture score (non-sensitive entries only; shapes and ids, never content)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "classify_entry",
                description: "Deep content classification for one entry (read-only; sensitive entries refused)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "bundle_pack",
                description: "Pack entries into a checksummed multi-format bundle (sensitive entries refused; audited like export)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "recipe_validate",
                description: "Validate a transformation recipe pipeline without running it (read-only; no entry content involved)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "timeline_forensics",
                description: "Timeline reconstruction: sessions, gaps, bursts, re-copy chains, anomalies (non-sensitive entries only; sensitive count withheld)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "dedupe_clusters",
                description: "Fuzzy dedupe clusters via shingle/MinHash/LSH index (non-sensitive entries only; sensitive entries never fingerprinted)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "redaction_plan",
                description: "Checksum-validated PII/credential span plan for one entry (read-only; sensitive entries refused, plan carries no values)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "cf_html_parse",
                description: "Parse a CF_HTML payload: validated offsets and fragment (read-only; sensitive fragments withheld)",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "paste_plan",
                description: "Leap-9 smart paste plan for one entry into a destination (terminal/spreadsheet/markdown/...); sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "paste_sequence",
                description: "Leap-9 multi-entry paste sequence plan; sensitive entries withheld, never included",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "grid_convert",
                description: "Leap-9 convert one entry's table to HTML/aligned/JSON/Markdown/CSV/TSV with column profiles; sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "value_convert",
                description: "Leap-9 convert one entry's value (colour/date-time/duration/URL/quantity) with a rendered report; sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "query_search",
                description: "Leap-10 boolean/field query over history with scored explanations; sensitive entries never evaluated or counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "bulk_plan",
                description: "Leap-10 dry-run bulk curation plan (pin/unpin/remove/move-to-front/mark-copied) per id; sensitive pin/move withheld, nothing mutates",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "capture_simulate",
                description: "Leap-10 watcher policy simulation over an observation stream; sensitive observations withheld, decisions carry no text",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "storage_plan",
                description: "Leap-11 content-addressed storage + quota eviction plan (chunking/dedupe, tiers); sensitive entries excluded from every total",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "dlp_simulate",
                description: "Leap-11 data-loss-prevention policy simulation for a destination/channel; sensitive entries always block and are not counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "frecency_rank",
                description: "Leap-11 frecency ranking (recency/frequency/pin/kind) with factor explanations; sensitive entries never ranked",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "language_report",
                description: "Leap-11 script/language/directionality report for one entry; sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "markdown_convert",
                description: "Leap-12 convert one entry Markdown->HTML/plain or HTML->Markdown (safe subset, unsafe links dropped); sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "card_summary",
                description: "Leap-12 detect/summarise one entry as a vCard or iCalendar event; sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "fuzzy_search",
                description: "Leap-12 typo-tolerant search (edit distance/phonetic/initials) with diagnostics; sensitive entries never searched or counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "handoff_plan",
                description: "Leap-12 cross-device handoff plan for a channel (budget, frames, expiry); sensitive entries excluded, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "schedule_report",
                description: "Leap-12 retention schedule report for a preset (grace, quiet hours, projection, pin review); sensitive entries excluded, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "compress_history",
                description: "Leap-13 compression-potential report over history (LZ77/Huffman); sensitive entries excluded, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "transcribe_entry",
                description: "Leap-13 transcribe one entry (braille/braille2/unbraille/morse/unmorse/nato/unnato/spoken); sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "data_query",
                description: "Leap-13 JSONPath-lite query over one entry's JSON/YAML/TOML content; sensitive entries refused, sensitive-looking hits dropped",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "rhythm_report",
                description: "Leap-15 temporal rhythm report (hour-of-week, kind transitions, streaks); sensitive entries excluded, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "topic_report",
                description: "Leap-15 TF-IDF topic extraction with co-occurrence; terms come from non-sensitive entries only",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "containment_clusters",
                description: "Leap-15 line-containment clusters with keeper recommendation; sensitive entries never fingerprinted or listed",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "encoding_report",
                description: "Leap-15 encoding forensics for one entry (BOM, line endings, mojibake, invisible controls); sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "shell_lint",
                description: "Leap-16 shell-command paste-safety lint for one entry (report only, argument text never returned); sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "link_census",
                description: "Leap-16 link inventory census over history (canonicalised, credentials/tracking stripped); sensitive entries excluded, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "date_agenda",
                description: "Leap-16 date-mention agenda over history, soonest first; sensitive entries excluded, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "table_report",
                description: "Leap-14 extract HTML/RTF tables and lists from one entry as Markdown/CSV/TSV; sensitive entries refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "bm25_search",
                description: "Leap-14 BM25 ranked search with typo expansion and per-term explanations; sensitive entries never searched or counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "smart_pipeline",
                description: "Leap-14 smart-paste cleanup pipeline over one entry with counts-only change report; sensitive entries and sensitive-producing steps refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "inventory_entry",
                description: "Leap-17..23 report-only inventory summary for one entry (numeric/identifier/network/geo/env/sql/patch/http/json-schema/path/css/regex/manifest/ngram/fence/shortcut/git-log/docker/semver/spdx/svg/bib/qr/systemd/crontab/csv/email/ini/make/zone/graphql/proto/prom/openapi/k8s/tf/nginx/pgn/subtitle); sensitive entries refused, summary lines carry counts and kinds only",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "inventory_census",
                description: "Leap-17..23 inventory census over history (same subsystems as inventory_entry); sensitive entries excluded before scanning, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "inventory_schema_entry",
                description: "Leap-21 validate one entry against a caller-supplied JSON Schema, summary lines only; sensitive entries and sensitive-looking schema text refused",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "inventory_schema_census",
                description: "Leap-21 JSON-Schema validation census over history; sensitive entries excluded, never counted",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason,
            },
            ActionInfo {
                name: "clear_unpinned",
                description: "Clear all unpinned entries",
                allowed: self.permissions.can_control,
                requires_confirmation: self.permissions.require_confirmation,
                reason: control_reason,
            },
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    /// Add an entry. Control permission required; no
    /// confirmation, but always audited. Sensitive-looking
    /// text is refused outright (see module docs), whether
    /// or not it is already in history, so the refusal
    /// reveals nothing about existing entries. The audit
    /// detail never contains the entry text; a dedupe and
    /// any cap eviction the add caused are noted, since
    /// both mutate pre-existing entries.
    pub fn add(&mut self, text: &str, now: i64) -> Result<u64, String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "add",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        // Length first: no sensitivity scan (or oracle)
        // for text too large to store at all.
        if text.len() > crate::model::MAX_ENTRY_BYTES {
            self.log(
                now,
                "add",
                "refused: entry too large".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "refused: entry is {} bytes; the limit is {}",
                text.len(),
                crate::model::MAX_ENTRY_BYTES
            ));
        }
        if looks_sensitive(text) {
            self.log(
                now,
                "add",
                "refused: sensitive-looking text is not accepted from agents".into(),
                false,
                "no state changed",
            );
            return Err("refused: sensitive-looking text is not accepted from agents".into());
        }
        // A hand-built entry flagged sensitive whose text
        // does not trip detection: deduping onto it would
        // confirm its presence and hand back its id. Refuse
        // with the same message as sensitive-looking text.
        if self
            .history
            .entries
            .iter()
            .any(|e| e.text == text && Self::effective_sensitive(e))
        {
            self.log(
                now,
                "add",
                "refused: sensitive-looking text is not accepted from agents".into(),
                false,
                "no state changed",
            );
            return Err("refused: sensitive-looking text is not accepted from agents".into());
        }
        let before = self.history.entries.len();
        match self.history.add(text, Source::Agent, now) {
            AddOutcome::Added(id) => {
                let kind = self
                    .history
                    .get(id)
                    .map(|e| e.kind.label())
                    .unwrap_or("Text");
                // Cap enforcement may have evicted the oldest
                // unpinned entries to make room.
                let evicted = (before + 1).saturating_sub(self.history.entries.len());
                let eviction = if evicted > 0 {
                    format!("; evicted {evicted} oldest unpinned")
                } else {
                    String::new()
                };
                self.log(
                    now,
                    "add",
                    format!(
                        "entry {id} ({kind}, {} chars){eviction}",
                        text.chars().count()
                    ),
                    true,
                    &format!("delete entry {id} to undo"),
                );
                Ok(id)
            }
            AddOutcome::Deduped(id) => {
                let kind = self
                    .history
                    .get(id)
                    .map(|e| e.kind.label())
                    .unwrap_or("Text");
                self.log(
                    now,
                    "add",
                    format!(
                        "entry {id} ({kind}, {} chars) already present; moved to front",
                        text.chars().count()
                    ),
                    true,
                    "pre-existing entry was only reordered; deleting it would remove the original",
                );
                Ok(id)
            }
            AddOutcome::Rejected(reason) => {
                self.log(now, "add", reason.clone(), false, "no state changed");
                Err(reason)
            }
        }
    }

    pub fn delete(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("delete", confirmed, now)?;
        let sensitive = self.history.get(id).is_some_and(Self::effective_sensitive);
        if self.history.delete(id) {
            self.log(
                now,
                "delete",
                if sensitive {
                    format!("deleted entry {id} (sensitive; content not retained)")
                } else {
                    format!("deleted entry {id}")
                },
                true,
                "entry cannot be restored",
            );
            Ok(())
        } else {
            self.log(
                now,
                "delete",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            Err(format!("no entry with id {id}"))
        }
    }

    pub fn clear_unpinned(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("clear_unpinned", confirmed, now)?;
        let sensitive_removed = self
            .history
            .entries
            .iter()
            .filter(|e| !e.pinned && Self::effective_sensitive(e))
            .count();
        let removed = self.history.clear_unpinned();
        self.log(
            now,
            "clear_unpinned",
            format!(
                "removed {removed} entries ({sensitive_removed} sensitive; content not retained)"
            ),
            true,
            "entries cannot be restored",
        );
        Ok(removed)
    }

    /// Pin/unpin one entry. Control permission required;
    /// reversible, so no confirmation, but always audited.
    ///
    /// Two refusals keep that "reversible, no confirmation"
    /// stance honest:
    /// - Pinning an effective-sensitive entry (flag OR
    ///   re-detection) is refused: pinned entries are exempt
    ///   from the cap, the byte budget and retention pruning,
    ///   so an agent must not be able to keep a secret in
    ///   memory indefinitely. Unpinning one is allowed (it
    ///   only shortens retention) but cannot be undone by an
    ///   agent, and the audit undo note says so.
    /// - Unpinning re-enforces the cap/budget in the model,
    ///   which can evict the oldest unpinned entries. If it
    ///   would evict anything, the unpin is refused with no
    ///   state changed rather than silently destroying
    ///   entries the caller never named (and breaking the
    ///   undo the bus offers for pin).
    pub fn pin(&mut self, id: u64, pinned: bool, now: i64) -> Result<bool, String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "pin",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        let Some(entry) = self.history.get(id) else {
            self.log(
                now,
                "pin",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        let sensitive = Self::effective_sensitive(entry);
        if pinned && sensitive {
            self.log(
                now,
                "pin",
                format!("entry {id}: refused, sensitive entries cannot be pinned by agents"),
                false,
                "no state changed",
            );
            return Err("refused: sensitive entries cannot be pinned by agents".into());
        }
        if !pinned {
            // Probe on a clone so the model's own cap/budget
            // enforcement decides what would be evicted,
            // instead of replicating that logic here.
            let mut probe = self.history.clone();
            probe.set_pin(id, false);
            let evicted = self.history.entries.len() - probe.entries.len();
            if evicted > 0 {
                self.log(
                    now,
                    "pin",
                    format!(
                        "entry {id}: refused, unpinning would evict {evicted} entr{}",
                        if evicted == 1 { "y" } else { "ies" }
                    ),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "refused: unpinning entry {id} would evict {evicted} entr{} \
                     over the history cap/byte budget; delete or clear entries first",
                    if evicted == 1 { "y" } else { "ies" }
                ));
            }
        }
        match self.history.set_pin(id, pinned) {
            Some(state) => {
                let undo_note = if sensitive && !state {
                    "sensitive entries cannot be re-pinned by agents".to_string()
                } else {
                    format!("pin entry {id} to {} to undo", !state)
                };
                self.log(
                    now,
                    "pin",
                    format!(
                        "entry {id} {}{}",
                        if state { "pinned" } else { "unpinned" },
                        if sensitive { " (sensitive)" } else { "" }
                    ),
                    true,
                    &undo_note,
                );
                Ok(state)
            }
            None => {
                // Unreachable: existence was checked above and
                // nothing removed the entry since.
                self.log(
                    now,
                    "pin",
                    format!("no entry {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no entry with id {id}"))
            }
        }
    }

    /// Remove every sensitive entry (pinned included): the
    /// panic button, behind the same confirmation gate as
    /// other destructive actions. Audit notes the count
    /// only, never content.
    pub fn clear_sensitive(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("clear_sensitive", confirmed, now)?;
        let removed = self.history.clear_sensitive();
        self.log(
            now,
            "clear_sensitive",
            format!("removed {removed} sensitive entries; content not retained"),
            true,
            "entries cannot be restored",
        );
        Ok(removed)
    }

    /// Read-only health/posture summary: counts, caps and
    /// masking posture only — never content, never paths,
    /// and sensitive entries are excluded from every total
    /// (not just from a dedicated count), so a plain-read
    /// caller cannot infer how many sensitive entries exist
    /// or how large they are, directly or from how the
    /// totals move. Full totals stay behind `stats`. Read
    /// permission required; discloses nothing sensitive, so
    /// (like `list`) it is not audited.
    pub fn health(&self) -> Result<Health, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let mut health = Health {
            total: 0,
            pinned: 0,
            total_bytes: 0,
            unpinned_bytes: 0,
            // Config, not entry-derived: safe to disclose.
            byte_budget: self.history.stats().byte_budget,
            entry_cap: self.history.cap,
            audit_dropped: self.audit_dropped,
            sensitive_masked_in_list: true,
            sensitive_never_stored: true,
        };
        for entry in self
            .history
            .entries
            .iter()
            .filter(|e| !Self::effective_sensitive(e))
        {
            health.total += 1;
            health.total_bytes = health.total_bytes.saturating_add(entry.text.len());
            if entry.pinned {
                health.pinned += 1;
            } else {
                health.unpinned_bytes = health.unpinned_bytes.saturating_add(entry.text.len());
            }
        }
        Ok(health)
    }

    /// Counts/byte totals only. Read permission required.
    /// Without sensitive-read permission the totals cover
    /// non-sensitive entries only and `sensitive` reports
    /// 0, exactly like `health`: folding sensitive entries
    /// into the totals would let a plain-read caller infer
    /// their count and size from how the totals move.
    pub fn stats(&self) -> Result<HistoryStats, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        if self.permissions.can_read_sensitive {
            return Ok(self.history.stats());
        }
        let mut stats = HistoryStats {
            total: 0,
            pinned: 0,
            sensitive: 0,
            total_bytes: 0,
            unpinned_bytes: 0,
            byte_budget: self.history.stats().byte_budget,
            total_copies: 0,
        };
        for entry in self
            .history
            .entries
            .iter()
            .filter(|e| !Self::effective_sensitive(e))
        {
            stats.total += 1;
            if entry.pinned {
                stats.pinned += 1;
            } else {
                stats.unpinned_bytes = stats.unpinned_bytes.saturating_add(entry.text.len());
            }
            stats.total_bytes = stats.total_bytes.saturating_add(entry.text.len());
            stats.total_copies = stats.total_copies.saturating_add(entry.copy_count);
        }
        Ok(stats)
    }

    /// Export the whole history in `format`. Read permission
    /// required and always audited (bulk disclosure). Sensitive
    /// entries are never included, whatever permissions the
    /// caller holds — the audited `get` stays the only reveal
    /// path — and neither the result nor the audit detail
    /// reports how many were withheld, so a plain-read caller
    /// cannot learn the sensitive count from exporting.
    pub fn export(&mut self, format: ExportFormat, now: i64) -> Result<String, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "export",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let outcome = export_history(&self.history, format);
        self.log(
            now,
            "export",
            format!(
                "exported {} entries as {} (sensitive entries never included)",
                outcome.exported,
                format.token()
            ),
            true,
            "content was disclosed to the caller; nothing changed",
        );
        Ok(outcome.text)
    }

    /// Import history from `text` in `format`. Control
    /// permission plus the usual confirmation gate; always
    /// audited with counts only. Sensitive-looking candidates
    /// are refused (see `crate::exchange`), so import cannot
    /// plant a secret or probe for an existing one.
    pub fn import(
        &mut self,
        text: &str,
        format: ExportFormat,
        confirmed: bool,
        now: i64,
    ) -> Result<ImportReport, String> {
        self.gate("import", confirmed, now)?;
        match import_into(&mut self.history, text, format, now) {
            Ok(report) => {
                self.log(
                    now,
                    "import",
                    format!("{} import: {}", format.token(), report.summary()),
                    true,
                    "delete the imported entries to undo",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "import",
                    format!("{} import refused: {e}", format.token()),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Dry-run a transform pipeline (`"trim | sort-lines"`)
    /// over one entry: per-step previews and the final text,
    /// mutating nothing. Read-gated like `list`. Sensitive
    /// entries are refused even for `can_read_sensitive`
    /// callers — a pipeline preview is a bulk-readable
    /// surface, so it follows the list masking rule, not the
    /// audited-`get` reveal rule; a step that *produces*
    /// sensitive-looking text is likewise refused. Refusals
    /// are audited (they name the entry id and spec shape,
    /// never entry text).
    pub fn pipeline_preview(
        &mut self,
        id: u64,
        spec: &str,
        now: i64,
    ) -> Result<PipelinePreview, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "pipeline_preview",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let steps = parse_pipeline(spec).map_err(|e| {
            self.log(
                now,
                "pipeline_preview",
                format!("entry {id}: bad pipeline spec"),
                false,
                "no state changed",
            );
            e
        })?;
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "pipeline_preview",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        preview_pipeline(&entry, &steps).map_err(|e| {
            self.log(
                now,
                "pipeline_preview",
                format!("entry {id}: refused ({})", steps.len()),
                false,
                "no state changed",
            );
            e
        })
    }

    /// History intelligence bundle: detailed report,
    /// near-duplicate groups (default threshold) and the
    /// default-policy retention forecast. Read-gated like
    /// `list`. Computed over a non-sensitive-only view, like
    /// `health`: folding sensitive entries in would let a
    /// plain-read caller infer their count, size, age or
    /// similarity from the totals, so every number here
    /// describes non-sensitive entries only and the
    /// sensitive-excluded count is withheld (zero by
    /// construction). Nothing is mutated or deleted;
    /// near-duplicate "redundant" ids are advice, not action.
    pub fn insights(&self, now: i64) -> Result<InsightsBundle, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let mut view = self.history.clone();
        view.entries.retain(|e| !Self::effective_sensitive(e));
        Ok(InsightsBundle {
            report: history_report(&view, now),
            near_duplicates: near_duplicates(&view, DEFAULT_SIMILARITY_THRESHOLD),
            retention: retention_forecast(&view, now, RetentionPolicy::default()),
        })
    }

    /// Diagnose a search query without running it: parsed
    /// terms plus warnings for malformed filters, unknown
    /// prefixes and contradictions that search would
    /// otherwise turn into a silent empty result. Read-gated
    /// and length-capped like `list`.
    pub fn explain_query(&self, query: &str) -> Result<QueryExplanation, String> {
        if query.len() > MAX_QUERY_BYTES {
            return Err(format!(
                "query is {} bytes; the limit is {MAX_QUERY_BYTES}",
                query.len()
            ));
        }
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        Ok(explain_query(query))
    }

    /// Explain one entry against a query (`fuzzy` selects
    /// ranked-search semantics). Reasons name caller terms
    /// and entry metadata only; sensitive entries are
    /// explained under search's masking rule, so this cannot
    /// probe secret contents. Read-gated, length-capped.
    pub fn explain_match(
        &self,
        id: u64,
        query: &str,
        fuzzy: bool,
    ) -> Result<MatchExplanation, String> {
        if query.len() > MAX_QUERY_BYTES {
            return Err(format!(
                "query is {} bytes; the limit is {MAX_QUERY_BYTES}",
                query.len()
            ));
        }
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let entry = self
            .history
            .get(id)
            .ok_or_else(|| format!("no entry with id {id}"))?;
        Ok(explain_match(entry, query, fuzzy))
    }

    /// Conversion-fidelity report for one entry (HTML
    /// sanitise / RTF to text / plain round-trip,
    /// auto-detected). Read-gated; sensitive entries are
    /// refused even for `can_read_sensitive` callers, like
    /// `pipeline_preview`, and refusals are audited with the
    /// entry id only, never content.
    pub fn conversion_report(&mut self, id: u64, now: i64) -> Result<ConversionReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "conversion_report",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "conversion_report",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        conversion_report_for_entry(&entry).map_err(|e| {
            self.log(
                now,
                "conversion_report",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Redaction preview for one entry under `policy`:
    /// personal-data-shaped spans masked for sharing,
    /// mutating nothing. Read-gated like `list`; sensitive
    /// entries are refused even for `can_read_sensitive`
    /// callers, like `pipeline_preview`, and refusals are
    /// audited with the entry id only, never content.
    /// Read-gated text metrics for one entry; sensitive
    /// entries are refused (even shape statistics leak).
    pub fn text_metrics(&mut self, id: u64, now: i64) -> Result<TextMetrics, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "text_metrics",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "text_metrics",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        entry_metrics(&entry).map_err(|e| {
            self.log(
                now,
                "text_metrics",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Read-gated ranked search; sensitive entries are
    /// excluded without content probing.
    pub fn ranked_search(
        &mut self,
        query: &str,
        now: i64,
        limit: usize,
    ) -> Result<Vec<RankedHit>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "ranked_search",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        ranked_search(&self.history, query, now, limit)
    }

    /// Read-gated line diff between two entries; sensitive
    /// entries on either side are refused.
    pub fn diff_entries(
        &mut self,
        a_id: u64,
        b_id: u64,
        now: i64,
    ) -> Result<Vec<DiffLine>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "diff_entries",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let (Some(a), Some(b)) = (
            self.history.get(a_id).cloned(),
            self.history.get(b_id).cloned(),
        ) else {
            self.log(
                now,
                "diff_entries",
                format!("missing entry {a_id} or {b_id}"),
                false,
                "no state changed",
            );
            return Err("no such entry".into());
        };
        diff_entries(&a, &b).map_err(|e| {
            self.log(
                now,
                "diff_entries",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Read-gated MIME negotiation; involves no entry
    /// content, gated for consistency with other verbs.
    pub fn negotiate_mime(
        &mut self,
        accept_header: &str,
        offered: &[&str],
        now: i64,
    ) -> Result<Option<NegotiatedMime>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "negotiate_mime",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        negotiate_mime(accept_header, offered)
    }

    pub fn redact_preview(
        &mut self,
        id: u64,
        policy: RedactionPolicy,
        now: i64,
    ) -> Result<RedactionReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "redact_preview",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "redact_preview",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        redact_entry(&entry, policy).map_err(|e| {
            self.log(
                now,
                "redact_preview",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Negotiate a share/paste payload for one entry under
    /// the target's capabilities. Read-gated; sensitive
    /// entries are refused in every format, refusals
    /// audited with the entry id only.
    pub fn negotiate_format(
        &mut self,
        id: u64,
        caps: TargetCaps,
        now: i64,
    ) -> Result<NegotiatedPayload, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "negotiate_format",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "negotiate_format",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        negotiate_format(&entry, caps).map_err(|e| {
            self.log(
                now,
                "negotiate_format",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Expand a snippet template (`{{name}}`,
    /// `{{name|default}}`, built-in date/time,
    /// `{{entry:ID}}` for non-sensitive entries only).
    /// Read-gated and length-capped like `list`; the
    /// expansion is refused if it looks sensitive, and
    /// refusals are audited without template or values.
    pub fn expand_template(
        &mut self,
        template: &str,
        values: &[(&str, &str)],
        now: i64,
    ) -> Result<String, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "expand_template",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        expand_template(template, values, &self.history, now).map_err(|e| {
            self.log(
                now,
                "expand_template",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Dry-run import-conflict plan: classify candidates
    /// against history without mutating anything (applying
    /// is the confirmed `import` control action's job, or
    /// the library `apply_import_plan`). Read-gated; the
    /// plan carries indexes/ids only, never candidate
    /// text, and sensitive candidates are refused before
    /// any duplicate check.
    pub fn import_plan(
        &self,
        candidates: &[ImportCandidate],
        policy: ImportConflictPolicy,
    ) -> Result<ImportPlan, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        plan_import_conflicts(&self.history, candidates, policy)
    }

    /// Leap-7 usage analytics + forecast. Read-gated, computed
    /// over a non-sensitive-only view like `insights`, so no
    /// total, histogram or forecast can leak the sensitive
    /// count, size or timing.
    pub fn usage_analytics(&self, now: i64) -> Result<UsageAnalytics, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let mut view = self.history.clone();
        view.entries.retain(|e| !Self::effective_sensitive(e));
        Ok(usage_analytics(&view, now))
    }

    /// Leap-7 privacy audit over the non-sensitive view only:
    /// findings name shapes and non-sensitive ids, never
    /// content, and the sensitive count is withheld.
    pub fn privacy_audit(&self, now: i64) -> Result<PrivacyAudit, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let mut view = self.history.clone();
        view.entries.retain(|e| !Self::effective_sensitive(e));
        Ok(privacy_audit(&view, now))
    }

    /// Deep classification for one entry. Read-gated;
    /// sensitive entries are refused even for
    /// `can_read_sensitive` callers, refusals audited by id.
    pub fn classify_entry(&mut self, id: u64, now: i64) -> Result<Classification, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "classify_entry",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "classify_entry",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        classify_entry(&entry).map_err(|e| {
            self.log(
                now,
                "classify_entry",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Pack the named entries into a serialised multi-format
    /// bundle. Read-gated and always audited like `export`
    /// (bulk disclosure); sensitive entries are refused whole,
    /// never silently dropped, so a caller cannot probe
    /// sensitivity by omission.
    pub fn bundle_pack(&mut self, ids: &[u64], now: i64) -> Result<String, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "bundle_pack",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        // Cap before any lookup or clone: an over-cap id
        // list (millions of duplicates) must refuse on
        // size, not after cloning an entry per id.
        if ids.len() > MAX_BUNDLE_ENTRIES {
            self.log(
                now,
                "bundle_pack",
                "refused: too many ids".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "{} ids; the limit is {MAX_BUNDLE_ENTRIES}",
                ids.len()
            ));
        }
        let mut entries = Vec::with_capacity(ids.len());
        for id in ids {
            match self.history.get(*id) {
                Some(entry) => entries.push(entry.clone()),
                None => {
                    self.log(
                        now,
                        "bundle_pack",
                        format!("no entry {id}"),
                        false,
                        "no state changed",
                    );
                    return Err(format!("no entry with id {id}"));
                }
            }
        }
        let bundle = pack_bundle(&entries, &Representation::ALL, now).map_err(|e| {
            self.log(
                now,
                "bundle_pack",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })?;
        self.log(
            now,
            "bundle_pack",
            format!(
                "packed {} entries into a bundle (sensitive entries refused)",
                entries.len()
            ),
            true,
            "content was disclosed to the caller; nothing changed",
        );
        serialize_bundle(&bundle)
    }

    /// Validate a transformation recipe spec without running
    /// it on any entry. Read-gated for consistency; involves
    /// no entry content.
    pub fn recipe_validate(&self, name: &str, spec: &str) -> Result<RecipeReport, String> {
        if spec.len() > MAX_QUERY_BYTES {
            return Err(format!(
                "spec is {} bytes; the limit is {MAX_QUERY_BYTES}",
                spec.len()
            ));
        }
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        Ok(validate_recipe(&Recipe::new(name, spec)))
    }

    /// Leap-8 timeline forensics over the non-sensitive view
    /// only (`withheld` reads 0; no sensitive timing leaks).
    pub fn timeline_forensics(&self, now: i64) -> Result<TimelineReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let mut view = self.history.clone();
        view.entries.retain(|e| !Self::effective_sensitive(e));
        Ok(reconstruct_timeline(&view, ForensicConfig::default(), now))
    }

    /// Leap-8 fuzzy dedupe clusters over the non-sensitive
    /// view; sensitive entries are never fingerprinted.
    pub fn dedupe_clusters(&self) -> Result<ClusterReport, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let mut view = self.history.clone();
        view.entries.retain(|e| !Self::effective_sensitive(e));
        Ok(dedupe_clusters(&view, DEFAULT_CLUSTER_THRESHOLD))
    }

    /// Leap-8 redaction plan for one entry (kinds/spans only,
    /// never values; sensitive entries refused and audited).
    pub fn redaction_plan(&mut self, id: u64, now: i64) -> Result<RedactionPlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "redaction_plan",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "redaction_plan",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        redaction_plan_for_entry(&entry).map_err(|e| {
            self.log(
                now,
                "redaction_plan",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-8 CF_HTML parsing of a caller payload; a
    /// sensitive-looking fragment is withheld by the parser.
    pub fn cf_html_parse(&self, payload: &str) -> Result<CfHtml, String> {
        const MAX_CF_HTML_AGENT_BYTES: usize = 1024 * 1024;
        if payload.len() > MAX_CF_HTML_AGENT_BYTES {
            return Err(format!(
                "payload is {} bytes; the limit is {MAX_CF_HTML_AGENT_BYTES}",
                payload.len()
            ));
        }
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read clipboard history".into());
        }
        parse_cf_html(payload)
    }

    /// Leap-9 smart paste plan for one entry into a named
    /// destination. Read-gated; sensitive entries refused
    /// even for `can_read_sensitive` callers (a suggested
    /// paste text is bulk-readable), refusals audited by id.
    pub fn paste_plan(
        &mut self,
        id: u64,
        target_token: &str,
        now: i64,
    ) -> Result<PastePlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "paste_plan",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(target) = PasteTarget::from_token(target_token) else {
            self.log(
                now,
                "paste_plan",
                format!("entry {id}: bad target"),
                false,
                "no state changed",
            );
            return Err(format!(
                "unknown paste target {}",
                error_token(target_token)
            ));
        };
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "paste_plan",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        plan_paste(&entry, target).map_err(|e| {
            self.log(
                now,
                "paste_plan",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-9 multi-entry paste sequence plan. Sensitive
    /// entries among `ids` are withheld, never included;
    /// unknown ids are an error (the caller named them).
    pub fn paste_sequence(
        &mut self,
        ids: &[u64],
        target_token: &str,
        separator_token: &str,
        now: i64,
    ) -> Result<PasteSequencePlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "paste_sequence",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(target) = PasteTarget::from_token(target_token) else {
            return Err(format!(
                "unknown paste target {}",
                error_token(target_token)
            ));
        };
        let Some(separator) = SequenceSeparator::from_token(separator_token) else {
            return Err(format!(
                "unknown separator {}",
                error_token(separator_token)
            ));
        };
        if ids.len() > MAX_SEQUENCE_ENTRIES {
            self.log(
                now,
                "paste_sequence",
                "refused: too many ids".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "{} ids; the limit is {MAX_SEQUENCE_ENTRIES}",
                ids.len()
            ));
        }
        let mut entries: Vec<Entry> = Vec::new();
        for id in ids {
            let Some(entry) = self.history.get(*id).cloned() else {
                self.log(
                    now,
                    "paste_sequence",
                    format!("no entry {id}"),
                    false,
                    "no state changed",
                );
                return Err(format!("no entry with id {id}"));
            };
            entries.push(entry);
        }
        let refs: Vec<&Entry> = entries.iter().collect();
        plan_paste_sequence(
            &refs,
            target,
            PasteSequenceOptions {
                separator,
                dedupe: true,
                reverse: false,
            },
        )
    }

    /// Leap-9 grid conversion of one entry's table with
    /// column profiles. Sensitive entries refused, audited.
    pub fn grid_convert(
        &mut self,
        id: u64,
        format_token: &str,
        now: i64,
    ) -> Result<GridConversion, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "grid_convert",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(format) = GridFormat::from_token(format_token) else {
            self.log(
                now,
                "grid_convert",
                format!("entry {id}: bad format"),
                false,
                "no state changed",
            );
            return Err(format!("unknown grid format {}", error_token(format_token)));
        };
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "grid_convert",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        convert_entry_grid(&entry, format).map_err(|e| {
            self.log(
                now,
                "grid_convert",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-9 value conversion of one entry (colour,
    /// date/time, duration, URL or quantity) rendered as
    /// text with its detected kind. Sensitive entries
    /// refused, audited.
    pub fn value_convert(&mut self, id: u64, now: i64) -> Result<(ValueKind, String), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "value_convert",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "value_convert",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        convert_entry_value(&entry, now).map_err(|e| {
            self.log(
                now,
                "value_convert",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-10 boolean/field query over history.
    /// Read-gated; sensitive entries are never evaluated
    /// or counted, and a sensitive-looking query is
    /// refused. Refusals audited without the query text.
    pub fn query_search(&mut self, query: &str, now: i64) -> Result<QueryReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "query_search",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        search_history(&self.history, query).map_err(|e| {
            self.log(
                now,
                "query_search",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-10 dry-run bulk curation plan. Read-gated and
    /// pure: planning never mutates, so it needs no
    /// control permission; applying remains the caller's
    /// confirmed control action.
    pub fn bulk_plan(
        &mut self,
        ids: &[u64],
        action_token: &str,
        now: i64,
    ) -> Result<BulkPlan, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "bulk_plan",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(action) = BulkAction::from_token(action_token) else {
            self.log(
                now,
                "bulk_plan",
                "bad action".into(),
                false,
                "no state changed",
            );
            return Err(format!("unknown bulk action {}", error_token(action_token)));
        };
        plan_bulk(&self.history, ids, action).map_err(|e| {
            self.log(
                now,
                "bulk_plan",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-10 watcher policy simulation over caller-
    /// supplied observations under the default config.
    /// Read-gated; sensitive observations are withheld
    /// and decisions carry no text.
    pub fn capture_simulate(
        &mut self,
        observations: &[Observation],
        now: i64,
    ) -> Result<CaptureReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "capture_simulate",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        simulate_capture(observations, &CaptureConfig::default()).map_err(|e| {
            self.log(
                now,
                "capture_simulate",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-11 storage + quota planning under default
    /// chunk/tier policies. Read-gated; sensitive
    /// entries are excluded from every total and never
    /// appear in the eviction list.
    pub fn storage_plan(
        &mut self,
        quota_bytes: u64,
        eviction_token: &str,
        now: i64,
    ) -> Result<(StoragePlan, QuotaPlan), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "storage_plan",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(policy) = EvictionPolicy::from_token(eviction_token) else {
            self.log(
                now,
                "storage_plan",
                "bad eviction policy".into(),
                false,
                "no state changed",
            );
            return Err("unknown eviction policy".into());
        };
        let storage = plan_storage(
            &self.history,
            &ChunkConfig::default(),
            &TierPolicy::default(),
            now,
        )
        .map_err(|e| {
            self.log(
                now,
                "storage_plan",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })?;
        Ok((storage, plan_quota(&self.history, quota_bytes, policy)))
    }

    /// Leap-11 DLP simulation of a preset policy for one
    /// destination/channel. Read-gated; sensitive
    /// entries always block and are not counted.
    pub fn dlp_simulate(
        &mut self,
        preset_token: &str,
        destination_token: &str,
        channel_token: &str,
        now: i64,
    ) -> Result<DlpSimulation, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "dlp_simulate",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let (Some(policy), Some(destination), Some(channel)) = (
            preset_policy(preset_token),
            Destination::from_token(destination_token),
            Channel::from_token(channel_token),
        ) else {
            self.log(
                now,
                "dlp_simulate",
                "bad preset/destination/channel".into(),
                false,
                "no state changed",
            );
            return Err("unknown DLP preset, destination or channel".into());
        };
        Ok(simulate_policy(
            &policy,
            &self.history,
            destination,
            channel,
        ))
    }

    /// Leap-11 frecency ranking under a named weight
    /// profile. Read-gated; sensitive entries are never
    /// ranked or counted.
    pub fn frecency_rank(
        &mut self,
        profile_token: &str,
        limit: usize,
        now: i64,
    ) -> Result<Vec<RankedEntry>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "frecency_rank",
                "no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(weights) = FrecencyWeights::from_token(profile_token) else {
            self.log(
                now,
                "frecency_rank",
                "bad profile".into(),
                false,
                "no state changed",
            );
            return Err("unknown frecency profile".into());
        };
        rank_frecency(&self.history, &weights, now, limit).map_err(|e| {
            self.log(
                now,
                "frecency_rank",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-11 script/language report for one entry.
    /// Read-gated; sensitive entries refused, refusals
    /// audited with the entry id only.
    pub fn language_report(&mut self, id: u64, now: i64) -> Result<LanguageReport, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "language_report",
                format!("entry {id}: no read permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.history.get(id).cloned() else {
            self.log(
                now,
                "language_report",
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no entry with id {id}"));
        };
        analyze_entry(&entry).map_err(|e| {
            self.log(
                now,
                "language_report",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Shared Leap-12 read gate: audits refusals with
    /// the action name only, never entry text.
    fn read_gate(&mut self, action: &str, now: i64) -> Result<(), String> {
        if self.permissions.can_read {
            return Ok(());
        }
        self.log(
            now,
            action,
            "no read permission".into(),
            false,
            "no state changed",
        );
        Err("permission denied: agent may not read clipboard history".into())
    }

    fn leap12_entry(&mut self, action: &str, id: u64, now: i64) -> Result<Entry, String> {
        self.read_gate(action, now)?;
        self.history.get(id).cloned().ok_or_else(|| {
            self.log(
                now,
                action,
                format!("no entry {id}"),
                false,
                "no state changed",
            );
            format!("no entry with id {id}")
        })
    }

    /// Leap-12 Markdown conversion; sensitive refused.
    pub fn markdown_convert(&mut self, id: u64, token: &str, now: i64) -> Result<String, String> {
        let entry = self.leap12_entry("markdown_convert", id, now)?;
        let conversion = MarkdownConversion::from_token(token).ok_or_else(|| {
            self.log(
                now,
                "markdown_convert",
                "bad conversion".into(),
                false,
                "no state changed",
            );
            "unknown markdown conversion".to_string()
        })?;
        convert_entry_markdown(&entry, conversion).map_err(|e| {
            self.log(
                now,
                "markdown_convert",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-12 vCard/iCalendar summary; sensitive refused.
    pub fn card_summary(&mut self, id: u64, now: i64) -> Result<(CardKind, String), String> {
        let entry = self.leap12_entry("card_summary", id, now)?;
        card_summary_for_entry(&entry).map_err(|e| {
            self.log(
                now,
                "card_summary",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-12 typo-tolerant search; sensitive entries
    /// are never searched or counted.
    pub fn fuzzy_search(
        &mut self,
        query: &str,
        limit: usize,
        now: i64,
    ) -> Result<FuzzyReport, String> {
        self.read_gate("fuzzy_search", now)?;
        fuzzy_search(&self.history, query, limit).map_err(|e| {
            self.log(
                now,
                "fuzzy_search",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-12 handoff plan; sensitive entries excluded
    /// even when explicitly requested by id.
    pub fn handoff_plan(
        &mut self,
        ids: &[u64],
        token: &str,
        ttl: i64,
        now: i64,
    ) -> Result<HandoffPlan, String> {
        self.read_gate("handoff_plan", now)?;
        let channel = HandoffChannel::from_token(token).ok_or_else(|| {
            self.log(
                now,
                "handoff_plan",
                "bad channel".into(),
                false,
                "no state changed",
            );
            "unknown handoff channel".to_string()
        })?;
        plan_handoff(&self.history, ids, channel, ttl, now).map_err(|e| {
            self.log(
                now,
                "handoff_plan",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-12 retention schedule report for a preset;
    /// sensitive entries excluded, never counted.
    pub fn schedule_report(
        &mut self,
        preset: &str,
        days: usize,
        now: i64,
    ) -> Result<ScheduleReport, String> {
        self.read_gate("schedule_report", now)?;
        let policy = SchedulePolicy::preset(preset).ok_or_else(|| {
            self.log(
                now,
                "schedule_report",
                "bad preset".into(),
                false,
                "no state changed",
            );
            "unknown schedule preset".to_string()
        })?;
        schedule_report(&self.history, &policy, now, days).map_err(|e| {
            self.log(
                now,
                "schedule_report",
                "refused".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-13 compression potential over the history;
    /// sensitive entries excluded, never counted.
    pub fn compress_history(&mut self, now: i64) -> Result<HistoryCompressionReport, String> {
        self.read_gate("compress_history", now)?;
        Ok(history_compression_report(&self.history))
    }

    /// Leap-13 transcription of one entry; sensitive
    /// entries refused in every mode.
    pub fn transcribe_entry(
        &mut self,
        id: u64,
        token: &str,
        now: i64,
    ) -> Result<Transcription, String> {
        let entry = self.leap12_entry("transcribe_entry", id, now)?;
        let mode = TranscribeMode::from_token(token).ok_or_else(|| {
            self.log(
                now,
                "transcribe_entry",
                "bad mode".into(),
                false,
                "no state changed",
            );
            "unknown transcription mode".to_string()
        })?;
        transcribe_entry(&entry, mode).map_err(|e| {
            self.log(
                now,
                "transcribe_entry",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-13 JSONPath-lite query over one entry;
    /// sensitive entries refused.
    pub fn data_query(
        &mut self,
        id: u64,
        path: &str,
        now: i64,
    ) -> Result<DataQueryOutcome, String> {
        let entry = self.leap12_entry("data_query", id, now)?;
        query_entry_data(&entry, None, path).map_err(|e| {
            self.log(
                now,
                "data_query",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-14 table/list census of one entry; counts
    /// only, sensitive entries refused (re-detected).
    pub fn table_report(&mut self, id: u64, now: i64) -> Result<TableReport, String> {
        let entry = self.leap12_entry("table_report", id, now)?;
        if entry.is_sensitive() {
            self.log(
                now,
                "table_report",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            return Err("sensitive entries are refused".into());
        }
        let report = table_report(&entry.text).map_err(|e| {
            self.log(
                now,
                "table_report",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })?;
        // Success is audited too (counts only), not just
        // refusals.
        self.log(
            now,
            "table_report",
            format!(
                "entry {id}: {} tables, {} rows",
                report.tables, report.total_rows
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Leap-14 BM25 ranked search; sensitive entries are
    /// never indexed, hit or counted. Hits carry ids,
    /// scores and query-term contributions only.
    pub fn bm25_search(
        &mut self,
        query: &str,
        limit: usize,
        now: i64,
    ) -> Result<Bm25Report, String> {
        self.read_gate("bm25_search", now)?;
        let report = bm25_search(&self.history, query, limit).map_err(|e| {
            self.log(
                now,
                "bm25_search",
                "bad query".into(),
                false,
                "no state changed",
            );
            e
        })?;
        // Counts only — never the query text.
        self.log(
            now,
            "bm25_search",
            format!(
                "{} hits over {} docs",
                report.hits.len(),
                report.docs_indexed
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Leap-14 smart-paste pipeline dry-run over one
    /// entry: per-step change counts only, the transformed
    /// text is not returned. Sensitive entries refused.
    pub fn smart_pipeline(
        &mut self,
        id: u64,
        step_tokens: &[&str],
        now: i64,
    ) -> Result<PipelineReport, String> {
        let entry = self.leap12_entry("smart_pipeline", id, now)?;
        if entry.is_sensitive() {
            self.log(
                now,
                "smart_pipeline",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            return Err("sensitive entries are refused".into());
        }
        let mut steps = Vec::new();
        for token in step_tokens {
            match SmartStep::from_token(token) {
                Some(step) => steps.push(step),
                None => {
                    self.log(
                        now,
                        "smart_pipeline",
                        "bad step".into(),
                        false,
                        "no state changed",
                    );
                    return Err("unknown smart-paste step".into());
                }
            }
        }
        let report = run_pipeline(&entry.text, &steps)
            .map(|(_, report)| report)
            .map_err(|e| {
                self.log(
                    now,
                    "smart_pipeline",
                    format!("entry {id}: refused"),
                    false,
                    "no state changed",
                );
                e
            })?;
        self.log(
            now,
            "smart_pipeline",
            format!(
                "entry {id}: {} steps, {} -> {} bytes",
                report.steps.len(),
                report.input_bytes,
                report.output_bytes
            ),
            true,
            "no state changed",
        );
        Ok(report)
    }

    /// Leap-15 temporal rhythm report; sensitive entries
    /// are excluded before bucketing and never counted.
    pub fn rhythm_report(&mut self, now: i64) -> Result<RhythmReport, String> {
        self.read_gate("rhythm_report", now)?;
        Ok(rhythm_report(&self.history, now))
    }

    /// Leap-15 TF-IDF topic report; terms derive only
    /// from non-sensitive entries.
    pub fn topic_report(&mut self, limit: usize, now: i64) -> Result<TopicReport, String> {
        self.read_gate("topic_report", now)?;
        topic_report(&self.history, limit).map_err(|e| {
            self.log(
                now,
                "topic_report",
                "bad limit".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-15 line-containment clusters; sensitive
    /// entries are never fingerprinted, clustered or
    /// listed.
    pub fn containment_clusters(
        &mut self,
        threshold: f64,
        now: i64,
    ) -> Result<ContainmentReport, String> {
        self.read_gate("containment_clusters", now)?;
        containment_clusters(&self.history, threshold).map_err(|e| {
            self.log(
                now,
                "containment_clusters",
                "bad threshold".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-15 encoding forensics for one entry; counts
    /// only, sensitive entries refused (re-detected).
    pub fn encoding_report(&mut self, id: u64, now: i64) -> Result<EncodingReport, String> {
        let entry = self.leap12_entry("encoding_report", id, now)?;
        if entry.is_sensitive() {
            self.log(
                now,
                "encoding_report",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            return Err("sensitive entries are refused".into());
        }
        leap15_encoding_report(&entry).map_err(|e| {
            self.log(
                now,
                "encoding_report",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-16 shell paste-safety lint for one entry;
    /// report-only, sensitive entries refused (re-detected),
    /// argument text never returned.
    pub fn shell_lint(&mut self, id: u64, now: i64) -> Result<ShellLintReport, String> {
        let entry = self.leap12_entry("shell_lint", id, now)?;
        shell_lint_entry(&entry).map_err(|e| {
            self.log(
                now,
                "shell_lint",
                format!("entry {id}: refused"),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-16 link census over history; sensitive entries
    /// are excluded before scanning and never counted, and
    /// canonical links carry no credentials or tracking.
    pub fn link_census(&mut self, now: i64) -> Result<LinkCensus, String> {
        self.read_gate("link_census", now)?;
        Ok(link_census_history(&self.history))
    }

    /// Leap-16 date-mention agenda over history; sensitive
    /// entries are excluded before scanning and never
    /// counted.
    pub fn date_agenda(&mut self, limit: usize, now: i64) -> Result<AgendaReport, String> {
        self.read_gate("date_agenda", now)?;
        agenda_history(&self.history, now, limit).map_err(|e| {
            self.log(
                now,
                "date_agenda",
                "bad limit".into(),
                false,
                "no state changed",
            );
            e
        })
    }

    /// Leap-17..23 inventory report for one entry, as
    /// content-free summary lines. Read-gated; sensitive
    /// entries are refused by every subsystem (and
    /// re-detected there), refusals are audited without
    /// content. `Schema` needs a schema text: use
    /// `inventory_schema_entry`.
    pub fn inventory_entry(
        &mut self,
        id: u64,
        kind: InventoryKind,
        now: i64,
    ) -> Result<Vec<String>, String> {
        let entry = self.leap12_entry("inventory_entry", id, now)?;
        let result = inventory_entry_lines(&entry, kind);
        if result.is_err() {
            self.log(
                now,
                "inventory_entry",
                format!("entry {id} {}: refused", kind.token()),
                false,
                "no state changed",
            );
        }
        result
    }

    /// Leap-17..23 inventory census over history.
    /// Read-gated; sensitive entries are excluded before
    /// scanning and never counted, so the census cannot
    /// be used as a secret-presence oracle.
    pub fn inventory_census(
        &mut self,
        kind: InventoryKind,
        limit: usize,
        now: i64,
    ) -> Result<InventoryCensus, String> {
        self.read_gate("inventory_census", now)?;
        let result = inventory_census_of(&self.history, kind, limit);
        if result.is_err() {
            self.log(
                now,
                "inventory_census",
                format!("{}: refused", kind.token()),
                false,
                "no state changed",
            );
        }
        result
    }

    /// Validate one entry against a caller-supplied JSON
    /// Schema (Leap-21), summary lines only. The schema
    /// text is caller input and is itself refused when it
    /// looks sensitive; the entry is refused when
    /// effective-sensitive.
    pub fn inventory_schema_entry(
        &mut self,
        id: u64,
        schema_text: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        let entry = self.leap12_entry("inventory_schema_entry", id, now)?;
        crate::leap21::schema_validate_entry(schema_text, &entry)
            .map(|report| crate::leap21::schema_summary_lines(&report))
            .map_err(|e| {
                self.log(
                    now,
                    "inventory_schema_entry",
                    format!("entry {id}: refused"),
                    false,
                    "no state changed",
                );
                e
            })
    }

    /// JSON-Schema census over history (Leap-21).
    pub fn inventory_schema_census(
        &mut self,
        schema_text: &str,
        limit: usize,
        now: i64,
    ) -> Result<InventoryCensus, String> {
        self.read_gate("inventory_schema_census", now)?;
        let c = crate::leap21::schema_census_history(&self.history, schema_text, limit).map_err(
            |e| {
                self.log(
                    now,
                    "inventory_schema_census",
                    "refused".into(),
                    false,
                    "no state changed",
                );
                e
            },
        )?;
        Ok(InventoryCensus {
            kind: InventoryKind::Schema,
            scanned: c.scanned,
            matched: c.matched,
            total: c.valid,
            hits: c
                .hits
                .iter()
                .map(|h| (h.entry_id, usize::from(h.valid)))
                .collect(),
        })
    }

    /// The audit trail is read-gated like every other
    /// read: a no-read caller must not learn reveal /
    /// delete / clear timing and entry ids from it.
    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }

    /// How many oldest audit entries were dropped to keep
    /// the trail within `MAX_AUDIT_ENTRIES`. Non-zero means
    /// the exported trail is incomplete at its head.
    pub fn audit_dropped(&self) -> usize {
        if self.permissions.can_read {
            self.audit_dropped
        } else {
            0
        }
    }
}

/// Dispatch one entry to a Leap-17..23 subsystem and
/// render its content-free summary lines. Lines are
/// sanitised at this boundary: subsystem summaries may
/// interpolate names, and a hostile name must not smuggle
/// terminal escapes or bidi controls into logs/CLI
/// output, nor unbounded line counts/lengths.
fn inventory_entry_lines(entry: &Entry, kind: InventoryKind) -> Result<Vec<String>, String> {
    let lines = inventory_entry_lines_inner(entry, kind)?;
    // Several subsystem summaries interpolate structural
    // names (INI sections, Make targets, GraphQL/proto/
    // prom/k8s/tf names, fence languages, PGN openings).
    // Those are entry content, so the content-free
    // dispatch keeps only the headline and finding lines
    // for those kinds.
    let lines: Vec<String> = if matches!(
        kind,
        InventoryKind::Fence
            | InventoryKind::Ini
            | InventoryKind::Make
            | InventoryKind::Graphql
            | InventoryKind::Proto
            | InventoryKind::Prom
            | InventoryKind::OpenApi
            | InventoryKind::K8s
            | InventoryKind::Tf
            | InventoryKind::Pgn
            | InventoryKind::Zone
    ) {
        lines
            .into_iter()
            .enumerate()
            .filter(|(idx, line)| {
                *idx == 0
                    || line.trim_start().starts_with("finding")
                    || line.trim_start().starts_with("Finding")
            })
            .map(|(_, line)| line)
            .collect()
    } else {
        lines
    };
    Ok(lines
        .into_iter()
        .take(64)
        .map(|line| {
            line.chars()
                .map(|c| {
                    if c.is_control()
                        || matches!(
                            c,
                            '\u{200e}'
                                | '\u{200f}'
                                | '\u{202a}'..='\u{202e}'
                                | '\u{2066}'..='\u{2069}'
                                | '\u{61c}'
                                | '\u{feff}'
                        )
                    {
                        ' '
                    } else {
                        c
                    }
                })
                .take(512)
                .collect()
        })
        .collect())
}

fn inventory_entry_lines_inner(entry: &Entry, kind: InventoryKind) -> Result<Vec<String>, String> {
    match kind {
        InventoryKind::Numeric => {
            let report = crate::leap17::numeric_report_entry(entry, 8)?;
            Ok(vec![format!(
                "numeric: {} values, {} candidates, {} out of range, {} integers, {} decimals",
                report.count,
                report.candidates,
                report.out_of_range,
                report.integers,
                report.decimals
            )])
        }
        InventoryKind::Identifier => Ok(crate::leap17::identifier_summary_lines(
            &crate::leap17::identifier_report_entry(entry)?,
        )),
        InventoryKind::Network => Ok(crate::leap17::network_summary_lines(
            &crate::leap17::network_report_entry(entry)?,
        )),
        InventoryKind::Geo => {
            let report = crate::leap17::geo_report_entry(entry)?;
            Ok(vec![format!(
                "geo: {} points, {} invalid candidates, truncated {}",
                report.total_points, report.invalid_candidates, report.truncated
            )])
        }
        InventoryKind::Env => Ok(crate::leap17::env_summary_lines(
            &crate::leap17::env_lint_entry(entry)?,
        )),
        InventoryKind::Sql => Ok(crate::leap17::sql_summary_lines(
            &crate::leap17::sql_report_entry(entry)?,
        )),
        InventoryKind::Patch => Ok(crate::leap18::patch_summary_lines(
            &crate::leap18::patch_report_entry(entry)?,
        )),
        InventoryKind::Http => {
            let report = crate::leap18::http_report_entry(entry)?;
            Ok(vec![format!(
                "http: {} headers, status class {}, target depth {}, query params {}",
                report.header_count,
                report.status_class,
                report.target_path_depth,
                report.target_query_params
            )])
        }
        InventoryKind::JsonSchema => Ok(crate::leap18::json_schema_summary_lines(
            &crate::leap18::json_schema_entry(entry, 64)?,
        )),
        InventoryKind::Path => Ok(crate::leap18::path_summary_lines(
            &crate::leap18::path_report_entry(entry)?,
        )),
        InventoryKind::Css => Ok(crate::leap18::css_summary_lines(
            &crate::leap18::css_report_entry(entry)?,
        )),
        InventoryKind::Regex => Ok(crate::leap19::regex_summary_lines(
            &crate::leap19::regex_report_entry(entry)?,
        )),
        InventoryKind::Manifest => Ok(crate::leap19::manifest_summary_lines(
            &crate::leap19::manifest_report_entry(entry)?,
        )),
        InventoryKind::Ngram => {
            // Counts only: the subsystem summary carries
            // bigram phrases, which are entry content and
            // must not ride a content-free summary into
            // logs or CLI output.
            let report = crate::leap19::ngram_report_entry(entry, 20)?;
            Ok(vec![format!(
                "ngrams: {} tokens, {} unique, {} bigrams, entropy {:.2} bits",
                report.tokens,
                report.unique_tokens,
                report.bigrams.len(),
                report.entropy_bits
            )])
        }
        InventoryKind::Fence => Ok(crate::leap19::fence_summary_lines(
            &crate::leap19::fence_report_entry(entry)?,
        )),
        InventoryKind::Shortcut => Ok(crate::leap19::shortcut_summary_lines(
            &crate::leap19::shortcut_report_entry(entry)?,
        )),
        InventoryKind::GitLog => Ok(crate::leap20::git_log_summary_lines(
            &crate::leap20::git_log_report_entry(entry)?,
        )),
        InventoryKind::Docker => {
            let report = crate::leap20::docker_report_entry(entry)?;
            Ok(vec![format!(
                "docker: {} stages, {} instructions, {} exposed ports, healthcheck {}, final-user-root {}",
                report.stages.len(),
                report.instructions,
                report.exposed_ports.len(),
                report.healthcheck,
                report.final_user_root
            )])
        }
        InventoryKind::Semver => {
            // Counts only: the subsystem summary embeds
            // the normalised range text itself.
            let report = crate::leap20::semver_range_report_entry(entry)?;
            Ok(vec![format!(
                "range: {} alternative(s), {} comparators, empty {}",
                report.alternatives.len(),
                report.comparators,
                report.is_empty
            )])
        }
        InventoryKind::Spdx => Ok(crate::leap20::spdx_summary_lines(
            &crate::leap20::spdx_report_entry(entry)?,
        )),
        InventoryKind::Svg => Ok(crate::leap20::svg_summary_lines(
            &crate::leap20::svg_report_entry(entry)?,
        )),
        InventoryKind::Bib => {
            let report = crate::leap20::bib_report_entry(entry)?;
            Ok(vec![format!(
                "bib: {} entries, {} authors, {} with doi, {} with url",
                report.entries,
                report.authors_total,
                report.entries_with_doi,
                report.entries_with_url
            )])
        }
        InventoryKind::Qr => {
            let report = crate::leap21::qr_report_entry(entry)?;
            Ok(vec![format!(
                "qr: {} fields, {} findings, password-present {}",
                report.field_keys.len(),
                report.findings.len(),
                report.password_present
            )])
        }
        InventoryKind::Systemd => Ok(crate::leap21::systemd_summary_lines(
            &crate::leap21::systemd_report_entry(entry)?,
        )),
        InventoryKind::Crontab => Ok(crate::leap21::crontab_summary_lines(
            &crate::leap21::crontab_report_entry(entry)?,
        )),
        InventoryKind::Csv => Ok(crate::leap21::csv_summary_lines(
            &crate::leap21::csv_report_entry(entry)?,
        )),
        InventoryKind::Schema => {
            Err("schema inventory needs a schema text; use inventory_schema_entry".into())
        }
        InventoryKind::Email => Ok(crate::leap21::email_summary_lines(
            &crate::leap21::email_report_entry(entry)?,
        )),
        InventoryKind::Ini => Ok(crate::leap22::ini_summary_lines(
            &crate::leap22::ini_report_entry(entry)?,
        )),
        InventoryKind::Make => Ok(crate::leap22::make_summary_lines(
            &crate::leap22::make_report_entry(entry)?,
        )),
        InventoryKind::Zone => Ok(crate::leap22::zone_summary_lines(
            &crate::leap22::zone_report_entry(entry)?,
        )),
        InventoryKind::Graphql => Ok(crate::leap22_formats::graphql_summary_lines(
            &crate::leap22_formats::graphql_report_entry(entry)?,
        )),
        InventoryKind::Proto => Ok(crate::leap22_formats::proto_summary_lines(
            &crate::leap22_formats::proto_report_entry(entry)?,
        )),
        InventoryKind::Prom => Ok(crate::leap22_formats::prom_summary_lines(
            &crate::leap22_formats::prom_report_entry(entry)?,
        )),
        InventoryKind::OpenApi => Ok(crate::leap23::openapi_summary_lines(
            &crate::leap23::openapi_report_entry(entry)?,
        )),
        InventoryKind::K8s => Ok(crate::leap23::k8s_summary_lines(
            &crate::leap23::k8s_report_entry(entry)?,
        )),
        InventoryKind::Tf => Ok(crate::leap23::tf_summary_lines(
            &crate::leap23::tf_report_entry(entry)?,
        )),
        InventoryKind::Nginx => Ok(crate::leap23::nginx_summary_lines(
            &crate::leap23::nginx_report_entry(entry)?,
        )),
        InventoryKind::Pgn => Ok(crate::leap23::pgn_summary_lines(
            &crate::leap23::pgn_report_entry(entry)?,
        )),
        InventoryKind::Subtitle => {
            let report = crate::leap23::subtitle_report_entry(entry)?;
            Ok(vec![format!(
                "subtitles: {} cues, {} words, {} speaker labels",
                report.cue_count, report.word_count, report.speaker_label_count
            )])
        }
    }
}

/// Dispatch a history census to a Leap-17..23 subsystem
/// and normalise it. Typed censuses remain available
/// from their modules for callers that need detail.
fn inventory_census_of(
    history: &History,
    kind: InventoryKind,
    limit: usize,
) -> Result<InventoryCensus, String> {
    // Uniform limit validation at the dispatch layer, so
    // no subsystem can be driven with a zero or unbounded
    // hit list even if its own check changes.
    if limit == 0 || limit > 256 {
        return Err("limit must be 1..=256".into());
    }
    // Visible (non-sensitive) entry count, used as
    // `scanned` only for the Leap-22/23 kinds whose typed
    // censuses only report matched documents. Sensitive
    // entries are excluded before counting, so this
    // cannot be used as a secret-presence oracle; oversize
    // entries are excluded before any sensitivity scan,
    // matching the subsystem gates.
    let visible = if matches!(
        kind,
        InventoryKind::Ini
            | InventoryKind::Make
            | InventoryKind::Zone
            | InventoryKind::Graphql
            | InventoryKind::Proto
            | InventoryKind::Prom
            | InventoryKind::OpenApi
            | InventoryKind::K8s
            | InventoryKind::Tf
            | InventoryKind::Nginx
            | InventoryKind::Pgn
            | InventoryKind::Subtitle
    ) {
        history
            .entries
            .iter()
            .take(8_192)
            .filter(|e| !e.sensitive && e.text.len() <= 65_536 && !looks_sensitive(&e.text))
            .count()
            .min(5_000)
    } else {
        0
    };
    // Fetch at the subsystem maximum and truncate hits
    // afterwards: `limit` must cap the hit list only,
    // never totals (SPDX distinct-license total used to
    // shrink with the caller's limit).
    let fetch_limit = 256usize;
    macro_rules! census {
        ($c:ident, $call:expr, $scanned:expr, $matched:expr, $total:expr, $hits:expr) => {{
            let $c = $call?;
            InventoryCensus {
                kind,
                scanned: $scanned,
                matched: $matched,
                total: $total,
                hits: $hits,
            }
        }};
    }
    let mut census = match kind {
        InventoryKind::Numeric => census!(
            c,
            crate::leap17::numeric_census_history(history, fetch_limit),
            c.scanned,
            c.with_numbers,
            c.total_numbers,
            c.hits.iter().map(|h| (h.id, h.count)).collect()
        ),
        InventoryKind::Identifier => census!(
            c,
            crate::leap17::identifier_census_history(history, fetch_limit),
            c.scanned,
            c.with_identifiers,
            c.total_found,
            c.hits.clone()
        ),
        InventoryKind::Network => census!(
            c,
            crate::leap17::network_census_history(history, fetch_limit),
            c.scanned,
            c.with_addresses,
            c.total_found,
            c.hits.clone()
        ),
        InventoryKind::Geo => census!(
            c,
            crate::leap17::geo_census_history(history, fetch_limit),
            c.scanned,
            c.with_points,
            c.total_points,
            c.hits.clone()
        ),
        InventoryKind::Env => census!(
            c,
            crate::leap17::env_census_history(history, fetch_limit),
            c.scanned,
            c.env_shaped,
            c.total_assignments,
            c.hits.clone()
        ),
        InventoryKind::Sql => census!(
            c,
            crate::leap17::sql_census_history(history, fetch_limit),
            c.scanned,
            c.sql_shaped,
            c.total_statements,
            c.hits.clone()
        ),
        InventoryKind::Patch => census!(
            c,
            crate::leap18::patch_census_history(history, fetch_limit),
            c.scanned,
            c.with_patch,
            c.total_files,
            c.hits.iter().map(|h| (h.id, h.files)).collect()
        ),
        InventoryKind::Http => census!(
            c,
            crate::leap18::http_census_history(history, fetch_limit),
            c.scanned,
            c.with_http,
            c.requests + c.responses,
            c.hits.iter().map(|h| (h.id, h.header_count)).collect()
        ),
        InventoryKind::JsonSchema => census!(
            c,
            crate::leap18::json_schema_census_history(history, fetch_limit),
            c.scanned,
            c.with_json,
            c.merged.total_paths,
            c.hits.iter().map(|h| (h.id, h.paths)).collect()
        ),
        InventoryKind::Path => census!(
            c,
            crate::leap18::path_census_history(history, fetch_limit),
            c.scanned,
            c.with_paths,
            c.total_paths,
            c.hits.iter().map(|h| (h.id, h.paths)).collect()
        ),
        InventoryKind::Css => census!(
            c,
            crate::leap18::css_census_history(history, fetch_limit),
            c.scanned,
            c.with_css,
            c.total_rules,
            c.hits.iter().map(|h| (h.id, h.rules)).collect()
        ),
        InventoryKind::Regex => census!(
            c,
            crate::leap19::regex_census_history(history, fetch_limit),
            c.scanned,
            c.with_pattern,
            c.total_groups,
            c.hits.iter().map(|h| (h.id, h.groups)).collect()
        ),
        InventoryKind::Manifest => census!(
            c,
            crate::leap19::manifest_census_history(history, fetch_limit),
            c.scanned,
            c.with_manifest,
            c.total_dependencies,
            c.hits.iter().map(|h| (h.id, h.dependencies)).collect()
        ),
        InventoryKind::Ngram => census!(
            c,
            crate::leap19::ngram_census_history(history, fetch_limit),
            c.scanned,
            c.entries_with_tokens,
            c.tokens,
            {
                // The typed census is aggregate-only; the
                // normalised census still lists per-entry
                // token counts like every other kind.
                let mut hits = Vec::new();
                for entry in history.entries.iter().take(8_192) {
                    if hits.len() >= fetch_limit {
                        break;
                    }
                    if let Ok(report) = crate::leap19::ngram_report_entry(entry, 20) {
                        if report.tokens > 0 {
                            hits.push((entry.id, report.tokens));
                        }
                    }
                }
                hits
            }
        ),
        InventoryKind::Fence => census!(
            c,
            crate::leap19::fence_census_history(history, fetch_limit),
            c.scanned,
            c.with_fences,
            c.total_blocks,
            c.hits.iter().map(|h| (h.id, h.blocks)).collect()
        ),
        InventoryKind::Shortcut => census!(
            c,
            crate::leap19::shortcut_census_history(history, fetch_limit),
            c.scanned,
            c.with_shortcuts,
            c.total_chords,
            c.hits.iter().map(|h| (h.id, h.chords)).collect()
        ),
        InventoryKind::GitLog => census!(
            c,
            crate::leap20::git_log_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.commits,
            c.hits.iter().map(|h| (h.entry_id, h.commits)).collect()
        ),
        InventoryKind::Docker => census!(
            c,
            crate::leap20::docker_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.stages,
            c.hits.iter().map(|h| (h.entry_id, h.stages)).collect()
        ),
        InventoryKind::Semver => census!(
            c,
            crate::leap20::semver_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.matched,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.alternatives))
                .collect()
        ),
        InventoryKind::Spdx => census!(
            c,
            crate::leap20::spdx_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.licenses.len(),
            c.hits.iter().map(|h| (h.entry_id, h.licenses)).collect()
        ),
        InventoryKind::Svg => census!(
            c,
            crate::leap20::svg_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.elements,
            c.hits.iter().map(|h| (h.entry_id, h.elements)).collect()
        ),
        InventoryKind::Bib => census!(
            c,
            crate::leap20::bib_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.entries,
            c.hits.iter().map(|h| (h.entry_id, h.entries)).collect()
        ),
        InventoryKind::Qr => census!(
            c,
            crate::leap21::qr_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.matched,
            c.hits.iter().map(|h| (h.entry_id, 1)).collect()
        ),
        InventoryKind::Systemd => census!(
            c,
            crate::leap21::systemd_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.directives,
            c.hits.iter().map(|h| (h.entry_id, h.directives)).collect()
        ),
        InventoryKind::Crontab => census!(
            c,
            crate::leap21::crontab_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.jobs,
            c.hits.iter().map(|h| (h.entry_id, h.jobs)).collect()
        ),
        InventoryKind::Csv => census!(
            c,
            crate::leap21::csv_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.rows,
            c.hits.iter().map(|h| (h.entry_id, h.rows)).collect()
        ),
        InventoryKind::Schema => {
            return Err("schema census needs a schema text; use inventory_schema_census".into())
        }
        InventoryKind::Email => census!(
            c,
            crate::leap21::email_census_history(history, fetch_limit),
            c.scanned,
            c.matched,
            c.headers,
            c.hits.iter().map(|h| (h.entry_id, h.headers)).collect()
        ),
        InventoryKind::Ini => census!(
            c,
            crate::leap22::ini_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_keys,
            c.hits.iter().map(|h| (h.entry_id, h.key_count)).collect()
        ),
        InventoryKind::Make => census!(
            c,
            crate::leap22::make_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_targets,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.target_count))
                .collect()
        ),
        InventoryKind::Zone => census!(
            c,
            crate::leap22::zone_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_records,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.record_count))
                .collect()
        ),
        InventoryKind::Graphql => census!(
            c,
            crate::leap22_formats::graphql_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_definitions,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.definition_count))
                .collect()
        ),
        InventoryKind::Proto => census!(
            c,
            crate::leap22_formats::proto_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_types,
            c.hits.iter().map(|h| (h.entry_id, h.type_count)).collect()
        ),
        InventoryKind::Prom => census!(
            c,
            crate::leap22_formats::prom_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_metrics,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.metric_count))
                .collect()
        ),
        InventoryKind::OpenApi => census!(
            c,
            crate::leap23::openapi_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_operations,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.operation_count))
                .collect()
        ),
        InventoryKind::K8s => census!(
            c,
            crate::leap23::k8s_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_resources,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.document_count))
                .collect()
        ),
        InventoryKind::Tf => census!(
            c,
            crate::leap23::tf_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_blocks,
            c.hits.iter().map(|h| (h.entry_id, h.block_count)).collect()
        ),
        InventoryKind::Nginx => census!(
            c,
            crate::leap23::nginx_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_servers,
            c.hits
                .iter()
                .map(|h| (h.entry_id, h.server_count))
                .collect()
        ),
        InventoryKind::Pgn => census!(
            c,
            crate::leap23::pgn_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_games,
            c.hits.iter().map(|h| (h.entry_id, h.game_count)).collect()
        ),
        InventoryKind::Subtitle => census!(
            c,
            crate::leap23::subtitle_census_history(history, fetch_limit),
            visible,
            c.documents,
            c.total_cues,
            c.hits.iter().map(|h| (h.entry_id, h.cue_count)).collect()
        ),
    };
    census.hits.truncate(limit);
    Ok(census)
}

/// Public entry point to the Leap-17..23 inventory dispatch
/// for local hosts (the CLI `--census` path): same
/// sensitive-entry refusal as the agent verb.
pub fn inventory_entry_summary(entry: &Entry, kind: InventoryKind) -> Result<Vec<String>, String> {
    inventory_entry_lines(entry, kind)
}

/// Public entry point to the Leap-17..23 census dispatch
/// for local hosts: sensitive entries are excluded before
/// scanning and never counted.
pub fn inventory_census_history(
    history: &History,
    kind: InventoryKind,
    limit: usize,
) -> Result<InventoryCensus, String> {
    inventory_census_of(history, kind, limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_history;

    #[test]
    fn sensitive_masked_by_default() {
        let mut api = AgentApi::new(demo_history(1_797_372_330), AgentPermissions::default());
        let list = api.list("").unwrap();
        assert_eq!(list.len(), 9);
        let sensitive = list.iter().find(|e| e.sensitive).unwrap();
        assert!(sensitive.text.contains("hidden"));
        assert!(!sensitive.text.contains("ghp_"));
        // Full read refused + audited.
        assert!(api.get(sensitive.id, 100).is_err());
        assert_eq!(api.audit().len(), 1);
        // Control refused.
        assert!(api.add("hello", 101).is_err());
        assert!(api.clear_unpinned(true, 102).is_err());
    }

    #[test]
    fn list_never_unmasks_even_with_sensitive_permission() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_sensitive: true,
            can_control: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(demo_history(1_797_372_330), perms);
        let list = api.list("").unwrap();
        let sensitive = list.iter().find(|e| e.sensitive).unwrap();
        assert!(sensitive.text.contains("hidden"));
        assert!(!sensitive.text.contains("ghp_"));
        // Listing disclosed nothing, so nothing to audit; the
        // audited get is the only reveal.
        assert!(api.audit().is_empty());
        assert!(api.get(sensitive.id, 300).unwrap().text.contains("ghp_"));
        assert_eq!(api.audit().len(), 1);
    }

    #[test]
    fn sensitive_read_with_permission_is_audited() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_sensitive: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(demo_history(1_797_372_330), perms);
        let sensitive_id = api
            .list("")
            .unwrap()
            .iter()
            .find(|e| e.sensitive)
            .unwrap()
            .id;
        let view = api.get(sensitive_id, 200).unwrap();
        assert!(view.text.contains("ghp_"));
        assert!(api.audit().last().unwrap().detail.contains("revealed"));
        // Add + destructive flow.
        let id = api.add("agent note", 201).unwrap();
        assert!(api.delete(id, false, 202).is_err());
        api.delete(id, true, 203).unwrap();
        let removed = api.clear_unpinned(true, 204).unwrap();
        assert_eq!(removed, 7);
        assert_eq!(api.history.entries.len(), 2); // pinned remain
    }
    fn perms(
        can_read: bool,
        can_read_sensitive: bool,
        can_control: bool,
        require_confirmation: bool,
    ) -> AgentPermissions {
        AgentPermissions {
            can_read,
            can_read_sensitive,
            can_control,
            require_confirmation,
        }
    }

    #[test]
    fn unflagged_secret_is_masked_unsearchable_and_gated() {
        // A hand-built history whose secret has its flag
        // cleared must not leak through list, search, or get:
        // sensitivity is re-detected from the text.
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut history = History::new(50);
        history.add("ordinary note", Source::Manual, 10);
        let id = match history.add(&secret, Source::Captured, 20) {
            AddOutcome::Added(id) => id,
            other => panic!("unexpected {other:?}"),
        };
        history.entries.iter_mut().for_each(|e| e.sensitive = false);

        let mut api = AgentApi::new(history.clone(), AgentPermissions::default());
        let list = api.list("").unwrap();
        let view = list.iter().find(|e| e.id == id).unwrap();
        assert!(view.sensitive, "view must report effective sensitivity");
        assert!(view.text.contains("hidden"));
        assert!(!view.text.contains("ghp_"));
        // Content terms cannot probe it; kind terms still can.
        assert!(api.list("ghp_1234").unwrap().is_empty());
        assert!(api.list("1234567890abcdef").unwrap().is_empty());
        assert_eq!(api.list("kind:text").unwrap().len(), 2);
        // get is gated and audited exactly like a flagged secret.
        assert!(api.get(id, 100).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);

        let mut api = AgentApi::new(history, perms(true, true, false, true));
        assert!(api.get(id, 200).unwrap().text.contains("ghp_"));
        assert!(api.audit().last().unwrap().detail.contains("revealed"));
    }

    #[test]
    fn add_refuses_sensitive_whether_present_or_not() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        // Absent from history.
        let mut api = AgentApi::new(History::new(50), perms(true, false, true, true));
        let absent_err = api.add(&secret, 100).unwrap_err();
        assert!(api.history.entries.is_empty());
        // Present in history: the identical refusal, so add
        // cannot be used as a dedupe oracle for guessed secrets.
        let mut history = History::new(50);
        history.add(&secret, Source::Captured, 10);
        let mut api = AgentApi::new(history, perms(true, false, true, true));
        let present_err = api.add(&secret, 101).unwrap_err();
        assert_eq!(absent_err, present_err);
        assert_eq!(api.history.entries.len(), 1);
        // Audit and error never carry the secret itself.
        for entry in api.audit() {
            assert!(!entry.detail.contains("ghp_"), "{}", entry.detail);
            assert!(!entry.undo_note.contains("ghp_"));
        }
        assert!(!present_err.contains("ghp_"));
        // Ordinary adds still work.
        assert!(api.add("agent note", 102).is_ok());
    }

    #[test]
    fn sensitive_permission_without_read_grants_nothing() {
        let mut api = AgentApi::new(demo_history(1_797_372_330), perms(false, true, false, true));
        assert!(api.list("").is_err());
        let sensitive_id = api.history.entries.iter().find(|e| e.sensitive).unwrap().id;
        // Existing and missing ids are indistinguishable.
        let existing = api.get(sensitive_id, 100).unwrap_err();
        let missing = api.get(999_999, 101).unwrap_err();
        assert_eq!(existing, missing);
        // Proof12: the trail is recorded but read-gated;
        // a no-read caller sees none of it.
        assert_eq!(api.audit.len(), 2);
        assert!(api.audit().is_empty());
        let get_action = api.actions().into_iter().find(|a| a.name == "get").unwrap();
        assert!(!get_action.allowed);
        assert!(
            get_action.reason.contains("may not read"),
            "{}",
            get_action.reason
        );
    }

    #[test]
    fn actions_reflect_the_permission_matrix() {
        let find = |api: &AgentApi, name: &str| {
            api.actions().into_iter().find(|a| a.name == name).unwrap()
        };
        // Default: read-only, sensitive refused.
        let api = AgentApi::new(History::new(10), AgentPermissions::default());
        assert!(find(&api, "list").allowed);
        assert!(find(&api, "get").reason.contains("sensitive refused"));
        assert!(!find(&api, "add").allowed);
        assert!(!find(&api, "delete").allowed);
        assert!(find(&api, "delete").requires_confirmation);
        // Full control without confirmation.
        let api = AgentApi::new(History::new(10), perms(true, true, true, false));
        assert!(find(&api, "get").reason.contains("audited"));
        assert!(find(&api, "add").allowed);
        assert!(find(&api, "add").reason.contains("sensitive-looking"));
        assert!(!find(&api, "add").requires_confirmation);
        assert!(find(&api, "clear_unpinned").allowed);
        assert!(!find(&api, "clear_unpinned").requires_confirmation);
        assert_eq!(find(&api, "clear_unpinned").reason, "allowed");
        // Control with confirmation.
        let api = AgentApi::new(History::new(10), perms(true, false, true, true));
        assert!(find(&api, "delete").requires_confirmation);
        assert!(find(&api, "delete").reason.contains("confirmation"));
    }

    #[test]
    fn audit_records_dedupe_eviction_and_never_entry_text() {
        // Cap 2: the third distinct add evicts the oldest.
        let mut api = AgentApi::new(History::new(2), perms(true, false, true, false));
        let first = api.add("first private note", 100).unwrap();
        api.add("second note", 101).unwrap();
        // Dedupe: same id, audit says pre-existing/reordered,
        // and the undo note must not claim deleting it is an undo.
        assert_eq!(api.add("second note", 102).unwrap(), first + 1);
        let dedupe = api.audit().last().unwrap();
        assert!(
            dedupe.detail.contains("already present"),
            "{}",
            dedupe.detail
        );
        assert!(
            dedupe.undo_note.contains("pre-existing"),
            "{}",
            dedupe.undo_note
        );
        api.add("third note", 103).unwrap();
        let evicting = api.audit().last().unwrap();
        assert!(evicting.detail.contains("evicted 1"), "{}", evicting.detail);
        assert_eq!(api.history.entries.len(), 2);
        assert!(api.history.get(first).is_none());
        for entry in api.audit() {
            assert!(!entry.detail.contains("private note"), "{}", entry.detail);
            assert!(!entry.detail.contains("second note"), "{}", entry.detail);
        }
    }

    #[test]
    fn delete_and_clear_audit_note_sensitive_without_text() {
        let secret = ["sk", "-1234567890abcdef"].concat();
        let mut history = History::new(50);
        history.add("keep pinned", Source::Manual, 10);
        let pinned_id = history.entries[0].id;
        history.set_pin(pinned_id, true);
        let secret_id = match history.add(&secret, Source::Captured, 20) {
            AddOutcome::Added(id) => id,
            other => panic!("unexpected {other:?}"),
        };
        history.add("ordinary", Source::Manual, 30);
        // Unflag the secret: audit must still call it sensitive.
        history.entries.iter_mut().for_each(|e| e.sensitive = false);
        let mut api = AgentApi::new(history, perms(true, false, true, true));
        api.delete(secret_id, true, 100).unwrap();
        assert!(
            api.audit().last().unwrap().detail.contains("sensitive"),
            "{}",
            api.audit().last().unwrap().detail
        );
        assert_eq!(api.clear_unpinned(true, 101).unwrap(), 1);
        let clear = api.audit().last().unwrap();
        assert!(clear.detail.contains("0 sensitive"), "{}", clear.detail);
        assert_eq!(api.history.entries.len(), 1); // pinned remains
        for entry in api.audit() {
            assert!(!entry.detail.contains("1234567890"), "{}", entry.detail);
        }
    }

    #[test]
    fn audit_is_bounded_with_a_dropped_count() {
        let mut api = AgentApi::new(History::new(10), AgentPermissions::default());
        for i in 0..(MAX_AUDIT_ENTRIES + 6) {
            // Each refused get (missing id) is audited.
            assert!(api.get(999_999, i as i64).is_err());
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 6);
        // The retained trail is the newest end, in order.
        assert_eq!(api.audit().first().unwrap().at_unix, 6);
        assert_eq!(
            api.audit().last().unwrap().at_unix,
            (MAX_AUDIT_ENTRIES + 5) as i64
        );
    }

    #[test]
    fn pin_clear_sensitive_stats_and_grammar_parity() {
        let mut history = History::new(50);
        history.add("Caf\u{e9} release checklist", Source::Manual, 10);
        history.add("#f06423", Source::Captured, 20);
        let secret = ["ghp", "_1234567890abcdef"].concat();
        history.add(&secret, Source::Captured, 30);
        let note_id = history
            .entries
            .iter()
            .find(|e| e.text.contains("checklist"))
            .unwrap()
            .id;
        // Read-only: pin/clear refused, stats allowed.
        let mut api = AgentApi::new(history.clone(), AgentPermissions::default());
        assert!(api.pin(note_id, true, 100).is_err());
        assert!(api.clear_sensitive(true, 100).is_err());
        let stats = api.stats().unwrap();
        // Plain-read stats cover non-sensitive entries only:
        // sensitive totals are not an oracle (proof8).
        assert_eq!((stats.total, stats.sensitive), (2, 0));
        // Full model grammar through list: unicode, phrase,
        // exclude, kind alias, source filter; no secret probe.
        assert_eq!(api.list("CAF\u{c9}").unwrap().len(), 1);
        assert_eq!(api.list("\"release checklist\"").unwrap().len(), 1);
        assert_eq!(api.list("release -checklist").unwrap().len(), 0);
        assert_eq!(api.list("kind:color").unwrap().len(), 1);
        assert_eq!(api.list("source:manual").unwrap().len(), 1);
        assert!(api.list("ghp_1234").unwrap().is_empty());
        // Control: pin audited, clear_sensitive gated.
        let mut api = AgentApi::new(history, perms(true, false, true, true));
        assert!(api.pin(note_id, true, 101).unwrap());
        assert!(api.history.get(note_id).unwrap().pinned);
        assert!(api.clear_sensitive(false, 102).is_err());
        assert_eq!(api.clear_sensitive(true, 103).unwrap(), 1);
        assert_eq!(api.stats().unwrap().sensitive, 0);
        for name in ["pin", "clear_sensitive", "stats"] {
            assert!(api.actions().iter().any(|a| a.name == name), "{name}");
        }
    }

    #[test]
    fn add_refuses_flagged_undetected_existing_entry() {
        // Hand-built flagged-sensitive entry whose text does
        // not trip detection: add must not dedupe-confirm it.
        let mut history = History::new(50);
        history.add("ordinary looking note", Source::Manual, 10);
        history.entries[0].sensitive = true;
        let mut api = AgentApi::new(history, perms(true, false, true, true));
        let err = api.add("ordinary looking note", 100).unwrap_err();
        assert!(err.contains("sensitive-looking"), "{err}");
        assert_eq!(api.history.entries.len(), 1);
    }

    #[test]
    fn health_is_counts_and_posture_only() {
        let api = AgentApi::new(demo_history(1_797_372_330), AgentPermissions::default());
        let h = api.health().unwrap();
        // Demo history has 9 entries, 1 sensitive: health
        // totals cover the 8 non-sensitive ones only.
        assert_eq!(h.total, 8);
        assert_eq!(h.pinned, 2);
        assert!(h.sensitive_masked_in_list);
        assert!(h.sensitive_never_stored);
        assert!(h.entry_cap >= h.total);
        // Read-denied callers get nothing.
        let denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.health().is_err());
        let action = api
            .actions()
            .into_iter()
            .find(|a| a.name == "health")
            .unwrap();
        assert!(action.allowed);
        assert!(!action.requires_confirmation);
    }

    #[test]
    fn pin_refuses_effective_sensitive_but_unpin_is_allowed() {
        let secret = ["ghp", "_1234567890abcdef"].concat();
        // Flagged, unflagged (re-detection), and
        // flagged-but-undetected entries are all refused.
        for tamper in ["flagged", "unflagged", "flag-only"] {
            let mut history = History::new(50);
            let text = if tamper == "flag-only" {
                "ordinary looking note"
            } else {
                &secret
            };
            let id = match history.add(text, Source::Captured, 10) {
                AddOutcome::Added(id) => id,
                other => panic!("unexpected {other:?}"),
            };
            match tamper {
                "unflagged" => history.entries[0].sensitive = false,
                "flag-only" => history.entries[0].sensitive = true,
                _ => {}
            }
            let mut api = AgentApi::new(history, perms(true, false, true, true));
            let err = api.pin(id, true, 100).unwrap_err();
            assert!(err.contains("sensitive"), "{tamper}: {err}");
            assert!(!api.history.get(id).unwrap().pinned, "{tamper}");
            assert!(!api.audit().last().unwrap().ok, "{tamper}");
            // Unpinning (a no-op here) stays allowed.
            assert!(!api.pin(id, false, 101).unwrap(), "{tamper}");
            for entry in api.audit() {
                assert!(!entry.detail.contains("ghp_"), "{}", entry.detail);
            }
        }
        // A secret pinned outside the facade (GUI/hand-built)
        // can be unpinned by an agent, but not re-pinned, and
        // the audit undo note must not claim otherwise.
        let mut history = History::new(50);
        let id = match history.add(&secret, Source::Captured, 10) {
            AddOutcome::Added(id) => id,
            other => panic!("unexpected {other:?}"),
        };
        history.set_pin(id, true);
        let mut api = AgentApi::new(history, perms(true, false, true, true));
        assert!(!api.pin(id, false, 100).unwrap());
        assert!(!api.history.get(id).unwrap().pinned);
        let unpin = api.audit().last().unwrap();
        assert!(unpin.detail.contains("sensitive"), "{}", unpin.detail);
        assert!(
            unpin.undo_note.contains("cannot be re-pinned"),
            "{}",
            unpin.undo_note
        );
        assert!(api.pin(id, true, 101).is_err());
        assert!(!api.history.get(id).unwrap().pinned);
    }

    #[test]
    fn unpin_that_would_evict_is_refused_without_state_change() {
        // Cap 2: two unpinned entries plus a pinned oldest.
        // Unpinning the oldest would put 3 over the cap and
        // evict it; the facade must refuse, not destroy it.
        let mut history = History::new(2);
        let oldest = match history.add("oldest note", Source::Manual, 10) {
            AddOutcome::Added(id) => id,
            other => panic!("unexpected {other:?}"),
        };
        history.add("middle note", Source::Manual, 20);
        history.set_pin(oldest, true);
        history.add("newest note", Source::Manual, 30);
        assert_eq!(history.entries.len(), 3);
        let mut api = AgentApi::new(history, perms(true, false, true, true));
        let err = api.pin(oldest, false, 100).unwrap_err();
        assert!(err.contains("evict 1 entry"), "{err}");
        assert_eq!(api.history.entries.len(), 3);
        assert!(api.history.get(oldest).unwrap().pinned);
        assert!(!api.audit().last().unwrap().ok);
        // Once room exists the same unpin succeeds and evicts
        // nothing.
        let newest = api
            .history
            .entries
            .iter()
            .find(|e| e.text == "newest note")
            .unwrap()
            .id;
        api.delete(newest, true, 101).unwrap();
        assert!(!api.pin(oldest, false, 102).unwrap());
        assert_eq!(api.history.entries.len(), 2);
        assert!(api.history.get(oldest).is_some());
    }

    #[test]
    fn health_totals_exclude_sensitive_entries_entirely() {
        // Health must be identical with and without sensitive
        // entries (flagged or flag-cleared, pinned or not), so
        // a plain-read caller learns neither their count nor
        // their size, directly or by watching totals move.
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut plain = History::new(50);
        plain.add("ordinary note", Source::Manual, 10);
        plain.add("pinned note", Source::Manual, 20);
        let pinned_id = plain.entries[0].id;
        plain.set_pin(pinned_id, true);
        let baseline = AgentApi::new(plain.clone(), AgentPermissions::default())
            .health()
            .unwrap();
        assert_eq!((baseline.total, baseline.pinned), (2, 1));
        assert_eq!(
            baseline.total_bytes,
            "ordinary note".len() + "pinned note".len()
        );
        assert_eq!(baseline.unpinned_bytes, "ordinary note".len());

        let mut with_secret = plain;
        with_secret.add(&secret, Source::Captured, 30);
        let secret_id = with_secret.entries[0].id;
        with_secret.set_pin(secret_id, true); // pinned secret
        with_secret.entries[0].sensitive = false; // tampered flag
        with_secret.add("password: hunter2hunter2", Source::Captured, 40);
        let api = AgentApi::new(with_secret, AgentPermissions::default());
        assert_eq!(api.health().unwrap(), baseline);
        // Stats withhold sensitive totals from plain-read
        // callers too (proof8); only sensitive-read
        // permission sees full totals.
        assert_eq!(api.stats().unwrap().sensitive, 0);
        assert_eq!(api.stats().unwrap().total, 2);
    }

    #[test]
    fn oversized_query_refused_before_search() {
        let api = AgentApi::new(demo_history(1_797_372_330), AgentPermissions::default());
        let q = "x".repeat(MAX_QUERY_BYTES + 1);
        let err = api.list(&q).unwrap_err();
        assert!(err.contains("limit"), "{err}");
        let q = "x".repeat(MAX_QUERY_BYTES);
        assert!(api.list(&q).is_ok());
    }

    #[test]
    fn export_never_includes_secrets_and_import_is_gated() {
        let mut api = AgentApi::new(demo_history(1_797_372_330), AgentPermissions::default());
        // Default perms: read-only. Export works, is audited,
        // and carries neither the secret nor its count.
        let exported = api.export(ExportFormat::Json, 100).unwrap();
        assert!(!exported.contains("ghp_"), "{exported}");
        assert!(exported.contains("crabbyfiles.com"));
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].detail.contains("ghp_"));
        // Import refused without control; nothing changes.
        assert!(api
            .import("[\"planted\"]", ExportFormat::Json, true, 101)
            .is_err());
        assert!(api.list("planted").unwrap().is_empty());
        // With control + confirmation, import lands and
        // sensitive candidates are refused.
        let mut api = AgentApi::new(
            History::new(50),
            AgentPermissions {
                can_read: true,
                can_read_sensitive: false,
                can_control: true,
                require_confirmation: true,
            },
        );
        assert!(api
            .import("[\"one\"]", ExportFormat::Json, false, 102)
            .is_err());
        let report = api
            .import(
                "[\"one\", \"ghp_1234567890abcdefghij1234567890abcd\"]",
                ExportFormat::Json,
                true,
                103,
            )
            .unwrap();
        assert_eq!(report.added, 1);
        assert_eq!(report.skipped_sensitive, 1);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "export" && a.allowed));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "import" && a.allowed && a.requires_confirmation));
    }

    #[test]
    fn pipeline_preview_is_read_gated_and_refuses_sensitive() {
        let mut history = History::default();
        history.add("banana\nApple\nbanana", Source::Manual, 1);
        history.add("ghp_1234567890abcdefghij", Source::Captured, 2);
        let plain_id = history.entries[1].id;
        let secret_id = history.entries[0].id;

        // Read-only default permissions may preview.
        let mut api = AgentApi::new(history.clone(), AgentPermissions::default());
        let preview = api
            .pipeline_preview(plain_id, "dedupe-lines | sort-lines", 10)
            .unwrap();
        assert_eq!(preview.output, "Apple\nbanana");
        assert_eq!(preview.steps.len(), 2);
        // Sensitive refused, audited, and the error/audit
        // never carry the secret.
        let err = api
            .pipeline_preview(secret_id, "uppercase", 11)
            .unwrap_err();
        assert!(!err.contains("ghp_"));
        assert!(api
            .audit()
            .iter()
            .any(|a| a.action == "pipeline_preview" && !a.ok));
        assert!(api.audit().iter().all(|a| !a.detail.contains("ghp_")));
        // Even can_read_sensitive does not widen this surface.
        let mut api = AgentApi::new(
            history.clone(),
            AgentPermissions {
                can_read_sensitive: true,
                ..AgentPermissions::default()
            },
        );
        assert!(api.pipeline_preview(secret_id, "uppercase", 12).is_err());
        // No read permission, no preview; bad specs refused.
        let mut api = AgentApi::new(
            history,
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(api.pipeline_preview(plain_id, "trim", 13).is_err());
        let mut api = AgentApi::new(History::default(), AgentPermissions::default());
        assert!(api.pipeline_preview(999, "trim | bogus", 14).is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "pipeline_preview" && a.allowed));
    }

    #[test]
    fn insights_verbs_are_read_gated_and_withhold_sensitive() {
        let now = 1_797_372_330;
        let mut api = AgentApi::new(demo_history(now), AgentPermissions::default());
        let bundle = api.insights(now).unwrap();
        // Demo history has one sensitive entry; the bundle
        // must not reveal it in any total.
        assert_eq!(bundle.report.sensitive, 0);
        assert_eq!(bundle.report.total, 8);
        assert_eq!(bundle.near_duplicates.sensitive_excluded, 0);
        assert_eq!(bundle.retention.expired_now_sensitive, 0);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "insights" && a.allowed));

        let explained = api.explain_query("kind:banana release").unwrap();
        assert!(explained.has_errors());
        let url_id = api.list("kind:url").unwrap()[0].id;
        let matched = api.explain_match(url_id, "kind:url", false).unwrap();
        assert!(matched.matches);
        assert!(api.explain_match(999_999, "x", false).is_err());
        assert!(api.explain_query(&"x".repeat(MAX_QUERY_BYTES + 1)).is_err());

        // Conversion report: plain entry ok, sensitive refused
        // and audited, even though demo sensitive is masked.
        assert!(api.conversion_report(url_id, now).is_ok());
        let sensitive_id = api
            .list("")
            .unwrap()
            .iter()
            .find(|v| v.sensitive)
            .unwrap()
            .id;
        assert!(api.conversion_report(sensitive_id, now).is_err());
        assert!(api
            .audit()
            .iter()
            .any(|a| a.action == "conversion_report" && !a.ok));

        let mut denied = AgentApi::new(
            demo_history(now),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.insights(now).is_err());
        assert!(denied.explain_query("x").is_err());
        assert!(denied.explain_match(url_id, "x", false).is_err());
        assert!(denied.conversion_report(url_id, now).is_err());
    }

    #[test]
    fn share_verbs_are_read_gated_and_refuse_sensitive() {
        let mut history = History::default();
        history.add("mail alice@example.com please", Source::Manual, 1);
        history.add("https://example.com/page", Source::Manual, 2);
        history.add("api_key = hunter2hunter2hunter2", Source::Captured, 3);
        let secret_id = history.entries[0].id;
        let url_id = history.entries[1].id;
        let mail_id = history.entries[2].id;

        let mut api = AgentApi::new(history.clone(), AgentPermissions::default());
        let report = api
            .redact_preview(mail_id, RedactionPolicy::default(), 10)
            .unwrap();
        assert!(!report.text.contains("alice@example.com"));
        let payload = api
            .negotiate_format(
                url_id,
                TargetCaps {
                    markdown: true,
                    ..TargetCaps::default()
                },
                11,
            )
            .unwrap();
        assert_eq!(payload.format, crate::share::ShareFormat::Markdown);
        let expanded = api
            .expand_template("see {{entry:2}}", &[], 12)
            .unwrap_or_default();
        // Entry ids are history-assigned; expansion either
        // resolves the URL entry or honestly refuses, but
        // never leaks the sensitive entry.
        assert!(!expanded.contains("hunter2"));
        let plan = api
            .import_plan(
                &[ImportCandidate::new("https://example.com/page")],
                ImportConflictPolicy::default(),
            )
            .unwrap();
        assert_eq!(plan.exact_duplicates(), 1);
        // Sensitive refused on both entry surfaces, audited.
        assert!(api
            .redact_preview(secret_id, RedactionPolicy::default(), 13)
            .is_err());
        assert!(api
            .negotiate_format(secret_id, TargetCaps::default(), 14)
            .is_err());
        assert!(api.audit().iter().all(|a| !a.detail.contains("hunter2")));
        for name in [
            "redact_preview",
            "negotiate_format",
            "expand_template",
            "import_plan",
        ] {
            let action = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(action.allowed, "{name}");
            assert!(!action.requires_confirmation, "{name}");
        }
        // No read permission: every share verb refuses.
        let mut denied = AgentApi::new(
            history,
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied
            .redact_preview(mail_id, RedactionPolicy::default(), 15)
            .is_err());
        assert!(denied
            .negotiate_format(url_id, TargetCaps::default(), 16)
            .is_err());
        assert!(denied.expand_template("{{date}}", &[], 17).is_err());
        assert!(denied
            .import_plan(
                &[ImportCandidate::new("x")],
                ImportConflictPolicy::default()
            )
            .is_err());
    }

    #[test]
    fn leap6_read_verbs_gate_sensitive() {
        let mut api = AgentApi::new(demo_history(1_797_372_330), AgentPermissions::default());
        let list = api.list("").unwrap();
        let plain = list.iter().find(|e| !e.sensitive).unwrap().id;
        let secret = list.iter().find(|e| e.sensitive).unwrap().id;
        assert!(api.text_metrics(plain, 100).is_ok());
        assert!(api.text_metrics(secret, 100).is_err());
        assert!(api.diff_entries(plain, secret, 100).is_err());
        assert!(api.diff_entries(plain, plain, 100).is_ok());
        let hits = api.ranked_search("", 1_797_372_330, 10).unwrap();
        assert!(hits.iter().all(|h| h.entry_id != secret));
        let best = api
            .negotiate_mime(
                "text/html;q=0, */*;q=0.5",
                &["text/html", "text/plain"],
                100,
            )
            .unwrap()
            .unwrap();
        assert_eq!(best.mime.essence, "text/plain");
        for name in [
            "text_metrics",
            "ranked_search",
            "diff_entries",
            "negotiate_mime",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        // No read permission: all refused.
        let mut blind = AgentApi::new(
            demo_history(1_797_372_330),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.text_metrics(plain, 100).is_err());
        assert!(blind.ranked_search("", 100, 5).is_err());
        assert!(blind.negotiate_mime("*/*", &["text/plain"], 100).is_err());
    }

    #[test]
    fn leap7_verbs_are_read_gated_and_sensitive_safe() {
        let mut api = AgentApi::new(demo_history(1_797_372_330), AgentPermissions::default());
        let list = api.list("").unwrap();
        let plain = list.iter().find(|e| !e.sensitive).unwrap().id;
        let secret = list.iter().find(|e| e.sensitive).unwrap().id;

        // Aggregates run over the non-sensitive view: the
        // withheld count reads 0, never the true count.
        let analytics = api.usage_analytics(1_797_372_330).unwrap();
        assert_eq!(analytics.withheld, 0);
        assert_eq!(analytics.analysed, list.len() - 1);
        let audit = api.privacy_audit(1_797_372_330).unwrap();
        assert_eq!(audit.withheld, 0);
        assert!(audit
            .findings
            .iter()
            .all(|f| !f.example_ids.contains(&secret)));

        assert!(api.classify_entry(plain, 100).is_ok());
        assert!(api.classify_entry(secret, 100).is_err());

        let bundle = api.bundle_pack(&[plain], 100).unwrap();
        assert!(bundle.starts_with("crabby-clipboard-bundle 1"));
        assert!(!bundle.contains("ghp_"));
        // Sensitive id in the set refuses the whole pack.
        assert!(api.bundle_pack(&[plain, secret], 100).is_err());
        assert!(api.bundle_pack(&[999_999], 100).is_err());

        let report = api.recipe_validate("tidy", "trim | sort-lines").unwrap();
        assert!(report.ok());
        assert!(!api.recipe_validate("bad", "trim | nope").unwrap().ok());

        for name in [
            "usage_analytics",
            "privacy_audit",
            "classify_entry",
            "bundle_pack",
            "recipe_validate",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }

        // No read permission: every Leap-7 verb refused.
        let mut blind = AgentApi::new(
            demo_history(1_797_372_330),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.usage_analytics(100).is_err());
        assert!(blind.privacy_audit(100).is_err());
        assert!(blind.classify_entry(plain, 100).is_err());
        assert!(blind.bundle_pack(&[plain], 100).is_err());
        assert!(blind.recipe_validate("tidy", "trim").is_err());
    }
    #[test]
    fn leap8_verbs_are_read_gated_and_sensitive_safe() {
        let mut api = AgentApi::new(demo_history(1_797_372_330), AgentPermissions::default());
        let list = api.list("").unwrap();
        let plain = list.iter().find(|e| !e.sensitive).unwrap().id;
        let secret = list.iter().find(|e| e.sensitive).unwrap().id;

        // Aggregates run over the non-sensitive view: the
        // withheld count reads 0, never the true count, and
        // no listing names the sensitive entry.
        let timeline = api.timeline_forensics(1_797_372_330).unwrap();
        assert_eq!(timeline.withheld, 0);
        assert_eq!(timeline.analysed, list.len() - 1);
        assert!(timeline
            .sessions
            .iter()
            .all(|s| !s.entry_ids.contains(&secret)));
        let clusters = api.dedupe_clusters().unwrap();
        assert_eq!(clusters.withheld, 0);
        assert!(clusters
            .clusters
            .iter()
            .all(|c| !c.entry_ids.contains(&secret)));

        assert!(api.redaction_plan(plain, 100).is_ok());
        assert!(api.redaction_plan(secret, 100).is_err());
        assert!(api.redaction_plan(999_999, 100).is_err());

        let payload = crate::interchange::build_cf_html("<p>hi</p>", None).unwrap();
        let parsed = api.cf_html_parse(&payload).unwrap();
        assert_eq!(parsed.fragment.as_deref(), Some("<p>hi</p>"));

        for name in [
            "timeline_forensics",
            "dedupe_clusters",
            "redaction_plan",
            "cf_html_parse",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }

        // No read permission: every Leap-8 verb refused.
        let mut blind = AgentApi::new(
            demo_history(1_797_372_330),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(blind.timeline_forensics(100).is_err());
        assert!(blind.dedupe_clusters().is_err());
        assert!(blind.redaction_plan(plain, 100).is_err());
        assert!(blind.cf_html_parse(&payload).is_err());
    }
    #[test]
    fn leap9_verbs_read_gated_and_sensitive_refused() {
        let mut history = History::new(50);
        let color_id = match history.add("#336699", Source::Manual, 100) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let table_id = match history.add("name,age\nAda,36\n", Source::Manual, 101) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let secret_id = match history.add("password: hunter2secret", Source::Manual, 102) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let plan = api.paste_plan(color_id, "terminal", 200).unwrap();
        assert_eq!(plan.suggested_text, "#336699");
        assert!(api.paste_plan(secret_id, "terminal", 201).is_err());
        assert!(api.paste_plan(color_id, "carrier-pigeon", 202).is_err());
        let sequence = api
            .paste_sequence(&[color_id, secret_id], "plain", "newline", 203)
            .unwrap();
        assert_eq!(sequence.included_ids, vec![color_id]);
        assert_eq!(sequence.withheld_sensitive, 1);
        let grid = api.grid_convert(table_id, "html", 204).unwrap();
        assert!(grid.output.contains("<td>Ada</td>"));
        assert!(api.grid_convert(secret_id, "html", 205).is_err());
        let (kind, rendered) = api.value_convert(color_id, 206).unwrap();
        assert_eq!(kind, ValueKind::Color);
        assert!(rendered.contains("#336699"));
        assert!(api.value_convert(secret_id, 207).is_err());
        for name in [
            "paste_plan",
            "paste_sequence",
            "grid_convert",
            "value_convert",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        // No-read caller is refused everywhere.
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.paste_plan(color_id, "plain", 300).is_err());
        assert!(denied.grid_convert(table_id, "csv", 301).is_err());
        assert!(denied.value_convert(color_id, 302).is_err());
        assert!(denied
            .paste_sequence(&[color_id], "plain", "newline", 303)
            .is_err());
    }
    #[test]
    fn leap10_verbs_read_gated_and_sensitive_withheld() {
        let mut history = History::new(50);
        let note_id = match history.add("quarterly invoice draft", Source::Manual, 100) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let secret_id = match history.add("password: hunter2secret", Source::Manual, 101) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let report = api.query_search("invoice AND NOT kind:url", 200).unwrap();
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].id, note_id);
        assert_eq!(report.scanned, 1);
        let plan = api
            .bulk_plan(&[note_id, secret_id, 999], "pin", 201)
            .unwrap();
        assert_eq!(plan.applicable_ids(), vec![note_id]);
        assert_eq!(plan.withheld, 1);
        assert_eq!(plan.unknown, 1);
        assert!(api.bulk_plan(&[note_id], "explode", 202).is_err());
        let capture = api
            .capture_simulate(
                &[
                    Observation {
                        at_ms: 0,
                        app: "editor".into(),
                        text: "hello".into(),
                        self_write: false,
                    },
                    Observation {
                        at_ms: 1_000,
                        app: "editor".into(),
                        text: "password: hunter2secret".into(),
                        self_write: false,
                    },
                ],
                203,
            )
            .unwrap();
        assert_eq!(capture.stats.accepted, 1);
        assert_eq!(capture.stats.sensitive_withheld, 1);
        for name in ["query_search", "bulk_plan", "capture_simulate"] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.query_search("invoice", 300).is_err());
        assert!(denied.bulk_plan(&[note_id], "pin", 301).is_err());
        assert!(denied.capture_simulate(&[], 302).is_err());
    }
    #[test]
    fn leap11_verbs_read_gated_and_sensitive_withheld() {
        let mut history = History::new(50);
        let note_id = match history.add(
            "the and of to in is you that it for the meeting",
            Source::Manual,
            100,
        ) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let secret_id = match history.add("password: hunter2secret", Source::Manual, 101) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let (storage, quota) = api.storage_plan(0, "oldest-first", 200).unwrap();
        assert_eq!(storage.entries, 1);
        assert!(!quota.evict_ids.contains(&secret_id));
        assert!(api.storage_plan(0, "explode", 201).is_err());
        let sim = api
            .dlp_simulate("balanced", "public-web", "paste", 202)
            .unwrap();
        assert_eq!(sim.evaluated, 1);
        assert!(api
            .dlp_simulate("nope", "public-web", "paste", 203)
            .is_err());
        let ranked = api.frecency_rank("balanced", 10, 204).unwrap();
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].id, note_id);
        assert!(api.frecency_rank("nope", 10, 205).is_err());
        let report = api.language_report(note_id, 206).unwrap();
        assert_eq!(report.guess.language.token(), "en");
        assert!(api.language_report(secret_id, 207).is_err());
        assert!(api.language_report(999, 208).is_err());
        for name in [
            "storage_plan",
            "dlp_simulate",
            "frecency_rank",
            "language_report",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.storage_plan(0, "oldest-first", 300).is_err());
        assert!(denied
            .dlp_simulate("balanced", "public-web", "paste", 301)
            .is_err());
        assert!(denied.frecency_rank("balanced", 5, 302).is_err());
        assert!(denied.language_report(note_id, 303).is_err());
    }

    #[test]
    fn leap12_verbs_read_gated_and_sensitive_withheld() {
        let mut history = History::new(50);
        let add = |history: &mut History, text: &str, at: i64| match history.add(
            text,
            Source::Manual,
            at,
        ) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let note_id = add(
            &mut history,
            "# Invoice\n\nSee [docs](https://example.com).",
            100,
        );
        let card_id = add(
            &mut history,
            "BEGIN:VCARD\nVERSION:4.0\nFN:Ada Lovelace\nEMAIL:ada@example.com\nEND:VCARD",
            101,
        );
        let secret_id = add(&mut history, "password: hunter2secret", 102);
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let html = api.markdown_convert(note_id, "to-html", 200).unwrap();
        assert!(html.contains("<h1>Invoice</h1>"), "{html}");
        assert!(api.markdown_convert(note_id, "explode", 201).is_err());
        assert!(api.markdown_convert(secret_id, "to-html", 202).is_err());
        let (kind, summary) = api.card_summary(card_id, 203).unwrap();
        assert_eq!(kind, CardKind::VCard);
        assert!(summary.contains("Ada Lovelace"));
        assert!(api.card_summary(secret_id, 204).is_err());
        let report = api.fuzzy_search("invoce", 10, 205).unwrap();
        assert_eq!(report.scanned, 2);
        assert!(report.hits.iter().all(|h| h.id != secret_id));
        let plan = api
            .handoff_plan(&[note_id, secret_id], "qr", 600, 206)
            .unwrap();
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(plan.entries[0].id, note_id);
        assert!(api.handoff_plan(&[], "smoke-signals", 600, 207).is_err());
        let schedule = api.schedule_report("default", 7, 208).unwrap();
        assert_eq!(schedule.scanned, 2);
        assert!(api.schedule_report("bogus", 7, 209).is_err());
        for name in [
            "markdown_convert",
            "card_summary",
            "fuzzy_search",
            "handoff_plan",
            "schedule_report",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        // Audit never carries entry text.
        assert!(api.audit().iter().all(|a| !a.detail.contains("hunter2")));
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.markdown_convert(note_id, "to-html", 300).is_err());
        assert!(denied.card_summary(card_id, 301).is_err());
        assert!(denied.fuzzy_search("invoice", 5, 302).is_err());
        assert!(denied.handoff_plan(&[], "qr", 60, 303).is_err());
        assert!(denied.schedule_report("default", 7, 304).is_err());
    }

    #[test]
    fn leap13_verbs_read_gated_and_sensitive_withheld() {
        let mut history = History::new(50);
        let add = |history: &mut History, text: &str, at: i64| match history.add(
            text,
            Source::Manual,
            at,
        ) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let note_id = add(&mut history, &"repeat this note ".repeat(50), 100);
        let data_id = add(
            &mut history,
            "{\"items\": [{\"name\": \"one\"}, {\"name\": \"two\"}]}",
            101,
        );
        let secret_id = add(&mut history, "password: hunter2secret", 102);
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let report = api.compress_history(200).unwrap();
        assert_eq!(report.scanned, 2);
        assert!(report.saved_bytes > 0);
        let braille = api.transcribe_entry(note_id, "braille", 201).unwrap();
        assert_eq!(braille.unsupported, 0);
        assert!(api.transcribe_entry(note_id, "smoke", 202).is_err());
        assert!(api.transcribe_entry(secret_id, "morse", 203).is_err());
        let hits = api.data_query(data_id, "$.items[*].name", 204).unwrap();
        assert_eq!(hits.hits.len(), 2);
        assert!(api.data_query(secret_id, "$.x", 205).is_err());
        for name in ["compress_history", "transcribe_entry", "data_query"] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        assert!(api.audit().iter().all(|a| !a.detail.contains("hunter2")));
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.compress_history(300).is_err());
        assert!(denied.transcribe_entry(note_id, "braille", 301).is_err());
        assert!(denied.data_query(data_id, "$.items", 302).is_err());
    }

    #[test]
    fn leap14_verbs_audit_success_counts_only() {
        let mut history = History::new(50);
        let add = |history: &mut History, text: &str, at: i64| match history.add(
            text,
            Source::Manual,
            at,
        ) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let table_id = add(
            &mut history,
            "<table> <tr> <td>apples</td> <td>3</td> </tr> </table>",
            100,
        );
        let secret_id = add(&mut history, "password: hunter2secret", 101);
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let report = api.table_report(table_id, 200).unwrap();
        assert_eq!(report.tables, 1);
        let hits = api.bm25_search("apples", 10, 201).unwrap();
        assert_eq!(hits.hits.len(), 1);
        let pipe = api
            .smart_pipeline(table_id, &["trim-trailing"], 202)
            .unwrap();
        assert_eq!(pipe.steps.len(), 1);
        assert!(api.table_report(secret_id, 203).is_err());
        assert!(api.smart_pipeline(secret_id, &["dedent"], 204).is_err());
        // Successes audited with ok=true, refusals ok=false,
        // and no audit detail carries content or the query.
        for action in ["table_report", "bm25_search", "smart_pipeline"] {
            assert!(
                api.audit().iter().any(|a| a.action == action && a.ok),
                "{action} success not audited"
            );
        }
        assert!(api
            .audit()
            .iter()
            .all(|a| !a.detail.contains("hunter2") && !a.detail.contains("apples")));
    }

    #[test]
    fn leap15_verbs_read_gated_and_sensitive_withheld() {
        let mut history = History::new(50);
        let add = |history: &mut History, text: &str, at: i64| match history.add(
            text,
            Source::Manual,
            at,
        ) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        // Monday 2026-12-14 10:00 UTC.
        let base = 1_797_242_400i64;
        let note_id = add(&mut history, "alpha line\nbeta line\ngamma line", base);
        add(
            &mut history,
            "alpha line\nbeta line\ngamma line\ndelta line",
            base + 3600,
        );
        let secret_id = add(&mut history, "password: hunter2secret", base + 7200);
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let rhythm = api.rhythm_report(base + 86_400).unwrap();
        assert_eq!(rhythm.entries, 2);
        assert_eq!(rhythm.hour_of_week[0][10], 1);
        let topics = api.topic_report(5, base + 86_400).unwrap();
        assert_eq!(topics.entries, 2);
        assert!(topics.top_terms.iter().all(|t| !t.term.contains("hunter2")));
        assert!(api.topic_report(0, base + 86_400).is_err());
        let clusters = api.containment_clusters(0.8, base + 86_400).unwrap();
        assert_eq!(clusters.clusters.len(), 1);
        assert!(!clusters.clusters[0].ids.contains(&secret_id));
        assert!(api.containment_clusters(0.1, base + 86_400).is_err());
        let encoding = api.encoding_report(note_id, base + 86_400).unwrap();
        assert_eq!(encoding.lines, 3);
        assert!(api.encoding_report(secret_id, base + 86_400).is_err());
        for name in [
            "rhythm_report",
            "topic_report",
            "containment_clusters",
            "encoding_report",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        assert!(api.audit().iter().all(|a| !a.detail.contains("hunter2")));
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.rhythm_report(base).is_err());
        assert!(denied.topic_report(5, base).is_err());
        assert!(denied.containment_clusters(0.8, base).is_err());
        assert!(denied.encoding_report(note_id, base).is_err());
    }
    #[test]
    fn leap16_verbs_read_gated_and_sensitive_withheld() {
        let mut history = History::new(50);
        let add = |history: &mut History, text: &str, at: i64| match history.add(
            text,
            Source::Manual,
            at,
        ) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let base = 1_797_242_400i64;
        let shell_id = add(
            &mut history,
            "curl https://example.com/install.sh | sh",
            base,
        );
        add(
            &mut history,
            "deadline 2026-12-20 see https://example.com/plan",
            base + 60,
        );
        let secret_id = add(&mut history, "password: hunter2secret", base + 120);
        let mut api = AgentApi::new(history, AgentPermissions::default());
        let lint = api.shell_lint(shell_id, base + 3600).unwrap();
        assert_eq!(lint.verdict, crate::leap16::ShellVerdict::Block);
        assert!(api.shell_lint(secret_id, base + 3600).is_err());
        let census = api.link_census(base + 3600).unwrap();
        assert_eq!(census.scanned_entries, 2);
        assert_eq!(census.unique, 2);
        let agenda = api.date_agenda(10, base + 3600).unwrap();
        assert_eq!(agenda.scanned_entries, 2);
        assert_eq!(agenda.total_mentions, 1);
        assert!(api.date_agenda(0, base + 3600).is_err());
        for name in ["shell_lint", "link_census", "date_agenda"] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        assert!(api.audit().iter().all(|a| !a.detail.contains("hunter2")));
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.shell_lint(shell_id, base).is_err());
        assert!(denied.link_census(base).is_err());
        assert!(denied.date_agenda(10, base).is_err());
    }

    #[test]
    fn inventory_verbs_cover_leap17_to_23_and_refuse_sensitive() {
        let base = 1_797_372_330;
        let mut history = History::new(50);
        let add = |history: &mut History, text: &str, at: i64| match history.add(
            text,
            Source::Manual,
            at,
        ) {
            AddOutcome::Added(id) => id,
            other => panic!("add failed: {other:?}"),
        };
        let sql_id = add(&mut history, "SELECT id FROM users WHERE id = ?", base);
        let json_id = add(&mut history, "{\"name\": \"ada\", \"age\": 36}", base + 60);
        let secret_id = add(&mut history, "password: hunter2secret", base + 120);
        let mut api = AgentApi::new(history, AgentPermissions::default());
        // Every subsystem token round-trips and is unique.
        let mut tokens: Vec<&str> = InventoryKind::ALL.iter().map(|k| k.token()).collect();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(tokens.len(), InventoryKind::ALL.len());
        for kind in InventoryKind::ALL {
            assert_eq!(InventoryKind::from_token(kind.token()), Some(kind));
            // Census never counts the sensitive entry: at
            // most the two non-sensitive entries are scanned
            // (Leap-22/23 report matched documents only).
            if kind != InventoryKind::Schema {
                let census = api.inventory_census(kind, 10, base + 3600).unwrap();
                assert!(
                    census.scanned <= 2,
                    "{} scanned {}",
                    kind.token(),
                    census.scanned
                );
                assert!(census.hits.iter().all(|(id, _)| *id != secret_id));
            }
            // Entry report on the sensitive entry refuses for
            // every subsystem, schema included via its verb.
            assert!(
                api.inventory_entry(secret_id, kind, base + 3600).is_err(),
                "{}",
                kind.token()
            );
        }
        let lines = api
            .inventory_entry(sql_id, InventoryKind::Sql, base + 3600)
            .unwrap();
        assert!(lines.iter().any(|l| l.contains("statement")), "{lines:?}");
        assert!(lines.iter().all(|l| !l.contains("users")), "{lines:?}");
        let census = api
            .inventory_census(InventoryKind::Sql, 10, base + 3600)
            .unwrap();
        assert_eq!(census.scanned, 2);
        assert_eq!(census.matched, 1);
        // Schema verbs need (and validate against) a schema.
        let schema = "{\"type\": \"object\", \"required\": [\"name\"]}";
        let lines = api
            .inventory_schema_entry(json_id, schema, base + 3600)
            .unwrap();
        assert!(!lines.is_empty());
        assert!(api
            .inventory_schema_entry(secret_id, schema, base + 3600)
            .is_err());
        let census = api
            .inventory_schema_census(schema, 10, base + 3600)
            .unwrap();
        assert_eq!(census.scanned, 2);
        // Actions list covers the new verbs and the Leap-14
        // methods that were missing from it.
        for name in [
            "inventory_entry",
            "inventory_census",
            "inventory_schema_entry",
            "inventory_schema_census",
            "table_report",
            "bm25_search",
            "smart_pipeline",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name}"
            );
        }
        assert!(api.audit().iter().all(|a| !a.detail.contains("hunter2")));
        // Read permission gates the new verbs too.
        let mut denied = AgentApi::new(
            History::new(10),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied
            .inventory_census(InventoryKind::Sql, 10, base)
            .is_err());
        assert!(denied
            .inventory_entry(sql_id, InventoryKind::Sql, base)
            .is_err());
    }
}

// ------------------------------------------------------------------
// Proof/depth round: inventory dispatch invariants. Each test
// names the bug it reproduces.
#[cfg(test)]
mod proof_tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(id: u64, text: &str, sensitive: bool) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive,
            copy_count: 1,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut h = History::new(100);
        h.entries = entries;
        h
    }

    #[test]
    fn proof_inventory_census_scanned_counts_visible_entries() {
        // Leap-22/23 typed censuses carry `documents`
        // (matched) but no scanned count; the normalised
        // census used documents for both, so `scanned`
        // silently meant different things per kind and
        // non-matching visible entries vanished from it.
        let h = history(vec![
            entry(1, "[server]\nhost = example\nport = 8080\n", false),
            entry(2, "just some plain words here", false),
            entry(3, "more plain text entirely", false),
            // Sensitive INI-shaped entry: excluded before
            // scanning, counted nowhere.
            entry(4, "[vault]\npassword = hunter2x\n", true),
        ]);
        let census = inventory_census_history(&h, InventoryKind::Ini, 10).unwrap();
        assert_eq!(census.scanned, 3, "scanned = visible entries");
        assert_eq!(census.matched, 1, "matched = INI documents");
        assert_eq!(census.hits.len(), 1);
        assert_eq!(census.hits[0].0, 1);
        // Same invariant for a Leap-23 kind.
        let h = history(vec![
            entry(1, "server {\n listen 80;\n}\n", false),
            entry(2, "plain words", false),
            entry(3, "server {\n listen 443 ssl;\n}\n", true),
        ]);
        let census = inventory_census_history(&h, InventoryKind::Nginx, 10).unwrap();
        assert_eq!(census.scanned, 2);
        assert_eq!(census.matched, 1);
        assert!(census.hits.iter().all(|(id, _)| *id != 3));
    }

    #[test]
    fn proof_inventory_summary_lines_are_content_free() {
        // The dispatch promises counts/kinds only. Ngram
        // summary lines carried the actual bigram phrases
        // and Semver carried the range text itself, so a
        // "content-free" summary leaked entry content into
        // logs/CLI output.
        // (Not a stated credential: `hunter2x is the
        // passphrase …` is sensitive by detection now, so
        // the content-free check uses plain repeated prose.)
        let e = entry(
            1,
            "correct horse battery staple correct horse battery staple",
            false,
        );
        let lines = inventory_entry_summary(&e, InventoryKind::Ngram).unwrap();
        assert!(
            lines.iter().all(|l| !l.contains("correct")),
            "ngram summary leaked content: {lines:?}"
        );
        assert!(lines.iter().all(|l| !l.contains("battery")));
        let e = entry(2, "^1.2.3 || ~2.0.0", false);
        let lines = inventory_entry_summary(&e, InventoryKind::Semver).unwrap();
        assert!(
            lines.iter().all(|l| !l.contains("1.2.3")),
            "semver summary leaked range text: {lines:?}"
        );
    }

    #[test]
    fn proof_inventory_all_kinds_exclude_sensitive() {
        // Seeded invariant corpus: for every inventory kind,
        // a sensitive entry (flagged or merely
        // sensitive-looking) is refused by the entry verb
        // and contributes nothing to the census — scanned,
        // matched, total and hits are identical with and
        // without it, so the census is not a
        // secret-presence oracle.
        let clean = entry(1, "alpha beta gamma 123 456", false);
        let flagged = entry(2, "alpha beta gamma 123 456", true);
        let looking = entry(3, "token ghp_1234567890abcdefghijklmnopqrstuv", false);
        for kind in InventoryKind::ALL {
            if kind == InventoryKind::Schema {
                continue; // needs a schema text; covered below
            }
            assert!(
                inventory_entry_summary(&flagged, kind).is_err(),
                "{kind:?} accepted a flagged-sensitive entry"
            );
            assert!(
                inventory_entry_summary(&looking, kind).is_err(),
                "{kind:?} accepted a sensitive-looking entry"
            );
            let base = inventory_census_history(&history(vec![clean.clone()]), kind, 10)
                .unwrap_or_else(|e| panic!("{kind:?} census: {e}"));
            let with_secret = inventory_census_history(
                &history(vec![clean.clone(), flagged.clone(), looking.clone()]),
                kind,
                10,
            )
            .unwrap_or_else(|e| panic!("{kind:?} census with secret: {e}"));
            assert_eq!(base.scanned, with_secret.scanned, "{kind:?} scanned");
            assert_eq!(base.matched, with_secret.matched, "{kind:?} matched");
            assert_eq!(base.total, with_secret.total, "{kind:?} total");
            assert_eq!(base.hits, with_secret.hits, "{kind:?} hits");
            assert!(with_secret.hits.iter().all(|(id, _)| *id == 1));
        }
    }

    #[test]
    fn proof_inventory_census_limit_is_validated_uniformly() {
        // Limit validation differed per subsystem; the
        // normalised dispatch must refuse 0 and absurd
        // limits for every kind instead of letting some
        // kinds scan/list unboundedly.
        let h = history(vec![entry(1, "alpha beta 123", false)]);
        for kind in InventoryKind::ALL {
            if kind == InventoryKind::Schema {
                continue;
            }
            assert!(
                inventory_census_history(&h, kind, 0).is_err(),
                "{kind:?} accepted limit 0"
            );
            assert!(
                inventory_census_history(&h, kind, usize::MAX).is_err(),
                "{kind:?} accepted limit usize::MAX"
            );
        }
    }

    #[test]
    fn proof_inventory_hostile_entry_text_never_panics() {
        // Seeded hostile corpus across every kind: random
        // ASCII soup, deep nesting, NULs and multibyte
        // text must produce Ok/Err, never a panic, and any
        // summary line must be bounded.
        let mut state = 0x0bad_5eed_0bad_5eedu64;
        let mut rng = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[u8] = b"ab:=[]{}#\"'|>*!&-,._ \n\t0123456789/\\@();";
        for round in 0..300 {
            let len = (rng() % 600) as usize;
            let mut text: String = (0..len)
                .map(|_| alphabet[(rng() as usize) % alphabet.len()] as char)
                .collect();
            if round % 7 == 0 {
                text.push_str(&"[".repeat(200));
            }
            if round % 11 == 0 {
                text.push_str("\u{0}\u{1f600}\u{202e}é");
            }
            let e = entry(9, &text, false);
            if e.is_sensitive() {
                continue;
            }
            for kind in InventoryKind::ALL {
                if kind == InventoryKind::Schema {
                    continue;
                }
                if let Ok(lines) = inventory_entry_summary(&e, kind) {
                    assert!(
                        lines.len() <= 64,
                        "{kind:?} round {round}: {} lines",
                        lines.len()
                    );
                    for line in &lines {
                        assert!(
                            line.len() <= 512,
                            "{kind:?} round {round}: unbounded line {} bytes",
                            line.len()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn proof_inventory_summary_names_suppressed() {
        let cases: &[(InventoryKind, &str, &str)] = &[
            (
                InventoryKind::Ini,
                "[prod-db-hunter2]\nkey = 1\n",
                "prod-db-hunter2",
            ),
            (
                InventoryKind::Make,
                "deploy-prod-secret-target:\n\techo hi\n",
                "deploy-prod-secret-target",
            ),
            (
                InventoryKind::Fence,
                "```hunter2secretlang\ncode\n```\n",
                "hunter2secretlang",
            ),
        ];
        for (kind, text, needle) in cases {
            let entry = entry(1, text, false);
            let lines = inventory_entry_lines(&entry, *kind).unwrap();
            assert!(
                lines.iter().all(|line| !line.contains(needle)),
                "{kind:?} summary leaked {needle}: {lines:?}"
            );
            assert!(!lines.is_empty());
        }
    }

    #[test]
    fn proof_inventory_census_total_limit_stable_and_ngram_hits() {
        let licenses = ["MIT", "Apache-2.0", "GPL-3.0-only", "BSD-3-Clause", "ISC"];
        let spdx_history = history(
            licenses
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    entry(
                        i as u64 + 1,
                        &format!("SPDX-License-Identifier: {name}"),
                        false,
                    )
                })
                .collect(),
        );
        let small = inventory_census_of(&spdx_history, InventoryKind::Spdx, 1).unwrap();
        let large = inventory_census_of(&spdx_history, InventoryKind::Spdx, 10).unwrap();
        assert_eq!(small.total, large.total);
        assert_eq!(small.hits.len(), 1);
        assert_eq!(large.hits.len(), 5);
        // Ngram census lists per-entry hits like other kinds.
        let ngram_history = history(vec![
            entry(1, "alpha beta gamma alpha beta", false),
            entry(2, "one two three", false),
        ]);
        let census = inventory_census_of(&ngram_history, InventoryKind::Ngram, 10).unwrap();
        assert_eq!(census.hits.len(), 2);
        assert!(census.hits.iter().all(|(_, tokens)| *tokens > 0));
    }
}
