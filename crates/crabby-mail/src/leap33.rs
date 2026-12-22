//! Mail Leap-33: smart-query editing validation, mailbox
//! import/export apply binding, diagnostics export plans,
//! per-folder retention/archive policies with legal hold,
//! message source/header inspector, print preview model,
//! and identity/signatures manager.
//!
//! Audit substitutions: a retention *planner* already
//! existed (`retention`, Leap-13) and a `Signature` type
//! existed (`productivity`); Leap-33 adds the per-folder
//! policy book with legal-hold exemption and a confirmed
//! apply plan (move to Archive/Trash, never permanent
//! delete), and multiple identities binding signature +
//! reply-to + S/MIME/PGP readiness defaults. Import/export
//! dry-run/manifest/diagnostics/smart folders are Leap-32;
//! Leap-33 closes their GUI gaps with manifest-hash-bound
//! apply and overwrite-confirmed file plans.
//!
//! Honesty: file writes happen only in the GUI after an
//! explicit path + overwrite confirmation; agent verbs
//! return plans/manifests only. No private keys are ever
//! stored or shown. Nothing contacts a server.

use crate::filter_rules::message_size_bytes;
use crate::leap32::{fnv1a_hex, redact_email, ExportManifest, ImportPlan};
use crate::search_index::parse_query;
use crate::{is_valid_email, parse_json, FolderKind, Json, MailStore, Message};

pub const MAX_FOLDER_POLICIES: usize = 256;
pub const MAX_IDENTITIES: usize = 64;
pub const MAX_LEGAL_HOLDS: usize = 10_000;
pub const MAX_RETENTION_ROWS: usize = 500;
pub const MAX_HEADER_LINES: usize = 200;
pub const MAX_SIGNATURE_CHARS: usize = 4_000;
pub const LEGAL_HOLD_LABEL: &str = "legal-hold";

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

// ------------------------------------------------------------ smart query editing

/// Validate smart-folder query text for the GUI editor.
/// The error names the bad operator (from `parse_query`),
/// so the inline message can point at exactly what to fix.
/// Save is only allowed when this returns Ok.
pub fn validate_smart_query(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("query is empty; try is:unread or from:someone@example.com".into());
    }
    if text.len() > 2_000 {
        return Err("query is too long (2000 characters max)".into());
    }
    parse_query(text).map(|_| ()).map_err(|e| {
        format!("{e} (operators: from: to: cc: subject: body: is:unread is:flagged has:attachment before: after: larger: smaller: in:)")
    })
}

/// Operators offered as editor hints, in display order.
pub const SMART_QUERY_OPERATORS: &[&str] = &[
    "from:",
    "to:",
    "subject:",
    "body:",
    "is:unread",
    "is:flagged",
    "has:attachment",
    "before:2026-01-01",
    "after:2026-01-01",
    "larger:1mb",
    "smaller:100kb",
    "in:inbox",
];

// ------------------------------------------------------------ import/export/diagnostics file plans

/// Dry-run manifest binding for import apply: the hash of
/// the exact file text the dry-run saw. Apply re-reads the
/// file and refuses when the hash differs, so a changed
/// file can never be applied under a stale preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportBinding {
    pub path: String,
    pub content_hash: String,
    pub bytes: usize,
    pub plan_summary: String,
    pub importable: usize,
    pub duplicates: usize,
    pub quarantined: usize,
}

impl ImportBinding {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} ({} bytes, hash {}); apply is bound to this exact file",
            self.path, self.plan_summary, self.bytes, self.content_hash
        )
    }
}

pub fn bind_import_dry_run(path: &str, text: &str, plan: &ImportPlan) -> ImportBinding {
    ImportBinding {
        path: clean(path, 1024),
        content_hash: fnv1a_hex(text.as_bytes()),
        bytes: text.len(),
        plan_summary: plan.summary(),
        importable: plan.importable,
        duplicates: plan.duplicates,
        quarantined: plan.quarantine.len(),
    }
}

/// Verify freshly-read file text still matches the dry-run
/// binding. Err names the mismatch; nothing is applied.
pub fn verify_import_binding(binding: &ImportBinding, fresh_text: &str) -> Result<(), String> {
    let fresh_hash = fnv1a_hex(fresh_text.as_bytes());
    if fresh_hash != binding.content_hash || fresh_text.len() != binding.bytes {
        return Err(format!(
            "file changed since the dry-run (was {} bytes/hash {}, now {} bytes/hash {}); run the dry-run again",
            binding.bytes,
            binding.content_hash,
            fresh_text.len(),
            fresh_hash
        ));
    }
    Ok(())
}

/// A confirmed file-write plan (export mbox+manifest,
/// diagnostics report, print HTML). The GUI executes it
/// only after the overwrite confirmation when the target
/// exists; agents never execute it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileWritePlan {
    pub path: String,
    pub bytes: usize,
    pub content_hash: String,
    pub target_exists: bool,
    pub label: &'static str,
}

impl FileWritePlan {
    pub fn summary(&self) -> String {
        format!(
            "{}: write {} bytes to {} (hash {}){}",
            self.label,
            self.bytes,
            self.path,
            self.content_hash,
            if self.target_exists {
                "; target exists, overwrite needs confirmation"
            } else {
                ""
            }
        )
    }
    /// Gate the actual write: existing target + no confirm
    /// is always refused (never silent overwrite).
    pub fn check_write_allowed(&self, overwrite_confirmed: bool) -> Result<(), String> {
        if self.path.trim().is_empty() {
            return Err("choose a destination path first".into());
        }
        if self.target_exists && !overwrite_confirmed {
            return Err(format!(
                "{} already exists; confirm overwrite to replace it",
                self.path
            ));
        }
        Ok(())
    }
}

pub fn plan_file_write(
    label: &'static str,
    path: &str,
    content: &str,
    target_exists: bool,
) -> FileWritePlan {
    FileWritePlan {
        path: clean(path, 1024),
        bytes: content.len(),
        content_hash: fnv1a_hex(content.as_bytes()),
        target_exists,
        label,
    }
}

/// Export write plan pair: manifest JSON path derived from
/// the mbox path (`mail.mbox` -> `mail.mbox.manifest.json`).
pub fn export_manifest_path(mbox_path: &str) -> String {
    format!("{}.manifest.json", mbox_path.trim())
}

pub fn plan_mailbox_export_write(
    mbox_path: &str,
    manifest: &ExportManifest,
    payload: &str,
    mbox_exists: bool,
    manifest_exists: bool,
) -> (FileWritePlan, FileWritePlan) {
    (
        plan_file_write("mailbox export (mbox)", mbox_path, payload, mbox_exists),
        plan_file_write(
            "export manifest (JSON)",
            &export_manifest_path(mbox_path),
            &manifest.to_json(),
            manifest_exists,
        ),
    )
}

/// One-line copyable diagnostics summary (redacted by
/// construction: the input report already is).
pub fn diagnostics_copy_summary(report: &str) -> String {
    let first: Vec<&str> = report.lines().take(4).collect();
    format!(
        "{} ({} lines total; full redacted report available for export)",
        first.join(" | "),
        report.lines().count()
    )
}

// ------------------------------------------------------------ retention / archive policies

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionOutcome {
    Archive,
    Trash,
    ReviewOnly,
}

impl RetentionOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            RetentionOutcome::Archive => "archive",
            RetentionOutcome::Trash => "trash",
            RetentionOutcome::ReviewOnly => "review-only",
        }
    }
    pub fn parse(s: &str) -> RetentionOutcome {
        match s.trim().to_ascii_lowercase().as_str() {
            "trash" => RetentionOutcome::Trash,
            "review" | "review-only" | "review_only" => RetentionOutcome::ReviewOnly,
            _ => RetentionOutcome::Archive,
        }
    }
}

/// Per-folder retention/archive policy. A message is
/// affected only when BOTH configured gates pass (age and
/// size; an unset gate passes). Legal-hold, flagged, and
/// unread exemptions are checked before any outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderPolicy {
    pub folder_id: String,
    pub enabled: bool,
    /// Archive/trash mail older than this many days.
    pub older_than_days: Option<u32>,
    /// Only mail at least this large (bytes).
    pub min_size_bytes: Option<u64>,
    pub outcome: RetentionOutcome,
    pub exempt_flagged: bool,
    pub exempt_unread: bool,
}

impl FolderPolicy {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.folder_id.trim().is_empty() {
            problems.push("policy needs a folder".into());
        }
        if self.older_than_days.is_none() && self.min_size_bytes.is_none() {
            problems.push("policy needs an age or size rule".into());
        }
        if self.older_than_days == Some(0) {
            problems.push("0-day retention would affect all mail; refused".into());
        }
        if self.min_size_bytes == Some(0) {
            problems.push("0-byte size rule would affect all mail; refused".into());
        }
        problems
    }
    pub fn summary(&self) -> String {
        format!(
            "{}: {} mail{}{} -> {}{}",
            self.folder_id,
            if self.enabled { "enabled" } else { "disabled" },
            self.older_than_days
                .map(|d| format!(" older than {d} day(s)"))
                .unwrap_or_default(),
            self.min_size_bytes
                .map(|b| format!(" at least {b} bytes"))
                .unwrap_or_default(),
            self.outcome.as_str(),
            if self.exempt_flagged || self.exempt_unread {
                " (flagged/unread exempt)"
            } else {
                ""
            }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderPolicyBook {
    pub policies: Vec<FolderPolicy>,
    /// Message ids under legal hold (also honoured via the
    /// `legal-hold` label on the message itself).
    pub legal_holds: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionRow {
    pub message_id: String,
    pub subject: String,
    pub folder_id: String,
    pub age_days: i64,
    pub size_bytes: u64,
    pub verdict: &'static str, // archive | trash | review | exempt-legal-hold | exempt-flagged | exempt-unread
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionDryRun {
    pub rows: Vec<RetentionRow>,
    pub affected: usize,
    pub exempt_legal_hold: usize,
    pub exempt_other: usize,
    pub reclaim_bytes: u64,
    pub capped: bool,
}

impl RetentionDryRun {
    pub fn summary(&self) -> String {
        format!(
            "retention dry-run: {} message(s) affected, {} exempt ({} legal hold), {} bytes in scope{}; nothing moved",
            self.affected,
            self.exempt_legal_hold + self.exempt_other,
            self.exempt_legal_hold,
            self.reclaim_bytes,
            if self.capped { " (row list capped)" } else { "" }
        )
    }
}

impl FolderPolicyBook {
    pub fn upsert(&mut self, policy: FolderPolicy) -> Result<(), String> {
        let problems = policy.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if let Some(existing) = self
            .policies
            .iter_mut()
            .find(|p| p.folder_id == policy.folder_id)
        {
            *existing = policy;
            return Ok(());
        }
        if self.policies.len() >= MAX_FOLDER_POLICIES {
            return Err("too many folder policies".into());
        }
        self.policies.push(policy);
        Ok(())
    }
    pub fn remove(&mut self, folder_id: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.folder_id != folder_id);
        self.policies.len() != before
    }
    pub fn policy_for(&self, folder_id: &str) -> Option<&FolderPolicy> {
        self.policies.iter().find(|p| p.folder_id == folder_id)
    }
    pub fn set_legal_hold(&mut self, message_id: &str, held: bool) -> Result<(), String> {
        if held {
            if !self.legal_holds.iter().any(|id| id == message_id) {
                if self.legal_holds.len() >= MAX_LEGAL_HOLDS {
                    return Err("too many legal holds".into());
                }
                self.legal_holds.push(message_id.to_string());
            }
        } else {
            self.legal_holds.retain(|id| id != message_id);
        }
        Ok(())
    }
    pub fn is_legal_hold(&self, msg: &Message) -> bool {
        self.legal_holds.iter().any(|id| id == &msg.id)
            || msg
                .labels
                .iter()
                .any(|l| l.eq_ignore_ascii_case(LEGAL_HOLD_LABEL))
    }
    pub fn summary(&self) -> String {
        format!(
            "{} folder polic{}, {} legal hold(s); policies never run without a dry-run and confirmation",
            self.policies.len(),
            if self.policies.len() == 1 { "y" } else { "ies" },
            self.legal_holds.len()
        )
    }

    /// Dry-run over the store. Mutates nothing. Drafts,
    /// Outbox, Trash and future-dated mail are never
    /// affected; legal hold always wins.
    pub fn dry_run(&self, store: &MailStore, now_unix: i64) -> RetentionDryRun {
        let mut run = RetentionDryRun::default();
        for msg in &store.messages {
            let Some(policy) = self.policy_for(&msg.folder_id) else {
                continue;
            };
            if !policy.enabled || !policy.validate().is_empty() {
                continue;
            }
            let folder_kind = store.folder(&msg.folder_id).map(|f| f.kind);
            if matches!(
                folder_kind,
                Some(FolderKind::Drafts | FolderKind::Outbox | FolderKind::Trash)
            ) {
                continue;
            }
            let age_days = (now_unix - msg.date_unix).div_euclid(86_400);
            if age_days < 0 {
                continue; // future-dated: never affected
            }
            let size = message_size_bytes(msg);
            let age_ok = policy
                .older_than_days
                .map(|d| age_days > d as i64)
                .unwrap_or(true);
            let size_ok = policy.min_size_bytes.map(|b| size >= b).unwrap_or(true);
            if !age_ok || !size_ok {
                continue;
            }
            let (verdict, reason): (&'static str, String) = if self.is_legal_hold(msg) {
                run.exempt_legal_hold += 1;
                (
                    "exempt-legal-hold",
                    "legal hold exempts this message from every policy".into(),
                )
            } else if policy.exempt_flagged && msg.flags.flagged {
                run.exempt_other += 1;
                ("exempt-flagged", "flagged mail is exempt".into())
            } else if policy.exempt_unread && !msg.flags.read {
                run.exempt_other += 1;
                ("exempt-unread", "unread mail is exempt".into())
            } else {
                run.affected += 1;
                run.reclaim_bytes = run.reclaim_bytes.saturating_add(size);
                match policy.outcome {
                    RetentionOutcome::Archive => {
                        ("archive", format!("{age_days} day(s) old, {size} bytes"))
                    }
                    RetentionOutcome::Trash => {
                        ("trash", format!("{age_days} day(s) old, {size} bytes"))
                    }
                    RetentionOutcome::ReviewOnly => {
                        ("review", "review-only policy: listed, never moved".into())
                    }
                }
            };
            if run.rows.len() < MAX_RETENTION_ROWS {
                run.rows.push(RetentionRow {
                    message_id: msg.id.clone(),
                    subject: clean(&msg.subject, 120),
                    folder_id: msg.folder_id.clone(),
                    age_days,
                    size_bytes: size,
                    verdict,
                    reason,
                });
            } else {
                run.capped = true;
            }
        }
        run
    }

    /// Confirmed apply of a fresh dry-run: archive rows move
    /// to the account Archive folder, trash rows to Trash.
    /// Review/exempt rows never move. Permanent deletion is
    /// never performed. Returns (archived, trashed, skipped).
    pub fn apply(
        &self,
        store: &mut MailStore,
        now_unix: i64,
        confirmed: bool,
    ) -> Result<(usize, usize, usize), String> {
        if !confirmed {
            return Err("retention apply needs confirmation after the dry-run".into());
        }
        let run = self.dry_run(store, now_unix);
        let mut archived = 0;
        let mut trashed = 0;
        let mut skipped = 0;
        for row in &run.rows {
            let target_kind = match row.verdict {
                "archive" => FolderKind::Archive,
                "trash" => FolderKind::Trash,
                _ => {
                    skipped += 1;
                    continue;
                }
            };
            let Some(account_id) = store.message(&row.message_id).map(|m| m.account_id.clone())
            else {
                skipped += 1;
                continue;
            };
            // Re-check legal hold at apply time: a hold placed
            // after the dry-run still wins.
            if store
                .message(&row.message_id)
                .is_some_and(|m| self.is_legal_hold(m))
            {
                skipped += 1;
                continue;
            }
            let Some(target) = store
                .system_folder(&account_id, target_kind)
                .map(|f| f.id.clone())
            else {
                skipped += 1;
                continue;
            };
            if let Some(msg) = store.message_mut(&row.message_id) {
                msg.folder_id = target;
                if target_kind == FolderKind::Archive {
                    archived += 1;
                } else {
                    trashed += 1;
                }
            } else {
                skipped += 1;
            }
        }
        Ok((archived, trashed, skipped))
    }

    pub fn export_json(&self) -> String {
        let policies: Vec<String> = self
            .policies
            .iter()
            .map(|p| {
                format!(
                    "{{\"folder_id\":{},\"enabled\":{},\"older_than_days\":{},\"min_size_bytes\":{},\"outcome\":{},\"exempt_flagged\":{},\"exempt_unread\":{}}}",
                    q(&p.folder_id),
                    p.enabled,
                    p.older_than_days.map(|d| d.to_string()).unwrap_or_else(|| "null".into()),
                    p.min_size_bytes.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
                    q(p.outcome.as_str()),
                    p.exempt_flagged,
                    p.exempt_unread
                )
            })
            .collect();
        let holds: Vec<String> = self.legal_holds.iter().map(|h| q(h)).collect();
        format!(
            "{{\"folder_policies\":[{}],\"legal_holds\":[{}]}}",
            policies.join(","),
            holds.join(",")
        )
    }

    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > 512 * 1024 {
            return Err("folder-policy JSON too large".into());
        }
        let json = parse_json(text)?;
        let rows = json
            .get("folder_policies")
            .and_then(Json::as_arr)
            .ok_or("expected {\"folder_policies\":[...]}")?;
        let mut added = 0;
        let mut warnings = Vec::new();
        for row in rows.iter().take(MAX_FOLDER_POLICIES) {
            let policy = FolderPolicy {
                folder_id: row
                    .get("folder_id")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .into(),
                enabled: row.get("enabled").and_then(Json::as_bool).unwrap_or(false),
                older_than_days: row
                    .get("older_than_days")
                    .and_then(Json::as_i64)
                    .and_then(|d| u32::try_from(d).ok()),
                min_size_bytes: row
                    .get("min_size_bytes")
                    .and_then(Json::as_i64)
                    .and_then(|b| u64::try_from(b).ok()),
                outcome: RetentionOutcome::parse(
                    row.get("outcome")
                        .and_then(Json::as_str)
                        .unwrap_or("archive"),
                ),
                exempt_flagged: row
                    .get("exempt_flagged")
                    .and_then(Json::as_bool)
                    .unwrap_or(true),
                exempt_unread: row
                    .get("exempt_unread")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
            };
            match self.upsert(policy) {
                Ok(()) => added += 1,
                Err(e) => warnings.push(e),
            }
        }
        if let Some(holds) = json.get("legal_holds").and_then(Json::as_arr) {
            for hold in holds.iter().take(MAX_LEGAL_HOLDS) {
                if let Some(id) = hold.as_str() {
                    let _ = self.set_legal_hold(id, true);
                }
            }
        }
        Ok((added, warnings))
    }

    pub fn deserialize(text: &str) -> (FolderPolicyBook, Vec<String>) {
        let mut book = FolderPolicyBook::default();
        if text.trim().is_empty() {
            return (book, Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (FolderPolicyBook::default(), vec![e]),
        }
    }
}

// ------------------------------------------------------------ source / header inspector

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderLine {
    pub name: String,
    pub value: String,
    /// True when the value was redacted in the copy view
    /// (addresses shortened, key material removed).
    pub redacted_in_copy: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceInspection {
    pub message_id: String,
    pub headers: Vec<HeaderLine>,
    pub auth_summary: String,
    pub auth_verdict: &'static str,
    pub note: &'static str,
}

impl SourceInspection {
    pub fn summary(&self) -> String {
        format!(
            "{} header line(s); authentication: {}",
            self.headers.len(),
            self.auth_summary
        )
    }
    /// Redacted copy text: addresses shortened to
    /// first-letter+domain, Autocrypt key material removed.
    pub fn redacted_copy(&self) -> String {
        let mut out = String::new();
        for line in &self.headers {
            let value = if line.redacted_in_copy {
                redact_header_value(&line.name, &line.value)
            } else {
                line.value.clone()
            };
            out.push_str(&format!("{}: {}\n", line.name, value));
        }
        out.push_str(&format!("Authentication: {}\n", self.auth_summary));
        out
    }
}

fn redact_header_value(name: &str, value: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("autocrypt") {
        return "[key material removed]".into();
    }
    // Shorten every address-like token.
    value
        .split_whitespace()
        .map(|token| {
            let trimmed = token.trim_matches(|c| c == '<' || c == '>' || c == ',' || c == ';');
            if trimmed.contains('@') && is_valid_email(trimmed) {
                redact_email(trimmed)
            } else {
                token.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reconstruct the header block from stored message fields
/// (the store keeps parsed headers, not the raw RFC 5322
/// block; the note says so honestly) plus authentication
/// results recorded at import.
pub fn inspect_message_source(msg: &Message) -> SourceInspection {
    let mut headers: Vec<HeaderLine> = Vec::new();
    let mut push = |name: &str, value: String, redacted: bool| {
        if headers.len() < MAX_HEADER_LINES && !value.trim().is_empty() {
            headers.push(HeaderLine {
                name: name.into(),
                value: clean(&value, 2_000),
                redacted_in_copy: redacted,
            });
        }
    };
    push("From", msg.from.full(), true);
    push(
        "To",
        msg.to
            .iter()
            .map(|a| a.full())
            .collect::<Vec<_>>()
            .join(", "),
        true,
    );
    push(
        "Cc",
        msg.cc
            .iter()
            .map(|a| a.full())
            .collect::<Vec<_>>()
            .join(", "),
        true,
    );
    push("Subject", msg.subject.clone(), false);
    push("Date-Unix", msg.date_unix.to_string(), false);
    if let Some(mid) = &msg.message_id_header {
        push("Message-ID", format!("<{mid}>"), false);
    }
    if let Some(parent) = &msg.in_reply_to {
        push("In-Reply-To", format!("<{parent}>"), false);
    }
    if !msg.references.is_empty() {
        push(
            "References",
            msg.references
                .iter()
                .map(|r| format!("<{r}>"))
                .collect::<Vec<_>>()
                .join(" "),
            false,
        );
    }
    if let Some(v) = &msg.list_unsubscribe {
        push("List-Unsubscribe", v.clone(), true);
    }
    if let Some(v) = &msg.list_id {
        push("List-Id", v.clone(), false);
    }
    if let Some(v) = &msg.list_post {
        push("List-Post", v.clone(), true);
    }
    if let Some(v) = &msg.autocrypt {
        push("Autocrypt", v.clone(), true);
    }
    for line in &msg.arc_headers {
        if let Some((name, value)) = line.split_once(':') {
            push(name.trim(), value.trim().to_string(), true);
        }
    }
    if let Some(v) = &msg.smime_summary {
        push("S/MIME-Assessment", v.clone(), false);
    }
    if let Some(v) = &msg.tnef_summary {
        push("TNEF-Assessment", v.clone(), false);
    }
    let (auth_summary, auth_verdict) = match &msg.authentication {
        Some(auth) => {
            let mut parts = vec![format!("verdict {:?}", auth.verdict)];
            if let Some(spf) = &auth.spf {
                parts.push(format!("SPF {:?}", spf.result));
            }
            for dkim in &auth.dkim {
                parts.push(format!("DKIM {:?}", dkim.result));
            }
            if let Some(dmarc) = &auth.dmarc {
                parts.push(format!("DMARC {:?}", dmarc.result));
            }
            if !auth.dkim_signature_domains.is_empty() {
                parts.push(format!(
                    "DKIM-Signature d={}",
                    auth.dkim_signature_domains.join(",")
                ));
            }
            let verdict = match format!("{:?}", auth.verdict).to_ascii_lowercase().as_str() {
                v if v.contains("verif") || v.contains("pass") => "verified",
                v if v.contains("fail") => "failed",
                v if v.contains("caution") || v.contains("warn") => "caution",
                _ => "unknown",
            };
            (parts.join("; "), verdict)
        }
        None => (
            "no Authentication-Results recorded at import (not a failure)".into(),
            "unknown",
        ),
    };
    SourceInspection {
        message_id: msg.id.clone(),
        headers,
        auth_summary,
        auth_verdict,
        note: "headers reconstructed from stored fields; the raw RFC 5322 block is not retained",
    }
}

// ------------------------------------------------------------ print preview

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintPreview {
    pub subject: String,
    pub header_lines: Vec<String>,
    pub body_lines: Vec<String>,
    pub attachment_lines: Vec<String>,
    pub page_estimate: usize,
}

impl PrintPreview {
    pub fn summary(&self) -> String {
        format!(
            "print preview: {:?}, {} body line(s), {} attachment(s), about {} page(s); printing itself is the OS dialog",
            self.subject,
            self.body_lines.len(),
            self.attachment_lines.len(),
            self.page_estimate
        )
    }
    /// Escaped standalone HTML for print/export. Every
    /// message-derived string is HTML-escaped; no scripts,
    /// no remote references.
    pub fn to_html(&self) -> String {
        let mut out = String::from("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>");
        out.push_str(&html_escape(&self.subject));
        out.push_str("</title><style>body{font-family:sans-serif;margin:2em}pre{white-space:pre-wrap}</style></head><body>\n<h1>");
        out.push_str(&html_escape(&self.subject));
        out.push_str("</h1>\n<pre>");
        for line in &self.header_lines {
            out.push_str(&html_escape(line));
            out.push('\n');
        }
        out.push_str("</pre>\n<hr>\n<pre>");
        for line in &self.body_lines {
            out.push_str(&html_escape(line));
            out.push('\n');
        }
        out.push_str("</pre>\n");
        if !self.attachment_lines.is_empty() {
            out.push_str("<h2>Attachments</h2>\n<ul>\n");
            for line in &self.attachment_lines {
                out.push_str("<li>");
                out.push_str(&html_escape(line));
                out.push_str("</li>\n");
            }
            out.push_str("</ul>\n");
        }
        out.push_str("</body></html>\n");
        out
    }
}

pub fn print_preview(msg: &Message) -> PrintPreview {
    let inspection = inspect_message_source(msg);
    let header_lines: Vec<String> = inspection
        .headers
        .iter()
        .filter(|h| {
            matches!(
                h.name.as_str(),
                "From" | "To" | "Cc" | "Subject" | "Date-Unix"
            )
        })
        .map(|h| format!("{}: {}", h.name, h.value))
        .collect();
    let body = msg.display_body();
    let body_lines: Vec<String> = body.lines().take(2_000).map(|l| clean(l, 500)).collect();
    let attachment_lines: Vec<String> = msg
        .attachments
        .iter()
        .map(|a| {
            format!(
                "{} ({}, {} bytes)",
                a.filename, a.content_type, a.size_bytes
            )
        })
        .collect();
    let page_estimate = ((header_lines.len() + body_lines.len()) / 55).max(1);
    PrintPreview {
        subject: clean(&msg.subject, 200),
        header_lines,
        body_lines,
        attachment_lines,
        page_estimate,
    }
}

// ------------------------------------------------------------ identities / signatures

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoDefault {
    None,
    SmimeSign,
    PgpSign,
    SmimeSignEncrypt,
    PgpSignEncrypt,
}

impl CryptoDefault {
    pub fn as_str(self) -> &'static str {
        match self {
            CryptoDefault::None => "none",
            CryptoDefault::SmimeSign => "smime-sign",
            CryptoDefault::PgpSign => "pgp-sign",
            CryptoDefault::SmimeSignEncrypt => "smime-sign-encrypt",
            CryptoDefault::PgpSignEncrypt => "pgp-sign-encrypt",
        }
    }
    pub fn parse(s: &str) -> CryptoDefault {
        match s.trim().to_ascii_lowercase().as_str() {
            "smime-sign" => CryptoDefault::SmimeSign,
            "pgp-sign" => CryptoDefault::PgpSign,
            "smime-sign-encrypt" => CryptoDefault::SmimeSignEncrypt,
            "pgp-sign-encrypt" => CryptoDefault::PgpSignEncrypt,
            _ => CryptoDefault::None,
        }
    }
    pub fn next(self) -> CryptoDefault {
        match self {
            CryptoDefault::None => CryptoDefault::SmimeSign,
            CryptoDefault::SmimeSign => CryptoDefault::PgpSign,
            CryptoDefault::PgpSign => CryptoDefault::SmimeSignEncrypt,
            CryptoDefault::SmimeSignEncrypt => CryptoDefault::PgpSignEncrypt,
            CryptoDefault::PgpSignEncrypt => CryptoDefault::None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailIdentity {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub reply_to: Option<String>,
    pub signature_name: String,
    pub signature_text: String,
    pub crypto_default: CryptoDefault,
    pub is_default: bool,
}

impl MailIdentity {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if clean(&self.display_name, 120).is_empty() {
            problems.push("identity needs a display name".into());
        }
        if !is_valid_email(self.email.trim()) {
            problems.push(format!("identity e-mail {:?} is not valid", self.email));
        }
        if let Some(reply) = &self.reply_to {
            if !reply.trim().is_empty() && !is_valid_email(reply.trim()) {
                problems.push(format!("reply-to {reply:?} is not valid"));
            }
        }
        if self.signature_text.chars().count() > MAX_SIGNATURE_CHARS {
            problems.push("signature is too long".into());
        }
        let lower = self.signature_text.to_ascii_lowercase();
        if lower.contains("begin pgp private") || lower.contains("private key") {
            problems.push("signatures must never contain private key material".into());
        }
        problems
    }
    pub fn summary(&self) -> String {
        format!(
            "{} <{}>{} reply-to {} crypto {} signature {:?} ({} chars)",
            self.display_name,
            self.email,
            if self.is_default { " (default)" } else { "" },
            self.reply_to.as_deref().unwrap_or("same as From"),
            self.crypto_default.as_str(),
            self.signature_name,
            self.signature_text.chars().count()
        )
    }
    /// Signature preview exactly as compose would append it.
    pub fn signature_preview(&self, body: &str) -> String {
        crate::productivity::Signature::new(&self.signature_name, &self.signature_text).apply(body)
    }
    /// Readiness line linking the identity to the S/MIME
    /// cert store (public certs only) and PGP default.
    pub fn crypto_readiness(&self, store: &MailStore, now_unix: i64) -> String {
        let smime = store.cert_store.readiness_for(&self.email, now_unix);
        format!(
            "S/MIME public cert for {}: {}; PGP default: {}; private keys are never stored here",
            self.email,
            smime.as_str(),
            match self.crypto_default {
                CryptoDefault::PgpSign | CryptoDefault::PgpSignEncrypt => "sign requested",
                _ => "off",
            }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityBook {
    pub identities: Vec<MailIdentity>,
}

impl IdentityBook {
    pub fn upsert(&mut self, mut identity: MailIdentity) -> Result<String, String> {
        identity.email = identity.email.trim().to_ascii_lowercase();
        identity.display_name = clean(&identity.display_name, 120);
        identity.signature_name = clean(&identity.signature_name, 80);
        identity.signature_text = clean(&identity.signature_text, MAX_SIGNATURE_CHARS);
        if let Some(reply) = &identity.reply_to {
            let reply = reply.trim().to_ascii_lowercase();
            identity.reply_to = if reply.is_empty() { None } else { Some(reply) };
        }
        let problems = identity.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if identity.id.trim().is_empty() {
            identity.id = format!("identity-{}", identity.email.replace('@', "-at-"));
        }
        if identity.is_default {
            for other in &mut self.identities {
                other.is_default = false;
            }
        }
        if let Some(existing) = self.identities.iter_mut().find(|i| i.id == identity.id) {
            let id = identity.id.clone();
            *existing = identity;
            return Ok(id);
        }
        if self.identities.len() >= MAX_IDENTITIES {
            return Err("too many identities".into());
        }
        if self
            .identities
            .iter()
            .any(|i| i.email.eq_ignore_ascii_case(&identity.email))
        {
            return Err(format!("identity for {} already exists", identity.email));
        }
        if self.identities.is_empty() {
            identity.is_default = true;
        }
        let id = identity.id.clone();
        self.identities.push(identity);
        Ok(id)
    }
    pub fn remove(&mut self, id: &str, confirmed: bool) -> Result<bool, String> {
        if !confirmed {
            return Err("removing an identity needs confirmation".into());
        }
        let before = self.identities.len();
        self.identities.retain(|i| i.id != id);
        if self.identities.len() != before
            && !self.identities.is_empty()
            && !self.identities.iter().any(|i| i.is_default)
        {
            self.identities[0].is_default = true;
        }
        Ok(self.identities.len() != before)
    }
    pub fn default_identity(&self) -> Option<&MailIdentity> {
        self.identities
            .iter()
            .find(|i| i.is_default)
            .or_else(|| self.identities.first())
    }
    pub fn summary(&self) -> String {
        match self.default_identity() {
            Some(d) => format!(
                "{} identit{}, default {} <{}>",
                self.identities.len(),
                if self.identities.len() == 1 {
                    "y"
                } else {
                    "ies"
                },
                d.display_name,
                d.email
            ),
            None => "no identities yet; account address is used as From".into(),
        }
    }
    pub fn export_json(&self) -> String {
        let rows: Vec<String> = self
            .identities
            .iter()
            .map(|i| {
                format!(
                    "{{\"id\":{},\"display_name\":{},\"email\":{},\"reply_to\":{},\"signature_name\":{},\"signature_text\":{},\"crypto_default\":{},\"is_default\":{}}}",
                    q(&i.id),
                    q(&i.display_name),
                    q(&i.email),
                    i.reply_to.as_deref().map(q).unwrap_or_else(|| "null".into()),
                    q(&i.signature_name),
                    q(&i.signature_text),
                    q(i.crypto_default.as_str()),
                    i.is_default
                )
            })
            .collect();
        format!("{{\"identities\":[{}]}}", rows.join(","))
    }
    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > 512 * 1024 {
            return Err("identity JSON too large".into());
        }
        let json = parse_json(text)?;
        let rows = json
            .get("identities")
            .and_then(Json::as_arr)
            .ok_or("expected {\"identities\":[...]}")?;
        let mut added = 0;
        let mut warnings = Vec::new();
        for row in rows.iter().take(MAX_IDENTITIES) {
            let get = |k: &str| row.get(k).and_then(Json::as_str).unwrap_or("").to_string();
            let identity = MailIdentity {
                id: get("id"),
                display_name: get("display_name"),
                email: get("email"),
                reply_to: row
                    .get("reply_to")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                signature_name: get("signature_name"),
                signature_text: get("signature_text"),
                crypto_default: CryptoDefault::parse(&get("crypto_default")),
                is_default: row
                    .get("is_default")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
            };
            match self.upsert(identity) {
                Ok(_) => added += 1,
                Err(e) => warnings.push(e),
            }
        }
        Ok((added, warnings))
    }
    pub fn deserialize(text: &str) -> (IdentityBook, Vec<String>) {
        let mut book = IdentityBook::default();
        if text.trim().is_empty() {
            return (book, Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (IdentityBook::default(), vec![e]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{demo_mailbox, Address, Flags};

    const NOW: i64 = 1_800_000_000;

    fn msg(id: &str, folder: &str, date: i64, subject: &str) -> Message {
        let mut m = demo_mailbox(NOW).messages[0].clone();
        m.id = id.into();
        m.folder_id = folder.into();
        m.date_unix = date;
        m.subject = subject.into();
        m.flags = Flags {
            read: true,
            ..Flags::default()
        };
        m.labels.clear();
        m
    }

    #[test]
    fn smart_query_validation_names_bad_operator() {
        assert!(validate_smart_query("from:maya@example.com is:unread").is_ok());
        let err = validate_smart_query("bogus:thing").unwrap_err();
        assert!(err.contains("bogus"), "{err}");
        assert!(validate_smart_query("").is_err());
        assert!(validate_smart_query("is:purple")
            .unwrap_err()
            .contains("is:"));
    }

    #[test]
    fn import_binding_refuses_changed_file() {
        let store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let text = "From: a@example.com\nSubject: One\nMessage-ID: <x1@example.com>\n\nbody\n";
        let plan = crate::leap32::plan_mailbox_import(&store, &acc, text).unwrap();
        let binding = bind_import_dry_run("/tmp/in.mbox", text, &plan);
        assert!(verify_import_binding(&binding, text).is_ok());
        let changed = format!("{text}extra");
        assert!(verify_import_binding(&binding, &changed)
            .unwrap_err()
            .contains("changed since the dry-run"));
    }

    #[test]
    fn file_write_plan_never_silent_overwrite() {
        let plan = plan_file_write("export", "/tmp/a.mbox", "data", true);
        assert!(plan.check_write_allowed(false).is_err());
        assert!(plan.check_write_allowed(true).is_ok());
        let fresh = plan_file_write("export", "/tmp/b.mbox", "data", false);
        assert!(fresh.check_write_allowed(false).is_ok());
        assert_eq!(
            export_manifest_path("/tmp/a.mbox"),
            "/tmp/a.mbox.manifest.json"
        );
    }

    #[test]
    fn retention_dry_run_and_apply_with_legal_hold() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let archive = store
            .system_folder(&acc, FolderKind::Archive)
            .unwrap()
            .id
            .clone();
        store.messages.clear();
        store
            .messages
            .push(msg("old-1", &inbox, NOW - 400 * 86_400, "Old one"));
        store
            .messages
            .push(msg("old-held", &inbox, NOW - 400 * 86_400, "Held"));
        let mut flagged = msg("old-flag", &inbox, NOW - 400 * 86_400, "Flagged");
        flagged.flags.flagged = true;
        store.messages.push(flagged);
        store
            .messages
            .push(msg("new-1", &inbox, NOW - 86_400, "New"));
        let mut book = FolderPolicyBook::default();
        book.upsert(FolderPolicy {
            folder_id: inbox.clone(),
            enabled: true,
            older_than_days: Some(365),
            min_size_bytes: None,
            outcome: RetentionOutcome::Archive,
            exempt_flagged: true,
            exempt_unread: false,
        })
        .unwrap();
        book.set_legal_hold("old-held", true).unwrap();
        let run = book.dry_run(&store, NOW);
        assert_eq!(run.affected, 1, "{:?}", run.rows);
        assert_eq!(run.exempt_legal_hold, 1);
        assert_eq!(run.exempt_other, 1);
        assert!(book.apply(&mut store, NOW, false).is_err());
        let (archived, trashed, _) = book.apply(&mut store, NOW, true).unwrap();
        assert_eq!((archived, trashed), (1, 0));
        assert_eq!(store.message("old-1").unwrap().folder_id, archive);
        assert_eq!(store.message("old-held").unwrap().folder_id, inbox);
        // Label-based hold also exempts.
        let mut labelled = msg("old-label", &inbox, NOW - 400 * 86_400, "Labelled");
        labelled.labels.push(LEGAL_HOLD_LABEL.into());
        store.messages.push(labelled);
        let run2 = book.dry_run(&store, NOW);
        assert!(run2
            .rows
            .iter()
            .any(|r| r.message_id == "old-label" && r.verdict == "exempt-legal-hold"));
        // JSON round-trip re-validates.
        let (back, warnings) = FolderPolicyBook::deserialize(&book.export_json());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back.policies.len(), 1);
        assert_eq!(back.legal_holds, vec!["old-held".to_string()]);
        // Dangerous policies refused.
        assert!(book
            .upsert(FolderPolicy {
                folder_id: inbox.clone(),
                enabled: true,
                older_than_days: Some(0),
                min_size_bytes: None,
                outcome: RetentionOutcome::Trash,
                exempt_flagged: false,
                exempt_unread: false,
            })
            .is_err());
    }

    #[test]
    fn source_inspector_and_print_escape() {
        let mut m = msg("m1", "inbox", NOW, "<script>alert(1)</script>");
        m.from = Address::new(Some("Maya"), "maya@example.com");
        m.body_text = "Hello <b>world</b> & friends".into();
        m.autocrypt = Some("addr=maya@example.com; keydata=SECRETKEYDATA".into());
        let inspection = inspect_message_source(&m);
        assert!(inspection.headers.iter().any(|h| h.name == "From"));
        let copy = inspection.redacted_copy();
        assert!(!copy.contains("SECRETKEYDATA"), "{copy}");
        assert!(!copy.contains("maya@example.com"), "{copy}");
        assert!(copy.contains("m***@example.com"), "{copy}");
        let preview = print_preview(&m);
        let html = preview.to_html();
        assert!(!html.contains("<script>alert"), "{html}");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&lt;b&gt;world&lt;/b&gt; &amp; friends"));
    }

    #[test]
    fn identities_validate_preview_and_round_trip() {
        let mut book = IdentityBook::default();
        let id = book
            .upsert(MailIdentity {
                id: String::new(),
                display_name: "Demo User".into(),
                email: "Demo@Example.com".into(),
                reply_to: Some("replies@example.com".into()),
                signature_name: "Work".into(),
                signature_text: "Demo User\nExample Corp".into(),
                crypto_default: CryptoDefault::SmimeSign,
                is_default: true,
            })
            .unwrap();
        assert_eq!(book.default_identity().unwrap().email, "demo@example.com");
        let preview = book.identities[0].signature_preview("Hi there");
        assert!(preview.contains("-- \nDemo User"), "{preview}");
        assert!(book
            .upsert(MailIdentity {
                id: String::new(),
                display_name: "Bad".into(),
                email: "not-an-email".into(),
                reply_to: None,
                signature_name: String::new(),
                signature_text: String::new(),
                crypto_default: CryptoDefault::None,
                is_default: false,
            })
            .is_err());
        assert!(book.remove(&id, false).is_err());
        let (back, warnings) = IdentityBook::deserialize(&book.export_json());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back.identities.len(), 1);
        assert_eq!(back.identities[0].crypto_default, CryptoDefault::SmimeSign);
        let store = demo_mailbox(NOW);
        assert!(back.identities[0]
            .crypto_readiness(&store, NOW)
            .contains("private keys are never stored"));
    }
}
