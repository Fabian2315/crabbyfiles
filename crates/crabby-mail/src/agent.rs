//! Semantic agent API: a UI-free facade over the local mailbox
//! for agents and automation, following the suite pattern
//! (crabby-clock / crabby-clipboard): explicit permissions,
//! confirmation for state-changing control actions, and an
//! audit entry for every control attempt and every sensitive
//! read, allowed or refused.
//!
//! Privacy: message bodies are the sensitive surface. Listing
//! and metadata search need only `can_read`, but snippets are
//! withheld and body text is not searched or returned unless
//! the caller holds the separate `can_read_body` permission;
//! reading a body is always audited. Audit details carry ids
//! and subjects, never body text.
//!
//! Sending: queueing a draft to the Outbox needs the separate
//! `can_send` permission and always requires explicit
//! confirmation, even when the host disabled confirmation for
//! ordinary control actions. Live IMAP/SMTP sync exists in the
//! GUI (`wiring` module) but this facade holds no account
//! credentials or transport, so a queued draft is labelled
//! queued, never sent, and `send_message` always refuses. There is
//! deliberately no permanent-delete verb (trash only, like the
//! file agent API), no move into Sent/Outbox (that would fake
//! a sent state), no stored-rules mutation (rules can auto-trash
//! mail; Leap-10 filter verbs validate/dry-run a supplied rule
//! set or the stored rules, and applying one to a message is
//! control-gated with forward actions as plans only, never
//! sent or queued), and no account/sync verbs (no credentials
//! in this facade).
//! Library facade only, not a network service or MCP endpoint;
//! see README.

use crate::authentication::SenderAuthentication;
use crate::carddav::{parse_card_listing, plan_carddav_sync, CardDavPlanOptions, CardDavState};
use crate::carddav_transport::CardDavSyncModel;
use crate::contacts::{parse_vcards, AddressBook};
use crate::deferral::{
    plan_deferral, DeferKind, DeferPolicy, DeferPreset, DeferralEntry, DeferralQueue,
    PlannedDeferral, ZoneClock,
};
use crate::filter_rules::{
    ApplyOptions, ApplyReport, FilterEvaluation, FilterRuleSet, RuleDiagnostic,
};
use crate::interop::{
    message_invite, message_to_eml, rsvp_draft, unsubscribe_actions, CalendarInvite, ImportReport,
    Rsvp, UnsubscribeAction,
};
use crate::openpgp::{
    assess_message, key_summary, ImportReport as PgpImportReport, Keyring, MessageSecurity,
};
use crate::outbox_planner::{plan_outbox, snapshots_from_queue, OutboxPlan, OutboxPolicy};
use crate::quota::QuotaSnapshot;
use crate::retention::{
    plan_retention, storage_report, RetentionConfig, RetentionPlan, RetentionPolicy, StorageReport,
};
use crate::safety::{assess_message_safety, MessageSafety};
use crate::sieve::{
    evaluate_sieve, parse_sieve, rules_to_sieve, validate_sieve, GeneratedSieve, SieveContext,
    SieveTest,
};
use crate::threading::{plan_threads_from_messages, ThreadPlan, ThreadingConfig};
use crate::{
    Address, Attachment, ComposeDraft, FolderKind, JmapVacation, MailStore, Message, OutboxEntry,
    OutgoingMessage, PendingJmapEdit, PendingVacation, QueuedMessage, SearchQuery,
};

/// Cap on rows returned by one read, so a single call cannot
/// dump an entire folder.
pub const MAX_RESULTS: usize = 200;
/// Audit ring bound: oldest entries drop (counted in health)
/// so a long-lived facade cannot grow without limit.
pub const MAX_AUDIT_ENTRIES: usize = 1000;
/// Largest single export returned to an agent caller.
pub const MAX_EXPORT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// Accounts, folders, message metadata, metadata search.
    pub can_read: bool,
    /// Message bodies and snippets. Separate from `can_read`
    /// on purpose; every body read is audited.
    pub can_read_body: bool,
    /// Mark read/flag, move, trash, create drafts.
    pub can_control: bool,
    /// Queue a draft to the Outbox. Separate from `can_control`
    /// on purpose; queueing always needs confirmation.
    pub can_send: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_body: false,
            can_control: false,
            can_send: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AccountView {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub active: bool,
    pub configured: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FolderView {
    pub id: String,
    pub account_id: String,
    pub name: String,
    pub kind: &'static str,
    pub unread_count: usize,
    pub message_count: usize,
}

/// Message metadata. `snippet` is empty unless the caller may
/// read bodies: a snippet is body text and is gated like one.
#[derive(Clone, Debug, PartialEq)]
pub struct MessageSummary {
    pub id: String,
    pub folder_id: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub date_unix: i64,
    pub unread: bool,
    pub flagged: bool,
    pub has_attachment: bool,
    pub labels: Vec<String>,
    pub snippet: String,
}

/// Full message for a body-permitted read. `body_html` is
/// deliberately omitted: agents get plain text, never remote
/// HTML to render or follow.
#[derive(Clone, Debug, PartialEq)]
pub struct MessageView {
    pub id: String,
    pub folder_id: String,
    pub from: Address,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub subject: String,
    pub date_unix: i64,
    pub body_text: String,
    pub unread: bool,
    pub flagged: bool,
    pub attachments: Vec<Attachment>,
    pub labels: Vec<String>,
}

/// Counts-only health summary. Deliberately no subjects,
/// addresses, folder names, or body-derived data: safe to
/// surface wherever `can_read` is granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailHealth {
    pub accounts: usize,
    pub configured_accounts: usize,
    pub folders: usize,
    pub messages: usize,
    pub unread: usize,
    pub flagged: usize,
    pub drafts: usize,
    pub rules: usize,
    pub enabled_rules: usize,
    pub outbox_queued: usize,
    pub outbox_failed: usize,
    pub pending_flag_changes: usize,
    pub pending_expunges: usize,
    pub pending_appends: usize,
    pub audit_entries: usize,
    pub audit_dropped: usize,
    pub can_read: bool,
    pub can_read_body: bool,
    pub can_control: bool,
    pub can_send: bool,
    pub require_confirmation: bool,
}

/// Result of previewing a Sieve script against one message.
/// Preview only: nothing is filed, sent, or deleted.
#[derive(Clone, Debug, PartialEq)]
pub struct SievePreview {
    pub diagnostics: Vec<String>,
    pub outcome_lines: Vec<String>,
    pub implicit_keep: bool,
    pub stopped: bool,
}

/// Stateless CardDAV sync preview: what a round would do,
/// from caller-supplied local vCards, persisted state text
/// and a server listing document. Nothing is contacted,
/// stored or mutated; no credentials exist in this facade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardDavPreview {
    pub summary: String,
    /// One line per non-unchanged action (`Kind uid: reason`).
    pub action_lines: Vec<String>,
    pub conflicts: usize,
    pub truncated: bool,
}

fn parse_snooze_preset(name: &str, custom_unix: i64) -> crate::productivity::SnoozePreset {
    match name {
        "later_today" => crate::productivity::SnoozePreset::LaterToday,
        "next_week" => crate::productivity::SnoozePreset::NextWeek,
        "custom" => crate::productivity::SnoozePreset::Custom(custom_unix),
        _ => crate::productivity::SnoozePreset::TomorrowMorning,
    }
}

pub struct AgentApi {
    pub store: MailStore,
    /// OpenPGP keyring (Leap-15). Empty unless the host loads
    /// one (`with_keyring`); this facade never reads the
    /// keyring file or a passphrase itself, and secret-key
    /// export/generation are deliberately not agent verbs.
    pub keyring: Keyring,
    /// Autocrypt peer state (Leap-30). Host-loaded; keys unverified, no private material.
    pub autocrypt_peers: crate::pgp_surface::AutocryptPeers,
    pub autocrypt_own_prefer_encrypt: bool,
    /// Drafts queued through this API, in queue order. Their
    /// messages also sit in the account Outbox folder, labelled
    /// queued; nothing here has been sent.
    pub outbox: Vec<OutboxEntry>,
    pub permissions: AgentPermissions,
    next_draft: u64,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

/// Leap-24: cached JMAP VacationResponse state for one
/// account. `known` is false when it was never fetched
/// (never presented as disabled); `pending` is a queued
/// update that has not reached the server yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationResponseView {
    pub account_id: String,
    pub is_jmap: bool,
    pub known: bool,
    pub vacation: Option<JmapVacation>,
    pub fetched_unix: Option<i64>,
    pub pending: Option<PendingVacation>,
}

impl AgentApi {
    pub fn new(store: MailStore, permissions: AgentPermissions) -> Self {
        Self {
            store,
            keyring: Keyring::new(),
            autocrypt_peers: crate::pgp_surface::AutocryptPeers::new(),
            autocrypt_own_prefer_encrypt: false,
            outbox: Vec::new(),
            permissions,
            next_draft: 1,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Detail is bounded: subjects are already capped at
        // import, this keeps any caller-supplied id/text in a
        // detail from bloating the audit ring.
        let detail: String = detail.chars().take(512).collect();
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped += 1;
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    /// Attach a host-loaded OpenPGP keyring (builder).
    pub fn with_keyring(mut self, keyring: Keyring) -> Self {
        self.keyring = keyring;
        self
    }

    pub fn with_autocrypt(
        mut self,
        peers: crate::pgp_surface::AutocryptPeers,
        own_prefer_encrypt: bool,
    ) -> Self {
        self.autocrypt_peers = peers;
        self.autocrypt_own_prefer_encrypt = own_prefer_encrypt;
        self
    }

    pub fn audit_dropped(&self) -> usize {
        self.audit_dropped
    }

    /// Counts-only health (see [`MailHealth`]).
    pub fn health(&self) -> Result<MailHealth, String> {
        self.read_gate()?;
        use crate::QueueState;
        Ok(MailHealth {
            accounts: self.store.accounts.len(),
            configured_accounts: self
                .store
                .accounts
                .iter()
                .filter(|a| crate::wiring::account_is_configured(Some(a)))
                .count(),
            folders: self.store.folders.len(),
            messages: self.store.messages.len(),
            unread: self.store.messages.iter().filter(|m| m.is_unread()).count(),
            flagged: self
                .store
                .messages
                .iter()
                .filter(|m| m.flags.flagged)
                .count(),
            drafts: self.store.drafts.len(),
            rules: self.store.rules.len(),
            enabled_rules: self.store.rules.iter().filter(|r| r.enabled).count(),
            outbox_queued: self
                .store
                .outbox_queue
                .iter()
                .filter(|q| q.state == QueueState::Queued)
                .count()
                + self.outbox.len(),
            outbox_failed: self
                .store
                .outbox_queue
                .iter()
                .filter(|q| q.state == QueueState::Failed)
                .count(),
            pending_flag_changes: self.store.pending_flag_changes.len(),
            pending_expunges: self.store.pending_expunges.len(),
            pending_appends: self.store.pending_appends.len(),
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
            can_read: self.permissions.can_read,
            can_read_body: self.permissions.can_read_body,
            can_control: self.permissions.can_control,
            can_send: self.permissions.can_send,
            require_confirmation: self.permissions.require_confirmation,
        })
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read mail".into())
        }
    }

    fn summary(&self, m: &Message) -> MessageSummary {
        MessageSummary {
            id: m.id.clone(),
            folder_id: m.folder_id.clone(),
            from: m.from.full(),
            to: m
                .to
                .iter()
                .take(32)
                .map(|a| a.full().chars().take(320).collect())
                .collect(),
            subject: m.subject_display().chars().take(998).collect(),
            date_unix: m.date_unix,
            unread: m.is_unread(),
            flagged: m.flags.flagged,
            has_attachment: m.has_attachment(),
            labels: m.labels.iter().take(64).cloned().collect(),
            snippet: if self.permissions.can_read_body {
                m.snippet(120)
            } else {
                String::new()
            },
        }
    }

    pub fn list_folders(&self) -> Result<Vec<FolderView>, String> {
        self.read_gate()?;
        Ok(self
            .store
            .folders
            .iter()
            .map(|f| FolderView {
                id: f.id.clone(),
                account_id: f.account_id.clone(),
                name: f.name.clone(),
                kind: f.kind.as_str(),
                unread_count: self.store.unread_count(&f.id),
                message_count: self
                    .store
                    .messages
                    .iter()
                    .filter(|m| m.folder_id == f.id)
                    .count(),
            })
            .collect())
    }

    pub fn list_messages(&self, folder_id: &str) -> Result<Vec<MessageSummary>, String> {
        self.read_gate()?;
        if self.store.folder(folder_id).is_none() {
            return Err(format!("no folder with id {folder_id}"));
        }
        Ok(self
            .store
            .folder_messages(folder_id)
            .into_iter()
            .take(MAX_RESULTS)
            .map(|m| self.summary(m))
            .collect())
    }

    /// Search messages. Without `can_read_body` only metadata
    /// (subject, participants, labels) is matched, so search
    /// cannot be used as an oracle for body contents; with it,
    /// bodies are searched too and the search is audited.
    pub fn search_messages(
        &mut self,
        text: &str,
        folder_id: Option<&str>,
        unread_only: bool,
        now: i64,
    ) -> Result<Vec<MessageSummary>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "search_messages",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read mail".into());
        }
        if text.chars().count() > 1024 {
            return Err("search text exceeds 1024 characters".into());
        }
        let tokens: Vec<String> = text
            .to_lowercase()
            .split_whitespace()
            .take(crate::MAX_SEARCH_TOKENS)
            .map(str::to_string)
            .collect();
        let mut hits: Vec<&Message> = if self.permissions.can_read_body {
            self.store.search(&SearchQuery {
                text: text.to_string(),
                folder_id: folder_id.map(str::to_string),
                unread_only,
                ..SearchQuery::default()
            })
        } else {
            let mut out: Vec<&Message> = self
                .store
                .messages
                .iter()
                .filter(|m| folder_id.is_none_or(|f| m.folder_id == f))
                .filter(|m| !unread_only || m.is_unread())
                .filter(|m| {
                    if tokens.is_empty() {
                        return true;
                    }
                    let mut hay = m.subject.to_lowercase();
                    hay.push(' ');
                    hay.push_str(&m.from.display().to_lowercase());
                    hay.push(' ');
                    hay.push_str(&m.from.email.to_lowercase());
                    for a in m.to.iter().chain(m.cc.iter()) {
                        hay.push(' ');
                        hay.push_str(&a.display().to_lowercase());
                        hay.push(' ');
                        hay.push_str(&a.email.to_lowercase());
                    }
                    for l in &m.labels {
                        hay.push(' ');
                        hay.push_str(&l.to_lowercase());
                    }
                    tokens.iter().all(|t| hay.contains(t.as_str()))
                })
                .collect();
            out.sort_by(|a, b| b.date_unix.cmp(&a.date_unix).then_with(|| b.id.cmp(&a.id)));
            out
        };
        hits.truncate(MAX_RESULTS);
        let summaries: Vec<MessageSummary> = hits.iter().map(|m| self.summary(m)).collect();
        if self.permissions.can_read_body {
            self.log(
                now,
                "search_messages",
                format!(
                    "body-inclusive search {text:?}: {} messages returned",
                    summaries.len()
                ),
                true,
                "read-only",
            );
        }
        Ok(summaries)
    }

    /// Read one message in full. Sensitive: needs
    /// `can_read_body` and is audited either way.
    pub fn read_message(&mut self, id: &str, now: i64) -> Result<MessageView, String> {
        if !self.permissions.can_read_body {
            self.log(
                now,
                "read_message",
                format!("refused body read of {id}: no body permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read message bodies".into());
        }
        match self.store.message(id) {
            Some(m) => {
                let view = MessageView {
                    id: m.id.clone(),
                    folder_id: m.folder_id.clone(),
                    from: m.from.clone(),
                    to: m.to.clone(),
                    cc: m.cc.clone(),
                    subject: m.subject_display().to_string(),
                    date_unix: m.date_unix,
                    body_text: m.body_text.clone(),
                    unread: m.is_unread(),
                    flagged: m.flags.flagged,
                    attachments: m.attachments.clone(),
                    labels: m.labels.clone(),
                };
                self.log(
                    now,
                    "read_message",
                    format!("read body of {id} {:?}", view.subject),
                    true,
                    "read-only",
                );
                Ok(view)
            }
            None => {
                self.log(
                    now,
                    "read_message",
                    format!("no message {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no message with id {id}"))
            }
        }
    }

    /// Preview a Sieve script against one stored message
    /// (Leap-4). Needs `can_read`; a script with a `body` test
    /// also needs `can_read_body` (audited, like any body read),
    /// because evaluating it reads the body. Parse/validation
    /// problems come back as diagnostics, not a fake outcome.
    pub fn sieve_preview(
        &mut self,
        script_text: &str,
        message_id: &str,
        now: i64,
    ) -> Result<SievePreview, String> {
        self.read_gate()?;
        let script = match parse_sieve(script_text) {
            Ok(script) => script,
            Err(e) => {
                self.log(
                    now,
                    "sieve_preview",
                    format!("parse error: {e}"),
                    false,
                    "no state changed",
                );
                return Ok(SievePreview {
                    diagnostics: vec![e.to_string()],
                    outcome_lines: Vec::new(),
                    implicit_keep: false,
                    stopped: false,
                });
            }
        };
        fn uses_body(cmds: &[crate::sieve::SieveCommand]) -> bool {
            fn test(t: &SieveTest) -> bool {
                match t {
                    SieveTest::Body { .. } => true,
                    SieveTest::AllOf(ts) | SieveTest::AnyOf(ts) => ts.iter().any(test),
                    SieveTest::Not(t) => test(t),
                    _ => false,
                }
            }
            cmds.iter().any(|c| match c {
                crate::sieve::SieveCommand::If {
                    branches,
                    else_block,
                } => {
                    branches.iter().any(|(t, b)| test(t) || uses_body(b))
                        || else_block.as_deref().is_some_and(uses_body)
                }
                _ => false,
            })
        }
        if uses_body(&script.commands) && !self.permissions.can_read_body {
            self.log(
                now,
                "sieve_preview",
                "refused: body test needs body grant".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: sieve body test needs can_read_body".into());
        }
        let Some(msg) = self.store.message(message_id).cloned() else {
            self.log(
                now,
                "sieve_preview",
                format!("no message {message_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no message with id {message_id}"));
        };
        let mut diagnostics: Vec<String> = validate_sieve(&script)
            .iter()
            .map(|d| d.message.clone())
            .collect();
        let outcome = evaluate_sieve(&script, &msg, &SieveContext::default());
        diagnostics.extend(outcome.diagnostics.iter().cloned());
        self.log(
            now,
            "sieve_preview",
            format!(
                "preview against {:?}: {}",
                msg.subject_display(),
                outcome.describe().join("; ")
            ),
            true,
            "read-only preview; nothing filed or sent",
        );
        Ok(SievePreview {
            diagnostics,
            outcome_lines: outcome.describe(),
            implicit_keep: outcome.implicit_keep,
            stopped: outcome.stopped,
        })
    }

    /// Preview a CardDAV sync round statelessly (swoop):
    /// plan local vCards + persisted state against a server
    /// multistatus listing. Audited with counts only; contact
    /// details in the inputs are never logged.
    pub fn carddav_sync_preview(
        &mut self,
        local_vcards: &str,
        state_text: &str,
        listing_xml: &str,
        allow_deletes: bool,
        full_listing: bool,
        now: i64,
    ) -> Result<CardDavPreview, String> {
        self.read_gate()?;
        let fail = |api: &mut Self, msg: String| -> String {
            api.log(
                now,
                "carddav_sync_preview",
                msg.clone(),
                false,
                "no state changed",
            );
            msg
        };
        let state = CardDavState::parse(state_text)
            .map_err(|e| fail(self, format!("bad CardDAV state: {e}")))?;
        let listing = parse_card_listing(listing_xml)
            .map_err(|e| fail(self, format!("bad CardDAV listing: {e}")))?;
        let (contacts, _report) = parse_vcards(local_vcards);
        let mut book = AddressBook::new();
        for contact in contacts {
            // Duplicates/invalid are planner Skip rows, so a
            // refused add must not hide the contact: keep the
            // first and let the plan speak for the rest via
            // the listing/state side.
            let _ = book.add(contact, now);
        }
        let plan = plan_carddav_sync(
            &book,
            &state,
            &listing.cards,
            CardDavPlanOptions {
                allow_deletes,
                full_listing,
            },
        );
        let model = CardDavSyncModel::from_plan(&plan);
        let preview = CardDavPreview {
            summary: plan.summary(),
            action_lines: model.rows.iter().map(|r| r.a11y_label.clone()).collect(),
            conflicts: plan.count(crate::carddav::CardDavActionKind::Conflict),
            truncated: listing.truncated,
        };
        self.log(
            now,
            "carddav_sync_preview",
            format!("preview: {}", preview.summary),
            true,
            "read-only preview; nothing contacted or stored",
        );
        Ok(preview)
    }

    /// Generate a Sieve script from the store's local rules
    /// (Leap-4). The unmappable list is part of the result:
    /// a non-empty list means the script is not equivalent to
    /// the local rules. Nothing is uploaded (no ManageSieve
    /// transport in this facade).
    pub fn generate_sieve_from_rules(&mut self, now: i64) -> Result<GeneratedSieve, String> {
        self.read_gate()?;
        let folders: std::collections::HashMap<String, String> = self
            .store
            .folders
            .iter()
            .map(|f| (f.id.clone(), f.name.clone()))
            .collect();
        let generated = rules_to_sieve(&self.store.rules, |fid| folders.get(fid).cloned());
        self.log(
            now,
            "generate_sieve_from_rules",
            format!(
                "{} rules, {} unmappable item(s); script not uploaded",
                self.store.rules.len(),
                generated.unmapped.len()
            ),
            true,
            "read-only generation",
        );
        Ok(generated)
    }

    /// Resolve a caller-supplied filter rule set (JSON, see
    /// [`crate::filter_rules`]) or, when `None`, the stored
    /// legacy rules converted to the Leap-10 engine.
    fn resolve_filter_rules(&self, rules_json: Option<&str>) -> Result<FilterRuleSet, String> {
        match rules_json {
            Some(text) => FilterRuleSet::import_json(text),
            None => Ok(FilterRuleSet::from_legacy(&self.store.rules)),
        }
    }

    /// Validate a filter rule set (Leap-10): structural
    /// errors, contradictions, potential conflicts, and
    /// store-aware folder checks. Read-only; nothing is
    /// stored or applied, and a supplied set is never saved
    /// into the store (no stored-rules mutation verb exists).
    pub fn filter_rules_validate(
        &mut self,
        rules_json: Option<&str>,
        now: i64,
    ) -> Result<Vec<RuleDiagnostic>, String> {
        self.read_gate()?;
        let set = self.resolve_filter_rules(rules_json)?;
        let diagnostics = set.validate_against_store(&self.store);
        self.log(
            now,
            "filter_rules_validate",
            format!(
                "{} rules, {} diagnostic(s); nothing stored or applied",
                set.rules.len(),
                diagnostics.len()
            ),
            true,
            "read-only validation",
        );
        Ok(diagnostics)
    }

    /// Dry-run a filter rule set against one stored message
    /// (Leap-10), the default way to use rules through this
    /// facade: per-condition explanations and planned
    /// actions, nothing mutated. A set with a body condition
    /// also needs `can_read_body` (audited), like Sieve body
    /// tests, because evaluating it reads the body.
    pub fn filter_rules_dry_run(
        &mut self,
        rules_json: Option<&str>,
        message_id: &str,
        now: i64,
    ) -> Result<FilterEvaluation, String> {
        self.read_gate()?;
        let set = self.resolve_filter_rules(rules_json)?;
        if set.uses_body() && !self.permissions.can_read_body {
            self.log(
                now,
                "filter_rules_dry_run",
                "refused: body condition needs body grant".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: filter body condition needs can_read_body".into());
        }
        let Some(msg) = self.store.message(message_id).cloned() else {
            self.log(
                now,
                "filter_rules_dry_run",
                format!("no message {message_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no message with id {message_id}"));
        };
        let evaluation = set.evaluate(&msg, &self.store.folders);
        self.log(
            now,
            "filter_rules_dry_run",
            format!(
                "dry-run against {:?}: {} rule(s) matched, {} planned action(s); nothing applied",
                msg.subject_display(),
                evaluation.matched_rule_ids.len(),
                evaluation.planned_actions.len()
            ),
            true,
            "read-only dry-run; nothing filed, sent, or deleted",
        );
        Ok(evaluation)
    }

    /// Apply a filter rule set to one stored message
    /// (Leap-10). Control-gated like other mutations
    /// (confirmation per permissions); a body condition also
    /// needs `can_read_body`. Forward actions stay plans:
    /// this facade never queues or sends forwarded mail, and
    /// delete actions go to Trash only.
    pub fn filter_rules_apply(
        &mut self,
        rules_json: Option<&str>,
        message_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<ApplyReport, String> {
        self.gate("filter_rules_apply", confirmed, now)?;
        let set = self.resolve_filter_rules(rules_json)?;
        if set.uses_body() && !self.permissions.can_read_body {
            self.log(
                now,
                "filter_rules_apply",
                "refused: body condition needs body grant".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: filter body condition needs can_read_body".into());
        }
        let subject = self.subject_of(message_id);
        match set.apply(&mut self.store, message_id, ApplyOptions::default()) {
            Ok(report) => {
                self.log(
                    now,
                    "filter_rules_apply",
                    format!(
                        "applied to {subject:?}: {} executed, {} failed, {} forward plan(s) not sent",
                        report.executed.len(),
                        report.failed.len(),
                        report.forward_plans.len()
                    ),
                    true,
                    "move back / unflag / remove tags to undo; forward plans sent nothing",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "filter_rules_apply",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Export the stored rules as Leap-10 filter-rules JSON
    /// (read-only; importing into the store is deliberately
    /// not an agent verb).
    pub fn filter_rules_export(&mut self, now: i64) -> Result<String, String> {
        self.read_gate()?;
        let json = FilterRuleSet::from_legacy(&self.store.rules).export_json();
        self.log(
            now,
            "filter_rules_export",
            format!("{} stored rule(s) exported as JSON", self.store.rules.len()),
            true,
            "read-only export",
        );
        Ok(json)
    }

    /// Plan a vacation reply for one stored message (Leap-6).
    /// Read-only: applies RFC 5230/3834 suppression (incoming
    /// `Auto-Submitted`, list mail, automated/own sender,
    /// `:days` window from the store ledger). `Err` carries
    /// the suppression reason. Nothing is queued or sent.
    pub fn vacation_plan(
        &mut self,
        message_id: &str,
        days: Option<u32>,
        subject: Option<&str>,
        text: &str,
        now: i64,
    ) -> Result<crate::sieve::VacationReplyDraft, String> {
        self.read_gate()?;
        let Some(msg) = self.store.message(message_id).cloned() else {
            return Err(format!("no message with id {message_id}"));
        };
        let own: Vec<&str> = self
            .store
            .accounts
            .iter()
            .map(|a| a.email.as_str())
            .collect();
        let last = self.store.vacation_replies.last_reply_unix(&msg.from.email);
        match crate::sieve::plan_vacation_reply(days, subject, text, &msg, &own, last, now) {
            Ok(plan) => {
                self.log(
                    now,
                    "vacation_plan",
                    format!("vacation reply to {:?} planned (not queued)", plan.to),
                    true,
                    "read-only plan; nothing queued or sent",
                );
                Ok(plan)
            }
            Err(suppressed) => {
                self.log(
                    now,
                    "vacation_plan",
                    format!("vacation reply suppressed: {suppressed}"),
                    false,
                    "no state changed",
                );
                Err(suppressed.to_string())
            }
        }
    }

    /// Queue a vacation reply to the Outbox (Leap-6). Needs
    /// `can_send` and always explicit confirmation, like
    /// `queue_draft`; the reply is queued, never sent by this
    /// facade. On success the sender is recorded in the
    /// suppression ledger so the `:days` window holds.
    pub fn queue_vacation_reply(
        &mut self,
        message_id: &str,
        days: Option<u32>,
        subject: Option<&str>,
        text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<OutboxEntry, String> {
        if !self.permissions.can_send {
            self.log(
                now,
                "queue_vacation_reply",
                "refused: no send permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not send or queue mail".into());
        }
        if !confirmed {
            self.log(
                now,
                "queue_vacation_reply",
                "refused: confirmation required (always for sending)".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let plan = self.vacation_plan(message_id, days, subject, text, now)?;
        let account_id = self
            .store
            .message(message_id)
            .map(|m| m.account_id.clone())
            .ok_or_else(|| format!("no message with id {message_id}"))?;
        let id = format!("agent-vacation-{}", self.next_draft);
        self.next_draft += 1;
        let draft = crate::sieve::vacation_reply_draft(&plan, &id, &account_id, now);
        self.store.drafts.push(draft);
        let entry = self.queue_draft(&id, true, now)?;
        self.store.vacation_replies.record(&plan.to, now);
        self.log(
            now,
            "queue_vacation_reply",
            format!(
                "vacation reply to {:?} queued in Outbox (not sent); suppression ledger updated",
                plan.to
            ),
            true,
            "trash the queued Outbox message to undo",
        );
        Ok(entry)
    }

    /// Run the automatic vacation trigger (Leap-7) over the
    /// store's Inbox mail using the stored
    /// [`crate::sieve::VacationConfig`]. Needs `can_send` and
    /// always explicit confirmation (it queues replies);
    /// queued replies go to the Outbox, never sent here, and
    /// the suppression ledger makes re-runs idempotent.
    /// Returns the trigger report naming every decision.
    pub fn run_vacation_trigger(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::sieve::VacationTriggerReport, String> {
        if !self.permissions.can_send {
            self.log(
                now,
                "run_vacation_trigger",
                "refused: no send permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not send or queue mail".into());
        }
        if !confirmed {
            self.log(
                now,
                "run_vacation_trigger",
                "refused: confirmation required (always for sending)".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let inbox_ids: Vec<String> = self
            .store
            .folders
            .iter()
            .filter(|f| f.kind == FolderKind::Inbox)
            .map(|f| f.id.clone())
            .collect();
        let messages: Vec<crate::Message> = self
            .store
            .messages
            .iter()
            .filter(|m| inbox_ids.contains(&m.folder_id))
            .cloned()
            .collect();
        let own: Vec<String> = self
            .store
            .accounts
            .iter()
            .map(|a| a.email.clone())
            .collect();
        let own_refs: Vec<&str> = own.iter().map(|e| e.as_str()).collect();
        let account_id = self
            .store
            .accounts
            .first()
            .map(|a| a.id.clone())
            .unwrap_or_default();
        let config = self.store.vacation.clone();
        let mut ledger = std::mem::take(&mut self.store.vacation_replies);
        let mut next = self.next_draft;
        let (drafts, mut report) = crate::sieve::run_vacation_trigger(
            &config,
            &messages,
            &own_refs,
            &mut ledger,
            &account_id,
            now,
            || {
                next += 1;
                format!("agent-vacation-{next}")
            },
        );
        self.next_draft = next;
        self.store.vacation_replies = ledger;
        let mut queued = 0usize;
        for draft in drafts {
            let id = draft.id.clone();
            let recipient = draft.to.first().cloned().unwrap_or_default();
            self.store.drafts.push(draft);
            match self.queue_draft(&id, true, now) {
                Ok(_) => queued += 1,
                Err(e) => {
                    // Never claim queued when queueing failed;
                    // the ledger entry stands (conservative:
                    // no duplicate auto-reply), named here.
                    report.queued.retain(|(_, to)| to != &recipient);
                    report.suppressed.push((id, format!("queue failed: {e}")));
                }
            }
        }
        self.log(
            now,
            "run_vacation_trigger",
            format!(
                "vacation trigger: {queued} queued to Outbox (not sent), {} suppressed, {} skipped{}",
                report.suppressed.len(), report.skipped,
                report.inactive.as_deref().map(|r| format!("; inactive: {r}")).unwrap_or_default()
            ),
            true,
            "trash queued Outbox messages to undo",
        );
        Ok(report)
    }

    /// Plan a snooze / send-later deferral (Leap-11): preset
    /// through quiet-hours/workday policy in a caller-supplied
    /// zone table, with every adjustment reported. Read-only
    /// and audited; nothing is queued, woken, or sent.
    pub fn plan_deferral(
        &mut self,
        kind: DeferKind,
        preset: DeferPreset,
        clock: &ZoneClock,
        policy: &DeferPolicy,
        now: i64,
    ) -> Result<PlannedDeferral, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_deferral",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        match plan_deferral(kind, preset, now, clock, policy) {
            Ok(plan) => {
                self.log(now, "plan_deferral", plan.summary(), true, "read-only plan");
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "plan_deferral",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Plan and record a deferral (Leap-11) in the store's
    /// existing snooze / scheduled-send queue, so the GUI
    /// drains it on its normal tick. The target must exist (a
    /// message for snooze, a draft for send-later); a scheduled
    /// send is still a draft, never shown as sent.
    #[allow(clippy::too_many_arguments)]
    pub fn schedule_deferral(
        &mut self,
        kind: DeferKind,
        target_id: &str,
        preset: DeferPreset,
        clock: &ZoneClock,
        policy: &DeferPolicy,
        confirmed: bool,
        now: i64,
    ) -> Result<PlannedDeferral, String> {
        self.gate("schedule_deferral", confirmed, now)?;
        let exists = match kind {
            DeferKind::Snooze => self.store.message(target_id).is_some(),
            DeferKind::SendLater => self.store.drafts.iter().any(|d| d.id == target_id),
        };
        if !exists {
            let what = match kind {
                DeferKind::Snooze => "message",
                DeferKind::SendLater => "draft",
            };
            let e = format!("no {what} with id {target_id}");
            self.log(
                now,
                "schedule_deferral",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let plan = match plan_deferral(kind, preset, now, clock, policy) {
            Ok(plan) => plan,
            Err(e) => {
                self.log(
                    now,
                    "schedule_deferral",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                return Err(e.to_string());
            }
        };
        let recorded = match kind {
            DeferKind::Snooze => {
                self.store.snoozed.snooze(target_id, plan.due_unix);
                true
            }
            DeferKind::SendLater => {
                self.store
                    .scheduled_sends
                    .schedule(target_id, plan.due_unix, now)
            }
        };
        if !recorded {
            let e = "scheduled-send queue refused the planned instant".to_string();
            self.log(
                now,
                "schedule_deferral",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        self.log(
            now,
            "schedule_deferral",
            format!("{} for {target_id}: {}", kind.label(), plan.summary()),
            true,
            "cancel_deferral undoes this",
        );
        Ok(plan)
    }

    /// Cancel a recorded snooze / scheduled send (Leap-11).
    pub fn cancel_deferral(
        &mut self,
        kind: DeferKind,
        target_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("cancel_deferral", confirmed, now)?;
        let cancelled = match kind {
            DeferKind::Snooze => self.store.snoozed.unsnooze(target_id),
            DeferKind::SendLater => self.store.scheduled_sends.cancel(target_id),
        };
        self.log(
            now,
            "cancel_deferral",
            format!(
                "{} for {target_id}: {}",
                kind.label(),
                if cancelled {
                    "cancelled"
                } else {
                    "nothing pending"
                }
            ),
            cancelled,
            "schedule_deferral re-creates it",
        );
        Ok(cancelled)
    }

    /// Both deferral queues as one ordered list (Leap-11):
    /// due, then priority, then insertion. Read-only.
    pub fn list_deferrals(&self) -> Result<Vec<DeferralEntry>, String> {
        self.read_gate()?;
        let queue = DeferralQueue::from_existing(&self.store.snoozed, &self.store.scheduled_sends);
        Ok(queue.pending().into_iter().cloned().collect())
    }

    /// Conversation threading plan (Leap-12): reply trees from
    /// References/In-Reply-To with missing-parent placeholders,
    /// cycle protection, subject fallback, and unread/flag
    /// rollups, over one folder or the whole store. Read-only
    /// and audited; headers/metadata only, never bodies.
    pub fn plan_conversation_threads(
        &mut self,
        folder_id: Option<&str>,
        config: &ThreadingConfig,
        now: i64,
    ) -> Result<ThreadPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_conversation_threads",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let messages: Vec<&Message> = self
            .store
            .messages
            .iter()
            .filter(|m| folder_id.is_none_or(|f| m.folder_id == f))
            .collect();
        let plan = plan_threads_from_messages(&messages, config);
        self.log(
            now,
            "plan_conversation_threads",
            plan.summary(),
            true,
            "read-only plan",
        );
        Ok(plan)
    }

    /// Message safety assessment (Leap-14): attachment risk,
    /// link/phishing heuristics, and sender-spoof signals with
    /// reasons. Read-only and audited. Link scanning reads the
    /// body, so without `can_read_body` only attachment and
    /// sender metadata are assessed and the summary says so.
    pub fn assess_message_safety(
        &mut self,
        message_id: &str,
        now: i64,
    ) -> Result<MessageSafety, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "assess_message_safety",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let Some(message) = self.store.messages.iter().find(|m| m.id == message_id) else {
            return Err(format!("message not found: {message_id}"));
        };
        let mut scoped = message.clone();
        let body_scanned = self.permissions.can_read_body;
        if !body_scanned {
            scoped.body_text.clear();
            scoped.body_html = None;
        }
        let mut report = assess_message_safety(&scoped);
        if !body_scanned {
            report
                .summary
                .push_str("; body links not scanned (no body permission)");
        }
        self.log(
            now,
            "assess_message_safety",
            report.summary.clone(),
            true,
            "read-only assessment",
        );
        Ok(report)
    }

    /// Retention dry run (Leap-13): what the supplied policies
    /// would archive/trash/review, what is protected and why, and
    /// the quota projection (reclaimed only after a user expunge).
    /// Read-only and audited; metadata only, nothing moved.
    pub fn retention_plan(
        &mut self,
        policies: &[RetentionPolicy],
        config: &RetentionConfig,
        now: i64,
    ) -> Result<RetentionPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "retention_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let plan = plan_retention(&self.store, policies, config);
        self.log(
            now,
            "retention_plan",
            plan.summary(),
            true,
            "read-only plan",
        );
        Ok(plan)
    }

    /// Mailbox storage breakdown (Leap-13): totals, age buckets,
    /// top folders/sender domains, largest messages. Read-only
    /// and audited; metadata only, bodies never read.
    pub fn storage_report(
        &mut self,
        at_unix: i64,
        top_n: usize,
        now: i64,
    ) -> Result<StorageReport, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "storage_report",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let report = storage_report(&self.store, at_unix, top_n);
        self.log(
            now,
            "storage_report",
            report.summary(),
            true,
            "read-only report",
        );
        Ok(report)
    }

    /// Outbox drain plan (Leap-14): which queued messages would
    /// release now, which wait (undo window / backoff / auth
    /// hold), which defer under batch caps, and which
    /// dead-letter, each with a reason. Read-only and audited;
    /// metadata only, nothing sent and no state changed — the
    /// existing drain path applies plans, this facade has no
    /// SMTP transport.
    pub fn plan_outbox_drain(
        &mut self,
        policy: &OutboxPolicy,
        now: i64,
    ) -> Result<OutboxPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_outbox_drain",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let snapshots = snapshots_from_queue(&self.store.outbox_queue);
        match plan_outbox(&snapshots, policy, now) {
            Ok(plan) => {
                self.log(
                    now,
                    "plan_outbox_drain",
                    plan.summary(),
                    true,
                    "read-only plan",
                );
                Ok(plan)
            }
            Err(e) => {
                let msg = e.to_string();
                self.log(
                    now,
                    "plan_outbox_drain",
                    format!("refused: {msg}"),
                    false,
                    "no state changed",
                );
                Err(msg)
            }
        }
    }

    /// Interpret a caller-supplied IMAP capability list (and
    /// ENABLE-confirmed set) as a session profile: rev1/rev2
    /// state, folded-in extensions, REPLACE availability and
    /// RFC 9738 limits with a batch plan for `batch_total`
    /// messages at the caller's chunk size. Stateless and
    /// read-only: no server is contacted and this facade
    /// holds no credentials; the capability text is bounded
    /// and never echoed back verbatim.
    pub fn plan_imap_session(
        &mut self,
        capabilities: &str,
        enabled: &str,
        batch_total: usize,
        chunk: usize,
        now: i64,
    ) -> Result<crate::imap_rev2::ImapSessionProfile, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_imap_session",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if capabilities.len() > 8192 || enabled.len() > 2048 {
            let msg = "capability text exceeds the plan_imap_session bound".to_string();
            self.log(
                now,
                "plan_imap_session",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let caps: Vec<String> = capabilities
            .split_whitespace()
            .take(256)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let enabled: Vec<String> = enabled
            .split_whitespace()
            .take(64)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let profile = crate::imap_rev2::session_profile(&caps, &enabled);
        let batches = profile.limits.plan_batches(
            crate::imap_rev2::LimitKind::Save,
            batch_total,
            chunk.max(1),
        );
        self.log(
            now,
            "plan_imap_session",
            format!("{}; save batches {:?}", profile.summary(), batches),
            true,
            "read-only plan",
        );
        Ok(profile)
    }

    /// Server-reported mailbox quota (Leap-15): the snapshots
    /// the sync cycle last fetched (RFC 2087/9208), with
    /// pressure and staleness in each summary. Read-only and
    /// audited; empty means quota is unknown for the account
    /// (server does not advertise QUOTA, or never synced) —
    /// never presented as "ok". This facade holds no transport,
    /// so it cannot fetch quota live.
    pub fn mailbox_quota(
        &mut self,
        account_id: &str,
        now: i64,
    ) -> Result<Vec<QuotaSnapshot>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "mailbox_quota",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let snapshots: Vec<QuotaSnapshot> = self
            .store
            .quota
            .for_account(account_id)
            .into_iter()
            .cloned()
            .collect();
        let detail = if snapshots.is_empty() {
            format!("quota unknown for account {account_id}")
        } else {
            snapshots
                .iter()
                .map(|s| s.summary(now))
                .collect::<Vec<_>>()
                .join("; ")
        };
        self.log(now, "mailbox_quota", detail, true, "read-only report");
        Ok(snapshots)
    }

    /// Leap-24: cached JMAP VacationResponse singleton
    /// (last fetched by a sync cycle or dialog refresh)
    /// plus any queued update. Read-only and audited;
    /// `known: false` means never fetched, never assumed
    /// disabled. This facade holds no transport, so it
    /// cannot fetch live.
    pub fn vacation_response(
        &mut self,
        account_id: &str,
        now: i64,
    ) -> Result<VacationResponseView, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "vacation_response",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let account = self.store.account(account_id);
        let jmap = account.and_then(|a| a.jmap.as_ref());
        let view = VacationResponseView {
            account_id: account_id.to_string(),
            is_jmap: jmap.is_some(),
            known: jmap.is_some_and(|j| j.vacation.is_some()),
            vacation: jmap.and_then(|j| j.vacation.clone()),
            fetched_unix: jmap.and_then(|j| j.vacation_fetched_unix),
            pending: self
                .store
                .pending_vacation
                .iter()
                .find(|p| p.account_id == account_id)
                .cloned(),
        };
        let detail = match (&view.vacation, &view.pending) {
            (Some(v), Some(_)) => format!("{}; update queued, not applied", v.summary()),
            (Some(v), None) => v.summary(),
            (None, Some(_)) => "vacation response never fetched; update queued, not applied".into(),
            (None, None) => {
                if view.is_jmap {
                    "vacation response unknown for this account (never fetched)".into()
                } else {
                    "not a JMAP account; no VacationResponse".into()
                }
            }
        };
        self.log(now, "vacation_response", detail, true, "read-only report");
        Ok(view)
    }

    /// Leap-24: queue a VacationResponse update for the
    /// next JMAP sync cycle. Needs `can_send` (it changes
    /// what the server sends on the user's behalf) and
    /// always explicit confirmation. The update is queued,
    /// never reported applied; the sync cycle pushes it
    /// with `ifInState` and names conflicts. Returns the
    /// previously queued update so the caller can undo.
    pub fn queue_vacation_response(
        &mut self,
        account_id: &str,
        vacation: JmapVacation,
        confirmed: bool,
        now: i64,
    ) -> Result<Option<PendingVacation>, String> {
        let refuse = |api: &mut Self, msg: String| -> String {
            api.log(
                now,
                "queue_vacation_response",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            msg
        };
        if !self.permissions.can_send {
            return Err(refuse(
                self,
                "permission denied: changing the vacation reply needs the send grant".into(),
            ));
        }
        if !confirmed {
            return Err(refuse(
                self,
                "confirmation required: queueing a vacation reply change always confirms".into(),
            ));
        }
        let Some(account) = self.store.account(account_id) else {
            return Err(refuse(self, format!("unknown account {account_id}")));
        };
        if account.jmap.is_none() {
            return Err(refuse(
                self,
                "not a JMAP account; VacationResponse is unavailable (local vacation rules are separate)".into(),
            ));
        }
        if vacation.enabled
            && vacation
                .text_body
                .as_deref()
                .is_none_or(|b| b.trim().is_empty())
            && vacation
                .html_body
                .as_deref()
                .is_none_or(|b| b.trim().is_empty())
        {
            return Err(refuse(
                self,
                "vacation reply is enabled but has no message body".into(),
            ));
        }
        if let (Some(from), Some(to)) = (&vacation.from_date, &vacation.to_date) {
            if to <= from {
                return Err(refuse(
                    self,
                    "vacation toDate must be after fromDate".into(),
                ));
            }
        }
        let summary = vacation.summary();
        let previous = self
            .store
            .queue_vacation_response(account_id, vacation, now);
        self.log(
            now,
            "queue_vacation_response",
            format!("{summary}; queued for the next JMAP sync, not applied"),
            true,
            "cancel or replace the queued update",
        );
        Ok(previous)
    }

    /// Leap-24: queued local flag/move/delete edits on
    /// JMAP mail that have not reached the server yet,
    /// with attempt counts and last named failure/conflict.
    /// Read-only and audited.
    pub fn pending_jmap_edits(
        &mut self,
        account_id: &str,
        now: i64,
    ) -> Result<Vec<PendingJmapEdit>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "pending_jmap_edits",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let edits: Vec<PendingJmapEdit> = self
            .store
            .pending_jmap_edits_for(account_id)
            .into_iter()
            .cloned()
            .collect();
        self.log(
            now,
            "pending_jmap_edits",
            format!(
                "{} pending JMAP edit(s) for account {account_id}",
                edits.len()
            ),
            true,
            "read-only report",
        );
        Ok(edits)
    }

    /// Leap-25: the HTTPS host-pinned autodiscovery plan
    /// for an address (autoconfig + Autodiscover candidates,
    /// SRV names listed; live SRV lookup is GUI-only). Stateless, no
    /// network, no credentials; audited because the address
    /// is personal data.
    pub fn autodiscovery_plan(
        &mut self,
        email: &str,
        now: i64,
    ) -> Result<crate::autodiscovery::DiscoveryPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "autodiscovery_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        match crate::autodiscovery::plan_discovery(email) {
            Ok(plan) => {
                self.log(
                    now,
                    "autodiscovery_plan",
                    format!(
                        "{} candidates for domain {}",
                        plan.candidates.len(),
                        plan.domain
                    ),
                    true,
                    "read-only plan; nothing contacted",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "autodiscovery_plan",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Leap-25: parse a supplied autoconfig or Autodiscover
    /// document (stateless; the facade has no transport, so
    /// live discovery stays in the GUI account dialog).
    /// `source` is "autoconfig" or "autodiscover". A
    /// redirect document is reported as an error naming the
    /// redirect, never followed here.
    pub fn parse_discovery_document(
        &mut self,
        source: &str,
        email: &str,
        document: &str,
        now: i64,
    ) -> Result<crate::autodiscovery::DiscoveryResult, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "parse_discovery_document",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let parsed = match source {
            "autoconfig" => crate::autodiscovery::parse_autoconfig(
                document.as_bytes(),
                email,
                "supplied document",
            ),
            "autodiscover" => match crate::autodiscovery::parse_autodiscover(
                document.as_bytes(),
                email,
                "supplied document",
            ) {
                Ok(Ok(result)) => Ok(result),
                Ok(Err(crate::autodiscovery::AutodiscoverRedirect::Address(addr))) => Err(format!(
                    "Autodiscover redirectAddr to {addr}; not followed by this facade"
                )),
                Ok(Err(crate::autodiscovery::AutodiscoverRedirect::Url(url))) => Err(format!(
                    "Autodiscover redirectUrl to {url}; not followed by this facade"
                )),
                Err(e) => Err(e),
            },
            other => Err(format!(
                "unknown discovery source {other:?}; use autoconfig or autodiscover"
            )),
        };
        match &parsed {
            Ok(result) => self.log(
                now,
                "parse_discovery_document",
                format!(
                    "{} server(s) from {}",
                    result.servers.len(),
                    result.source.label()
                ),
                true,
                "read-only parse; nothing contacted or saved",
            ),
            Err(e) => self.log(
                now,
                "parse_discovery_document",
                format!("refused: {e}"),
                false,
                "no state changed",
            ),
        }
        parsed
    }

    /// URLAUTH (RFC 4467) minting plan: validate a GENURLAUTH
    /// rump + mechanism and report the access/expiry warnings
    /// a human should see before a pawn ticket is created.
    /// Stateless and read-gated; nothing is minted, contacted,
    /// or stored, and the audit entry carries only the
    /// redacted rump. Bus catalog wiring is owed outside this
    /// crate, like the other stateless planners.
    pub fn plan_urlauth(
        &mut self,
        rump_url: &str,
        mechanism: &str,
        now: i64,
    ) -> Result<crate::imap_urlauth::UrlAuthPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_urlauth",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        match crate::imap_urlauth::plan_urlauth(rump_url, mechanism, now) {
            Ok(plan) => {
                self.log(
                    now,
                    "plan_urlauth",
                    format!(
                        "access {} via {}, {} warning(s), rump {}",
                        plan.access.as_str(),
                        plan.mechanism,
                        plan.warnings.len(),
                        plan.redacted_rump
                    ),
                    true,
                    "read-only plan; nothing minted or contacted",
                );
                Ok(plan)
            }
            Err(e) => {
                let e = e.to_string();
                self.log(
                    now,
                    "plan_urlauth",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    // ---------- Leap-26 contacts / delivery / ARC / CardDAV ----------

    /// Search the persisted address book. Contact addresses
    /// and phones are personal data: read-gated and audited
    /// (audit carries counts only, never addresses).
    pub fn search_contacts(
        &mut self,
        query: &str,
        now: i64,
    ) -> Result<Vec<crate::contacts::Contact>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "search_contacts",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if query.chars().count() > 512 {
            return Err("contact search query too long (max 512 characters)".into());
        }
        let hits: Vec<crate::contacts::Contact> = self
            .store
            .address_book
            .search(query)
            .into_iter()
            .take(MAX_RESULTS)
            .cloned()
            .collect();
        self.log(
            now,
            "search_contacts",
            format!("{} contact(s) returned", hits.len()),
            true,
            "read-only",
        );
        Ok(hits)
    }

    /// Add a contact (control-gated). Duplicate e-mail is
    /// refused by the address book, never merged silently.
    /// Returns the stored contact (with its assigned id) so
    /// the host can undo by deleting it.
    pub fn add_contact(
        &mut self,
        contact: crate::contacts::Contact,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::contacts::Contact, String> {
        self.gate("add_contact", confirmed, now)?;
        match self.store.address_book.add(contact, now) {
            Ok(id) => {
                let stored = self
                    .store
                    .address_book
                    .contact(&id)
                    .cloned()
                    .expect("just added");
                self.log(
                    now,
                    "add_contact",
                    format!("contact {id} added"),
                    true,
                    "delete the contact to undo",
                );
                Ok(stored)
            }
            Err(e) => {
                let msg = e.to_string();
                self.log(
                    now,
                    "add_contact",
                    "refused: invalid or duplicate contact".into(),
                    false,
                    "no state changed",
                );
                Err(msg)
            }
        }
    }

    /// Replace a contact (control-gated). Returns the
    /// previous contact for undo.
    pub fn update_contact(
        &mut self,
        contact: crate::contacts::Contact,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::contacts::Contact, String> {
        self.gate("update_contact", confirmed, now)?;
        let previous = self.store.address_book.contact(&contact.id).cloned();
        let Some(previous) = previous else {
            let msg = format!("no contact {}", contact.id);
            self.log(
                now,
                "update_contact",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        match self.store.address_book.update(contact, now) {
            Ok(()) => {
                self.log(
                    now,
                    "update_contact",
                    format!("contact {} updated", previous.id),
                    true,
                    "restore the previous contact to undo",
                );
                Ok(previous)
            }
            Err(e) => {
                let msg = e.to_string();
                self.log(
                    now,
                    "update_contact",
                    "refused: invalid or duplicate contact".into(),
                    false,
                    "no state changed",
                );
                Err(msg)
            }
        }
    }

    /// Delete a contact. Always confirms, even when the host
    /// disabled confirmation for ordinary control actions.
    /// Returns the deleted contact for undo.
    pub fn delete_contact(
        &mut self,
        id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::contacts::Contact, String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "delete_contact",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if !confirmed {
            self.log(
                now,
                "delete_contact",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let Some(existing) = self.store.address_book.contact(id).cloned() else {
            let msg = format!("no contact {id}");
            self.log(
                now,
                "delete_contact",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        self.store.address_book.remove(id);
        self.log(
            now,
            "delete_contact",
            format!("contact {id} deleted"),
            true,
            "re-add the returned contact to undo",
        );
        Ok(existing)
    }

    /// DSN/MDN delivery reports for an account (Leap-26
    /// delivery center). Recipient addresses ride along, so
    /// this is read-gated and audited with counts only.
    /// Nothing is resent, suppressed, or deleted.
    pub fn delivery_reports(
        &mut self,
        account_id: &str,
        now: i64,
    ) -> Result<Vec<crate::delivery::DeliveryReport>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "delivery_reports",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !self.store.accounts.iter().any(|a| a.id == account_id) {
            let msg = format!("no account with id {account_id}");
            self.log(
                now,
                "delivery_reports",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let reports: Vec<_> = crate::delivery::delivery_reports(&self.store, account_id)
            .into_iter()
            .take(MAX_RESULTS)
            .collect();
        self.log(
            now,
            "delivery_reports",
            format!("{} delivery report(s) listed", reports.len()),
            true,
            "read-only; nothing resent",
        );
        Ok(reports)
    }

    /// ARC chain assessment for one message (Leap-26).
    /// Structural only: signatures are not cryptographically
    /// verified and a valid chain is never authentication.
    /// `None` when the message carried no ARC headers.
    pub fn arc_assessment(
        &mut self,
        id: &str,
        now: i64,
    ) -> Result<Option<crate::delivery::ArcAssessment>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "arc_assessment",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let Some(message) = self.store.message(id) else {
            let msg = format!("no message with id {id}");
            self.log(
                now,
                "arc_assessment",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        let assessment = crate::delivery::assess_arc(message);
        self.log(
            now,
            "arc_assessment",
            format!(
                "message {id}: {}",
                if assessment.is_some() {
                    "ARC chain assessed (structural only)"
                } else {
                    "no ARC headers"
                }
            ),
            true,
            "read-only",
        );
        Ok(assessment)
    }

    /// Cryptographic ARC verification (Leap-27, RFC 8617)
    /// over caller-supplied raw message bytes. Stored mail
    /// has no raw bytes, so this never upgrades the
    /// structural `arc_assessment`. TXT records come from
    /// the caller, or from system DNS only when
    /// `fetch_dns` is explicitly set (unauthenticated DNS;
    /// no DNSSEC). Audit records verdict + counts only,
    /// never message content.
    pub fn arc_verify(
        &mut self,
        raw_message: &[u8],
        txt_records: &std::collections::BTreeMap<String, String>,
        fetch_dns: bool,
        now: i64,
    ) -> Result<crate::arc_verify::ArcCryptoReport, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "arc_verify",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if raw_message.len() > crate::arc_verify::MAX_ARC_VERIFY_MESSAGE_BYTES {
            let msg = "raw message exceeds the ARC verification size cap".to_string();
            self.log(
                now,
                "arc_verify",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let mut records = txt_records.clone();
        let mut dns_note = String::new();
        if fetch_dns {
            use crate::srv::TxtResolver;
            let resolver = crate::srv::SystemSrvResolver::default();
            for name in crate::arc_verify::arc_key_names(raw_message) {
                if records.contains_key(&name) {
                    continue;
                }
                match resolver.lookup_txt(&name) {
                    Ok(found) => {
                        if let Some(record) = found.into_iter().next() {
                            records.insert(name, record);
                        }
                    }
                    Err(e) => dns_note = format!("; DNS lookup failed: {e}"),
                }
            }
        }
        let mut report = crate::arc_verify::verify_arc_chain(raw_message, &records);
        if !dns_note.is_empty() {
            report
                .warnings
                .push(dns_note.trim_start_matches("; ").to_string());
        }
        self.log(
            now,
            "arc_verify",
            format!(
                "ARC verdict {} ({} instance check(s), {} key record(s){})",
                report.verdict.as_str(),
                report.instances.len(),
                records.len(),
                if fetch_dns { ", DNS fetched" } else { "" }
            ),
            true,
            "read-only",
        );
        Ok(report)
    }

    /// Cryptographic DKIM verification (Leap-28, RFC 6376)
    /// over caller-supplied raw bytes, mirroring `arc_verify`:
    /// keys caller-supplied or DNS only on explicit request
    /// (unauthenticated DNS, no DNSSEC), alignment with From
    /// reported separately from signature validity, audit
    /// records verdict + counts only.
    pub fn dkim_verify(
        &mut self,
        raw_message: &[u8],
        txt_records: &std::collections::BTreeMap<String, String>,
        fetch_dns: bool,
        now: i64,
    ) -> Result<crate::dkim_verify::DkimReport, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "dkim_verify",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if raw_message.len() > crate::arc_verify::MAX_ARC_VERIFY_MESSAGE_BYTES {
            let msg = "raw message exceeds the DKIM verification size cap".to_string();
            self.log(
                now,
                "dkim_verify",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let mut records = txt_records.clone();
        let mut dns_note = String::new();
        if fetch_dns {
            use crate::srv::TxtResolver;
            let resolver = crate::srv::SystemSrvResolver::default();
            for name in crate::dkim_verify::dkim_key_names(raw_message) {
                if records.contains_key(&name) {
                    continue;
                }
                match resolver.lookup_txt(&name) {
                    Ok(found) => {
                        if let Some(record) = found.into_iter().next() {
                            records.insert(name, record);
                        }
                    }
                    Err(e) => dns_note = format!("DNS lookup failed: {e}"),
                }
            }
        }
        let mut report = crate::dkim_verify::verify_dkim(raw_message, &records, now);
        if !dns_note.is_empty() {
            report.warnings.push(dns_note);
        }
        self.log(
            now,
            "dkim_verify",
            format!(
                "DKIM verdict {} ({} signature(s), {} key record(s){})",
                report.verdict.as_str(),
                report.signatures.len(),
                records.len(),
                if fetch_dns { ", DNS fetched" } else { "" }
            ),
            true,
            "read-only",
        );
        Ok(report)
    }

    /// Decode a TNEF (winmail.dat) part supplied by the
    /// caller (Leap-28). Read-only: extracted attachments are
    /// summarised, never written to disk or imported here.
    pub fn tnef_inspect(
        &mut self,
        data: &[u8],
        now: i64,
    ) -> Result<crate::tnef::TnefMessage, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "tnef_inspect",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let decoded = crate::tnef::decode_tnef(data).map_err(|e| {
            self.log(
                now,
                "tnef_inspect",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            e
        })?;
        self.log(
            now,
            "tnef_inspect",
            format!(
                "TNEF decoded ({} attachment(s), {} warning(s))",
                decoded.attachments.len(),
                decoded.warnings.len()
            ),
            true,
            "read-only",
        );
        Ok(decoded)
    }

    /// Assess S/MIME CMS bytes supplied by the caller
    /// (Leap-28): structure, certificate summaries, and
    /// signature verification against embedded certificates.
    /// Chain trust is never claimed; encrypted data is
    /// summarised, never decrypted (no private key held).
    pub fn smime_assess(
        &mut self,
        der: &[u8],
        detached_content: Option<&[u8]>,
        now: i64,
    ) -> Result<crate::smime::SmimeReport, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "smime_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let report = crate::smime::assess_smime(der, detached_content, now).map_err(|e| {
            self.log(
                now,
                "smime_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            e
        })?;
        self.log(
            now,
            "smime_assess",
            format!(
                "S/MIME {} assessed ({} signer(s), {} certificate(s), {} recipient(s))",
                report.kind.as_str(),
                report.signers.len(),
                report.certificates.len(),
                report.recipients.len()
            ),
            true,
            "read-only",
        );
        Ok(report)
    }

    /// ManageSieve authentication plan (Leap-29, RFC 5804)
    /// from a caller-supplied CAPABILITY/banner text and a
    /// channel description (`tls`, `starttls_available`,
    /// `plain_loopback`, `plain_remote`). Plan only: no
    /// server is contacted, no credential is accepted,
    /// stored, or logged; PLAIN/LOGIN are refused over
    /// plaintext remote channels.
    pub fn managesieve_plan(
        &mut self,
        capability_text: &str,
        channel: &str,
        now: i64,
    ) -> Result<
        (
            crate::sieve::ManageSieveCaps,
            crate::managesieve_client::AuthPlan,
        ),
        String,
    > {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "managesieve_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let channel = match channel {
            "tls" => crate::managesieve_client::ChannelSecurity::Tls,
            "starttls_available" => crate::managesieve_client::ChannelSecurity::StartTlsAvailable,
            "plain_loopback" => crate::managesieve_client::ChannelSecurity::PlainLoopback,
            "plain_remote" => crate::managesieve_client::ChannelSecurity::PlainRemote,
            other => {
                let msg = format!(
                    "unknown channel {other:?} (want tls|starttls_available|plain_loopback|plain_remote)"
                );
                self.log(
                    now,
                    "managesieve_plan",
                    format!("refused: {msg}"),
                    false,
                    "no state changed",
                );
                return Err(msg);
            }
        };
        let caps = crate::sieve::parse_managesieve_capabilities(capability_text);
        let plan =
            crate::managesieve_client::plan_managesieve_auth(&caps, channel).map_err(|e| {
                self.log(
                    now,
                    "managesieve_plan",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                e
            })?;
        self.log(
            now,
            "managesieve_plan",
            format!(
                "ManageSieve {} planned over {} ({} step(s)); nothing contacted, no credential held",
                plan.mechanism,
                channel.as_str(),
                plan.steps.len()
            ),
            true,
            "read-only plan",
        );
        Ok((caps, plan))
    }

    /// Parse a caller-supplied ManageSieve reply (Leap-29):
    /// capabilities, LISTSCRIPTS rows with the active badge,
    /// and the final OK/NO/BYE classification. Read-only;
    /// script bodies in literals are not returned.
    pub fn managesieve_parse(
        &mut self,
        text: &str,
        now: i64,
    ) -> Result<
        (
            crate::sieve::ManageSieveCaps,
            Vec<crate::sieve::ManageSieveScriptInfo>,
            Option<crate::sieve::ManageSieveResponse>,
        ),
        String,
    > {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "managesieve_parse",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if text.len() > crate::managesieve_client::MAX_MANAGESIEVE_LITERAL_BYTES {
            let msg = "ManageSieve reply exceeds the parse size cap".to_string();
            self.log(
                now,
                "managesieve_parse",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let caps = crate::sieve::parse_managesieve_capabilities(text);
        let scripts = crate::sieve::parse_managesieve_listscripts(text);
        let response = text
            .lines()
            .rev()
            .find_map(crate::sieve::parse_managesieve_response);
        self.log(
            now,
            "managesieve_parse",
            format!(
                "ManageSieve reply parsed ({} script(s), {} SASL mechanism(s))",
                scripts.len(),
                caps.sasl.len()
            ),
            true,
            "read-only",
        );
        Ok((caps, scripts, response))
    }

    /// Conversation grouping (Leap-29): flattened threaded
    /// rows with depth and unread/flagged/attachment rollups
    /// over one folder or the whole store, using the
    /// persisted collapse state. Read-only; headers/metadata
    /// only, never bodies.
    pub fn thread_grouping(
        &mut self,
        folder_id: Option<&str>,
        now: i64,
    ) -> Result<crate::thread_view::ThreadView, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "thread_grouping",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let messages: Vec<&Message> = self
            .store
            .messages
            .iter()
            .filter(|m| folder_id.is_none_or(|f| m.folder_id == f))
            .collect();
        let view = crate::thread_view::build_thread_view(&messages, &self.store.conversation_view);
        self.log(
            now,
            "thread_grouping",
            view.summary.clone(),
            true,
            "read-only",
        );
        Ok(view)
    }

    /// Duplicate assessment (Leap-29): exact Message-ID and
    /// near-duplicate (subject+sender+body hash) groups with
    /// a keep recommendation. Assess-only: nothing is moved
    /// or deleted by this verb; the GUI review dialog owns
    /// the confirmed move-to-Trash plan.
    pub fn duplicate_assess(
        &mut self,
        folder_id: Option<&str>,
        now: i64,
    ) -> Result<crate::duplicates::DuplicateReport, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "duplicate_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let messages: Vec<Message> = self
            .store
            .messages
            .iter()
            .filter(|m| folder_id.is_none_or(|f| m.folder_id == f))
            .cloned()
            .collect();
        let report = crate::duplicates::detect_duplicates(&messages);
        self.log(
            now,
            "duplicate_assess",
            report.summary(),
            true,
            "read-only assessment; nothing deleted",
        );
        Ok(report)
    }

    /// Mailing-list assessment (Leap-30, RFC 2369/2919/8058):
    /// List-Id/Post/Help/Subscribe/Unsubscribe targets with
    /// per-action plans and the exact one-click POST plan.
    /// Assess/plan only: nothing is fetched, followed, posted,
    /// or unsubscribed by this verb; the GUI confirm dialog
    /// owns any live send.
    pub fn mailing_list_assess(
        &mut self,
        id: &str,
        now: i64,
    ) -> Result<
        (
            crate::leap30::MailingListInfo,
            Vec<crate::leap30::ListActionPlan>,
            Option<crate::leap30::OneClickPlan>,
        ),
        String,
    > {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "mailing_list_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let msg = self
            .store
            .message(id)
            .cloned()
            .ok_or_else(|| format!("no message {id}"))?;
        let info = crate::leap30::assess_mailing_list(&msg);
        let plans = crate::leap30::list_action_plans(&info);
        let one_click = crate::leap30::plan_one_click_unsubscribe(&info);
        self.log(
            now,
            "mailing_list_assess",
            format!(
                "{} ({} plan(s); nothing fetched or sent)",
                info.summary(),
                plans.len()
            ),
            true,
            "read-only assessment",
        );
        Ok((info, plans, one_click))
    }

    /// Autocrypt readiness (Leap-30): per-recipient peer
    /// state (mutual/nopreference/gossip-only/stale/missing),
    /// freshness, usable-key check, and the Level 1
    /// recommendation. Assess only; harvested keys are
    /// unverified and no private key material is held here.
    pub fn autocrypt_assess(
        &mut self,
        recipients: &[String],
        now: i64,
    ) -> Result<crate::leap30::AutocryptReadiness, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "autocrypt_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let readiness = crate::leap30::assess_autocrypt_readiness(
            recipients,
            self.autocrypt_own_prefer_encrypt,
            &self.keyring,
            &self.autocrypt_peers,
            now,
        );
        self.log(
            now,
            "autocrypt_assess",
            readiness.summary(),
            true,
            "read-only assessment",
        );
        Ok(readiness)
    }

    /// Compose crypto plan (Leap-30): per-recipient PGP /
    /// S/MIME readiness matrix, sign-only vs encrypt+sign
    /// decision, plaintext-downgrade recipients, and the
    /// subject-protection header plan. Plan only: any
    /// send-affecting change is always-confirm in the GUI,
    /// and S/MIME compose is labelled plan-only.
    pub fn compose_crypto_plan(
        &mut self,
        recipients: &[String],
        want_sign: bool,
        want_encrypt: bool,
        protect_subject: bool,
        subject: &str,
        now: i64,
    ) -> Result<crate::leap30::ComposeCryptoPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "compose_crypto_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        // Leap-31: real certificate-store state feeds readiness.
        let smime_certs = self.store.cert_store.readiness_inputs(recipients, now);
        let rows = crate::leap30::compose_crypto_inputs(
            recipients,
            &self.keyring,
            &self.autocrypt_peers,
            &smime_certs,
            now,
        );
        let own_signing_ready = self
            .keyring
            .keys
            .iter()
            .any(|k| k.trust == crate::openpgp::KeyTrust::Own && k.has_secret());
        let plan = crate::leap30::plan_compose_crypto(
            rows,
            want_sign,
            want_encrypt,
            own_signing_ready,
            subject,
            protect_subject,
            &[],
        );
        self.log(
            now,
            "compose_crypto_plan",
            plan.summary(),
            true,
            "read-only plan; nothing signed, encrypted, or sent",
        );
        Ok(plan)
    }

    /// S/MIME certificate list (Leap-31): public certs only,
    /// validity/usage summaries. Assess/list only.
    pub fn smime_cert_list(&mut self, now: i64) -> Result<Vec<crate::leap31::StoredCert>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "smime_cert_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = self.store.cert_store.certs.clone();
        self.log(
            now,
            "smime_cert_list",
            self.store.cert_store.summary(now),
            true,
            "read-only list; public certificates only",
        );
        Ok(out)
    }

    /// S/MIME certificate assessment for an address/purpose
    /// plus the compose signing plan (Leap-31). Assess only;
    /// chain trust is never claimed and live signing names
    /// the missing keychain binding when unbound.
    pub fn smime_cert_assess(
        &mut self,
        email: &str,
        purpose: &str,
        now: i64,
    ) -> Result<
        (
            Option<crate::leap31::StoredCert>,
            Vec<String>,
            crate::leap31::CmsSignedPlan,
        ),
        String,
    > {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "smime_cert_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let purpose = match purpose {
            "encrypt" => crate::leap31::CertPurpose::Encrypt,
            _ => crate::leap31::CertPurpose::Sign,
        };
        let cert = self.store.cert_store.lookup(email, purpose, now).cloned();
        let warnings = cert
            .as_ref()
            .map(|c| c.warnings(purpose, now))
            .unwrap_or_else(|| vec![format!("no certificate in the store for {email}")]);
        let plan =
            crate::leap31::plan_smime_signing(&self.store.cert_store, email, false, false, now);
        self.log(
            now,
            "smime_cert_assess",
            plan.summary(),
            true,
            "read-only assessment; chain not validated",
        );
        Ok((cert, warnings, plan))
    }

    /// Import public S/MIME certificates from PEM text
    /// (Leap-31). Always-confirm (destructive class at the
    /// bus). Private-key blocks are refused by the model;
    /// nothing private is ever stored or logged.
    pub fn smime_cert_import(
        &mut self,
        pem_text: &str,
        identity_email: &str,
        keychain_handle: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate("smime_cert_import", confirmed, now)?;
        let identity = if identity_email.trim().is_empty() {
            None
        } else {
            Some(identity_email)
        };
        let handle = if keychain_handle.trim().is_empty() {
            None
        } else {
            Some(keychain_handle)
        };
        let certs = crate::leap31::import_certificates(pem_text.as_bytes(), identity, handle, now)
            .map_err(|e| {
                self.log(
                    now,
                    "smime_cert_import",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                e
            })?;
        let added = self.store.cert_store.add(certs).map_err(|e| {
            self.log(
                now,
                "smime_cert_import",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            e
        })?;
        self.log(
            now,
            "smime_cert_import",
            format!("imported {added} public certificate(s)"),
            true,
            "remove the certificate to undo",
        );
        Ok(added)
    }

    /// Remove a certificate by fingerprint (Leap-31).
    /// Always-confirm.
    pub fn smime_cert_remove(
        &mut self,
        fingerprint: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("smime_cert_remove", confirmed, now)?;
        let removed = self.store.cert_store.remove(fingerprint);
        self.log(
            now,
            "smime_cert_remove",
            format!("removed={removed} fingerprint {fingerprint}"),
            removed,
            "re-import the public certificate to undo",
        );
        Ok(removed)
    }

    /// Canned-response template list (Leap-31). Read only.
    pub fn template_list(
        &mut self,
        now: i64,
    ) -> Result<Vec<crate::leap31::CannedTemplate>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "template_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.store.template_library.templates.is_empty() {
            self.store.template_library = crate::leap31::TemplateLibrary::builtins();
        }
        let out = self.store.template_library.templates.clone();
        self.log(
            now,
            "template_list",
            self.store.template_library.summary(),
            true,
            "read-only list",
        );
        Ok(out)
    }

    /// Render-plan a template with sample values (Leap-31).
    /// Plan only; inserting into a draft is a GUI action and
    /// nothing is sent.
    pub fn template_render_plan(
        &mut self,
        id: &str,
        now: i64,
    ) -> Result<crate::leap31::RenderedCanned, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "template_render_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.store.template_library.templates.is_empty() {
            self.store.template_library = crate::leap31::TemplateLibrary::builtins();
        }
        let template = self
            .store
            .template_library
            .get(id)
            .cloned()
            .ok_or_else(|| format!("no template {id}"))?;
        let rendered =
            crate::leap31::render_template(&template, &crate::leap31::TemplateValues::sample());
        self.log(
            now,
            "template_render_plan",
            format!("rendered template {} with sample values", template.name),
            true,
            "plan only; nothing inserted or sent",
        );
        Ok(rendered)
    }

    /// Unified snooze + follow-up reminder assessment
    /// (Leap-31), thread-aware via JWZ. Assess only.
    pub fn reminder_assess(
        &mut self,
        now: i64,
    ) -> Result<crate::leap31::ReminderAssessment, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "reminder_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let mine: Vec<String> = self
            .store
            .accounts
            .iter()
            .map(|a| a.email.clone())
            .collect();
        let refs: Vec<&str> = mine.iter().map(|s| s.as_str()).collect();
        let assessment = crate::leap31::assess_reminders(
            &self.store.messages,
            &self.store.snoozed,
            &self.store.follow_ups,
            &refs,
            now,
        );
        self.log(
            now,
            "reminder_assess",
            assessment.summary(),
            true,
            "read-only assessment",
        );
        Ok(assessment)
    }

    /// Plan a snooze (Leap-31). Plan only.
    pub fn snooze_plan(
        &mut self,
        message_id: &str,
        preset: &str,
        custom_unix: i64,
        now: i64,
    ) -> Result<(i64, String), String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "snooze_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.store.message(message_id).is_none() {
            return Err(format!("no message {message_id}"));
        }
        let preset = parse_snooze_preset(preset, custom_unix);
        let (_, until, label) = crate::leap31::plan_snooze(message_id, preset, now, 0);
        self.log(
            now,
            "snooze_plan",
            label.clone(),
            true,
            "plan only; nothing snoozed",
        );
        Ok((until, label))
    }

    /// Apply a snooze (Leap-31). Always-confirm; the message
    /// leaves the inbox view and resurfaces with a badge.
    pub fn snooze_apply(
        &mut self,
        message_id: &str,
        preset: &str,
        custom_unix: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<i64, String> {
        self.gate("snooze_apply", confirmed, now)?;
        if self.store.message(message_id).is_none() {
            return Err(format!("no message {message_id}"));
        }
        let preset = parse_snooze_preset(preset, custom_unix);
        let (_, until, label) = crate::leap31::plan_snooze(message_id, preset, now, 0);
        self.store.snoozed.snooze(message_id, until);
        self.log(now, "snooze_apply", label, true, "unsnooze to undo");
        Ok(until)
    }

    /// Leap-32 contact groups list/assess (members,
    /// reachable, birthday records from real contacts).
    pub fn contact_group_list(
        &mut self,
        now: i64,
    ) -> Result<Vec<crate::leap32::GroupSummary>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "contact_group_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap32::group_summaries(&self.store.address_book);
        self.log(
            now,
            "contact_group_list",
            format!(
                "{} group(s), {} contact date record(s)",
                out.len(),
                crate::leap32::contact_date_records(&self.store.address_book).len()
            ),
            true,
            "read-only list",
        );
        Ok(out)
    }

    /// Leap-32 field-level contact merge plan. Plan only;
    /// never auto-merge.
    pub fn contact_merge_plan(
        &mut self,
        keep_id: &str,
        other_id: &str,
        now: i64,
    ) -> Result<crate::leap32::MergePlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "contact_merge_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let plan = crate::leap32::plan_contact_merge(&self.store.address_book, keep_id, other_id)?;
        self.log(
            now,
            "contact_merge_plan",
            plan.summary(),
            true,
            "plan only; nothing merged",
        );
        Ok(plan)
    }

    /// Leap-32 apply a contact merge. Always-confirm.
    pub fn contact_merge_apply(
        &mut self,
        keep_id: &str,
        other_id: &str,
        take_other: &[String],
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("contact_merge_apply", confirmed, now)?;
        let plan = crate::leap32::plan_contact_merge(&self.store.address_book, keep_id, other_id)?;
        let refs: Vec<&str> = take_other.iter().map(|s| s.as_str()).collect();
        let id =
            crate::leap32::apply_contact_merge(&mut self.store.address_book, &plan, &refs, now)?;
        self.log(
            now,
            "contact_merge_apply",
            plan.summary(),
            true,
            "re-import the merged-away vCard to undo",
        );
        Ok(id)
    }

    /// Leap-32 mailbox import dry-run (mbox/eml validation,
    /// Message-ID dedupe, quarantine). Plan only.
    pub fn mailbox_import_plan(
        &mut self,
        account_id: &str,
        text: &str,
        now: i64,
    ) -> Result<crate::leap32::ImportPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "mailbox_import_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let account = if account_id.trim().is_empty() {
            self.store
                .accounts
                .first()
                .map(|a| a.id.clone())
                .ok_or("no account")?
        } else {
            account_id.to_string()
        };
        let plan = crate::leap32::plan_mailbox_import(&self.store, &account, text)?;
        self.log(
            now,
            "mailbox_import_plan",
            plan.summary(),
            true,
            "dry-run; nothing imported",
        );
        Ok(plan)
    }

    /// Leap-32 confirmed mailbox import into a folder.
    /// Always-confirm; no file writes (text in, store only).
    pub fn mailbox_import_apply(
        &mut self,
        account_id: &str,
        folder_id: &str,
        text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(usize, usize, usize), String> {
        self.gate("mailbox_import_apply", confirmed, now)?;
        let out =
            crate::leap32::apply_mailbox_import(&mut self.store, account_id, folder_id, text, now)?;
        self.log(
            now,
            "mailbox_import_apply",
            format!(
                "imported {}, duplicates {}, unparseable {}",
                out.0, out.1, out.2
            ),
            true,
            "delete imported messages to undo",
        );
        Ok(out)
    }

    /// Leap-32 export manifest plan for folder/thread/
    /// selection. Manifest only; no file writes.
    pub fn mailbox_export_plan(
        &mut self,
        scope: &str,
        id: &str,
        format: &str,
        now: i64,
    ) -> Result<crate::leap32::ExportManifest, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "mailbox_export_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let messages: Vec<&Message> = match scope {
            "thread" => crate::leap32::thread_messages(&self.store, id),
            "selection" => self.store.messages.iter().filter(|m| m.id == id).collect(),
            _ => self.store.folder_messages(id),
        };
        let (manifest, _payload) = crate::leap32::plan_mailbox_export(scope, &messages, format);
        self.log(
            now,
            "mailbox_export_plan",
            manifest.summary(),
            true,
            "manifest only; no file written",
        );
        Ok(manifest)
    }

    /// Leap-32 smart-folder list with live counts.
    pub fn smart_folder_list(
        &mut self,
        now: i64,
    ) -> Result<Vec<(String, String, bool, usize)>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "smart_folder_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out: Vec<(String, String, bool, usize)> = self
            .store
            .smart_folders
            .folders
            .iter()
            .map(|f| {
                (
                    f.name.clone(),
                    f.query_text.clone(),
                    f.pinned,
                    f.live_count(&self.store),
                )
            })
            .collect();
        self.log(
            now,
            "smart_folder_list",
            self.store.smart_folders.summary(&self.store),
            true,
            "read-only list",
        );
        Ok(out)
    }

    /// Leap-32 assess one smart-folder query (validate +
    /// live count). Assess only.
    pub fn smart_folder_assess(
        &mut self,
        name: &str,
        query: &str,
        now: i64,
    ) -> Result<(Vec<String>, usize), String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "smart_folder_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let folder = crate::leap32::SmartFolder {
            name: name.into(),
            query_text: query.into(),
            pinned: false,
            builtin: false,
        };
        let problems = folder.validate();
        let count = if problems.is_empty() {
            folder.live_count(&self.store)
        } else {
            0
        };
        self.log(
            now,
            "smart_folder_assess",
            format!(
                "{name:?} {query:?}: {count} match(es), {} problem(s)",
                problems.len()
            ),
            true,
            "assess only; nothing saved",
        );
        Ok((problems, count))
    }

    /// Leap-32 redacted account diagnostics + connection
    /// test plan. Assess only; credentials never shown.
    pub fn account_diagnostics(
        &mut self,
        account_id: &str,
        now: i64,
    ) -> Result<
        (
            crate::leap32::AccountDiagnostics,
            Vec<crate::leap32::ConnectionTestStep>,
        ),
        String,
    > {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "account_diagnostics",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let account = if account_id.trim().is_empty() {
            self.store
                .accounts
                .first()
                .map(|a| a.id.clone())
                .ok_or("no account")?
        } else {
            account_id.to_string()
        };
        let diag = crate::leap32::account_diagnostics(&self.store, &account, None, None, &[])?;
        let steps = crate::leap32::connection_test_plan(&self.store, &account)?;
        self.log(
            now,
            "account_diagnostics",
            diag.summary(),
            true,
            "redacted assess only; no server contacted",
        );
        Ok((diag, steps))
    }

    /// Leap-33 validate smart-folder query text (error
    /// names the bad operator). Assess only.
    pub fn smart_query_validate(&mut self, query: &str, now: i64) -> Result<bool, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "smart_query_validate",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let result = crate::leap33::validate_smart_query(query);
        self.log(
            now,
            "smart_query_validate",
            match &result {
                Ok(()) => format!("query {query:?} valid"),
                Err(e) => e.clone(),
            },
            result.is_ok(),
            "assess only; nothing saved",
        );
        result.map(|()| true)
    }

    /// Leap-33 list per-folder retention policies + legal
    /// holds. Read only.
    pub fn retention_policy_list(
        &mut self,
        now: i64,
    ) -> Result<crate::leap33::FolderPolicyBook, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "retention_policy_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = self.store.folder_policies.clone();
        self.log(
            now,
            "retention_policy_list",
            out.summary(),
            true,
            "read-only list",
        );
        Ok(out)
    }

    /// Leap-33 retention dry-run (affected/exempt rows).
    /// Plan only; nothing moved.
    pub fn retention_dry_run(
        &mut self,
        now: i64,
    ) -> Result<crate::leap33::RetentionDryRun, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "retention_dry_run",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let run = self.store.folder_policies.dry_run(&self.store, now);
        self.log(
            now,
            "retention_dry_run",
            run.summary(),
            true,
            "dry-run; nothing moved",
        );
        Ok(run)
    }

    /// Leap-33 confirmed retention apply (Archive/Trash
    /// only, legal hold exempt, never permanent delete).
    /// Always-confirm.
    pub fn retention_apply(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<(usize, usize, usize), String> {
        self.gate("retention_apply", confirmed, now)?;
        let book = self.store.folder_policies.clone();
        let out = book.apply(&mut self.store, now, true)?;
        self.log(
            now,
            "retention_apply",
            format!("archived {}, trashed {}, skipped {}", out.0, out.1, out.2),
            true,
            "move messages back to undo; nothing permanently deleted",
        );
        Ok(out)
    }

    /// Leap-33 message source/header inspection with
    /// authentication summary (redacted copy available).
    /// Sensitive read.
    pub fn message_source_inspect(
        &mut self,
        message_id: &str,
        now: i64,
    ) -> Result<crate::leap33::SourceInspection, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "message_source_inspect",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let msg = self
            .store
            .message(message_id)
            .ok_or_else(|| format!("no message {message_id}"))?;
        let out = crate::leap33::inspect_message_source(msg);
        self.log(
            now,
            "message_source_inspect",
            out.summary(),
            true,
            "read-only inspection",
        );
        Ok(out)
    }

    /// Leap-33 print-preview plan (headers/body/attachments,
    /// escaped HTML length). Plan only; no file writes.
    pub fn print_preview_plan(
        &mut self,
        message_id: &str,
        now: i64,
    ) -> Result<crate::leap33::PrintPreview, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "print_preview_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let msg = self
            .store
            .message(message_id)
            .ok_or_else(|| format!("no message {message_id}"))?;
        let out = crate::leap33::print_preview(msg);
        self.log(
            now,
            "print_preview_plan",
            out.summary(),
            true,
            "plan only; nothing printed or written",
        );
        Ok(out)
    }

    /// Leap-33 list identities/signatures with crypto
    /// readiness. Sensitive read; no private keys exist here.
    pub fn identity_list(&mut self, now: i64) -> Result<Vec<crate::leap33::MailIdentity>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "identity_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = self.store.identities.identities.clone();
        self.log(
            now,
            "identity_list",
            self.store.identities.summary(),
            true,
            "read-only list",
        );
        Ok(out)
    }

    /// Leap-33 upsert an identity (validated JSON-shaped
    /// fields). Always-confirm.
    pub fn identity_upsert(
        &mut self,
        display_name: &str,
        email: &str,
        reply_to: &str,
        signature_text: &str,
        crypto_default: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("identity_upsert", confirmed, now)?;
        let id = self.store.identities.upsert(crate::leap33::MailIdentity {
            id: String::new(),
            display_name: display_name.into(),
            email: email.into(),
            reply_to: if reply_to.trim().is_empty() {
                None
            } else {
                Some(reply_to.into())
            },
            signature_name: "Default".into(),
            signature_text: signature_text.into(),
            crypto_default: crate::leap33::CryptoDefault::parse(crypto_default),
            is_default: false,
        })?;
        self.log(
            now,
            "identity_upsert",
            format!("identity {id} saved"),
            true,
            "remove the identity to undo",
        );
        Ok(id)
    }

    /// Leap-34 focused-inbox queue (explainable scores).
    /// Sensitive read; snoozed mail hidden until due.
    pub fn focus_queue(
        &mut self,
        limit: usize,
        now: i64,
    ) -> Result<Vec<crate::leap34::FocusRow>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "focus_queue",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::focus_queue(&self.store, now, limit);
        self.log(
            now,
            "focus_queue",
            format!("{} focus row(s)", out.len()),
            true,
            "read-only queue; scores list every reason",
        );
        Ok(out)
    }

    /// Leap-34 confirmed batch focus action (archive/flag/
    /// snooze/mark-read; never delete). Always-confirm.
    pub fn focus_batch_apply(
        &mut self,
        action: &str,
        ids: &[String],
        confirmed: bool,
        now: i64,
    ) -> Result<(usize, usize), String> {
        self.gate("focus_batch_apply", confirmed, now)?;
        let action = crate::leap34::FocusAction::parse(action)?;
        let out = crate::leap34::apply_focus_action(&mut self.store, action, ids, now);
        self.log(
            now,
            "focus_batch_apply",
            format!("{} {} done, {} skipped", action.as_str(), out.0, out.1),
            true,
            "archive moves only; nothing permanently deleted",
        );
        Ok(out)
    }

    /// Leap-34 waiting-on tracker: sent mail with no stored
    /// reply. Nudge text only; nothing sent or queued.
    pub fn waiting_on_list(
        &mut self,
        min_days: i64,
        now: i64,
    ) -> Result<Vec<crate::leap34::WaitingOn>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "waiting_on_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::waiting_on(&self.store, now, min_days);
        self.log(
            now,
            "waiting_on_list",
            format!("{} waiting-on row(s)", out.len()),
            true,
            "read only; absence of a stored reply, nudge drafted as text only",
        );
        Ok(out)
    }

    /// Leap-34 attachment audit (risky/disguised/large/
    /// duplicate by name+size). Files never opened.
    pub fn attachment_audit(&mut self, now: i64) -> Result<crate::leap34::AttachmentAudit, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "attachment_audit",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::attachment_audit(&self.store);
        self.log(
            now,
            "attachment_audit",
            out.summary(),
            true,
            "read only; name/size verdicts, nothing opened or deleted",
        );
        Ok(out)
    }

    /// Leap-34 per-folder growth forecast; quota ETA only
    /// when a quota is recorded (never invented).
    pub fn folder_forecast(
        &mut self,
        now: i64,
    ) -> Result<Vec<crate::leap34::FolderForecast>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "folder_forecast",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::folder_forecasts(&self.store, now, None);
        self.log(
            now,
            "folder_forecast",
            format!("{} folder forecast(s)", out.len()),
            true,
            "read only; 30-day stored-size extrapolation",
        );
        Ok(out)
    }

    /// CardDAV configuration status (Leap-26). Status only:
    /// this facade holds no password and no transport, so
    /// live sync stays in the GUI Contacts dialog. The
    /// returned config never contains a password (none is
    /// persisted anywhere).
    pub fn carddav_status(
        &mut self,
        now: i64,
    ) -> Result<Option<crate::carddav_sync::CardDavConfig>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "carddav_status",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let config = self.store.carddav.clone();
        self.log(
            now,
            "carddav_status",
            format!(
                "CardDAV {} ({} contact(s) in the address book)",
                if config.is_some() {
                    "configured"
                } else {
                    "not configured"
                },
                self.store.address_book.contacts.len()
            ),
            true,
            "read-only; no sync performed",
        );
        Ok(config)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let body_reason = if p.can_read_body {
            "allowed; every body read is audited".to_string()
        } else {
            "permission denied: bodies need their own grant".to_string()
        };
        let control_reason = if !p.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let send_reason = if p.can_send {
            "allowed only with explicit confirmation (always required); queues to Outbox; facade has no SMTP transport/credentials".to_string()
        } else {
            "permission denied: sending needs its own grant".to_string()
        };
        let info = |name, description, allowed, requires_confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
        };
        vec![
            info(
                "health",
                "Counts-only health summary (no subjects or addresses)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_folders",
                "List folders with unread counts",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_messages",
                "List message metadata in a folder",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "search_messages",
                "Search metadata (bodies too, audited, with body grant)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "read_message",
                "Read one message body (audited)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "mark_read",
                "Mark a message read/unread",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "set_flagged",
                "Flag or unflag a message",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "move_message",
                "Move a message to a folder (never into Sent/Outbox)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "trash_message",
                "Move a message to Trash",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "create_draft",
                "Create a compose draft",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "queue_draft",
                "Queue a draft to the Outbox (queued, not sent by this facade)",
                p.can_send,
                true,
                send_reason.clone(),
            ),
            info(
                "list_accounts",
                "List accounts and which is active",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "set_active_account",
                "Switch the active account",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "export_message_eml",
                "Export one message as .eml text (audited body read)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "export_folder_mbox",
                "Export a folder as mbox text (audited body read)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "import_mail",
                "Import .eml/mbox text into a folder (deduped by Message-ID)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "unsubscribe_actions",
                "List-Unsubscribe actions for a message (never fetched)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "sender_authentication",
                "SPF/DKIM/DMARC verdict recorded for a message, with alignment and display-name checks (read-only; None when no auth headers)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "calendar_invite",
                "Parsed calendar invite on a message, if any (audited body read)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "pgp_key_summaries",
                "OpenPGP keyring summaries (key id, user id, trust, status; no secret material)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "pgp_assess_message",
                "OpenPGP verdict for a message: signature validity / decryption against the keyring (audited body read; recovered text only under body grant)",
                p.can_read_body,
                false,
                body_reason.clone(),
            ),
            info(
                "pgp_import_key",
                "Import an OpenPGP public/secret key block into the keyring (trust never silently changed; always confirms)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "create_rsvp_draft",
                "Create an RSVP reply draft for an invite (not sent)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "sieve_preview",
                "Preview a Sieve script against a message (body tests need body grant, audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "carddav_sync_preview",
                "Preview a CardDAV contacts sync round from supplied vCards/state/listing (stateless, nothing contacted)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "generate_sieve_from_rules",
                "Generate Sieve from local rules with unmappable list (never uploaded)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "filter_rules_validate",
                "Validate a filter rule set (supplied JSON or stored rules) with conflict detection; nothing stored or applied",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "filter_rules_dry_run",
                "Dry-run filter rules against a message with per-condition explanations (body conditions need body grant, audited); nothing applied",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "filter_rules_apply",
                "Apply filter rules to one message (forward actions are plans only, never sent; delete goes to Trash)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "filter_rules_export",
                "Export stored rules as filter-rules JSON (import into the store is not an agent verb)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "vacation_plan",
                "Plan a vacation reply for a message with RFC 5230/3834 suppression (read-only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "queue_vacation_reply",
                "Queue a vacation reply to the Outbox and record the suppression ledger (queued, not sent)",
                p.can_send,
                true,
                send_reason.clone(),
            ),
            info(
                "run_vacation_trigger",
                "Run the stored vacation auto-reply trigger over Inbox mail (queues to Outbox, never sends; idempotent via suppression ledger)",
                p.can_send,
                true,
                send_reason.clone(),
            ),
            info(
                "plan_deferral",
                "Plan a snooze/send-later due instant (DST gap/overlap, quiet hours, workdays) with adjustments; nothing queued",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_conversation_threads",
                "Plan conversation reply trees (References/In-Reply-To, missing-parent placeholders, cycle protection, subject fallback, unread/flag rollups); headers only, nothing moved",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "retention_plan",
                "Dry-run retention policies: archive/trash/review decisions with protections, reasons, and quota projection (reclaimed only after expunge); nothing moved",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "storage_report",
                "Mailbox storage breakdown: totals, age buckets, top folders/sender domains, largest messages (metadata only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_outbox_drain",
                "Plan an outbox drain: release/hold/defer/dead-letter decisions with reasons (undo window, backoff, auth hold, batch caps); metadata only, nothing sent",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "assess_message_safety",
                "Assess a message for attachment risk, link/phishing heuristics, and sender-spoof signals with reasons; body links only with body permission; nothing opened or fetched",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "mailbox_quota",
                "Server-reported quota snapshots (IMAP RFC 2087/9208 and JMAP RFC 9425, fetched by sync) with pressure and staleness; empty means unknown, never assumed ok; no live fetch in this facade",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "vacation_response",
                "Cached JMAP VacationResponse singleton plus any queued update; known=false means never fetched, never assumed disabled; no live fetch in this facade",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "queue_vacation_response",
                "Queue a JMAP VacationResponse update for the next sync cycle (queued, not applied; conflicts named by sync)",
                p.can_send,
                true,
                send_reason.clone(),
            ),
            info(
                "pending_jmap_edits",
                "Queued local flag/move/delete edits on JMAP mail awaiting Email/set push, with last named failure or conflict",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "autodiscovery_plan",
                "HTTPS host-pinned account autodiscovery plan for an address (autoconfig + Autodiscover candidates; SRV names listed; live SRV lookup is GUI-only); no network, no credentials",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "parse_discovery_document",
                "Parse a supplied Mozilla autoconfig or Microsoft Autodiscover document into ranked IMAP/SMTP servers with named warnings (plaintext/POP3 refused); stateless, redirects named not followed",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_urlauth",
                "Plan IMAP URLAUTH (RFC 4467) authorized-URL minting for a rump URL: access/expiry warnings, redacted rump; stateless, nothing minted or contacted",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_deferrals",
                "List snoozed messages and scheduled sends as one ordered queue",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "schedule_deferral",
                "Plan and record a snooze or scheduled send in the store queues (draft stays a draft, never sent)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "cancel_deferral",
                "Cancel a recorded snooze or scheduled send",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "search_contacts",
                "Search the persisted address book (names, e-mails, phones, groups; audited, counts only in audit)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "add_contact",
                "Add a contact to the address book (duplicate e-mail refused, never merged silently)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "update_contact",
                "Replace a contact in the address book (previous contact returned for undo)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "delete_contact",
                "Delete a contact from the address book (always confirms; deleted contact returned for undo)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "delivery_reports",
                "List DSN/MDN delivery reports for an account with per-recipient follow-ups (unmatched recipients flagged; nothing resent)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "arc_assessment",
                "Assess a message's ARC chain structure (signatures not cryptographically verified; never authentication)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "arc_verify",
                "Verify an ARC chain cryptographically over caller-supplied raw bytes (keys caller-supplied or DNS on request; no DNSSEC; pass is not trust)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "dkim_verify",
                "Verify DKIM signatures cryptographically over caller-supplied raw bytes, with From alignment (keys caller-supplied or DNS on request; no DNSSEC; pass is not trust)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "tnef_inspect",
                "Decode a caller-supplied TNEF winmail.dat part (attachments/body summarised; nothing imported or written)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "smime_assess",
                "Assess caller-supplied S/MIME CMS bytes (signature verification vs embedded certificates; chain not validated; encrypted data never decrypted)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "managesieve_plan",
                "Plan ManageSieve AUTHENTICATE (PLAIN/LOGIN) from caller-supplied capabilities and channel security; refused over plaintext remote; no credential accepted or server contacted",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "managesieve_parse",
                "Parse a caller-supplied ManageSieve capability/LISTSCRIPTS/final-response reply (script bodies not returned)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "thread_grouping",
                "Flattened conversation rows with depth and unread/flagged/attachment rollups for a folder or the whole store (metadata only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "duplicate_assess",
                "Assess exact and near-duplicate message groups with a keep recommendation (assess-only; nothing moved or deleted)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "mailing_list_assess",
                "Assess RFC 2369/2919/8058 mailing-list headers with per-action plans and exact one-click POST plan; assess/plan only, nothing fetched, followed, posted, or unsubscribed",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "autocrypt_assess",
                "Assess Autocrypt Level 1 peer readiness per recipient (mutual/nopreference/gossip-only/stale/missing, freshness, usable key); assess only, keys unverified",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "compose_crypto_plan",
                "Plan compose crypto: per-recipient PGP/S-MIME readiness matrix, sign-only vs encrypt+sign, downgrade recipients, subject-protection header plan; plan only, send-affecting change always-confirm in GUI, S/MIME compose plan-only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "smime_cert_list",
                "List S/MIME public certificates in the store with validity and usage; assess/list only, private keys are never held",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "smime_cert_assess",
                "Assess the S/MIME certificate for an address and purpose plus the compose signing plan; assess only, chain not validated, missing keychain binding named",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "smime_cert_import",
                "Import public S/MIME certificates from PEM text; always-confirm, private-key blocks refused and never stored",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "smime_cert_remove",
                "Remove an S/MIME public certificate by fingerprint; always-confirm",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "template_list",
                "List canned-response message templates with categories and placeholders; read only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "template_render_plan",
                "Render-plan a canned template with sample values; plan only, nothing inserted or sent",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "reminder_assess",
                "Assess snoozed messages and follow-up watches (JWZ thread-aware, due/overdue/replied); assess only, nothing sent automatically",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "snooze_plan",
                "Plan snoozing a message until a preset or custom time; plan only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "snooze_apply",
                "Snooze a message until a preset or custom time; always-confirm, resurfaces with a badge",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "contact_group_list",
                "List contact groups with member/reachable counts and birthday records from real contacts; read only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "contact_merge_plan",
                "Field-level duplicate-contact merge plan with conflicts; plan only, never auto-merge",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "contact_merge_apply",
                "Apply a contact merge with explicit field choices; always-confirm",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "mailbox_import_plan",
                "Dry-run mbox/.eml import: per-message validation, Message-ID dedupe, quarantine list; plan only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "mailbox_import_apply",
                "Import mbox/.eml text into a folder; always-confirm, no file writes",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "mailbox_export_plan",
                "Export manifest (counts, byte sizes, FNV-1a checksums) for folder/thread/selection to mbox or .eml set; manifest only, no file writes",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "smart_folder_list",
                "List smart folders (saved operator searches) with pinned state and live counts; read only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "smart_folder_assess",
                "Validate a smart-folder operator query and count live matches; assess only",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "account_diagnostics",
                "Redacted per-account diagnostics (reachability, folders, quota, auth method, TLS summary, error explanations) plus connection-test plan; assess only, credentials never shown",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info("smart_query_validate","Validate smart-folder operator query text; error names the bad operator; assess only",p.can_read,false,read_reason.clone()),
            info("retention_policy_list","List per-folder retention/archive policies and legal holds; read only",p.can_read,false,read_reason.clone()),
            info("retention_dry_run","Retention dry-run: affected/exempt messages with reasons; plan only, nothing moved",p.can_read,false,read_reason.clone()),
            info("retention_apply","Apply retention policies (Archive/Trash only, legal hold exempt, never permanent delete); always-confirm",p.can_control,true,control_reason.clone()),
            info("message_source_inspect","Inspect message headers and authentication results with redacted copy; sensitive read",p.can_read,false,read_reason.clone()),
            info("print_preview_plan","Print-preview plan with escaped HTML model; plan only, no file writes",p.can_read,false,read_reason.clone()),
            info("identity_list","List identities/signatures with reply-to and crypto readiness; sensitive read, no private keys",p.can_read,false,read_reason.clone()),
            info("identity_upsert","Create or update an identity/signature with crypto default; always-confirm",p.can_control,true,control_reason.clone()),
            info("focus_queue","Focused-inbox triage queue with explainable per-message scores and reasons; sensitive read",p.can_read,false,read_reason.clone()),
            info("focus_batch_apply","Batch focus action archive/flag/snooze/mark-read (never delete); always-confirm",p.can_control,true,control_reason.clone()),
            info("waiting_on_list","Sent mail with no stored reply plus nudge draft text; read only, nothing sent",p.can_read,false,read_reason.clone()),
            info("attachment_audit","Attachment audit: risky/disguised/large/duplicate verdicts by name and size; read only, files never opened",p.can_read,false,read_reason.clone()),
            info("folder_forecast","Per-folder size and 30-day growth forecast; quota ETA only when recorded; read only",p.can_read,false,read_reason.clone()),
            info(
                "carddav_status",
                "CardDAV configuration status (server, collection, last sync/error; no password held, no live sync in this facade)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_imap_session",
                "Interpret supplied IMAP capabilities as a session profile (IMAP4rev2 folded-in extensions, REPLACE, MESSAGELIMIT/SAVELIMIT batch plan); stateless, no server contacted, no credentials held",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "send_message",
                "Send mail over SMTP",
                false,
                false,
                "unavailable via agent facade: no SMTP transport/credentials here; queue_draft is the honest path"
                    .into(),
            ),
            info(
                "delete_permanently",
                "Permanently delete a message",
                false,
                false,
                "not available to agents: trash only, permanent deletion is user-only".into(),
            ),
            info(
                "sync_account",
                "Sync an account over IMAP",
                false,
                false,
                "unavailable via agent facade: no IMAP transport/credentials here".into(),
            ),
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

    fn subject_of(&self, id: &str) -> String {
        self.store
            .message(id)
            .map(|m| m.subject_display().to_string())
            .unwrap_or_default()
    }

    pub fn mark_read(
        &mut self,
        id: &str,
        read: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("mark_read", confirmed, now)?;
        let subject = self.subject_of(id);
        if self.store.mark_read(id, read) {
            self.log(
                now,
                "mark_read",
                format!("message {id} {subject:?} read={read}"),
                true,
                "mark it the other way to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "mark_read",
                format!("no message {id}"),
                false,
                "no state changed",
            );
            Err(format!("no message with id {id}"))
        }
    }

    pub fn set_flagged(
        &mut self,
        id: &str,
        flagged: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_flagged", confirmed, now)?;
        let subject = self.subject_of(id);
        match self.store.message(id).map(|m| m.flags.flagged) {
            Some(before) => {
                self.store.set_flagged(id, flagged);
                self.log(
                    now,
                    "set_flagged",
                    format!("message {id} {subject:?} flagged {before} -> {flagged}"),
                    true,
                    "set the flag back to undo",
                );
                Ok(())
            }
            None => {
                self.log(
                    now,
                    "set_flagged",
                    format!("no message {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no message with id {id}"))
            }
        }
    }

    pub fn move_message(
        &mut self,
        id: &str,
        folder_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("move_message", confirmed, now)?;
        let subject = self.subject_of(id);
        let Some(folder) = self.store.folder(folder_id).cloned() else {
            self.log(
                now,
                "move_message",
                format!("no folder {folder_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no folder with id {folder_id}"));
        };
        // Moving into Sent/Outbox would fake a sent/queued state
        // the user never approved; queue_draft is the only path
        // into the Outbox and nothing reaches Sent until SMTP.
        if matches!(folder.kind, FolderKind::Sent | FolderKind::Outbox) {
            self.log(
                now,
                "move_message",
                format!("refused move of {id} into {}", folder.kind.as_str()),
                false,
                "no state changed",
            );
            return Err(format!(
                "agents may not move mail into {}; that would fake a sent state",
                folder.name
            ));
        }
        let from_folder = self.store.message(id).map(|m| m.folder_id.clone());
        if self.store.move_message(id, folder_id) {
            self.log(
                now,
                "move_message",
                format!(
                    "message {id} {subject:?} {} -> {}",
                    from_folder.unwrap_or_default(),
                    folder_id
                ),
                true,
                "move it back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "move_message",
                format!("no message {id}"),
                false,
                "no state changed",
            );
            Err(format!("no message with id {id}"))
        }
    }

    pub fn trash_message(&mut self, id: &str, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("trash_message", confirmed, now)?;
        let subject = self.subject_of(id);
        if self.store.message(id).is_none() {
            self.log(
                now,
                "trash_message",
                format!("no message {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no message with id {id}"));
        }
        if self.store.trash_message(id) {
            self.log(
                now,
                "trash_message",
                format!("message {id} {subject:?} moved to Trash"),
                true,
                "move it out of Trash to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "trash_message",
                format!("message {id} already in Trash; permanent delete refused"),
                false,
                "no state changed",
            );
            Err("message is already in Trash; permanent deletion is not available to agents".into())
        }
    }

    pub fn create_draft(
        &mut self,
        account_id: &str,
        to: Vec<String>,
        subject: &str,
        body: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("create_draft", confirmed, now)?;
        if self.store.account(account_id).is_none() {
            self.log(
                now,
                "create_draft",
                format!("no account {account_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no account with id {account_id}"));
        }
        if to.len() > crate::MAX_ADDRESSES_PER_FIELD
            || subject.chars().count() > 998
            || body.len() > crate::MAX_BODY_TEXT_BYTES
            || subject.chars().any(|c| c.is_control())
        {
            self.log(
                now,
                "create_draft",
                "refused: draft exceeds size bounds".into(),
                false,
                "no state changed",
            );
            return Err("draft exceeds size bounds".into());
        }
        let id = format!("agent-draft-{}", self.next_draft);
        self.next_draft += 1;
        let mut draft = ComposeDraft::new(&id, account_id, now);
        draft.edit_recipients(to, now);
        draft.edit_subject(subject.to_string(), now);
        draft.edit_body(body.to_string(), now);
        // Materialize in Drafts exactly like the GUI autosave.
        if let Some(folder) = self
            .store
            .system_folder(account_id, FolderKind::Drafts)
            .map(|f| f.id.clone())
        {
            let from = self.from_address(account_id);
            let msg = draft.to_message(&folder, from, now);
            self.store.messages.retain(|m| m.id != msg.id);
            self.store.messages.push(msg);
        }
        self.store.drafts.push(draft);
        self.log(
            now,
            "create_draft",
            format!("draft {id} {subject:?} created (not sent)"),
            true,
            "trash the draft message to undo",
        );
        Ok(id)
    }

    fn from_address(&self, account_id: &str) -> Address {
        match self.store.account(account_id) {
            Some(a) => Address::new(Some(&a.display_name), &a.email),
            None => Address::new(None, "unknown@crabby.local"),
        }
    }

    /// Queue a draft to the Outbox. Needs `can_send` and always
    /// explicit confirmation. The result is queued, never sent
    /// by this facade (no transport/credentials).
    pub fn queue_draft(
        &mut self,
        draft_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<OutboxEntry, String> {
        if !self.permissions.can_send {
            self.log(
                now,
                "queue_draft",
                "refused: no send permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not send or queue mail".into());
        }
        if !confirmed {
            self.log(
                now,
                "queue_draft",
                "refused: confirmation required (always for sending)".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let Some(draft) = self.store.drafts.iter().find(|d| d.id == draft_id).cloned() else {
            self.log(
                now,
                "queue_draft",
                format!("no draft {draft_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no draft with id {draft_id}"));
        };
        match draft.queue_outbox(now) {
            Ok(entry) => {
                // Persistent queued entry, mirroring the GUI,
                // carrying any compose delivery options; the
                // GUI sync cycle is what actually sends it.
                let from = self.from_address(&draft.account_id);
                let outgoing = OutgoingMessage::from_draft(&draft, from, now);
                let queued = draft
                    .parsed_send_options()
                    .map_err(|e| format!("cannot queue: {e}"))
                    .and_then(|options| {
                        QueuedMessage::new_with_options(
                            &format!("queue-{}", draft.id),
                            &draft.account_id,
                            &draft.id,
                            &outgoing,
                            now,
                            options,
                        )
                        .map_err(|e| format!("cannot queue: {e}"))
                    })?;
                self.store.outbox_queue.retain(|q| q.id != queued.id);
                self.store.outbox_queue.push(queued);
                // Materialize into the Outbox as a queued message,
                // mirroring the GUI; it is labelled queued.
                if let Some(outbox) = self
                    .store
                    .system_folder(&draft.account_id, FolderKind::Outbox)
                    .map(|f| f.id.clone())
                {
                    let from = self.from_address(&draft.account_id);
                    let mut msg = draft.to_message(&outbox, from, now);
                    msg.id = format!("outbox-{}", draft.id);
                    msg.flags.draft = false;
                    self.store.messages.retain(|m| m.id != msg.id);
                    self.store.messages.push(msg);
                }
                self.store.drafts.retain(|d| d.id != draft.id);
                self.outbox.push(entry.clone());
                self.log(
                    now,
                    "queue_draft",
                    format!(
                        "draft {draft_id} {:?} to {:?} queued in Outbox (not sent: the GUI sync cycle sends it via SMTP)",
                        draft.subject, draft.to
                    ),
                    true,
                    "trash the queued Outbox message to undo",
                );
                Ok(entry)
            }
            Err(errors) => {
                self.log(
                    now,
                    "queue_draft",
                    format!("draft {draft_id} invalid: {}", errors.join("; ")),
                    false,
                    "no state changed",
                );
                Err(format!("cannot queue: {}", errors.join("; ")))
            }
        }
    }

    /// SMTP send. Always refuses in this facade (no transport
    /// or credentials), whatever
    /// the permissions, and the attempt is audited so an agent
    /// cannot quietly believe mail went out.
    pub fn send_message(
        &mut self,
        draft_id: &str,
        _confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.log(
            now,
            "send_message",
            format!("refused send of {draft_id}: no SMTP transport in agent facade"),
            false,
            "no state changed; nothing was sent",
        );
        Err(
            "agent facade has no SMTP transport/credentials; queue_draft queues to the Outbox instead"
                .into(),
        )
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountView>, String> {
        self.read_gate()?;
        let active = self.store.active_account().map(|a| a.id.clone());
        Ok(self
            .store
            .accounts
            .iter()
            .map(|a| AccountView {
                id: a.id.clone(),
                display_name: a.display_name.clone(),
                email: a.email.clone(),
                active: active.as_deref() == Some(a.id.as_str()),
                configured: crate::wiring::account_is_configured(Some(a)),
            })
            .collect())
    }

    pub fn set_active_account(
        &mut self,
        account_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_active_account", confirmed, now)?;
        if self.store.set_active_account(account_id) {
            self.log(
                now,
                "set_active_account",
                format!("active account -> {account_id}"),
                true,
                "switch back to undo",
            );
            Ok(())
        } else {
            self.log(
                now,
                "set_active_account",
                format!("no account {account_id}"),
                false,
                "no state changed",
            );
            Err(format!("no account with id {account_id}"))
        }
    }

    fn body_gate(&mut self, action: &str, detail: String, now: i64) -> Result<(), String> {
        if self.permissions.can_read_body {
            Ok(())
        } else {
            self.log(
                now,
                action,
                format!("refused: {detail}"),
                false,
                "no state changed",
            );
            Err("permission denied: this needs the body grant".into())
        }
    }

    /// Export one message as `.eml` text. Body grant required
    /// and audited: an export is a body read in bulk form.
    pub fn export_message_eml(&mut self, id: &str, now: i64) -> Result<String, String> {
        self.body_gate("export_message_eml", format!("message {id}"), now)?;
        match self.store.message(id).cloned() {
            Some(msg) => {
                self.log(
                    now,
                    "export_message_eml",
                    format!("message {id} {:?} exported as .eml", msg.subject_display()),
                    true,
                    "export is read-only",
                );
                let eml = message_to_eml(&msg);
                if eml.len() > MAX_EXPORT_BYTES {
                    return Err("export exceeds the 32 MiB agent cap".into());
                }
                Ok(eml)
            }
            None => {
                self.log(
                    now,
                    "export_message_eml",
                    format!("no message {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no message with id {id}"))
            }
        }
    }

    pub fn export_folder_mbox(&mut self, folder_id: &str, now: i64) -> Result<String, String> {
        self.body_gate("export_folder_mbox", format!("folder {folder_id}"), now)?;
        if self.store.folder(folder_id).is_none() {
            self.log(
                now,
                "export_folder_mbox",
                format!("no folder {folder_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no folder with id {folder_id}"));
        }
        let count = self.store.folder_messages(folder_id).len();
        self.log(
            now,
            "export_folder_mbox",
            format!("folder {folder_id} exported as mbox ({count} messages)"),
            true,
            "export is read-only",
        );
        let mbox = self.store.export_folder_mbox(folder_id);
        if mbox.len() > MAX_EXPORT_BYTES {
            return Err(
                "folder export exceeds the 32 MiB agent cap; export a smaller folder".into(),
            );
        }
        Ok(mbox)
    }

    pub fn import_mail(
        &mut self,
        account_id: &str,
        folder_id: &str,
        text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<ImportReport, String> {
        self.gate("import_mail", confirmed, now)?;
        if text.len() > crate::interop::MAX_IMPORT_BYTES {
            self.log(
                now,
                "import_mail",
                "refused: import exceeds size cap".into(),
                false,
                "no state changed",
            );
            return Err("import text exceeds the size cap".into());
        }
        match self
            .store
            .import_mail_text(account_id, folder_id, text, now)
        {
            Ok(report) => {
                self.log(
                    now,
                    "import_mail",
                    format!(
                        "imported {} into {folder_id} ({} duplicates skipped)",
                        report.imported, report.skipped_duplicates
                    ),
                    true,
                    "trash the imported messages to undo",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "import_mail",
                    format!("import into {folder_id} failed: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Sender authentication verdict recorded for a message
    /// (Leap-8): SPF/DKIM/DMARC as the receiving server
    /// recorded them, with alignment and display-name checks.
    /// Header metadata, not body data, so `can_read` suffices
    /// and no audit entry is owed. `None` means no auth
    /// headers were present at import time (not a failure).
    pub fn sender_authentication(&self, id: &str) -> Result<Option<SenderAuthentication>, String> {
        self.read_gate()?;
        self.store
            .message(id)
            .map(|m| m.authentication.clone())
            .ok_or_else(|| format!("no message with id {id}"))
    }

    pub fn unsubscribe_actions(&self, id: &str) -> Result<Vec<UnsubscribeAction>, String> {
        self.read_gate()?;
        self.store
            .message(id)
            .map(unsubscribe_actions)
            .ok_or_else(|| format!("no message with id {id}"))
    }

    /// Invite contents (summary, description, location,
    /// organizer) are attachment body data, so this is a body
    /// read like `read_message`, not metadata: body grant
    /// required and audited.
    pub fn calendar_invite(
        &mut self,
        id: &str,
        now: i64,
    ) -> Result<Option<CalendarInvite>, String> {
        self.body_gate("calendar_invite", format!("message {id}"), now)?;
        match self.store.message(id).map(message_invite) {
            Some(invite) => {
                self.log(
                    now,
                    "calendar_invite",
                    format!(
                        "message {id} invite {}",
                        if invite.is_some() { "read" } else { "absent" }
                    ),
                    true,
                    "invite read is read-only",
                );
                Ok(invite)
            }
            None => {
                self.log(
                    now,
                    "calendar_invite",
                    format!("no message {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no message with id {id}"))
            }
        }
    }

    /// Create an RSVP reply draft for the invite on a message.
    /// Draft only; queueing/sending stays behind `can_send`.
    pub fn create_rsvp_draft(
        &mut self,
        id: &str,
        rsvp: Rsvp,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("create_rsvp_draft", confirmed, now)?;
        let Some(original) = self.store.message(id).cloned() else {
            self.log(
                now,
                "create_rsvp_draft",
                format!("no message {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no message with id {id}"));
        };
        let Some(invite) = message_invite(&original) else {
            self.log(
                now,
                "create_rsvp_draft",
                format!("message {id} has no calendar invite"),
                false,
                "no state changed",
            );
            return Err(format!("message {id} has no calendar invite"));
        };
        let draft_id = format!("agent-draft-{}", self.next_draft);
        self.next_draft += 1;
        let attendee = self.from_address(&original.account_id);
        let draft = rsvp_draft(&invite, &original, &attendee, rsvp, &draft_id, now);
        if let Some(folder) = self
            .store
            .system_folder(&original.account_id, FolderKind::Drafts)
            .map(|f| f.id.clone())
        {
            let msg = draft.to_message(&folder, attendee, now);
            self.store.messages.retain(|m| m.id != msg.id);
            self.store.messages.push(msg);
        }
        self.store.drafts.push(draft);
        self.log(
            now,
            "create_rsvp_draft",
            format!(
                "RSVP {} draft {draft_id} for invite {:?} (not sent)",
                rsvp.label(),
                invite.summary
            ),
            true,
            "trash the draft message to undo",
        );
        Ok(draft_id)
    }

    /// OpenPGP keyring summaries (Leap-15). Metadata only:
    /// key id, algorithm, user id, trust and status flags —
    /// never secret material, so `can_read` suffices.
    pub fn pgp_key_summaries(&self, now: i64) -> Result<Vec<String>, String> {
        self.read_gate()?;
        let now_u32 = now.max(0) as u32;
        Ok(self
            .keyring
            .keys
            .iter()
            .take(crate::openpgp::MAX_KEYRING_KEYS)
            .map(|k| key_summary(k, now_u32))
            .collect())
    }

    /// OpenPGP assessment of one message against the keyring:
    /// signature verdicts and, when a held key allows,
    /// decrypted/cleartext body. That is a body read, so the
    /// body grant is required and the call is audited; the
    /// audit detail carries only the message id and outcome
    /// kind, never recovered text. No passphrase is accepted
    /// here — a locked key reports `needs_passphrase`.
    pub fn pgp_assess_message(&mut self, id: &str, now: i64) -> Result<MessageSecurity, String> {
        self.body_gate("pgp_assess_message", format!("message {id}"), now)?;
        let Some(msg) = self.store.message(id).cloned() else {
            self.log(
                now,
                "pgp_assess_message",
                format!("no message {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no message with id {id}"));
        };
        let result = assess_message(&msg, &self.keyring, None, now.max(0) as u32);
        self.log(
            now,
            "pgp_assess_message",
            format!("message {id} assessed: {:?}", result.kind),
            true,
            "assessment is read-only; message unchanged",
        );
        Ok(result)
    }

    /// Import an OpenPGP key block (armored or binary) into
    /// the facade keyring. Importing a key is a trust
    /// decision, so it always confirms even when the host
    /// disabled ordinary confirmation; the import itself
    /// never silently changes an existing key's trust.
    /// Returns the merge report; persisting the keyring is
    /// the host's job (this facade holds no file path).
    pub fn pgp_import_key(
        &mut self,
        key_block: &[u8],
        confirmed: bool,
        now: i64,
    ) -> Result<PgpImportReport, String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "pgp_import_key",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if !confirmed {
            self.log(
                now,
                "pgp_import_key",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        if key_block.len() > crate::openpgp::MAX_PGP_BYTES {
            self.log(
                now,
                "pgp_import_key",
                "refused: key block too large".into(),
                false,
                "no state changed",
            );
            return Err("OpenPGP key block too large".into());
        }
        match self.keyring.import(key_block) {
            Ok(report) => {
                self.log(
                    now,
                    "pgp_import_key",
                    format!(
                        "imported OpenPGP key(s): {} added, {} updated",
                        report.added, report.updated
                    ),
                    true,
                    "remove the key from the keyring to undo",
                );
                Ok(report)
            }
            Err(e) => {
                self.log(
                    now,
                    "pgp_import_key",
                    "refused: unparseable key block".into(),
                    false,
                    "no state changed",
                );
                Err(format!("cannot import OpenPGP key: {e}"))
            }
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_mailbox;

    fn demo_api(perms: AgentPermissions) -> (AgentApi, String, String) {
        let store = demo_mailbox(1_700_000_000);
        let account = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&account, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        (AgentApi::new(store, perms), account, inbox)
    }

    #[test]
    fn pgp_verbs_are_gated_and_round_trip() {
        use crate::openpgp::{clearsign, export_public_key, generate_key, MessageSecurityKind};
        let now = 1_700_000_100i64;
        let key = generate_key("Agent Test", "agent@example.com", now as u32, 0).unwrap();
        let public = export_public_key(&key);
        let signed = clearsign(&key, "hello agent", now as u32).unwrap();

        // Default grant: summaries readable (empty), assess and
        // import refused and audited.
        let (mut api, _a, inbox) = demo_api(AgentPermissions::default());
        assert!(api.pgp_key_summaries(now).unwrap().is_empty());
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        assert!(api.pgp_assess_message(&id, now).is_err());
        assert!(api.pgp_import_key(public.as_bytes(), true, now).is_err());

        // Control+body grant: import needs explicit confirm,
        // then a clearsigned body verifies against the keyring.
        let perms = AgentPermissions {
            can_read_body: true,
            can_control: true,
            ..AgentPermissions::default()
        };
        let (mut api, _a, inbox) = demo_api(perms);
        assert!(api.pgp_import_key(public.as_bytes(), false, now).is_err());
        let report = api.pgp_import_key(public.as_bytes(), true, now).unwrap();
        assert_eq!(report.added, 1);
        let summaries = api.pgp_key_summaries(now).unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(
            summaries[0].contains("agent@example.com"),
            "{}",
            summaries[0]
        );
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        api.store
            .messages
            .iter_mut()
            .find(|m| m.id == id)
            .unwrap()
            .body_text = signed;
        let assessed = api.pgp_assess_message(&id, now).unwrap();
        assert_eq!(assessed.kind, MessageSecurityKind::Clearsigned);
        assert!(assessed.verdicts.iter().any(|v| v.is_valid()));
        assert!(assessed
            .recovered_text
            .as_deref()
            .unwrap_or_default()
            .contains("hello agent"));
        // Audit never carries recovered body text.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("hello agent")));
        for name in ["pgp_key_summaries", "pgp_assess_message", "pgp_import_key"] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn sender_authentication_verb_is_metadata_gated() {
        use crate::authentication::{evaluate_sender_authentication, AuthVerdict};
        let (mut api, _account, inbox) = demo_api(AgentPermissions::default());
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        // Demo mail carries no auth headers: None, not a failure.
        assert_eq!(api.sender_authentication(&id).unwrap(), None);
        // Record a failed verdict and read it back.
        let msg = api.store.messages.iter_mut().find(|m| m.id == id).unwrap();
        msg.authentication = evaluate_sender_authentication(
            &msg.from.clone(),
            None,
            &["mx.example; dmarc=fail header.from=example.com".to_string()],
            None,
            &[],
        );
        let auth = api.sender_authentication(&id).unwrap().unwrap();
        assert_eq!(auth.verdict, AuthVerdict::Failed);
        assert!(api.sender_authentication("no-such-id").is_err());
        // The verb is advertised under the read grant.
        let info = api
            .actions()
            .into_iter()
            .find(|a| a.name == "sender_authentication")
            .expect("verb advertised");
        assert!(info.allowed && !info.requires_confirmation);
        // Without the read grant it refuses like other metadata.
        let (api2, _a, _i) = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(api2.sender_authentication(&id).is_err());
    }

    #[test]
    fn default_grant_reads_metadata_only() {
        let (mut api, _account, inbox) = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        let folders = api.list_folders().unwrap();
        assert!(folders.iter().any(|f| f.kind == "inbox"));
        let messages = api.list_messages(&inbox).unwrap();
        assert!(!messages.is_empty());
        // Snippets are body text: withheld without the body grant.
        assert!(messages.iter().all(|m| m.snippet.is_empty()));
        let id = messages[0].id.clone();
        assert!(api.read_message(&id, now).is_err());
        assert!(api.mark_read(&id, true, true, now).is_err());
        assert!(api.trash_message(&id, true, now).is_err());
        assert_eq!(api.audit().len(), 3);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn metadata_search_cannot_probe_bodies() {
        let (mut api, _account, _inbox) = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        // A word that occurs only in some demo body, not metadata.
        let body_word = api
            .store
            .messages
            .iter()
            .flat_map(|m| m.body_text.split_whitespace())
            .find(|w| {
                let w = w.to_lowercase();
                w.len() > 6
                    && w.chars().all(|c| c.is_ascii_alphabetic())
                    && !api.store.messages.iter().any(|m| {
                        m.subject.to_lowercase().contains(&w)
                            || m.from.email.to_lowercase().contains(&w)
                    })
            })
            .map(|w| w.to_lowercase());
        if let Some(word) = body_word {
            let hits = api.search_messages(&word, None, false, now).unwrap();
            assert!(
                hits.is_empty(),
                "body word {word:?} leaked via metadata search"
            );
        }
        // Subject search still works and is not body-audited.
        let subject_word = api.store.messages[0]
            .subject
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        assert!(!api
            .search_messages(&subject_word, None, false, now)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn body_reads_audited_and_html_omitted() {
        let perms = AgentPermissions {
            can_read_body: true,
            ..AgentPermissions::default()
        };
        let (mut api, _account, inbox) = demo_api(perms);
        let now = 1_700_000_100;
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        let view = api.read_message(&id, now).unwrap();
        assert!(!view.body_text.is_empty());
        assert_eq!(api.audit().len(), 1);
        assert!(api.audit()[0].ok);
        assert!(!api.audit()[0]
            .detail
            .contains(&view.body_text[..20.min(view.body_text.len())]));
    }

    #[test]
    fn control_flow_and_fake_sent_refusals() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_body: false,
            can_control: true,
            can_send: false,
            require_confirmation: true,
        };
        let (mut api, account, inbox) = demo_api(perms);
        let now = 1_700_000_100;
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        assert!(api.mark_read(&id, true, false, now).is_err());
        api.mark_read(&id, true, true, now).unwrap();
        api.set_flagged(&id, true, true, now).unwrap();
        let sent = api
            .store
            .system_folder(&account, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        assert!(api.move_message(&id, &sent, true, now).is_err());
        api.trash_message(&id, true, now).unwrap();
        // Second trash = permanent delete territory: refused.
        assert!(api.trash_message(&id, true, now).is_err());
        assert!(api.store.message(&id).is_some());
    }

    #[test]
    fn queue_needs_send_grant_and_always_confirmation_never_sent() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_body: false,
            can_control: true,
            can_send: false,
            require_confirmation: false,
        };
        let (mut api, account, _inbox) = demo_api(perms);
        let now = 1_700_000_100;
        let draft = api
            .create_draft(
                &account,
                vec!["friend@example.com".into()],
                "Hello",
                "Body",
                false,
                now,
            )
            .unwrap();
        assert!(api.queue_draft(&draft, true, now).is_err());
        api.permissions.can_send = true;
        // Confirmation always required for sending, even though
        // the host disabled it for ordinary control.
        assert!(api.queue_draft(&draft, false, now).is_err());
        let entry = api.queue_draft(&draft, true, now).unwrap();
        assert!(entry.state.label().contains("will send when connected"));
        let outbox = api
            .store
            .system_folder(&account, FolderKind::Outbox)
            .unwrap()
            .id
            .clone();
        assert!(api
            .list_messages(&outbox)
            .unwrap()
            .iter()
            .any(|m| m.subject == "Hello"));
        // Nothing landed in Sent, and send still refuses.
        let sent = api
            .store
            .system_folder(&account, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        assert!(api
            .list_messages(&sent)
            .unwrap()
            .iter()
            .all(|m| m.subject != "Hello"));
        assert!(api.send_message(&draft, true, now).is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "send_message" && !e.ok));
    }

    #[test]
    fn actions_catalog_marks_unavailable_verbs() {
        let (api, _a, _i) = demo_api(AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(!find("read_message").allowed);
        assert!(find("queue_draft").requires_confirmation);
        assert!(!find("send_message").allowed);
        assert!(!find("delete_permanently").allowed);
        assert!(!find("sync_account").allowed);
    }
    #[test]
    fn plan_imap_session_verb_is_stateless_and_honest() {
        let perms = AgentPermissions {
            can_read: true,
            ..AgentPermissions::default()
        };
        let (mut api, _a, _i) = demo_api(perms);
        let now = 1_700_000_100;
        let profile = api
            .plan_imap_session(
                "IMAP4rev1 IMAP4rev2 REPLACE SAVELIMIT=250",
                "",
                600,
                500,
                now,
            )
            .unwrap();
        assert!(profile.rev2_advertised && !profile.rev2_enabled);
        assert!(profile.replace_advertised);
        assert_eq!(profile.limits.save_limit, Some(250));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "plan_imap_session" && a.allowed));
        // Oversized capability text refused, audited.
        assert!(api
            .plan_imap_session(&"X ".repeat(5000), "", 0, 1, now)
            .is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "plan_imap_session" && !e.ok));
    }
    #[test]
    fn accounts_export_import_unsubscribe_invite_verbs() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_body: true,
            can_control: true,
            can_send: false,
            require_confirmation: true,
        };
        let (mut api, account, inbox) = demo_api(perms);
        let now = 1_700_000_100;
        let accounts = api.list_accounts().unwrap();
        assert_eq!(accounts.len(), 1);
        assert!(accounts[0].active);
        assert!(api.set_active_account(&account, false, now).is_err());
        api.set_active_account(&account, true, now).unwrap();

        let invite_id = api
            .store
            .messages
            .iter()
            .find(|m| message_invite(m).is_some())
            .map(|m| m.id.clone())
            .expect("demo invite");
        let invite = api.calendar_invite(&invite_id, now).unwrap().unwrap();
        assert!(invite.is_request());
        let draft = api
            .create_rsvp_draft(&invite_id, Rsvp::Tentative, true, now)
            .unwrap();
        assert!(api.store.drafts.iter().any(|d| d.id == draft));

        let news_id = api
            .store
            .messages
            .iter()
            .find(|m| m.list_unsubscribe.is_some())
            .map(|m| m.id.clone())
            .expect("demo newsletter");
        assert_eq!(api.unsubscribe_actions(&news_id).unwrap().len(), 2);

        let eml = api.export_message_eml(&news_id, now).unwrap();
        assert!(eml.contains("List-Unsubscribe:"));
        let mbox = api.export_folder_mbox(&inbox, now).unwrap();
        let report = api.import_mail(&account, &inbox, &mbox, true, now).unwrap();
        assert!(report.skipped_duplicates >= 1, "{report:?}");
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "export_folder_mbox" && e.ok));

        // Invite contents are body data: metadata-only grant
        // must not read them.
        let (mut meta_api, _acc, _inbox) = demo_api(AgentPermissions {
            can_read: true,
            can_read_body: false,
            can_control: false,
            can_send: false,
            require_confirmation: true,
        });
        assert!(meta_api.calendar_invite(&invite_id, now).is_err());
        assert!(meta_api.unsubscribe_actions(&news_id).is_ok());
    }
    #[test]
    fn sieve_preview_and_generation_verbs() {
        let (mut api, _account, _inbox) = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        let id = api.store.messages[0].id.clone();
        let subject = api.store.messages[0].subject.clone();
        let script = format!(
            "require \"fileinto\"; if header :contains \"Subject\" {:?} {{ fileinto \"Later\"; }}",
            subject.split_whitespace().next().unwrap_or("x")
        );
        let preview = api.sieve_preview(&script, &id, now).unwrap();
        assert!(!preview.implicit_keep, "{preview:?}");
        assert!(preview.outcome_lines.iter().any(|l| l.contains("Later")));
        // Parse errors are diagnostics, not errors or fake outcomes.
        let bad = api.sieve_preview("frobnicate;", &id, now).unwrap();
        assert!(!bad.diagnostics.is_empty() && bad.outcome_lines.is_empty());
        // Body tests need the body grant under default permissions.
        assert!(api
            .sieve_preview(
                "require \"body\"; if body :contains \"x\" { discard; }",
                &id,
                now
            )
            .is_err());
        let generated = api.generate_sieve_from_rules(now).unwrap();
        assert!(generated.script.contains("Generated by Crabby Mail"));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "sieve_preview" && e.ok));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "sieve_preview" && a.allowed));
    }

    #[test]
    fn leap2_health_counts_only_and_bounds() {
        let (mut api, _account, _inbox) = demo_api(AgentPermissions::default());
        let health = api.health().unwrap();
        assert_eq!(health.accounts, 1);
        assert!(health.messages > 0);
        assert!(health.unread > 0);
        assert!(!health.can_read_body);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "health" && a.allowed));
        // No read grant: health refuses like other reads.
        let (api2, _, _) = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(api2.health().is_err());
        // Audit ring is bounded and drops are counted.
        for i in 0..(MAX_AUDIT_ENTRIES + 5) {
            let _ = api.read_message("nope", 1_700_000_000 + i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert!(api.audit_dropped() >= 5);
        // Oversized search / draft inputs refuse honestly.
        assert!(api
            .search_messages(&"x".repeat(2000), None, false, 1)
            .is_err());
    }
    #[test]
    fn leap6_vacation_agent_verbs_gate_and_queue() {
        let mut store = MailStore::new();
        let acc = store.add_account("Me", "me@example.com");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let raw = "From: alice@example.com\r\nSubject: Hi\r\nMessage-ID: <a1@example.com>\r\n\r\nhello\r\n";
        let mut msg = crate::parse_mime_message(raw).into_message(&acc, &inbox, 1_800_000_000);
        msg.id = "m1".into();
        store.messages.push(msg);
        let raw2 = "From: bot@example.com\r\nSubject: Report\r\nAuto-Submitted: auto-generated\r\n\r\nx\r\n";
        let mut msg2 = crate::parse_mime_message(raw2).into_message(&acc, &inbox, 1_800_000_000);
        msg2.id = "m2".into();
        store.messages.push(msg2);
        let perms = AgentPermissions {
            can_read: true,
            can_read_body: false,
            can_control: true,
            can_send: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(store, perms);
        let now = 1_800_000_000i64;
        // Automated mail suppressed through the facade too.
        assert!(api.vacation_plan("m2", None, None, "Away.", now).is_err());
        let plan = api.vacation_plan("m1", None, None, "Away.", now).unwrap();
        assert_eq!(plan.to, "alice@example.com");
        // Confirmation always required for queueing.
        assert!(api
            .queue_vacation_reply("m1", None, None, "Away.", false, now)
            .is_err());
        let entry = api
            .queue_vacation_reply("m1", None, None, "Away.", true, now)
            .unwrap();
        assert_eq!(entry.state, crate::OutboxState::QueuedOffline);
        // Ledger now suppresses a second reply inside :days.
        assert!(api
            .vacation_plan("m1", None, None, "Away.", now + 3600)
            .is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "queue_vacation_reply" && a.allowed));
    }

    #[test]
    fn leap7_vacation_trigger_agent_verb() {
        let mut store = MailStore::new();
        let acc = store.add_account("Me", "me@example.com");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let now = 1_800_000_000i64;
        let raw = "From: alice@example.com\r\nTo: me@example.com\r\nSubject: Hi\r\nMessage-ID: <a1@example.com>\r\n\r\nhello\r\n";
        let mut msg = crate::parse_mime_message(raw).into_message(&acc, &inbox, now);
        msg.id = "m1".into();
        msg.date_unix = now - 60;
        store.messages.push(msg);
        store.vacation = crate::sieve::VacationConfig {
            enabled: true,
            days: 7,
            subject: None,
            message: "Away.".into(),
            from_unix: now - 3600,
            until_unix: 0,
            addresses: vec![],
        };
        let perms = AgentPermissions {
            can_read: true,
            can_read_body: false,
            can_control: true,
            can_send: true,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(store, perms);
        assert!(
            api.run_vacation_trigger(false, now).is_err(),
            "confirmation required"
        );
        let report = api.run_vacation_trigger(true, now).unwrap();
        assert_eq!(report.queued.len(), 1);
        assert_eq!(api.outbox.len(), 1, "queued, not sent");
        assert!(api.store.drafts.is_empty(), "draft materialized to Outbox");
        // Re-run is idempotent via the ledger.
        let report2 = api.run_vacation_trigger(true, now + 60).unwrap();
        assert!(report2.queued.is_empty() && report2.suppressed.len() == 1);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "run_vacation_trigger" && a.allowed && a.requires_confirmation));
    }

    #[test]
    fn filter_rules_verbs_dry_run_default_and_control_gated_apply() {
        let now = 1_700_000_100;
        // Read-only default grant: validate + dry-run + export
        // work; apply refuses; body conditions refuse.
        let (mut api, _account, inbox) = demo_api(AgentPermissions::default());
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        let subject_word = api
            .store
            .message(&id)
            .unwrap()
            .subject
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        let json = format!(
            r#"{{"format":"crabby-mail-filter-rules","version":1,"rules":[{{"id":"r1","name":"Tag it","enabled":true,"priority":1,"mode":"all","stop_processing":false,"conditions":[{{"kind":"subject","pattern":{{"match":"contains","text":{subject_word:?},"case_insensitive":true}}}}],"actions":[{{"kind":"tag","label":"AgentTagged"}},{{"kind":"forward_plan","to":["team@example.org"]}}]}}]}}"#
        );
        assert!(api
            .filter_rules_validate(Some(&json), now)
            .unwrap()
            .is_empty());
        let eval = api.filter_rules_dry_run(Some(&json), &id, now).unwrap();
        assert_eq!(eval.matched_rule_ids, vec!["r1".to_string()]);
        assert_eq!(eval.forward_plans.len(), 1);
        // Dry-run mutated nothing.
        assert!(!api
            .store
            .message(&id)
            .unwrap()
            .labels
            .contains(&"AgentTagged".to_string()));
        assert!(api.filter_rules_apply(Some(&json), &id, true, now).is_err());
        assert!(api
            .filter_rules_export(now)
            .unwrap()
            .contains("crabby-mail-filter-rules"));
        // Body condition needs the body grant even to dry-run.
        let body_json = json.replace("\"kind\":\"subject\"", "\"kind\":\"body\"");
        assert!(api
            .filter_rules_dry_run(Some(&body_json), &id, now)
            .is_err());
        // Stored-rules dry-run (None) works under read grant.
        assert!(api.filter_rules_dry_run(None, &id, now).is_ok());
        // Control grant + confirmation applies; forward stays a plan.
        let (mut api2, _a2, inbox2) = demo_api(AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        });
        let id2 = api2.list_messages(&inbox2).unwrap()[0].id.clone();
        assert!(
            api2.filter_rules_apply(Some(&json), &id2, false, now)
                .is_err(),
            "confirmation required"
        );
        let drafts_before = api2.store.drafts.len();
        let report = api2
            .filter_rules_apply(Some(&json), &id2, true, now)
            .unwrap();
        assert_eq!(report.forward_plans.len(), 1);
        assert_eq!(
            api2.store.drafts.len(),
            drafts_before,
            "forward plan queued/created nothing"
        );
        assert!(api2
            .store
            .message(&id2)
            .unwrap()
            .labels
            .contains(&"AgentTagged".to_string()));
        for name in [
            "filter_rules_validate",
            "filter_rules_dry_run",
            "filter_rules_apply",
            "filter_rules_export",
        ] {
            assert!(
                api2.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
        let apply_info = api2
            .actions()
            .into_iter()
            .find(|a| a.name == "filter_rules_apply")
            .unwrap();
        assert!(apply_info.allowed && apply_info.requires_confirmation);
    }

    #[test]
    fn deferral_verbs_plan_schedule_cancel() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_body: false,
            can_control: true,
            can_send: false,
            require_confirmation: true,
        };
        let (mut api, _account, inbox) = demo_api(perms);
        // Fri 2026-12-18 12:00 UTC.
        let now = 1_797_595_200;
        let clock = ZoneClock::fixed(0).unwrap();
        let policy = DeferPolicy::workday();
        let plan = api
            .plan_deferral(
                DeferKind::Snooze,
                DeferPreset::TomorrowAt {
                    secs_of_day: 8 * 3_600,
                },
                &clock,
                &policy,
                now,
            )
            .unwrap();
        // Saturday rolls to Monday 08:00; plan alone queues nothing.
        assert_eq!(plan.due_wall.civil(), (2026, 12, 21));
        assert!(api.list_deferrals().unwrap().is_empty());
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        // Confirmation gate, then a real recorded snooze.
        assert!(api
            .schedule_deferral(
                DeferKind::Snooze,
                &id,
                DeferPreset::TomorrowAt {
                    secs_of_day: 8 * 3_600
                },
                &clock,
                &policy,
                false,
                now,
            )
            .is_err());
        api.schedule_deferral(
            DeferKind::Snooze,
            &id,
            DeferPreset::TomorrowAt {
                secs_of_day: 8 * 3_600,
            },
            &clock,
            &policy,
            true,
            now,
        )
        .unwrap();
        assert!(api.store.is_snoozed(&id, now));
        let listed = api.list_deferrals().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].target_id, id);
        // Unknown draft target refuses; cancel works once.
        assert!(api
            .schedule_deferral(
                DeferKind::SendLater,
                "no-such-draft",
                DeferPreset::TomorrowAt {
                    secs_of_day: 8 * 3_600
                },
                &clock,
                &policy,
                true,
                now,
            )
            .is_err());
        assert!(api
            .cancel_deferral(DeferKind::Snooze, &id, true, now)
            .unwrap());
        assert!(!api
            .cancel_deferral(DeferKind::Snooze, &id, true, now)
            .unwrap());
        for name in [
            "plan_deferral",
            "list_deferrals",
            "schedule_deferral",
            "cancel_deferral",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn leap12_threading_verb_is_read_gated() {
        let (mut api, _account, inbox) = demo_api(AgentPermissions::default());
        let plan = api
            .plan_conversation_threads(Some(&inbox), &ThreadingConfig::default(), 1_700_000_100)
            .unwrap();
        assert!(!plan.threads.is_empty());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "plan_conversation_threads" && a.allowed));
        let (mut denied, _a, _i) = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .plan_conversation_threads(None, &ThreadingConfig::default(), 1_700_000_100)
            .is_err());
    }

    #[test]
    fn leap13_retention_and_storage_verbs_are_read_gated() {
        use crate::retention::RetentionAction;
        let (mut api, _account, _inbox) = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        let policies = vec![RetentionPolicy::new(
            "archive-old",
            "Archive old",
            RetentionAction::Archive,
            365,
        )];
        let config = RetentionConfig {
            now_unix: now,
            ..RetentionConfig::default()
        };
        let before = api.store.messages.len();
        let plan = api.retention_plan(&policies, &config, now).unwrap();
        assert_eq!(plan.report.messages_scanned, before);
        assert_eq!(api.store.messages.len(), before, "planning moved nothing");
        let report = api.storage_report(now, 5, now).unwrap();
        assert_eq!(report.messages_scanned, before);
        for name in ["retention_plan", "storage_report"] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name} advertised"
            );
        }
        let (mut denied, _a, _i) = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied.retention_plan(&policies, &config, now).is_err());
        assert!(denied.storage_report(now, 5, now).is_err());
    }

    #[test]
    fn leap14_outbox_drain_verb_is_read_gated() {
        let (mut api, _account, _inbox) = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        let before = api.store.outbox_queue.len();
        let plan = api
            .plan_outbox_drain(&OutboxPolicy::default(), now)
            .unwrap();
        assert_eq!(plan.entries.len(), before);
        assert_eq!(
            api.store.outbox_queue.len(),
            before,
            "planning sent nothing"
        );
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "plan_outbox_drain" && a.allowed));
        let (mut denied, _a, _i) = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .plan_outbox_drain(&OutboxPolicy::default(), now)
            .is_err());
    }

    #[test]
    fn vacation_and_pending_edit_verbs_are_gated_and_honest() {
        let now = 1_700_000_100i64;
        let vacation = crate::JmapVacation {
            enabled: true,
            subject: Some("Out of office".into()),
            text_body: Some("Away until January 3.".into()),
            ..Default::default()
        };
        // Default grant (read only): unknown reported as
        // unknown on a non-JMAP demo account; queue refused.
        let (mut api, account, _inbox) = demo_api(AgentPermissions::default());
        let view = api.vacation_response(&account, now).unwrap();
        assert!(!view.is_jmap);
        assert!(!view.known);
        assert!(view.pending.is_none());
        assert!(api
            .queue_vacation_response(&account, vacation.clone(), true, now)
            .is_err());
        assert!(api.pending_jmap_edits(&account, now).unwrap().is_empty());

        // Send grant + JMAP account: confirm required, then
        // queued (not applied), previous returned for undo.
        let perms = AgentPermissions {
            can_send: true,
            ..AgentPermissions::default()
        };
        let (mut api, account, _inbox) = demo_api(perms);
        api.store.accounts[0].jmap = Some(crate::JmapAccountConfig::new(
            "https://example.com/.well-known/jmap",
            "demo@example.com",
            crate::JmapAuthMode::Bearer,
        ));
        assert!(api
            .queue_vacation_response(&account, vacation.clone(), false, now)
            .is_err());
        let previous = api
            .queue_vacation_response(&account, vacation.clone(), true, now)
            .unwrap();
        assert!(previous.is_none());
        let view = api.vacation_response(&account, now).unwrap();
        assert!(view.is_jmap);
        assert!(!view.known, "never fetched is unknown, not disabled");
        assert!(view.pending.is_some());
        // Enabled without a body refuses by name.
        let empty = crate::JmapVacation {
            enabled: true,
            ..Default::default()
        };
        assert!(api
            .queue_vacation_response(&account, empty, true, now)
            .is_err());
        // Audit never carries the vacation body.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("Away until January 3")));
        for name in [
            "vacation_response",
            "queue_vacation_response",
            "pending_jmap_edits",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn plan_urlauth_verb_is_read_gated_and_redacted() {
        let now = 1_700_000_100i64;
        let (mut api, _account, _inbox) = demo_api(AgentPermissions::default());
        let plan = api
            .plan_urlauth(
                "imap://joe@example.com/INBOX/;UID=20;URLAUTH=anonymous",
                "INTERNAL",
                now,
            )
            .unwrap();
        assert_eq!(plan.warnings.len(), 2);
        assert!(api.actions().iter().any(|a| a.name == "plan_urlauth"));
        assert!(api
            .plan_urlauth(
                "imap://example.com/INBOX/;UID=20;URLAUTH=authuser",
                "INTERNAL",
                now
            )
            .is_err());
        let denied_perms = AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        };
        let (mut denied, _a, _i) = demo_api(denied_perms);
        assert!(denied
            .plan_urlauth(
                "imap://joe@example.com/INBOX/;UID=20;URLAUTH=authuser",
                "INTERNAL",
                now
            )
            .is_err());
    }

    #[test]
    fn leap25_autodiscovery_verbs_are_read_gated_and_stateless() {
        let now = 1_700_000_100i64;
        let (mut api, _account, _inbox) = demo_api(AgentPermissions::default());
        let plan = api.autodiscovery_plan("ada@example.com", now).unwrap();
        assert_eq!(plan.domain, "example.com");
        assert_eq!(plan.candidates.len(), 4);
        assert!(plan
            .candidates
            .iter()
            .all(|c| c.url.starts_with("https://")));
        let document = r#"<?xml version="1.0"?>
<clientConfig version="1.1"><emailProvider id="example.com">
<domain>example.com</domain><displayName>Example Mail</displayName>
<incomingServer type="imap"><hostname>imap.example.com</hostname><port>993</port>
<socketType>SSL</socketType><authentication>password-cleartext</authentication>
<username>%EMAILADDRESS%</username></incomingServer>
<outgoingServer type="smtp"><hostname>smtp.example.com</hostname><port>587</port>
<socketType>STARTTLS</socketType><authentication>password-cleartext</authentication>
<username>%EMAILADDRESS%</username></outgoingServer>
</emailProvider></clientConfig>"#;
        let result = api
            .parse_discovery_document("autoconfig", "ada@example.com", document, now)
            .unwrap();
        assert_eq!(
            result.best(crate::DiscoveredKind::Imap).unwrap().host,
            "imap.example.com"
        );
        assert_eq!(result.best(crate::DiscoveredKind::Smtp).unwrap().port, 587);
        for name in ["autodiscovery_plan", "parse_discovery_document"] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
        let (mut denied, _a, _i) = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied.autodiscovery_plan("ada@example.com", now).is_err());
        assert!(denied
            .parse_discovery_document("autoconfig", "ada@example.com", document, now)
            .is_err());
    }

    #[test]
    fn leap26_contacts_delivery_arc_carddav_verbs() {
        use crate::contacts::{Contact, ContactEmail, EmailKind};
        let now = 1_700_000_100i64;
        // Default grant: reads allowed, mutations refused.
        let (mut api, account, _inbox) = demo_api(AgentPermissions::default());
        assert!(api.search_contacts("", now).unwrap().is_empty());
        assert!(api.delivery_reports(&account, now).unwrap().is_empty());
        assert!(api.carddav_status(now).unwrap().is_none());
        let mut contact = Contact::new("", "Maya Chen");
        contact.emails.push(ContactEmail {
            address: "maya@example.com".into(),
            kind: EmailKind::Work,
            preferred: true,
        });
        assert!(api.add_contact(contact.clone(), true, now).is_err());

        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let (mut api, account, inbox) = demo_api(perms);
        // Confirmation required by default policy.
        assert!(api.add_contact(contact.clone(), false, now).is_err());
        let stored = api.add_contact(contact.clone(), true, now).unwrap();
        assert!(!stored.id.is_empty());
        // Duplicate e-mail refused, not merged.
        assert!(api.add_contact(contact.clone(), true, now).is_err());
        assert_eq!(api.search_contacts("maya", now).unwrap().len(), 1);
        // Audit never carries the address.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("maya@example.com")));
        // Update returns previous; delete always confirms.
        let mut edited = stored.clone();
        edited.organization = "Example".into();
        let previous = api.update_contact(edited, true, now).unwrap();
        assert!(previous.organization.is_empty());
        assert!(api.delete_contact(&stored.id, false, now).is_err());
        let deleted = api.delete_contact(&stored.id, true, now).unwrap();
        assert_eq!(deleted.id, stored.id);
        assert!(api.search_contacts("", now).unwrap().is_empty());
        // ARC: demo message has no ARC headers -> None; bad id refused.
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        assert!(api.arc_assessment(&id, now).unwrap().is_none());
        assert!(api.arc_assessment("nope", now).is_err());
        assert!(api.delivery_reports("nope", now).is_err());
        let _ = account;
        for name in [
            "search_contacts",
            "add_contact",
            "update_contact",
            "delete_contact",
            "delivery_reports",
            "arc_assessment",
            "carddav_status",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }
    #[test]
    fn leap31_verbs_gate_and_work() {
        let now = 1_797_422_400;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let (mut api, _account, inbox) = demo_api(perms);
        assert!(api.smime_cert_list(now).unwrap().is_empty());
        let der = crate::leap31::demo_certificate_der("Ada", "ada@example.com", now, false);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            crate::leap31::b64_encode(&der)
        );
        // Always-confirm at the facade gate too.
        assert!(api
            .smime_cert_import(&pem, "ada@example.com", "keychain:ada", false, now)
            .is_err());
        assert_eq!(
            api.smime_cert_import(&pem, "ada@example.com", "keychain:ada", true, now)
                .unwrap(),
            1
        );
        // Private keys refused, never stored.
        assert!(api
            .smime_cert_import(
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
                "",
                "",
                true,
                now
            )
            .is_err());
        let (cert, warnings, plan) = api
            .smime_cert_assess("ada@example.com", "sign", now)
            .unwrap();
        assert!(cert.is_some());
        assert!(warnings.iter().any(|w| w.contains("chain not validated")));
        assert!(plan.missing_piece.unwrap().contains("keychain"));
        assert!(!api.template_list(now).unwrap().is_empty());
        let rendered = api.template_render_plan("ack-review", now).unwrap();
        assert!(rendered.body.contains("Maya"));
        let id = api.list_messages(&inbox).unwrap()[0].id.clone();
        let (until, _) = api.snooze_plan(&id, "tomorrow_morning", 0, now).unwrap();
        assert!(until > now);
        assert!(api
            .snooze_apply(&id, "tomorrow_morning", 0, false, now)
            .is_err());
        api.snooze_apply(&id, "tomorrow_morning", 0, true, now)
            .unwrap();
        let assessment = api.reminder_assess(now).unwrap();
        assert_eq!(assessment.rows.len(), 1);
        let fp = api.smime_cert_list(now).unwrap()[0].fingerprint.clone();
        assert!(api.smime_cert_remove(&fp, true, now).unwrap());
        for name in [
            "smime_cert_list",
            "smime_cert_assess",
            "smime_cert_import",
            "smime_cert_remove",
            "template_list",
            "template_render_plan",
            "reminder_assess",
            "snooze_plan",
            "snooze_apply",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }
    #[test]
    fn leap32_verbs_gate_and_work() {
        let now = 1_797_422_400;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let (mut api, account, inbox) = demo_api(perms);
        assert!(api.contact_group_list(now).is_ok());
        let text = "From: a@example.com\nSubject: Imported one\nMessage-ID: <leap32-1@example.com>\n\nbody\n";
        let plan = api.mailbox_import_plan(&account, text, now).unwrap();
        assert_eq!(plan.importable, 1);
        assert!(api
            .mailbox_import_apply(&account, &inbox, text, false, now)
            .is_err());
        let (imported, _, _) = api
            .mailbox_import_apply(&account, &inbox, text, true, now)
            .unwrap();
        assert_eq!(imported, 1);
        let manifest = api
            .mailbox_export_plan("folder", &inbox, "mbox", now)
            .unwrap();
        assert!(!manifest.entries.is_empty());
        assert!(!api.smart_folder_list(now).unwrap().is_empty());
        let (problems, _) = api.smart_folder_assess("X", "from:maya", now).unwrap();
        assert!(problems.is_empty());
        let (diag, steps) = api.account_diagnostics(&account, now).unwrap();
        assert!(
            !diag.redacted_report().contains("demo@example.com")
                || diag.email_redacted.contains("***")
        );
        assert!(!steps.is_empty());
        for name in [
            "contact_group_list",
            "contact_merge_plan",
            "contact_merge_apply",
            "mailbox_import_plan",
            "mailbox_import_apply",
            "mailbox_export_plan",
            "smart_folder_list",
            "smart_folder_assess",
            "account_diagnostics",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn leap34_verbs_gate_and_work() {
        let now = 1_797_422_400;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let (mut api, _account, _inbox) = demo_api(perms);
        let queue = api.focus_queue(10, now).unwrap();
        assert!(!queue.is_empty());
        assert!(!queue[0].reasons.is_empty());
        let id = queue[0].message_id.clone();
        assert!(api
            .focus_batch_apply("flag", &[id.clone()], false, now)
            .is_err());
        assert_eq!(
            api.focus_batch_apply("flag", &[id], true, now).unwrap(),
            (1, 0)
        );
        assert!(api.focus_batch_apply("delete", &[], true, now).is_err());
        let _ = api.waiting_on_list(3, now).unwrap();
        let audit = api.attachment_audit(now).unwrap();
        assert!(audit.total_attachments >= audit.risky);
        assert!(!api.folder_forecast(now).unwrap().is_empty());
        for name in [
            "focus_queue",
            "focus_batch_apply",
            "waiting_on_list",
            "attachment_audit",
            "folder_forecast",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn leap33_verbs_gate_and_work() {
        let now = 1_797_422_400;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let (mut api, _account, inbox) = demo_api(perms);
        assert!(api.smart_query_validate("is:unread", now).unwrap());
        assert!(api.smart_query_validate("bogus:x", now).is_err());
        api.store
            .folder_policies
            .upsert(crate::leap33::FolderPolicy {
                folder_id: inbox.clone(),
                enabled: true,
                older_than_days: Some(1),
                min_size_bytes: None,
                outcome: crate::leap33::RetentionOutcome::Archive,
                exempt_flagged: true,
                exempt_unread: true,
            })
            .unwrap();
        assert_eq!(api.retention_policy_list(now).unwrap().policies.len(), 1);
        let _run = api.retention_dry_run(now).unwrap();
        assert!(api.retention_apply(false, now).is_err());
        assert!(api.retention_apply(true, now).is_ok());
        let mid = api.store.messages[0].id.clone();
        assert!(!api
            .message_source_inspect(&mid, now)
            .unwrap()
            .headers
            .is_empty());
        assert!(api
            .print_preview_plan(&mid, now)
            .unwrap()
            .to_html()
            .contains("<html>"));
        assert!(api
            .identity_upsert(
                "Demo",
                "demo2@example.com",
                "",
                "Demo",
                "smime-sign",
                false,
                now
            )
            .is_err());
        api.identity_upsert(
            "Demo",
            "demo2@example.com",
            "",
            "Demo",
            "smime-sign",
            true,
            now,
        )
        .unwrap();
        assert_eq!(api.identity_list(now).unwrap().len(), 1);
        for name in [
            "smart_query_validate",
            "retention_policy_list",
            "retention_dry_run",
            "retention_apply",
            "message_source_inspect",
            "print_preview_plan",
            "identity_list",
            "identity_upsert",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }
}
