//! Semantic agent API: a UI-free facade over the notification
//! center for agents and automation, following the suite
//! pattern (crabby-clock / crabby-services): explicit
//! permissions, confirmation for destructive control, and an
//! audit entry for every attempt, allowed or refused.
//!
//! Unlike per-app posting (default-allow, OS convention), the
//! agent API is **deny-by-default**: every capability starts
//! off and must be granted explicitly. Reading notification
//! bodies is itself a capability, because bodies can contain
//! message previews and sign-in alerts.
//!
//! Library facade only, not a network service; see README.

use crate::digest::{
    DigestPolicy, DigestStatus, MAX_DIGEST_INTERVAL_SECS, MAX_DIGEST_MAX_AGE_SECS,
    MAX_DIGEST_THRESHOLD, MIN_DIGEST_INTERVAL_SECS, MIN_DIGEST_MAX_AGE_SECS,
};
use crate::model::{
    sanitize_text, Center, DigestOutcome, FocusMode, HistoryEntry, NewNotification, Notification,
    PostOutcome, Urgency,
};

/// Result of an agent `flush_digest`: counts and delivery
/// only, never the summarized titles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestFlushReport {
    pub total: usize,
    pub critical: usize,
    pub summary_id: Option<u64>,
    pub delivery: String,
}

/// Agent posting rate cap: at most this many accepted posts
/// per rolling minute, however the caller is granted.
pub const MAX_AGENT_POSTS_PER_MINUTE: usize = 10;
/// Audit ring cap (most recent entries kept).
pub const MAX_AUDIT_ENTRIES: usize = 1000;
/// Search results cap: one call never dumps the whole inbox.
pub const MAX_SEARCH_RESULTS: usize = 50;
use crate::schedule::FocusSchedule;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_dismiss: bool,
    pub can_snooze: bool,
    pub can_invoke_actions: bool,
    pub can_manage_focus: bool,
    pub can_manage_permissions: bool,
    pub can_post: bool,
    /// Destructive calls (clear all, invoke action, permission
    /// changes) need `confirmed: true` from the caller.
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    /// Deny-by-default: nothing is granted implicitly.
    fn default() -> Self {
        Self {
            can_read: false,
            can_dismiss: false,
            can_snooze: false,
            can_invoke_actions: false,
            can_manage_focus: false,
            can_manage_permissions: false,
            can_post: false,
            require_confirmation: true,
        }
    }
}

impl AgentPermissions {
    pub fn read_only() -> Self {
        Self {
            can_read: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// Counts an agent can act on without reading bodies. Still
/// gated by `can_read`: even counts leak activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub live: usize,
    pub unread: usize,
    pub snoozed: usize,
    pub critical: usize,
    pub history: usize,
    pub focus: FocusMode,
}

/// One row of [`AgentApi::list_redacted`]: no title, no body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedNotification {
    pub id: u64,
    pub app_id: String,
    pub urgency: Urgency,
    pub read: bool,
    pub snoozed: bool,
    pub created_unix: i64,
    pub action_count: usize,
    pub has_body: bool,
}

pub struct AgentApi {
    pub center: Center,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    post_times: Vec<i64>,
}

impl AgentApi {
    pub fn new(center: Center, permissions: AgentPermissions) -> Self {
        Self {
            center,
            permissions,
            audit: Vec::new(),
            post_times: Vec::new(),
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Bounded audit ring; details are sanitized/capped here
        // so no caller can smuggle control/bidi text or a
        // megabyte string into the audit surface. Callers must
        // still keep notification titles/bodies out of details
        // (redaction), this is only the backstop.
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit
                .drain(..self.audit.len() - (MAX_AUDIT_ENTRIES - 1));
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: sanitize_text(action, 64, false),
            detail: sanitize_text(&detail, 240, false),
            ok,
            undo_note: sanitize_text(undo, 128, false),
        });
    }

    fn gate_read(&mut self, action: &str, now: i64) -> Result<(), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                action,
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read notifications".into());
        }
        Ok(())
    }

    fn gate(
        &mut self,
        action: &str,
        granted: bool,
        capability: &str,
        destructive: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        if !granted {
            self.log(
                now,
                action,
                format!("refused: no {capability} permission"),
                false,
                "no state changed",
            );
            return Err(format!(
                "permission denied: agent may not {capability} notifications"
            ));
        }
        if destructive && self.permissions.require_confirmation && !confirmed {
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

    pub fn list(&mut self, now: i64) -> Result<&[Notification], String> {
        self.gate_read("list", now)?;
        let n = self.center.items().len();
        self.log(now, "list", format!("{n} live"), true, "read only");
        Ok(self.center.items())
    }

    pub fn search(&mut self, query: &str, now: i64) -> Result<Vec<&Notification>, String> {
        self.gate_read("search", now)?;
        // An empty query would dump every body; require a real
        // query, bound its length, and cap the result set.
        let query: String = query.trim().chars().take(256).collect();
        if query.is_empty() {
            self.log(
                now,
                "search",
                "refused: empty query".into(),
                false,
                "no state changed",
            );
            return Err("search query is empty".into());
        }
        self.log(now, "search", "search".into(), true, "read only");
        let mut results = self.center.search(&query);
        results.truncate(MAX_SEARCH_RESULTS);
        Ok(results)
    }

    /// Metadata-only listing: ids/apps/urgency/state, never
    /// titles or bodies. For agents that need to act (dismiss,
    /// snooze) without reading message content.
    pub fn list_redacted(&mut self, now: i64) -> Result<Vec<RedactedNotification>, String> {
        self.gate_read("list_redacted", now)?;
        let n = self.center.items().len();
        self.log(now, "list_redacted", format!("{n} live"), true, "read only");
        Ok(self
            .center
            .items()
            .iter()
            .map(|n| RedactedNotification {
                id: n.id,
                app_id: n.app_id.clone(),
                urgency: n.urgency,
                read: n.read,
                snoozed: n.is_snoozed(now),
                created_unix: n.created_unix,
                action_count: n.actions.len(),
                has_body: !n.body.is_empty(),
            })
            .collect())
    }

    pub fn history(&mut self, now: i64) -> Result<&[HistoryEntry], String> {
        self.gate_read("history", now)?;
        let n = self.center.history().len();
        self.log(now, "history", format!("{n} entries"), true, "read only");
        Ok(self.center.history())
    }

    pub fn summary(&mut self, now: i64) -> Result<Summary, String> {
        self.gate_read("summary", now)?;
        self.log(now, "summary", "counts".into(), true, "read only");
        Ok(Summary {
            live: self.center.items().len(),
            unread: self.center.unread(now),
            snoozed: self.center.snoozed_count(now),
            critical: self.center.critical_count(),
            history: self.center.history().len(),
            focus: self.center.effective_focus(),
        })
    }

    /// Post a notification as an agent (deny-by-default,
    /// confirmation required, rate-capped). Attribution is
    /// forced to the agent itself — a caller may not impersonate
    /// another app (e.g. a fake security alert) — urgency is
    /// capped below Critical so agents cannot bypass DND, and
    /// actions/replacement of other items are stripped.
    pub fn post(
        &mut self,
        mut new: NewNotification,
        confirmed: bool,
        now: i64,
    ) -> Result<PostOutcome, String> {
        self.gate(
            "post",
            self.permissions.can_post,
            "post",
            true,
            confirmed,
            now,
        )?;
        // Future timestamps count too: alternating caller clocks
        // must not erase the rate window.
        self.post_times.retain(|t| now.saturating_sub(*t) < 60);
        if self.post_times.len() >= MAX_AGENT_POSTS_PER_MINUTE {
            self.log(
                now,
                "post",
                "refused: rate limit".into(),
                false,
                "no state changed",
            );
            return Err("rate limit: too many agent posts in the last minute".into());
        }
        new.app_id = "crabby-agent".into();
        new.app_name = "Crabby Agent".into();
        if new.urgency == Urgency::Critical {
            new.urgency = Urgency::Normal;
        }
        new.actions.clear();
        new.replaces_id = None;
        new.source = crate::model::Source::Local;
        new.category = None;
        new.group_key = None;
        new.expires_in_secs = match new.expires_in_secs {
            Some(secs) if secs > 0 => Some(secs.min(7 * 24 * 3600)),
            _ => None,
        };
        match crate::post::post_coalescing(&mut self.center, new, now) {
            Ok(outcome) => {
                self.post_times.push(now);
                // Redacted audit: id + delivery only, never the
                // title/body the agent posted.
                let detail = format!(
                    "posted id {} ({})",
                    outcome
                        .id
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "none".into()),
                    outcome.delivery.label()
                );
                self.log(now, "post", detail, true, "dismiss the posted id");
                Ok(outcome)
            }
            Err(e) => {
                self.log(
                    now,
                    "post",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Health probe: counts + focus only, no bodies. Still
    /// read-gated (counts leak activity).
    pub fn health(&mut self, now: i64) -> Result<String, String> {
        let s = self.summary(now)?;
        Ok(format!(
            "ok live={} unread={} critical={} focus={}",
            s.live,
            s.unread,
            s.critical,
            s.focus.tag()
        ))
    }

    pub fn dismiss(&mut self, id: u64, now: i64) -> Result<bool, String> {
        self.gate(
            "dismiss",
            self.permissions.can_dismiss,
            "dismiss",
            false,
            false,
            now,
        )?;
        let ok = self.center.dismiss(id, now);
        self.log(
            now,
            "dismiss",
            format!("id {id}: {}", if ok { "dismissed" } else { "not found" }),
            ok,
            "closed item is in history",
        );
        Ok(ok)
    }

    pub fn snooze(&mut self, id: u64, minutes: i64, now: i64) -> Result<i64, String> {
        self.gate(
            "snooze",
            self.permissions.can_snooze,
            "snooze",
            false,
            false,
            now,
        )?;
        match self.center.snooze(id, minutes, now) {
            Ok(until) => {
                self.log(
                    now,
                    "snooze",
                    format!("id {id} for {minutes}m"),
                    true,
                    "wakes automatically",
                );
                Ok(until)
            }
            Err(e) => {
                self.log(now, "snooze", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    /// Invoking an action can trigger app behavior (open, reply,
    /// approve), so it is destructive-class: confirmation-gated.
    pub fn invoke_action(
        &mut self,
        id: u64,
        action_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate(
            "invoke_action",
            self.permissions.can_invoke_actions,
            "invoke actions on",
            true,
            confirmed,
            now,
        )?;
        match self.center.invoke_action(id, action_id, now) {
            Ok(action) => {
                self.log(
                    now,
                    "invoke_action",
                    format!("id {id} action {:?}", action.id),
                    true,
                    "app-side effect cannot be undone here",
                );
                Ok(action.label)
            }
            Err(e) => {
                self.log(now, "invoke_action", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn clear_all(
        &mut self,
        include_critical: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<usize, String> {
        self.gate(
            "clear_all",
            self.permissions.can_dismiss,
            "dismiss",
            true,
            confirmed,
            now,
        )?;
        let n = self.center.clear_all(now, include_critical);
        self.log(
            now,
            "clear_all",
            format!("cleared {n} (include_critical={include_critical})"),
            true,
            "closed items are in history",
        );
        Ok(n)
    }

    pub fn set_focus(&mut self, mode: FocusMode, now: i64) -> Result<(), String> {
        self.gate(
            "set_focus",
            self.permissions.can_manage_focus,
            "change focus mode for",
            false,
            false,
            now,
        )?;
        self.center.focus = mode;
        self.log(
            now,
            "set_focus",
            format!("focus = {}", mode.label()),
            true,
            "set focus back to Off",
        );
        Ok(())
    }

    /// List focus schedules (read-gated: names/times reveal
    /// the user's routine, e.g. work hours).
    pub fn list_schedules(&mut self, now: i64) -> Result<&[FocusSchedule], String> {
        self.gate_read("list_schedules", now)?;
        let n = self.center.schedules.len();
        self.log(
            now,
            "list_schedules",
            format!("{n} schedules"),
            true,
            "read only",
        );
        Ok(self.center.schedules.schedules())
    }

    /// Add or replace a focus schedule by name. Same gate as
    /// `set_focus` (not destructive-class: it only silences
    /// future banners and is trivially reversible), audited.
    pub fn upsert_schedule(&mut self, schedule: FocusSchedule, now: i64) -> Result<(), String> {
        self.gate(
            "upsert_schedule",
            self.permissions.can_manage_focus,
            "change focus mode for",
            false,
            false,
            now,
        )?;
        let label = schedule.label();
        match self.center.schedules.upsert(schedule) {
            Ok(()) => {
                self.log(now, "upsert_schedule", label, true, "remove the schedule");
                Ok(())
            }
            Err(e) => {
                self.log(now, "upsert_schedule", e.clone(), false, "no state changed");
                Err(e)
            }
        }
    }

    pub fn remove_schedule(&mut self, name: &str, now: i64) -> Result<bool, String> {
        self.gate(
            "remove_schedule",
            self.permissions.can_manage_focus,
            "change focus mode for",
            false,
            false,
            now,
        )?;
        let removed = self.center.schedules.remove(name);
        self.log(
            now,
            "remove_schedule",
            format!(
                "{}: {}",
                sanitize_text(name, 60, false),
                if removed { "removed" } else { "not found" }
            ),
            removed,
            "re-add the schedule",
        );
        Ok(removed)
    }

    /// Change one per-app permission field: `allowed`,
    /// `banners`, `allow_in_focus`, `keep_history`, `digest`,
    /// `sound` (turning `digest` off also drops the app's
    /// queued digest entries; `sound` gates future posts'
    /// recorded sound decision, which the sound engine
    /// plays at the post site).
    pub fn set_app_permission(
        &mut self,
        app_id: &str,
        app_name: &str,
        field: &str,
        value: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate(
            "set_app_permission",
            self.permissions.can_manage_permissions,
            "manage app permissions for",
            true,
            confirmed,
            now,
        )?;
        // Validate everything before touching state: previously
        // an unknown field still created a permission row while
        // the audit claimed "no state changed".
        if !matches!(
            field,
            "allowed" | "banners" | "allow_in_focus" | "keep_history" | "digest" | "sound"
        ) {
            let e = format!(
                "unknown permission field {:?}",
                sanitize_text(field, 64, false)
            );
            self.log(
                now,
                "set_app_permission",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let app_id = sanitize_text(app_id, 128, false);
        if app_id.is_empty() {
            let e = "app id is empty".to_string();
            self.log(
                now,
                "set_app_permission",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.center.permission(&app_id).is_none()
            && self.center.permissions.len() >= crate::model::MAX_PERMISSIONS
        {
            let e = "permission table is full".to_string();
            self.log(
                now,
                "set_app_permission",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let mut dropped = 0usize;
        if field == "digest" {
            // Validated above (id, table room); drops queued
            // entries when opting out.
            dropped = self
                .center
                .set_app_digest(&app_id, app_name, value)
                .unwrap_or(0);
        } else {
            let perm = self.center.permission_mut(&app_id, app_name);
            match field {
                "allowed" => perm.allowed = value,
                "banners" => perm.banners = value,
                "allow_in_focus" => perm.allow_in_focus = value,
                "sound" => perm.sound = value,
                _ => perm.keep_history = value,
            }
        }
        let _ = dropped;
        self.log(
            now,
            "set_app_permission",
            format!("{app_id} {field} = {value} (digest entries dropped: {dropped})"),
            true,
            "toggle the same field back",
        );
        Ok(())
    }

    /// Counts-only digest state (queued/critical/apps,
    /// policy, due/deferred). No titles: reading status
    /// must not become a content oracle.
    pub fn digest_status(&mut self, now: i64) -> Result<DigestStatus, String> {
        self.gate_read("digest_status", now)?;
        let status = self.center.digest_status(now);
        self.log(
            now,
            "digest_status",
            format!("{} queued", status.queued),
            true,
            "read only",
        );
        Ok(status)
    }

    /// Replace the digest policy. Permission-management
    /// gated and confirmation-gated; out-of-range values
    /// are refused (audited, no state changed), never
    /// silently clamped into a policy nobody configured.
    pub fn set_digest_policy(
        &mut self,
        policy: DigestPolicy,
        confirmed: bool,
        now: i64,
    ) -> Result<DigestPolicy, String> {
        self.gate(
            "set_digest_policy",
            self.permissions.can_manage_permissions,
            "manage app permissions for",
            true,
            confirmed,
            now,
        )?;
        let valid = (MIN_DIGEST_INTERVAL_SECS..=MAX_DIGEST_INTERVAL_SECS)
            .contains(&policy.interval_secs)
            && (1..=MAX_DIGEST_THRESHOLD).contains(&policy.flush_threshold)
            && (MIN_DIGEST_MAX_AGE_SECS..=MAX_DIGEST_MAX_AGE_SECS).contains(&policy.max_age_secs);
        if !valid {
            let e = "digest policy out of range".to_string();
            self.log(
                now,
                "set_digest_policy",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let applied = self.center.set_digest_policy(policy);
        self.log(
            now,
            "set_digest_policy",
            format!(
                "enabled={} interval={} threshold={} max_age={}",
                applied.enabled,
                applied.interval_secs,
                applied.flush_threshold,
                applied.max_age_secs
            ),
            true,
            "set the previous policy back",
        );
        Ok(applied)
    }

    /// Flush the digest now into one summary notification.
    /// Dismiss-class (it drains the queue) and
    /// confirmation-gated. An empty/blocked queue is an
    /// honest `Ok(None)`-style report with total 0, not an
    /// error; the report carries counts only.
    pub fn flush_digest(&mut self, confirmed: bool, now: i64) -> Result<DigestFlushReport, String> {
        self.gate(
            "flush_digest",
            self.permissions.can_dismiss,
            "dismiss",
            true,
            confirmed,
            now,
        )?;
        let outcome = self.center.deliver_due_digest(now, true);
        let report = match &outcome {
            DigestOutcome::Delivered { summary, outcome } => DigestFlushReport {
                total: summary.total,
                critical: summary.critical,
                summary_id: outcome.id,
                delivery: outcome.delivery.label(),
            },
            other => DigestFlushReport {
                total: 0,
                critical: 0,
                summary_id: None,
                delivery: other.label(),
            },
        };
        self.log(
            now,
            "flush_digest",
            format!("{} notifications ({})", report.total, report.delivery),
            true,
            "dismiss the summary id; queued entries are not restored",
        );
        Ok(report)
    }

    /// Capability catalog for agent discovery, with honest
    /// allowed/reason per action under current permissions.
    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = &self.permissions;
        let reason = |granted: bool, what: &str| -> String {
            if granted {
                "allowed".into()
            } else {
                format!("permission denied: agent may not {what}")
            }
        };
        let confirm_reason = |granted: bool, what: &str| -> String {
            if !granted {
                format!("permission denied: agent may not {what}")
            } else if p.require_confirmation {
                "allowed with explicit confirmation".into()
            } else {
                "allowed".into()
            }
        };
        vec![
            ActionInfo {
                name: "list",
                description: "List live notifications (app, title, body, urgency, actions)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "list_redacted",
                description: "List live notifications as metadata only (no titles or bodies)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "search",
                description: "Search live notifications (non-empty query, capped results)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "summary",
                description: "Live/unread/snoozed/critical counts and focus mode",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "history",
                description: "Closed notifications with close reasons",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "post",
                description: "Post a notification as Crabby Agent (confirmation required, rate-capped, never critical; delivery obeys per-app prefs and focus/DND)",
                allowed: p.can_post,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_post, "post"),
            },
            ActionInfo {
                name: "health",
                description: "Health probe: live/unread/critical counts and focus mode",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "dismiss",
                description: "Dismiss one notification by id into history",
                allowed: p.can_dismiss,
                requires_confirmation: false,
                reason: reason(p.can_dismiss, "dismiss notifications"),
            },
            ActionInfo {
                name: "snooze",
                description: "Snooze one notification for N minutes",
                allowed: p.can_snooze,
                requires_confirmation: false,
                reason: reason(p.can_snooze, "snooze notifications"),
            },
            ActionInfo {
                name: "invoke_action",
                description: "Invoke a notification action (may trigger app behavior)",
                allowed: p.can_invoke_actions,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_invoke_actions, "invoke actions"),
            },
            ActionInfo {
                name: "clear_all",
                description: "Clear all live notifications (critical spared unless asked)",
                allowed: p.can_dismiss,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_dismiss, "dismiss notifications"),
            },
            ActionInfo {
                name: "set_focus",
                description: "Set focus mode: off, do not disturb, or focus",
                allowed: p.can_manage_focus,
                requires_confirmation: false,
                reason: reason(p.can_manage_focus, "change focus mode"),
            },
            ActionInfo {
                name: "list_schedules",
                description: "List named weekday focus schedules",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "upsert_schedule",
                description: "Add/replace a weekday focus schedule (work hours, weeknights)",
                allowed: p.can_manage_focus,
                requires_confirmation: false,
                reason: reason(p.can_manage_focus, "change focus mode"),
            },
            ActionInfo {
                name: "remove_schedule",
                description: "Remove a focus schedule by name",
                allowed: p.can_manage_focus,
                requires_confirmation: false,
                reason: reason(p.can_manage_focus, "change focus mode"),
            },
            ActionInfo {
                name: "set_app_permission",
                description: "Toggle per-app allowed/banners/allow_in_focus/keep_history/digest/sound",
                allowed: p.can_manage_permissions,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_manage_permissions, "manage app permissions"),
            },
            ActionInfo {
                name: "digest_status",
                description: "Digest queue counts and policy (no titles)",
                allowed: p.can_read,
                requires_confirmation: false,
                reason: reason(p.can_read, "read notifications"),
            },
            ActionInfo {
                name: "set_digest_policy",
                description: "Set digest enabled/interval/threshold/max-age (confirmation required)",
                allowed: p.can_manage_permissions,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_manage_permissions, "manage app permissions"),
            },
            ActionInfo {
                name: "flush_digest",
                description: "Deliver the queued digest summary now (confirmation required, counts-only report)",
                allowed: p.can_dismiss,
                requires_confirmation: p.require_confirmation,
                reason: confirm_reason(p.can_dismiss, "dismiss notifications"),
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{seed_demo, NewNotification};

    const NOW: i64 = 1_797_372_330;

    fn seeded(perms: AgentPermissions) -> AgentApi {
        let mut center = Center::default();
        seed_demo(&mut center, NOW);
        AgentApi::new(center, perms)
    }

    #[test]
    fn deny_by_default_everything_refused_and_audited() {
        let mut api = seeded(AgentPermissions::default());
        assert!(api.list(NOW).is_err());
        assert!(api.summary(NOW).is_err());
        assert!(api.dismiss(1, NOW).is_err());
        assert!(api.snooze(1, 15, NOW).is_err());
        assert!(api.invoke_action(1, "open", true, NOW).is_err());
        assert!(api.clear_all(true, true, NOW).is_err());
        assert!(api.set_focus(FocusMode::DoNotDisturb, NOW).is_err());
        assert!(api.list_schedules(NOW).is_err());
        assert!(api
            .upsert_schedule(crate::schedule::FocusSchedule::work_focus(), NOW)
            .is_err());
        assert!(api.remove_schedule("Work", NOW).is_err());
        assert!(api
            .set_app_permission("mail", "Mail", "allowed", false, true, NOW)
            .is_err());
        assert!(api.digest_status(NOW).is_err());
        assert!(api
            .set_digest_policy(DigestPolicy::default(), true, NOW)
            .is_err());
        assert!(api.flush_digest(true, NOW).is_err());
        assert_eq!(api.audit().len(), 14);
        assert!(api.audit().iter().all(|a| !a.ok));
        assert!(api.actions().iter().all(|a| !a.allowed));
        // Nothing changed.
        assert_eq!(api.center.items().len(), 7);
    }

    #[test]
    fn read_only_can_list_but_not_control() {
        let mut api = seeded(AgentPermissions::read_only());
        assert_eq!(api.list(NOW).unwrap().len(), 7);
        let s = api.summary(NOW).unwrap();
        assert_eq!(s.critical, 1);
        assert!(api.dismiss(1, NOW).is_err());
    }

    #[test]
    fn destructive_needs_confirmation() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_invoke_actions: true,
            ..AgentPermissions::default()
        };
        let mut api = seeded(perms);
        assert!(api.clear_all(false, false, NOW).is_err());
        assert_eq!(api.center.items().len(), 7);
        let cleared = api.clear_all(false, true, NOW).unwrap();
        assert_eq!(cleared, 6); // critical spared
        assert_eq!(api.center.items().len(), 1);
    }

    #[test]
    fn invoke_action_flow() {
        let perms = AgentPermissions {
            can_invoke_actions: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        let id = center
            .post(
                NewNotification::new("mail", "Mail", "Hi", "body").action("open", "Open"),
                NOW,
            )
            .unwrap()
            .id
            .unwrap();
        let mut api = AgentApi::new(center, perms);
        assert!(api.invoke_action(id, "open", false, NOW).is_err());
        assert_eq!(api.invoke_action(id, "open", true, NOW).unwrap(), "Open");
        assert!(api.center.items().is_empty());
        assert!(api.audit().iter().any(|a| a.ok));
    }

    #[test]
    fn sound_permission_field_gated_and_audited() {
        let mut api = AgentApi::new(Center::default(), AgentPermissions::default());
        // Deny-by-default: no grant, no change.
        assert!(api
            .set_app_permission("mail", "Mail", "sound", false, true, NOW)
            .is_err());
        api.permissions.can_manage_permissions = true;
        // Confirmation still required.
        assert!(api
            .set_app_permission("mail", "Mail", "sound", false, false, NOW)
            .is_err());
        api.set_app_permission("mail", "Mail", "sound", false, true, NOW)
            .unwrap();
        assert!(!api.center.permission("mail").unwrap().sound);
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "set_app_permission" && e.detail.contains("sound")));
    }

    #[test]
    fn digest_verbs_gated_counts_only_and_optout_field() {
        let perms = AgentPermissions {
            can_read: true,
            can_dismiss: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut center = Center::default();
        center.focus = FocusMode::DoNotDisturb;
        center
            .post(
                NewNotification::new("mail", "Mail", "Secret title", "body"),
                NOW,
            )
            .unwrap();
        center
            .post(NewNotification::new("chat", "Chat", "Hello", ""), NOW)
            .unwrap();
        let mut api = AgentApi::new(center, perms);
        let status = api.digest_status(NOW).unwrap();
        assert_eq!(status.queued, 2);
        assert_eq!(status.apps, 2);
        // Policy: confirmation + range validation.
        assert!(api
            .set_digest_policy(DigestPolicy::default(), false, NOW)
            .is_err());
        let wild = DigestPolicy {
            interval_secs: 5,
            ..DigestPolicy::default()
        };
        assert!(api.set_digest_policy(wild, true, NOW).is_err());
        assert_eq!(api.center.digest.policy.interval_secs, 3600);
        let tuned = DigestPolicy {
            interval_secs: 1800,
            ..DigestPolicy::default()
        };
        assert_eq!(
            api.set_digest_policy(tuned, true, NOW)
                .unwrap()
                .interval_secs,
            1800
        );
        // Per-app opt-out through set_app_permission drops queued.
        api.set_app_permission("mail", "Mail", "digest", false, true, NOW)
            .unwrap();
        assert_eq!(api.digest_status(NOW).unwrap().queued, 1);
        // Flush needs confirmation; report is counts-only and
        // the audit never carries the summarized titles.
        assert!(api.flush_digest(false, NOW).is_err());
        let report = api.flush_digest(true, NOW).unwrap();
        assert_eq!(report.total, 1);
        assert!(report.summary_id.is_some());
        assert!(api.center.digest.is_empty());
        assert!(api
            .audit()
            .iter()
            .all(|a| !a.detail.contains("Secret title") && !a.detail.contains("Hello")));
        // Empty flush is an honest zero, not an error.
        assert_eq!(api.flush_digest(true, NOW).unwrap().total, 0);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in ["digest_status", "set_digest_policy", "flush_digest"] {
            assert!(names.contains(&verb), "{verb}");
        }
    }

    #[test]
    fn schedule_management_gated_and_audited() {
        let perms = AgentPermissions {
            can_read: true,
            can_manage_focus: true,
            ..AgentPermissions::default()
        };
        let mut api = seeded(perms);
        assert!(api.list_schedules(NOW).unwrap().is_empty());
        api.upsert_schedule(crate::schedule::FocusSchedule::work_focus(), NOW)
            .unwrap();
        assert_eq!(api.list_schedules(NOW).unwrap().len(), 1);
        // Invalid schedule is refused and audited, state intact.
        let mut bad = crate::schedule::FocusSchedule::work_focus();
        bad.mode = FocusMode::Off;
        assert!(api.upsert_schedule(bad, NOW).is_err());
        assert_eq!(api.list_schedules(NOW).unwrap().len(), 1);
        assert!(api.remove_schedule("work", NOW).unwrap());
        assert!(api.list_schedules(NOW).unwrap().is_empty());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "upsert_schedule" && a.allowed));
    }

    #[test]
    fn focus_and_permission_management() {
        let perms = AgentPermissions {
            can_manage_focus: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut api = seeded(perms);
        api.set_focus(FocusMode::DoNotDisturb, NOW).unwrap();
        assert_eq!(api.center.focus, FocusMode::DoNotDisturb);
        assert!(api
            .set_app_permission("crabby-mail", "Crabby Mail", "bogus", true, true, NOW)
            .is_err());
        api.set_app_permission("crabby-mail", "Crabby Mail", "banners", false, true, NOW)
            .unwrap();
        assert!(!api.center.permission("crabby-mail").unwrap().banners);
    }
    #[test]
    fn audit_is_redacted_and_search_is_bounded() {
        let perms = AgentPermissions {
            can_read: true,
            can_post: true,
            can_manage_permissions: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        api.post(
            NewNotification::new("x", "y", "Secret sign-in code 123456", "body"),
            true,
            NOW,
        )
        .unwrap();
        assert!(
            api.audit()
                .iter()
                .all(|a| !a.detail.contains("Secret") && !a.detail.contains("123456")),
            "audit must not carry titles: {:?}",
            api.audit()
        );
        // Empty search refuses instead of dumping all bodies.
        assert!(api.search("   ", NOW).is_err());
        assert_eq!(api.search("secret", NOW).unwrap().len(), 1);
        // Redacted listing carries no title/body fields at all.
        let rows = api.list_redacted(NOW).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].app_id, "crabby-agent");
        assert!(rows[0].has_body);
        // Unknown permission field changes nothing (no row made).
        let before = api.center.permissions.len();
        assert!(api
            .set_app_permission("new-app", "New", "bogus", true, true, NOW)
            .is_err());
        assert_eq!(api.center.permissions.len(), before);
        assert!(api.center.permission("new-app").is_none());
        // Audit ring stays capped under a refusal flood.
        let mut denied = AgentApi::new(Center::default(), AgentPermissions::default());
        for i in 0..(MAX_AUDIT_ENTRIES + 500) {
            let _ = denied.list(NOW + i as i64);
        }
        assert_eq!(denied.audit().len(), MAX_AUDIT_ENTRIES);
    }

    #[test]
    fn depth_agent_post_cannot_forge_source() {
        let perms = AgentPermissions {
            can_post: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        let mut fake = NewNotification::new("x", "y", "Hi", "b");
        fake.source = crate::model::Source::WindowsToast;
        let out = api.post(fake, true, NOW).unwrap();
        assert_eq!(
            api.center.get(out.id.unwrap()).unwrap().source,
            crate::model::Source::Local
        );
    }

    #[test]
    fn depth_successful_reads_are_audited_and_rate_clock_cannot_rewind() {
        let mut api = seeded(AgentPermissions::read_only());
        assert!(api.list(NOW).is_ok());
        assert!(api.summary(NOW).is_ok());
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|a| a.ok));
        assert!(api.actions().iter().any(|a| a.name == "search"));
        let perms = AgentPermissions {
            can_post: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        for i in 0..MAX_AGENT_POSTS_PER_MINUTE {
            api.post(
                NewNotification::new("x", "y", format!("n{i}"), ""),
                true,
                NOW + 1000,
            )
            .unwrap();
        }
        // Rewinding the caller clock must not reset the cap.
        assert!(api
            .post(NewNotification::new("x", "y", "spam", ""), true, NOW)
            .is_err());
    }

    #[test]
    fn agent_post_forces_attribution_confirmation_and_rate_cap() {
        let perms = AgentPermissions {
            can_post: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Center::default(), perms);
        let fake = || {
            NewNotification::new("crabby-security", "Crabby Security", "Sign-in alert", "act")
                .urgency(Urgency::Critical)
                .action("open", "Open")
        };
        // Unconfirmed refused; confirmed lands as Crabby Agent,
        // never critical, no actions.
        assert!(api.post(fake(), false, NOW).is_err());
        let out = api.post(fake(), true, NOW).unwrap();
        let item = api.center.get(out.id.unwrap()).unwrap().clone();
        assert_eq!(item.app_id, "crabby-agent");
        assert_eq!(item.app_name, "Crabby Agent");
        assert_eq!(item.urgency, Urgency::Normal);
        assert!(item.actions.is_empty());
        // Rate cap: 10 accepted/minute.
        for i in 0..(MAX_AGENT_POSTS_PER_MINUTE - 1) {
            api.post(
                NewNotification::new("x", "y", format!("n{i}"), ""),
                true,
                NOW + 1,
            )
            .unwrap();
        }
        assert!(api
            .post(NewNotification::new("x", "y", "spam", ""), true, NOW + 2)
            .is_err());
        assert!(api.audit().iter().any(|a| !a.ok));
        // Health is read-gated.
        assert!(api.health(NOW).is_err());
    }
}
