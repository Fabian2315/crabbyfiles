//! Semantic agent API: read-only, UI-free facade over greeter
//! state, following the suite pattern (explicit permissions,
//! action catalogue, audit trail) with a hard rule on top:
//! **there is no login or unlock action**. An agent may observe
//! that the greeter is up; it may never sign anyone in, submit a
//! credential, switch user/session, change language/keyboard or
//! accessibility settings, or trigger a power action. Attempts
//! are refused and audited.
//!
//! The snapshot is privacy-filtered by construction: user and
//! session *counts*, the selected display name and session name
//! (already visible on the greeter itself), locale/keyboard
//! codes, lockout state, accessibility active-count and whether
//! a power confirmation is pending. No usernames list, uids,
//! shells, home paths or credential data of any kind.
//!
//! Library facade only, not a network service; see README.

use crate::model::{
    AccessibilitySettings, GreeterController, GreeterPhase, LocalePicker, PowerMenu,
};
// Tests construct PowerMenu phases directly via `super::*`.
#[cfg(test)]
use crate::model::PowerPhase;
use crate::shell::{self, AccessNode, Diagnostic};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest entries drop first and the drop is counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    // Deliberately no can_control / can_login field: signing in is
    // not a permission this API can grant.
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self { can_read: true }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub reason: String,
}

/// Privacy-filtered greeter snapshot for agents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginSnapshot {
    /// True while waiting for a credential (always true outside
    /// the labelled demo flow).
    pub awaiting_sign_in: bool,
    pub user_count: usize,
    pub session_count: usize,
    /// Display name already shown on the greeter; no username/uid.
    pub selected_user: Option<String>,
    pub selected_session: Option<String>,
    pub selected_session_kind: Option<&'static str>,
    pub locale_code: &'static str,
    pub keyboard_code: &'static str,
    pub lockout_remaining_secs: i64,
    pub failed_attempts: u32,
    pub accessibility_active: u32,
    pub power_confirmation_pending: bool,
    /// Always true in this crate; kept explicit so no consumer
    /// can mistake the snapshot for a real login state.
    pub preview_only: bool,
}

pub struct AgentApi {
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

impl AgentApi {
    pub fn new(permissions: AgentPermissions) -> Self {
        Self {
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            // Action names are caller-controlled: cap them so a
            // refused attempt cannot bloat the audit entry.
            action: shell::sanitize_display_text(action, 64),
            // Detail is capped too: it can embed caller text,
            // and 512 unbounded details would defeat the
            // audit bound (and invite log injection).
            detail: shell::sanitize_display_text(&detail, 192),
            ok,
        });
    }

    /// Audit entries dropped because the trail hit its bound.
    pub fn audit_dropped(&self) -> usize {
        // Audit is a read like any other (proof22).
        if self.permissions.can_read {
            self.audit_dropped
        } else {
            0
        }
    }

    pub fn snapshot(
        &self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<LoginSnapshot, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read greeter state".into());
        }
        let lockout = controller.current_lockout();
        Ok(LoginSnapshot {
            awaiting_sign_in: controller.phase == GreeterPhase::Greeter,
            user_count: controller.users.len(),
            session_count: controller.sessions.len(),
            selected_user: controller
                .current_user()
                .map(|u| shell::sanitize_display_text(&u.display_name, shell::MAX_LABEL_CHARS)),
            selected_session: controller
                .current_session()
                .map(|s| shell::sanitize_display_text(&s.name, shell::MAX_LABEL_CHARS)),
            selected_session_kind: controller.current_session().map(|s| s.kind.label()),
            locale_code: locale.locale().code,
            keyboard_code: locale.keyboard().code,
            lockout_remaining_secs: lockout.remaining_secs(now_unix),
            failed_attempts: lockout.consecutive_failures,
            accessibility_active: a11y.active_count(),
            power_confirmation_pending: power.confirmation_pending(now_unix),
            preview_only: true,
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed: read-only greeter snapshot".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let never = |what: &str| {
            format!(
                "never allowed: {what} requires the person at the keyboard and the OS authentication stack"
            )
        };
        vec![
            ActionInfo {
                name: "login_snapshot",
                description: "Read greeter state, counts and selection (privacy-filtered)",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "accessibility_tree",
                description: "Read the greeter accessibility/focus-order tree",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diagnostics",
                description: "Read greeter validation diagnostics",
                allowed: self.permissions.can_read,
                reason: read_reason,
            },
            ActionInfo {
                name: "login",
                description: "Sign a user in",
                allowed: false,
                reason: never("signing in"),
            },
            ActionInfo {
                name: "unlock",
                description: "Unlock a session",
                allowed: false,
                reason: never("unlocking"),
            },
            ActionInfo {
                name: "submit_credential",
                description: "Submit a password or PIN",
                allowed: false,
                reason: never("credential submission"),
            },
            ActionInfo {
                name: "switch_user",
                description: "Change the selected user",
                allowed: false,
                reason: never("user switching"),
            },
            ActionInfo {
                name: "change_session",
                description: "Change the selected desktop session",
                allowed: false,
                reason: never("session selection"),
            },
            ActionInfo {
                name: "power_action",
                description: "Sleep, restart or shut down",
                allowed: false,
                reason: never("power actions"),
            },
            ActionInfo {
                name: "change_locale_or_accessibility",
                description: "Change language, keyboard or accessibility settings",
                allowed: false,
                reason: never("greeter settings changes"),
            },
        ]
    }

    /// There is no login path. Exists so callers get a clear,
    /// audited refusal instead of a missing method to work around.
    pub fn attempt_login(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "login",
            "refused: agent API has no login action".into(),
            false,
        );
        Err("refused: the agent API cannot sign anyone in".into())
    }

    pub fn attempt_power(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "power_action",
            "refused: agent API has no power action".into(),
            false,
        );
        Err("refused: the agent API cannot trigger power actions".into())
    }

    /// Read-gated accessibility/focus-order tree. Same
    /// privacy rules as the snapshot: no usernames, uids,
    /// shells, exec lines or entry length.
    pub fn accessibility_tree(
        &self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read greeter state".into());
        }
        Ok(shell::accessibility_tree(
            controller, locale, a11y, power, now_unix,
        ))
    }

    /// Read-gated validation diagnostics (stable codes, no
    /// account identifiers in messages).
    pub fn diagnostics(
        &self,
        controller: &GreeterController,
        locale: &LocalePicker,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<Diagnostic>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read greeter state".into());
        }
        Ok(shell::diagnose(controller, locale, power, now_unix))
    }

    /// Deny-by-default dispatch for mutating verbs: every
    /// catalogue mutation — and every unknown verb — is refused
    /// and audited, with or without `confirmed`. Confirmation
    /// can never authorise signing in, switching, settings or
    /// power from this API; those need the person at the
    /// keyboard. Read verbs are not mutations and are refused
    /// here too, pointing at their dedicated methods.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        let known_read = matches!(
            action,
            "login_snapshot" | "accessibility_tree" | "diagnostics"
        );
        // The verb name is caller-controlled: sanitise and cap
        // it before it reaches the audit detail or the error,
        // never embed it raw.
        let action_clean = shell::sanitize_display_text(action, 64);
        let detail = if known_read {
            format!("refused: {action_clean} is a read verb; use its dedicated method")
        } else if confirmed {
            format!(
                "refused: {action_clean} is never allowed for agents, confirmation does not change that"
            )
        } else {
            format!("refused: {action_clean} is never allowed for agents")
        };
        self.log(now_unix, action, detail, false);
        Err(format!(
            "refused: the agent API cannot perform {action_clean}"
        ))
    }

    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn snapshot_is_privacy_filtered_and_preview_labelled() {
        let controller = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        let api = AgentApi::new(AgentPermissions::default());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.awaiting_sign_in && snap.preview_only);
        assert_eq!(snap.user_count, 3);
        assert_eq!(snap.session_count, 3);
        assert_eq!(snap.selected_session.as_deref(), Some("Crabby Shell"));
        // No username, uid, shell or exec leaks through Debug.
        let dbg = format!("{snap:?}");
        for secret in ["roshan", "1000", "/bin/bash", "crabby-shell"] {
            assert!(!dbg.contains(secret), "snapshot leaked {secret}");
        }
    }

    #[test]
    fn no_login_or_power_action_and_attempts_are_audited() {
        let mut api = AgentApi::new(AgentPermissions::default());
        let actions = api.actions();
        assert!(actions
            .iter()
            .filter(|a| !matches!(
                a.name,
                "login_snapshot" | "accessibility_tree" | "diagnostics"
            ))
            .all(|a| !a.allowed));
        assert!(api.attempt_login(1_000).is_err());
        assert!(api.attempt_power(1_001).is_err());
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| !e.ok));
        // Power-pending is visible as a boolean only.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut power = PowerMenu::default();
        power.request(PowerAction::Restart);
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        assert!(snap.power_confirmation_pending);
        // Read permission can be revoked entirely.
        let api = AgentApi::new(AgentPermissions { can_read: false });
        assert!(!api.actions()[0].allowed);
        assert!(api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .is_err());
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn read_verbs_gated_and_mutations_always_refused() {
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::default());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.iter().any(|n| n.id == "credential"));
        assert!(api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_ok());
        // Confirmation never authorises a mutation.
        for action in ["login", "power_action", "switch_user", "nonsense-verb"] {
            assert!(api.attempt_action(action, true, 1_000).is_err(), "{action}");
            assert!(
                api.attempt_action(action, false, 1_000).is_err(),
                "{action}"
            );
        }
        assert!(api.attempt_action("login_snapshot", true, 1_000).is_err());
        // Read permission off: tree and diagnostics refuse too.
        let blind = AgentApi::new(AgentPermissions { can_read: false });
        assert!(blind
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
        assert!(blind
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
    }

    #[test]
    fn hostile_action_name_cannot_bloat_or_inject_audit() {
        let mut api = AgentApi::new(AgentPermissions::default());
        let hostile = format!("evil\n\u{202e}{}", "x".repeat(100_000));
        let err = api.attempt_action(&hostile, true, 1_000).unwrap_err();
        assert!(err.chars().count() <= 128, "error bounded: {}", err.len());
        let entry = api.audit().last().unwrap();
        assert!(entry.action.chars().count() <= 64);
        assert!(
            entry.detail.chars().count() <= 192,
            "audit detail bounded: {}",
            entry.detail.len()
        );
        assert!(!entry.detail.contains('\n') && !entry.detail.contains('\u{202e}'));
    }

    #[test]
    fn audit_trail_is_bounded_and_counted() {
        let mut api = AgentApi::new(AgentPermissions::default());
        for i in 0..(MAX_AUDIT_ENTRIES + 10) {
            let _ = api.attempt_login(i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 10);
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn proof17_expired_power_confirmation_is_not_pending() {
        // A confirmation whose deadline has passed is no
        // longer confirmable (confirm_at resets it), so
        // neither the snapshot nor diagnostics may report
        // it as still pending.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let power = PowerMenu {
            phase: PowerPhase::Confirming(PowerAction::Restart),
            other_sessions: 0,
            confirm_deadline_unix: Some(100),
        };
        let api = AgentApi::new(AgentPermissions::default());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        let diags = api
            .diagnostics(&controller, &LocalePicker::default(), &power, 1_000)
            .unwrap();
        let diag_pending = diags.iter().any(|d| d.code == "power-confirmation-pending");
        assert!(
            !snap.power_confirmation_pending && !diag_pending,
            "expired confirmation still pending: snapshot={}, diagnostics={}",
            snap.power_confirmation_pending,
            diag_pending
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(AgentPermissions { can_read: false });
        let _ = api.attempt_login(1_000);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), 0);
    }
}
