//! Semantic agent API: a read-only, UI-free facade over lock
//! state, following the suite pattern (explicit permissions,
//! action catalogue, audit trail) with one hard rule on top:
//! **there is no unlock action**. An agent may observe that the
//! session is locked; it may never unlock it, switch users,
//! submit a credential, or read notification content. Attempts
//! to do so are refused and audited.
//!
//! The snapshot is privacy-filtered by construction: notification
//! count only (no app/title/body), network kind only (no SSID),
//! media playing flag only (no track metadata), battery percent.
//!
//! Library facade only, not a network service; see README.

use crate::model::{
    AccessibilitySettings, AutoLockPolicy, BatteryState, BatteryStatus, LockController, LockPhase,
    MediaSession, NetworkKind, NetworkStatus, PlaybackState,
};
use crate::shell::{self, AccessNode, Diagnostic};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest entries drop first and the drop is counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    // Deliberately no can_control / can_unlock field: control of a
    // lock screen is not a permission this API can grant.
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

/// Privacy-filtered locked-state snapshot for agents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockSnapshot {
    pub locked: bool,
    /// Display name of the selected user (already visible on the
    /// lock screen itself); no account id or credential data.
    pub selected_user: Option<String>,
    pub notification_count: usize,
    pub media_playing: bool,
    pub battery_percent: Option<u8>,
    pub battery_charging: bool,
    pub network: &'static str,
    pub vpn_active: bool,
    pub lockout_remaining_secs: i64,
    pub failed_attempts: u32,
    pub auto_lock_idle_minutes: Option<u32>,
    pub lock_on_suspend: bool,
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

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot(
        &self,
        controller: &LockController,
        notification_count: usize,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        now_unix: i64,
    ) -> Result<LockSnapshot, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read lock state".into());
        }
        let lockout = controller.current_lockout();
        Ok(LockSnapshot {
            locked: controller.phase == LockPhase::Locked,
            selected_user: controller
                .current_user()
                .map(|u| shell::sanitize_display_text(&u.display_name, shell::MAX_LABEL_CHARS)),
            notification_count,
            media_playing: media
                .map(|m| m.state == PlaybackState::Playing)
                .unwrap_or(false),
            battery_percent: match battery.state {
                BatteryState::NoBattery => None,
                // Forged out-of-range percent is unknown,
                // not clamped to a plausible 100% (proof17).
                _ => battery.percent.filter(|p| *p <= 100),
            },
            battery_charging: battery.state == BatteryState::Charging,
            network: match network.kind {
                NetworkKind::Wifi => "wifi",
                NetworkKind::Ethernet => "ethernet",
                NetworkKind::Tunnel => "tunnel",
                NetworkKind::Offline => "offline",
                NetworkKind::AirplaneMode => "airplane",
            },
            vpn_active: network.vpn_active
                && matches!(
                    network.kind,
                    crate::model::NetworkKind::Wifi
                        | crate::model::NetworkKind::Ethernet
                        | crate::model::NetworkKind::Tunnel
                ),
            lockout_remaining_secs: lockout.remaining_secs(now_unix),
            failed_attempts: lockout.consecutive_failures,
            // Directly-constructed policies are not trusted:
            // report the same clamped range persist enforces.
            auto_lock_idle_minutes: policy.idle_minutes.map(|m| m.clamp(1, 480)),
            lock_on_suspend: policy.lock_on_suspend,
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed: read-only locked-state snapshot".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let never = |what: &str| {
            format!("never allowed: {what} requires the person at the keyboard and the OS authentication stack")
        };
        vec![
            ActionInfo {
                name: "lock_snapshot",
                description: "Read locked state, counts and status (privacy-filtered)",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "accessibility_tree",
                description: "Read the lock-screen accessibility/focus-order tree",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diagnostics",
                description: "Read lock-screen validation diagnostics",
                allowed: self.permissions.can_read,
                reason: read_reason,
            },
            ActionInfo {
                name: "unlock",
                description: "Unlock the session",
                allowed: false,
                reason: never("unlocking"),
            },
            ActionInfo {
                name: "submit_credential",
                description: "Submit a PIN or password",
                allowed: false,
                reason: never("credential submission"),
            },
            ActionInfo {
                name: "switch_user",
                description: "Switch the selected user",
                allowed: false,
                reason: never("user switching"),
            },
            ActionInfo {
                name: "read_notifications",
                description: "Read notification app/title/body",
                allowed: false,
                reason: "never allowed: notification content stays on the lock screen; agents get a count only".into(),
            },
            ActionInfo {
                name: "change_policy",
                description: "Change auto-lock or privacy policy",
                allowed: false,
                reason: never("policy changes"),
            },
        ]
    }

    /// There is no unlock path. This exists so callers get a
    /// clear, audited refusal instead of a missing method they
    /// might work around.
    pub fn attempt_unlock(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "unlock",
            "refused: agent API has no unlock action".into(),
            false,
        );
        Err("refused: the agent API cannot unlock the session".into())
    }

    /// Read-gated accessibility/focus-order tree. Notification
    /// count only, media state only, network kind only: no
    /// content, metadata, SSID or entry length.
    #[allow(clippy::too_many_arguments)]
    pub fn accessibility_tree(
        &self,
        controller: &LockController,
        notification_count: usize,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        a11y: &AccessibilitySettings,
        now_unix: i64,
    ) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read lock state".into());
        }
        Ok(shell::accessibility_tree(
            controller,
            notification_count,
            media,
            battery,
            network,
            policy,
            a11y,
            now_unix,
        ))
    }

    /// Read-gated validation diagnostics (stable codes, no
    /// account ids, SSIDs or content in messages).
    pub fn diagnostics(
        &self,
        controller: &LockController,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        now_unix: i64,
    ) -> Result<Vec<Diagnostic>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read lock state".into());
        }
        Ok(shell::diagnose(
            controller, media, battery, network, policy, now_unix,
        ))
    }

    /// Deny-by-default dispatch for mutating verbs: every
    /// catalogue mutation — and every unknown verb — is refused
    /// and audited, with or without `confirmed`. Confirmation
    /// can never authorise unlocking, switching, credential
    /// submission or policy changes from this API.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        let known_read = matches!(
            action,
            "lock_snapshot" | "accessibility_tree" | "diagnostics"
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
    use crate::model::{CredentialKind, LockNotification, UserAccount};

    #[test]
    fn snapshot_is_privacy_filtered_and_read_only() {
        let controller = LockController::new(
            vec![UserAccount::new(
                "roshan",
                "Roshan Kumar Singh",
                "Signed in",
                true,
            )],
            CredentialKind::Pin,
        );
        let media = MediaSession {
            title: "Secret Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 10,
            duration_secs: 200,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        };
        let battery = BatteryStatus::new(82, BatteryState::Discharging, Some(215));
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let notifications = vec![LockNotification {
            id: 1,
            app: "Mail".into(),
            title: "Invoice".into(),
            body: "balance due".into(),
            at_unix: 0,
            sensitive: false,
        }];
        let api = AgentApi::new(AgentPermissions::default());
        let snap = api
            .snapshot(
                &controller,
                notifications.len(),
                Some(&media),
                &battery,
                &network,
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.locked);
        assert_eq!(snap.notification_count, 1);
        assert!(snap.media_playing);
        assert_eq!(snap.battery_percent, Some(82));
        assert_eq!(snap.network, "wifi");
        // No content-bearing fields exist to leak: the debug form
        // must not contain SSID, track or notification text.
        let dbg = format!("{snap:?}");
        for secret in ["HomeNet", "Secret Track", "Invoice", "balance due"] {
            assert!(!dbg.contains(secret), "snapshot leaked {secret}");
        }
    }

    #[test]
    fn no_unlock_action_and_attempts_are_audited() {
        let mut api = AgentApi::new(AgentPermissions::default());
        let actions = api.actions();
        let unlock = actions.iter().find(|a| a.name == "unlock").unwrap();
        assert!(!unlock.allowed);
        assert!(actions
            .iter()
            .filter(|a| !matches!(
                a.name,
                "lock_snapshot" | "accessibility_tree" | "diagnostics"
            ))
            .all(|a| !a.allowed));
        assert!(api.attempt_unlock(1_000).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        // Read permission can be revoked entirely.
        let api = AgentApi::new(AgentPermissions { can_read: false });
        assert!(!api.actions()[0].allowed);
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    #[test]
    fn read_verbs_gated_and_mutations_always_refused() {
        let controller = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "Signed in", true)],
            CredentialKind::Pin,
        );
        let battery = BatteryStatus::new(82, BatteryState::Discharging, None);
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let policy = AutoLockPolicy::default();
        let mut api = AgentApi::new(AgentPermissions::default());
        let tree = api
            .accessibility_tree(
                &controller,
                2,
                None,
                &battery,
                &network,
                &policy,
                &AccessibilitySettings::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.iter().any(|n| n.id == "credential"));
        assert!(!format!("{tree:?}").contains("HomeNet"));
        assert!(api
            .diagnostics(&controller, None, &battery, &network, &policy, 1_000)
            .is_ok());
        for action in ["unlock", "change_policy", "read_notifications", "bogus"] {
            assert!(api.attempt_action(action, true, 1_000).is_err(), "{action}");
            assert!(
                api.attempt_action(action, false, 1_000).is_err(),
                "{action}"
            );
        }
        let blind = AgentApi::new(AgentPermissions { can_read: false });
        assert!(blind
            .accessibility_tree(
                &controller,
                0,
                None,
                &battery,
                &network,
                &policy,
                &AccessibilitySettings::default(),
                1_000
            )
            .is_err());
        assert!(blind
            .diagnostics(&controller, None, &battery, &network, &policy, 1_000)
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
        for i in 0..(MAX_AUDIT_ENTRIES + 5) {
            let _ = api.attempt_unlock(i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), 5);
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::CredentialKind;

    #[test]
    fn proof17_forged_battery_percent_is_unknown_not_clamped() {
        // BatteryStatus::new treats out-of-range readings as
        // unknown; a directly-constructed forged percent
        // must not be clamped into a plausible 100% either.
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let battery = BatteryStatus {
            percent: Some(200),
            state: BatteryState::Discharging,
            minutes_remaining: None,
        };
        let network = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: None,
            signal_bars: 0,
            vpn_active: false,
        };
        let api = AgentApi::new(AgentPermissions::default());
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &battery,
                &network,
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(
            snap.battery_percent, None,
            "forged 200% battery reported as {:?}",
            snap.battery_percent
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(AgentPermissions { can_read: false });
        let _ = api.attempt_unlock(1_000);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), 0);
    }
}
