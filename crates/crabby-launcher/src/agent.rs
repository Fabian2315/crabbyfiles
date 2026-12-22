//! Semantic agent API: a UI-free facade over the app registry
//! for agents and automation, following the suite pattern
//! (crabby-clock / crabby-calculator): explicit permissions,
//! confirmation for launching, and an audit entry for every
//! control attempt, allowed or refused.
//!
//! Launching through the API returns a validated
//! [`LaunchPlan`] and records usage; actually spawning is a
//! separate step (`launch::execute`) so a caller can show the
//! exact argv for confirmation first. Library facade only, not
//! a network service; see README.

use crate::launch::{plan_for, LaunchPlan};
use crate::registry::{AppEntry, AppSource, Category, Registry};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_launch: bool,
    /// Launching discovered (non-suite) apps needs this on top
    /// of `can_launch`.
    pub can_launch_discovered: bool,
    pub can_pin: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_launch: false,
            can_launch_discovered: false,
            can_pin: false,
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

/// Audit entries retained; older entries are dropped so a
/// caller looping refused launches cannot grow memory without
/// bound. The most recent attempts are always kept.
pub const MAX_AUDIT_ENTRIES: usize = 512;

fn clean_detail(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || crate::is_format_spoof(c) {
                '?'
            } else {
                c
            }
        })
        .take(512)
        .collect()
}

pub struct AgentApi {
    pub registry: Registry,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
}

impl AgentApi {
    pub fn new(registry: Registry, permissions: AgentPermissions) -> Self {
        Self {
            registry,
            permissions,
            audit: Vec::new(),
        }
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail: clean_detail(&detail),
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read the launcher".into())
        }
    }

    /// List apps, optionally restricted to one category.
    pub fn list_apps(&self, category: Option<Category>) -> Result<Vec<&AppEntry>, String> {
        self.read_gate()?;
        Ok(match category {
            Some(c) => self.registry.by_category(c),
            None => self.registry.all_sorted(),
        })
    }

    /// Ranked search, same semantics as the GUI search box.
    pub fn search(
        &self,
        query: &str,
        category: Option<Category>,
    ) -> Result<Vec<&AppEntry>, String> {
        self.read_gate()?;
        Ok(self.registry.search(query, category))
    }

    pub fn pinned(&self) -> Result<Vec<&AppEntry>, String> {
        self.read_gate()?;
        Ok(self.registry.pinned_apps())
    }

    pub fn recent(&self, limit: usize) -> Result<Vec<&AppEntry>, String> {
        self.read_gate()?;
        Ok(self.registry.recent(limit))
    }

    pub fn frequent(&self, limit: usize) -> Result<Vec<&AppEntry>, String> {
        self.read_gate()?;
        Ok(self.registry.frequent(limit))
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let launch_reason = if !self.permissions.can_launch {
            "permission denied: agent may not launch apps".to_string()
        } else {
            let scope = if self.permissions.can_launch_discovered {
                "suite and discovered apps"
            } else {
                "suite apps only"
            };
            if self.permissions.require_confirmation {
                format!("allowed with explicit confirmation ({scope})")
            } else {
                format!("allowed ({scope})")
            }
        };
        let pin_reason = if !self.permissions.can_pin {
            "permission denied: agent may not change pins".to_string()
        } else if self.permissions.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        vec![
            ActionInfo {
                name: "list_apps",
                description: "List registry apps, optionally by category",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "search",
                description: "Ranked app search over name, keywords and description",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "pinned_recent_frequent",
                description: "Pinned, recent and frequent app sections",
                allowed: self.permissions.can_read,
                requires_confirmation: false,
                reason: read_reason,
            },
            ActionInfo {
                name: "launch",
                description: "Validate and record a launch; returns the exact argv plan",
                allowed: self.permissions.can_launch,
                requires_confirmation: self.permissions.require_confirmation,
                reason: launch_reason,
            },
            ActionInfo {
                name: "set_pinned",
                description: "Pin or unpin an app by id",
                allowed: self.permissions.can_pin,
                requires_confirmation: self.permissions.require_confirmation,
                reason: pin_reason,
            },
        ]
    }

    /// Validate a launch and record it in usage history. The
    /// returned plan is what the caller may spawn with
    /// `launch::execute`; nothing is spawned here.
    pub fn launch(
        &mut self,
        app_id: &str,
        extra_args: &[String],
        confirmed: bool,
        now: i64,
    ) -> Result<LaunchPlan, String> {
        if !self.permissions.can_launch {
            self.log(
                now,
                "launch",
                format!("{app_id}: refused, read-only"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not launch apps".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "launch",
                format!("{app_id}: refused, confirmation required"),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let Some(app) = self.registry.get(app_id).cloned() else {
            self.log(
                now,
                "launch",
                format!("{app_id}: no such app"),
                false,
                "no state changed",
            );
            return Err(format!("no app with id {}", clean_detail(app_id)));
        };
        if app.source != AppSource::Suite && !self.permissions.can_launch_discovered {
            self.log(
                now,
                "launch",
                format!("{app_id}: refused, discovered apps not allowed"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may launch suite apps only".into());
        }
        match plan_for(&app, extra_args) {
            Ok(plan) => {
                self.registry.record_launch(app_id, now);
                self.log(
                    now,
                    "launch",
                    format!("{} -> {}", app.name, plan.display()),
                    true,
                    "usage history only; close the app to undo the launch",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "launch",
                    format!("{app_id}: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn set_pinned(
        &mut self,
        app_id: &str,
        pinned: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        if !self.permissions.can_pin {
            self.log(
                now,
                "set_pinned",
                format!("{app_id}: refused, read-only"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not change pins".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "set_pinned",
                format!("{app_id}: refused, confirmation required"),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        if self.registry.get(app_id).is_none() {
            self.log(
                now,
                "set_pinned",
                format!("{app_id}: no such app"),
                false,
                "no state changed",
            );
            return Err(format!("no app with id {}", clean_detail(app_id)));
        }
        let before = self.registry.is_pinned(app_id);
        if before != pinned {
            self.registry.toggle_pin(app_id);
        }
        self.log(
            now,
            "set_pinned",
            format!("{app_id} pinned {before} -> {pinned}"),
            true,
            &format!("set pinned={before} to undo"),
        );
        Ok(())
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::demo_discovered_fixtures;

    fn demo_api(perms: AgentPermissions) -> AgentApi {
        let mut reg = Registry::with_suite();
        reg.add_discovered(demo_discovered_fixtures());
        AgentApi::new(reg, perms)
    }

    #[test]
    fn read_only_default() {
        let mut api = demo_api(AgentPermissions::default());
        assert!(api.list_apps(None).unwrap().len() >= 28);
        assert_eq!(api.search("clock", None).unwrap()[0].id, "suite:clock");
        let now = 1_797_372_330;
        assert!(api.launch("suite:clock", &[], true, now).is_err());
        assert!(api.set_pinned("suite:clock", true, true, now).is_err());
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn launch_flow_permissions_and_audit() {
        let perms = AgentPermissions {
            can_read: true,
            can_launch: true,
            can_launch_discovered: false,
            can_pin: true,
            require_confirmation: true,
        };
        let mut api = demo_api(perms);
        let now = 1_797_372_330;
        // Confirmation gate.
        assert!(api.launch("suite:files", &[], false, now).is_err());
        // Suite launch returns an argv plan and records usage.
        let plan = api
            .launch("suite:files", &["/tmp".to_string()], true, now)
            .unwrap();
        assert_eq!(plan.argv(), vec!["crabbyfiles", "/tmp"]);
        assert_eq!(api.recent(1).unwrap()[0].id, "suite:files");
        // Discovered apps need the extra permission.
        assert!(api.launch("desktop:firefox", &[], true, now).is_err());
        // Unknown id refused.
        assert!(api.launch("suite:nope", &[], true, now).is_err());
        // Pin flow.
        api.set_pinned("suite:clock", true, true, now).unwrap();
        assert!(api.registry.is_pinned("suite:clock"));
        // Every control attempt audited, refusals included.
        assert_eq!(api.audit().len(), 5);
        assert_eq!(api.audit().iter().filter(|e| e.ok).count(), 2);
        // Action catalogue reflects permissions.
        let actions = api.actions();
        assert!(actions.iter().find(|a| a.name == "launch").unwrap().allowed);
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_audit_bounded_sanitized_and_action_reasons_honest() {
        let perms = AgentPermissions {
            can_read: true,
            can_launch: true,
            can_launch_discovered: false,
            can_pin: false,
            require_confirmation: true,
        };
        let mut api = AgentApi::new(Registry::with_suite(), perms);
        let launch = api
            .actions()
            .into_iter()
            .find(|a| a.name == "launch")
            .unwrap();
        assert!(launch.allowed);
        assert!(
            launch.reason.to_lowercase().contains("suite"),
            "{}",
            launch.reason
        );
        for i in 0..600 {
            let _ = api.launch(&format!("missing:{i}"), &[], true, 100);
        }
        assert!(api.audit().len() <= 512, "{}", api.audit().len());
        assert!(api.audit().last().unwrap().detail.contains("missing:599"));
        let _ = api.launch("x\nFAKE\u{202e}line", &[], true, 100);
        let detail = &api.audit().last().unwrap().detail;
        assert!(!detail.contains('\n'), "{detail:?}");
        assert!(!detail.contains('\u{202e}'), "{detail:?}");
    }
}
