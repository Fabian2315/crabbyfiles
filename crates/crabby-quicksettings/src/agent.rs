//! Semantic agent API: get/set over quick-settings state and
//! the tray registry, following the suite pattern (explicit
//! permissions, confirmation for system changes, an audit entry
//! for every attempt allowed or refused, and undo).
//!
//! Library facade only, not a network endpoint. System changes
//! go through the same plan+confirm path as the GUI and land in
//! the real backend executor (`backend`): allowlisted
//! unprivileged argv with fallbacks and read-back verification;
//! the model folds only when the backend applied and the
//! read-back does not disagree, and undo runs the inverse
//! through the same executor. Tests inject a fake runner via
//! `with_runner`; the default is the system runner.

use std::path::PathBuf;

use crate::backend::{execute_and_apply, CommandRunner, SystemRunner};
use crate::model::{
    AccessNode, Change, MutationPlan, PowerProfile, QuickState, ScheduleStatus, Slider, Toggle,
    UndoEntry,
};
use crate::tray::{TrayItem, TrayRegistry};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    /// System changes need `confirmed: true` on the call.
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_control: false,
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

/// Flat, serialisable-by-hand snapshot for `get_state`.
#[derive(Clone, Debug, PartialEq)]
pub struct StateSnapshot {
    pub wifi: bool,
    pub bluetooth: bool,
    pub airplane: bool,
    pub dnd: bool,
    pub night_light: bool,
    pub dark_mode: bool,
    /// None when the forged pub-field percent is >100:
    /// unknown, never clamped to a plausible 100 (proof18).
    pub brightness: Option<u8>,
    pub volume: Option<u8>,
    pub muted: bool,
    pub power_profile: &'static str,
    pub battery_percent: Option<u8>,
    pub battery_label: Option<String>,
    pub tray_items: usize,
    pub tray_attention: usize,
    pub tray_pinned: usize,
    /// One-line panel summary (same text as the header/tooltip).
    pub summary: String,
    /// Schedule windows as "19:00-07:00", when configured.
    pub night_schedule: Option<String>,
    pub dnd_schedule: Option<String>,
}

/// Bounds so a long-lived agent session cannot grow audit/undo
/// state without limit. Oldest entries are dropped first and
/// the drop is counted, never silent.
pub const MAX_AUDIT_ENTRIES: usize = 512;
pub const MAX_UNDO_ENTRIES: usize = 128;

pub struct AgentApi {
    pub state: QuickState,
    pub tray: TrayRegistry,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
    undo_stack: Vec<UndoEntry>,
    runner: Box<dyn CommandRunner + Send>,
    sysfs_root: PathBuf,
    dry_run: bool,
}

impl AgentApi {
    pub fn new(state: QuickState, tray: TrayRegistry, permissions: AgentPermissions) -> Self {
        Self {
            state,
            tray,
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
            undo_stack: Vec::new(),
            runner: Box::new(SystemRunner),
            sysfs_root: PathBuf::from("/sys/class/backlight"),
            dry_run: false,
        }
    }

    /// Inject a command runner (tests) and backlight root.
    pub fn with_runner(
        mut self,
        runner: Box<dyn CommandRunner + Send>,
        sysfs_root: PathBuf,
    ) -> Self {
        self.runner = runner;
        self.sysfs_root = sysfs_root;
        self
    }

    /// Dry-run mode: plans validate, nothing spawns, and the
    /// model does not fold (reported honestly in the note).
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped += 1;
        }
        fn clean(raw: &str, max: usize) -> String {
            raw.chars()
                .take(max.saturating_mul(4).saturating_add(64))
                .map(|c| {
                    if crate::tray::is_format_spoof(c) || matches!(c, '\u{e0080}'..='\u{e00ff}') {
                        ' '
                    } else {
                        c
                    }
                })
                .collect::<String>()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(max)
                .collect()
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: clean(action, 64),
            detail: clean(&detail, 240),
            ok,
            undo_note: clean(undo, 128),
        });
    }

    pub fn audit(&self) -> &[AuditEntry] {
        // Audit is a read like any other (proof23, mirroring
        // lock/login proof22).
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }
    pub fn undo_depth(&self) -> usize {
        if self.permissions.can_read {
            self.undo_stack.len()
        } else {
            0
        }
    }
    /// Audit entries dropped to enforce `MAX_AUDIT_ENTRIES`.
    pub fn audit_dropped(&self) -> usize {
        if self.permissions.can_read {
            self.audit_dropped
        } else {
            0
        }
    }

    pub fn get_state(&self) -> Result<StateSnapshot, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read quick settings".into());
        }
        Ok(StateSnapshot {
            wifi: self.state.wifi,
            bluetooth: self.state.bluetooth,
            airplane: self.state.airplane,
            dnd: self.state.dnd,
            night_light: self.state.night_light,
            dark_mode: self.state.dark_mode,
            // Below the slider floor (5) is forged state,
            // not a reading (proof19).
            brightness: (5..=100)
                .contains(&self.state.brightness)
                .then_some(self.state.brightness),
            volume: (self.state.volume <= 100).then_some(self.state.volume),
            muted: self.state.muted,
            power_profile: self.state.power_profile.id(),
            battery_percent: self
                .state
                .battery
                .as_ref()
                .and_then(|b| (b.percent <= 100).then_some(b.percent)),
            battery_label: self.state.battery.as_ref().map(|b| b.label()),
            tray_items: self.tray.len(),
            tray_attention: self.tray.attention_count(),
            tray_pinned: self.tray.pinned_count(),
            summary: self.state.summary_line(),
            night_schedule: self
                .state
                .night_schedule
                .filter(|s| !s.is_empty())
                .map(|s| s.label()),
            dnd_schedule: self
                .state
                .dnd_schedule
                .filter(|s| !s.is_empty())
                .map(|s| s.label()),
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read = self.permissions.can_read;
        let control = self.permissions.can_control;
        let confirm = self.permissions.require_confirmation;
        let mk = |name, description, allowed, requires_confirmation| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason: if allowed {
                "allowed".into()
            } else {
                "permission denied".into()
            },
        };
        vec![
            mk(
                "get_state",
                "Read toggles, sliders, battery, power profile and tray counts",
                read,
                false,
            ),
            mk(
                "plan_change",
                "Preview the plan (steps + command) for a change without applying it",
                read,
                false,
            ),
            mk(
                "set_toggle",
                "Set wifi/bluetooth/airplane/dnd/night-light/dark-mode",
                control,
                confirm,
            ),
            mk(
                "set_slider",
                "Set brightness/volume percent (brightness floors at 5)",
                control,
                confirm,
            ),
            mk("set_muted", "Mute or unmute output", control, confirm),
            mk(
                "set_power_profile",
                "Set power-saver/balanced/performance",
                control,
                confirm,
            ),
            mk("tray_list", "List tray items in display order", read, false),
            mk(
                "tray_overflow",
                "Split tray items into bar-visible vs overflow for a capacity",
                read,
                false,
            ),
            mk(
                "set_tray_pinned",
                "Pin/unpin a tray item to the bar (never hidden in overflow)",
                control,
                false,
            ),
            mk(
                "schedule_status",
                "Read night-light/DND schedule state at a minute of day",
                read,
                false,
            ),
            mk(
                "accessibility_tree",
                "Read the panel accessibility/focus-order tree",
                read,
                false,
            ),
            mk(
                "undo",
                "Undo the last applied change (system changes need confirmation)",
                control,
                confirm,
            ),
        ]
    }

    /// Preview only; never mutates, never needs control permission.
    pub fn plan_change(&self, change: Change) -> Result<Option<MutationPlan>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read quick settings".into());
        }
        // Preview refuses out-of-range like set_slider
        // (proof14): a clamped preview confirms a different
        // change than requested.
        if let Change::Slider(s, v) = change {
            if v < s.floor() || v > 100 {
                return Err(format!(
                    "slider {} value {v} out of range {}..=100",
                    s.id(),
                    s.floor()
                ));
            }
        }
        Ok(self.state.plan(change))
    }

    fn apply_change(
        &mut self,
        now: i64,
        action: &str,
        change: Change,
        confirmed: bool,
    ) -> Result<String, String> {
        if !self.permissions.can_control {
            let msg = "permission denied: agent may not control quick settings".to_string();
            self.log(now, action, change.describe(), false, "");
            return Err(msg);
        }
        let is_system = match &change {
            Change::Toggle(t, _) => t.is_system(),
            _ => true,
        };
        if is_system && self.permissions.require_confirmation && !confirmed {
            let plan = self.state.plan(change.clone());
            let detail = match &plan {
                Some(p) => format!(
                    "{} - confirmation required; would run: {}",
                    p.title, p.command
                ),
                None => format!("{} - no-op", change.describe()),
            };
            self.log(now, action, detail.clone(), false, "");
            return Err(detail);
        }
        let desc = change.describe();
        // No-op (already in the desired state): nothing to run.
        let Some(plan) = self.state.plan(change.clone()) else {
            let note = format!("{desc} (already set; nothing to change)");
            self.log(now, action, note.clone(), true, "");
            return Ok(note);
        };
        let prior = self.state.clone();
        let (outcome, inverse) = execute_and_apply(
            &mut self.state,
            &plan,
            &mut *self.runner,
            &self.sysfs_root,
            self.dry_run,
        );
        match inverse {
            Some(inverse) => {
                if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                    self.undo_stack.remove(0);
                }
                self.undo_stack.push(UndoEntry { inverse, prior });
                let note = format!("{desc} ({})", outcome.label());
                self.log(
                    now,
                    action,
                    note.clone(),
                    true,
                    "undo runs the inverse through the same backend (confirmation for system changes)",
                );
                Ok(note)
            }
            None => {
                // Backend unavailable/failed, dry run, or the
                // read-back disagreed: model untouched, say so.
                let note = format!("{desc} not applied: {}", outcome.label());
                self.log(now, action, note.clone(), false, "");
                Err(note)
            }
        }
    }

    pub fn set_toggle(
        &mut self,
        now: i64,
        id: &str,
        on: bool,
        confirmed: bool,
    ) -> Result<String, String> {
        let t = match Toggle::from_id(id) {
            Some(t) => t,
            None => {
                let msg = format!(
                    "unknown toggle {:?}",
                    id.chars().take(64).collect::<String>()
                );
                self.log(now, "set_toggle", msg.clone(), false, "");
                return Err(msg);
            }
        };
        self.apply_change(now, "set_toggle", Change::Toggle(t, on), confirmed)
    }
    pub fn set_slider(
        &mut self,
        now: i64,
        id: &str,
        value: i32,
        confirmed: bool,
    ) -> Result<String, String> {
        let s = match Slider::from_id(id) {
            Some(s) => s,
            None => {
                let msg = format!(
                    "unknown slider {:?}",
                    id.chars().take(64).collect::<String>()
                );
                self.log(now, "set_slider", msg.clone(), false, "");
                return Err(msg);
            }
        };
        // Out-of-range values refuse, never clamp-and-apply
        // (proof13): the caller asked for 250% / -5%, and
        // silently running 100% / the floor is a different
        // change than the one confirmed.
        if value < i32::from(s.floor()) || value > 100 {
            let msg = format!(
                "slider {} value {value} out of range {}..=100",
                s.id(),
                s.floor()
            );
            self.log(now, "set_slider", msg.clone(), false, "");
            return Err(msg);
        }
        self.apply_change(now, "set_slider", Change::Slider(s, value as u8), confirmed)
    }
    pub fn set_muted(&mut self, now: i64, muted: bool, confirmed: bool) -> Result<String, String> {
        self.apply_change(now, "set_muted", Change::Muted(muted), confirmed)
    }
    pub fn set_power_profile(
        &mut self,
        now: i64,
        id: &str,
        confirmed: bool,
    ) -> Result<String, String> {
        let p = match PowerProfile::from_id(id) {
            Some(p) => p,
            None => {
                let msg = format!(
                    "unknown power profile {:?}",
                    id.chars().take(64).collect::<String>()
                );
                self.log(now, "set_power_profile", msg.clone(), false, "");
                return Err(msg);
            }
        };
        self.apply_change(now, "set_power_profile", Change::PowerProfile(p), confirmed)
    }

    pub fn tray_list(&self) -> Result<Vec<TrayItem>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read quick settings".into());
        }
        // Icon dimensions only: pixel bytes never cross the
        // agent boundary.
        Ok(self
            .tray
            .ordered()
            .into_iter()
            .map(|i| i.without_pixels())
            .collect())
    }

    /// Bar-visible vs overflow tray items for `capacity`
    /// (attention and pinned items are always visible).
    pub fn tray_overflow(&self, capacity: usize) -> Result<(Vec<TrayItem>, Vec<TrayItem>), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read quick settings".into());
        }
        let (visible, overflow) = self.tray.split_visible(capacity);
        Ok((
            visible.into_iter().map(|i| i.without_pixels()).collect(),
            overflow.into_iter().map(|i| i.without_pixels()).collect(),
        ))
    }

    /// Pin/unpin a tray item. A Crabby-local display preference,
    /// so no system confirmation; still control-gated and
    /// audited. Not on the undo stack (pin again to revert).
    pub fn set_tray_pinned(
        &mut self,
        now: i64,
        service: &str,
        path: &str,
        pinned: bool,
    ) -> Result<String, String> {
        if !self.permissions.can_control {
            let msg = "permission denied: agent may not control quick settings".to_string();
            self.log(
                now,
                "set_tray_pinned",
                format!(
                    "{}{}",
                    service.chars().take(128).collect::<String>(),
                    path.chars().take(128).collect::<String>()
                ),
                false,
                "",
            );
            return Err(msg);
        }
        if self.tray.set_pinned(service, path, pinned) {
            let note = format!(
                "{} tray item {}{}",
                if pinned { "Pinned" } else { "Unpinned" },
                service.chars().take(128).collect::<String>(),
                path.chars().take(128).collect::<String>()
            );
            self.log(now, "set_tray_pinned", note.clone(), true, "");
            Ok(note)
        } else {
            let msg = format!(
                "unknown tray item {}{}",
                service.chars().take(128).collect::<String>(),
                path.chars().take(128).collect::<String>()
            );
            self.log(now, "set_tray_pinned", msg.clone(), false, "");
            Err(msg)
        }
    }

    /// Schedule evaluation at a minute of day (planning read;
    /// never applies anything by itself).
    pub fn schedule_status(&self, minute_of_day: u32) -> Result<ScheduleStatus, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read quick settings".into());
        }
        // Out-of-range minute is a broken clock, not midnight:
        // wrapping it would report schedules active on a
        // reading that never happened (reconcile agrees).
        if minute_of_day >= 24 * 60 {
            return Err(format!("minute_of_day {minute_of_day} out of range"));
        }
        Ok(self.state.schedule_status(minute_of_day))
    }

    /// Panel accessibility/focus-order tree.
    pub fn accessibility_tree(&self) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read quick settings".into());
        }
        Ok(self.state.accessibility_tree())
    }

    /// Undo without confirmation. Reversing a system change
    /// is itself a system change, so when confirmation is
    /// required this refuses (keeping the entry) and the
    /// caller retries via [`AgentApi::undo_confirmed`].
    pub fn undo(&mut self, now: i64) -> Result<String, String> {
        self.undo_confirmed(now, false)
    }

    pub fn undo_confirmed(&mut self, now: i64, confirmed: bool) -> Result<String, String> {
        if !self.permissions.can_control {
            let msg = "permission denied: agent may not control quick settings".to_string();
            self.log(now, "undo", String::new(), false, "");
            return Err(msg);
        }
        // Confirmation gate, checked against the pending
        // inverse before popping it: a refused undo changes
        // no state and keeps its entry for a confirmed retry.
        if let Some(entry) = self.undo_stack.last() {
            let inverse = &entry.inverse;
            let is_system = match inverse {
                Change::Toggle(t, _) => t.is_system(),
                _ => true,
            };
            if is_system && self.permissions.require_confirmation && !confirmed {
                let detail = format!("undo of {} - confirmation required", inverse.describe());
                self.log(now, "undo", detail.clone(), false, "");
                return Err(detail);
            }
        }
        match self.undo_stack.pop() {
            Some(entry) => {
                let UndoEntry { inverse, prior } = entry;
                let desc = inverse.describe();
                // The inverse goes through the same backend,
                // forced: the model may already equal the
                // inverse while side-effect fields (saved
                // radios, mute) still need restoring, and
                // hardware may differ from both. A failed undo
                // keeps its stack entry for retry.
                let Some(plan) = self.state.plan_forced(inverse.clone()) else {
                    self.undo_stack.push(UndoEntry { inverse, prior });
                    return Err(format!("undo of {desc} could not be planned; entry kept"));
                };
                let (outcome, applied) = execute_and_apply(
                    &mut self.state,
                    &plan,
                    &mut *self.runner,
                    &self.sysfs_root,
                    self.dry_run,
                );
                match applied {
                    Some(_) => {
                        self.state.restore_undo_fields(&prior);
                        let note = format!("Restored: {desc} ({})", outcome.label());
                        self.log(now, "undo", note, true, "");
                        Ok(format!("Undone: {desc} ({})", outcome.label()))
                    }
                    None => {
                        self.undo_stack.push(UndoEntry { inverse, prior });
                        let note = format!(
                            "undo of {desc} not applied: {}; entry kept for retry",
                            outcome.label()
                        );
                        self.log(now, "undo", note.clone(), false, "");
                        Err(note)
                    }
                }
            }
            None => {
                self.log(now, "undo", "nothing to undo".into(), false, "");
                Err("nothing to undo".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::demo_registry;

    struct OkRunner;
    impl CommandRunner for OkRunner {
        fn run(&mut self, _argv: &[String]) -> Result<(), crate::backend::RunnerError> {
            Ok(())
        }
        // Empty read-back output parses as unverifiable (None),
        // so the model folds on command success alone.
    }
    fn api(perms: AgentPermissions) -> AgentApi {
        AgentApi::new(QuickState::default(), demo_registry(), perms)
            .with_runner(Box::new(OkRunner), PathBuf::from("/nonexistent-backlight"))
    }
    fn control() -> AgentPermissions {
        AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        }
    }

    #[test]
    fn read_only_by_default() {
        let mut a = api(AgentPermissions::default());
        assert!(a.get_state().is_ok());
        assert!(a.set_toggle(0, "dnd", true, true).is_err());
        assert_eq!(a.audit().len(), 1);
        assert!(!a.audit()[0].ok);
    }

    #[test]
    fn system_change_needs_confirmation_local_does_not() {
        let mut a = api(control());
        // Wi-Fi is system: refused unconfirmed, plan in the error.
        let err = a.set_toggle(0, "wifi", false, false).unwrap_err();
        assert!(err.contains("nmcli"), "{err}");
        assert!(a.state.wifi);
        assert!(a.set_toggle(0, "wifi", false, true).is_ok());
        assert!(!a.state.wifi);
        // DND is Crabby-local: no confirmation needed.
        assert!(a.set_toggle(0, "dnd", true, false).is_ok());
        assert!(a.state.dnd);
    }

    #[test]
    fn undo_and_audit_trail() {
        let mut a = api(control());
        a.set_slider(10, "brightness", 30, true).unwrap();
        assert_eq!(a.state.brightness, 30);
        a.set_power_profile(11, "performance", true).unwrap();
        assert_eq!(a.undo_depth(), 2);
        // Both inverses reverse system changes, so undoing
        // them needs the same confirmation applying them did.
        a.undo_confirmed(12, true).unwrap();
        assert_eq!(a.state.power_profile, PowerProfile::Balanced);
        a.undo_confirmed(13, true).unwrap();
        assert_eq!(a.state.brightness, 70);
        assert!(a.undo(14).is_err());
        assert_eq!(a.audit().len(), 5);
        assert!(a.audit().iter().all(|e| !e.action.is_empty()));
    }

    #[test]
    fn unknown_ids_and_snapshot() {
        let mut a = api(control());
        assert!(a.set_toggle(0, "gps", true, true).is_err());
        assert!(a.set_slider(0, "contrast", 10, true).is_err());
        let snap = a.get_state().unwrap();
        assert_eq!(snap.power_profile, "balanced");
        assert_eq!(snap.tray_attention, 2);
        let actions = a.actions();
        assert!(actions
            .iter()
            .any(|x| x.name == "set_toggle" && x.requires_confirmation));
    }
    #[test]
    fn read_gated_schedule_a11y_and_overflow() {
        let mut state = QuickState::default();
        state.night_schedule = Some(crate::model::DaySchedule::new(19 * 60, 7 * 60));
        let a = AgentApi::new(state, demo_registry(), AgentPermissions::default());
        let status = a.schedule_status(23 * 60).unwrap();
        assert_eq!(status.night_light, Some(true));
        let tree = a.accessibility_tree().unwrap();
        assert!(tree.iter().any(|n| n.id == "toggle:wifi"));
        let (visible, overflow) = a.tray_overflow(1).unwrap();
        // 2 attention + 1 pinned demo item are always visible.
        assert_eq!(visible.len(), 3);
        assert!(overflow.iter().all(|i| !i.pinned));
        let snap = a.get_state().unwrap();
        assert_eq!(snap.tray_pinned, 1);
        assert_eq!(snap.night_schedule.as_deref(), Some("19:00-07:00"));
        assert!(!snap.summary.is_empty());
        let names: Vec<&str> = a.actions().iter().map(|x| x.name).collect();
        for expected in [
            "tray_overflow",
            "set_tray_pinned",
            "schedule_status",
            "accessibility_tree",
        ] {
            assert!(names.contains(&expected), "{names:?}");
        }

        let blind = AgentApi::new(
            QuickState::default(),
            demo_registry(),
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(blind.schedule_status(0).is_err());
        assert!(blind.accessibility_tree().is_err());
        assert!(blind.tray_overflow(4).is_err());
    }

    #[test]
    fn tray_pinning_is_control_gated_and_audited() {
        let mut a = api(AgentPermissions::default());
        assert!(a
            .set_tray_pinned(0, ":1.106", "/StatusNotifierItem", true)
            .is_err());
        assert_eq!(a.audit().len(), 1);
        let mut a = api(control());
        assert!(a
            .set_tray_pinned(0, ":1.106", "/StatusNotifierItem", true)
            .is_ok());
        assert_eq!(a.tray.pinned_count(), 2);
        assert!(a
            .set_tray_pinned(0, ":9.9", "/StatusNotifierItem", true)
            .is_err());
        assert_eq!(a.audit().len(), 2);
        assert!(a.audit()[0].ok && !a.audit()[1].ok);
    }

    #[test]
    fn depth_audit_details_are_bounded_and_sanitized() {
        let mut a = api(control());
        let evil = format!("evil\u{1b}[31m{}", "x".repeat(100_000));
        assert!(a
            .set_tray_pinned(0, &evil, "/StatusNotifierItem", true)
            .is_err());
        assert!(a.set_toggle(0, &evil, true, true).is_err());
        for e in a.audit() {
            assert!(e.detail.chars().count() <= 240, "{}", e.detail.len());
            assert!(!e.detail.chars().any(|c| c.is_control()));
        }
    }

    #[test]
    fn unknown_ids_are_audited_and_history_is_bounded() {
        let mut a = api(control());
        assert!(a.set_toggle(0, "gps", true, true).is_err());
        assert_eq!(a.audit().len(), 1, "refused attempts are audited");
        assert!(!a.audit()[0].ok);
        // Audit and undo stay bounded under a chatty agent.
        for i in 0..(MAX_AUDIT_ENTRIES + 50) {
            let on = i % 2 == 0;
            a.set_toggle(i as i64, "dnd", on, true).unwrap();
        }
        assert_eq!(a.audit().len(), MAX_AUDIT_ENTRIES);
        assert!(a.audit_dropped() >= 50);
        assert_eq!(a.undo_depth(), MAX_UNDO_ENTRIES);
        // Undo still works at the cap.
        assert!(a.undo(9999).is_ok());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    use crate::tray::demo_registry;
    struct OkRunner;
    impl CommandRunner for OkRunner {
        fn run(&mut self, _argv: &[String]) -> Result<(), crate::backend::RunnerError> {
            Ok(())
        }
    }
    #[test]
    fn proof5_agent_undo_of_system_change_needs_confirmation() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut a = AgentApi::new(QuickState::default(), demo_registry(), perms)
            .with_runner(Box::new(OkRunner), PathBuf::from("/nonexistent-backlight"));
        a.set_toggle(0, "wifi", false, true).unwrap();
        assert!(!a.state.wifi);
        // Undo reverses a system change: unconfirmed undo refuses
        // and keeps the entry for a confirmed retry.
        assert!(a.undo(1).is_err(), "unconfirmed system undo must refuse");
        assert!(!a.state.wifi, "refused undo must not change state");
        assert_eq!(a.undo_depth(), 1);
    }
}

#[cfg(test)]
#[cfg(test)]
mod proof7_tests {
    use super::*;
    use crate::tray::demo_registry;
    struct OkRunner;
    impl CommandRunner for OkRunner {
        fn run(&mut self, _argv: &[String]) -> Result<(), crate::backend::RunnerError> {
            Ok(())
        }
    }
    fn api() -> AgentApi {
        AgentApi::new(
            QuickState::default(),
            demo_registry(),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
        .with_runner(Box::new(OkRunner), PathBuf::from("/nonexistent-backlight"))
    }
    #[test]
    fn proof7_undo_restores_side_effects() {
        let mut a = api(); // wifi on, bt off, airplane off
        let initial = a.state.clone();
        a.set_toggle(0, "airplane", true, true).unwrap();
        a.set_toggle(1, "wifi", true, true).unwrap(); // exits airplane, clears saved
        a.undo_confirmed(2, true).unwrap();
        a.undo_confirmed(3, true).unwrap();
        assert_eq!(a.state.wifi, initial.wifi);
        assert_eq!(a.state.bluetooth, initial.bluetooth);
        assert_eq!(a.state.airplane, initial.airplane);
        assert_eq!(a.state.saved_radios(), initial.saved_radios());
    }
    #[test]
    fn proof7_undo_restores_mute_side_effect() {
        let mut a = api();
        a.set_muted(0, true, true).unwrap();
        a.set_slider(1, "volume", 60, true).unwrap(); // clears mute
        assert!(!a.state.muted);
        a.undo_confirmed(2, true).unwrap();
        assert!(a.state.muted, "undo of volume did not restore mute");
        assert_eq!(a.state.volume, 45);
    }
    #[test]
    fn proof7_schedule_status_rejects_out_of_range_minute() {
        let mut a = api();
        a.state.night_schedule = Some(crate::model::DaySchedule::new(19 * 60, 7 * 60));
        assert!(a.schedule_status(1440).is_err());
        assert!(a.schedule_status(u32::MAX).is_err());
        assert!(a.schedule_status(0).is_ok());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    use crate::tray::demo_registry;
    struct OkRunner;
    impl CommandRunner for OkRunner {
        fn run(&mut self, _argv: &[String]) -> Result<(), crate::backend::RunnerError> {
            Ok(())
        }
    }
    #[test]
    fn proof13_agent_slider_out_of_range_refused_not_clamped() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut a = AgentApi::new(QuickState::default(), demo_registry(), perms)
            .with_runner(Box::new(OkRunner), PathBuf::from("/nonexistent-backlight"));
        assert!(
            a.set_slider(0, "volume", 250, true).is_err(),
            "250 clamped and applied"
        );
        assert!(
            a.set_slider(1, "brightness", -5, true).is_err(),
            "-5 clamped and applied"
        );
        assert_eq!(
            (a.state.volume, a.state.brightness, a.undo_depth()),
            (45, 70, 0)
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_plan_change_refuses_out_of_range_slider() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let a = AgentApi::new(
            QuickState::default(),
            crate::tray::TrayRegistry::default(),
            perms,
        );
        assert!(
            a.plan_change(Change::Slider(Slider::Brightness, 0))
                .is_err(),
            "brightness 0 clamp-planned"
        );
        assert!(
            a.plan_change(Change::Slider(Slider::Volume, 255)).is_err(),
            "volume 255 clamp-planned"
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;
    use crate::tray::demo_registry;

    #[test]
    fn proof16_forged_percents_never_reported_raw() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        };
        let mut a = AgentApi::new(QuickState::default(), demo_registry(), perms);
        a.state.brightness = 255;
        a.state.volume = 200;
        a.state.battery = Some(crate::model::Battery {
            percent: 250,
            charging: false,
            plugged: false,
            minutes_left: None,
            source: "test".into(),
        });
        let snap = a.get_state().unwrap();
        assert_eq!(snap.brightness, None, "forged brightness reported");
        assert_eq!(snap.volume, None, "forged volume reported");
        assert_eq!(snap.battery_percent, None, "forged battery reported");
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;
    use crate::tray::demo_registry;

    #[test]
    fn proof18_forged_percents_unknown_not_clamped_to_100() {
        let mut agent = AgentApi::new(
            QuickState::default(),
            demo_registry(),
            AgentPermissions::default(),
        );
        agent.state.brightness = 250;
        agent.state.volume = 250;
        agent.state.battery = Some(crate::model::Battery {
            percent: 250,
            charging: false,
            plugged: false,
            minutes_left: None,
            source: "test".into(),
        });
        let snap = agent.get_state().unwrap();
        assert_eq!(snap.brightness, None, "forged brightness clamped");
        assert_eq!(snap.volume, None, "forged volume clamped");
        assert_eq!(snap.battery_percent, None);
        let label = snap.battery_label.unwrap_or_default();
        assert!(!label.contains("100%"), "battery label clamped: {label}");
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;
    use crate::tray::demo_registry;

    #[test]
    fn proof19_forged_brightness_below_floor_is_unknown() {
        // The brightness slider floors at 5; a directly
        // constructed 0 is forged state, not a reading the
        // agent may report as fact.
        let mut agent = AgentApi::new(
            QuickState::default(),
            demo_registry(),
            AgentPermissions::default(),
        );
        agent.state.brightness = 0;
        let snap = agent.get_state().unwrap();
        assert_eq!(snap.brightness, None, "below-floor brightness reported");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    use crate::tray::demo_registry;
    #[test]
    fn proof23_audit_and_undo_reads_gated_by_can_read() {
        let perms = AgentPermissions {
            can_read: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut a = AgentApi::new(QuickState::default(), demo_registry(), perms);
        let _ = a.set_toggle(0, "dnd", true, true);
        assert!(a.audit().is_empty(), "audit readable without can_read");
        assert_eq!(a.audit_dropped(), 0);
        assert_eq!(a.undo_depth(), 0, "undo depth readable without can_read");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn forged_api(state: QuickState) -> AgentApi {
        AgentApi::new(
            state,
            crate::tray::demo_registry(),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
    }
    #[test]
    fn proof24_noop_success_not_manufactured_from_forged_state() {
        let mut state = QuickState::default();
        state.brightness = 200;
        let mut a = forged_api(state);
        let out = a.set_slider(0, "brightness", 100, true);
        assert!(
            out.as_ref()
                .map(|s| !s.contains("already set"))
                .unwrap_or(true),
            "forged brightness 200 claimed already 100: {out:?}"
        );
        let mut state = QuickState::default();
        state.airplane = true;
        state.wifi = true;
        let mut a = forged_api(state);
        let out = a.set_toggle(0, "wifi", true, true);
        assert!(
            out.as_ref()
                .map(|s| !s.contains("already set"))
                .unwrap_or(true),
            "airplane+wifi claimed already set: {out:?}"
        );
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_snapshot_and_audit_coherence() {
        let mut state = QuickState::default();
        state.brightness = 200;
        state.volume = 200;
        state.battery = Some(crate::model::Battery {
            percent: 200,
            charging: false,
            plugged: false,
            minutes_left: None,
            source: "x".into(),
        });
        let mut a = AgentApi::new(
            state,
            TrayRegistry::new(),
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        let snap = a.get_state().unwrap();
        // Proof18 contract supersedes proof82 clamping: forged
        // percents are unknown (None), never a plausible 100.
        assert_eq!(
            (snap.brightness, snap.volume, snap.battery_percent),
            (None, None, None)
        );
        // Audit text strips the full invisible-format set, not
        // only bidi controls.
        assert!(a
            .set_tray_pinned(
                0,
                "org\u{200b}.example\u{fe0f}.App",
                "/StatusNotifierItem",
                true
            )
            .is_err());
        assert!(
            !a.audit()[0]
                .detail
                .chars()
                .any(|c| matches!(c, '\u{200b}' | '\u{fe0f}')),
            "{:?}",
            a.audit()[0].detail
        );
    }
}
