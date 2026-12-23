//! Settings complete-OS depth: Power Options — power plan model.
//!
//! The classic Power Options applet (`powercfg.cpl`) picks an
//! active power plan and edits its display/sleep/hibernate
//! timeouts on AC and battery, lid and power-button actions,
//! and processor-state bounds. This module is the pure model
//! an editor page drives: three built-in plans plus custom
//! ones, one active plan, validation, effective-timeout
//! lookup, and bounded text serialization. It performs no I/O
//! and never probes the battery or power hardware — applying a
//! plan is the settings backend's job, and a timeout of 0
//! honestly means "never", not a guess at real behaviour.

pub const MAX_PLANS: usize = 16;
pub const MAX_ID_LEN: usize = 64;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Longest timeout the model accepts: one week, in minutes.
pub const MAX_TIMEOUT_MINS: u32 = 7 * 24 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerPlanKind {
    Balanced,
    Performance,
    PowerSaver,
    Custom,
}

impl PowerPlanKind {
    pub fn slug(self) -> &'static str {
        match self {
            PowerPlanKind::Balanced => "balanced",
            PowerPlanKind::Performance => "performance",
            PowerPlanKind::PowerSaver => "power-saver",
            PowerPlanKind::Custom => "custom",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PowerPlanKind::Balanced => "Balanced",
            PowerPlanKind::Performance => "High performance",
            PowerPlanKind::PowerSaver => "Power saver",
            PowerPlanKind::Custom => "Custom",
        }
    }
    pub fn from_slug(s: &str) -> Option<PowerPlanKind> {
        match s {
            "balanced" => Some(PowerPlanKind::Balanced),
            "performance" => Some(PowerPlanKind::Performance),
            "power-saver" => Some(PowerPlanKind::PowerSaver),
            "custom" => Some(PowerPlanKind::Custom),
            _ => None,
        }
    }
}

/// What closing the lid does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LidCloseAction {
    DoNothing,
    Sleep,
    Hibernate,
    ShutDown,
}

impl LidCloseAction {
    pub fn slug(self) -> &'static str {
        match self {
            LidCloseAction::DoNothing => "do-nothing",
            LidCloseAction::Sleep => "sleep",
            LidCloseAction::Hibernate => "hibernate",
            LidCloseAction::ShutDown => "shut-down",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            LidCloseAction::DoNothing => "Do nothing",
            LidCloseAction::Sleep => "Sleep",
            LidCloseAction::Hibernate => "Hibernate",
            LidCloseAction::ShutDown => "Shut down",
        }
    }
    pub fn from_slug(s: &str) -> Option<LidCloseAction> {
        match s {
            "do-nothing" => Some(LidCloseAction::DoNothing),
            "sleep" => Some(LidCloseAction::Sleep),
            "hibernate" => Some(LidCloseAction::Hibernate),
            "shut-down" => Some(LidCloseAction::ShutDown),
            _ => None,
        }
    }
}

/// What pressing the power button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerButtonAction {
    DoNothing,
    Sleep,
    Hibernate,
    ShutDown,
    TurnOffDisplay,
}

impl PowerButtonAction {
    pub fn slug(self) -> &'static str {
        match self {
            PowerButtonAction::DoNothing => "do-nothing",
            PowerButtonAction::Sleep => "sleep",
            PowerButtonAction::Hibernate => "hibernate",
            PowerButtonAction::ShutDown => "shut-down",
            PowerButtonAction::TurnOffDisplay => "turn-off-display",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PowerButtonAction::DoNothing => "Do nothing",
            PowerButtonAction::Sleep => "Sleep",
            PowerButtonAction::Hibernate => "Hibernate",
            PowerButtonAction::ShutDown => "Shut down",
            PowerButtonAction::TurnOffDisplay => "Turn off the display",
        }
    }
    pub fn from_slug(s: &str) -> Option<PowerButtonAction> {
        match s {
            "do-nothing" => Some(PowerButtonAction::DoNothing),
            "sleep" => Some(PowerButtonAction::Sleep),
            "hibernate" => Some(PowerButtonAction::Hibernate),
            "shut-down" => Some(PowerButtonAction::ShutDown),
            "turn-off-display" => Some(PowerButtonAction::TurnOffDisplay),
            _ => None,
        }
    }
}

/// Which power source timeouts are being read for. The backend
/// reports the real source; the model never senses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerSource {
    Ac,
    Battery,
}

impl PowerSource {
    pub fn slug(self) -> &'static str {
        match self {
            PowerSource::Ac => "ac",
            PowerSource::Battery => "battery",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PowerSource::Ac => "Plugged in",
            PowerSource::Battery => "On battery",
        }
    }
    pub fn from_slug(s: &str) -> Option<PowerSource> {
        match s {
            "ac" => Some(PowerSource::Ac),
            "battery" => Some(PowerSource::Battery),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PowerPlanError {
    InvalidId(String),
    InvalidName(String),
    DuplicatePlan(String),
    UnknownPlan(String),
    PlanSetFull,
    NotCustom(String),
    RemoveActive(String),
    RemoveBuiltIn(String),
    InvalidTimeout { field: &'static str, mins: u32 },
    SleepBeforeDisplay { source: PowerSource },
    HibernateBeforeSleep { source: PowerSource },
    InvalidProcessorState { min_pct: u8, max_pct: u8 },
    TextTooLong(usize),
}

impl std::fmt::Display for PowerPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PowerPlanError::InvalidId(id) => write!(f, "invalid power plan id: {id:?}"),
            PowerPlanError::InvalidName(n) => write!(f, "invalid power plan name: {n:?}"),
            PowerPlanError::DuplicatePlan(id) => write!(f, "power plan {id} already exists"),
            PowerPlanError::UnknownPlan(id) => write!(f, "no such power plan: {id}"),
            PowerPlanError::PlanSetFull => write!(f, "at most {MAX_PLANS} power plans"),
            PowerPlanError::NotCustom(id) => {
                write!(f, "power plan {id} is not a custom plan")
            }
            PowerPlanError::RemoveActive(id) => {
                write!(
                    f,
                    "power plan {id} is active; switch plans before removing it"
                )
            }
            PowerPlanError::RemoveBuiltIn(id) => {
                write!(f, "power plan {id} is built in and cannot be removed")
            }
            PowerPlanError::InvalidTimeout { field, mins } => {
                write!(f, "invalid {field} timeout: {mins} minutes")
            }
            PowerPlanError::SleepBeforeDisplay { source } => write!(
                f,
                "sleep timeout ({}) must not be shorter than the display timeout",
                source.label()
            ),
            PowerPlanError::HibernateBeforeSleep { source } => write!(
                f,
                "hibernate timeout ({}) must not be shorter than the sleep timeout",
                source.label()
            ),
            PowerPlanError::InvalidProcessorState { min_pct, max_pct } => {
                write!(f, "invalid processor state range: {min_pct}%..={max_pct}%")
            }
            PowerPlanError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for PowerPlanError {}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .chars()
            .all(|c| !c.is_control() && c != '=' && c != ':')
        && !name.starts_with(' ')
        && !name.ends_with(' ')
}

/// One power plan. All timeouts are minutes; 0 means never.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerPlan {
    pub id: String,
    pub name: String,
    pub kind: PowerPlanKind,
    /// Built-in plans can be edited and activated, never removed.
    pub builtin: bool,
    pub display_timeout_ac_mins: u32,
    pub display_timeout_dc_mins: u32,
    pub sleep_timeout_ac_mins: u32,
    pub sleep_timeout_dc_mins: u32,
    pub hibernate_timeout_ac_mins: u32,
    pub hibernate_timeout_dc_mins: u32,
    pub lid_close_action: LidCloseAction,
    pub power_button_action: PowerButtonAction,
    pub min_processor_state_pct: u8,
    pub max_processor_state_pct: u8,
}

impl Default for PowerPlan {
    /// The Balanced built-in.
    fn default() -> Self {
        PowerPlan {
            id: "balanced".into(),
            name: "Balanced".into(),
            kind: PowerPlanKind::Balanced,
            builtin: true,
            display_timeout_ac_mins: 15,
            display_timeout_dc_mins: 5,
            sleep_timeout_ac_mins: 30,
            sleep_timeout_dc_mins: 15,
            hibernate_timeout_ac_mins: 0,
            hibernate_timeout_dc_mins: 0,
            lid_close_action: LidCloseAction::Sleep,
            power_button_action: PowerButtonAction::Sleep,
            min_processor_state_pct: 5,
            max_processor_state_pct: 100,
        }
    }
}

impl PowerPlan {
    pub fn performance() -> PowerPlan {
        PowerPlan {
            id: "performance".into(),
            name: "High performance".into(),
            kind: PowerPlanKind::Performance,
            display_timeout_ac_mins: 0,
            display_timeout_dc_mins: 15,
            sleep_timeout_ac_mins: 0,
            sleep_timeout_dc_mins: 30,
            min_processor_state_pct: 100,
            ..PowerPlan::default()
        }
    }

    pub fn power_saver() -> PowerPlan {
        PowerPlan {
            id: "power-saver".into(),
            name: "Power saver".into(),
            kind: PowerPlanKind::PowerSaver,
            display_timeout_ac_mins: 5,
            display_timeout_dc_mins: 2,
            sleep_timeout_ac_mins: 15,
            sleep_timeout_dc_mins: 5,
            hibernate_timeout_ac_mins: 60,
            hibernate_timeout_dc_mins: 30,
            max_processor_state_pct: 50,
            ..PowerPlan::default()
        }
    }

    pub fn validate(&self) -> Result<(), PowerPlanError> {
        if !valid_id(&self.id) {
            return Err(PowerPlanError::InvalidId(self.id.clone()));
        }
        if !valid_name(&self.name) {
            return Err(PowerPlanError::InvalidName(self.name.clone()));
        }
        for (field, mins) in [
            ("display (plugged in)", self.display_timeout_ac_mins),
            ("display (battery)", self.display_timeout_dc_mins),
            ("sleep (plugged in)", self.sleep_timeout_ac_mins),
            ("sleep (battery)", self.sleep_timeout_dc_mins),
            ("hibernate (plugged in)", self.hibernate_timeout_ac_mins),
            ("hibernate (battery)", self.hibernate_timeout_dc_mins),
        ] {
            if mins > MAX_TIMEOUT_MINS {
                return Err(PowerPlanError::InvalidTimeout { field, mins });
            }
        }
        for (source, display, sleep, hibernate) in [
            (
                PowerSource::Ac,
                self.display_timeout_ac_mins,
                self.sleep_timeout_ac_mins,
                self.hibernate_timeout_ac_mins,
            ),
            (
                PowerSource::Battery,
                self.display_timeout_dc_mins,
                self.sleep_timeout_dc_mins,
                self.hibernate_timeout_dc_mins,
            ),
        ] {
            if display != 0 && sleep != 0 && sleep < display {
                return Err(PowerPlanError::SleepBeforeDisplay { source });
            }
            if sleep != 0 && hibernate != 0 && hibernate < sleep {
                return Err(PowerPlanError::HibernateBeforeSleep { source });
            }
        }
        // Built-in identity is coherent or it is a spoof
        // (proof14): builtin only for the canonical id of a
        // non-custom kind; a custom plan claiming builtin was
        // unremovable, a builtin kind with builtin=false was
        // removable.
        if self.builtin != (self.kind != PowerPlanKind::Custom && self.id == self.kind.slug()) {
            return Err(PowerPlanError::InvalidId(self.id.clone()));
        }
        if self.min_processor_state_pct > 100
            || self.max_processor_state_pct > 100
            || self.min_processor_state_pct > self.max_processor_state_pct
        {
            return Err(PowerPlanError::InvalidProcessorState {
                min_pct: self.min_processor_state_pct,
                max_pct: self.max_processor_state_pct,
            });
        }
        Ok(())
    }
}

/// The timeouts one plan applies on one power source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveTimeouts {
    pub display_mins: u32,
    pub sleep_mins: u32,
    pub hibernate_mins: u32,
}

/// Page preferences rendered as the Power Options rows: the
/// plan list plus which one is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerPlanSet {
    pub plans: Vec<PowerPlan>,
    pub active_id: String,
}

impl Default for PowerPlanSet {
    fn default() -> Self {
        PowerPlanSet {
            plans: vec![
                PowerPlan::default(),
                PowerPlan::performance(),
                PowerPlan::power_saver(),
            ],
            active_id: "balanced".into(),
        }
    }
}

impl PowerPlanSet {
    pub fn plan(&self, id: &str) -> Option<&PowerPlan> {
        self.plans.iter().find(|p| p.id == id)
    }

    pub fn active(&self) -> Option<&PowerPlan> {
        self.plan(&self.active_id)
    }

    pub fn add_custom(&mut self, mut plan: PowerPlan) -> Result<(), PowerPlanError> {
        if plan.kind != PowerPlanKind::Custom {
            return Err(PowerPlanError::NotCustom(plan.id));
        }
        plan.builtin = false;
        plan.validate()?;
        if self.plan(&plan.id).is_some() {
            return Err(PowerPlanError::DuplicatePlan(plan.id));
        }
        if self.plans.len() >= MAX_PLANS {
            return Err(PowerPlanError::PlanSetFull);
        }
        self.plans.push(plan);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<PowerPlan, PowerPlanError> {
        let idx = self
            .plans
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| PowerPlanError::UnknownPlan(id.into()))?;
        if id == self.active_id {
            return Err(PowerPlanError::RemoveActive(id.into()));
        }
        if self.plans[idx].builtin {
            return Err(PowerPlanError::RemoveBuiltIn(id.into()));
        }
        Ok(self.plans.remove(idx))
    }

    pub fn set_active(&mut self, id: &str) -> Result<(), PowerPlanError> {
        let Some(plan) = self.plan(id) else {
            return Err(PowerPlanError::UnknownPlan(id.into()));
        };
        plan.validate()?;
        self.active_id = id.to_string();
        Ok(())
    }

    /// Timeouts the active plan applies on `source`, if the
    /// active plan still exists in the set.
    pub fn effective_timeouts(&self, source: PowerSource) -> Option<EffectiveTimeouts> {
        let plan = self.active()?;
        // A forged active plan's timeouts are not
        // authoritative (proof22).
        plan.validate().ok()?;
        Some(match source {
            PowerSource::Ac => EffectiveTimeouts {
                display_mins: plan.display_timeout_ac_mins,
                sleep_mins: plan.sleep_timeout_ac_mins,
                hibernate_mins: plan.hibernate_timeout_ac_mins,
            },
            PowerSource::Battery => EffectiveTimeouts {
                display_mins: plan.display_timeout_dc_mins,
                sleep_mins: plan.sleep_timeout_dc_mins,
                hibernate_mins: plan.hibernate_timeout_dc_mins,
            },
        })
    }

    pub fn validate(&self) -> Result<(), PowerPlanError> {
        if self.plans.len() > MAX_PLANS {
            return Err(PowerPlanError::PlanSetFull);
        }
        for (i, plan) in self.plans.iter().enumerate() {
            plan.validate()?;
            if self.plans[..i].iter().any(|p| p.id == plan.id) {
                return Err(PowerPlanError::DuplicatePlan(plan.id.clone()));
            }
        }
        if self.active().is_none() {
            return Err(PowerPlanError::UnknownPlan(self.active_id.clone()));
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        let mut lines = vec![format!("power.active={}", esc(&self.active_id))];
        for p in &self.plans {
            lines.push(format!(
                "power.plan.{}={}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
                p.id,
                esc(&p.name),
                p.kind.slug(),
                p.builtin,
                p.display_timeout_ac_mins,
                p.display_timeout_dc_mins,
                p.sleep_timeout_ac_mins,
                p.sleep_timeout_dc_mins,
                p.hibernate_timeout_ac_mins,
                p.hibernate_timeout_dc_mins,
                p.lid_close_action.slug(),
                p.power_button_action.slug(),
                // Processor bounds ride as one "min-max" field
                // so the field count stays fixed.
                format!(
                    "{}-{}",
                    p.min_processor_state_pct, p.max_processor_state_pct
                ),
            ));
        }
        bounded(lines)
    }

    pub fn from_text(text: &str) -> Result<(PowerPlanSet, usize), PowerPlanError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(PowerPlanError::TextTooLong(text.len()));
        }
        let mut set = PowerPlanSet {
            plans: Vec::new(),
            active_id: String::new(),
        };
        let mut skipped = 0usize;
        let mut seen_active = false;
        let mut plan_lines = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("power.plan.") {
                plan_lines += 1;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                if key == "power.active" {
                    if seen_active {
                        return None;
                    }
                    seen_active = true;
                    set.active_id = unesc(value);
                    return Some(());
                }
                let id = key.strip_prefix("power.plan.")?;
                let mut it = value.split(':');
                let name = unesc(it.next()?);
                let kind = PowerPlanKind::from_slug(it.next()?)?;
                let builtin = parse_bool(it.next()?)?;
                let mut next_u32 = || it.next()?.parse::<u32>().ok();
                let display_ac = next_u32()?;
                let display_dc = next_u32()?;
                let sleep_ac = next_u32()?;
                let sleep_dc = next_u32()?;
                let hibernate_ac = next_u32()?;
                let hibernate_dc = next_u32()?;
                let lid = LidCloseAction::from_slug(it.next()?)?;
                let button = PowerButtonAction::from_slug(it.next()?)?;
                let (min_pct, max_pct) = it.next()?.split_once('-')?;
                if it.next().is_some() {
                    return None;
                }
                let plan = PowerPlan {
                    id: id.to_string(),
                    name,
                    kind,
                    builtin,
                    display_timeout_ac_mins: display_ac,
                    display_timeout_dc_mins: display_dc,
                    sleep_timeout_ac_mins: sleep_ac,
                    sleep_timeout_dc_mins: sleep_dc,
                    hibernate_timeout_ac_mins: hibernate_ac,
                    hibernate_timeout_dc_mins: hibernate_dc,
                    lid_close_action: lid,
                    power_button_action: button,
                    min_processor_state_pct: min_pct.parse().ok()?,
                    max_processor_state_pct: max_pct.parse().ok()?,
                };
                plan.validate().ok()?;
                if set.plan(&plan.id).is_some() || set.plans.len() >= MAX_PLANS {
                    return None;
                }
                set.plans.push(plan);
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        if set.plans.is_empty() {
            // Empty text is first-run defaults; plan lines
            // present but none parsed, or a named active
            // with no plans, is corruption — never silently
            // replace the file with defaults (proof18).
            if plan_lines > 0
                || (seen_active && PowerPlanSet::default().plan(&set.active_id).is_none())
            {
                return Err(PowerPlanError::UnknownPlan(set.active_id.clone()));
            }
            set = PowerPlanSet::default();
        } else if set.active().is_none() {
            // Unknown/missing active: refuse rather than
            // silently promoting a different plan (proof18).
            return Err(PowerPlanError::UnknownPlan(set.active_id.clone()));
        }
        set.validate()?;
        Ok((set, skipped))
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Join lines without exceeding `MAX_TEXT_BYTES`; whole lines
/// are dropped rather than cut mid-line.
fn bounded(lines: Vec<String>) -> String {
    let mut out = String::new();
    for line in lines {
        let extra = if out.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if out.len() + extra > MAX_TEXT_BYTES {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3A", ":")
        .replace("%25", "%")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(id: &str) -> PowerPlan {
        PowerPlan {
            id: id.into(),
            name: "Desk".into(),
            kind: PowerPlanKind::Custom,
            builtin: false,
            ..PowerPlan::default()
        }
    }

    #[test]
    fn defaults_have_three_builtins_balanced_active() {
        let set = PowerPlanSet::default();
        assert_eq!(set.plans.len(), 3);
        assert!(set.plans.iter().all(|p| p.builtin));
        assert_eq!(set.active().map(|p| p.kind), Some(PowerPlanKind::Balanced));
        assert!(set.validate().is_ok());
        assert_eq!(
            set.effective_timeouts(PowerSource::Battery),
            Some(EffectiveTimeouts {
                display_mins: 5,
                sleep_mins: 15,
                hibernate_mins: 0,
            })
        );
        for kind in [
            PowerPlanKind::Balanced,
            PowerPlanKind::Performance,
            PowerPlanKind::PowerSaver,
            PowerPlanKind::Custom,
        ] {
            assert_eq!(PowerPlanKind::from_slug(kind.slug()), Some(kind));
        }
    }

    #[test]
    fn validation_and_removal_refusals() {
        let mut set = PowerPlanSet::default();
        assert!(matches!(
            set.remove("balanced"),
            Err(PowerPlanError::RemoveActive(_))
        ));
        assert!(matches!(
            set.remove("performance"),
            Err(PowerPlanError::RemoveBuiltIn(_))
        ));
        assert!(matches!(
            set.set_active("nope"),
            Err(PowerPlanError::UnknownPlan(_))
        ));
        let mut bad = custom("desk");
        bad.sleep_timeout_ac_mins = 5; // display AC is 15
        assert!(matches!(
            set.add_custom(bad),
            Err(PowerPlanError::SleepBeforeDisplay {
                source: PowerSource::Ac
            })
        ));
        let mut bad = custom("desk");
        bad.min_processor_state_pct = 80;
        bad.max_processor_state_pct = 50;
        assert!(matches!(
            set.add_custom(bad),
            Err(PowerPlanError::InvalidProcessorState { .. })
        ));
        let mut not_custom = custom("desk");
        not_custom.kind = PowerPlanKind::Balanced;
        assert!(matches!(
            set.add_custom(not_custom),
            Err(PowerPlanError::NotCustom(_))
        ));
        set.add_custom(custom("desk")).unwrap();
        assert!(matches!(
            set.add_custom(custom("desk")),
            Err(PowerPlanError::DuplicatePlan(_))
        ));
        set.set_active("desk").unwrap();
        assert!(matches!(
            set.remove("desk"),
            Err(PowerPlanError::RemoveActive(_))
        ));
        set.set_active("balanced").unwrap();
        assert_eq!(set.remove("desk").unwrap().id, "desk");
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut set = PowerPlanSet::default();
        let mut plan = custom("desk");
        plan.name = "Desk 100% quiet".into();
        plan.lid_close_action = LidCloseAction::DoNothing;
        plan.power_button_action = PowerButtonAction::TurnOffDisplay;
        set.add_custom(plan).unwrap();
        set.set_active("power-saver").unwrap();
        let (parsed, skipped) = PowerPlanSet::from_text(&set.to_text()).unwrap();
        assert_eq!(parsed, set);
        assert_eq!(skipped, 0);
        assert_eq!(
            parsed.effective_timeouts(PowerSource::Ac),
            Some(EffectiveTimeouts {
                display_mins: 5,
                sleep_mins: 15,
                hibernate_mins: 60,
            })
        );
        let (_, skipped) = PowerPlanSet::from_text("power.active=balanced\ngarbage").unwrap();
        assert_eq!(skipped, 1);
        assert!(PowerPlanSet::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(set.to_text().len() <= MAX_TEXT_BYTES);
    }
}

// ------------------------------------------------------------ native rows

impl PowerPlanSet {
    /// Native Settings rows. The active-plan id matches the
    /// serialized text key; built-in plans can be edited and
    /// activated, never removed.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::row_info;
        let active = self
            .plans
            .iter()
            .find(|p| p.id == self.active_id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| self.active_id.clone());
        let mut rows = vec![row_info(
            "power.active",
            "Active power plan",
            "Plan currently in effect; stored preference until the power backend applies it",
            active,
        )];
        for plan in self.plans.iter().take(32) {
            rows.push(row_info(
                &format!("power.plan.{}", plan.id),
                &plan.name,
                if plan.builtin {
                    "Built-in plan"
                } else {
                    "Custom plan"
                },
                if plan.id == self.active_id {
                    "Active".into()
                } else {
                    "Inactive".into()
                },
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = PowerPlanSet::default().rows();
        assert!(rows.iter().any(|r| r.id == "power.active"));
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_builtin_spoof_trailing_fields_and_dup_active_refused() {
        // Custom kind claiming builtin=true under a builtin id.
        let (set, skipped) = PowerPlanSet::from_text("power.active=mine\npower.plan.mine=Mine:custom:false:15:5:30:15:0:0:sleep:sleep:5-100\npower.plan.balanced=Balanced:custom:true:15:5:30:15:0:0:sleep:sleep:5-100\n").unwrap();
        assert!(
            skipped >= 1 && set.plan("balanced").is_none_or(|p| !p.builtin),
            "{set:?} skipped={skipped}"
        );
        // Trailing colon fields are not ignored: the only
        // plan line is corrupt, so the file refuses whole
        // instead of defaulting (proof18).
        assert!(PowerPlanSet::from_text("power.active=mine\npower.plan.mine=Mine:custom:false:15:5:30:15:0:0:sleep:sleep:5-100:junk\n").is_err());
        // Duplicate active: first wins, counted.
        let text = PowerPlanSet::default().to_text().replace(
            "power.active=balanced",
            "power.active=performance\npower.active=balanced",
        );
        let (set, skipped) = PowerPlanSet::from_text(&text).unwrap();
        assert_eq!(set.active_id, "performance");
        assert!(skipped >= 1, "duplicate active not counted");
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_unknown_active_plan_not_silently_repaired() {
        // Active names a plan that is not in the file: a
        // different plan must not be promoted clean.
        let text = PowerPlanSet::default()
            .to_text()
            .replace("power.active=balanced", "power.active=nonexistent");
        match PowerPlanSet::from_text(&text) {
            Err(_) => {}
            Ok((set, skipped)) => panic!(
                "unknown active repaired to {} skipped={skipped}",
                set.active_id
            ),
        }
        // Plan lines present but all corrupt + named active:
        // defaults must not silently replace the file.
        let text = "power.active=performance\npower.plan.mine=garbage\n";
        assert!(PowerPlanSet::from_text(text).is_err());
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_effective_timeouts_refuse_forged_active_plan() {
        let mut set = PowerPlanSet::default();
        set.plans[0].display_timeout_ac_mins = MAX_TIMEOUT_MINS + 1;
        set.plans[0].sleep_timeout_ac_mins = 1;
        assert_eq!(set.effective_timeouts(PowerSource::Ac), None);
    }
}
