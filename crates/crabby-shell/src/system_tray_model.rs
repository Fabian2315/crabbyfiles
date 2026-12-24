//! System tray + clock flyout Leap-5 depth: tray icon registry
//! with overflow preferences, status-indicator summary, calendar
//! flyout agenda merge, and Do-Not-Disturb schedule decisions.
//!
//! The taskbar renders tray buttons and a clock; `quick` models
//! Quick Settings tiles and `notification_center_model` groups
//! notifications. What was missing is the tray itself: which
//! background apps may show an icon, which hide in overflow,
//! what needs attention, and what the clock flyout lists. Pure
//! std, no process execution: icon ids are opaque, click routing
//! is a decision value the host acts on, and a crafted prefs file
//! cannot launch anything. Persistence is bounded and escaped;
//! corrupt lines are skipped, never fatal.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const MAX_TRAY_ICONS: usize = 64;
/// Visibility preferences kept for apps that may return;
/// bounded so repeated `set_visibility` calls (or a planted
/// prefs file) cannot grow state/text without limit.
pub const MAX_TRAY_PREFS: usize = 256;
pub const MAX_AGENDA_EVENTS: usize = 512;
pub const MAX_DND_RULES: usize = 16;

fn clean_id(id: &str) -> Option<String> {
    let id = id.trim();
    let ok = (1..=128).contains(&id.len()) && !id.chars().any(|c| c.is_control());
    ok.then(|| id.to_string())
}
fn clean_label(label: &str, max: usize) -> Option<String> {
    let label = label.trim();
    let ok =
        !label.is_empty() && label.chars().count() <= max && !label.chars().any(|c| c.is_control());
    ok.then(|| label.to_string())
}
fn esc(s: &str) -> String {
    // Comma too (proof25): the order line is comma-joined,
    // so an id containing one split into two icons on load.
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace(',', "%2C")
}
fn unesc(s: &str) -> String {
    s.replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%2C", ",")
        .replace("%25", "%")
}

// ---------------------------------------------------------------- tray icons

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayState {
    /// Normal background icon.
    Passive,
    /// Actively doing something (syncing, recording, call).
    Active,
    /// Wants the user: error, update ready, message waiting.
    NeedsAttention,
}
impl TrayState {
    fn rank(self) -> u8 {
        match self {
            TrayState::NeedsAttention => 0,
            TrayState::Active => 1,
            TrayState::Passive => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayVisibility {
    /// Always on the taskbar.
    Show,
    /// In the overflow flyout (the default for new icons).
    Overflow,
    /// Never shown, even in overflow. NeedsAttention still
    /// surfaces: hiding must not swallow an alert.
    Hide,
}
impl TrayVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            TrayVisibility::Show => "show",
            TrayVisibility::Overflow => "overflow",
            TrayVisibility::Hide => "hide",
        }
    }
    pub fn parse(s: &str) -> Option<TrayVisibility> {
        match s.trim() {
            "show" => Some(TrayVisibility::Show),
            "overflow" => Some(TrayVisibility::Overflow),
            "hide" => Some(TrayVisibility::Hide),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayIcon {
    pub id: String,
    pub app_id: String,
    pub label: String,
    pub tooltip: String,
    pub state: TrayState,
    pub badge: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayClick {
    Primary,
    Secondary,
    Middle,
}

/// What a tray click should do. The host performs it; this model
/// never runs a command itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayAction {
    /// Bring the owning app forward.
    ActivateApp(String),
    /// Open the icon's context menu.
    OpenMenu(String),
    /// Middle click: host-defined, default is nothing.
    None,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayStore {
    icons: Vec<TrayIcon>,
    prefs: BTreeMap<String, TrayVisibility>,
    order: Vec<String>,
}

impl TrayStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn icons(&self) -> &[TrayIcon] {
        &self.icons
    }
    pub fn visibility(&self, id: &str) -> TrayVisibility {
        // Canonical (trimmed) id, as `register`/`set_visibility`
        // store it: " a " and "a" are the same icon.
        clean_id(id)
            .and_then(|id| self.prefs.get(&id).copied())
            .unwrap_or(TrayVisibility::Overflow)
    }
    pub fn set_visibility(&mut self, id: &str, v: TrayVisibility) {
        // Store the normalised id `register` uses, so a pref
        // for " a " matches icon "a"; cap total prefs (an
        // update to an existing pref always lands).
        if let Some(id) = clean_id(id) {
            if self.prefs.contains_key(&id) || self.prefs.len() < MAX_TRAY_PREFS {
                self.prefs.insert(id, v);
            }
        }
    }

    /// Register or update an icon. Re-registering the same id
    /// updates in place and keeps its position and preference.
    pub fn register(&mut self, icon: TrayIcon) -> Result<(), String> {
        // Store the canonical (trimmed) id/app_id/label, not
        // just validate them: every lookup below trims too,
        // so " a " registers, resolves, and unregisters as
        // the one icon "a" instead of a lookalike twin.
        let id = clean_id(&icon.id).ok_or("invalid tray icon id")?;
        let app_id = clean_id(&icon.app_id).ok_or("invalid app id")?;
        let label = clean_label(&icon.label, 64).ok_or("invalid label")?;
        let tooltip = icon.tooltip.trim().to_string();
        if tooltip.chars().count() > 256 || tooltip.chars().any(|c| c.is_control()) {
            return Err("invalid tooltip".into());
        }
        let icon = TrayIcon {
            id: id.clone(),
            app_id,
            label,
            tooltip,
            badge: icon.badge.min(999_999),
            ..icon
        };
        if let Some(existing) = self.icons.iter_mut().find(|i| i.id == id) {
            *existing = icon;
        } else {
            if self.icons.len() >= MAX_TRAY_ICONS {
                return Err("tray is full".into());
            }
            self.order.push(id);
            self.icons.push(icon);
        }
        Ok(())
    }

    pub fn unregister(&mut self, id: &str) -> bool {
        let Some(id) = clean_id(id) else { return false };
        let before = self.icons.len();
        self.icons.retain(|i| i.id != id);
        self.order.retain(|o| o != &id);
        // Preference is kept: the app may come back next session.
        self.icons.len() != before
    }

    pub fn set_state(&mut self, id: &str, state: TrayState, badge: u32) -> bool {
        let Some(id) = clean_id(id) else { return false };
        match self.icons.iter_mut().find(|i| i.id == id) {
            Some(i) => {
                i.state = state;
                i.badge = badge.min(999_999);
                true
            }
            None => false,
        }
    }

    /// User drag-reorder within the tray.
    pub fn move_icon(&mut self, from: usize, to: usize) -> Result<(), String> {
        if from >= self.order.len() || to >= self.order.len() {
            return Err("tray index out of range".into());
        }
        let id = self.order.remove(from);
        self.order.insert(to, id);
        Ok(())
    }

    fn ordered(&self) -> Vec<&TrayIcon> {
        self.order
            .iter()
            .filter_map(|id| self.icons.iter().find(|i| &i.id == id))
            .collect()
    }

    /// Split into (taskbar, overflow) for `capacity` taskbar
    /// slots. NeedsAttention always earns a slot first, then
    /// Show-preference icons in user order; the rest overflow.
    /// Hide-preference icons appear nowhere unless they need
    /// attention. Overflow sorts attention-first too.
    pub fn layout(&self, capacity: usize) -> (Vec<TrayIcon>, Vec<TrayIcon>) {
        let mut bar: Vec<TrayIcon> = Vec::new();
        let mut over: Vec<TrayIcon> = Vec::new();
        let ordered = self.ordered();
        // Pass 1: attention. Pass 2: Show. Pass 3: the rest.
        for pass in 0..3 {
            for icon in &ordered {
                let vis = self.visibility(&icon.id);
                let attention = icon.state == TrayState::NeedsAttention;
                let bucket = match pass {
                    0 if attention => Some(true),
                    1 if !attention && vis == TrayVisibility::Show => Some(true),
                    2 if !attention && vis == TrayVisibility::Overflow => Some(false),
                    _ => None,
                };
                match bucket {
                    Some(true) if bar.len() < capacity => bar.push((*icon).clone()),
                    Some(_) => over.push((*icon).clone()),
                    None => {}
                }
            }
        }
        over.sort_by_key(|i| i.state.rank());
        (bar, over)
    }

    pub fn attention_count(&self) -> usize {
        self.icons
            .iter()
            .filter(|i| i.state == TrayState::NeedsAttention)
            .count()
    }

    pub fn click(&self, id: &str, click: TrayClick) -> TrayAction {
        let Some(id) = clean_id(id) else {
            return TrayAction::None;
        };
        let Some(icon) = self.icons.iter().find(|i| i.id == id) else {
            return TrayAction::None;
        };
        match click {
            TrayClick::Primary => TrayAction::ActivateApp(icon.app_id.clone()),
            TrayClick::Secondary => TrayAction::OpenMenu(icon.id.clone()),
            TrayClick::Middle => TrayAction::None,
        }
    }

    pub fn prefs_to_text(&self) -> String {
        let mut out = String::from("crabby-tray-prefs\t1\n");
        for (id, v) in &self.prefs {
            out.push_str(&format!("pref\t{}\t{}\n", esc(id), v.as_str()));
        }
        out.push_str(&format!(
            "order\t{}\n",
            self.order
                .iter()
                .map(|o| esc(o))
                .collect::<Vec<_>>()
                .join(",")
        ));
        out
    }

    /// Load preferences/order into this store (icons register
    /// live each session; only user choices persist).
    pub fn load_prefs_text(&mut self, text: &str) {
        // The header is required (proof16): headerless text
        // is not a prefs file, and within one load the
        // first pref/order wins — a duplicate line must
        // not flip a hidden icon back to shown.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-tray-prefs\t1") {
            return;
        }
        let mut seen_prefs: Vec<String> = Vec::new();
        let mut seen_order = false;
        for line in lines.take(1024) {
            let p: Vec<&str> = line.split('\t').collect();
            match p.as_slice() {
                ["pref", id, v] => {
                    // Canonical id before the duplicate check
                    // (proof25): a padded twin is the same
                    // icon and must not bypass first-wins.
                    if let Some(id) = clean_id(&unesc(id)) {
                        if !seen_prefs.contains(&id) {
                            if let Some(v) = TrayVisibility::parse(v) {
                                seen_prefs.push(id.clone());
                                self.set_visibility(&id, v);
                            }
                        }
                    }
                }
                ["order", v] if !v.is_empty() && !seen_order => {
                    seen_order = true;
                    // Dedupe preserving first occurrence: a
                    // planted `order a,a,a` must not render
                    // icon `a` three times in the layout.
                    let mut seen: Vec<String> = Vec::new();
                    let wanted: Vec<String> = v
                        .split(',')
                        .map(unesc)
                        .filter_map(|id| clean_id(&id))
                        .filter(|id| {
                            if seen.contains(id) {
                                false
                            } else {
                                seen.push(id.clone());
                                true
                            }
                        })
                        .collect();
                    let mut next: Vec<String> = wanted
                        .into_iter()
                        .filter(|id| self.order.contains(id))
                        .collect();
                    for id in &self.order {
                        if !next.contains(id) {
                            next.push(id.clone());
                        }
                    }
                    self.order = next;
                }
                _ => {}
            }
        }
    }

    pub fn save_prefs_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.prefs_to_text())
    }
    pub fn load_prefs_from(&mut self, path: &Path) {
        let t = crate::core::read_text_bounded(path, 256 * 1024);
        if !t.is_empty() {
            self.load_prefs_text(&t);
        }
    }
}

pub fn tray_prefs_path(data_dir: &Path) -> PathBuf {
    data_dir.join("tray-prefs.txt")
}

// ---------------------------------------------------------------- status indicators

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndicatorKind {
    Network,
    Volume,
    Battery,
    Bluetooth,
    Focus,
    Accessibility,
}
impl IndicatorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IndicatorKind::Network => "network",
            IndicatorKind::Volume => "volume",
            IndicatorKind::Battery => "battery",
            IndicatorKind::Bluetooth => "bluetooth",
            IndicatorKind::Focus => "focus",
            IndicatorKind::Accessibility => "accessibility",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndicatorState {
    Ok,
    /// Working but noteworthy: muted, low battery, DND on.
    Notice,
    /// Broken/absent: no network, battery critical.
    Problem,
    /// Not present on this machine: render nothing.
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusIndicator {
    pub kind: IndicatorKind,
    pub state: IndicatorState,
    pub label: String,
}

/// The combined status cluster (network+volume+battery in
/// Windows): one click target, worst state wins for the badge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusCluster {
    pub indicators: Vec<StatusIndicator>,
}

impl StatusCluster {
    pub fn visible(&self) -> Vec<&StatusIndicator> {
        self.indicators
            .iter()
            .filter(|i| i.state != IndicatorState::Absent)
            .collect()
    }
    pub fn worst(&self) -> IndicatorState {
        if self
            .indicators
            .iter()
            .any(|i| i.state == IndicatorState::Problem)
        {
            IndicatorState::Problem
        } else if self
            .indicators
            .iter()
            .any(|i| i.state == IndicatorState::Notice)
        {
            IndicatorState::Notice
        } else if self.visible().is_empty() {
            IndicatorState::Absent
        } else {
            IndicatorState::Ok
        }
    }
    /// Screen-reader / tooltip summary, problems first.
    pub fn summary(&self) -> String {
        let mut v = self.visible();
        v.sort_by_key(|i| match i.state {
            IndicatorState::Problem => 0,
            IndicatorState::Notice => 1,
            _ => 2,
        });
        if v.is_empty() {
            return "No status indicators".into();
        }
        v.iter()
            .map(|i| i.label.clone())
            .collect::<Vec<_>>()
            .join(", ")
    }
    /// Battery helper: absent battery (desktop) stays Absent,
    /// never a fake percentage.
    pub fn battery(percent: Option<u8>, charging: bool) -> StatusIndicator {
        match percent {
            None => StatusIndicator {
                kind: IndicatorKind::Battery,
                state: IndicatorState::Absent,
                label: "No battery".into(),
            },
            Some(p) => {
                let p = p.min(100);
                StatusIndicator {
                    kind: IndicatorKind::Battery,
                    state: if p <= 10 && !charging {
                        IndicatorState::Problem
                    } else if p <= 25 && !charging {
                        IndicatorState::Notice
                    } else {
                        IndicatorState::Ok
                    },
                    label: format!("Battery {p}%{}", if charging { ", charging" } else { "" }),
                }
            }
        }
    }
}

// ---------------------------------------------------------------- clock flyout agenda

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgendaEvent {
    pub id: String,
    pub title: String,
    pub start_unix: i64,
    pub end_unix: i64,
    pub all_day: bool,
    pub calendar: String,
}

/// Merge events from several calendars for one day window
/// [day_start, day_end): overlapping events included, duplicates
/// (same id) dropped, all-day first then by start.
pub fn agenda_for_day(
    events: &[AgendaEvent],
    day_start_unix: i64,
    day_end_unix: i64,
) -> Vec<AgendaEvent> {
    // Filter and dedupe before the cap (proof25): junk or
    // out-of-window head entries must not crowd out the day,
    // and an inverted interval is not an event.
    let mut seen = std::collections::BTreeSet::new();
    let mut v: Vec<AgendaEvent> = events
        .iter()
        .filter(|e| e.end_unix > e.start_unix)
        .filter(|e| e.end_unix > day_start_unix && e.start_unix < day_end_unix)
        .filter(|e| seen.insert(e.id.clone()))
        .take(MAX_AGENDA_EVENTS)
        .cloned()
        .collect();
    v.sort_by(|a, b| {
        b.all_day
            .cmp(&a.all_day)
            .then(a.start_unix.cmp(&b.start_unix))
            .then(a.title.cmp(&b.title))
    });
    v
}

/// Next event starting after `now` (for the flyout strip and
/// lock-screen widget), or the one currently running.
pub fn next_event(events: &[AgendaEvent], now_unix: i64) -> Option<AgendaEvent> {
    events
        .iter()
        .filter(|e| e.end_unix > e.start_unix && e.end_unix > now_unix)
        .min_by_key(|e| e.start_unix)
        .cloned()
}

pub fn is_happening_now(event: &AgendaEvent, now_unix: i64) -> bool {
    event.start_unix <= now_unix && now_unix < event.end_unix
}

// ---------------------------------------------------------------- DND schedule

/// One automatic Do-Not-Disturb rule: active on `days`
/// (bit 0 = Monday .. bit 6 = Sunday) from `start_minute` to
/// `end_minute` of day; end <= start wraps past midnight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DndRule {
    pub name: String,
    pub days_mask: u8,
    pub start_minute: u16,
    pub end_minute: u16,
    pub enabled: bool,
}

impl DndRule {
    pub fn new(name: &str, days_mask: u8, start_minute: u16, end_minute: u16) -> Option<DndRule> {
        Some(DndRule {
            name: clean_label(name, 48)?,
            days_mask: days_mask & 0x7F,
            start_minute: start_minute.min(1439),
            end_minute: end_minute.min(1439),
            enabled: true,
        })
    }
    /// `weekday` 0=Monday..6=Sunday, `minute` 0..1439.
    pub fn is_active(&self, weekday: u8, minute: u16) -> bool {
        if !self.enabled || weekday > 6 || minute > 1439 {
            return false;
        }
        let today = self.days_mask & (1 << weekday) != 0;
        if self.start_minute <= self.end_minute {
            today && minute >= self.start_minute && minute < self.end_minute
        } else {
            // Overnight: evening part belongs to today, morning
            // part belongs to yesterday's rule.
            let yesterday = self.days_mask & (1 << ((weekday + 6) % 7)) != 0;
            (today && minute >= self.start_minute) || (yesterday && minute < self.end_minute)
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DndSchedule {
    pub rules: Vec<DndRule>,
    /// Manual toggle overrides the schedule until turned off.
    pub manual_on: bool,
}

impl DndSchedule {
    pub fn add_rule(&mut self, rule: DndRule) -> Result<(), String> {
        if self.rules.len() >= MAX_DND_RULES {
            return Err("too many Do Not Disturb rules".into());
        }
        self.rules.push(rule);
        Ok(())
    }
    pub fn is_active(&self, weekday: u8, minute: u16) -> bool {
        self.manual_on || self.rules.iter().any(|r| r.is_active(weekday, minute))
    }
    /// Name of the rule keeping DND on, for the Quick Settings
    /// tile subtitle ("On until 7:00 AM · Sleep").
    pub fn active_rule(&self, weekday: u8, minute: u16) -> Option<&DndRule> {
        self.rules.iter().find(|r| r.is_active(weekday, minute))
    }
    pub fn to_text(&self) -> String {
        let mut out = format!("crabby-dnd\t1\nmanual\t{}\n", self.manual_on as u8);
        // Canonical export (proof25): forged rule fields are
        // masked/clamped/cleaned as the parser would, invalid
        // and duplicate rules are dropped, cap honoured.
        let mut seen: Vec<DndRule> = Vec::new();
        for r in &self.rules {
            let Some(mut rule) = DndRule::new(&r.name, r.days_mask, r.start_minute, r.end_minute)
            else {
                continue;
            };
            rule.enabled = r.enabled;
            if seen.contains(&rule) || seen.len() >= MAX_DND_RULES {
                continue;
            }
            seen.push(rule.clone());
            out.push_str(&format!(
                "rule\t{}\t{}\t{}\t{}\t{}\n",
                esc(&rule.name),
                rule.days_mask,
                rule.start_minute,
                rule.end_minute,
                rule.enabled as u8
            ));
        }
        out
    }
    pub fn from_text(text: &str) -> DndSchedule {
        // Header required, first valid manual wins, duplicate
        // rules collapse (proof25) — as tray prefs already do.
        let mut s = DndSchedule::default();
        let mut lines = text.lines();
        if lines.next() != Some("crabby-dnd\t1") {
            return s;
        }
        let mut seen_manual = false;
        for line in lines.take(256) {
            let p: Vec<&str> = line.split('\t').collect();
            match p.as_slice() {
                ["manual", v] if !seen_manual => {
                    if let Some(on) = match *v {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    } {
                        seen_manual = true;
                        s.manual_on = on;
                    }
                }
                ["rule", name, days, start, end, enabled] => {
                    let canonical = |v: &str| {
                        !v.is_empty()
                            && v.bytes().all(|b| b.is_ascii_digit())
                            && (v.len() == 1 || !v.starts_with('0'))
                    };
                    if canonical(days) && canonical(start) && canonical(end) {
                        if let (Ok(days), Ok(start), Ok(end)) =
                            (days.parse::<u8>(), start.parse::<u16>(), end.parse::<u16>())
                        {
                            if days <= 0x7F && start <= 1439 && end <= 1439 {
                                if let Some(mut r) = DndRule::new(&unesc(name), days, start, end) {
                                    r.enabled = match *enabled {
                                        "1" => true,
                                        "0" => false,
                                        _ => continue,
                                    };
                                    if !s.rules.contains(&r) {
                                        let _ = s.add_rule(r);
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        s
    }
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_text())
    }
    pub fn load_from(path: &Path) -> DndSchedule {
        DndSchedule::from_text(&crate::core::read_text_bounded(path, 256 * 1024))
    }
}

pub fn dnd_path(data_dir: &Path) -> PathBuf {
    data_dir.join("dnd-schedule.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icon(id: &str, state: TrayState) -> TrayIcon {
        TrayIcon {
            id: id.into(),
            app_id: format!("app-{id}"),
            label: id.into(),
            tooltip: String::new(),
            state,
            badge: 0,
        }
    }

    #[test]
    fn layout_attention_first_then_show_then_overflow() {
        let mut t = TrayStore::new();
        t.register(icon("a", TrayState::Passive)).unwrap();
        t.register(icon("b", TrayState::NeedsAttention)).unwrap();
        t.register(icon("c", TrayState::Passive)).unwrap();
        t.register(icon("d", TrayState::Passive)).unwrap();
        t.set_visibility("a", TrayVisibility::Show);
        t.set_visibility("c", TrayVisibility::Show);
        t.set_visibility("d", TrayVisibility::Hide);
        let (bar, over) = t.layout(2);
        let bar_ids: Vec<&str> = bar.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(bar_ids, vec!["b", "a"], "attention, then Show in order");
        let over_ids: Vec<&str> = over.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(over_ids, vec!["c"], "hidden d nowhere, c overflows");
    }

    #[test]
    fn hidden_icon_still_surfaces_on_attention() {
        let mut t = TrayStore::new();
        t.register(icon("x", TrayState::NeedsAttention)).unwrap();
        t.set_visibility("x", TrayVisibility::Hide);
        let (bar, _) = t.layout(4);
        assert_eq!(bar.len(), 1, "hide must not swallow an alert");
        assert_eq!(t.attention_count(), 1);
    }

    #[test]
    fn register_update_unregister_keeps_pref() {
        let mut t = TrayStore::new();
        t.register(icon("a", TrayState::Passive)).unwrap();
        t.set_visibility("a", TrayVisibility::Show);
        let mut updated = icon("a", TrayState::Active);
        updated.badge = 5;
        t.register(updated).unwrap();
        assert_eq!(t.icons().len(), 1);
        assert_eq!(t.icons()[0].badge, 5);
        assert!(t.unregister("a"));
        t.register(icon("a", TrayState::Passive)).unwrap();
        assert_eq!(
            t.visibility("a"),
            TrayVisibility::Show,
            "pref survives restart of app"
        );
        assert!(t.register(icon("", TrayState::Passive)).is_err());
        assert_eq!(
            t.click("a", TrayClick::Primary),
            TrayAction::ActivateApp("app-a".into())
        );
        assert_eq!(t.click("ghost", TrayClick::Primary), TrayAction::None);
    }

    #[test]
    fn prefs_persistence_roundtrip() {
        let mut t = TrayStore::new();
        t.register(icon("a", TrayState::Passive)).unwrap();
        t.register(icon("b", TrayState::Passive)).unwrap();
        t.set_visibility("b", TrayVisibility::Show);
        t.move_icon(1, 0).unwrap();
        let text = t.prefs_to_text();
        let mut back = TrayStore::new();
        back.register(icon("a", TrayState::Passive)).unwrap();
        back.register(icon("b", TrayState::Passive)).unwrap();
        back.load_prefs_text(&text);
        assert_eq!(back.visibility("b"), TrayVisibility::Show);
        assert_eq!(
            back.layout(4).0[0].id,
            "b",
            "order restored, Show first after attention"
        );
        assert!(back.move_icon(0, 9).is_err());
    }

    #[test]
    fn status_cluster_worst_and_battery_honesty() {
        let cluster = StatusCluster {
            indicators: vec![
                StatusIndicator {
                    kind: IndicatorKind::Network,
                    state: IndicatorState::Problem,
                    label: "No network".into(),
                },
                StatusCluster::battery(None, false),
                StatusIndicator {
                    kind: IndicatorKind::Volume,
                    state: IndicatorState::Notice,
                    label: "Muted".into(),
                },
            ],
        };
        assert_eq!(cluster.worst(), IndicatorState::Problem);
        assert_eq!(cluster.visible().len(), 2, "absent battery renders nothing");
        assert!(cluster.summary().starts_with("No network"));
        assert_eq!(
            StatusCluster::battery(Some(5), false).state,
            IndicatorState::Problem
        );
        assert_eq!(
            StatusCluster::battery(Some(5), true).state,
            IndicatorState::Ok
        );
        assert_eq!(StatusCluster::default().worst(), IndicatorState::Absent);
    }

    #[test]
    fn agenda_merge_dedupe_and_next() {
        let ev = |id: &str, s: i64, e: i64, all: bool| AgendaEvent {
            id: id.into(),
            title: id.into(),
            start_unix: s,
            end_unix: e,
            all_day: all,
            calendar: "work".into(),
        };
        let events = vec![
            ev("standup", 100, 200, false),
            ev("standup", 100, 200, false),
            ev("holiday", 0, 1000, true),
            ev("yesterday", -500, -100, false),
            ev("later", 500, 600, false),
        ];
        let day = agenda_for_day(&events, 0, 1000);
        let ids: Vec<&str> = day.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["holiday", "standup", "later"]);
        assert_eq!(next_event(&events, 150).unwrap().id, "holiday");
        assert!(is_happening_now(&day[1], 150));
        assert!(!is_happening_now(&day[1], 200));
    }

    #[test]
    fn dnd_overnight_and_weekday_rules() {
        // Sleep: Mon-Fri 22:00 -> 07:00.
        let sleep = DndRule::new("Sleep", 0b0011111, 22 * 60, 7 * 60).unwrap();
        assert!(sleep.is_active(0, 23 * 60), "Mon night");
        assert!(sleep.is_active(1, 6 * 60), "Tue morning from Mon rule");
        assert!(!sleep.is_active(1, 12 * 60));
        assert!(!sleep.is_active(5, 23 * 60), "Sat night not in Mon-Fri");
        assert!(sleep.is_active(5, 6 * 60), "Sat morning from Fri rule");
        assert!(!sleep.is_active(6, 6 * 60), "Sun morning: Sat not in mask");
        let mut sched = DndSchedule::default();
        sched.add_rule(sleep).unwrap();
        assert_eq!(sched.active_rule(0, 23 * 60).unwrap().name, "Sleep");
        sched.manual_on = true;
        assert!(sched.is_active(3, 12 * 60), "manual overrides");
        let back = DndSchedule::from_text(&sched.to_text());
        assert_eq!(back, sched);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    fn icon(id: &str) -> TrayIcon {
        TrayIcon {
            id: id.into(),
            app_id: "app".into(),
            label: id.into(),
            tooltip: String::new(),
            state: TrayState::Passive,
            badge: 0,
        }
    }
    #[test]
    fn duplicate_order_entries_do_not_duplicate_icons() {
        let mut s = TrayStore::new();
        s.register(icon("a")).unwrap();
        s.register(icon("b")).unwrap();
        s.load_prefs_text("crabby-tray-prefs\t1\norder\ta,a,a,b\n");
        let (bar, over) = s.layout(10);
        assert_eq!(bar.len() + over.len(), 2);
    }
    #[test]
    fn visibility_prefs_are_bounded_and_normalised() {
        let mut s = TrayStore::new();
        s.register(icon("a")).unwrap();
        s.set_visibility(" a ", TrayVisibility::Show);
        assert_eq!(
            s.visibility("a"),
            TrayVisibility::Show,
            "trimmed id must match"
        );
        for i in 0..(MAX_TRAY_PREFS + 50) {
            s.set_visibility(&format!("icon-{i}"), TrayVisibility::Show);
        }
        assert!(s.prefs_to_text().lines().count() <= MAX_TRAY_PREFS + 2);
        // Updating an existing pref still works at the cap.
        s.set_visibility("a", TrayVisibility::Hide);
        assert_eq!(s.visibility("a"), TrayVisibility::Hide);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    fn icon(id: &str, app_id: &str) -> TrayIcon {
        TrayIcon {
            id: id.into(),
            app_id: app_id.into(),
            label: " App ".into(),
            tooltip: String::new(),
            state: TrayState::Passive,
            badge: 0,
        }
    }
    #[test]
    fn proof5_tray_ids_canonical_everywhere() {
        let mut t = TrayStore::new();
        t.register(icon(" a ", " app ")).unwrap();
        assert_eq!(t.icons()[0].id, "a");
        assert_eq!(t.icons()[0].app_id, "app");
        assert_eq!(t.icons()[0].label, "App");
        t.set_visibility(" a ", TrayVisibility::Hide);
        assert_eq!(t.visibility(" a "), TrayVisibility::Hide);
        assert_eq!(t.visibility("a"), TrayVisibility::Hide);
        assert!(t.set_state(" a ", TrayState::NeedsAttention, 3));
        assert_eq!(
            t.click(" a ", TrayClick::Primary),
            TrayAction::ActivateApp("app".into())
        );
        assert!(t.unregister(" a "));
        assert!(t.icons().is_empty());
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_tray_prefs_duplicate_first_wins_and_header_required() {
        let mut s = TrayStore::new();
        s.load_prefs_text("crabby-tray-prefs\t1\npref\tsecret\thide\npref\tsecret\tshow\n");
        assert_eq!(
            s.visibility("secret"),
            TrayVisibility::Hide,
            "duplicate pref flipped hide to show"
        );
        let mut t = TrayStore::new();
        t.load_prefs_text("pref\tsecret\tshow\n");
        assert_eq!(
            t.visibility("secret"),
            TrayVisibility::Overflow,
            "headerless prefs text applied"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    fn icon(id: &str) -> TrayIcon {
        TrayIcon {
            id: id.into(),
            app_id: format!("app-{id}"),
            label: id.into(),
            tooltip: String::new(),
            state: TrayState::Passive,
            badge: 0,
        }
    }
    #[test]
    fn proof25_tray_prefs_comma_id_and_padded_twin() {
        let mut t = TrayStore::new();
        for id in ["a,b", "a", "b"] {
            t.register(icon(id)).unwrap();
        }
        let text = t.prefs_to_text();
        let mut back = TrayStore::new();
        for id in ["a,b", "a", "b"] {
            back.register(icon(id)).unwrap();
        }
        back.load_prefs_text(&text);
        let (_, over) = back.layout(10);
        assert_eq!(
            over.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            ["a,b", "a", "b"],
            "comma id must round-trip in order"
        );
        assert_eq!(back.prefs_to_text(), text);
        // Padded twin is the same icon: first pref wins.
        let mut t2 = TrayStore::new();
        t2.register(icon("a")).unwrap();
        t2.load_prefs_text("crabby-tray-prefs\t1\npref\t a \thide\npref\ta\tshow\n");
        assert_eq!(t2.visibility("a"), TrayVisibility::Hide);
        // A malformed first pref does not block a valid later one.
        let mut t3 = TrayStore::new();
        t3.register(icon("a")).unwrap();
        t3.load_prefs_text("crabby-tray-prefs\t1\npref\ta\tbogus\npref\ta\thide\n");
        assert_eq!(t3.visibility("a"), TrayVisibility::Hide);
    }
    #[test]
    fn proof25_dnd_header_first_manual_and_agenda_filter() {
        assert!(
            !DndSchedule::from_text("manual\t1\n").manual_on,
            "headerless is not a schedule"
        );
        assert!(!DndSchedule::from_text("crabby-dnd\t999\nmanual\t1\n").manual_on);
        assert!(DndSchedule::from_text("crabby-dnd\t1\nmanual\t1\nmanual\t0\n").manual_on);
        assert!(DndSchedule::from_text("crabby-dnd\t1\nmanual\tgarbage\nmanual\t1\n").manual_on);
        let dup = DndSchedule::from_text(
            "crabby-dnd\t1\nmanual\t0\nrule\tSleep\t127\t1320\t420\t1\nrule\tSleep\t127\t1320\t420\t1\n");
        assert_eq!(dup.rules.len(), 1, "duplicate rules collapse");
        // Forged rule fields export canonicalised, never verbatim.
        let forged = DndSchedule {
            manual_on: false,
            rules: vec![DndRule {
                name: "Sleep".into(),
                days_mask: 0xFF,
                start_minute: 2000,
                end_minute: 420,
                enabled: true,
            }],
        };
        assert!(
            forged.to_text().contains("rule\tSleep\t127\t1439\t420\t1"),
            "{}",
            forged.to_text()
        );
        // Agenda: cap after filtering; inverted events are not events.
        let ev = |id: &str, start: i64, end: i64| AgendaEvent {
            id: id.into(),
            title: id.into(),
            start_unix: start,
            end_unix: end,
            all_day: false,
            calendar: "c".into(),
        };
        let mut events: Vec<AgendaEvent> = (0..MAX_AGENDA_EVENTS)
            .map(|i| ev(&format!("out{i}"), 10_000, 10_100))
            .collect();
        events.push(ev("real", 10, 20));
        events.push(ev("inverted", 150, 50));
        let day = agenda_for_day(&events, 0, 200);
        assert_eq!(
            day.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            ["real"]
        );
        let next = next_event(&[ev("inverted", 150, 50), ev("later", 200, 300)], 0);
        assert_eq!(next.map(|e| e.id), Some("later".to_string()));
    }
}
