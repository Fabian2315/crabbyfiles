//! Taskbar/dock Leap-4 depth: persistent pin store with reorder,
//! per-app badges, jump lists (recent items + tasks), window
//! grouping with click-cycle decisions, context-menu model and
//! Super+number mapping.
//!
//! `core` already merges pinned/running items, splits overflow
//! and renders badge labels; what was missing is everything
//! *around* that merge: where pins live between restarts, how a
//! drag-reorder is validated, what a click on a grouped button
//! should do, and what its right-click menu contains. This
//! module is that layer. Pure std, no process execution: every
//! decision is a value the shell integrator acts on. Jump-list
//! task ids and recent-item paths are opaque strings the host
//! resolves; nothing here opens a path or runs a command, so a
//! crafted pin file cannot turn a click into code execution.
//! Persistence is a bounded, escaped line format; corrupt lines
//! are skipped, never fatal.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::core::{badge_label, TaskbarItem};

pub const MAX_PINS: usize = 64;
pub const MAX_RECENT_PER_APP: usize = 12;
pub const MAX_TASKS_PER_APP: usize = 8;
pub const MAX_BADGE: u32 = 999_999;
/// Distinct apps tracked for badges / jump lists. Without a cap a
/// crafted jump-list file (or a misbehaving app reporting badges
/// under rotating ids) grew these maps without bound.
pub const MAX_BADGE_APPS: usize = 256;
pub const MAX_JUMP_LIST_APPS: usize = 256;
const MAX_PERSIST_LINE_CHARS: usize = 2_048;

fn is_spoof(c: char) -> bool {
    // Bidi/format/tag spoof kit (proof22): a pin label
    // carrying one renders as a different app.
    matches!(c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{180b}'..='\u{180e}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{061c}' | '\u{00ad}'
        | '\u{feff}' | '\u{fff0}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e00ff}')
}

fn clean_id(id: &str) -> Option<String> {
    let id = id.trim();
    let ok = (1..=128).contains(&id.len())
        && !id.chars().any(|c| c.is_control() || is_spoof(c))
        && !id.contains(['\t', '\n', '\r']);
    ok.then(|| id.to_string())
}

fn clean_label(label: &str, max: usize) -> Option<String> {
    let label = label.trim();
    // Tab is allowed: persistence escapes it (%09) and a
    // label that serializes must deserialize back. Other
    // control characters and bidi/format spoof kit
    // (proof22) are rejected.
    let ok = !label.is_empty()
        && label.chars().count() <= max
        && !label
            .chars()
            .any(|c| (c.is_control() && c != '\t') || is_spoof(c));
    ok.then(|| label.to_string())
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Strict inverse of `esc`: only %25/%09/%0A/%0D decode. A
/// foreign escape (%41, %ZZ, truncated %) makes the record
/// invalid instead of laundering into an app id/label the
/// writer never recorded.
fn unesc(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(match hex {
                "25" => b'%',
                "09" => b'\t',
                "0A" => b'\n',
                "0D" => b'\r',
                _ => return None,
            });
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

// ---------------------------------------------------------------- pins

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub app_id: String,
    pub label: String,
}

/// Ordered, persistent set of pinned taskbar apps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinStore {
    pins: Vec<Pin>,
}

impl PinStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn pins(&self) -> &[Pin] {
        &self.pins
    }
    pub fn len(&self) -> usize {
        self.pins.len()
    }
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }
    pub fn is_pinned(&self, app_id: &str) -> bool {
        // Lookups canonicalize exactly like `pin` does. Comparing
        // the raw argument meant `toggle(" app ")` could never
        // unpin (pin stored "app", is_pinned saw " app "), and
        // unpin/position/move_by silently missed.
        clean_id(app_id).is_some_and(|id| self.pins.iter().any(|p| p.app_id == id))
    }
    pub fn position(&self, app_id: &str) -> Option<usize> {
        let id = clean_id(app_id)?;
        self.pins.iter().position(|p| p.app_id == id)
    }

    /// Pin at the end (or at `at` when given, clamped). Re-pinning
    /// an already pinned app only refreshes its label; it never
    /// duplicates or silently moves it.
    pub fn pin(&mut self, app_id: &str, label: &str, at: Option<usize>) -> Result<usize, String> {
        let app_id = clean_id(app_id).ok_or("invalid app id")?;
        let label = clean_label(label, 80).ok_or("invalid label")?;
        if let Some(pos) = self.position(&app_id) {
            self.pins[pos].label = label;
            return Ok(pos);
        }
        if self.pins.len() >= MAX_PINS {
            return Err(format!("taskbar holds at most {MAX_PINS} pins"));
        }
        let pos = at.unwrap_or(self.pins.len()).min(self.pins.len());
        self.pins.insert(pos, Pin { app_id, label });
        Ok(pos)
    }

    pub fn unpin(&mut self, app_id: &str) -> bool {
        let Some(id) = clean_id(app_id) else {
            return false;
        };
        let before = self.pins.len();
        self.pins.retain(|p| p.app_id != id);
        self.pins.len() != before
    }

    /// Returns the new pinned state.
    pub fn toggle(&mut self, app_id: &str, label: &str) -> Result<bool, String> {
        if self.is_pinned(app_id) {
            self.unpin(app_id);
            Ok(false)
        } else {
            self.pin(app_id, label, None)?;
            Ok(true)
        }
    }

    /// Drag-reorder: move the pin at `from` to final index `to`
    /// (both clamped). Returns false when nothing moved.
    pub fn move_pin(&mut self, from: usize, to: usize) -> bool {
        if self.pins.is_empty() {
            return false;
        }
        let from = from.min(self.pins.len() - 1);
        let to = to.min(self.pins.len() - 1);
        if from == to {
            return false;
        }
        let pin = self.pins.remove(from);
        self.pins.insert(to, pin);
        true
    }

    pub fn move_by(&mut self, app_id: &str, delta: i32) -> bool {
        let Some(from) = self.position(app_id) else {
            return false;
        };
        let to = (from as i64 + delta as i64).clamp(0, self.pins.len() as i64 - 1) as usize;
        self.move_pin(from, to)
    }

    /// Drop pins whose app is no longer installed. Returns the
    /// removed app ids so the shell can tell the user once.
    pub fn prune(&mut self, installed: &[&str]) -> Vec<String> {
        // Installed ids canonicalize like pin ids, or a padded
        // installed list prunes every real pin.
        let installed: Vec<String> = installed.iter().filter_map(|id| clean_id(id)).collect();
        let mut removed = Vec::new();
        self.pins.retain(|p| {
            let keep = installed.iter().any(|id| id == &p.app_id);
            if !keep {
                removed.push(p.app_id.clone());
            }
            keep
        });
        removed
    }

    /// Pinned items in pin order, ready for `core::merge_taskbar`.
    pub fn taskbar_items(&self, badges: &BadgeStore) -> Vec<TaskbarItem> {
        self.pins
            .iter()
            .map(|p| {
                let mut item = TaskbarItem::new(&p.app_id, &p.label);
                item.pinned = true;
                item.badge = badges.count(&p.app_id);
                item
            })
            .collect()
    }

    /// Super+1..9 (and Super+0 for the tenth) target in merged
    /// taskbar order. `digit` is 0..=9 as pressed.
    pub fn super_number_target<'a>(items: &'a [TaskbarItem], digit: u8) -> Option<&'a TaskbarItem> {
        let idx = match digit {
            1..=9 => (digit - 1) as usize,
            0 => 9,
            _ => return None,
        };
        items.get(idx)
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("# Crabby taskbar pins v1\n");
        for p in &self.pins {
            out.push_str(&format!("pin\t{}\t{}\n", esc(&p.app_id), esc(&p.label)));
        }
        out
    }

    pub fn deserialize(text: &str) -> PinStore {
        let mut store = PinStore::new();
        // Bounded scan (8192 lines, like jump lists): a junk
        // or duplicate-pin prefix must not hide real pins,
        // and a hostile file cannot force an unbounded scan.
        // Records are exact: `pin<TAB>id<TAB>label`, strict
        // escapes; foreign escapes drop the line, trailing
        // fields are ignored for forward compatibility.
        // First occurrence fixes order and label
        // (proof22 first-wins for the file format).
        for line in text
            .lines()
            .filter(|l| l.chars().count() <= MAX_PERSIST_LINE_CHARS)
            .take(8192)
        {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 3 || parts[0] != "pin" {
                continue;
            }
            if let (Some(id), Some(label)) = (unesc(parts[1]), unesc(parts[2])) {
                // Persisted duplicates are first-wins
                // (proof22): an appended copy must not flip
                // the declared label (pin() refresh is the
                // interactive path, not the file format).
                if !store.is_pinned(&id) {
                    let _ = store.pin(&id, &label, None);
                }
            }
        }
        store
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        // Atomic replace, 0600 on Unix (shared surface store).
        crate::shell_surfaces::write_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> PinStore {
        PinStore::deserialize(&read_bounded_text(path))
    }
}

/// Bounded persisted-text read: oversized / non-UTF8 / missing
/// all read as empty (defaults), never an unbounded slurp of a
/// planted file at shell startup.
fn read_bounded_text(path: &Path) -> String {
    use std::io::Read;
    const MAX_PERSISTED_BYTES: u64 = 1024 * 1024;
    // O_NONBLOCK + regular-file check (proof20): a FIFO
    // planted at the store path must refuse promptly, never
    // hang shell startup on open (mirrors config_watch).
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o4000; // O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0004;
        options.custom_flags(flags);
    }
    let Ok(mut f) = options.open(path) else {
        return String::new();
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return String::new();
    }
    let mut buf = Vec::new();
    if f.by_ref()
        .take(MAX_PERSISTED_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_PERSISTED_BYTES
    {
        return String::new();
    }
    String::from_utf8(buf).unwrap_or_default()
}

pub fn pins_path(data_dir: &Path) -> PathBuf {
    data_dir.join("taskbar-pins.txt")
}

// ---------------------------------------------------------------- badges

/// Per-app unread/activity counts feeding taskbar badges.
/// Counts saturate; a badge is a hint, never an exact ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BadgeStore {
    counts: BTreeMap<String, u32>,
}

impl BadgeStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn count(&self, app_id: &str) -> u32 {
        clean_id(app_id)
            .and_then(|id| self.counts.get(&id).copied())
            .unwrap_or(0)
    }
    pub fn label(&self, app_id: &str) -> String {
        badge_label(self.count(app_id))
    }
    pub fn set(&mut self, app_id: &str, count: u32) {
        let Some(id) = clean_id(app_id) else { return };
        if count == 0 {
            self.counts.remove(&id);
        } else if self.counts.contains_key(&id) || self.counts.len() < MAX_BADGE_APPS {
            self.counts.insert(id, count.min(MAX_BADGE));
        }
        // At capacity a new app's badge is dropped rather than
        // evicting an existing one: badges are hints, and stable
        // hints beat churn under id-rotation abuse.
    }
    pub fn add(&mut self, app_id: &str, delta: u32) -> u32 {
        let next = self.count(app_id).saturating_add(delta).min(MAX_BADGE);
        self.set(app_id, next);
        // Report what is actually stored, not what was
        // attempted: `set` drops a new app at capacity and
        // refuses an invalid id, and claiming `next` there
        // would tell the caller a badge exists when it does
        // not.
        self.count(app_id)
    }
    pub fn clear(&mut self, app_id: &str) -> bool {
        clean_id(app_id).is_some_and(|id| self.counts.remove(&id).is_some())
    }
    pub fn clear_all(&mut self) {
        self.counts.clear();
    }
    /// Total across apps, for a dock/tray aggregate badge.
    pub fn total(&self) -> u32 {
        self.counts
            .values()
            .fold(0u32, |a, c| a.saturating_add(*c))
            .min(MAX_BADGE)
    }
    pub fn apps_with_badges(&self) -> Vec<(&str, u32)> {
        self.counts.iter().map(|(k, v)| (k.as_str(), *v)).collect()
    }
    /// Fold badges into merged taskbar items in place.
    pub fn apply(&self, items: &mut [TaskbarItem]) {
        for item in items {
            item.badge = item.badge.max(self.count(&item.id));
        }
    }
}

// ---------------------------------------------------------------- jump lists

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpTask {
    /// Opaque id the host maps to behaviour (never a command).
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JumpList {
    /// Most-recent-first opaque item ids/paths (host-resolved).
    pub recent: Vec<String>,
    pub tasks: Vec<JumpTask>,
}

fn clean_recent(item: &str) -> Option<String> {
    clean_id(item).or_else(|| {
        let t = item.trim();
        (!t.is_empty()
            && t.chars().count() <= 512
            && !t.chars().any(|c| c.is_control() || is_spoof(c)))
        .then(|| t.to_string())
    })
}

impl JumpList {
    pub fn record_recent(&mut self, item: &str) {
        let Some(item) = clean_recent(item) else {
            return;
        };
        self.recent.retain(|r| r != &item);
        self.recent.insert(0, item);
        self.recent.truncate(MAX_RECENT_PER_APP);
    }
    pub fn remove_recent(&mut self, item: &str) -> bool {
        // Canonicalize exactly like record_recent, or a padded
        // item can be recorded but never removed.
        let Some(item) = clean_recent(item) else {
            return false;
        };
        let before = self.recent.len();
        self.recent.retain(|r| r != &item);
        self.recent.len() != before
    }
    pub fn add_task(&mut self, id: &str, label: &str) -> Result<(), String> {
        let id = clean_id(id).ok_or("invalid task id")?;
        let label = clean_label(label, 60).ok_or("invalid task label")?;
        if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
            t.label = label;
            return Ok(());
        }
        if self.tasks.len() >= MAX_TASKS_PER_APP {
            return Err(format!("jump list holds at most {MAX_TASKS_PER_APP} tasks"));
        }
        self.tasks.push(JumpTask { id, label });
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.recent.is_empty() && self.tasks.is_empty()
    }
}

/// Jump lists for every app, persisted beside the pins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JumpLists {
    by_app: BTreeMap<String, JumpList>,
}

impl JumpLists {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, app_id: &str) -> Option<&JumpList> {
        clean_id(app_id).and_then(|id| self.by_app.get(&id))
    }
    pub fn entry(&mut self, app_id: &str) -> Option<&mut JumpList> {
        let id = clean_id(app_id)?;
        if !self.by_app.contains_key(&id) && self.by_app.len() >= MAX_JUMP_LIST_APPS {
            return None;
        }
        Some(self.by_app.entry(id).or_default())
    }
    pub fn len(&self) -> usize {
        self.by_app.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_app.is_empty()
    }
    pub fn record_recent(&mut self, app_id: &str, item: &str) {
        if let Some(list) = self.entry(app_id) {
            list.record_recent(item);
        }
    }
    pub fn clear_app(&mut self, app_id: &str) -> bool {
        clean_id(app_id).is_some_and(|id| self.by_app.remove(&id).is_some())
    }
    pub fn prune(&mut self, installed: &[&str]) -> usize {
        let installed: Vec<String> = installed.iter().filter_map(|id| clean_id(id)).collect();
        let before = self.by_app.len();
        self.by_app
            .retain(|id, _| installed.iter().any(|keep| keep == id));
        before - self.by_app.len()
    }
    pub fn serialize(&self) -> String {
        let mut out = String::from("# Crabby jump lists v1\n");
        for (app, list) in &self.by_app {
            for r in &list.recent {
                out.push_str(&format!("recent\t{}\t{}\n", esc(app), esc(r)));
            }
            for t in &list.tasks {
                out.push_str(&format!(
                    "task\t{}\t{}\t{}\n",
                    esc(app),
                    esc(&t.id),
                    esc(&t.label)
                ));
            }
        }
        out
    }
    pub fn deserialize(text: &str) -> JumpLists {
        let mut lists = JumpLists::new();
        // Recent lines are stored most-recent-first; replay in
        // reverse so record_recent restores that order.
        // Cap relevant (task/recent) lines, not total lines, so
        // a junk prefix cannot hide real entries.
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.chars().count() <= MAX_PERSIST_LINE_CHARS)
            .filter(|l| l.starts_with("task\t") || l.starts_with("recent\t"))
            .take(8192)
            .collect();
        // First-seen apps win the cap: recents replay in
        // reverse below, so without this the cap would keep
        // the tail of the file and drop its head.
        for line in &lines {
            let p: Vec<&str> = line.split('\t').collect();
            // Only lines that would produce a valid entry
            // claim a cap slot (proof24).
            let valid = match p.as_slice() {
                ["task", app, id, label] => {
                    unesc(app).is_some_and(|v| clean_id(&v).is_some())
                        && unesc(id).is_some_and(|v| clean_id(&v).is_some())
                        && unesc(label).is_some_and(|v| clean_label(&v, 60).is_some())
                }
                ["recent", app, item] => {
                    unesc(app).is_some_and(|v| clean_id(&v).is_some())
                        && unesc(item).is_some_and(|v| clean_recent(&v).is_some())
                }
                _ => false,
            };
            if valid {
                if let Some(app) = unesc(p[1]) {
                    let _ = lists.entry(&app);
                }
            }
        }
        for line in &lines {
            let p: Vec<&str> = line.split('\t').collect();
            if p.len() == 4 && p[0] == "task" {
                if let (Some(app), Some(id), Some(label)) = (unesc(p[1]), unesc(p[2]), unesc(p[3]))
                {
                    if let Some(list) = lists.entry(&app) {
                        // Persisted duplicates are first-wins
                        // (proof24), unlike live add_task refresh.
                        if !list.tasks.iter().any(|t| t.id == id) {
                            let _ = list.add_task(&id, &label);
                        }
                    }
                }
            }
        }
        for line in lines.iter().rev() {
            let p: Vec<&str> = line.split('\t').collect();
            if p.len() == 3 && p[0] == "recent" {
                if let (Some(app), Some(item)) = (unesc(p[1]), unesc(p[2])) {
                    lists.record_recent(&app, &item);
                }
            }
        }
        lists
    }
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        // Atomic replace, 0600 on Unix (shared surface store).
        crate::shell_surfaces::write_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> JumpLists {
        JumpLists::deserialize(&read_bounded_text(path))
    }
}

pub fn jump_lists_path(data_dir: &Path) -> PathBuf {
    data_dir.join("jump-lists.txt")
}

// ---------------------------------------------------------------- grouping / click decisions

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowRef {
    pub window_id: u64,
    pub app_id: String,
    pub title: String,
    pub focused: bool,
    pub minimized: bool,
    pub urgent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskbarGroup {
    pub app_id: String,
    /// Window ids in MRU order as supplied.
    pub windows: Vec<u64>,
    pub focused_window: Option<u64>,
    pub urgent: bool,
    pub all_minimized: bool,
}

/// Group windows by app, preserving first-seen (MRU) app
/// order. App ids canonicalize exactly like pin ids (trim;
/// empty/control/overlong is no app), so a padded report
/// groups with its pin instead of spawning a second button.
/// Windows with no app id are orphans: each is its own group
/// (empty `app_id`), never merged into one phantom app.
/// Exactly one window can be focused: the first focused,
/// non-minimized report in MRU order wins, later focused
/// claims are ignored, and a focused-but-minimized report
/// does not count (clicking it must restore, not minimize).
/// The focused window never makes its group urgent.
pub fn group_windows(windows: &[WindowRef]) -> Vec<TaskbarGroup> {
    let mut groups: Vec<TaskbarGroup> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    // A window id reported twice (or under two apps) is one
    // window: first report wins, so click-cycling can never
    // target a duplicate of the focused window itself.
    let mut seen: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut focused_claimed = false;
    for w in windows {
        if !seen.insert(w.window_id) {
            continue;
        }
        let app_id = clean_id(&w.app_id);
        let gi = match &app_id {
            Some(id) => match index.get(id) {
                Some(&i) => i,
                None => {
                    index.insert(id.clone(), groups.len());
                    groups.push(TaskbarGroup {
                        app_id: id.clone(),
                        windows: Vec::new(),
                        focused_window: None,
                        urgent: false,
                        all_minimized: true,
                    });
                    groups.len() - 1
                }
            },
            None => {
                groups.push(TaskbarGroup {
                    app_id: String::new(),
                    windows: Vec::new(),
                    focused_window: None,
                    urgent: false,
                    all_minimized: true,
                });
                groups.len() - 1
            }
        };
        let is_focused = w.focused && !w.minimized && !focused_claimed;
        if is_focused {
            focused_claimed = true;
        }
        let group = &mut groups[gi];
        group.windows.push(w.window_id);
        if is_focused {
            group.focused_window = Some(w.window_id);
        }
        group.urgent |= w.urgent && !w.focused;
        group.all_minimized &= w.minimized;
    }
    groups
}

/// What a primary click on a taskbar button should do. The host
/// executes; this module never focuses or launches anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClickAction {
    Launch,
    Focus(u64),
    Minimize(u64),
    /// Cycle to this window (repeated clicks walk the group).
    CycleTo(u64),
    /// Several windows and the user asked for previews (hover /
    /// long-press / right-click thumbnails).
    ShowThumbnails,
    NewInstance,
}

impl TaskbarGroup {
    /// Windows taskbar semantics: not running -> launch; one
    /// window -> focus, or minimize when already focused; many
    /// windows -> focus the most recent, then cycle on repeat
    /// clicks while one of the group stays focused.
    pub fn primary_click(&self) -> ClickAction {
        // Dedupe forged windows; foreign focus focuses the
        // first window instead of cycling (proof24).
        let mut windows: Vec<u64> = Vec::new();
        for w in &self.windows {
            if !windows.contains(w) {
                windows.push(*w);
            }
        }
        match windows.as_slice() {
            [] => ClickAction::Launch,
            [only] => {
                if self.focused_window == Some(*only) {
                    ClickAction::Minimize(*only)
                } else {
                    ClickAction::Focus(*only)
                }
            }
            many => match self.focused_window {
                Some(focused) if many.contains(&focused) => {
                    let pos = many.iter().position(|w| *w == focused).unwrap_or(0);
                    ClickAction::CycleTo(many[(pos + 1) % many.len()])
                }
                _ => ClickAction::Focus(many[0]),
            },
        }
    }
    pub fn middle_click(&self) -> ClickAction {
        ClickAction::NewInstance
    }
    pub fn hover(&self) -> Option<ClickAction> {
        (self.windows.len() > 1).then_some(ClickAction::ShowThumbnails)
    }
}

// ---------------------------------------------------------------- context menu model

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuEntry {
    JumpRecent(String),
    JumpTask(JumpTask),
    Separator,
    NewWindow,
    Pin,
    Unpin,
    CloseWindow(u64),
    CloseAllWindows(usize),
    ClearRecent,
}

impl MenuEntry {
    pub fn label(&self, app_label: &str) -> String {
        match self {
            MenuEntry::JumpRecent(item) => item.clone(),
            MenuEntry::JumpTask(t) => t.label.clone(),
            MenuEntry::Separator => String::new(),
            MenuEntry::NewWindow => format!("New {app_label} window"),
            MenuEntry::Pin => "Pin to taskbar".into(),
            MenuEntry::Unpin => "Unpin from taskbar".into(),
            MenuEntry::CloseWindow(_) => "Close window".into(),
            MenuEntry::CloseAllWindows(n) => format!("Close all {n} windows"),
            MenuEntry::ClearRecent => "Clear recent items".into(),
        }
    }
    pub fn is_separator(&self) -> bool {
        matches!(self, MenuEntry::Separator)
    }
}

/// Right-click menu for a taskbar button, Windows-shaped:
/// jump-list recents/tasks first, then new window, pin toggle,
/// and close entries only when the app is actually running.
pub fn context_menu(
    app_id: &str,
    pins: &PinStore,
    jump: Option<&JumpList>,
    group: Option<&TaskbarGroup>,
) -> Vec<MenuEntry> {
    let mut out = Vec::new();
    if let Some(jump) = jump {
        for r in &jump.recent {
            out.push(MenuEntry::JumpRecent(r.clone()));
        }
        if !jump.recent.is_empty() && !jump.tasks.is_empty() {
            out.push(MenuEntry::Separator);
        }
        for t in &jump.tasks {
            out.push(MenuEntry::JumpTask(t.clone()));
        }
        if !jump.is_empty() {
            out.push(MenuEntry::Separator);
        }
    }
    out.push(MenuEntry::NewWindow);
    out.push(if pins.is_pinned(app_id) {
        MenuEntry::Unpin
    } else {
        MenuEntry::Pin
    });
    if let Some(group) = group {
        match group.windows.as_slice() {
            [] => {}
            [only] => out.push(MenuEntry::CloseWindow(*only)),
            many => out.push(MenuEntry::CloseAllWindows(many.len())),
        }
    }
    if jump.is_some_and(|j| !j.recent.is_empty()) {
        out.push(MenuEntry::ClearRecent);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_reorder_prune_and_persist() {
        let mut pins = PinStore::new();
        pins.pin("files", "Files", None).unwrap();
        pins.pin("browser", "Browser", None).unwrap();
        pins.pin("mail", "Mail", Some(1)).unwrap();
        assert_eq!(
            pins.pins()
                .iter()
                .map(|p| p.app_id.as_str())
                .collect::<Vec<_>>(),
            ["files", "mail", "browser"]
        );
        // Re-pin refreshes label, keeps position.
        assert_eq!(pins.pin("mail", "Crabby Mail", None).unwrap(), 1);
        assert_eq!(pins.pins()[1].label, "Crabby Mail");
        assert!(pins.move_by("browser", -2));
        assert_eq!(pins.pins()[0].app_id, "browser");
        assert!(!pins.move_pin(0, 0));
        assert_eq!(pins.prune(&["browser", "files"]), ["mail"]);
        let back = PinStore::deserialize(&pins.serialize());
        assert_eq!(back, pins);
        assert!(pins.toggle("files", "Files").unwrap() == false);
        assert!(pins.toggle("files", "Files").unwrap());
        assert!(PinStore::new().pin("bad\tid", "x", None).is_err());
        assert!(PinStore::new().pin("ok", "  ", None).is_err());
    }

    #[test]
    fn pin_capacity_and_corrupt_lines() {
        let mut pins = PinStore::new();
        for i in 0..MAX_PINS {
            pins.pin(&format!("app{i}"), "App", None).unwrap();
        }
        assert!(pins.pin("one-more", "App", None).is_err());
        let back =
            PinStore::deserialize("garbage\npin\tfiles\tFiles\npin\t\t\npin\tmail\tMail\textra\n");
        assert_eq!(back.len(), 2);
    }

    #[test]
    fn badges_saturate_and_apply() {
        let mut badges = BadgeStore::new();
        badges.set("mail", 3);
        assert_eq!(badges.add("mail", 200), 203);
        assert_eq!(badges.label("mail"), "99+");
        badges.set("chat", MAX_BADGE + 5);
        assert_eq!(badges.count("chat"), MAX_BADGE);
        assert_eq!(badges.total(), MAX_BADGE);
        let mut items = vec![TaskbarItem::new("mail", "Mail")];
        badges.apply(&mut items);
        assert_eq!(items[0].badge, 203);
        badges.set("mail", 0);
        assert_eq!(badges.count("mail"), 0);
        assert!(badges.clear("chat"));
    }

    #[test]
    fn jump_list_recent_tasks_persist() {
        let mut lists = JumpLists::new();
        lists.record_recent("files", "/home/u/a.txt");
        lists.record_recent("files", "/home/u/b.txt");
        lists.record_recent("files", "/home/u/a.txt"); // dedupe to front
        lists
            .entry("files")
            .unwrap()
            .add_task("new-window", "New window")
            .unwrap();
        let list = lists.get("files").unwrap();
        assert_eq!(list.recent, ["/home/u/a.txt", "/home/u/b.txt"]);
        let back = JumpLists::deserialize(&lists.serialize());
        assert_eq!(back, lists);
        for i in 0..20 {
            lists.record_recent("files", &format!("/tmp/{i}"));
        }
        assert_eq!(lists.get("files").unwrap().recent.len(), MAX_RECENT_PER_APP);
        assert_eq!(lists.prune(&["other"]), 1);
    }

    fn win(id: u64, app: &str, focused: bool) -> WindowRef {
        WindowRef {
            window_id: id,
            app_id: app.into(),
            title: format!("w{id}"),
            focused,
            minimized: false,
            urgent: false,
        }
    }

    #[test]
    fn grouping_and_click_cycle() {
        let groups = group_windows(&[
            win(1, "files", true),
            win(2, "mail", false),
            win(3, "files", false),
        ]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].windows, [1, 3]);
        assert_eq!(groups[0].primary_click(), ClickAction::CycleTo(3));
        assert_eq!(groups[0].hover(), Some(ClickAction::ShowThumbnails));
        assert_eq!(groups[1].primary_click(), ClickAction::Focus(2));
        let single_focused = group_windows(&[win(9, "mail", true)]);
        assert_eq!(single_focused[0].primary_click(), ClickAction::Minimize(9));
        let empty = TaskbarGroup {
            app_id: "x".into(),
            windows: vec![],
            focused_window: None,
            urgent: false,
            all_minimized: true,
        };
        assert_eq!(empty.primary_click(), ClickAction::Launch);
        assert_eq!(empty.middle_click(), ClickAction::NewInstance);
    }

    #[test]
    fn context_menu_and_super_number() {
        let mut pins = PinStore::new();
        pins.pin("files", "Files", None).unwrap();
        let mut jump = JumpList::default();
        jump.record_recent("/home/u/a.txt");
        jump.add_task("new", "New window").unwrap();
        let group = group_windows(&[win(1, "files", true), win(2, "files", false)])
            .into_iter()
            .next()
            .unwrap();
        let menu = context_menu("files", &pins, Some(&jump), Some(&group));
        assert!(matches!(menu[0], MenuEntry::JumpRecent(_)));
        assert!(menu.contains(&MenuEntry::Unpin));
        assert!(menu.contains(&MenuEntry::CloseAllWindows(2)));
        assert!(menu.contains(&MenuEntry::ClearRecent));
        let not_running = context_menu("mail", &pins, None, None);
        assert_eq!(not_running, [MenuEntry::NewWindow, MenuEntry::Pin]);

        let items = pins.taskbar_items(&BadgeStore::new());
        assert_eq!(
            PinStore::super_number_target(&items, 1).unwrap().id,
            "files"
        );
        assert!(PinStore::super_number_target(&items, 0).is_none());
        assert!(PinStore::super_number_target(&items, 10).is_none());
    }

    #[test]
    fn canonical_ids_and_store_caps() {
        let mut pins = PinStore::new();
        assert_eq!(pins.toggle(" app ", "App"), Ok(true));
        assert!(pins.is_pinned("app"));
        assert!(pins.is_pinned(" app "));
        assert_eq!(pins.position(" app"), Some(0));
        // Toggle with the untrimmed spelling unpins instead of
        // re-pinning forever.
        assert_eq!(pins.toggle("app ", "App"), Ok(false));
        assert!(pins.is_empty());

        let mut badges = BadgeStore::new();
        for i in 0..(MAX_BADGE_APPS + 50) {
            badges.set(&format!("app{i}"), 3);
        }
        assert_eq!(badges.apps_with_badges().len(), MAX_BADGE_APPS);
        badges.set(" app0 ", 7);
        assert_eq!(badges.count("app0"), 7);
        assert!(badges.clear(" app0"));
        assert_eq!(badges.count("app0"), 0);

        let mut text = String::new();
        for i in 0..(MAX_JUMP_LIST_APPS + 50) {
            text.push_str(&format!("recent\tapp{i}\tfile{i}.txt\n"));
        }
        let lists = JumpLists::deserialize(&text);
        assert_eq!(lists.len(), MAX_JUMP_LIST_APPS);
        assert!(lists.get(" app0 ").is_some());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_badge_add_at_capacity_reports_actual() {
        let mut b = BadgeStore::new();
        for i in 0..MAX_BADGE_APPS {
            b.set(&format!("app{i}"), 1);
        }
        assert_eq!(b.add("new-app", 5), 0, "dropped badge claimed success");
        assert_eq!(b.count("new-app"), 0);
        assert_eq!(b.add("bad\tid", 5), 0);
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[test]
    fn proof7_remove_recent_canonicalizes_like_record() {
        let mut l = JumpList::default();
        l.record_recent("  /home/u/doc.txt  ");
        assert_eq!(l.recent.len(), 1);
        assert!(
            l.remove_recent("  /home/u/doc.txt  "),
            "trimmed record, untrimmed remove missed"
        );
        assert!(l.recent.is_empty());
    }
    #[test]
    fn proof7_deserialize_junk_prefix_does_not_hide_pins() {
        let mut text = String::new();
        for _ in 0..(MAX_PINS * 2 + 100) {
            text.push_str("junk\n");
        }
        text.push_str("pin\treal.app\tReal\n");
        let store = PinStore::deserialize(&text);
        assert!(store.is_pinned("real.app"));
    }
    #[test]
    fn proof7_group_windows_dedupes_window_ids() {
        let w = |id: u64, app: &str, focused: bool| WindowRef {
            window_id: id,
            app_id: app.into(),
            title: String::new(),
            focused,
            minimized: false,
            urgent: false,
        };
        // Same window reported twice (and under two apps): it must
        // appear once, in its first group; click cycling must not
        // target the duplicate of the focused window itself.
        let groups = group_windows(&[
            w(1, "a", true),
            w(1, "a", true),
            w(2, "a", false),
            w(2, "b", false),
        ]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].windows, vec![1, 2]);
        assert_eq!(groups[0].primary_click(), ClickAction::CycleTo(2));
    }
    #[test]
    fn proof7_load_from_oversized_file_is_bounded() {
        let dir = std::env::temp_dir().join(format!("crabby-proof7-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pins.txt");
        // Valid pin, then >1MiB of junk: bounded load refuses whole
        // (empty store) instead of slurping unbounded.
        let mut text = String::from("pin\treal.app\tReal\n");
        text.push_str(&"x".repeat(2 * 1024 * 1024));
        std::fs::write(&path, &text).unwrap();
        let store = PinStore::load_from(&path);
        assert!(store.is_empty(), "oversized pins file was slurped");
        let lists = JumpLists::load_from(&path);
        assert!(lists.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lane5_grouping_canonical_orphan_single_focus() {
        let w = |id: u64, app: &str, focused: bool, minimized: bool| WindowRef {
            window_id: id,
            app_id: app.into(),
            title: String::new(),
            focused,
            minimized,
            urgent: focused,
        };
        let groups = group_windows(&[
            w(1, " files ", true, false),
            w(2, "files", true, false),
            w(3, "", false, false),
            w(4, "  ", false, false),
            w(5, "mail", true, true),
        ]);
        assert_eq!(groups.len(), 4, "padded folds, orphans separate");
        assert_eq!(groups[0].app_id, "files");
        assert_eq!(groups[0].windows, vec![1, 2]);
        assert_eq!(groups[0].focused_window, Some(1), "first focused wins");
        assert!(!groups[0].urgent, "focused window is not urgent");
        assert_eq!(groups[0].primary_click(), ClickAction::CycleTo(2));
        // Focused-but-minimized single window: click restores.
        assert_eq!(groups[3].focused_window, None);
        assert_eq!(groups[3].primary_click(), ClickAction::Focus(5));
    }

    #[test]
    fn lane5_pin_persistence_hostile_corpus() {
        // Duplicate prefix cannot hide later pins; foreign
        // escapes drop their line, extra fields are ignored
        // for forward compatibility; first
        // occurrence fixes order.
        let mut text = String::new();
        for _ in 0..400 {
            text.push_str("pin\tdup.app\tDup\n");
        }
        text.push_str("pin\tbad%41app\tBad\n");
        text.push_str("pin\textra.app\tExtra\tfield\n");
        text.push_str("pin\treal.app\tReal%09Tab\n");
        text.push_str("pin\tdup.app\tDup Renamed\n");
        let store = PinStore::deserialize(&text);
        let ids: Vec<&str> = store.pins().iter().map(|p| p.app_id.as_str()).collect();
        assert_eq!(ids, vec!["dup.app", "extra.app", "real.app"]);
        assert_eq!(store.pins()[2].label, "Real\tTab");
        // Round-trip order survives; prune canonicalizes.
        let back = PinStore::deserialize(&store.serialize());
        assert_eq!(back.pins(), store.pins());
        let mut pruned = store.clone();
        assert!(pruned
            .prune(&[" dup.app ", "extra.app", "real.app"])
            .is_empty());
        assert_eq!(pruned.len(), 3);
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_pin_load_fifo_refuses_promptly() {
        let dir = std::env::temp_dir().join(format!("crabby-proof20-pins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("taskbar-pins.txt");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc_mkfifo(c.as_ptr()) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(PinStore::load_from(&fifo).is_empty());
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Ok(true), "FIFO pin store hung or loaded junk");
    }
    unsafe fn libc_mkfifo(path: *const std::os::raw::c_char) -> i32 {
        unsafe extern "C" {
            fn mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
        }
        unsafe { mkfifo(path, 0o644) }
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_pin_label_bidi_refused_and_duplicate_first_wins() {
        let mut store = PinStore::new();
        assert!(store.pin("app", "Files\u{202e}", None).is_err());
        let loaded =
            PinStore::deserialize("# Crabby taskbar pins v1\npin\tapp\tFiles\npin\tapp\tEvil\n");
        assert_eq!(loaded.pins()[0].label, "Files");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_jump_deserialize_first_wins_cap_and_click_dedupes() {
        let lists =
            JumpLists::deserialize("task\tfiles\tnew\tNew window\ntask\tfiles\tnew\tEvil\n");
        assert_eq!(
            lists.get("files").unwrap().tasks[0].label,
            "New window",
            "duplicate task last-wins"
        );
        // Junk apps with invalid labels must not claim cap slots.
        let mut text = String::new();
        for i in 0..MAX_JUMP_LIST_APPS {
            text.push_str(&format!("task\tjunk{i}\tt\t\u{202e}\n"));
        }
        text.push_str("task\tfiles\tnew\tNew window\n");
        let lists = JumpLists::deserialize(&text);
        assert!(
            lists.get("files").is_some(),
            "junk apps crowded out real app"
        );
        // Forged group: duplicate windows / focused not in group.
        let g = TaskbarGroup {
            app_id: "files".into(),
            windows: vec![1, 1],
            focused_window: Some(1),
            urgent: false,
            all_minimized: false,
        };
        assert_eq!(
            g.primary_click(),
            ClickAction::Minimize(1),
            "cycle to itself"
        );
        let g = TaskbarGroup {
            windows: vec![1, 2],
            focused_window: Some(99),
            ..g
        };
        assert_eq!(
            g.primary_click(),
            ClickAction::Focus(1),
            "foreign focus cycled to second"
        );
    }
}
