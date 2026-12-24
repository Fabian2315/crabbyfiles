//! Start menu Leap-5 depth: pinned grid with folders, all-apps
//! alphabetical grouping + letter jump, recommended recents with
//! frecency decay and dismiss/block, layout modes, and Start
//! search ranking.
//!
//! `main.rs` renders a two-pane Start menu and `suite` lists the
//! apps; what was missing is the model around it: where pins and
//! folders live between restarts, how a folder is formed/dissolved,
//! which recents earn a Recommended slot, and how a typed query
//! ranks apps. Pure std, no process execution: app ids and recent
//! item ids are opaque strings the host resolves, so a crafted
//! store file cannot turn a click into code execution.
//! Persistence is a bounded, escaped line format; corrupt lines
//! are skipped, never fatal.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const MAX_START_PINS: usize = 96;
pub const MAX_FOLDERS: usize = 32;
pub const MAX_FOLDER_APPS: usize = 24;
pub const MAX_RECENTS: usize = 128;
pub const MAX_BLOCKED: usize = 256;
pub const MAX_DISMISSED: usize = 256;
pub const GRID_COLUMNS: usize = 6;
/// Frecency half-life: an open counts half as much every week.
pub const RECENT_HALF_LIFE_SECS: f64 = 7.0 * 24.0 * 3600.0;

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
    s.replace('%', "%25")
        .replace(',', "%2C")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(s: &str) -> String {
    s.replace("%2C", ",")
        .replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

// ---------------------------------------------------------------- layout

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartLayout {
    MorePins,
    Balanced,
    MoreRecommendations,
}

impl StartLayout {
    pub fn as_str(self) -> &'static str {
        match self {
            StartLayout::MorePins => "more-pins",
            StartLayout::Balanced => "balanced",
            StartLayout::MoreRecommendations => "more-recommendations",
        }
    }
    pub fn parse(s: &str) -> Option<StartLayout> {
        match s.trim() {
            "more-pins" => Some(StartLayout::MorePins),
            "balanced" => Some(StartLayout::Balanced),
            "more-recommendations" => Some(StartLayout::MoreRecommendations),
            _ => None,
        }
    }
    /// (pinned rows, recommended rows) shown without scrolling.
    pub fn rows(self) -> (usize, usize) {
        match self {
            StartLayout::MorePins => (4, 1),
            StartLayout::Balanced => (3, 2),
            StartLayout::MoreRecommendations => (2, 3),
        }
    }
    pub fn visible_pins(self) -> usize {
        self.rows().0 * GRID_COLUMNS
    }
    pub fn visible_recommended(self) -> usize {
        // Recommended is a two-column list, not the pin grid.
        self.rows().1 * 2
    }
}

// ---------------------------------------------------------------- pins + folders

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartPin {
    pub app_id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinFolder {
    pub id: String,
    pub name: String,
    pub app_ids: Vec<String>,
}

/// One cell of the pinned grid, in display order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GridCell {
    App(StartPin),
    Folder(PinFolder),
}

/// Ordered pinned apps, some grouped into folders. An app is in at
/// most one place: top-level or one folder, never both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartPins {
    order: Vec<String>, // app_id or "folder:<id>", display order
    pins: Vec<StartPin>,
    folders: Vec<PinFolder>,
    next_folder: u32,
    pub layout: StartLayout,
}

impl Default for StartPins {
    fn default() -> Self {
        StartPins {
            order: Vec::new(),
            pins: Vec::new(),
            folders: Vec::new(),
            next_folder: 1,
            layout: StartLayout::Balanced,
        }
    }
}

impl StartPins {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn pins(&self) -> &[StartPin] {
        &self.pins
    }
    pub fn folders(&self) -> &[PinFolder] {
        &self.folders
    }
    pub fn is_pinned(&self, app_id: &str) -> bool {
        // Canonicalize like pin() does (trim), or a padded id
        // pins as "files" but never reads back as pinned.
        clean_id(app_id).is_some_and(|id| self.pins.iter().any(|p| p.app_id == id))
    }
    fn folder_of(&self, app_id: &str) -> Option<usize> {
        self.folders
            .iter()
            .position(|f| f.app_ids.iter().any(|a| a == app_id))
    }

    pub fn pin(&mut self, app_id: &str, label: &str) -> Result<(), String> {
        let app_id = clean_id(app_id).ok_or("invalid app id")?;
        // `folder:<id>` is the order namespace for folders; an
        // app id with that prefix would collide with a folder
        // cell and become unreachable / unpin both meanings.
        if app_id.starts_with("folder:") {
            return Err("app id uses the reserved folder: prefix".into());
        }
        let label = clean_label(label, 64).ok_or("invalid label")?;
        if self.is_pinned(&app_id) {
            return Err(format!("'{app_id}' is already pinned"));
        }
        if self.pins.len() >= MAX_START_PINS {
            return Err("pinned grid is full".into());
        }
        self.order.push(app_id.clone());
        self.pins.push(StartPin { app_id, label });
        Ok(())
    }

    pub fn unpin(&mut self, app_id: &str) -> Result<(), String> {
        let app_id = clean_id(app_id).ok_or("invalid app id")?;
        let pos = self
            .pins
            .iter()
            .position(|p| p.app_id == app_id)
            .ok_or_else(|| format!("'{app_id}' is not pinned"))?;
        self.pins.remove(pos);
        self.order.retain(|o| o != &app_id);
        if let Some(fi) = self.folder_of(&app_id) {
            self.folders[fi].app_ids.retain(|a| a != &app_id);
            self.dissolve_if_small(fi);
        }
        Ok(())
    }

    /// A folder with fewer than two apps dissolves: a lone app
    /// returns to the top level at the folder's grid position.
    fn dissolve_if_small(&mut self, fi: usize) {
        if self.folders[fi].app_ids.len() >= 2 {
            return;
        }
        let folder = self.folders.remove(fi);
        let key = format!("folder:{}", folder.id);
        if let Some(pos) = self.order.iter().position(|o| *o == key) {
            self.order.remove(pos);
            for (i, app) in folder.app_ids.iter().enumerate() {
                self.order.insert(pos + i, app.clone());
            }
        }
    }

    /// Drag one pinned app onto another: forms a folder at the
    /// target's grid position (or joins the target's folder).
    pub fn group(&mut self, dragged: &str, target: &str) -> Result<String, String> {
        // Canonicalise like pin/is_pinned (proof16): a
        // padded id must not end up both top-level and in
        // a folder under its raw spelling.
        let dragged_owned = clean_id(dragged).ok_or("invalid app id")?;
        let target_owned = clean_id(target).ok_or("invalid app id")?;
        let (dragged, target) = (dragged_owned.as_str(), target_owned.as_str());
        if dragged == target {
            return Err("cannot group an app with itself".into());
        }
        if !self.is_pinned(dragged) || !self.is_pinned(target) {
            return Err("both apps must be pinned".into());
        }
        if let Some(fi) = self.folder_of(target) {
            let id = self.folders[fi].id.clone();
            self.add_to_folder(dragged, &id)?;
            return Ok(id);
        }
        if self.folder_of(dragged).is_some() {
            return Err("dragged app is already in a folder".into());
        }
        if self.folders.len() >= MAX_FOLDERS {
            return Err("too many folders".into());
        }
        // Never reuse an existing folder id: a persisted
        // f4294967295 saturates next_folder at u32::MAX, and
        // blindly formatting it would duplicate that folder.
        // Scan forward for a free id; at the ceiling with the
        // ceiling taken, refuse honestly.
        let id = {
            // Bounded scan (at most folders+1 candidates,
            // wrapping past u32::MAX back to 1): a free id
            // always exists because folders are capped.
            let mut candidate = self.next_folder.max(1);
            let mut found = None;
            for _ in 0..=self.folders.len() {
                let id = format!("f{candidate}");
                if !self.folders.iter().any(|f| f.id == id) {
                    found = Some(id);
                    break;
                }
                candidate = candidate.checked_add(1).unwrap_or(1);
            }
            let id = found.ok_or("folder id space exhausted")?;
            self.next_folder = candidate.saturating_add(1);
            id
        };
        let pos = self
            .order
            .iter()
            .position(|o| o == target)
            .ok_or("target not on grid")?;
        self.order.retain(|o| o != dragged && o != target);
        let pos = pos.min(self.order.len());
        self.order.insert(pos, format!("folder:{id}"));
        self.folders.push(PinFolder {
            id: id.clone(),
            name: "Folder".into(),
            app_ids: vec![target.to_string(), dragged.to_string()],
        });
        Ok(id)
    }

    pub fn add_to_folder(&mut self, app_id: &str, folder_id: &str) -> Result<(), String> {
        let app_id_owned = clean_id(app_id).ok_or("invalid app id")?;
        let app_id = app_id_owned.as_str();
        if !self.is_pinned(app_id) {
            return Err("app is not pinned".into());
        }
        if self.folder_of(app_id).is_some() {
            return Err("app is already in a folder".into());
        }
        let fi = self
            .folders
            .iter()
            .position(|f| f.id == folder_id)
            .ok_or("no such folder")?;
        if self.folders[fi].app_ids.len() >= MAX_FOLDER_APPS {
            return Err("folder is full".into());
        }
        self.order.retain(|o| o != app_id);
        self.folders[fi].app_ids.push(app_id.to_string());
        Ok(())
    }

    /// Remove an app from its folder back to the top level, right
    /// after the folder cell. Dissolves the folder if it shrinks
    /// below two apps.
    pub fn remove_from_folder(&mut self, app_id: &str) -> Result<(), String> {
        let app_id_owned = clean_id(app_id).ok_or("invalid app id")?;
        let app_id = app_id_owned.as_str();
        let fi = self.folder_of(app_id).ok_or("app is not in a folder")?;
        self.folders[fi].app_ids.retain(|a| a != app_id);
        let key = format!("folder:{}", self.folders[fi].id);
        let pos = self
            .order
            .iter()
            .position(|o| *o == key)
            .map(|p| p + 1)
            .unwrap_or(self.order.len());
        self.order
            .insert(pos.min(self.order.len()), app_id.to_string());
        self.dissolve_if_small(fi);
        Ok(())
    }

    pub fn rename_folder(&mut self, folder_id: &str, name: &str) -> Result<(), String> {
        let name = clean_label(name, 48).ok_or("invalid folder name")?;
        let f = self
            .folders
            .iter_mut()
            .find(|f| f.id == folder_id)
            .ok_or("no such folder")?;
        f.name = name;
        Ok(())
    }

    /// Ungroup: every app returns to the grid at the folder's spot.
    pub fn ungroup(&mut self, folder_id: &str) -> Result<(), String> {
        let fi = self
            .folders
            .iter()
            .position(|f| f.id == folder_id)
            .ok_or("no such folder")?;
        let folder = self.folders.remove(fi);
        let key = format!("folder:{}", folder.id);
        if let Some(pos) = self.order.iter().position(|o| *o == key) {
            self.order.remove(pos);
            for (i, app) in folder.app_ids.iter().enumerate() {
                self.order.insert(pos + i, app.clone());
            }
        }
        Ok(())
    }

    /// Move a top-level grid cell (app or folder) to a new index.
    pub fn move_cell(&mut self, from: usize, to: usize) -> Result<(), String> {
        if from >= self.order.len() || to >= self.order.len() {
            return Err("grid index out of range".into());
        }
        let cell = self.order.remove(from);
        self.order.insert(to, cell);
        Ok(())
    }

    pub fn grid(&self) -> Vec<GridCell> {
        self.order
            .iter()
            .filter_map(|o| {
                if let Some(fid) = o.strip_prefix("folder:") {
                    self.folders
                        .iter()
                        .find(|f| f.id == fid)
                        .cloned()
                        .map(GridCell::Folder)
                } else {
                    self.pins
                        .iter()
                        .find(|p| p.app_id == *o)
                        .cloned()
                        .map(GridCell::App)
                }
            })
            .collect()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("crabby-start-pins\t1\n");
        out.push_str(&format!("layout\t{}\n", self.layout.as_str()));
        for p in &self.pins {
            out.push_str(&format!("pin\t{}\t{}\n", esc(&p.app_id), esc(&p.label)));
        }
        for f in &self.folders {
            out.push_str(&format!(
                "folder\t{}\t{}\t{}\n",
                esc(&f.id),
                esc(&f.name),
                f.app_ids
                    .iter()
                    .map(|a| esc(a))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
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

    pub fn from_text(text: &str) -> StartPins {
        let mut s = StartPins::new();
        let mut order: Vec<String> = Vec::new();
        // Header required (proof25): headerless or
        // version-mismatched text is not a pins file.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-start-pins\t1") {
            return s;
        }
        // Singleton lines first-valid-win (proof21/25):
        // appended duplicates must not flip the store, and
        // a malformed first line must not block a valid one.
        let (mut seen_layout, mut seen_order) = (false, false);
        for line in lines.take(4096) {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["layout", v] => {
                    if !seen_layout {
                        if let Some(l) = StartLayout::parse(v) {
                            seen_layout = true;
                            s.layout = l;
                        }
                    }
                }
                ["pin", id, label] => {
                    let _ = s.pin(&unesc(id), &unesc(label));
                }
                ["folder", id, name, apps] => {
                    if s.folders.len() < MAX_FOLDERS {
                        if let (Some(id), Some(name)) =
                            (clean_id(&unesc(id)), clean_label(&unesc(name), 48))
                        {
                            // Dedup within the folder line too
                            // (proof21): "a,a,b" kept a twice and
                            // ungroup duplicated its grid cell.
                            let mut seen_apps: Vec<String> = Vec::new();
                            let app_ids: Vec<String> = apps
                                .split(',')
                                .filter_map(|a| clean_id(&unesc(a)))
                                .filter(|a| s.is_pinned(a) && s.folder_of(a).is_none())
                                .filter(|a| {
                                    let first = !seen_apps.contains(a);
                                    if first {
                                        seen_apps.push(a.clone());
                                    }
                                    first
                                })
                                .take(MAX_FOLDER_APPS)
                                .collect();
                            if app_ids.len() >= 2 && !s.folders.iter().any(|f| f.id == id) {
                                if let Some(n) =
                                    id.strip_prefix('f').and_then(|n| n.parse::<u32>().ok())
                                {
                                    s.next_folder = s.next_folder.max(n.saturating_add(1));
                                }
                                s.folders.push(PinFolder { id, name, app_ids });
                            }
                        }
                    }
                }
                ["order", v] if !v.is_empty() => {
                    if !seen_order {
                        seen_order = true;
                        order = v.split(',').map(unesc).collect();
                    }
                }
                _ => {}
            }
        }
        // Rebuild a consistent grid: keep stored order entries that
        // still resolve, then append anything missing. Folder
        // members never appear top-level.
        let in_folder: BTreeSet<&str> = s
            .folders
            .iter()
            .flat_map(|f| f.app_ids.iter().map(|a| a.as_str()))
            .collect();
        let mut seen = BTreeSet::new();
        let mut rebuilt = Vec::new();
        for o in order {
            let resolves = if let Some(fid) = o.strip_prefix("folder:") {
                s.folders.iter().any(|f| f.id == fid)
            } else {
                s.is_pinned(&o) && !in_folder.contains(o.as_str())
            };
            if resolves && seen.insert(o.clone()) {
                rebuilt.push(o);
            }
        }
        for f in &s.folders {
            let key = format!("folder:{}", f.id);
            if seen.insert(key.clone()) {
                rebuilt.push(key);
            }
        }
        for p in &s.pins {
            if !in_folder.contains(p.app_id.as_str()) && seen.insert(p.app_id.clone()) {
                rebuilt.push(p.app_id.clone());
            }
        }
        s.order = rebuilt;
        s
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_text())
    }
    pub fn load_from(path: &Path) -> StartPins {
        StartPins::from_text(&crate::core::read_text_bounded(path, 256 * 1024))
    }
}

pub fn start_pins_path(data_dir: &Path) -> PathBuf {
    data_dir.join("start-pins.txt")
}

// ---------------------------------------------------------------- all apps

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllApp {
    pub app_id: String,
    pub label: String,
}

fn group_letter(label: &str) -> char {
    match label.trim().chars().next() {
        Some(c) if c.is_ascii_alphabetic() => c.to_ascii_uppercase(),
        Some(c) if c.is_alphabetic() => c.to_uppercase().next().unwrap_or('#'),
        _ => '#',
    }
}

/// Alphabetical groups for the All apps list; '#' (numbers,
/// symbols) sorts first, matching Windows Start.
pub fn group_all_apps(mut apps: Vec<AllApp>) -> Vec<(char, Vec<AllApp>)> {
    // Canonical id/label stored, dedupe by canonical id
    // across the whole list (proof25): sort-by-label made
    // same-id entries non-adjacent, so dedup_by kept twins.
    apps.retain_mut(
        |a| match (clean_id(&a.app_id), clean_label(&a.label, 128)) {
            (Some(id), Some(label)) => {
                a.app_id = id;
                a.label = label;
                true
            }
            _ => false,
        },
    );
    apps.sort_by(|a, b| {
        a.label
            .to_lowercase()
            .cmp(&b.label.to_lowercase())
            .then(a.app_id.cmp(&b.app_id))
    });
    let mut seen_ids: Vec<String> = Vec::new();
    apps.retain(|a| {
        let first = !seen_ids.contains(&a.app_id);
        if first {
            seen_ids.push(a.app_id.clone());
        }
        first
    });
    let mut groups: Vec<(char, Vec<AllApp>)> = Vec::new();
    for app in apps {
        let letter = group_letter(&app.label);
        match groups.last_mut() {
            Some((l, v)) if *l == letter => v.push(app),
            _ => groups.push((letter, vec![app])),
        }
    }
    groups.sort_by_key(|(l, _)| if *l == '#' { 0u32 } else { *l as u32 });
    groups
}

/// Letters with at least one app, for the jump-index overlay;
/// letters absent here render disabled.
pub fn jump_letters(groups: &[(char, Vec<AllApp>)]) -> BTreeSet<char> {
    groups.iter().map(|(l, _)| *l).collect()
}

// ---------------------------------------------------------------- recommended

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecentKind {
    App,
    Document,
    Folder,
}
impl RecentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RecentKind::App => "app",
            RecentKind::Document => "document",
            RecentKind::Folder => "folder",
        }
    }
    pub fn parse(s: &str) -> Option<RecentKind> {
        match s {
            "app" => Some(RecentKind::App),
            "document" => Some(RecentKind::Document),
            "folder" => Some(RecentKind::Folder),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecentItem {
    pub id: String,
    pub label: String,
    pub kind: RecentKind,
    pub last_opened_unix: i64,
    pub opens: u32,
}

impl RecentItem {
    /// Frecency: opens decayed by age. Future timestamps (clock
    /// skew) clamp to age zero rather than inflating the score.
    pub fn score(&self, now_unix: i64) -> f64 {
        // Saturating: a corrupt i64::MIN timestamp overflowed
        // the subtraction (panic in debug, wrap in release).
        let age = now_unix.saturating_sub(self.last_opened_unix).max(0) as f64;
        (self.opens.max(1) as f64) * 0.5f64.powf(age / RECENT_HALF_LIFE_SECS)
    }
}

/// Recommended-section store. Dismissed items stay out until
/// opened again; blocked items never return until unblocked.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Recommended {
    items: Vec<RecentItem>,
    dismissed: BTreeSet<String>,
    blocked: BTreeSet<String>,
    pub show_recent_apps: bool,
    pub show_recent_documents: bool,
}

impl Recommended {
    pub fn new() -> Self {
        Recommended {
            show_recent_apps: true,
            show_recent_documents: true,
            ..Default::default()
        }
    }
    pub fn record_open(&mut self, id: &str, label: &str, kind: RecentKind, now_unix: i64) {
        let (Some(id), Some(label)) = (clean_id(id), clean_label(label, 128)) else {
            return;
        };
        self.dismissed.remove(&id);
        if let Some(it) = self.items.iter_mut().find(|i| i.id == id) {
            it.label = label;
            it.kind = kind;
            it.last_opened_unix = now_unix;
            it.opens = it.opens.saturating_add(1).min(100_000);
        } else {
            self.items.push(RecentItem {
                id,
                label,
                kind,
                last_opened_unix: now_unix,
                opens: 1,
            });
        }
        if self.items.len() > MAX_RECENTS {
            self.items.sort_by_key(|i| i.last_opened_unix);
            let excess = self.items.len() - MAX_RECENTS;
            self.items.drain(..excess);
        }
    }
    pub fn dismiss(&mut self, id: &str) {
        // Store the canonical id record_open uses, and cap
        // the set like blocked: unbounded dismissals grew
        // memory and the serialized store without limit.
        if let Some(id) = clean_id(id) {
            if self.dismissed.contains(&id) || self.dismissed.len() < MAX_DISMISSED {
                self.dismissed.insert(id);
            }
        }
    }
    pub fn dismissed_len(&self) -> usize {
        self.dismissed.len()
    }
    pub fn block(&mut self, id: &str) {
        if let Some(id) = clean_id(id) {
            if self.blocked.contains(&id) || self.blocked.len() < MAX_BLOCKED {
                self.blocked.insert(id);
            }
        }
    }
    pub fn unblock(&mut self, id: &str) {
        if let Some(id) = clean_id(id) {
            self.blocked.remove(&id);
        }
    }
    pub fn is_blocked(&self, id: &str) -> bool {
        clean_id(id).is_some_and(|id| self.blocked.contains(&id))
    }
    /// Top items for the Recommended section, best frecency first.
    /// `exclude` drops already-pinned apps so Start never shows the
    /// same app twice.
    pub fn top(&self, now_unix: i64, limit: usize, exclude: &BTreeSet<String>) -> Vec<RecentItem> {
        let mut v: Vec<RecentItem> = self
            .items
            .iter()
            .filter(|i| {
                !self.dismissed.contains(&i.id)
                    && !self.blocked.contains(&i.id)
                    && !exclude.contains(&i.id)
                    && match i.kind {
                        RecentKind::App => self.show_recent_apps,
                        RecentKind::Document | RecentKind::Folder => self.show_recent_documents,
                    }
            })
            .cloned()
            .collect();
        v.sort_by(|a, b| {
            b.score(now_unix)
                .partial_cmp(&a.score(now_unix))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(b.last_opened_unix.cmp(&a.last_opened_unix))
                .then(a.id.cmp(&b.id))
        });
        v.truncate(limit);
        v
    }
    pub fn to_text(&self) -> String {
        let mut out = String::from("crabby-start-recommended\t1\n");
        out.push_str(&format!(
            "show\t{}\t{}\n",
            self.show_recent_apps as u8, self.show_recent_documents as u8
        ));
        for i in &self.items {
            out.push_str(&format!(
                "item\t{}\t{}\t{}\t{}\t{}\n",
                esc(&i.id),
                esc(&i.label),
                i.kind.as_str(),
                i.last_opened_unix,
                i.opens
            ));
        }
        for d in &self.dismissed {
            out.push_str(&format!("dismissed\t{}\n", esc(d)));
        }
        for b in &self.blocked {
            out.push_str(&format!("blocked\t{}\n", esc(b)));
        }
        out
    }
    pub fn from_text(text: &str) -> Recommended {
        let mut r = Recommended::new();
        // Header required (proof25), as for pins.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-start-recommended\t1") {
            return r;
        }
        let mut seen_show = false;
        for line in lines.take(8192) {
            let p: Vec<&str> = line.split('\t').collect();
            match p.as_slice() {
                ["show", a, d] => {
                    // First valid wins (proof21/25): an
                    // appended show line must not re-enable
                    // recents, garbage must not block valid.
                    if !seen_show {
                        let flag = |v: &str| match v {
                            "1" => Some(true),
                            "0" => Some(false),
                            _ => None,
                        };
                        if let (Some(apps), Some(docs)) = (flag(a), flag(d)) {
                            seen_show = true;
                            r.show_recent_apps = apps;
                            r.show_recent_documents = docs;
                        }
                    }
                }
                ["item", id, label, kind, last, opens] => {
                    if let (Some(id), Some(label), Some(kind), Ok(last), Ok(opens)) = (
                        clean_id(&unesc(id)),
                        clean_label(&unesc(label), 128),
                        RecentKind::parse(kind),
                        last.parse::<i64>(),
                        opens.parse::<u32>(),
                    ) {
                        if r.items.len() < MAX_RECENTS && !r.items.iter().any(|i| i.id == id) {
                            r.items.push(RecentItem {
                                id,
                                label,
                                kind,
                                last_opened_unix: last,
                                opens: opens.clamp(1, 100_000),
                            });
                        }
                    }
                }
                ["dismissed", id] => r.dismiss(&unesc(id)),
                ["blocked", id] => r.block(&unesc(id)),
                _ => {}
            }
        }
        r
    }
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_text())
    }
    pub fn load_from(path: &Path) -> Recommended {
        Recommended::from_text(&crate::core::read_text_bounded(path, 256 * 1024))
    }
}

pub fn recommended_path(data_dir: &Path) -> PathBuf {
    data_dir.join("start-recommended.txt")
}

// ---------------------------------------------------------------- search ranking

fn is_subsequence(needle: &str, hay: &str) -> bool {
    let mut it = hay.chars();
    needle.chars().all(|n| it.by_ref().any(|h| h == n))
}

/// Rank apps for a Start search query. Exact > prefix > word
/// prefix > substring > subsequence; ties break alphabetically.
/// Empty query returns nothing (Start shows pins, not a list).
pub fn rank_start_search(query: &str, apps: &[AllApp], limit: usize) -> Vec<AllApp> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<(u8, AllApp)> = apps
        .iter()
        .filter_map(|a| {
            let label = a.label.to_lowercase();
            let tier = if label == q {
                0
            } else if label.starts_with(&q) {
                1
            } else if label.split_whitespace().any(|w| w.starts_with(&q)) {
                2
            } else if label.contains(&q) {
                3
            } else if is_subsequence(&q, &label) {
                4
            } else {
                return None;
            };
            Some((tier, a.clone()))
        })
        .collect();
    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.label.to_lowercase().cmp(&b.1.label.to_lowercase()))
            .then(a.1.app_id.cmp(&b.1.app_id))
    });
    scored.truncate(limit);
    scored.into_iter().map(|(_, a)| a).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pins3() -> StartPins {
        let mut s = StartPins::new();
        s.pin("files", "Files").unwrap();
        s.pin("mail", "Mail").unwrap();
        s.pin("calc", "Calculator").unwrap();
        s
    }

    #[test]
    fn layout_rows_and_visibility() {
        assert_eq!(StartLayout::Balanced.rows(), (3, 2));
        assert_eq!(StartLayout::MorePins.visible_pins(), 24);
        assert_eq!(StartLayout::MoreRecommendations.visible_recommended(), 6);
        assert_eq!(StartLayout::parse("more-pins"), Some(StartLayout::MorePins));
        assert_eq!(StartLayout::parse("huge"), None);
    }

    #[test]
    fn pin_validation_and_duplicates() {
        let mut s = pins3();
        assert!(s.pin("files", "Again").is_err());
        assert!(s.pin("", "X").is_err());
        assert!(s.pin("bad\tid", "X").is_err());
        assert!(s.pin("ok", "  ").is_err());
        assert_eq!(s.grid().len(), 3);
    }

    #[test]
    fn group_rename_ungroup_roundtrip() {
        let mut s = pins3();
        let fid = s.group("calc", "mail").unwrap();
        assert_eq!(s.grid().len(), 2);
        match &s.grid()[1] {
            GridCell::Folder(f) => assert_eq!(f.app_ids, vec!["mail", "calc"]),
            other => panic!("expected folder, got {other:?}"),
        }
        s.rename_folder(&fid, "Tools").unwrap();
        assert_eq!(s.folders()[0].name, "Tools");
        assert!(s.group("files", "files").is_err());
        s.ungroup(&fid).unwrap();
        assert_eq!(s.grid().len(), 3);
        assert!(s.folders().is_empty());
    }

    #[test]
    fn folder_dissolves_below_two() {
        let mut s = pins3();
        s.group("calc", "mail").unwrap();
        s.remove_from_folder("calc").unwrap();
        assert!(s.folders().is_empty(), "lone app must dissolve folder");
        assert_eq!(s.grid().len(), 3);
        // Unpinning a folder member also dissolves.
        let mut s = pins3();
        s.group("calc", "mail").unwrap();
        s.unpin("mail").unwrap();
        assert!(s.folders().is_empty());
        assert!(s.is_pinned("calc"));
    }

    #[test]
    fn add_to_existing_folder_via_group_target() {
        let mut s = pins3();
        s.pin("notes", "Notes").unwrap();
        let fid = s.group("calc", "mail").unwrap();
        let joined = s.group("notes", "mail").unwrap();
        assert_eq!(joined, fid);
        assert_eq!(s.folders()[0].app_ids.len(), 3);
        assert!(s.add_to_folder("mail", &fid).is_err(), "already in folder");
    }

    #[test]
    fn move_cell_bounds() {
        let mut s = pins3();
        s.move_cell(2, 0).unwrap();
        match &s.grid()[0] {
            GridCell::App(p) => assert_eq!(p.app_id, "calc"),
            other => panic!("{other:?}"),
        }
        assert!(s.move_cell(0, 9).is_err());
    }

    #[test]
    fn pins_persistence_roundtrip_and_corrupt_repair() {
        let mut s = pins3();
        s.layout = StartLayout::MorePins;
        let fid = s.group("calc", "mail").unwrap();
        s.rename_folder(&fid, "Tools\t100%").unwrap_err(); // control char rejected
        s.rename_folder(&fid, "Tools 100%").unwrap();
        let back = StartPins::from_text(&s.to_text());
        assert_eq!(back, s);
        // Corrupt: order references ghosts and a folder member at
        // top level; repair keeps a consistent grid.
        let corrupt = "crabby-start-pins\t1\npin\ta\tA\npin\tb\tB\npin\tc\tC\n\
                       folder\tf1\tF\ta,b\norder\tghost,a,folder:f1\n";
        let repaired = StartPins::from_text(corrupt);
        assert_eq!(repaired.grid().len(), 2); // folder + c
        assert!(repaired.is_pinned("a"));
    }

    #[test]
    fn all_apps_grouping_and_jump_letters() {
        let apps = vec![
            AllApp {
                app_id: "z".into(),
                label: "Zoom".into(),
            },
            AllApp {
                app_id: "7".into(),
                label: "7-Zip".into(),
            },
            AllApp {
                app_id: "a".into(),
                label: "apple".into(),
            },
            AllApp {
                app_id: "a".into(),
                label: "Apple dup".into(),
            },
            AllApp {
                app_id: "b".into(),
                label: "Browser".into(),
            },
        ];
        let groups = group_all_apps(apps);
        let letters: Vec<char> = groups.iter().map(|(l, _)| *l).collect();
        assert_eq!(letters, vec!['#', 'A', 'B', 'Z']);
        assert_eq!(groups[1].1.len(), 1, "duplicate app_id dropped");
        assert!(jump_letters(&groups).contains(&'Z'));
        assert!(!jump_letters(&groups).contains(&'Q'));
    }

    #[test]
    fn recommended_frecency_dismiss_block_exclude() {
        let mut r = Recommended::new();
        let now = 1_000_000;
        r.record_open("old", "Old", RecentKind::App, now - 28 * 24 * 3600);
        for _ in 0..4 {
            r.record_open("old", "Old", RecentKind::App, now - 28 * 24 * 3600);
        }
        r.record_open("fresh", "Fresh", RecentKind::Document, now);
        let top = r.top(now, 10, &BTreeSet::new());
        assert_eq!(top[0].id, "fresh", "decayed opens lose to fresh");
        r.dismiss("fresh");
        assert_eq!(r.top(now, 10, &BTreeSet::new())[0].id, "old");
        r.record_open("fresh", "Fresh", RecentKind::Document, now);
        assert_eq!(
            r.top(now, 10, &BTreeSet::new())[0].id,
            "fresh",
            "reopen un-dismisses"
        );
        r.block("fresh");
        r.record_open("fresh", "Fresh", RecentKind::Document, now);
        assert_ne!(
            r.top(now, 10, &BTreeSet::new())[0].id,
            "fresh",
            "block survives reopen"
        );
        let exclude: BTreeSet<String> = ["old".to_string()].into_iter().collect();
        assert!(r.top(now, 10, &exclude).is_empty());
        r.show_recent_documents = false;
        r.unblock("fresh");
        assert_eq!(
            r.top(now, 10, &BTreeSet::new()).len(),
            1,
            "documents hidden"
        );
    }

    #[test]
    fn recommended_persistence_and_clock_skew() {
        let mut r = Recommended::new();
        r.record_open("a", "A", RecentKind::App, 500);
        r.block("b");
        let back = Recommended::from_text(&r.to_text());
        assert_eq!(back, r);
        let future = RecentItem {
            id: "x".into(),
            label: "X".into(),
            kind: RecentKind::App,
            last_opened_unix: 10_000,
            opens: 2,
        };
        assert_eq!(future.score(0), 2.0, "future clamps, never inflates");
    }

    #[test]
    fn search_ranking_tiers() {
        let apps = vec![
            AllApp {
                app_id: "1".into(),
                label: "Mail".into(),
            },
            AllApp {
                app_id: "2".into(),
                label: "Mailbox".into(),
            },
            AllApp {
                app_id: "3".into(),
                label: "Crabby Mail".into(),
            },
            AllApp {
                app_id: "4".into(),
                label: "Gmail".into(),
            },
            AllApp {
                app_id: "5".into(),
                label: "Mosaic Illumination".into(), // subsequence tier
            },
            AllApp {
                app_id: "6".into(),
                label: "Files".into(),
            },
        ];
        let hits = rank_start_search("mail", &apps, 10);
        let ids: Vec<&str> = hits.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, vec!["1", "2", "3", "4", "5"]);
        assert!(rank_start_search("  ", &apps, 10).is_empty());
        assert!(rank_start_search("zzz", &apps, 10).is_empty());
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn recent_score_extreme_timestamps_never_overflow() {
        let item = RecentItem {
            id: "a".into(),
            label: "A".into(),
            kind: RecentKind::App,
            last_opened_unix: i64::MIN,
            opens: 3,
        };
        assert_eq!(item.score(1_700_000_000), 0.0);
        let future = RecentItem {
            last_opened_unix: i64::MAX,
            ..item.clone()
        };
        assert!(future.score(i64::MIN) > 0.0);
    }
    #[test]
    fn folder_id_saturation_never_duplicates() {
        let text = "crabby-start-pins\t1\npin\ta\tA\npin\tb\tB\npin\tc\tC\npin\td\tD\nfolder\tf4294967295\tOld\ta,b\norder\tfolder:f4294967295,c,d\n";
        let mut s = StartPins::from_text(text);
        // Grouping the remaining two must not reuse f4294967295.
        match s.group("c", "d") {
            Ok(id) => assert_ne!(id, "f4294967295"),
            Err(_) => {} // refusing is also honest; duplicating is not
        }
        let ids: Vec<&str> = s.folders().iter().map(|f| f.id.as_str()).collect();
        let mut dedup = ids.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(ids.len(), dedup.len(), "folder ids must be unique: {ids:?}");
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn folder_prefix_and_comma_app_ids_do_not_collide() {
        let mut s = StartPins::new();
        assert!(s.pin("folder:f1", "Evil").is_err());
        s.pin("a,b", "Comma").unwrap();
        s.pin("other", "Other").unwrap();
        let back = StartPins::from_text(&s.to_text());
        assert!(back.is_pinned("a,b"), "{:?}", back.pins());
        assert_eq!(back.grid().len(), 2);
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_pin_dismiss_canonical_ids_and_dismissed_cap() {
        let mut pins = StartPins::new();
        pins.pin(" files ", "Files").unwrap();
        assert!(pins.is_pinned(" files "));
        assert!(pins.unpin(" files ").is_ok());
        let mut r = Recommended::new();
        r.record_open("files", "Files", RecentKind::App, 100);
        r.dismiss(" files ");
        assert!(
            r.top(100, 10, &BTreeSet::new()).is_empty(),
            "padded dismiss missed"
        );
        for i in 0..(MAX_DISMISSED + 50) {
            r.dismiss(&format!("app{i}"));
        }
        assert!(r.dismissed_len() <= MAX_DISMISSED);
        r.block(" mail ");
        assert!(r.is_blocked("mail") && r.is_blocked(" mail "));
        r.unblock(" mail ");
        assert!(!r.is_blocked("mail"));
    }
}

#[cfg(test)]
mod proof7c_tests {
    use super::*;
    #[test]
    fn proof7_oversized_store_file_not_slurped() {
        let dir = std::env::temp_dir().join(format!("crabby-proof7-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pins.txt");
        let mut pins = StartPins::new();
        pins.pin("files", "Files").unwrap();
        let mut text = pins.to_text();
        text.push_str(&"x".repeat(2 * 1024 * 1024));
        std::fs::write(&path, text).unwrap();
        let loaded = StartPins::load_from(&path);
        assert!(loaded.pins().is_empty(), "oversized file was parsed");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_group_padded_id_canonical_single_place() {
        let mut pins = StartPins::new();
        pins.pin("files", "Files").unwrap();
        pins.pin("mail", "Mail").unwrap();
        pins.group(" files", "mail").unwrap();
        let grid = pins.grid();
        assert_eq!(grid.len(), 1, "padded id left a top-level cell: {grid:?}");
        match &grid[0] {
            GridCell::Folder(f) => {
                assert_eq!(f.app_ids, vec!["mail".to_string(), "files".to_string()])
            }
            other => panic!("expected folder cell, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_folder_duplicate_app_ids_do_not_duplicate_grid() {
        let text = "crabby-start-pins\t1\nlayout\tbalanced\npin\ta\tA\npin\tb\tB\nfolder\tf1\tF\ta,a,b\norder\tfolder:f1\n";
        let mut s = StartPins::from_text(text);
        assert_eq!(s.folders().len(), 1);
        assert_eq!(
            s.folders()[0].app_ids,
            vec!["a".to_string(), "b".to_string()],
            "duplicate folder member kept"
        );
        s.ungroup("f1").unwrap();
        let grid = s.grid();
        assert_eq!(grid.len(), 2, "ungroup duplicated a grid cell: {grid:?}");
    }
    #[test]
    fn proof21_duplicate_singleton_lines_first_wins() {
        let pins = StartPins::from_text(
            "crabby-start-pins\t1\nlayout\tmore-pins\npin\ta\tA\npin\tb\tB\norder\tb,a\nlayout\tmore-recommendations\norder\ta,b\n",
        );
        assert_eq!(
            pins.layout,
            StartLayout::MorePins,
            "appended layout flipped the store"
        );
        let grid = pins.grid();
        assert!(
            matches!(&grid[0], GridCell::App(p) if p.app_id == "b"),
            "appended order flipped the grid: {grid:?}"
        );
        let rec = Recommended::from_text("crabby-start-recommended\t1\nshow\t0\t0\nshow\t1\t1\n");
        assert!(
            !rec.show_recent_apps && !rec.show_recent_documents,
            "appended show line re-enabled recents"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_header_required_first_valid_and_group_dedupe() {
        assert!(
            StartPins::from_text("pin\ta\tA\n").pins.is_empty(),
            "headerless is foreign"
        );
        assert!(StartPins::from_text("crabby-start-pins\t999\npin\ta\tA\n")
            .pins
            .is_empty());
        let s = StartPins::from_text(
            "crabby-start-pins\t1\nlayout\tgarbage\nlayout\tmore-pins\npin\ta\tA\n",
        );
        assert_eq!(s.layout, StartLayout::MorePins);
        assert!(s.is_pinned("a"));
        let r = Recommended::from_text("show\t0\t0\n");
        assert!(
            r.show_recent_apps && r.show_recent_documents,
            "headerless recommended ignored, defaults kept"
        );
        let r2 = Recommended::from_text("crabby-start-recommended\t1\nshow\tx\ty\nshow\t1\t0\n");
        assert!(r2.show_recent_apps && !r2.show_recent_documents);
        // Same canonical id under different labels is one app.
        let groups = group_all_apps(vec![
            AllApp {
                app_id: " x ".into(),
                label: "Apple".into(),
            },
            AllApp {
                app_id: "y".into(),
                label: "Banana".into(),
            },
            AllApp {
                app_id: "x".into(),
                label: "Cherry".into(),
            },
        ]);
        let ids: Vec<&str> = groups
            .iter()
            .flat_map(|(_, v)| v.iter().map(|a| a.app_id.as_str()))
            .collect();
        assert_eq!(ids, ["x", "y"], "{groups:?}");
    }
}
