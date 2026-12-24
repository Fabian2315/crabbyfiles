//! Named workspace layouts: save / restore / duplicate /
//! rename / delete reusable window arrangements, with
//! monitor-relative geometry, snap zones, a layout diff, a
//! restore planner (missing-app handling + overlap
//! resolution), validated import/export, and a per-layout
//! hotkey binding model.
//!
//! Distinct from the neighbours, deliberately:
//! - `workspaces` is the shell adapter over the single
//!   `crabby_wm::Wm` model (switching, Alt-Tab, MRU).
//! - `crabby_wm::persist` serializes ONE live session so it
//!   survives a restart. This module is a library of NAMED,
//!   reusable arrangements a user applies on demand, possibly
//!   on different monitors than they were captured on.
//! - Leap-8 search overlay and Leap-9 privacy center live in
//!   `settings_search` / `settings_privacy_security`; nothing
//!   here overlaps them.
//!
//! Geometry is stored monitor-relative in per-mille of the
//! monitor work area (or as a snap zone), never as absolute
//! pixels, so a layout captured on a 4K display restores
//! proportionally on a laptop panel and is always clamped
//! fully inside the target work area. The planner is pure:
//! it computes steps for the host to execute (move an existing
//! window, launch a missing app, skip with a reason). Nothing
//! here spawns processes, talks to a compositor, or moves real
//! windows; `apply_plan_to_wm` applies a plan to the WM model
//! only, exactly like the rest of the shell's model state.
//! No telemetry; layout names/titles are user data stored only
//! where the caller saves the exported text.

use std::collections::BTreeSet;
use std::path::Path;

use crabby_wm::model::{snap_rect, Geo, Placement as WmPlacement, SnapZone, WindowState, Wm};

pub const MAX_LAYOUTS: usize = 64;
pub const MAX_PLACEMENTS_PER_LAYOUT: usize = 128;
pub const MAX_LAYOUT_NAME_CHARS: usize = 64;
pub const MAX_DESCRIPTION_CHARS: usize = 280;
/// Smallest restored window, logical px (before clamping to a
/// work area smaller than this, which wins).
pub const MIN_WINDOW_W: i32 = 160;
pub const MIN_WINDOW_H: i32 = 100;
/// Cascade step when resolving overlaps, logical px.
pub const CASCADE_STEP: i32 = 36;
pub const EXPORT_HEADER: &str = "crabby-workspace-layouts\t1";

// ---------------------------------------------------------------- geometry

/// Monitor-relative rectangle, per-mille (0..=1000) of the
/// work area. `x + w` / `y + h` may exceed 1000 only before
/// normalization; constructors clamp so they never do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelativeGeo {
    pub x_milli: u32,
    pub y_milli: u32,
    pub w_milli: u32,
    pub h_milli: u32,
}

impl RelativeGeo {
    pub fn new(x_milli: u32, y_milli: u32, w_milli: u32, h_milli: u32) -> Self {
        let w = w_milli.clamp(1, 1000);
        let h = h_milli.clamp(1, 1000);
        Self {
            x_milli: x_milli.min(1000 - w),
            y_milli: y_milli.min(1000 - h),
            w_milli: w,
            h_milli: h,
        }
    }

    /// Capture an absolute rect against its monitor work area.
    pub fn from_absolute(rect: Geo, work_area: Geo) -> Self {
        if work_area.w <= 0 || work_area.h <= 0 {
            return Self::new(0, 0, 1000, 1000);
        }
        let rel = |v: i32, origin: i32, span: i32| -> u32 {
            (((i64::from(v) - i64::from(origin)) * 1000) / i64::from(span)).clamp(0, 1000) as u32
        };
        let size = |v: i32, span: i32| -> u32 {
            ((v.max(1) as i64 * 1000) / span as i64).clamp(1, 1000) as u32
        };
        Self::new(
            rel(rect.x, work_area.x, work_area.w),
            rel(rect.y, work_area.y, work_area.h),
            size(rect.w, work_area.w),
            size(rect.h, work_area.h),
        )
    }

    /// Resolve against a (possibly different) work area.
    /// Result is at least `MIN_WINDOW_W x MIN_WINDOW_H` unless
    /// the work area itself is smaller, and always fully
    /// inside the work area.
    pub fn to_absolute(&self, work_area: Geo) -> Geo {
        if work_area.w <= 0 || work_area.h <= 0 {
            return work_area;
        }
        // Clamp forged milli values before multiplying:
        // u32::MAX milli cast through i64 overflowed i32 and
        // wrapped the rect to the opposite side.
        let milli = |v: u32| i64::from(v.min(1000));
        let w = ((i64::from(work_area.w) * milli(self.w_milli)) / 1000) as i32;
        let h = ((i64::from(work_area.h) * milli(self.h_milli)) / 1000) as i32;
        let w = w.max(MIN_WINDOW_W.min(work_area.w)).min(work_area.w);
        let h = h.max(MIN_WINDOW_H.min(work_area.h)).min(work_area.h);
        let x = work_area
            .x
            .saturating_add(((i64::from(work_area.w) * milli(self.x_milli)) / 1000) as i32);
        let y = work_area
            .y
            .saturating_add(((i64::from(work_area.h) * milli(self.y_milli)) / 1000) as i32);
        Geo::new(x, y, w, h).clamped_inside(work_area)
    }

    pub fn is_valid(&self) -> bool {
        self.w_milli >= 1
            && self.h_milli >= 1
            && self
                .x_milli
                .checked_add(self.w_milli)
                .is_some_and(|v| v <= 1000)
            && self
                .y_milli
                .checked_add(self.h_milli)
                .is_some_and(|v| v <= 1000)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementGeometry {
    Relative(RelativeGeo),
    Snap(SnapZone),
}

impl PlacementGeometry {
    pub fn resolve(&self, work_area: Geo, gap: i32) -> Geo {
        match self {
            Self::Relative(r) => r.to_absolute(work_area),
            Self::Snap(zone) => snap_rect(*zone, work_area, gap).clamped_inside(work_area),
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Relative(r) => format!(
                "{}%,{}% {}%x{}%",
                r.x_milli / 10,
                r.y_milli / 10,
                r.w_milli / 10,
                r.h_milli / 10
            ),
            Self::Snap(z) => format!("snap: {}", z.label()),
        }
    }
    fn as_str(&self) -> String {
        match self {
            Self::Relative(r) => format!(
                "rel:{},{},{},{}",
                r.x_milli, r.y_milli, r.w_milli, r.h_milli
            ),
            Self::Snap(z) => format!("snap:{}", snap_zone_key(*z)),
        }
    }
    fn parse(s: &str) -> Option<Self> {
        if let Some(rest) = s.strip_prefix("rel:") {
            let p: Vec<u32> = rest
                .split(',')
                .map(|v| v.trim().parse::<u32>().ok())
                .collect::<Option<Vec<_>>>()?;
            if p.len() != 4 {
                return None;
            }
            // Reject out-of-range instead of silently clamping
            // on import: a corrupt file should fail validation.
            if p.iter().any(|v| *v > 1000) || p[2] == 0 || p[3] == 0 {
                return None;
            }
            Some(Self::Relative(RelativeGeo::new(p[0], p[1], p[2], p[3])))
        } else if let Some(rest) = s.strip_prefix("snap:") {
            snap_zone_from_key(rest.trim()).map(Self::Snap)
        } else {
            None
        }
    }
}

pub fn snap_zone_key(zone: SnapZone) -> &'static str {
    match zone {
        SnapZone::LeftHalf => "left-half",
        SnapZone::RightHalf => "right-half",
        SnapZone::TopHalf => "top-half",
        SnapZone::BottomHalf => "bottom-half",
        SnapZone::TopLeft => "top-left",
        SnapZone::TopRight => "top-right",
        SnapZone::BottomLeft => "bottom-left",
        SnapZone::BottomRight => "bottom-right",
        SnapZone::LeftThird => "left-third",
        SnapZone::CenterThird => "center-third",
        SnapZone::RightThird => "right-third",
        SnapZone::LeftTwoThirds => "left-two-thirds",
        SnapZone::RightTwoThirds => "right-two-thirds",
        SnapZone::Center => "center",
        SnapZone::Maximize => "maximize",
    }
}

pub fn snap_zone_from_key(key: &str) -> Option<SnapZone> {
    SnapZone::ALL.into_iter().find(|z| snap_zone_key(*z) == key)
}

// ---------------------------------------------------------------- hotkeys

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub super_key: bool,
}

impl Modifiers {
    pub fn any(&self) -> bool {
        self.ctrl || self.alt || self.shift || self.super_key
    }
}

/// One per-layout hotkey, e.g. `Ctrl+Alt+1` or `Super+Shift+F9`.
/// Canonical form is what gets stored/exported/compared, so
/// `alt+ctrl+1` and `Ctrl+Alt+1` are the same binding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Hotkey {
    pub modifiers: Modifiers,
    /// Canonical key: single ASCII alphanumeric (upper-cased),
    /// `F1`..=`F12`, or one of the named keys in `NAMED_KEYS`.
    pub key: String,
}

pub const NAMED_KEYS: [&str; 8] = [
    "Space", "Tab", "Enter", "Escape", "Left", "Right", "Up", "Down",
];

/// Combos the shell/OS already owns; binding a layout to one
/// would shadow it, so they are refused at bind/import time.
pub const RESERVED_HOTKEYS: [&str; 6] = [
    "Alt+Tab",
    "Alt+Shift+Tab",
    "Alt+F4",
    "Ctrl+Alt+Delete",
    "Super+L",
    "Super+D",
];

impl Hotkey {
    pub fn parse(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.split('+').map(str::trim).collect();
        if parts.len() < 2 || parts.len() > 5 {
            return Err(format!("hotkey {s:?} must look like Ctrl+Alt+1"));
        }
        let (mods, key) = parts.split_at(parts.len() - 1);
        let mut modifiers = Modifiers::default();
        for m in mods {
            let slot = match m.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => &mut modifiers.ctrl,
                "alt" => &mut modifiers.alt,
                "shift" => &mut modifiers.shift,
                "super" | "meta" | "win" => &mut modifiers.super_key,
                _ => return Err(format!("unknown modifier {m:?} in hotkey {s:?}")),
            };
            if *slot {
                return Err(format!("repeated modifier {m:?} in hotkey {s:?}"));
            }
            *slot = true;
        }
        if !modifiers.any() {
            return Err(format!("hotkey {s:?} needs at least one modifier"));
        }
        let raw = key[0];
        let key = if raw.len() == 1 && raw.bytes().all(|b| b.is_ascii_alphanumeric()) {
            raw.to_ascii_uppercase()
        } else if let Some(n) = raw
            .strip_prefix(['F', 'f'])
            .and_then(|n| n.parse::<u8>().ok())
            .filter(|n| (1..=12).contains(n))
        {
            format!("F{n}")
        } else if let Some(named) = NAMED_KEYS.into_iter().find(|k| k.eq_ignore_ascii_case(raw)) {
            named.to_string()
        } else if raw.eq_ignore_ascii_case("delete") || raw.eq_ignore_ascii_case("del") {
            "Delete".to_string()
        } else {
            return Err(format!("unsupported key {raw:?} in hotkey {s:?}"));
        };
        let hotkey = Self { modifiers, key };
        if RESERVED_HOTKEYS.contains(&hotkey.canonical().as_str()) {
            return Err(format!(
                "hotkey {} is reserved by the shell/OS",
                hotkey.canonical()
            ));
        }
        Ok(hotkey)
    }

    pub fn canonical(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.modifiers.ctrl {
            parts.push("Ctrl");
        }
        if self.modifiers.alt {
            parts.push("Alt");
        }
        if self.modifiers.shift {
            parts.push("Shift");
        }
        if self.modifiers.super_key {
            parts.push("Super");
        }
        format!("{}+{}", parts.join("+"), self.key)
    }
}

impl std::fmt::Display for Hotkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.canonical())
    }
}

// ---------------------------------------------------------------- placements

/// Which monitor a placement targets at restore time.
/// `Named` falls back to the primary monitor (with a planner
/// warning) when that display is not connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MonitorRef {
    Primary,
    Index(usize),
    Named(String),
}

impl MonitorRef {
    fn as_str(&self) -> String {
        match self {
            Self::Primary => "primary".into(),
            Self::Index(i) => format!("index:{i}"),
            Self::Named(n) => format!("name:{}", esc(n)),
        }
    }
    fn parse(s: &str) -> Option<Self> {
        if s == "primary" {
            Some(Self::Primary)
        } else if let Some(i) = s.strip_prefix("index:") {
            i.parse::<usize>().ok().map(Self::Index)
        } else if let Some(n) = s.strip_prefix("name:") {
            let name = unesc(n);
            (!name.is_empty()).then_some(Self::Named(name))
        } else {
            None
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Primary => "primary monitor".into(),
            Self::Index(i) => format!("monitor {}", i + 1),
            Self::Named(n) => format!("monitor {n:?}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutWindowState {
    Normal,
    Minimized,
    Maximized,
    Fullscreen,
}

impl LayoutWindowState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Minimized => "Minimized",
            Self::Maximized => "Maximized",
            Self::Fullscreen => "Fullscreen",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Minimized => "minimized",
            Self::Maximized => "maximized",
            Self::Fullscreen => "fullscreen",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "normal" => Some(Self::Normal),
            "minimized" => Some(Self::Minimized),
            "maximized" => Some(Self::Maximized),
            "fullscreen" => Some(Self::Fullscreen),
            _ => None,
        }
    }
}

impl From<WindowState> for LayoutWindowState {
    fn from(s: WindowState) -> Self {
        match s {
            WindowState::Normal => Self::Normal,
            WindowState::Minimized => Self::Minimized,
            WindowState::Maximized => Self::Maximized,
            WindowState::Fullscreen => Self::Fullscreen,
        }
    }
}

impl From<LayoutWindowState> for WindowState {
    fn from(s: LayoutWindowState) -> Self {
        match s {
            LayoutWindowState::Normal => WindowState::Normal,
            LayoutWindowState::Minimized => WindowState::Minimized,
            LayoutWindowState::Maximized => WindowState::Maximized,
            LayoutWindowState::Fullscreen => WindowState::Fullscreen,
        }
    }
}

/// One window/app slot in a layout. Matched to a live window
/// by `app_id` (plus `title_contains` when several windows of
/// the same app must be told apart); occurrence order breaks
/// remaining ties deterministically.
#[derive(Clone, Debug, PartialEq)]
pub struct Placement {
    pub app_id: String,
    pub title_contains: Option<String>,
    /// Workspace index (0-based) at restore time; clamped to
    /// the last workspace if fewer exist then.
    pub workspace: usize,
    pub monitor: MonitorRef,
    pub geometry: PlacementGeometry,
    pub state: LayoutWindowState,
    pub sticky: bool,
    pub always_on_top: bool,
    /// Stacking hint: higher restores later / ends up on top.
    pub z_order: i32,
    /// Planner may propose launching this app when no live
    /// window matches (still subject to the restore options
    /// and the app being installed).
    pub launch_if_missing: bool,
    /// Focus this window after restore (at most one wins; the
    /// last flagged placement in z-order).
    pub focus_after_restore: bool,
}

impl Placement {
    pub fn new(app_id: &str, workspace: usize, geometry: PlacementGeometry) -> Self {
        Self {
            app_id: app_id.into(),
            title_contains: None,
            workspace,
            monitor: MonitorRef::Primary,
            geometry,
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
            z_order: 0,
            launch_if_missing: true,
            focus_after_restore: false,
        }
    }
    fn validate(&self) -> Result<(), String> {
        if self.app_id.trim().is_empty() || self.app_id.chars().count() > 128 {
            return Err("placement app_id must be 1..=128 chars".into());
        }
        if self.app_id.chars().any(char::is_control) {
            return Err(format!(
                "placement app_id {:?} has control chars",
                self.app_id
            ));
        }
        if let PlacementGeometry::Relative(r) = self.geometry {
            if !r.is_valid() {
                return Err(format!(
                    "placement for {:?} has invalid geometry",
                    self.app_id
                ));
            }
        }
        if self.workspace > 63 {
            return Err(format!(
                "placement for {:?} workspace {} out of range",
                self.app_id, self.workspace
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- layout + store

#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceLayout {
    pub id: u64,
    pub name: String,
    pub description: String,
    pub placements: Vec<Placement>,
    pub hotkey: Option<Hotkey>,
    pub created_unix: i64,
    pub modified_unix: i64,
    pub last_restored_unix: Option<i64>,
    pub restore_count: u64,
}

impl WorkspaceLayout {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} window(s){}",
            self.name,
            self.placements.len(),
            self.hotkey
                .as_ref()
                .map(|h| format!(", hotkey {h}"))
                .unwrap_or_default()
        )
    }
    fn validate(&self) -> Result<(), String> {
        validate_layout_name(&self.name)?;
        if self.description.chars().count() > MAX_DESCRIPTION_CHARS {
            return Err("layout description too long".into());
        }
        if self.placements.len() > MAX_PLACEMENTS_PER_LAYOUT {
            return Err(format!(
                "layout {:?} has more than {MAX_PLACEMENTS_PER_LAYOUT} placements",
                self.name
            ));
        }
        for p in &self.placements {
            p.validate()?;
        }
        Ok(())
    }
}

pub fn validate_layout_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("layout name must not be empty".into());
    }
    if name.chars().count() > MAX_LAYOUT_NAME_CHARS {
        return Err(format!(
            "layout name longer than {MAX_LAYOUT_NAME_CHARS} chars"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("layout name has control chars".into());
    }
    Ok(name.to_string())
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LayoutStore {
    layouts: Vec<WorkspaceLayout>,
    next_id: u64,
    active_id: Option<u64>,
}

impl LayoutStore {
    pub fn new() -> Self {
        Self {
            layouts: Vec::new(),
            next_id: 1,
            active_id: None,
        }
    }

    pub fn len(&self) -> usize {
        self.layouts.len()
    }
    pub fn is_empty(&self) -> bool {
        self.layouts.is_empty()
    }
    /// All layouts, name-sorted (case-insensitive) for display.
    pub fn list(&self) -> Vec<&WorkspaceLayout> {
        let mut v: Vec<&WorkspaceLayout> = self.layouts.iter().collect();
        v.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then(a.id.cmp(&b.id))
        });
        v
    }
    pub fn get(&self, id: u64) -> Option<&WorkspaceLayout> {
        self.layouts.iter().find(|l| l.id == id)
    }
    pub fn get_by_name(&self, name: &str) -> Option<&WorkspaceLayout> {
        let name = name.trim();
        self.layouts
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(name))
    }
    pub fn active(&self) -> Option<&WorkspaceLayout> {
        self.active_id.and_then(|id| self.get(id))
    }
    fn name_taken(&self, name: &str, except: Option<u64>) -> bool {
        self.layouts
            .iter()
            .any(|l| Some(l.id) != except && l.name.eq_ignore_ascii_case(name.trim()))
    }
    fn hotkey_taken(&self, hotkey: &Hotkey, except: Option<u64>) -> Option<&WorkspaceLayout> {
        self.layouts
            .iter()
            .find(|l| Some(l.id) != except && l.hotkey.as_ref() == Some(hotkey))
    }

    /// Save a new named layout. Names are unique
    /// case-insensitively; saving over an existing name is an
    /// explicit `update`/`save_or_replace`, never silent.
    pub fn create(
        &mut self,
        name: &str,
        description: &str,
        placements: Vec<Placement>,
        now: i64,
    ) -> Result<u64, String> {
        let name = validate_layout_name(name)?;
        if self.name_taken(&name, None) {
            return Err(format!("a layout named {name:?} already exists"));
        }
        if self.layouts.len() >= MAX_LAYOUTS {
            return Err(format!("layout limit reached ({MAX_LAYOUTS})"));
        }
        let layout = WorkspaceLayout {
            id: self.next_id,
            name,
            description: description.trim().to_string(),
            placements,
            hotkey: None,
            created_unix: now,
            modified_unix: now,
            last_restored_unix: None,
            restore_count: 0,
        };
        layout.validate()?;
        self.next_id += 1;
        let id = layout.id;
        self.layouts.push(layout);
        Ok(id)
    }

    /// Replace an existing layout's placements/description
    /// (the "save current windows over this layout" path).
    /// Hotkey, creation time and restore stats are kept.
    pub fn update(
        &mut self,
        id: u64,
        description: Option<&str>,
        placements: Vec<Placement>,
        now: i64,
    ) -> Result<(), String> {
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        let mut candidate = layout.clone();
        if let Some(d) = description {
            candidate.description = d.trim().to_string();
        }
        candidate.placements = placements;
        candidate.validate()?;
        candidate.modified_unix = now;
        *layout = candidate;
        Ok(())
    }

    pub fn rename(&mut self, id: u64, new_name: &str, now: i64) -> Result<(), String> {
        let new_name = validate_layout_name(new_name)?;
        if self.name_taken(&new_name, Some(id)) {
            return Err(format!("a layout named {new_name:?} already exists"));
        }
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        layout.name = new_name;
        layout.modified_unix = now;
        Ok(())
    }

    /// Duplicate under `new_name`, or `"<name> copy"`,
    /// `"<name> copy 2"`, ... when omitted. The copy does NOT
    /// inherit the hotkey (one binding, one layout).
    pub fn duplicate(&mut self, id: u64, new_name: Option<&str>, now: i64) -> Result<u64, String> {
        let source = self
            .get(id)
            .cloned()
            .ok_or_else(|| format!("no layout with id {id}"))?;
        if self.layouts.len() >= MAX_LAYOUTS {
            return Err(format!("layout limit reached ({MAX_LAYOUTS})"));
        }
        let name = match new_name {
            Some(n) => {
                let n = validate_layout_name(n)?;
                if self.name_taken(&n, None) {
                    return Err(format!("a layout named {n:?} already exists"));
                }
                n
            }
            None => {
                let mut candidate = format!("{} copy", source.name);
                let mut n = 2;
                while self.name_taken(&candidate, None) {
                    candidate = format!("{} copy {n}", source.name);
                    n += 1;
                }
                validate_layout_name(&candidate)?
            }
        };
        let copy = WorkspaceLayout {
            id: self.next_id,
            name,
            description: source.description,
            placements: source.placements,
            hotkey: None,
            created_unix: now,
            modified_unix: now,
            last_restored_unix: None,
            restore_count: 0,
        };
        copy.validate()?;
        self.next_id += 1;
        let new_id = copy.id;
        self.layouts.push(copy);
        Ok(new_id)
    }

    pub fn delete(&mut self, id: u64) -> Result<WorkspaceLayout, String> {
        let pos = self
            .layouts
            .iter()
            .position(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        if self.active_id == Some(id) {
            self.active_id = None;
        }
        Ok(self.layouts.remove(pos))
    }

    /// Bind (or clear, with `None`) a layout's hotkey.
    /// Conflicts with another layout are refused, naming it.
    pub fn set_hotkey(&mut self, id: u64, hotkey: Option<Hotkey>, now: i64) -> Result<(), String> {
        if let Some(h) = &hotkey {
            if let Some(other) = self.hotkey_taken(h, Some(id)) {
                return Err(format!(
                    "hotkey {h} is already bound to layout {:?}",
                    other.name
                ));
            }
        }
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        layout.hotkey = hotkey;
        layout.modified_unix = now;
        Ok(())
    }

    pub fn find_by_hotkey(&self, hotkey: &Hotkey) -> Option<&WorkspaceLayout> {
        self.hotkey_taken(hotkey, None)
    }

    /// Record a successful restore (stats + active marker).
    pub fn mark_restored(&mut self, id: u64, now: i64) -> Result<(), String> {
        let layout = self
            .layouts
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        layout.last_restored_unix = Some(now);
        layout.restore_count += 1;
        self.active_id = Some(id);
        Ok(())
    }

    pub fn clear_active(&mut self) {
        self.active_id = None;
    }
}

// ---------------------------------------------------------------- capture

/// A live window as the host sees it (WM model, EWMH sync, or
/// a test fixture). The planner and capture both speak this.
#[derive(Clone, Debug, PartialEq)]
pub struct CurrentWindow {
    pub id: u64,
    pub app_id: String,
    pub title: String,
    pub workspace: usize,
    pub monitor_index: usize,
    pub rect: Geo,
    pub state: LayoutWindowState,
    pub sticky: bool,
    pub always_on_top: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MonitorProfile {
    pub name: String,
    pub work_area: Geo,
    pub primary: bool,
}

impl MonitorProfile {
    pub fn new(name: &str, work_area: Geo, primary: bool) -> Self {
        Self {
            name: name.into(),
            work_area,
            primary,
        }
    }
}

/// Capture placements from live windows. Snapped windows keep
/// their snap zone; everything else becomes monitor-relative
/// geometry. `snap_zones` maps window id -> zone for hosts
/// that know it (the WM model does).
pub fn capture_placements(
    windows: &[CurrentWindow],
    monitors: &[MonitorProfile],
    snap_zones: &[(u64, SnapZone)],
) -> Vec<Placement> {
    let mut placements: Vec<Placement> = windows
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let monitor = monitors.get(w.monitor_index);
            let geometry = match snap_zones.iter().find(|(id, _)| *id == w.id) {
                Some((_, zone)) => PlacementGeometry::Snap(*zone),
                None => PlacementGeometry::Relative(RelativeGeo::from_absolute(
                    w.rect,
                    monitor.map(|m| m.work_area).unwrap_or(w.rect),
                )),
            };
            Placement {
                app_id: w.app_id.clone(),
                title_contains: None,
                workspace: w.workspace,
                monitor: match monitor {
                    Some(m) if m.primary => MonitorRef::Primary,
                    Some(m) if !m.name.is_empty() => MonitorRef::Named(m.name.clone()),
                    _ => MonitorRef::Index(w.monitor_index),
                },
                geometry,
                state: w.state,
                sticky: w.sticky,
                always_on_top: w.always_on_top,
                z_order: i as i32,
                launch_if_missing: true,
                focus_after_restore: false,
            }
        })
        .collect();
    placements.truncate(MAX_PLACEMENTS_PER_LAYOUT);
    placements
}

/// Capture straight from the single WM model: workspace and
/// monitor ids become indices, snapped placement keeps its
/// zone, the focused window is flagged for refocus.
pub fn capture_from_wm(wm: &Wm) -> (Vec<Placement>, Vec<MonitorProfile>) {
    let monitors: Vec<MonitorProfile> = wm
        .monitors
        .iter()
        .map(|m| MonitorProfile::new(&m.name, m.work_area, m.primary))
        .collect();
    let windows: Vec<CurrentWindow> = wm
        .windows
        .iter()
        .map(|w| CurrentWindow {
            id: w.id,
            app_id: w.app.clone(),
            title: w.title.clone(),
            workspace: wm
                .workspaces
                .iter()
                .position(|ws| ws.id == w.workspace)
                .unwrap_or(0),
            monitor_index: wm
                .monitors
                .iter()
                .position(|m| m.id == w.monitor)
                .unwrap_or(0),
            rect: w.rect,
            state: w.state.into(),
            sticky: w.sticky,
            always_on_top: w.always_on_top,
        })
        .collect();
    let snap_zones: Vec<(u64, SnapZone)> = wm
        .windows
        .iter()
        .filter_map(|w| match w.placement {
            WmPlacement::Snapped(zone) => Some((w.id, zone)),
            _ => None,
        })
        .collect();
    let mut placements = capture_placements(&windows, &monitors, &snap_zones);
    if let Some(focused) = wm.focused {
        if let Some(pos) = windows.iter().position(|w| w.id == focused) {
            if let Some(p) = placements.get_mut(pos) {
                p.focus_after_restore = true;
            }
        }
    }
    (placements, monitors)
}

impl LayoutStore {
    /// Capture the WM model into a new named layout.
    pub fn capture_from_wm(
        &mut self,
        wm: &Wm,
        name: &str,
        description: &str,
        now: i64,
    ) -> Result<u64, String> {
        let (placements, _) = capture_from_wm(wm);
        self.create(name, description, placements, now)
    }
}

// ---------------------------------------------------------------- diff

#[derive(Clone, Debug, PartialEq)]
pub struct PlacementChange {
    pub app_id: String,
    /// Human-readable field changes, e.g. "workspace 0 -> 1".
    pub changes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LayoutDiff {
    /// In `b`, not in `a`.
    pub added: Vec<Placement>,
    /// In `a`, not in `b`.
    pub removed: Vec<Placement>,
    /// Present in both, with differing fields.
    pub changed: Vec<PlacementChange>,
    pub unchanged: usize,
}

impl LayoutDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "+{} -{} ~{} ={}",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged
        )
    }
}

/// Identity key for matching placements across layouts:
/// app + title filter + occurrence among identical keys, so
/// two windows of one app diff against their counterparts in
/// order instead of collapsing.
fn placement_keys(placements: &[Placement]) -> Vec<(String, Option<String>, usize)> {
    let mut seen: Vec<((String, Option<String>), usize)> = Vec::new();
    placements
        .iter()
        .map(|p| {
            let base = (p.app_id.to_ascii_lowercase(), p.title_contains.clone());
            let entry = seen.iter_mut().find(|(k, _)| *k == base);
            let occurrence = match entry {
                Some((_, n)) => {
                    let o = *n;
                    *n += 1;
                    o
                }
                None => {
                    seen.push((base.clone(), 1));
                    0
                }
            };
            (base.0, base.1, occurrence)
        })
        .collect()
}

fn describe_changes(a: &Placement, b: &Placement) -> Vec<String> {
    let mut changes = Vec::new();
    if a.workspace != b.workspace {
        changes.push(format!("workspace {} -> {}", a.workspace, b.workspace));
    }
    if a.monitor != b.monitor {
        changes.push(format!(
            "monitor {} -> {}",
            a.monitor.label(),
            b.monitor.label()
        ));
    }
    if a.geometry != b.geometry {
        changes.push(format!(
            "geometry {} -> {}",
            a.geometry.label(),
            b.geometry.label()
        ));
    }
    if a.state != b.state {
        changes.push(format!("state {} -> {}", a.state.label(), b.state.label()));
    }
    if a.sticky != b.sticky {
        changes.push(format!("sticky {} -> {}", a.sticky, b.sticky));
    }
    if a.always_on_top != b.always_on_top {
        changes.push(format!(
            "always-on-top {} -> {}",
            a.always_on_top, b.always_on_top
        ));
    }
    if a.launch_if_missing != b.launch_if_missing {
        changes.push(format!(
            "launch-if-missing {} -> {}",
            a.launch_if_missing, b.launch_if_missing
        ));
    }
    changes
}

/// Diff two placement sets (`a` -> `b`). Used layout-vs-layout
/// and, via `diff_against_current`, layout-vs-live-windows.
pub fn diff_placements(a: &[Placement], b: &[Placement]) -> LayoutDiff {
    let a_keys = placement_keys(a);
    let b_keys = placement_keys(b);
    let mut diff = LayoutDiff::default();
    for (i, pa) in a.iter().enumerate() {
        match b_keys.iter().position(|k| *k == a_keys[i]) {
            None => diff.removed.push(pa.clone()),
            Some(j) => {
                let changes = describe_changes(pa, &b[j]);
                if changes.is_empty() {
                    diff.unchanged += 1;
                } else {
                    diff.changed.push(PlacementChange {
                        app_id: pa.app_id.clone(),
                        changes,
                    });
                }
            }
        }
    }
    for (j, pb) in b.iter().enumerate() {
        if !a_keys.contains(&b_keys[j]) {
            diff.added.push(pb.clone());
        }
    }
    diff
}

pub fn diff_layouts(a: &WorkspaceLayout, b: &WorkspaceLayout) -> LayoutDiff {
    diff_placements(&a.placements, &b.placements)
}

/// What restoring `layout` would change relative to the live
/// windows: `added` = placements with no live window,
/// `removed` = live windows the layout does not mention
/// (restore never closes them; this is informational),
/// `changed` = matched windows that would move/change.
pub fn diff_against_current(
    layout: &WorkspaceLayout,
    current: &[CurrentWindow],
    monitors: &[MonitorProfile],
) -> LayoutDiff {
    let live = capture_placements(current, monitors, &[]);
    diff_placements(&live, &layout.placements)
}

// ---------------------------------------------------------------- restore planner

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingAppPolicy {
    /// Propose launching missing apps that are installed.
    LaunchIfInstalled,
    /// Never launch; skip missing placements with a reason.
    Skip,
    /// Plan only the moves; report missing apps as warnings
    /// without skip steps (dry-run/report mode).
    ReportOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreOptions {
    pub missing: MissingAppPolicy,
    /// Cascade floating windows that would overlap heavily.
    pub resolve_overlaps: bool,
    /// Gap passed to snap-zone resolution, logical px.
    pub snap_gap: i32,
    /// Number of workspaces that exist at restore time
    /// (placements beyond it clamp to the last one).
    pub workspace_count: usize,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        Self {
            missing: MissingAppPolicy::LaunchIfInstalled,
            resolve_overlaps: true,
            snap_gap: 8,
            workspace_count: 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RestoreStep {
    /// Move/resize/state an existing window.
    MoveWindow {
        window_id: u64,
        app_id: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        geometry: PlacementGeometry,
        state: LayoutWindowState,
        sticky: bool,
        always_on_top: bool,
    },
    /// Host should launch this app, then place its window.
    LaunchApp {
        app_id: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        geometry: PlacementGeometry,
        state: LayoutWindowState,
        sticky: bool,
        always_on_top: bool,
    },
    /// Placement cannot be restored; reason is user-facing.
    Skip { app_id: String, reason: String },
    /// Focus after all moves/launches (emitted last).
    FocusWindow { window_id: u64, app_id: String },
}

impl RestoreStep {
    pub fn app_id(&self) -> &str {
        match self {
            Self::MoveWindow { app_id, .. }
            | Self::LaunchApp { app_id, .. }
            | Self::Skip { app_id, .. }
            | Self::FocusWindow { app_id, .. } => app_id,
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::MoveWindow {
                app_id,
                workspace,
                target,
                ..
            } => format!(
                "move {app_id} to workspace {workspace} at {},{} {}x{}",
                target.x, target.y, target.w, target.h
            ),
            Self::LaunchApp {
                app_id, workspace, ..
            } => {
                format!("launch {app_id} on workspace {workspace}")
            }
            Self::Skip { app_id, reason } => format!("skip {app_id}: {reason}"),
            Self::FocusWindow { app_id, .. } => format!("focus {app_id}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RestorePlan {
    pub layout_id: u64,
    pub layout_name: String,
    pub steps: Vec<RestoreStep>,
    pub warnings: Vec<String>,
}

impl RestorePlan {
    pub fn moves(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s, RestoreStep::MoveWindow { .. }))
            .count()
    }
    pub fn launches(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s, RestoreStep::LaunchApp { .. }))
            .count()
    }
    pub fn skips(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| matches!(s, RestoreStep::Skip { .. }))
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "restore {:?}: {} move(s), {} launch(es), {} skip(s), {} warning(s)",
            self.layout_name,
            self.moves(),
            self.launches(),
            self.skips(),
            self.warnings.len()
        )
    }
}

fn resolve_monitor(
    reference: &MonitorRef,
    monitors: &[MonitorProfile],
    warnings: &mut Vec<String>,
) -> usize {
    let primary = monitors.iter().position(|m| m.primary).unwrap_or(0);
    match reference {
        MonitorRef::Primary => primary,
        MonitorRef::Index(i) if *i < monitors.len() => *i,
        MonitorRef::Index(i) => {
            warnings.push(format!(
                "monitor {} is not connected; using the primary monitor",
                i + 1
            ));
            primary
        }
        MonitorRef::Named(name) => match monitors.iter().position(|m| &m.name == name) {
            Some(i) => i,
            None => {
                warnings.push(format!(
                    "monitor {name:?} is not connected; using the primary monitor"
                ));
                primary
            }
        },
    }
}

fn overlap_area(a: Geo, b: Geo) -> i64 {
    let w = (a.right().min(b.right()) - a.x.max(b.x)).max(0) as i64;
    let h = (a.bottom().min(b.bottom()) - a.y.max(b.y)).max(0) as i64;
    w * h
}

/// Plan restoring `layout` onto the live windows/monitors.
/// Pure and deterministic: placements are processed in
/// z-order, each live window matches at most one placement,
/// targets are clamped inside their monitor work area, and
/// (optionally) heavily-overlapping floating windows are
/// cascaded apart. Snap/maximized/fullscreen placements are
/// never cascaded; their overlaps are reported as warnings.
pub fn plan_restore(
    layout: &WorkspaceLayout,
    current: &[CurrentWindow],
    monitors: &[MonitorProfile],
    installed_apps: &BTreeSet<String>,
    options: RestoreOptions,
) -> RestorePlan {
    let mut plan = RestorePlan {
        layout_id: layout.id,
        layout_name: layout.name.clone(),
        steps: Vec::new(),
        warnings: Vec::new(),
    };
    if monitors.is_empty() {
        plan.warnings
            .push("no monitors reported; nothing can be placed".into());
        for p in &layout.placements {
            plan.steps.push(RestoreStep::Skip {
                app_id: p.app_id.clone(),
                reason: "no monitors available".into(),
            });
        }
        return plan;
    }
    let workspace_count = options.workspace_count.max(1);
    let mut ordered: Vec<&Placement> = layout.placements.iter().collect();
    ordered.sort_by_key(|p| p.z_order);
    let mut used_windows: BTreeSet<u64> = BTreeSet::new();
    // (step index, workspace, monitor, target, cascadeable)
    let mut placed: Vec<(usize, usize, usize, Geo, bool)> = Vec::new();
    let mut focus: Option<(u64, String)> = None;

    for p in ordered {
        let monitor_index = resolve_monitor(&p.monitor, monitors, &mut plan.warnings);
        let work_area = monitors[monitor_index].work_area;
        let workspace = if p.workspace >= workspace_count {
            plan.warnings.push(format!(
                "{:?} targets workspace {} but only {workspace_count} exist; using workspace {}",
                p.app_id,
                p.workspace,
                workspace_count - 1
            ));
            workspace_count - 1
        } else {
            p.workspace
        };
        let target = p.geometry.resolve(work_area, options.snap_gap);
        let cascadeable = matches!(p.geometry, PlacementGeometry::Relative(_))
            && p.state == LayoutWindowState::Normal;
        let matched = current.iter().find(|w| {
            !used_windows.contains(&w.id)
                && w.app_id.eq_ignore_ascii_case(&p.app_id)
                && p.title_contains.as_ref().is_none_or(|needle| {
                    w.title
                        .to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase())
                })
        });
        match matched {
            Some(window) => {
                used_windows.insert(window.id);
                placed.push((
                    plan.steps.len(),
                    workspace,
                    monitor_index,
                    target,
                    cascadeable,
                ));
                plan.steps.push(RestoreStep::MoveWindow {
                    window_id: window.id,
                    app_id: p.app_id.clone(),
                    workspace,
                    monitor_index,
                    target,
                    geometry: p.geometry,
                    state: p.state,
                    sticky: p.sticky,
                    always_on_top: p.always_on_top,
                });
                if p.focus_after_restore {
                    focus = Some((window.id, p.app_id.clone()));
                }
            }
            None => {
                let installed = installed_apps
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&p.app_id));
                match options.missing {
                    MissingAppPolicy::LaunchIfInstalled if p.launch_if_missing && installed => {
                        placed.push((
                            plan.steps.len(),
                            workspace,
                            monitor_index,
                            target,
                            cascadeable,
                        ));
                        plan.steps.push(RestoreStep::LaunchApp {
                            app_id: p.app_id.clone(),
                            workspace,
                            monitor_index,
                            target,
                            geometry: p.geometry,
                            state: p.state,
                            sticky: p.sticky,
                            always_on_top: p.always_on_top,
                        });
                    }
                    MissingAppPolicy::ReportOnly => {
                        plan.warnings.push(format!(
                            "no live window for {:?}{}",
                            p.app_id,
                            if installed {
                                " (installed, could launch)"
                            } else {
                                " (not installed)"
                            }
                        ));
                    }
                    _ => {
                        let reason = if !p.launch_if_missing {
                            "no live window and launch-if-missing is off".to_string()
                        } else if !installed {
                            "app is not installed".to_string()
                        } else {
                            "missing-app policy is skip".to_string()
                        };
                        plan.steps.push(RestoreStep::Skip {
                            app_id: p.app_id.clone(),
                            reason,
                        });
                    }
                }
            }
        }
    }

    // Overlap resolution over the final targets, per
    // workspace+monitor. A window counts as heavily
    // overlapping when >50% of the smaller window is covered.
    for i in 0..placed.len() {
        for j in (i + 1)..placed.len() {
            let (_, ws_i, mon_i, rect_i, casc_i) = placed[i];
            let (step_j, ws_j, mon_j, rect_j, casc_j) = placed[j];
            if ws_i != ws_j || mon_i != mon_j {
                continue;
            }
            let smaller = rect_i.area().min(rect_j.area());
            if smaller <= 0 || overlap_area(rect_i, rect_j) * 2 <= smaller {
                continue;
            }
            if options.resolve_overlaps && casc_j {
                let work_area = monitors[mon_j].work_area;
                let mut shifted = rect_j;
                for _ in 0..16 {
                    shifted = Geo::new(
                        shifted.x + CASCADE_STEP,
                        shifted.y + CASCADE_STEP,
                        shifted.w,
                        shifted.h,
                    )
                    .clamped_inside(work_area);
                    if overlap_area(rect_i, shifted) * 2 <= smaller
                        || (shifted.x == rect_j.x && shifted.y == rect_j.y)
                    {
                        break;
                    }
                }
                if shifted != rect_j {
                    plan.warnings.push(format!(
                        "{:?} overlapped another window; cascaded to {},{}",
                        plan.steps[step_j].app_id(),
                        shifted.x,
                        shifted.y
                    ));
                    match &mut plan.steps[step_j] {
                        RestoreStep::MoveWindow { target, .. }
                        | RestoreStep::LaunchApp { target, .. } => *target = shifted,
                        _ => {}
                    }
                    placed[j].3 = shifted;
                    continue;
                }
            }
            let _ = casc_i;
            plan.warnings.push(format!(
                "{:?} overlaps another window on workspace {ws_j} (kept as saved)",
                plan.steps[step_j].app_id()
            ));
        }
    }

    if let Some((window_id, app_id)) = focus {
        plan.steps
            .push(RestoreStep::FocusWindow { window_id, app_id });
    }
    plan
}

/// Apply a plan's MoveWindow/Focus steps to the WM model.
/// Launch/Skip steps are the host's job (the model cannot
/// spawn apps); they are counted in the returned report.
/// Returns (moved, launched_pending, skipped).
pub fn apply_plan_to_wm(plan: &RestorePlan, wm: &mut Wm) -> (usize, usize, usize) {
    let (mut moved, mut launches, mut skips) = (0, 0, 0);
    for step in &plan.steps {
        match step {
            RestoreStep::MoveWindow {
                window_id,
                workspace,
                monitor_index,
                target,
                geometry,
                state,
                sticky,
                always_on_top,
                ..
            } => {
                // Out-of-range targets are skips, not clamps
                // to the last workspace / silent no-ops, and
                // a failed WM operation is not a "moved".
                let Some(ws_id) = wm.workspaces.get(*workspace).map(|w| w.id) else {
                    skips += 1;
                    continue;
                };
                let Some(monitor) = wm.monitors.get(*monitor_index).map(|m| m.id) else {
                    skips += 1;
                    continue;
                };
                if wm.window(*window_id).is_none() {
                    skips += 1;
                    continue;
                }
                let mut ok = wm.move_window_to_monitor(*window_id, monitor).is_ok();
                ok &= wm.move_window_to_workspace(*window_id, ws_id).is_ok();
                match geometry {
                    PlacementGeometry::Snap(zone) => {
                        ok &= wm.snap(*window_id, *zone).is_ok();
                    }
                    PlacementGeometry::Relative(_) => {
                        ok &= wm.set_floating(*window_id, true).is_ok();
                        if let Some(w) = wm.window_mut(*window_id) {
                            w.rect = *target;
                            w.restore_rect = *target;
                        }
                    }
                }
                if let Some(w) = wm.window_mut(*window_id) {
                    w.sticky = *sticky;
                    w.always_on_top = *always_on_top;
                }
                ok &= wm.set_state(*window_id, (*state).into()).is_ok();
                if ok {
                    moved += 1;
                } else {
                    skips += 1;
                }
            }
            RestoreStep::LaunchApp { .. } => launches += 1,
            RestoreStep::Skip { .. } => skips += 1,
            RestoreStep::FocusWindow { window_id, .. } => {
                wm.focus(*window_id);
            }
        }
    }
    (moved, launches, skips)
}

// ---------------------------------------------------------------- import / export

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(s: &str) -> String {
    // Decode percent-escapes as BYTES, then interpret the
    // whole result as UTF-8: pushing each byte as a `char`
    // turned `%C3%A9` into mojibake, and slicing
    // `s[i + 1..i + 3]` panicked when the bytes after `%`
    // ended inside a multi-byte char ("%a\u{e9}").
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            // Both bytes are ASCII hex, so the slice is on
            // char boundaries.
            if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn bool_str(b: bool) -> &'static str {
    if b {
        "1"
    } else {
        "0"
    }
}
fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

fn export_layout_lines(layout: &WorkspaceLayout, out: &mut String) {
    out.push_str(&format!(
        "layout\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        esc(&layout.name),
        esc(&layout.description),
        layout
            .hotkey
            .as_ref()
            .map(|h| h.canonical())
            .unwrap_or_else(|| "-".into()),
        layout.created_unix,
        layout.modified_unix,
        layout
            .last_restored_unix
            .map(|t| t.to_string())
            .unwrap_or_else(|| "-".into()),
        layout.restore_count,
    ));
    for p in &layout.placements {
        out.push_str(&format!(
            "place\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            esc(&p.app_id),
            p.title_contains
                .as_ref()
                .map(|t| esc(t))
                .unwrap_or_else(|| "-".into()),
            p.workspace,
            p.monitor.as_str(),
            p.geometry.as_str(),
            p.state.as_str(),
            bool_str(p.sticky),
            bool_str(p.always_on_top),
            p.z_order,
            bool_str(p.launch_if_missing),
            bool_str(p.focus_after_restore),
        ));
    }
    out.push_str("end\n");
}

impl LayoutStore {
    /// Export the whole store (versioned tab-separated text,
    /// same family as the WM session format).
    pub fn export_text(&self) -> String {
        let mut out = format!("{EXPORT_HEADER}\n");
        for layout in self.list() {
            export_layout_lines(layout, &mut out);
        }
        out
    }

    pub fn export_layout_text(&self, id: u64) -> Result<String, String> {
        let layout = self
            .get(id)
            .ok_or_else(|| format!("no layout with id {id}"))?;
        let mut out = format!("{EXPORT_HEADER}\n");
        export_layout_lines(layout, &mut out);
        Ok(out)
    }

    /// Save the store atomically (write temp + rename in the
    /// same directory) so a crash cannot truncate layouts.
    pub fn save_to_path(&self, path: &Path) -> std::io::Result<()> {
        crate::atomic_write_private(path, self.export_text().as_bytes())
    }

    /// Load a store file. Missing file = empty store (first
    /// run); a present-but-invalid file is an error, never a
    /// silent reset.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        // Bounded while reading: an oversized file is an
        // error, never a whole-file slurp then a cap check.
        match std::fs::File::open(path) {
            Ok(mut f) => {
                use std::io::Read;
                let mut buf = Vec::new();
                let read = f
                    .by_ref()
                    .take(1024 * 1024 + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                if read > 1024 * 1024 {
                    return Err(format!(
                        "{} is too large to be a layout store",
                        path.display()
                    ));
                }
                let text = String::from_utf8(buf)
                    .map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
                let mut store = Self::new();
                store.import_text(&text, ImportOptions::default())?;
                Ok(store)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportNamePolicy {
    /// Whole import fails if any name already exists.
    Reject,
    /// Imported copy gets " (imported)", " (imported 2)", ...
    Rename,
    /// Replace the existing layout of the same name in place
    /// (keeps its id; hotkey/stats from the file win).
    Replace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportHotkeyPolicy {
    /// Drop a conflicting imported hotkey, keep the layout.
    DropConflicting,
    /// Whole import fails on a hotkey conflict.
    Reject,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    pub names: ImportNamePolicy,
    pub hotkeys: ImportHotkeyPolicy,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            names: ImportNamePolicy::Rename,
            hotkeys: ImportHotkeyPolicy::DropConflicting,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub renamed: Vec<(String, String)>,
    pub replaced: Vec<String>,
    pub dropped_hotkeys: Vec<String>,
}

impl ImportReport {
    pub fn summary(&self) -> String {
        format!(
            "imported {} layout(s), {} renamed, {} replaced, {} hotkey(s) dropped",
            self.imported.len(),
            self.renamed.len(),
            self.replaced.len(),
            self.dropped_hotkeys.len()
        )
    }
}

/// Parse + validate exported text into layouts (ids are
/// placeholders; the store assigns real ones). Every problem
/// is collected with its line number; any error fails the
/// whole parse so imports are atomic.
pub fn parse_layouts_text(text: &str) -> Result<Vec<WorkspaceLayout>, Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let mut layouts: Vec<WorkspaceLayout> = Vec::new();
    let mut current: Option<WorkspaceLayout> = None;
    let mut lines = text.lines().enumerate();
    match lines.next() {
        Some((_, header)) if header.trim() == EXPORT_HEADER => {}
        Some((_, other)) => {
            return Err(vec![format!(
                "line 1: expected header {EXPORT_HEADER:?}, found {other:?}"
            )]);
        }
        None => return Err(vec!["empty layout file".into()]),
    }
    for (idx, line) in lines {
        let lineno = idx + 1;
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[0] {
            "layout" => {
                if current.is_some() {
                    errors.push(format!(
                        "line {lineno}: layout started before previous 'end'"
                    ));
                }
                if fields.len() != 8 {
                    errors.push(format!(
                        "line {lineno}: layout needs 8 fields, found {}",
                        fields.len()
                    ));
                    continue;
                }
                let hotkey = if fields[3] == "-" {
                    None
                } else {
                    match Hotkey::parse(fields[3]) {
                        Ok(h) => Some(h),
                        Err(e) => {
                            errors.push(format!("line {lineno}: {e}"));
                            None
                        }
                    }
                };
                let parse_i64 = |s: &str, what: &str, errors: &mut Vec<String>| -> i64 {
                    s.parse::<i64>().unwrap_or_else(|_| {
                        errors.push(format!("line {lineno}: bad {what} {s:?}"));
                        0
                    })
                };
                current = Some(WorkspaceLayout {
                    id: 0,
                    name: unesc(fields[1]),
                    description: unesc(fields[2]),
                    placements: Vec::new(),
                    hotkey,
                    created_unix: parse_i64(fields[4], "created_unix", &mut errors),
                    modified_unix: parse_i64(fields[5], "modified_unix", &mut errors),
                    last_restored_unix: if fields[6] == "-" {
                        None
                    } else {
                        Some(parse_i64(fields[6], "last_restored_unix", &mut errors))
                    },
                    restore_count: fields[7].parse::<u64>().unwrap_or_else(|_| {
                        errors.push(format!("line {lineno}: bad restore_count {:?}", fields[7]));
                        0
                    }),
                });
            }
            "place" => {
                let Some(layout) = current.as_mut() else {
                    errors.push(format!("line {lineno}: placement outside a layout"));
                    continue;
                };
                if fields.len() != 12 {
                    errors.push(format!(
                        "line {lineno}: place needs 12 fields, found {}",
                        fields.len()
                    ));
                    continue;
                }
                let workspace = fields[3].parse::<usize>().ok();
                let monitor = MonitorRef::parse(fields[4]);
                let geometry = PlacementGeometry::parse(fields[5]);
                let state = LayoutWindowState::parse(fields[6]);
                let sticky = parse_bool(fields[7]);
                let always_on_top = parse_bool(fields[8]);
                let z_order = fields[9].parse::<i32>().ok();
                let launch = parse_bool(fields[10]);
                let focus = parse_bool(fields[11]);
                match (
                    workspace,
                    monitor,
                    geometry,
                    state,
                    sticky,
                    always_on_top,
                    z_order,
                    launch,
                    focus,
                ) {
                    (
                        Some(workspace),
                        Some(monitor),
                        Some(geometry),
                        Some(state),
                        Some(sticky),
                        Some(always_on_top),
                        Some(z_order),
                        Some(launch_if_missing),
                        Some(focus_after_restore),
                    ) => layout.placements.push(Placement {
                        app_id: unesc(fields[1]),
                        title_contains: (fields[2] != "-").then(|| unesc(fields[2])),
                        workspace,
                        monitor,
                        geometry,
                        state,
                        sticky,
                        always_on_top,
                        z_order,
                        launch_if_missing,
                        focus_after_restore,
                    }),
                    _ => errors.push(format!("line {lineno}: malformed placement fields")),
                }
            }
            "end" => match current.take() {
                Some(layout) => layouts.push(layout),
                None => errors.push(format!("line {lineno}: 'end' without a layout")),
            },
            other => errors.push(format!("line {lineno}: unknown record {other:?}")),
        }
    }
    if current.is_some() {
        errors.push("last layout missing its 'end' line".into());
    }
    if layouts.len() > MAX_LAYOUTS {
        errors.push(format!(
            "file has {} layouts, limit is {MAX_LAYOUTS}",
            layouts.len()
        ));
    }
    // Per-layout validation + duplicates inside the file.
    for layout in &layouts {
        if let Err(e) = layout.validate() {
            errors.push(format!("layout {:?}: {e}", layout.name));
        }
    }
    for i in 0..layouts.len() {
        for j in (i + 1)..layouts.len() {
            if layouts[i].name.eq_ignore_ascii_case(&layouts[j].name) {
                errors.push(format!(
                    "duplicate layout name {:?} in file",
                    layouts[i].name
                ));
            }
            if layouts[i].hotkey.is_some() && layouts[i].hotkey == layouts[j].hotkey {
                errors.push(format!(
                    "hotkey {} bound to both {:?} and {:?} in file",
                    layouts[i].hotkey.as_ref().unwrap(),
                    layouts[i].name,
                    layouts[j].name
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(layouts)
    } else {
        Err(errors)
    }
}

impl LayoutStore {
    /// Import exported text atomically: parse/validate and
    /// resolve every conflict first; on any error the store
    /// is untouched.
    pub fn import_text(
        &mut self,
        text: &str,
        options: ImportOptions,
    ) -> Result<ImportReport, String> {
        let parsed = parse_layouts_text(text).map_err(|errors| errors.join("; "))?;
        // Pre-flight conflict resolution against a scratch
        // view of names/hotkeys so failure changes nothing.
        let mut report = ImportReport::default();
        let mut prepared: Vec<WorkspaceLayout> = Vec::new();
        let mut taken_names: Vec<String> = self
            .layouts
            .iter()
            .map(|l| l.name.to_ascii_lowercase())
            .collect();
        let mut taken_hotkeys: Vec<Hotkey> = self
            .layouts
            .iter()
            .filter_map(|l| l.hotkey.clone())
            .collect();
        let mut new_count = 0usize;
        for mut layout in parsed {
            let name_key = layout.name.to_ascii_lowercase();
            if taken_names.contains(&name_key) {
                match options.names {
                    ImportNamePolicy::Reject => {
                        return Err(format!("a layout named {:?} already exists", layout.name));
                    }
                    ImportNamePolicy::Rename => {
                        let original = layout.name.clone();
                        let mut candidate = format!("{original} (imported)");
                        let mut n = 2;
                        while taken_names.contains(&candidate.to_ascii_lowercase()) {
                            candidate = format!("{original} (imported {n})");
                            n += 1;
                        }
                        layout.name = validate_layout_name(&candidate)?;
                        report.renamed.push((original, layout.name.clone()));
                        taken_names.push(layout.name.to_ascii_lowercase());
                        new_count += 1;
                    }
                    ImportNamePolicy::Replace => {
                        report.replaced.push(layout.name.clone());
                        // Its old hotkey frees up for the file's.
                        if let Some(old) = self.get_by_name(&layout.name) {
                            if let Some(h) = &old.hotkey {
                                taken_hotkeys.retain(|k| k != h);
                            }
                        }
                    }
                }
            } else {
                taken_names.push(name_key);
                new_count += 1;
            }
            if let Some(hotkey) = &layout.hotkey {
                if taken_hotkeys.contains(hotkey) {
                    match options.hotkeys {
                        ImportHotkeyPolicy::Reject => {
                            return Err(format!("hotkey {hotkey} is already bound"));
                        }
                        ImportHotkeyPolicy::DropConflicting => {
                            report
                                .dropped_hotkeys
                                .push(format!("{} (from {:?})", hotkey, layout.name));
                            layout.hotkey = None;
                        }
                    }
                } else {
                    taken_hotkeys.push(hotkey.clone());
                }
            }
            report.imported.push(layout.name.clone());
            prepared.push(layout);
        }
        if self.layouts.len() + new_count > MAX_LAYOUTS {
            return Err(format!(
                "import would exceed the {MAX_LAYOUTS} layout limit"
            ));
        }
        for mut layout in prepared {
            if report.replaced.contains(&layout.name) {
                // Names are unique case-insensitively
                // everywhere else (`name_taken`, `get_by_name`,
                // the pre-flight above), so the replace target
                // must match case-insensitively too: an exact
                // match here turned importing "work" over
                // "Work" into a duplicate layout.
                if let Some(existing) = self
                    .layouts
                    .iter_mut()
                    .find(|l| l.name.eq_ignore_ascii_case(&layout.name))
                {
                    layout.id = existing.id;
                    *existing = layout;
                    continue;
                }
            }
            layout.id = self.next_id;
            self.next_id += 1;
            self.layouts.push(layout);
        }
        Ok(report)
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(x: u32, y: u32, w: u32, h: u32) -> PlacementGeometry {
        PlacementGeometry::Relative(RelativeGeo::new(x, y, w, h))
    }
    fn placement(app: &str, workspace: usize, geometry: PlacementGeometry) -> Placement {
        Placement::new(app, workspace, geometry)
    }
    fn monitors() -> Vec<MonitorProfile> {
        vec![
            MonitorProfile::new("DP-1", Geo::new(0, 0, 1920, 1040), true),
            MonitorProfile::new("HDMI-1", Geo::new(1920, 0, 1280, 720), false),
        ]
    }
    fn window(id: u64, app: &str, workspace: usize, rect: Geo) -> CurrentWindow {
        CurrentWindow {
            id,
            app_id: app.into(),
            title: format!("{app} window"),
            workspace,
            monitor_index: 0,
            rect,
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
        }
    }
    fn store_with_layout() -> (LayoutStore, u64) {
        let mut store = LayoutStore::new();
        let id = store
            .create(
                "Work",
                "editor + terminal",
                vec![
                    placement("code", 0, PlacementGeometry::Snap(SnapZone::LeftHalf)),
                    placement("terminal", 0, rel(500, 0, 500, 500)),
                    placement("browser", 1, rel(100, 100, 800, 800)),
                ],
                100,
            )
            .unwrap();
        (store, id)
    }

    #[test]
    fn relative_geometry_round_trips_and_clamps() {
        let area = Geo::new(0, 0, 1920, 1040);
        let r = RelativeGeo::from_absolute(Geo::new(960, 0, 960, 520), area);
        assert_eq!(r, RelativeGeo::new(500, 0, 500, 500));
        assert_eq!(r.to_absolute(area), Geo::new(960, 0, 960, 520));
        // Same layout on a smaller panel: proportional, inside.
        let small = Geo::new(0, 0, 1280, 720);
        let got = r.to_absolute(small);
        assert_eq!(got, Geo::new(640, 0, 640, 360));
        // Off-area capture and tiny sizes clamp, never escape.
        let edge = RelativeGeo::new(950, 950, 500, 500);
        assert!(edge.is_valid());
        let got = edge.to_absolute(area);
        assert!(got.right() <= area.right() && got.bottom() <= area.bottom());
        let tiny = RelativeGeo::new(0, 0, 10, 10).to_absolute(area);
        assert_eq!((tiny.w, tiny.h), (MIN_WINDOW_W, MIN_WINDOW_H));
        // Work area smaller than the minimum wins.
        let tiny_area = Geo::new(0, 0, 100, 80);
        assert_eq!(
            RelativeGeo::new(0, 0, 1000, 1000).to_absolute(tiny_area),
            tiny_area
        );
        // Snap zones resolve inside the work area.
        let snapped = PlacementGeometry::Snap(SnapZone::BottomRight).resolve(area, 8);
        assert!(snapped.right() <= area.right() && snapped.bottom() <= area.bottom());
        for zone in SnapZone::ALL {
            assert_eq!(snap_zone_from_key(snap_zone_key(zone)), Some(zone));
        }
    }

    #[test]
    fn hotkey_parse_canonical_reserved() {
        assert_eq!(
            Hotkey::parse("alt+ctrl+1").unwrap().canonical(),
            "Ctrl+Alt+1"
        );
        assert_eq!(
            Hotkey::parse("Super+Shift+f9").unwrap().canonical(),
            "Shift+Super+F9"
        );
        assert_eq!(
            Hotkey::parse("ctrl+space").unwrap().canonical(),
            "Ctrl+Space"
        );
        assert!(Hotkey::parse("1").is_err());
        assert!(Hotkey::parse("Ctrl+Ctrl+1").is_err());
        assert!(Hotkey::parse("Ctrl+Banana").is_err());
        assert!(Hotkey::parse("Alt+Tab").is_err());
        assert!(Hotkey::parse("ctrl+alt+delete").is_err());
        assert!(Hotkey::parse("Super+L").is_err());
    }

    #[test]
    fn store_crud_duplicate_rename_delete_hotkey() {
        let (mut store, id) = store_with_layout();
        assert_eq!(store.len(), 1);
        assert!(store.create("work", "", vec![], 101).is_err());
        assert!(store.create("  ", "", vec![], 101).is_err());
        // Update keeps id/hotkey, replaces placements.
        store
            .set_hotkey(id, Some(Hotkey::parse("Ctrl+Alt+1").unwrap()), 102)
            .unwrap();
        store
            .update(
                id,
                None,
                vec![placement("code", 0, rel(0, 0, 1000, 1000))],
                103,
            )
            .unwrap();
        assert_eq!(store.get(id).unwrap().placements.len(), 1);
        assert!(store.get(id).unwrap().hotkey.is_some());
        // Duplicate: auto name, no hotkey inheritance.
        let copy = store.duplicate(id, None, 104).unwrap();
        assert_eq!(store.get(copy).unwrap().name, "Work copy");
        assert!(store.get(copy).unwrap().hotkey.is_none());
        let copy2 = store.duplicate(id, None, 105).unwrap();
        assert_eq!(store.get(copy2).unwrap().name, "Work copy 2");
        assert!(store.duplicate(id, Some("work"), 106).is_err());
        // Hotkey conflict names the owner; lookup works.
        let err = store
            .set_hotkey(copy, Some(Hotkey::parse("alt+ctrl+1").unwrap()), 107)
            .unwrap_err();
        assert!(err.contains("Work"), "{err}");
        assert_eq!(
            store
                .find_by_hotkey(&Hotkey::parse("Ctrl+Alt+1").unwrap())
                .unwrap()
                .id,
            id
        );
        // Rename + restore stats + delete clears active.
        store.rename(copy, "Focus", 108).unwrap();
        assert!(store.rename(copy, "WORK", 109).is_err());
        store.mark_restored(id, 110).unwrap();
        assert_eq!(store.active().unwrap().id, id);
        assert_eq!(store.get(id).unwrap().restore_count, 1);
        store.delete(id).unwrap();
        assert!(store.active().is_none());
        assert!(store.delete(id).is_err());
        assert_eq!(store.list()[0].name, "Focus");
    }

    #[test]
    fn capture_from_wm_keeps_snap_and_focus() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        let a = wm.add_window("Editor", "code", ws, mon).unwrap();
        let b = wm.add_window("Term", "terminal", ws, mon).unwrap();
        wm.snap(a, SnapZone::LeftHalf).unwrap();
        wm.set_floating(b, true).unwrap();
        if let Some(w) = wm.window_mut(b) {
            w.rect = Geo::new(960, 0, 960, 520);
        }
        wm.focus(b);
        let mut store = LayoutStore::new();
        let id = store.capture_from_wm(&wm, "Captured", "", 200).unwrap();
        let layout = store.get(id).unwrap();
        assert_eq!(layout.placements.len(), 2);
        let code = &layout.placements[0];
        assert_eq!(code.geometry, PlacementGeometry::Snap(SnapZone::LeftHalf));
        assert_eq!(code.monitor, MonitorRef::Primary);
        let term = &layout.placements[1];
        assert!(term.focus_after_restore);
        match term.geometry {
            PlacementGeometry::Relative(r) => assert_eq!(r.x_milli, 500),
            other => panic!("expected relative, got {other:?}"),
        }
    }

    #[test]
    fn diff_added_removed_changed_unchanged() {
        let a = vec![
            placement("code", 0, rel(0, 0, 500, 1000)),
            placement("terminal", 0, rel(500, 0, 500, 500)),
            placement("browser", 1, rel(0, 0, 1000, 1000)),
        ];
        let b = vec![
            placement("code", 0, rel(0, 0, 500, 1000)),
            placement("terminal", 1, rel(500, 0, 500, 1000)),
            placement("mail", 1, rel(0, 0, 500, 500)),
        ];
        let diff = diff_placements(&a, &b);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].app_id, "mail");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].app_id, "browser");
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c.contains("workspace")));
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c.contains("geometry")));
        assert!(!diff.is_empty());
        assert!(diff_placements(&a, &a).is_empty());
        // Duplicate apps match by occurrence, not collapse.
        let dup_a = vec![
            placement("term", 0, rel(0, 0, 500, 500)),
            placement("term", 0, rel(500, 0, 500, 500)),
        ];
        let dup_b = vec![placement("term", 0, rel(0, 0, 500, 500))];
        let diff = diff_placements(&dup_a, &dup_b);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.removed.len(), 1);
    }

    #[test]
    fn planner_moves_launches_skips_and_focuses() {
        let (store, id) = store_with_layout();
        let mut layout = store.get(id).unwrap().clone();
        layout.placements[0].focus_after_restore = true;
        let current = vec![window(10, "code", 1, Geo::new(100, 100, 800, 600))];
        let installed: BTreeSet<String> = ["terminal".to_string()].into_iter().collect();
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions::default(),
        );
        assert_eq!(plan.moves(), 1);
        assert_eq!(plan.launches(), 1);
        assert_eq!(plan.skips(), 1); // browser not installed
        assert!(matches!(
            plan.steps.last(),
            Some(RestoreStep::FocusWindow { window_id: 10, .. })
        ));
        // Move target is the left-half snap rect on monitor 0.
        match &plan.steps[0] {
            RestoreStep::MoveWindow {
                workspace, target, ..
            } => {
                assert_eq!(*workspace, 0);
                assert!(target.x <= 8 && target.w < 1000);
            }
            other => panic!("expected move, got {other:?}"),
        }
        // Skip policy: nothing launches.
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions {
                missing: MissingAppPolicy::Skip,
                ..RestoreOptions::default()
            },
        );
        assert_eq!(plan.launches(), 0);
        assert_eq!(plan.skips(), 2);
        // Report-only: missing apps are warnings, not steps.
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions {
                missing: MissingAppPolicy::ReportOnly,
                ..RestoreOptions::default()
            },
        );
        assert_eq!(plan.skips(), 0);
        assert_eq!(plan.warnings.len(), 2);
        // launch_if_missing=false is honoured even if installed.
        layout.placements[1].launch_if_missing = false;
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &installed,
            RestoreOptions::default(),
        );
        assert_eq!(plan.launches(), 0);
        assert!(plan
            .steps
            .iter()
            .any(|s| matches!(s, RestoreStep::Skip { reason, .. } if reason.contains("launch-if-missing"))));
    }

    #[test]
    fn planner_monitor_fallback_workspace_clamp_title_match() {
        let mut layout = WorkspaceLayout {
            id: 7,
            name: "Docked".into(),
            description: String::new(),
            placements: vec![{
                let mut p = placement("term", 9, rel(0, 0, 500, 500));
                p.monitor = MonitorRef::Named("DP-9".into());
                p.title_contains = Some("build".into());
                p
            }],
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        };
        let mut wrong = window(1, "term", 0, Geo::new(0, 0, 400, 300));
        wrong.title = "term shell".into();
        let mut right = window(2, "term", 0, Geo::new(0, 0, 400, 300));
        right.title = "term build log".into();
        let plan = plan_restore(
            &layout,
            &[wrong, right],
            &monitors(),
            &BTreeSet::new(),
            RestoreOptions {
                workspace_count: 2,
                ..RestoreOptions::default()
            },
        );
        assert_eq!(plan.moves(), 1);
        match &plan.steps[0] {
            RestoreStep::MoveWindow {
                window_id,
                workspace,
                monitor_index,
                ..
            } => {
                assert_eq!(*window_id, 2);
                assert_eq!(*workspace, 1);
                assert_eq!(*monitor_index, 0);
            }
            other => panic!("expected move, got {other:?}"),
        }
        assert!(plan.warnings.iter().any(|w| w.contains("DP-9")));
        assert!(plan.warnings.iter().any(|w| w.contains("workspace 9")));
        // No monitors: everything skips with a reason.
        layout.placements[0].title_contains = None;
        let plan = plan_restore(
            &layout,
            &[],
            &[],
            &BTreeSet::new(),
            RestoreOptions::default(),
        );
        assert_eq!(plan.skips(), 1);
    }

    #[test]
    fn planner_resolves_overlaps_by_cascading() {
        let layout = WorkspaceLayout {
            id: 1,
            name: "Stack".into(),
            description: String::new(),
            placements: vec![
                placement("a", 0, rel(100, 100, 600, 600)),
                placement("b", 0, rel(100, 100, 600, 600)),
                placement("c", 0, PlacementGeometry::Snap(SnapZone::Maximize)),
            ],
            hotkey: None,
            created_unix: 0,
            modified_unix: 0,
            last_restored_unix: None,
            restore_count: 0,
        };
        let current = vec![
            window(1, "a", 0, Geo::new(0, 0, 100, 100)),
            window(2, "b", 0, Geo::new(0, 0, 100, 100)),
            window(3, "c", 0, Geo::new(0, 0, 100, 100)),
        ];
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &BTreeSet::new(),
            RestoreOptions::default(),
        );
        let targets: Vec<Geo> = plan
            .steps
            .iter()
            .filter_map(|s| match s {
                RestoreStep::MoveWindow { target, .. } => Some(*target),
                _ => None,
            })
            .collect();
        assert_ne!(targets[0], targets[1], "b cascaded away from a");
        assert!(plan.warnings.iter().any(|w| w.contains("cascaded")));
        // Snap/maximized overlap is warned, not moved.
        assert!(plan.warnings.iter().any(|w| w.contains("kept as saved")));
        // With resolution off, targets stay as saved + warning.
        let plan = plan_restore(
            &layout,
            &current,
            &monitors(),
            &BTreeSet::new(),
            RestoreOptions {
                resolve_overlaps: false,
                ..RestoreOptions::default()
            },
        );
        let targets: Vec<Geo> = plan
            .steps
            .iter()
            .filter_map(|s| match s {
                RestoreStep::MoveWindow { target, .. } => Some(*target),
                _ => None,
            })
            .collect();
        assert_eq!(targets[0], targets[1]);
    }

    #[test]
    fn apply_plan_to_wm_moves_and_reports() {
        let mut wm = Wm::new();
        let ws0 = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        let a = wm.add_window("Editor", "code", ws0, mon).unwrap();
        let (store, id) = store_with_layout();
        let layout = store.get(id).unwrap();
        let current = vec![window(a, "code", 0, Geo::new(0, 0, 100, 100))];
        let mons = vec![MonitorProfile::new(
            "Primary",
            wm.monitors[0].work_area,
            true,
        )];
        let installed: BTreeSet<String> = ["terminal".to_string()].into_iter().collect();
        let plan = plan_restore(
            layout,
            &current,
            &mons,
            &installed,
            RestoreOptions::default(),
        );
        let (moved, launches, skips) = apply_plan_to_wm(&plan, &mut wm);
        assert_eq!((moved, launches, skips), (1, 1, 1));
        assert_eq!(
            wm.window(a).unwrap().placement,
            WmPlacement::Snapped(SnapZone::LeftHalf)
        );
    }

    #[test]
    fn export_import_round_trip_and_policies() {
        let (mut store, id) = store_with_layout();
        store
            .set_hotkey(id, Some(Hotkey::parse("Ctrl+Alt+1").unwrap()), 101)
            .unwrap();
        store.mark_restored(id, 102).unwrap();
        let text = store.export_text();
        assert!(text.starts_with(EXPORT_HEADER));
        let mut fresh = LayoutStore::new();
        let report = fresh.import_text(&text, ImportOptions::default()).unwrap();
        assert_eq!(report.imported, vec!["Work".to_string()]);
        let imported = fresh.get_by_name("work").unwrap();
        assert_eq!(imported.placements.len(), 3);
        assert_eq!(imported.hotkey.as_ref().unwrap().canonical(), "Ctrl+Alt+1");
        assert_eq!(imported.restore_count, 1);
        assert_eq!(fresh.export_text(), text);
        // Re-import with default policies: renamed, hotkey dropped.
        let report = fresh.import_text(&text, ImportOptions::default()).unwrap();
        assert_eq!(report.renamed.len(), 1);
        assert_eq!(report.dropped_hotkeys.len(), 1);
        assert!(fresh
            .get_by_name("Work (imported)")
            .unwrap()
            .hotkey
            .is_none());
        // Reject policies fail atomically.
        let before = fresh.len();
        assert!(fresh
            .import_text(
                &text,
                ImportOptions {
                    names: ImportNamePolicy::Reject,
                    hotkeys: ImportHotkeyPolicy::Reject,
                },
            )
            .is_err());
        assert_eq!(fresh.len(), before);
        // Replace keeps the id, takes file contents.
        let original_id = fresh.get_by_name("Work").unwrap().id;
        let report = fresh
            .import_text(
                &text,
                ImportOptions {
                    names: ImportNamePolicy::Replace,
                    hotkeys: ImportHotkeyPolicy::DropConflicting,
                },
            )
            .unwrap();
        assert_eq!(report.replaced, vec!["Work".to_string()]);
        assert_eq!(fresh.get_by_name("Work").unwrap().id, original_id);
    }

    #[test]
    fn import_validation_rejects_corrupt_files_atomically() {
        let mut store = LayoutStore::new();
        for bad in [
            "",
            "nonsense\n",
            "crabby-workspace-layouts\t99\n",
            // placement outside layout
            "crabby-workspace-layouts\t1\nplace\ta\t-\t0\tprimary\trel:0,0,500,500\tnormal\t0\t0\t0\t1\t0\nend\n",
            // geometry out of range
            "crabby-workspace-layouts\t1\nlayout\tX\t\t-\t0\t0\t-\t0\nplace\ta\t-\t0\tprimary\trel:0,0,5000,500\tnormal\t0\t0\t0\t1\t0\nend\n",
            // reserved hotkey
            "crabby-workspace-layouts\t1\nlayout\tX\t\tAlt+Tab\t0\t0\t-\t0\nend\n",
            // duplicate names in file
            "crabby-workspace-layouts\t1\nlayout\tX\t\t-\t0\t0\t-\t0\nend\nlayout\tx\t\t-\t0\t0\t-\t0\nend\n",
            // missing end
            "crabby-workspace-layouts\t1\nlayout\tX\t\t-\t0\t0\t-\t0\n",
            // unknown record
            "crabby-workspace-layouts\t1\nbogus\t1\n",
        ] {
            assert!(
                store.import_text(bad, ImportOptions::default()).is_err(),
                "should reject: {bad:?}"
            );
            assert!(store.is_empty());
        }
        // Escaping: tabs/percent in names survive a round trip.
        let mut store = LayoutStore::new();
        store.create("50% done", "a\tb", vec![], 1).unwrap();
        let text = store.export_text();
        let mut fresh = LayoutStore::new();
        fresh.import_text(&text, ImportOptions::default()).unwrap();
        assert_eq!(fresh.list()[0].name, "50% done");
        assert_eq!(fresh.list()[0].description, "a\tb");
    }

    #[test]
    fn save_load_path_round_trip_and_missing_file() {
        let dir = std::env::temp_dir().join(format!("crabby-layouts-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("layouts.txt");
        let _ = std::fs::remove_file(&path);
        assert!(LayoutStore::load_from_path(&path).unwrap().is_empty());
        let (store, _) = store_with_layout();
        store.save_to_path(&path).unwrap();
        let loaded = LayoutStore::load_from_path(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        std::fs::write(&path, "garbage").unwrap();
        assert!(LayoutStore::load_from_path(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn unesc_percent_before_multibyte_never_panics_and_decodes_utf8() {
        assert_eq!(unesc("%a\u{e9}"), "%a\u{e9}");
        // Percent-escaped UTF-8 decodes to one char, not mojibake.
        assert_eq!(unesc("caf%C3%A9"), "caf\u{e9}");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_import_replace_case_variant_name_replaces_not_duplicates() {
        let mut store = LayoutStore::new();
        let id = store.create("Work", "", Vec::new(), 100).unwrap();
        let text = store.export_text().replace("Work", "work");
        let report = store
            .import_text(
                &text,
                ImportOptions {
                    names: ImportNamePolicy::Replace,
                    hotkeys: ImportHotkeyPolicy::DropConflicting,
                },
            )
            .unwrap();
        assert_eq!(report.replaced.len(), 1);
        assert_eq!(store.len(), 1, "case-variant replace duplicated the layout");
        assert_eq!(store.get_by_name("WORK").unwrap().id, id, "id retained");
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_forged_relative_geo_no_overflow() {
        let g = RelativeGeo {
            x_milli: u32::MAX,
            y_milli: 0,
            w_milli: 1,
            h_milli: 1,
        };
        assert!(!g.is_valid());
        let abs = g.to_absolute(Geo::new(0, 0, 1920, 1080));
        assert!(abs.x >= 0 && abs.x + abs.w <= 1920, "{abs:?}");
        let rel = RelativeGeo::from_absolute(
            Geo::new(i32::MAX, i32::MAX, 100, 100),
            Geo::new(i32::MIN, i32::MIN, 1920, 1080),
        );
        assert!(rel.is_valid(), "{rel:?}");
    }
}

#[cfg(test)]
mod proof7c_tests {
    use super::*;
    #[test]
    fn proof7_apply_plan_out_of_range_targets_are_skips_not_moves() {
        let mut wm = Wm::new();
        let ws0 = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        let a = wm.add_window("Editor", "code", ws0, mon).unwrap();
        let step = |workspace, monitor_index| RestoreStep::MoveWindow {
            window_id: a,
            app_id: "code".into(),
            workspace,
            monitor_index,
            target: Geo::new(0, 0, 800, 600),
            geometry: PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 500)),
            state: LayoutWindowState::Normal,
            sticky: false,
            always_on_top: false,
        };
        let plan = RestorePlan {
            layout_id: 1,
            layout_name: "x".into(),
            steps: vec![step(999, 0), step(0, 999)],
            warnings: Vec::new(),
        };
        let (moved, _, skips) = apply_plan_to_wm(&plan, &mut wm);
        assert_eq!((moved, skips), (0, 2));
        assert_eq!(wm.window(a).unwrap().workspace, ws0);
    }
}
