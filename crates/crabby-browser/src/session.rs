//! Tab and session model: per-tab back/forward stacks, pinning,
//! tab groups (named/colored/collapsible, Leap-8), zoom,
//! recently-closed restore, and a line-based session format for
//! restore-on-launch. No rendering or network here — a tab is
//! navigation state only until the web engine exists.

use crate::url::InternalPage;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavEntry {
    pub url: String,
    pub title: String,
}

impl NavEntry {
    pub fn new(url: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            title: title.into(),
        }
    }
}

/// Load state: external pages start in `NoEngine` (not fetched
/// yet); the shell moves them to `Ready` after the engine slice
/// renders them, or `Blocked` when loading fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadState {
    /// Internal page rendered by the shell.
    Ready,
    /// External URL recorded; engine has not loaded it yet.
    NoEngine,
    /// Address was refused (see message on the tab).
    Blocked,
}

#[derive(Clone, Debug)]
pub struct Tab {
    pub id: u64,
    pub current: NavEntry,
    pub back: Vec<NavEntry>,
    pub forward: Vec<NavEntry>,
    pub pinned: bool,
    pub zoom: f32,
    /// Page scroll offset, restored on tab switch / relaunch.
    pub scroll: f32,
    pub load_state: LoadState,
    pub reload_count: u32,
    pub notice: Option<String>,
    /// Tab group this tab belongs to, if any (Leap-8). Pinned
    /// tabs are never grouped, matching Chrome/Edge.
    pub group_id: Option<u64>,
}

/// Tab-group colors (the Chrome/Edge palette). `rgb` is the
/// chip/underline color the shell paints in every theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupColor {
    Grey,
    Blue,
    Red,
    Yellow,
    Green,
    Pink,
    Purple,
    Cyan,
}

impl GroupColor {
    pub const ALL: [GroupColor; 8] = [
        GroupColor::Grey,
        GroupColor::Blue,
        GroupColor::Red,
        GroupColor::Yellow,
        GroupColor::Green,
        GroupColor::Pink,
        GroupColor::Purple,
        GroupColor::Cyan,
    ];
    pub fn name(self) -> &'static str {
        match self {
            GroupColor::Grey => "grey",
            GroupColor::Blue => "blue",
            GroupColor::Red => "red",
            GroupColor::Yellow => "yellow",
            GroupColor::Green => "green",
            GroupColor::Pink => "pink",
            GroupColor::Purple => "purple",
            GroupColor::Cyan => "cyan",
        }
    }
    pub fn from_name(name: &str) -> Option<GroupColor> {
        GroupColor::ALL
            .iter()
            .copied()
            .find(|c| c.name() == name.trim().to_ascii_lowercase())
    }
    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            GroupColor::Grey => (0x5f, 0x63, 0x68),
            GroupColor::Blue => (0x1a, 0x73, 0xe8),
            GroupColor::Red => (0xd9, 0x30, 0x25),
            GroupColor::Yellow => (0xf9, 0xab, 0x00),
            GroupColor::Green => (0x18, 0x80, 0x38),
            GroupColor::Pink => (0xd0, 0x18, 0x84),
            GroupColor::Purple => (0x93, 0x34, 0xe6),
            GroupColor::Cyan => (0x12, 0x97, 0xb8),
        }
    }
    /// Next palette color, for auto-assigning new groups.
    pub fn next(self) -> GroupColor {
        let pos = GroupColor::ALL.iter().position(|c| *c == self).unwrap_or(0);
        GroupColor::ALL[(pos + 1) % GroupColor::ALL.len()]
    }
}

/// A named, colored, collapsible set of tabs (Leap-8). The name
/// may be empty (chip shows the member count); membership lives
/// on each tab's `group_id`, so a group with no members is
/// pruned rather than persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabGroup {
    pub id: u64,
    pub name: String,
    pub color: GroupColor,
    pub collapsed: bool,
}

impl TabGroup {
    /// Chip label: the name, or the color when unnamed.
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            format!("{} group", self.color.name())
        } else {
            self.name.clone()
        }
    }
}

/// One cell of the tab strip, in paint order: a group chip
/// (before its first member) or a tab. Collapsed groups emit
/// only their chip, except the active tab stays visible so the
/// current page never vanishes from the strip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripItem {
    Group(u64),
    Tab(usize),
}

pub const MAX_GROUPS: usize = 50;
pub const MAX_GROUP_NAME_CHARS: usize = 64;

/// Group names are user/agent text rendered in chrome: strip
/// control characters, trim, and cap the length.
pub fn sanitize_group_name(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(MAX_GROUP_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

impl Tab {
    pub fn new(id: u64, entry: NavEntry) -> Self {
        let load_state = if entry.url.starts_with("crabby://") {
            LoadState::Ready
        } else {
            LoadState::NoEngine
        };
        Self {
            id,
            current: entry,
            back: Vec::new(),
            forward: Vec::new(),
            pinned: false,
            zoom: 1.0,
            scroll: 0.0,
            load_state,
            reload_count: 0,
            notice: None,
            group_id: None,
        }
    }

    pub fn start_page(id: u64) -> Self {
        Self::new(
            id,
            NavEntry::new(InternalPage::Start.url(), InternalPage::Start.title()),
        )
    }

    pub fn title(&self) -> &str {
        if self.current.title.is_empty() {
            &self.current.url
        } else {
            &self.current.title
        }
    }

    pub fn can_go_back(&self) -> bool {
        !self.back.is_empty()
    }
    pub fn can_go_forward(&self) -> bool {
        !self.forward.is_empty()
    }

    /// Navigate, pushing the current entry onto the back stack.
    /// Navigating to the same URL is a reload, not a new entry.
    pub fn navigate(&mut self, entry: NavEntry) {
        if entry.url == self.current.url {
            self.current.title = entry.title;
            self.reload();
            return;
        }
        let old = std::mem::replace(&mut self.current, entry);
        self.scroll = 0.0;
        self.back.push(old);
        if self.back.len() > MAX_TAB_STACK {
            self.back.remove(0);
        }
        self.forward.clear();
        self.notice = None;
        self.load_state = if self.current.url.starts_with("crabby://") {
            LoadState::Ready
        } else {
            LoadState::NoEngine
        };
    }

    pub fn go_back(&mut self) -> Option<&NavEntry> {
        let prev = self.back.pop()?;
        let cur = std::mem::replace(&mut self.current, prev);
        self.forward.push(cur);
        self.refresh_load_state();
        Some(&self.current)
    }

    pub fn go_forward(&mut self) -> Option<&NavEntry> {
        let next = self.forward.pop()?;
        let cur = std::mem::replace(&mut self.current, next);
        self.back.push(cur);
        self.refresh_load_state();
        Some(&self.current)
    }

    fn refresh_load_state(&mut self) {
        self.notice = None;
        self.load_state = if self.current.url.starts_with("crabby://") {
            LoadState::Ready
        } else {
            LoadState::NoEngine
        };
    }

    pub fn reload(&mut self) {
        self.reload_count = self.reload_count.saturating_add(1);
    }

    pub fn set_zoom(&mut self, zoom: f32) {
        // NaN/inf from a corrupt profile must not poison layout.
        self.zoom = if zoom.is_finite() {
            zoom.clamp(0.25, 5.0)
        } else {
            1.0
        };
    }
    /// Standard browser zoom ladder (percent).
    pub fn zoom_in(&mut self) {
        self.zoom = ZOOM_LADDER
            .iter()
            .chain(ZOOM_LADDER_HIGH.iter())
            .copied()
            .find(|z| *z > self.zoom + 0.001)
            .unwrap_or(5.0);
    }
    pub fn zoom_out(&mut self) {
        self.zoom = ZOOM_LADDER_HIGH
            .iter()
            .chain(ZOOM_LADDER.iter())
            .rev()
            .copied()
            .find(|z| *z < self.zoom - 0.001)
            .unwrap_or(0.25);
    }
    pub fn zoom_label(&self) -> String {
        format!("{:.0}%", self.zoom * 100.0)
    }
}

pub const MAX_RECENTLY_CLOSED: usize = 25;
/// Hard cap on restored/open tabs and per-tab history stack,
/// so a corrupt profile or runaway agent cannot allocate
/// unbounded session state.
pub const MAX_TABS: usize = 200;
pub const MAX_TAB_STACK: usize = 100;
pub const ZOOM_LADDER: [f32; 13] = [
    0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0,
];
/// Extended ladder above 200% (Ctrl+plus keeps going).
pub const ZOOM_LADDER_HIGH: [f32; 4] = [2.5, 3.0, 4.0, 5.0];

#[derive(Clone, Debug)]
pub struct Session {
    tabs: Vec<Tab>,
    active: usize,
    next_id: u64,
    recently_closed: Vec<Tab>,
    groups: Vec<TabGroup>,
    next_group_id: u64,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        let mut s = Self {
            tabs: Vec::new(),
            active: 0,
            next_id: 1,
            recently_closed: Vec::new(),
            groups: Vec::new(),
            next_group_id: 1,
        };
        s.open_start_tab();
        s
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    pub fn tabs(&self) -> &[Tab] {
        &self.tabs
    }
    pub fn active_index(&self) -> usize {
        self.active
    }
    pub fn active(&self) -> &Tab {
        &self.tabs[self.active]
    }
    pub fn active_mut(&mut self) -> &mut Tab {
        &mut self.tabs[self.active]
    }

    pub fn open_start_tab(&mut self) -> usize {
        let id = self.alloc_id();
        self.tabs.push(Tab::start_page(id));
        self.active = self.tabs.len() - 1;
        self.active
    }

    pub fn open_tab(&mut self, entry: NavEntry, activate: bool) -> usize {
        let id = self.alloc_id();
        // New tabs open right of the active tab, like Edge/Chrome,
        // and join the active tab's group when it has one.
        let group_id = self.tabs.get(self.active).and_then(|t| t.group_id);
        let at = (self.active + 1).min(self.tabs.len());
        let mut tab = Tab::new(id, entry);
        tab.group_id = group_id;
        self.tabs.insert(at, tab);
        if activate {
            self.active = at;
        } else if at <= self.active {
            self.active += 1;
        }
        at
    }

    pub fn duplicate_active(&mut self) -> usize {
        let entry = self.active().current.clone();
        let zoom = self.active().zoom;
        let idx = self.open_tab(entry, true);
        self.tabs[idx].zoom = zoom;
        idx
    }

    /// Close a tab. Closing the last tab leaves a fresh start tab
    /// (the shell stays open); the closed tab is restorable either
    /// way. Returns the closed tab's title.
    pub fn close_tab(&mut self, index: usize) -> Option<String> {
        if index >= self.tabs.len() {
            return None;
        }
        let closed = self.tabs.remove(index);
        let title = closed.title().to_string();
        self.recently_closed.push(closed);
        if self.recently_closed.len() > MAX_RECENTLY_CLOSED {
            self.recently_closed.remove(0);
        }
        if self.tabs.is_empty() {
            let id = self.alloc_id();
            self.tabs.push(Tab::start_page(id));
            self.active = 0;
        } else if index < self.active {
            self.active -= 1;
        } else if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        }
        self.prune_empty_groups();
        Some(title)
    }

    pub fn restore_closed(&mut self) -> Option<usize> {
        let mut tab = self.recently_closed.pop()?;
        tab.id = self.alloc_id();
        if tab
            .group_id
            .is_some_and(|g| !self.groups.iter().any(|x| x.id == g))
        {
            tab.group_id = None;
        }
        let at = (self.active + 1).min(self.tabs.len());
        self.tabs.insert(at, tab);
        self.active = at;
        Some(at)
    }

    pub fn recently_closed_titles(&self) -> Vec<String> {
        self.recently_closed
            .iter()
            .rev()
            .map(|t| t.title().to_string())
            .collect()
    }

    pub fn activate(&mut self, index: usize) {
        if index < self.tabs.len() {
            self.active = index;
        }
    }

    pub fn cycle(&mut self, delta: isize) {
        let n = self.tabs.len() as isize;
        if n == 0 {
            return;
        }
        self.active = (self.active as isize + delta).rem_euclid(n) as usize;
    }

    /// Pin/unpin, keeping pinned tabs grouped at the left in their
    /// existing relative order. Returns the tab's new index.
    pub fn toggle_pin(&mut self, index: usize) -> Option<usize> {
        if index >= self.tabs.len() {
            return None;
        }
        let active_id = self.active().id;
        self.tabs[index].pinned = !self.tabs[index].pinned;
        if self.tabs[index].pinned {
            // Pinned tabs are never grouped (Chrome/Edge rule).
            self.tabs[index].group_id = None;
        }
        let id = self.tabs[index].id;
        // Stable partition: pinned first.
        self.tabs.sort_by_key(|t| !t.pinned);
        self.active = self
            .tabs
            .iter()
            .position(|t| t.id == active_id)
            .unwrap_or(0);
        self.prune_empty_groups();
        self.tabs.iter().position(|t| t.id == id)
    }

    /// Close every tab except `keep` (pinned tabs survive, as in
    /// Edge/Chrome). Closed tabs stay restorable. Returns count.
    pub fn close_others(&mut self, keep: usize) -> usize {
        if keep >= self.tabs.len() {
            return 0;
        }
        let keep_id = self.tabs[keep].id;
        let mut closed = 0;
        let mut i = 0;
        while i < self.tabs.len() {
            if self.tabs[i].id != keep_id && !self.tabs[i].pinned {
                let tab = self.tabs.remove(i);
                self.recently_closed.push(tab);
                closed += 1;
            } else {
                i += 1;
            }
        }
        while self.recently_closed.len() > MAX_RECENTLY_CLOSED {
            self.recently_closed.remove(0);
        }
        self.active = self.tabs.iter().position(|t| t.id == keep_id).unwrap_or(0);
        self.prune_empty_groups();
        closed
    }

    /// Close unpinned tabs to the right of `index`. Returns count.
    pub fn close_to_right(&mut self, index: usize) -> usize {
        let mut closed = 0;
        let mut i = index + 1;
        while i < self.tabs.len() {
            if self.tabs[i].pinned {
                i += 1;
            } else {
                let tab = self.tabs.remove(i);
                self.recently_closed.push(tab);
                closed += 1;
            }
        }
        while self.recently_closed.len() > MAX_RECENTLY_CLOSED {
            self.recently_closed.remove(0);
        }
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len().saturating_sub(1);
        }
        self.prune_empty_groups();
        closed
    }

    /// Recently closed tabs, most recent first: (title, url).
    pub fn recently_closed(&self) -> Vec<(String, String)> {
        self.recently_closed
            .iter()
            .rev()
            .map(|t| (t.title().to_string(), t.current.url.clone()))
            .collect()
    }

    /// Restore the `n`th most recently closed tab (0 = latest).
    pub fn restore_closed_at(&mut self, n: usize) -> Option<usize> {
        if n >= self.recently_closed.len() {
            return None;
        }
        let idx = self.recently_closed.len() - 1 - n;
        let mut tab = self.recently_closed.remove(idx);
        tab.id = self.alloc_id();
        if tab
            .group_id
            .is_some_and(|g| !self.groups.iter().any(|x| x.id == g))
        {
            tab.group_id = None;
        }
        let at = (self.active + 1).min(self.tabs.len());
        self.tabs.insert(at, tab);
        self.active = at;
        Some(at)
    }

    /// Tab search: indices whose title or URL contains `query`
    /// (case-insensitive). Empty query matches every tab.
    pub fn search_tabs(&self, query: &str) -> Vec<usize> {
        let q = query.trim().to_lowercase();
        self.tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| {
                q.is_empty()
                    || t.title().to_lowercase().contains(&q)
                    || t.current.url.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn move_tab(&mut self, from: usize, to: usize) {
        if from >= self.tabs.len() || to >= self.tabs.len() || from == to {
            return;
        }
        let active_id = self.active().id;
        let tab = self.tabs.remove(from);
        self.tabs.insert(to, tab);
        self.active = self
            .tabs
            .iter()
            .position(|t| t.id == active_id)
            .unwrap_or(0);
    }

    /// Leap-17: move a set of tabs (by id, strip order kept)
    /// as one block to `insert_at`, an index into the strip
    /// *after* the block is removed. Pinned tabs in `ids` are
    /// left in place (they never drag), unknown ids are
    /// skipped, and the block never lands inside the pinned
    /// block. Returns the block's first index, or None when
    /// nothing moved.
    pub fn move_block(&mut self, ids: &[u64], insert_at: usize) -> Option<usize> {
        let active_id = self.active().id;
        let mut block: Vec<Tab> = Vec::new();
        let mut rest: Vec<Tab> = Vec::new();
        for tab in self.tabs.drain(..) {
            if !tab.pinned && ids.contains(&tab.id) && !block.iter().any(|t: &Tab| t.id == tab.id) {
                block.push(tab);
            } else {
                rest.push(tab);
            }
        }
        if block.is_empty() {
            self.tabs = rest;
            return None;
        }
        let first_unpinned = rest.iter().take_while(|t| t.pinned).count();
        let at = insert_at.clamp(first_unpinned, rest.len());
        let tail: Vec<Tab> = rest.split_off(at);
        rest.extend(block);
        rest.extend(tail);
        self.tabs = rest;
        self.active = self
            .tabs
            .iter()
            .position(|t| t.id == active_id)
            .unwrap_or(0);
        Some(at)
    }

    /// Leap-17 tear-off: remove tabs by id *without* putting
    /// them in recently-closed (they live on in the new
    /// window). Pinned/unknown ids are skipped. Removing
    /// every tab leaves a fresh start tab so this window
    /// stays usable. Returns the removed tabs in strip order.
    pub fn take_tabs(&mut self, ids: &[u64]) -> Vec<Tab> {
        let active_id = self.active().id;
        let mut taken: Vec<Tab> = Vec::new();
        let mut rest: Vec<Tab> = Vec::new();
        for tab in self.tabs.drain(..) {
            if !tab.pinned && ids.contains(&tab.id) && !taken.iter().any(|t: &Tab| t.id == tab.id) {
                taken.push(tab);
            } else {
                rest.push(tab);
            }
        }
        if taken.is_empty() {
            self.tabs = rest;
            return taken;
        }
        self.tabs = rest;
        if self.tabs.is_empty() {
            let id = self.alloc_id();
            self.tabs.push(Tab::start_page(id));
            self.active = 0;
        } else {
            self.active = self
                .tabs
                .iter()
                .position(|t| t.id == active_id)
                .unwrap_or_else(|| self.active.min(self.tabs.len() - 1));
        }
        self.prune_empty_groups();
        taken
    }

    /// Leap-17 tear-off import: restore zoom/scroll and the
    /// back/forward stacks onto a just-opened tab. Stacks are
    /// capped and zoom/scroll sanitized, so a hostile handoff
    /// cannot poison the receiving session.
    pub fn restore_tab_state(
        &mut self,
        index: usize,
        zoom: f32,
        scroll: f32,
        back: Vec<(String, String)>,
        forward: Vec<(String, String)>,
    ) {
        let Some(tab) = self.tabs.get_mut(index) else {
            return;
        };
        tab.set_zoom(zoom);
        tab.scroll = if scroll.is_finite() {
            scroll.max(0.0)
        } else {
            0.0
        };
        let cap = |stack: Vec<(String, String)>| -> Vec<NavEntry> {
            stack
                .into_iter()
                .take(MAX_TAB_STACK)
                .map(|(url, title)| NavEntry::new(url, title))
                .collect()
        };
        tab.back = cap(back);
        tab.forward = cap(forward);
    }

    // ---- tab groups (Leap-8) ----

    pub fn groups(&self) -> &[TabGroup] {
        &self.groups
    }
    pub fn group(&self, id: u64) -> Option<&TabGroup> {
        self.groups.iter().find(|g| g.id == id)
    }
    /// Indices of a group's member tabs, in strip order.
    pub fn group_members(&self, id: u64) -> Vec<usize> {
        self.tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| t.group_id == Some(id))
            .map(|(i, _)| i)
            .collect()
    }
    pub fn group_of_tab(&self, index: usize) -> Option<&TabGroup> {
        self.tabs.get(index)?.group_id.and_then(|id| self.group(id))
    }

    fn prune_empty_groups(&mut self) {
        let used: Vec<u64> = self.tabs.iter().filter_map(|t| t.group_id).collect();
        self.groups.retain(|g| used.contains(&g.id));
    }

    fn alloc_group_id(&mut self) -> u64 {
        let id = self.next_group_id.max(1);
        self.next_group_id = id.saturating_add(1);
        id
    }

    /// Color for the next auto-created group: cycles the palette
    /// past the most recent group's color.
    pub fn next_group_color(&self) -> GroupColor {
        self.groups
            .last()
            .map(|g| g.color.next())
            .unwrap_or(GroupColor::Blue)
    }

    /// Create a group from tab indices. Pinned/out-of-range
    /// indices are skipped and duplicates ignored; returns None
    /// when no eligible tab remains or the group cap is hit.
    /// Members are gathered contiguously at the first member's
    /// position (stable order), leaving any previous groups.
    pub fn create_group(
        &mut self,
        indices: &[usize],
        name: &str,
        color: GroupColor,
    ) -> Option<u64> {
        if self.groups.len() >= MAX_GROUPS {
            return None;
        }
        let mut member_ids: Vec<u64> = Vec::new();
        for &i in indices {
            if let Some(tab) = self.tabs.get(i) {
                if !tab.pinned && !member_ids.contains(&tab.id) {
                    member_ids.push(tab.id);
                }
            }
        }
        if member_ids.is_empty() {
            return None;
        }
        let id = self.alloc_group_id();
        self.groups.push(TabGroup {
            id,
            name: sanitize_group_name(name),
            color,
            collapsed: false,
        });
        for tab in &mut self.tabs {
            if member_ids.contains(&tab.id) {
                tab.group_id = Some(id);
            }
        }
        self.gather_group(id);
        self.prune_empty_groups();
        Some(id)
    }

    /// Move a group's members together at the first member's
    /// position, preserving relative order and the active tab.
    fn gather_group(&mut self, id: u64) {
        let Some(first) = self.tabs.iter().position(|t| t.group_id == Some(id)) else {
            return;
        };
        let active_id = self.active().id;
        let mut members: Vec<Tab> = Vec::new();
        let mut rest: Vec<Tab> = Vec::new();
        for tab in self.tabs.drain(..) {
            if tab.group_id == Some(id) {
                members.push(tab);
            } else {
                rest.push(tab);
            }
        }
        // `first` counted members before it as zero here: the
        // insertion point in `rest` is the number of non-members
        // that preceded the first member.
        let insert_at = first.min(rest.len());
        let tail: Vec<Tab> = rest.split_off(insert_at);
        rest.extend(members);
        rest.extend(tail);
        self.tabs = rest;
        self.active = self
            .tabs
            .iter()
            .position(|t| t.id == active_id)
            .unwrap_or(0);
    }

    /// Add one tab to an existing group, moving it next to the
    /// group's last member. False for pinned/missing tab/group.
    pub fn add_tab_to_group(&mut self, index: usize, group_id: u64) -> bool {
        if self.group(group_id).is_none() || self.tabs.get(index).is_none_or(|t| t.pinned) {
            return false;
        }
        self.tabs[index].group_id = Some(group_id);
        self.gather_group(group_id);
        self.prune_empty_groups();
        true
    }

    /// Remove one tab from its group (the tab stays open, in
    /// place). Returns the group it left, if any.
    pub fn remove_tab_from_group(&mut self, index: usize) -> Option<u64> {
        let left = self.tabs.get_mut(index)?.group_id.take()?;
        self.prune_empty_groups();
        Some(left)
    }

    pub fn rename_group(&mut self, id: u64, name: &str) -> bool {
        match self.groups.iter_mut().find(|g| g.id == id) {
            Some(g) => {
                g.name = sanitize_group_name(name);
                true
            }
            None => false,
        }
    }
    pub fn set_group_color(&mut self, id: u64, color: GroupColor) -> bool {
        match self.groups.iter_mut().find(|g| g.id == id) {
            Some(g) => {
                g.color = color;
                true
            }
            None => false,
        }
    }
    pub fn set_group_collapsed(&mut self, id: u64, collapsed: bool) -> bool {
        match self.groups.iter_mut().find(|g| g.id == id) {
            Some(g) => {
                g.collapsed = collapsed;
                true
            }
            None => false,
        }
    }
    /// Toggle collapse; returns the new collapsed state.
    pub fn toggle_group_collapsed(&mut self, id: u64) -> Option<bool> {
        let g = self.groups.iter_mut().find(|g| g.id == id)?;
        g.collapsed = !g.collapsed;
        Some(g.collapsed)
    }

    /// Dissolve a group, keeping its tabs open. Returns how
    /// many tabs were freed (0 = no such group).
    pub fn ungroup(&mut self, id: u64) -> usize {
        let mut freed = 0;
        for tab in &mut self.tabs {
            if tab.group_id == Some(id) {
                tab.group_id = None;
                freed += 1;
            }
        }
        self.groups.retain(|g| g.id != id);
        freed
    }

    /// Close every tab in a group (restorable via recently
    /// closed, in strip order). Returns how many closed; a
    /// fresh start tab remains if nothing else is open.
    pub fn close_group(&mut self, id: u64) -> usize {
        if self.group(id).is_none() {
            return 0;
        }
        let active_id = self.active().id;
        let mut closed = 0;
        let mut i = 0;
        while i < self.tabs.len() {
            if self.tabs[i].group_id == Some(id) {
                let tab = self.tabs.remove(i);
                self.recently_closed.push(tab);
                closed += 1;
            } else {
                i += 1;
            }
        }
        while self.recently_closed.len() > MAX_RECENTLY_CLOSED {
            self.recently_closed.remove(0);
        }
        self.groups.retain(|g| g.id != id);
        if self.tabs.is_empty() {
            let tab_id = self.alloc_id();
            self.tabs.push(Tab::start_page(tab_id));
            self.active = 0;
        } else {
            self.active = self
                .tabs
                .iter()
                .position(|t| t.id == active_id)
                .unwrap_or_else(|| self.active.min(self.tabs.len() - 1));
        }
        closed
    }

    /// Group ungrouped, unpinned tabs by host: every host with
    /// at least two such tabs becomes a group named for the
    /// host, colors cycling. Returns groups created. Already
    /// grouped/pinned/internal tabs are untouched.
    pub fn group_tabs_by_site(&mut self) -> usize {
        let mut hosts: Vec<String> = Vec::new();
        for tab in &self.tabs {
            if tab.pinned || tab.group_id.is_some() {
                continue;
            }
            if let Some(host) = host_key(&tab.current.url) {
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
        let mut created = 0;
        for host in hosts {
            if self.groups.len() >= MAX_GROUPS {
                break;
            }
            let indices: Vec<usize> = self
                .tabs
                .iter()
                .enumerate()
                .filter(|(_, t)| {
                    !t.pinned
                        && t.group_id.is_none()
                        && host_key(&t.current.url).as_deref() == Some(host.as_str())
                })
                .map(|(i, _)| i)
                .collect();
            if indices.len() >= 2 {
                let color = self.next_group_color();
                if self.create_group(&indices, &host, color).is_some() {
                    created += 1;
                }
            }
        }
        created
    }

    /// Tab indices the strip shows: members of collapsed groups
    /// are hidden, except the active tab always stays visible.
    pub fn visible_tab_indices(&self) -> Vec<usize> {
        self.tabs
            .iter()
            .enumerate()
            .filter(|(i, t)| {
                *i == self.active
                    || t.group_id
                        .and_then(|id| self.group(id))
                        .is_none_or(|g| !g.collapsed)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Strip paint order: a chip before each group's first
    /// member, then visible tabs in order.
    pub fn strip_items(&self) -> Vec<StripItem> {
        let mut items = Vec::new();
        let mut chipped: Vec<u64> = Vec::new();
        for (i, tab) in self.tabs.iter().enumerate() {
            if let Some(gid) = tab.group_id {
                if !chipped.contains(&gid) && self.group(gid).is_some() {
                    chipped.push(gid);
                    items.push(StripItem::Group(gid));
                }
            }
            if i == self.active
                || tab
                    .group_id
                    .and_then(|id| self.group(id))
                    .is_none_or(|g| !g.collapsed)
            {
                items.push(StripItem::Tab(i));
            }
        }
        items
    }

    /// Session format v3: one record per line, tab-separated,
    /// `\t`/`\n`/`\r`/`\\` escaped in url/title/name.
    /// `group<TAB>id<TAB>color<TAB>collapsed<TAB>name` lines
    /// first (Leap-8), then
    /// `tab<TAB>active<TAB>pinned<TAB>zoom<TAB>scroll<TAB>url<TAB>title<TAB>group-id`
    /// (group-id 0 = ungrouped), then `back<TAB>url<TAB>title` /
    /// `forward<TAB>url<TAB>title` lines belonging to that tab
    /// (oldest first for back), and
    /// `closed<TAB>pinned<TAB>zoom<TAB>scroll<TAB>url<TAB>title<TAB>group-id`
    /// (+ its back/forward lines) for recently-closed tabs.
    /// v2 lines (no group field) and v1 lines
    /// (`active<TAB>pinned<TAB>zoom<TAB>url<TAB>title`) still
    /// deserialize, so old profiles restore.
    pub fn serialize(&self) -> String {
        fn tab_lines(out: &mut String, kind: &str, tab: &Tab, active: bool) {
            if kind == "tab" {
                out.push_str(&format!(
                    "tab\t{}\t{}\t{:.2}\t{:.0}\t{}\t{}\t{}\n",
                    u8::from(active),
                    u8::from(tab.pinned),
                    tab.zoom,
                    tab.scroll,
                    escape(&tab.current.url),
                    escape(&tab.current.title),
                    tab.group_id.unwrap_or(0),
                ));
            } else {
                out.push_str(&format!(
                    "closed\t{}\t{:.2}\t{:.0}\t{}\t{}\t{}\n",
                    u8::from(tab.pinned),
                    tab.zoom,
                    tab.scroll,
                    escape(&tab.current.url),
                    escape(&tab.current.title),
                    tab.group_id.unwrap_or(0),
                ));
            }
            for e in &tab.back {
                out.push_str(&format!("back\t{}\t{}\n", escape(&e.url), escape(&e.title)));
            }
            for e in &tab.forward {
                out.push_str(&format!(
                    "forward\t{}\t{}\n",
                    escape(&e.url),
                    escape(&e.title)
                ));
            }
        }
        let mut out = String::from("# crabby-browser session v3\n");
        for g in &self.groups {
            out.push_str(&format!(
                "group\t{}\t{}\t{}\t{}\n",
                g.id,
                g.color.name(),
                u8::from(g.collapsed),
                escape(&g.name),
            ));
        }
        for (i, tab) in self.tabs.iter().enumerate() {
            tab_lines(&mut out, "tab", tab, i == self.active);
        }
        for tab in &self.recently_closed {
            tab_lines(&mut out, "closed", tab, false);
        }
        out
    }

    pub fn deserialize(text: &str) -> Option<Session> {
        // Bound the input itself before splitting lines, on a
        // char boundary: a multi-byte char straddling the cap
        // in a hostile profile must not panic the restore.
        let mut end = text.len().min(16 * 1024 * 1024);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        let text = &text[..end];
        let mut session = Session {
            tabs: Vec::new(),
            active: 0,
            next_id: 1,
            recently_closed: Vec::new(),
            groups: Vec::new(),
            next_group_id: 1,
        };
        // Which tab back/forward lines attach to: (is_closed, index).
        let mut attach: Option<(bool, usize)> = None;
        for line in text.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[0] {
                "group" if fields.len() == 5 && session.groups.len() < MAX_GROUPS => {
                    // Hostile-profile hardening: ids are non-zero
                    // and unique, colors fall back to grey, names
                    // are sanitized like live input.
                    if let Ok(id) = fields[1].parse::<u64>() {
                        if id != 0 && !session.groups.iter().any(|g| g.id == id) {
                            session.next_group_id = session.next_group_id.max(id.saturating_add(1));
                            session.groups.push(TabGroup {
                                id,
                                name: sanitize_group_name(&unescape(fields[4])),
                                color: GroupColor::from_name(fields[2]).unwrap_or(GroupColor::Grey),
                                collapsed: fields[3] == "1",
                            });
                        }
                    }
                }
                "tab"
                    if (fields.len() == 7 || fields.len() == 8)
                        && session.tabs.len() < MAX_TABS =>
                {
                    let id = session.alloc_id();
                    let mut tab = Tab::new(
                        id,
                        restored_entry(&unescape(fields[5]), &unescape(fields[6])),
                    );
                    tab.pinned = fields[2] == "1";
                    if let Ok(z) = fields[3].parse::<f32>() {
                        tab.set_zoom(z);
                    }
                    tab.scroll = fields[4]
                        .parse::<f32>()
                        .ok()
                        .filter(|v| v.is_finite())
                        .unwrap_or(0.0)
                        .clamp(0.0, 10_000_000.0);
                    // Group membership only for a declared group
                    // and never on a pinned tab.
                    if !tab.pinned && fields.len() == 8 {
                        tab.group_id = fields[7]
                            .parse::<u64>()
                            .ok()
                            .filter(|id| session.groups.iter().any(|g| g.id == *id));
                    }
                    if fields[1] == "1" {
                        session.active = session.tabs.len();
                    }
                    session.tabs.push(tab);
                    attach = Some((false, session.tabs.len() - 1));
                }
                "closed"
                    if (fields.len() == 6 || fields.len() == 7)
                        && session.recently_closed.len() < MAX_RECENTLY_CLOSED =>
                {
                    let id = session.alloc_id();
                    let mut tab = Tab::new(
                        id,
                        restored_entry(&unescape(fields[4]), &unescape(fields[5])),
                    );
                    tab.pinned = fields[1] == "1";
                    if let Ok(z) = fields[2].parse::<f32>() {
                        tab.set_zoom(z);
                    }
                    tab.scroll = fields[3]
                        .parse::<f32>()
                        .ok()
                        .filter(|v| v.is_finite())
                        .unwrap_or(0.0)
                        .clamp(0.0, 10_000_000.0);
                    if !tab.pinned && fields.len() == 7 {
                        tab.group_id = fields[6]
                            .parse::<u64>()
                            .ok()
                            .filter(|id| session.groups.iter().any(|g| g.id == *id));
                    }
                    session.recently_closed.push(tab);
                    attach = Some((true, session.recently_closed.len() - 1));
                }
                "back" | "forward" if fields.len() == 3 => {
                    if let Some((is_closed, idx)) = attach {
                        let entry = restored_entry(&unescape(fields[1]), &unescape(fields[2]));
                        let tab = if is_closed {
                            session.recently_closed.get_mut(idx)
                        } else {
                            session.tabs.get_mut(idx)
                        };
                        if let Some(tab) = tab {
                            let stack = if fields[0] == "back" {
                                &mut tab.back
                            } else {
                                &mut tab.forward
                            };
                            if stack.len() < MAX_TAB_STACK {
                                stack.push(entry);
                            }
                        }
                    }
                }
                // v1 line.
                _ if fields.len() == 5
                    && matches!(fields[0], "0" | "1")
                    && session.tabs.len() < MAX_TABS =>
                {
                    let id = session.alloc_id();
                    let mut tab = Tab::new(
                        id,
                        restored_entry(&unescape(fields[3]), &unescape(fields[4])),
                    );
                    tab.pinned = fields[1] == "1";
                    if let Ok(z) = fields[2].parse::<f32>() {
                        tab.set_zoom(z);
                    }
                    if fields[0] == "1" {
                        session.active = session.tabs.len();
                    }
                    session.tabs.push(tab);
                    attach = Some((false, session.tabs.len() - 1));
                }
                _ => {}
            }
        }
        while session.recently_closed.len() > MAX_RECENTLY_CLOSED {
            session.recently_closed.remove(0);
        }
        // Drop declared groups no open tab references (the
        // live invariant: groups() always has a member).
        let used: Vec<u64> = session.tabs.iter().filter_map(|t| t.group_id).collect();
        session.groups.retain(|g| used.contains(&g.id));
        if session.tabs.is_empty() {
            return None;
        }
        if session.active >= session.tabs.len() {
            session.active = 0;
        }
        Some(session)
    }
}

/// Restored entries: only schemes the shell can open, URLs
/// normalized (credentials stripped), titles capped. A
/// javascript:/vbscript: tab in a tampered profile becomes
/// the start page instead of a click-to-run restore.
fn restored_entry(url: &str, title: &str) -> NavEntry {
    // Strip control/bidi-format characters (the profile
    // escape layer already makes tab/newline round-trip
    // safely, so those stay) and cap like live titles.
    let title: String = title
        .chars()
        .filter(|c| {
            (!c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                && !matches!(
                    c,
                    '\u{ad}'
                        | '\u{61c}'
                        | '\u{180e}'
                        | '\u{200b}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .take(512)
        .collect();
    let lower = url.to_ascii_lowercase();
    // Exact mime, not a prefix: data:text/htmlfoo is not a
    // renderable data page, and a data URL needs its comma.
    let data_mime_ok = ["data:text/html", "data:text/plain"].iter().any(|mime| {
        lower
            .strip_prefix(mime)
            .is_some_and(|rest| rest.starts_with(';') || rest.starts_with(','))
    });
    if data_mime_ok && lower.contains(',') && url.len() <= 64 * 1024 {
        return NavEntry::new(url.to_string(), title);
    }
    match crate::library::storable_url(url, true) {
        Some(normalized) => NavEntry::new(normalized, title),
        None => NavEntry::new(
            InternalPage::Start.url(),
            if title.is_empty() {
                InternalPage::Start.title().to_string()
            } else {
                title
            },
        ),
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Per-site zoom memory: host -> zoom, applied when a tab lands
/// on a site the user zoomed before (100% entries are dropped).
#[derive(Clone, Debug, Default)]
pub struct SiteZoom {
    entries: Vec<(String, f32)>,
}

/// Host key for a URL (lowercase, port stripped); None for
/// internal/data/about URLs where zoom memory makes no sense.
pub fn host_key(url: &str) -> Option<String> {
    let parsed = crate::url::parse_absolute(url)?;
    if !matches!(parsed.scheme.as_str(), "http" | "https") || parsed.host.is_empty() {
        return None;
    }
    Some(parsed.host)
}

impl SiteZoom {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, url: &str) -> Option<f32> {
        let host = host_key(url)?;
        self.entries
            .iter()
            .find(|(h, _)| *h == host)
            .map(|(_, z)| *z)
    }
    pub fn set(&mut self, url: &str, zoom: f32) {
        let Some(host) = host_key(url) else { return };
        self.entries.retain(|(h, _)| *h != host);
        if zoom.is_finite() && (zoom - 1.0).abs() > 0.001 {
            self.entries.push((host, zoom.clamp(0.25, 5.0)));
        }
        if self.entries.len() > 500 {
            self.entries.remove(0);
        }
    }
    pub fn entries(&self) -> &[(String, f32)] {
        &self.entries
    }
    pub fn restore(&mut self, entries: Vec<(String, f32)>) {
        // Canonicalize keys exactly as host_key produces them
        // (lowercase, no root dot, IPv6 unbracketed) and drop
        // spellings that could never match a live lookup
        // (port/userinfo/space forms): a restored entry that
        // can never fire is false-ready state. First wins.
        let mut seen = std::collections::HashSet::new();
        self.entries = entries
            .into_iter()
            .filter_map(|(h, z)| {
                if !(0.25..=5.0).contains(&z) || (z - 1.0).abs() <= 0.001 || h.len() > 255 {
                    return None;
                }
                let bare = h
                    .trim()
                    .strip_prefix('[')
                    .and_then(|x| x.strip_suffix(']'))
                    .unwrap_or_else(|| h.trim());
                // Port/userinfo/path spellings are dropped,
                // not canonicalized into a host entry they
                // never named; a colon means an IPv6 literal
                // and must parse as one exactly.
                if bare.is_empty()
                    || bare
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || "@/?#".contains(c))
                    || (bare.contains(':') && bare.parse::<std::net::Ipv6Addr>().is_err())
                {
                    return None;
                }
                let probe = if bare.contains(':') {
                    format!("https://[{bare}]/")
                } else {
                    format!("https://{bare}/")
                };
                let host = crate::url::parse_absolute(&probe)?.host;
                seen.insert(host.clone()).then_some((host, z))
            })
            .take(500)
            .collect();
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(url: &str) -> NavEntry {
        NavEntry::new(url, url)
    }

    #[test]
    fn back_forward_stacks() {
        let mut s = Session::new();
        let tab = s.active_mut();
        tab.navigate(entry("https://example.com/"));
        tab.navigate(entry("https://example.org/"));
        assert!(tab.can_go_back() && !tab.can_go_forward());
        assert_eq!(tab.go_back().unwrap().url, "https://example.com/");
        assert_eq!(tab.go_back().unwrap().url, "crabby://start");
        assert!(tab.go_back().is_none());
        assert_eq!(tab.go_forward().unwrap().url, "https://example.com/");
        // Fresh navigation clears the forward stack.
        tab.navigate(entry("https://example.net/"));
        assert!(!tab.can_go_forward());
        assert_eq!(tab.back.last().unwrap().url, "https://example.com/");
    }

    #[test]
    fn same_url_navigate_is_reload() {
        let mut s = Session::new();
        let tab = s.active_mut();
        tab.navigate(entry("https://example.com/"));
        tab.navigate(entry("https://example.com/"));
        assert_eq!(tab.back.len(), 1);
        assert_eq!(tab.reload_count, 1);
    }

    #[test]
    fn load_state_is_honest_about_engine() {
        let mut s = Session::new();
        assert_eq!(s.active().load_state, LoadState::Ready);
        s.active_mut().navigate(entry("https://example.com/"));
        assert_eq!(s.active().load_state, LoadState::NoEngine);
        s.active_mut().go_back();
        assert_eq!(s.active().load_state, LoadState::Ready);
    }

    #[test]
    fn close_activates_neighbor_and_last_tab_reopens_start() {
        let mut s = Session::new();
        s.open_tab(entry("https://a.example/"), true);
        s.open_tab(entry("https://b.example/"), true);
        assert_eq!(s.tabs().len(), 3);
        s.close_tab(2);
        assert_eq!(s.active().current.url, "https://a.example/");
        s.close_tab(0);
        s.close_tab(0);
        assert_eq!(s.tabs().len(), 1);
        assert_eq!(s.active().current.url, "crabby://start");
    }

    #[test]
    fn restore_closed_brings_tab_back() {
        let mut s = Session::new();
        s.open_tab(entry("https://a.example/"), true);
        s.active_mut().navigate(entry("https://a.example/deep"));
        s.close_tab(s.active_index());
        assert_eq!(s.recently_closed_titles().len(), 1);
        let idx = s.restore_closed().unwrap();
        assert_eq!(s.tabs()[idx].current.url, "https://a.example/deep");
        assert!(s.tabs()[idx].can_go_back());
        assert!(s.restore_closed().is_none());
    }

    #[test]
    fn pin_groups_left_and_keeps_active() {
        let mut s = Session::new();
        s.open_tab(entry("https://a.example/"), false);
        s.open_tab(entry("https://b.example/"), true);
        let new_idx = s.toggle_pin(2).unwrap();
        assert_eq!(new_idx, 0);
        assert!(s.tabs()[0].pinned);
        assert_eq!(s.active().current.url, "https://b.example/");
        s.toggle_pin(0);
        assert!(!s.tabs()[0].pinned);
    }

    #[test]
    fn cycle_and_zoom_clamp() {
        let mut s = Session::new();
        s.open_tab(entry("https://a.example/"), true);
        s.cycle(1);
        assert_eq!(s.active_index(), 0);
        s.cycle(-1);
        assert_eq!(s.active_index(), 1);
        let tab = s.active_mut();
        tab.set_zoom(100.0);
        assert_eq!(tab.zoom, 5.0);
        tab.set_zoom(0.01);
        assert_eq!(tab.zoom, 0.25);
    }

    #[test]
    fn session_roundtrip_with_escapes() {
        let mut s = Session::new();
        s.open_tab(
            NavEntry::new("https://example.com/?q=a\tb", "Title\nwith \\ slash"),
            true,
        );
        s.toggle_pin(0);
        s.active_mut().set_zoom(1.5);
        let text = s.serialize();
        let restored = Session::deserialize(&text).unwrap();
        assert_eq!(restored.tabs().len(), 2);
        assert!(restored.tabs()[0].pinned);
        assert_eq!(restored.active().current.title, "Title\nwith \\ slash");
        // Tabs in URLs are stripped on restore (WHATWG preprocessing).
        assert_eq!(restored.active().current.url, "https://example.com/?q=ab");
        assert!((restored.active().zoom - 1.5).abs() < 0.001);
        assert!(Session::deserialize("garbage\n").is_none());
    }

    #[test]
    fn session_v2_restores_stacks_scroll_and_closed() {
        let mut s = Session::new();
        s.active_mut().navigate(entry("https://a.example/"));
        s.active_mut().navigate(entry("https://b.example/"));
        s.active_mut().go_back();
        s.active_mut().scroll = 640.0;
        s.open_tab(entry("https://c.example/"), true);
        s.close_tab(s.active_index());
        let restored = Session::deserialize(&s.serialize()).unwrap();
        let tab = restored.active();
        assert_eq!(tab.current.url, "https://a.example/");
        assert_eq!(tab.back.len(), 1);
        assert_eq!(tab.forward.len(), 1);
        assert_eq!(tab.forward[0].url, "https://b.example/");
        assert_eq!(tab.scroll, 640.0);
        assert_eq!(restored.recently_closed().len(), 1);
        assert_eq!(restored.recently_closed()[0].1, "https://c.example/");
        // v1 profile lines still restore.
        let v1 = "# crabby-browser session v1\n0\t1\t1.25\thttps://x.example/\tX\n1\t0\t1.00\tcrabby://start\tStart\n";
        let old = Session::deserialize(v1).unwrap();
        assert_eq!(old.tabs().len(), 2);
        assert!(old.tabs()[0].pinned);
        assert_eq!(old.active_index(), 1);
    }

    #[test]
    fn close_others_right_search_and_zoom_ladder() {
        let mut s = Session::new();
        s.open_tab(entry("https://rust.example/"), false);
        s.open_tab(entry("https://news.example/"), false);
        s.open_tab(entry("https://rust.example/docs"), false);
        assert_eq!(s.search_tabs("RUST").len(), 2);
        assert_eq!(s.search_tabs("").len(), 4);
        s.toggle_pin(1);
        // Pinned tab survives close-others (pinning reorders, so
        // keep the start tab by lookup).
        let keep = s
            .tabs()
            .iter()
            .position(|t| t.current.url == "crabby://start")
            .unwrap();
        assert_eq!(s.close_others(keep), 2);
        assert_eq!(s.tabs().len(), 2);
        assert_eq!(s.recently_closed().len(), 2);
        s.restore_closed_at(1);
        assert_eq!(s.tabs().len(), 3);
        let mut t = Tab::start_page(99);
        t.zoom_in();
        assert_eq!(t.zoom, 1.1);
        t.zoom_in();
        t.zoom_in();
        assert_eq!(t.zoom, 1.5);
        t.zoom_out();
        assert_eq!(t.zoom, 1.25);
        t.set_zoom(1.0);
        t.zoom_out();
        assert_eq!(t.zoom, 0.9);
        let mut sz = SiteZoom::new();
        sz.set("https://Example.COM:8443/a?b=1", 1.5);
        assert_eq!(sz.get("https://example.com/other"), Some(1.5));
        sz.set("https://example.com/", 1.0);
        assert_eq!(sz.get("https://example.com/"), None);
        assert_eq!(host_key("crabby://history"), None);
    }

    #[test]
    fn leap2_session_restore_hardening() {
        let text = "# crabby-browser session v2\n\
            tab\t1\t0\tNaN\tinf\tjavascript:alert(1)\tEvil\n\
            tab\t0\t0\t1.50\t120\thttps://user:pass@example.com/\tOk\n\
            back\tdata:text/html,hi\tData\n";
        let s = Session::deserialize(text).unwrap();
        assert_eq!(s.tabs()[0].current.url, "crabby://start");
        assert_eq!(s.tabs()[0].zoom, 1.0);
        assert_eq!(s.tabs()[0].scroll, 0.0);
        assert_eq!(s.tabs()[1].current.url, "https://example.com/");
        assert_eq!(host_key("http://[::1]:8080/a").as_deref(), Some("::1"));
        let mut t = Tab::start_page(1);
        t.set_zoom(f32::NAN);
        assert_eq!(t.zoom, 1.0);
    }

    fn grouped_session() -> Session {
        // start, a, b, c, d  (active = start at 0)
        let mut s = Session::new();
        for host in ["a", "b", "c", "d"] {
            s.open_tab(entry(&format!("https://{host}.example/")), false);
        }
        // open_tab inserts after active; normalize order by URL.
        s
    }

    #[test]
    fn leap8_create_group_gathers_and_skips_pinned() {
        let mut s = grouped_session();
        let urls: Vec<&str> = s.tabs().iter().map(|t| t.current.url.as_str()).collect();
        assert_eq!(urls.len(), 5);
        s.toggle_pin(4); // pinned moves to front
        let pinned_idx = s.tabs().iter().position(|t| t.pinned).unwrap();
        let gid = s
            .create_group(
                &[pinned_idx, 1, 3, 3, 99],
                " Work\t stuff ",
                GroupColor::Blue,
            )
            .unwrap();
        assert_eq!(s.group(gid).unwrap().name, "Work stuff");
        let members = s.group_members(gid);
        assert_eq!(members.len(), 2);
        // Contiguous after gathering.
        assert_eq!(members[1], members[0] + 1);
        assert!(s.tabs()[pinned_idx].group_id.is_none());
        // No eligible tabs / unknown group refusals.
        assert!(s
            .create_group(&[pinned_idx], "x", GroupColor::Red)
            .is_none());
        assert!(!s.add_tab_to_group(1, 9999));
        assert!(!s.rename_group(9999, "x"));
        assert_eq!(s.ungroup(9999), 0);
        assert_eq!(s.close_group(9999), 0);
    }

    #[test]
    fn leap8_collapse_strip_items_and_active_stays_visible() {
        let mut s = grouped_session();
        let gid = s.create_group(&[1, 2], "Docs", GroupColor::Green).unwrap();
        assert_eq!(
            s.strip_items()
                .iter()
                .filter(|i| matches!(i, StripItem::Group(_)))
                .count(),
            1
        );
        assert_eq!(s.visible_tab_indices().len(), 5);
        assert_eq!(s.toggle_group_collapsed(gid), Some(true));
        // Active (start, ungrouped) + 2 ungrouped visible.
        assert_eq!(s.visible_tab_indices().len(), 3);
        // Activating a hidden member keeps it visible.
        let member = s.group_members(gid)[0];
        s.activate(member);
        assert!(s.visible_tab_indices().contains(&member));
        assert_eq!(s.visible_tab_indices().len(), 4);
        assert_eq!(s.toggle_group_collapsed(gid), Some(false));
        assert_eq!(s.visible_tab_indices().len(), 5);
        assert_eq!(s.toggle_group_collapsed(4242), None);
    }

    #[test]
    fn leap8_membership_lifecycle() {
        let mut s = grouped_session();
        let gid = s.create_group(&[1], "", GroupColor::Pink).unwrap();
        assert_eq!(s.group(gid).unwrap().label(), "pink group");
        // New tab from a grouped active tab joins the group.
        s.activate(s.group_members(gid)[0]);
        let idx = s.open_tab(entry("https://new.example/"), true);
        assert_eq!(s.tabs()[idx].group_id, Some(gid));
        // Duplicate inherits too.
        let dup = s.duplicate_active();
        assert_eq!(s.tabs()[dup].group_id, Some(gid));
        // Pinning leaves the group.
        let before = s.group_members(gid).len();
        let new_idx = s.toggle_pin(dup).unwrap();
        assert!(s.tabs()[new_idx].group_id.is_none());
        assert_eq!(s.group_members(gid).len(), before - 1);
        // Remove + rename + recolor + ungroup.
        let member = s.group_members(gid)[0];
        assert_eq!(s.remove_tab_from_group(member), Some(gid));
        assert!(s.rename_group(gid, "Renamed"));
        assert!(s.set_group_color(gid, GroupColor::Cyan));
        assert_eq!(s.group(gid).unwrap().color, GroupColor::Cyan);
        let freed = s.ungroup(gid);
        assert!(freed >= 1);
        assert!(s.group(gid).is_none());
        assert!(s.tabs().iter().all(|t| t.group_id != Some(gid)));
    }

    #[test]
    fn leap8_close_group_and_restore() {
        let mut s = grouped_session();
        let gid = s.create_group(&[1, 2, 3], "Temp", GroupColor::Red).unwrap();
        assert_eq!(s.close_group(gid), 3);
        assert!(s.group(gid).is_none());
        assert_eq!(s.tabs().len(), 2);
        assert_eq!(s.recently_closed().len(), 3);
        // Restored tab does not resurrect the dissolved group.
        let idx = s.restore_closed().unwrap();
        assert!(s.tabs()[idx].group_id.is_none());
        // Closing every tab via its group leaves a start tab.
        let all: Vec<usize> = (0..s.tabs().len())
            .filter(|&i| !s.tabs()[i].pinned)
            .collect();
        let gid2 = s.create_group(&all, "All", GroupColor::Grey).unwrap();
        s.close_group(gid2);
        assert_eq!(s.tabs().len(), 1);
        assert_eq!(s.tabs()[0].current.url, "crabby://start");
    }

    #[test]
    fn leap8_group_by_site() {
        let mut s = Session::new();
        s.activate(0);
        for url in [
            "https://rust.example/a",
            "https://news.example/x",
            "https://rust.example/b",
            "https://solo.example/",
            "https://news.example/y",
        ] {
            // Append at end: activate last before each open.
            let last = s.tabs().len() - 1;
            s.activate(last);
            s.open_tab(entry(url), false);
        }
        s.activate(0);
        assert_eq!(s.group_tabs_by_site(), 2);
        let names: Vec<&str> = s.groups().iter().map(|g| g.name.as_str()).collect();
        assert!(names.contains(&"rust.example"));
        assert!(names.contains(&"news.example"));
        // Solo host and start tab stay ungrouped; second run is a no-op.
        assert_eq!(s.group_tabs_by_site(), 0);
        for g in s.groups() {
            assert_eq!(s.group_members(g.id).len(), 2);
        }
        // Colors differ between auto groups.
        assert_ne!(s.groups()[0].color, s.groups()[1].color);
    }

    #[test]
    fn leap8_group_persistence_roundtrip_and_hostile() {
        let mut s = grouped_session();
        let gid = s
            .create_group(&[1, 2], "Re\tsearch", GroupColor::Purple)
            .unwrap();
        s.set_group_collapsed(gid, true);
        let text = s.serialize();
        assert!(text.starts_with("# crabby-browser session v3"));
        let back = Session::deserialize(&text).unwrap();
        assert_eq!(back.groups().len(), 1);
        assert_eq!(back.groups()[0].name, "Research");
        assert_eq!(back.groups()[0].color, GroupColor::Purple);
        assert!(back.groups()[0].collapsed);
        assert_eq!(back.group_members(back.groups()[0].id).len(), 2);
        // New group ids never collide with restored ones.
        let mut back = back;
        let gid2 = back.create_group(&[0], "Next", GroupColor::Blue).unwrap();
        assert_ne!(gid2, back.groups()[0].id);

        // Hostile: duplicate/zero ids, unknown color, pinned
        // member, dangling group reference, empty group.
        let hostile = "# crabby-browser session v3\n\
            group\t0\tblue\t0\tZero\n\
            group\t7\tnotacolor\t1\tReal\n\
            group\t7\tred\t0\tDupe\n\
            group\t9\tblue\t0\tEmpty\n\
            tab\t1\t1\t1.00\t0\thttps://a.example/\tA\t7\n\
            tab\t0\t0\t1.00\t0\thttps://b.example/\tB\t7\n\
            tab\t0\t0\t1.00\t0\thttps://c.example/\tC\t12345\n";
        let s = Session::deserialize(hostile).unwrap();
        assert_eq!(s.groups().len(), 1);
        assert_eq!(s.groups()[0].id, 7);
        assert_eq!(s.groups()[0].color, GroupColor::Grey);
        assert!(s.tabs()[0].group_id.is_none(), "pinned never grouped");
        assert_eq!(s.tabs()[1].group_id, Some(7));
        assert!(s.tabs()[2].group_id.is_none(), "dangling reference dropped");
        // v2 files (no group field) still restore ungrouped.
        let v2 = "# crabby-browser session v2\n\
            tab\t1\t0\t1.00\t0\thttps://a.example/\tA\n";
        let s = Session::deserialize(v2).unwrap();
        assert!(s.groups().is_empty());
        assert!(s.tabs()[0].group_id.is_none());
    }

    #[test]
    fn leap8_group_name_sanitized_and_capped() {
        assert_eq!(sanitize_group_name("  a\u{7}b\nc  "), "abc");
        assert_eq!(sanitize_group_name(&"x".repeat(200)).chars().count(), 64);
        assert_eq!(GroupColor::from_name(" BLUE "), Some(GroupColor::Blue));
        assert_eq!(GroupColor::from_name("orange"), None);
        assert_eq!(GroupColor::Cyan.next(), GroupColor::Grey);
    }

    #[test]
    fn chief0025_session_hostile_profile() {
        // Oversize profile text truncates on a char boundary:
        // a multi-byte char straddling the 16 MiB cap must
        // not panic the restore.
        let mut big = "a".repeat(16 * 1024 * 1024 - 1);
        big.push('\u{e9}');
        big.push_str(&"b".repeat(64));
        assert!(Session::deserialize(&big).is_none());
        // A restored tab whose data: mime only prefix-matches
        // (text/htmlfoo) is not a renderable data page; it
        // falls back to start, and its title is cleaned of
        // control/bidi characters like live titles.
        let text = "tab\t1\t0\t1.00\t0\tdata:text/htmlfoo,<h1>x</h1>\tTi\u{202e}tle\u{7}\t0\n\
                    tab\t0\t0\t1.00\t0\tdata:text/html;base64,SGk=\tData\t0\n";
        let s = Session::deserialize(text).unwrap();
        assert_eq!(s.tabs()[0].current.url, "crabby://start");
        assert_eq!(s.tabs()[0].current.title, "Title");
        assert_eq!(s.tabs()[1].current.url, "data:text/html;base64,SGk=");
        // Site-zoom restore canonicalizes host keys the way
        // host_key produces them (lowercase, no root dot,
        // IPv6 unbracketed) and drops keys that can never
        // match (port/userinfo/space spellings), deduping
        // after canonicalization with the first entry winning.
        let mut z = SiteZoom::new();
        z.restore(vec![
            ("EXAMPLE.com.".to_string(), 2.0),
            ("example.com".to_string(), 1.5),
            ("[::1]".to_string(), 2.0),
            ("evil.example:8080".to_string(), 2.0),
            ("user@evil.example".to_string(), 2.0),
            ("exa mple.example".to_string(), 2.0),
            ("zoom.example".to_string(), 1.0),
        ]);
        assert_eq!(
            z.entries(),
            &[("example.com".to_string(), 2.0), ("::1".to_string(), 2.0)]
        );
        assert_eq!(z.get("https://example.com/"), Some(2.0));
        assert_eq!(z.get("http://[::1]/"), Some(2.0));
    }
}
