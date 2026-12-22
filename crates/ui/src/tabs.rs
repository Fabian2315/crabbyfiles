//! Tab bar logic: open/close/activate/reorder/pin. Rendering is host-side.

/// Bounded tab count and title length: titles come from paths /
/// page titles (untrusted), and an unbounded tab strip is a
/// memory + layout DoS. Opening past the cap returns the active
/// tab id without creating a new tab.
pub const MAX_TABS: usize = 512;
pub const MAX_TAB_TITLE_CHARS: usize = 256;

fn clean_title(title: impl Into<String>) -> String {
    let raw = title.into();
    let mut out: String = raw
        .chars()
        .filter(|c| !c.is_control() && !crate::accessibility::is_format_char(*c))
        .take(MAX_TAB_TITLE_CHARS)
        .collect();
    if out.trim().is_empty() {
        out = "Untitled".to_string();
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tab {
    pub id: u64,
    pub title: String,
    pub pinned: bool,
    /// Locked tabs refuse close (single and bulk); the host
    /// opens navigation away from a locked tab in a new tab.
    /// Pinning is ordering, locking is protection.
    pub locked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TabBar {
    tabs: Vec<Tab>,
    active: Option<u64>,
    next_id: u64,
}

impl TabBar {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn tabs(&self) -> &[Tab] {
        &self.tabs
    }
    pub fn active_id(&self) -> Option<u64> {
        self.active
    }
    pub fn active_index(&self) -> Option<usize> {
        self.active
            .and_then(|id| self.tabs.iter().position(|t| t.id == id))
    }
    pub fn active_tab(&self) -> Option<&Tab> {
        self.active
            .and_then(|id| self.tabs.iter().find(|t| t.id == id))
    }

    pub fn len(&self) -> usize {
        self.tabs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.tabs.is_empty()
    }
    pub fn pinned_count(&self) -> usize {
        self.tabs.iter().take_while(|t| t.pinned).count()
    }

    /// Open a tab (after the active one, pinned tabs stay first) and activate it.
    pub fn open(&mut self, title: impl Into<String>) -> u64 {
        if self.tabs.len() >= MAX_TABS {
            return self.active.unwrap_or(0);
        }
        // Wrapping id allocation that skips live ids: never a
        // duplicate, even after 2^64 opens (or a restored state).
        loop {
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id != 0 && !self.tabs.iter().any(|t| t.id == self.next_id) {
                break;
            }
        }
        let id = self.next_id;
        let tab = Tab {
            id,
            title: clean_title(title),
            pinned: false,
            locked: false,
        };
        // New tabs are unpinned: never insert inside the pinned
        // group even when the active tab is pinned.
        let insert = match self.active_index() {
            Some(i) => (i + 1).max(self.pinned_count()),
            None => self.tabs.len(),
        };
        self.tabs.insert(insert, tab);
        self.active = Some(id);
        id
    }

    pub fn is_locked(&self, id: u64) -> bool {
        self.tabs.iter().any(|t| t.id == id && t.locked)
    }

    pub fn set_locked(&mut self, id: u64, locked: bool) -> bool {
        match self.tabs.iter_mut().find(|t| t.id == id) {
            Some(t) => {
                t.locked = locked;
                true
            }
            None => false,
        }
    }

    /// Close a tab; activates the right neighbor, else left.
    /// Returns the closed tab, or `None` for an unknown or
    /// locked tab (unlock first — bulk closes keep locked
    /// tabs too).
    pub fn close(&mut self, id: u64) -> Option<Tab> {
        let i = self.tabs.iter().position(|t| t.id == id)?;
        if self.tabs[i].locked {
            return None;
        }
        let tab = self.tabs.remove(i);
        if self.active == Some(id) {
            self.active = self.tabs.get(i).or_else(|| self.tabs.last()).map(|t| t.id);
        }
        Some(tab)
    }

    pub fn activate(&mut self, id: u64) -> bool {
        if self.tabs.iter().any(|t| t.id == id) {
            self.active = Some(id);
            true
        } else {
            false
        }
    }

    pub fn activate_index(&mut self, index: usize) -> bool {
        match self.tabs.get(index) {
            Some(t) => {
                self.active = Some(t.id);
                true
            }
            None => false,
        }
    }

    pub fn next(&mut self) {
        self.step(1);
    }
    pub fn prev(&mut self) {
        self.step(-1);
    }
    fn step(&mut self, dir: isize) {
        if self.tabs.is_empty() {
            return;
        }
        let n = self.tabs.len() as isize;
        let cur = self.active_index().unwrap_or(0) as isize;
        let i = (cur + dir).rem_euclid(n) as usize;
        self.active = Some(self.tabs[i].id);
    }

    /// Move tab to a new index (drag reorder), clamped; pinned stay before unpinned.
    pub fn reorder(&mut self, id: u64, to_index: usize) -> bool {
        let Some(from) = self.tabs.iter().position(|t| t.id == id) else {
            return false;
        };
        let tab = self.tabs.remove(from);
        let pinned_count = self.tabs.iter().take_while(|t| t.pinned).count();
        let mut to = to_index.min(self.tabs.len());
        if tab.pinned {
            to = to.min(pinned_count);
        } else {
            to = to.max(pinned_count);
        }
        self.tabs.insert(to, tab);
        true
    }

    /// Pin/unpin; pinned tabs move to the front group, unpinned to its end.
    pub fn set_pinned(&mut self, id: u64, pinned: bool) -> bool {
        let Some(i) = self.tabs.iter().position(|t| t.id == id) else {
            return false;
        };
        if self.tabs[i].pinned == pinned {
            return true;
        }
        let mut tab = self.tabs.remove(i);
        tab.pinned = pinned;
        let pinned_count = self.tabs.iter().take_while(|t| t.pinned).count();
        self.tabs.insert(pinned_count, tab);
        true
    }

    pub fn rename(&mut self, id: u64, title: impl Into<String>) -> bool {
        match self.tabs.iter_mut().find(|t| t.id == id) {
            Some(t) => {
                t.title = clean_title(title);
                true
            }
            None => false,
        }
    }

    /// Duplicate a tab next to the original (same title/pin
    /// state for unpinned; a pinned duplicate joins the pinned
    /// group) and activate the copy.
    pub fn duplicate(&mut self, id: u64) -> Option<u64> {
        let pos = self.tabs.iter().position(|t| t.id == id)?;
        if self.tabs.len() >= MAX_TABS {
            return None;
        }
        let source = self.tabs[pos].clone();
        loop {
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id != 0 && !self.tabs.iter().any(|t| t.id == self.next_id) {
                break;
            }
        }
        let new_id = self.next_id;
        self.tabs.insert(
            pos + 1,
            Tab {
                id: new_id,
                title: source.title,
                pinned: source.pinned,
                // A duplicate is a fresh tab the user asked for;
                // it does not inherit close protection.
                locked: false,
            },
        );
        self.active = Some(new_id);
        Some(new_id)
    }

    /// Close every tab except `id`, pinned tabs, and locked
    /// tabs (Explorer / browser "close other tabs"). Returns
    /// how many closed.
    pub fn close_others(&mut self, id: u64) -> usize {
        if !self.tabs.iter().any(|t| t.id == id) {
            return 0;
        }
        let before = self.tabs.len();
        self.tabs.retain(|t| t.id == id || t.pinned || t.locked);
        self.active = Some(id);
        before - self.tabs.len()
    }

    /// Close all unpinned, unlocked tabs to the right of `id`.
    pub fn close_to_right(&mut self, id: u64) -> usize {
        let Some(i) = self.tabs.iter().position(|t| t.id == id) else {
            return 0;
        };
        let before = self.tabs.len();
        let mut kept: Vec<Tab> = self.tabs.drain(..=i).collect();
        kept.extend(self.tabs.drain(..).filter(|t| t.pinned || t.locked));
        self.tabs = kept;
        if self
            .active
            .is_none_or(|a| !self.tabs.iter().any(|t| t.id == a))
        {
            self.active = Some(id);
        }
        before - self.tabs.len()
    }

    /// Close every unpinned, unlocked tab. Active falls to the
    /// last remaining tab, or None.
    pub fn close_unpinned(&mut self) -> usize {
        let before = self.tabs.len();
        self.tabs.retain(|t| t.pinned || t.locked);
        if self
            .active
            .is_none_or(|a| !self.tabs.iter().any(|t| t.id == a))
        {
            self.active = self.tabs.last().map(|t| t.id);
        }
        before - self.tabs.len()
    }

    /// Move the active tab one slot left/right (keyboard reorder,
    /// Ctrl+Shift+PageUp/Down), respecting the pinned boundary.
    pub fn move_active(&mut self, dir: isize) -> bool {
        let Some(i) = self.active_index() else {
            return false;
        };
        let target = i as isize + dir.signum();
        if target < 0 || target as usize >= self.tabs.len() {
            return false;
        }
        let id = self.tabs[i].id;
        self.reorder(id, target as usize);
        self.active_index() != Some(i)
    }

    /// Activate the tab at a 1-based position (Ctrl+1..8; Ctrl+9
    /// is conventionally the last tab, handled by `activate_last`).
    pub fn activate_position(&mut self, position_1_based: usize) -> bool {
        position_1_based
            .checked_sub(1)
            .is_some_and(|i| self.activate_index(i))
    }
    pub fn activate_last(&mut self) -> bool {
        match self.tabs.last() {
            Some(t) => {
                self.active = Some(t.id);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_close_activate_neighbors() {
        let mut b = TabBar::new();
        let a = b.open("A");
        let c = b.open("C");
        b.activate(a);
        let d = b.open("D"); // after A
        assert_eq!(
            b.tabs()
                .iter()
                .map(|t| t.title.as_str())
                .collect::<Vec<_>>(),
            ["A", "D", "C"]
        );
        assert_eq!(b.active_id(), Some(d));
        b.close(d);
        assert_eq!(b.active_id(), Some(c)); // right neighbor
        b.close(c);
        assert_eq!(b.active_id(), Some(a));
        b.close(a);
        assert_eq!(b.active_id(), None);
        assert!(b.close(999).is_none());
    }

    #[test]
    fn cycle_pin_reorder() {
        let mut b = TabBar::new();
        let a = b.open("A");
        let c = b.open("C");
        let d = b.open("D");
        b.activate(a);
        b.prev();
        assert_eq!(b.active_id(), Some(d));
        b.next();
        assert_eq!(b.active_id(), Some(a));
        b.set_pinned(d, true);
        assert_eq!(b.tabs()[0].id, d);
        // unpinned cannot reorder into pinned zone
        b.reorder(c, 0);
        assert_eq!(b.tabs()[0].id, d);
        b.set_pinned(d, false);
        assert!(b.tabs().iter().all(|t| !t.pinned));
        assert!(b.rename(c, "C2"));
        assert_eq!(b.tabs().iter().find(|t| t.id == c).unwrap().title, "C2");
    }
    #[test]
    fn bulk_close_duplicate_and_keyboard_ops() {
        let mut b = TabBar::new();
        let a = b.open("A");
        let c = b.open("C");
        let d = b.open("D");
        let e = b.open("E");
        b.set_pinned(a, true);
        assert_eq!(b.pinned_count(), 1);
        // Duplicate lands next to source and activates.
        let c2 = b.duplicate(c).unwrap();
        assert_ne!(c2, c);
        assert_eq!(b.active_id(), Some(c2));
        assert_eq!(b.close_to_right(c), 3); // order A C c2 D E -> closes c2, D, E
        assert_eq!(b.len(), 2);
        let _ = (d, e);
        // close_others keeps pinned.
        let f = b.open("F");
        assert_eq!(b.close_others(f), 1); // C
        assert_eq!(
            b.tabs()
                .iter()
                .map(|t| t.title.as_str())
                .collect::<Vec<_>>(),
            ["A", "F"]
        );
        // Keyboard reorder cannot cross the pinned boundary.
        assert!(!b.move_active(-1));
        b.activate(a);
        assert!(!b.move_active(1)); // pinned cannot move into unpinned
                                    // Position activation.
        assert!(b.activate_position(2));
        assert_eq!(b.active_id(), Some(f));
        assert!(!b.activate_position(0));
        assert!(b.activate_last());
        assert_eq!(b.close_unpinned(), 1);
        assert_eq!(b.active_id(), Some(a));
    }

    #[test]
    fn titles_are_bounded_and_sanitized() {
        let mut b = TabBar::new();
        let id = b.open("x".repeat(10_000));
        assert_eq!(
            b.active_tab().unwrap().title.chars().count(),
            MAX_TAB_TITLE_CHARS
        );
        assert!(b.rename(id, "a\nb\u{0}c"));
        assert_eq!(b.active_tab().unwrap().title, "abc");
        assert!(b.rename(id, "   "));
        assert_eq!(b.active_tab().unwrap().title, "Untitled");
        // Cap: opening past MAX_TABS does not grow the strip.
        let mut b = TabBar::new();
        for _ in 0..(MAX_TABS + 50) {
            b.open("t");
        }
        assert_eq!(b.len(), MAX_TABS);
    }
    #[test]
    fn locked_tabs_refuse_close_and_bulk_close() {
        let mut b = TabBar::new();
        let a = b.open("A");
        let c = b.open("C");
        let d = b.open("D");
        assert!(b.set_locked(c, true));
        assert!(b.is_locked(c));
        // Single close refuses; tab and active state unchanged.
        b.activate(c);
        assert!(b.close(c).is_none());
        assert_eq!(b.len(), 3);
        assert_eq!(b.active_id(), Some(c));
        // Bulk closes keep the locked tab.
        assert_eq!(b.close_others(a), 1); // D only
        assert!(b.tabs().iter().any(|t| t.id == c));
        let e = b.open("E");
        assert_eq!(b.close_to_right(a), 1); // E only, C kept
        assert!(b.tabs().iter().any(|t| t.id == c));
        assert_eq!(b.close_unpinned(), 1); // A only
        assert_eq!(b.len(), 1);
        // Duplicate does not inherit the lock.
        let dup = b.duplicate(c).unwrap();
        assert!(!b.is_locked(dup));
        // Unlocking restores normal close.
        assert!(b.set_locked(c, false));
        assert!(b.close(c).is_some());
        let _ = (d, e);
    }
    #[test]
    fn proof62_open_after_pinned_keeps_pinned_first_and_format_chars_stripped() {
        let mut b = TabBar::new();
        let a = b.open("A");
        let c = b.open("C");
        b.set_pinned(a, true);
        b.activate(a);
        let d = b.open("Safe\u{202e}evil\u{200b}");
        // New unpinned tab must not land inside/before unpinned group boundary:
        // pinned group is exactly the leading pinned tabs, D after pinned zone.
        assert_eq!(b.tabs()[0].id, a);
        assert!(b.tabs()[1..].iter().all(|t| !t.pinned));
        assert_eq!(
            b.tabs().iter().find(|t| t.id == d).unwrap().title,
            "Safeevil"
        );
        let _ = c;
    }
    #[test]
    fn proof85_open_after_pinned_keeps_pinned_group_first() {
        let mut bar = TabBar::new();
        let a = bar.open("A");
        let b = bar.open("B");
        assert!(bar.set_pinned(a, true));
        assert!(bar.set_pinned(b, true));
        assert!(bar.activate(a));
        let c = bar.open("C");
        assert_eq!(bar.pinned_count(), 2);
        assert_eq!(bar.tabs()[2].id, c);
        assert!(!bar.tabs()[2].pinned);
    }
}
