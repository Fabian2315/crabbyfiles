//! Pure tab model: ordering, activation, close semantics.
//! The window owns rendering/input; this owns which tab is active
//! after every mutation so the rules are unit-tested headlessly.
//!
//! Hardening: the set is capped ([`MAX_TABS`]) because every tab
//! owns a live PTY process, cycle deltas cannot overflow, and
//! [`sanitize_tab_title`] bounds hostile OSC titles before they
//! reach a tab label, the window title, or an accessibility name.

/// Hard cap on open tabs. Each tab is a PTY child process with its
/// own scrollback, so an unbounded set is a resource-exhaustion
/// hole (held Ctrl+Shift+T, a scripted agent, a hostile restore
/// file). 64 matches the agent facade's spawn cap.
pub const MAX_TABS: usize = 64;

/// Display cap for a sanitized tab title, in chars (ellipsis
/// included). Tab labels fit far less; this bounds the strings
/// handed to text measurement and accessibility names.
pub const MAX_TAB_TITLE_CHARS: usize = 128;

/// Make an untrusted tab title (OSC 0/2 from whatever program runs
/// in the tab) safe to display: C0/C1 controls and DEL are dropped,
/// bidi-override/isolate and zero-width format characters are
/// dropped (they let a title visually impersonate another tab),
/// whitespace runs collapse to one space, ends are trimmed, and
/// the result is capped at [`MAX_TAB_TITLE_CHARS`] chars with an
/// ellipsis. Empty after cleaning yields `fallback` (itself
/// cleaned the same way, without recursion); if that is empty too,
/// `"Terminal"`.
pub fn sanitize_tab_title(title: &str, fallback: &str) -> String {
    fn clean(s: &str) -> String {
        let mut out = String::new();
        let mut chars = 0usize;
        let mut pending_space = false;
        let mut truncated = false;
        // Bounded examined input (proof14 late audit).
        for ch in s.chars().take(4096) {
            // Shared spoof-format set: the narrow copy kept
            // tag/deprecated format controls and stripped
            // legitimate ZWJ/ZWNJ from titles.
            let drop = ch.is_control() || crate::proof3::is_spoof_format(ch);
            if drop {
                continue;
            }
            if ch.is_whitespace() {
                pending_space = !out.is_empty();
                continue;
            }
            let need = usize::from(pending_space) + 1;
            if chars + need > MAX_TAB_TITLE_CHARS {
                truncated = true;
                break;
            }
            if pending_space {
                out.push(' ');
                chars += 1;
                pending_space = false;
            }
            out.push(ch);
            chars += 1;
        }
        if truncated {
            // Ellipsis replaces the last kept char so the cap
            // (ellipsis included) still holds. chars >= 1 here:
            // truncation only triggers once the cap is reached.
            out.pop();
            out.push('…');
        }
        out
    }
    // Invisible-only titles (ZWJ/VS/combining marks are
    // legitimate in real titles, so they survive clean)
    // must not defeat the fallback (proof22).
    let visible = |s: &str| crate::width::str_width(s, crate::width::Ambiguous::Narrow) > 0;
    let cleaned = clean(title);
    if visible(&cleaned) {
        return cleaned;
    }
    let fb = clean(fallback);
    if !visible(&fb) {
        "Terminal".to_string()
    } else {
        fb
    }
}

pub struct TabSet<T> {
    tabs: Vec<T>,
    active: usize,
}

impl<T> Default for TabSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> TabSet<T> {
    pub fn new() -> Self {
        Self {
            tabs: Vec::new(),
            active: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.tabs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.tabs.is_empty()
    }
    pub fn active_index(&self) -> usize {
        self.active
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.tabs.iter()
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.tabs.iter_mut()
    }
    pub fn active(&self) -> Option<&T> {
        self.tabs.get(self.active)
    }
    pub fn active_mut(&mut self) -> Option<&mut T> {
        self.tabs.get_mut(self.active)
    }
    pub fn is_full(&self) -> bool {
        self.tabs.len() >= MAX_TABS
    }
    pub fn remaining_capacity(&self) -> usize {
        MAX_TABS.saturating_sub(self.tabs.len())
    }
    pub fn get(&self, index: usize) -> Option<&T> {
        self.tabs.get(index)
    }
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.tabs.get_mut(index)
    }
    /// Append a tab and make it active (browser/terminal
    /// convention). At [`MAX_TABS`] the tab is refused and dropped
    /// (dropping its PTY) and the active tab is unchanged; the
    /// returned index is the active one. Callers that want to
    /// surface the refusal use [`Self::try_push`].
    pub fn push(&mut self, tab: T) -> usize {
        match self.try_push(tab) {
            Ok(i) => i,
            Err(_) => self.active,
        }
    }
    /// [`Self::push`] that hands the tab back when full instead of
    /// dropping it, so the caller can report the refusal.
    pub fn try_push(&mut self, tab: T) -> Result<usize, T> {
        if self.is_full() {
            return Err(tab);
        }
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        Ok(self.active)
    }
    /// Insert at `index` (clamped to the end) without stealing
    /// activation: the previously active tab stays active, shifting
    /// right when the insert lands at or before it. Inserting into
    /// an empty set activates the new tab. Refused (tab handed
    /// back) when full.
    pub fn try_insert(&mut self, index: usize, tab: T) -> Result<usize, T> {
        if self.is_full() {
            return Err(tab);
        }
        let at = index.min(self.tabs.len());
        let was_empty = self.tabs.is_empty();
        self.tabs.insert(at, tab);
        if was_empty {
            self.active = 0;
        } else if at <= self.active {
            self.active += 1;
        }
        Ok(at)
    }
    /// Move the tab at `from` to position `to` (both must exist;
    /// `to` is the index in the final order). The active tab keeps
    /// its identity wherever it lands. False when out of range.
    pub fn move_tab(&mut self, from: usize, to: usize) -> bool {
        if from >= self.tabs.len() || to >= self.tabs.len() {
            return false;
        }
        if from == to {
            return true;
        }
        let tab = self.tabs.remove(from);
        self.tabs.insert(to, tab);
        self.active = if self.active == from {
            to
        } else if from < self.active && self.active <= to {
            self.active - 1
        } else if to <= self.active && self.active < from {
            self.active + 1
        } else {
            self.active
        };
        true
    }
    pub fn activate(&mut self, index: usize) -> bool {
        if index < self.tabs.len() {
            self.active = index;
            true
        } else {
            false
        }
    }
    /// Close `index`. Closing the active tab activates its right
    /// neighbour (or the new last tab); closing a tab left of the
    /// active one keeps the same tab active. Returns the removed tab
    /// so the caller drops its PTY session.
    pub fn close(&mut self, index: usize) -> Option<T> {
        if index >= self.tabs.len() {
            return None;
        }
        let removed = self.tabs.remove(index);
        if self.tabs.is_empty() {
            self.active = 0;
        } else if index < self.active {
            self.active -= 1;
        } else if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        }
        Some(removed)
    }
    /// Close the active tab; same neighbour rule as [`Self::close`].
    pub fn close_active(&mut self) -> Option<T> {
        if self.tabs.is_empty() {
            None
        } else {
            self.close(self.active)
        }
    }
    /// Close every tab except `index`, which becomes active.
    /// Removed tabs come back in their original order so the
    /// caller drops their PTYs. Out-of-range index closes nothing.
    pub fn close_others(&mut self, index: usize) -> Vec<T> {
        if index >= self.tabs.len() {
            return Vec::new();
        }
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(1);
        for (i, tab) in self.tabs.drain(..).enumerate() {
            if i == index {
                kept.push(tab);
            } else {
                removed.push(tab);
            }
        }
        self.tabs = kept;
        self.active = 0;
        removed
    }
    /// Close every tab right of `index` (kept, and active if it
    /// was beyond the cut). Removed in original order.
    pub fn close_to_right(&mut self, index: usize) -> Vec<T> {
        if index >= self.tabs.len() {
            return Vec::new();
        }
        let removed: Vec<T> = self.tabs.drain(index + 1..).collect();
        if self.active > index {
            self.active = index;
        }
        removed
    }
    /// Close every tab left of `index`. The tab at `index` becomes
    /// first; the previously active tab stays active when it
    /// survives, otherwise the kept tab activates.
    pub fn close_to_left(&mut self, index: usize) -> Vec<T> {
        if index >= self.tabs.len() {
            return Vec::new();
        }
        let removed: Vec<T> = self.tabs.drain(..index).collect();
        self.active = self.active.saturating_sub(index);
        removed
    }
    /// Close every tab matching `pred` (e.g. all exited shells),
    /// returning them in original order. If the active tab is
    /// closed, its nearest surviving right neighbour activates,
    /// else the new last tab — the [`Self::close`] rule extended.
    pub fn close_where(&mut self, mut pred: impl FnMut(&T) -> bool) -> Vec<T> {
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(self.tabs.len());
        let mut new_active: Option<usize> = None;
        let mut right_neighbour: Option<usize> = None;
        for (i, tab) in self.tabs.drain(..).enumerate() {
            if pred(&tab) {
                removed.push(tab);
            } else {
                if i == self.active {
                    new_active = Some(kept.len());
                } else if i > self.active && right_neighbour.is_none() {
                    right_neighbour = Some(kept.len());
                }
                kept.push(tab);
            }
        }
        self.tabs = kept;
        self.active = match (new_active, right_neighbour) {
            (Some(a), _) => a,
            (None, Some(r)) => r,
            (None, None) => self.tabs.len().saturating_sub(1),
        };
        removed
    }
    /// Remove all tabs (session restore / window teardown),
    /// returning them in order for PTY drop.
    pub fn drain_all(&mut self) -> Vec<T> {
        self.active = 0;
        self.tabs.drain(..).collect()
    }
    pub fn cycle(&mut self, delta: isize) {
        if self.tabs.is_empty() {
            return;
        }
        // Reduce the delta first: `active + delta` overflows for
        // delta near isize::MIN/MAX (panic in debug, wrap in
        // release), and rem_euclid of the reduced delta is exact.
        let n = self.tabs.len() as isize;
        let step = delta.rem_euclid(n);
        self.active = (self.active as isize + step).rem_euclid(n) as usize;
    }
    /// Insert a tab at `index` (clamped to the end) without
    /// stealing activation, unless the set was empty. The active
    /// tab stays the same tab, shifting right when needed.
    pub fn insert(&mut self, index: usize, tab: T) -> usize {
        // Legacy wrapper: at MAX_TABS the tab is dropped (its
        // PTY with it) and the active index is returned, like
        // `push`; `try_insert` surfaces the refusal.
        match self.try_insert(index, tab) {
            Ok(at) => at,
            Err(_) => self.active,
        }
    }
}

/// How many closed tabs reopening remembers. Each entry is
/// just a respawn snapshot (profile/cwd/title — the process
/// and scrollback are gone and are not claimed back), so the
/// cap is about not resurrecting ancient accidents, not memory.
pub const MAX_CLOSED_TABS: usize = 16;

/// One closed tab awaiting possible reopen: the caller's
/// respawn snapshot plus the index it occupied, so reopening
/// puts it back where it was (clamped to the current strip).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedTab<S> {
    pub snapshot: S,
    pub index: usize,
}

/// Bounded stack of recently closed tabs, most recent on top
/// (browser-style reopen). Pushing past [`MAX_CLOSED_TABS`]
/// forgets the oldest entry.
pub struct ClosedTabs<S> {
    stack: Vec<ClosedTab<S>>,
}

impl<S> Default for ClosedTabs<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> ClosedTabs<S> {
    pub fn new() -> Self {
        Self { stack: Vec::new() }
    }
    pub fn len(&self) -> usize {
        self.stack.len()
    }
    pub fn is_empty(&self) -> bool {
        self.stack.is_empty()
    }
    /// Remember a closed tab. The oldest entry is forgotten
    /// when the stack is already at the cap.
    pub fn push(&mut self, snapshot: S, index: usize) {
        if self.stack.len() >= MAX_CLOSED_TABS {
            self.stack.remove(0);
        }
        self.stack.push(ClosedTab { snapshot, index });
    }
    /// Take the most recently closed tab, if any.
    pub fn pop(&mut self) -> Option<ClosedTab<S>> {
        self.stack.pop()
    }
    /// The most recently closed tab without taking it (for a
    /// status hint naming what reopen would restore).
    pub fn peek(&self) -> Option<&ClosedTab<S>> {
        self.stack.last()
    }
    pub fn clear(&mut self) {
        self.stack.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_activates_and_cycle_wraps() {
        let mut t = TabSet::new();
        t.push("ps");
        t.push("bash");
        t.push("bash2");
        assert_eq!(t.active(), Some(&"bash2"));
        t.cycle(1);
        assert_eq!(t.active(), Some(&"ps"));
        t.cycle(-1);
        assert_eq!(t.active(), Some(&"bash2"));
    }

    #[test]
    fn close_active_picks_neighbour() {
        let mut t = TabSet::new();
        for s in ["a", "b", "c"] {
            t.push(s);
        }
        t.activate(1);
        assert_eq!(t.close(1), Some("b"));
        assert_eq!(t.active(), Some(&"c"));
        assert_eq!(t.close(1), Some("c"));
        assert_eq!(t.active(), Some(&"a"));
        assert_eq!(t.close(0), Some("a"));
        assert!(t.is_empty());
        assert_eq!(t.active(), None);
        assert_eq!(t.close(0), None);
    }

    #[test]
    fn move_tab_activation_follows_the_same_tab() {
        let mut t = TabSet::new();
        for s in ["a", "b", "c", "d"] {
            t.push(s);
        }
        t.activate(1); // b
        assert!(t.move_tab(1, 3));
        assert_eq!(t.iter().copied().collect::<Vec<_>>(), ["a", "c", "d", "b"]);
        assert_eq!(t.active(), Some(&"b"));
        // Moving another tab across the active one shifts index only.
        assert!(t.move_tab(0, 2));
        assert_eq!(t.iter().copied().collect::<Vec<_>>(), ["c", "d", "a", "b"]);
        assert_eq!(t.active(), Some(&"b"));
        assert!(t.move_tab(3, 0));
        assert_eq!(t.active(), Some(&"b"));
        assert_eq!(t.active_index(), 0);
        assert!(!t.move_tab(0, 4));
        assert!(!t.move_tab(9, 0));
        assert!(t.move_tab(2, 2));
        assert_eq!(t.active(), Some(&"b"));
    }

    #[test]
    fn insert_keeps_active_tab_and_clamps_index() {
        let mut t = TabSet::new();
        assert_eq!(t.insert(5, "a"), 0);
        assert_eq!(t.active(), Some(&"a"));
        t.push("c");
        t.activate(1);
        assert_eq!(t.insert(1, "b"), 1);
        assert_eq!(t.iter().copied().collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(t.active(), Some(&"c"));
        assert_eq!(t.insert(99, "d"), 3);
        assert_eq!(t.active(), Some(&"c"));
    }

    #[test]
    fn close_others_and_close_to_right() {
        let mut t = TabSet::new();
        for s in ["a", "b", "c", "d"] {
            t.push(s);
        }
        t.activate(3);
        assert_eq!(t.close_to_right(1), ["c", "d"]);
        assert_eq!(t.active(), Some(&"b"));
        assert_eq!(t.close_to_right(9), Vec::<&str>::new());
        t.push("c");
        t.push("d");
        assert_eq!(t.close_others(1), ["a", "c", "d"]);
        assert_eq!(t.iter().copied().collect::<Vec<_>>(), ["b"]);
        assert_eq!(t.active(), Some(&"b"));
        assert_eq!(t.close_others(5), Vec::<&str>::new());
        assert_eq!(t.active(), Some(&"b"));
    }

    #[test]
    fn close_left_of_active_keeps_tab() {
        let mut t = TabSet::new();
        for s in ["a", "b", "c"] {
            t.push(s);
        }
        t.activate(2);
        t.close(0);
        assert_eq!(t.active(), Some(&"c"));
        assert_eq!(t.active_index(), 1);
    }
    fn set(items: &[&'static str], active: usize) -> TabSet<&'static str> {
        let mut t = TabSet::new();
        for s in items.iter().copied() {
            t.push(s);
        }
        t.activate(active);
        t
    }
    fn order(t: &TabSet<&'static str>) -> Vec<&'static str> {
        t.iter().copied().collect()
    }

    #[test]
    fn cap_refuses_beyond_max_tabs() {
        let mut t = TabSet::new();
        for i in 0..MAX_TABS {
            assert_eq!(t.try_push(i), Ok(i));
        }
        assert!(t.is_full());
        assert_eq!(t.remaining_capacity(), 0);
        // try_push hands the tab back; push drops it, keeps active.
        assert_eq!(t.try_push(999), Err(999));
        t.activate(3);
        assert_eq!(t.push(1000), 3);
        assert_eq!(t.len(), MAX_TABS);
        assert_eq!(t.active(), Some(&3));
        assert_eq!(t.try_insert(0, 1001), Err(1001));
        // Closing one reopens exactly one slot.
        t.close(0);
        assert_eq!(t.remaining_capacity(), 1);
        assert_eq!(t.try_push(7), Ok(MAX_TABS - 1));
    }

    #[test]
    fn cycle_extreme_deltas_do_not_overflow() {
        let mut t = set(&["a", "b", "c"], 0);
        t.cycle(isize::MAX);
        assert_eq!(t.active_index(), (isize::MAX.rem_euclid(3)) as usize);
        t.cycle(isize::MIN);
        let expect = ((isize::MAX.rem_euclid(3) + isize::MIN.rem_euclid(3)) % 3) as usize;
        assert_eq!(t.active_index(), expect);
        t.cycle(3);
        assert_eq!(t.active_index(), expect);
        let mut empty: TabSet<&str> = TabSet::new();
        empty.cycle(isize::MIN);
        assert_eq!(empty.active(), None);
    }

    #[test]
    fn insert_keeps_active_identity_and_clamps() {
        let mut t = set(&["a", "b", "c"], 1);
        assert_eq!(t.try_insert(0, "x"), Ok(0));
        assert_eq!(order(&t), ["x", "a", "b", "c"]);
        assert_eq!(t.active(), Some(&"b"));
        assert_eq!(t.try_insert(99, "z"), Ok(4));
        assert_eq!(t.active(), Some(&"b"));
        assert_eq!(t.try_insert(2, "y"), Ok(2));
        assert_eq!(t.active(), Some(&"b"));
        let mut e: TabSet<&str> = TabSet::new();
        assert_eq!(e.try_insert(5, "only"), Ok(0));
        assert_eq!(e.active(), Some(&"only"));
    }

    #[test]
    fn move_tab_preserves_active_identity() {
        // Move active itself.
        let mut t = set(&["a", "b", "c", "d"], 1);
        assert!(t.move_tab(1, 3));
        assert_eq!(order(&t), ["a", "c", "d", "b"]);
        assert_eq!(t.active(), Some(&"b"));
        // Move across active, both directions.
        let mut t = set(&["a", "b", "c", "d"], 2);
        assert!(t.move_tab(0, 3));
        assert_eq!(order(&t), ["b", "c", "d", "a"]);
        assert_eq!(t.active(), Some(&"c"));
        assert!(t.move_tab(3, 0));
        assert_eq!(order(&t), ["a", "b", "c", "d"]);
        assert_eq!(t.active(), Some(&"c"));
        // No-op and out-of-range.
        assert!(t.move_tab(2, 2));
        assert!(!t.move_tab(4, 0));
        assert!(!t.move_tab(0, 4));
        assert_eq!(order(&t), ["a", "b", "c", "d"]);
        assert_eq!(t.active(), Some(&"c"));
    }

    #[test]
    fn close_others_and_sides() {
        let mut t = set(&["a", "b", "c", "d"], 3);
        assert_eq!(t.close_others(9), Vec::<&str>::new());
        assert_eq!(t.close_others(1), ["a", "c", "d"]);
        assert_eq!(order(&t), ["b"]);
        assert_eq!(t.active(), Some(&"b"));

        let mut t = set(&["a", "b", "c", "d"], 3);
        assert_eq!(t.close_to_right(1), ["c", "d"]);
        assert_eq!(t.active(), Some(&"b"));
        assert_eq!(t.close_to_right(9), Vec::<&str>::new());

        let mut t = set(&["a", "b", "c", "d"], 2);
        assert_eq!(t.close_to_left(1), ["a"]);
        assert_eq!(order(&t), ["b", "c", "d"]);
        assert_eq!(t.active(), Some(&"c"));
        // Active inside the cut: kept tab activates.
        let mut t = set(&["a", "b", "c", "d"], 0);
        assert_eq!(t.close_to_left(2), ["a", "b"]);
        assert_eq!(t.active(), Some(&"c"));
    }

    #[test]
    fn close_where_neighbour_rules() {
        // Active survives.
        let mut t = set(&["a", "x", "b", "x"], 2);
        assert_eq!(t.close_where(|s| *s == "x"), ["x", "x"]);
        assert_eq!(t.active(), Some(&"b"));
        // Active closed: right neighbour wins.
        let mut t = set(&["a", "x", "b"], 1);
        assert_eq!(t.close_where(|s| *s == "x"), ["x"]);
        assert_eq!(t.active(), Some(&"b"));
        // Active closed, nothing right: new last.
        let mut t = set(&["a", "b", "x"], 2);
        t.close_where(|s| *s == "x");
        assert_eq!(t.active(), Some(&"b"));
        // Everything closed.
        let mut t = set(&["x", "x"], 1);
        assert_eq!(t.close_where(|_| true).len(), 2);
        assert!(t.is_empty());
        assert_eq!(t.active(), None);
        assert_eq!(t.active_index(), 0);
    }

    #[test]
    fn close_active_and_drain_all() {
        let mut t = set(&["a", "b", "c"], 0);
        assert_eq!(t.close_active(), Some("a"));
        assert_eq!(t.active(), Some(&"b"));
        assert_eq!(t.drain_all(), ["b", "c"]);
        assert!(t.is_empty());
        assert_eq!(t.close_active(), None);
        assert_eq!(t.drain_all(), Vec::<&str>::new());
    }

    #[test]
    fn closed_tabs_reopen_most_recent_first_and_cap() {
        let mut closed: ClosedTabs<&str> = ClosedTabs::new();
        assert!(closed.is_empty());
        assert_eq!(closed.pop(), None);
        closed.push("a", 0);
        closed.push("b", 2);
        assert_eq!(closed.len(), 2);
        assert_eq!(closed.peek().map(|c| (c.snapshot, c.index)), Some(("b", 2)));
        assert_eq!(closed.pop().map(|c| c.snapshot), Some("b"));
        assert_eq!(closed.pop().map(|c| (c.snapshot, c.index)), Some(("a", 0)));
        assert!(closed.is_empty());
        // Past the cap the oldest are forgotten, newest kept.
        for i in 0..MAX_CLOSED_TABS + 4 {
            closed.push("x", i);
        }
        assert_eq!(closed.len(), MAX_CLOSED_TABS);
        assert_eq!(closed.peek().map(|c| c.index), Some(MAX_CLOSED_TABS + 3));
        assert_eq!(closed.pop().map(|c| c.index), Some(MAX_CLOSED_TABS + 3));
        closed.clear();
        assert!(closed.is_empty());
    }

    #[test]
    fn sanitize_strips_controls_bidi_and_collapses_space() {
        assert_eq!(
            sanitize_tab_title("  vim\u{1b}[31m\u{7}\t file.rs \n", "bash"),
            "vim[31m file.rs"
        );
        // Bidi override + zero-width impersonation attempt.
        assert_eq!(
            sanitize_tab_title("bash\u{202e}hsab\u{200b}\u{2066}x\u{2069}", "bash"),
            "bashhsabx"
        );
        assert_eq!(
            sanitize_tab_title("\u{0}\u{1f}\u{7f}\u{85}", "bash"),
            "bash"
        );
        assert_eq!(sanitize_tab_title("", ""), "Terminal");
        assert_eq!(sanitize_tab_title("   ", "  PowerShell "), "PowerShell");
        // Non-ASCII printable text survives untouched.
        assert_eq!(
            sanitize_tab_title("caf\u{e9} \u{65e5}\u{672c}", "bash"),
            "caf\u{e9} \u{65e5}\u{672c}"
        );
    }

    #[test]
    fn sanitize_caps_at_char_boundary_with_ellipsis() {
        let long = "\u{e9}".repeat(500);
        let out = sanitize_tab_title(&long, "bash");
        assert_eq!(out.chars().count(), MAX_TAB_TITLE_CHARS);
        assert!(out.ends_with('…'));
        // Exactly at cap: no ellipsis, nothing lost.
        let exact = "a".repeat(MAX_TAB_TITLE_CHARS);
        assert_eq!(sanitize_tab_title(&exact, "bash"), exact);
        // Trailing space past the cap is not truncation.
        let padded = format!("{}   ", "a".repeat(MAX_TAB_TITLE_CHARS));
        assert_eq!(sanitize_tab_title(&padded, "bash"), exact);
        // One char over: ellipsis marks it.
        let over = "a".repeat(MAX_TAB_TITLE_CHARS + 1);
        let out = sanitize_tab_title(&over, "bash");
        assert_eq!(out.chars().count(), MAX_TAB_TITLE_CHARS);
        assert!(out.ends_with('…'));
    }
}
