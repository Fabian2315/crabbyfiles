//! Focus manager: tab order over focusable widget ids.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WidgetId(pub u32);

#[derive(Clone, Debug, Default)]
pub struct FocusManager {
    order: Vec<WidgetId>,
    /// Membership index so register() is O(1) instead of a
    /// linear scan (a 100k-row surface registering focusables
    /// was quadratic).
    registered: std::collections::HashSet<WidgetId>,
    focused: Option<WidgetId>,
}

impl FocusManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, id: WidgetId) {
        const MAX_FOCUSABLE: usize = 100_000;
        if self.order.len() >= MAX_FOCUSABLE {
            return;
        }
        if self.registered.insert(id) {
            self.order.push(id);
        }
    }
    pub fn is_registered(&self, id: WidgetId) -> bool {
        self.registered.contains(&id)
    }
    pub fn clear(&mut self) {
        self.order.clear();
        self.registered.clear();
        self.focused = None;
    }

    pub fn unregister(&mut self, id: WidgetId) {
        // Remember where the focused widget sat so focus can
        // advance to the next surviving widget instead of being
        // dropped (which stranded keyboard users at the top of
        // the tab order on the next Tab press).
        let pos = self.order.iter().position(|&x| x == id);
        self.registered.remove(&id);
        self.order.retain(|&x| x != id);
        if self.focused == Some(id) {
            self.focused = match pos {
                Some(i) if !self.order.is_empty() => Some(self.order[i % self.order.len()]),
                _ => None,
            };
        }
    }

    /// Registered widget ids in tab order.
    pub fn order(&self) -> &[WidgetId] {
        &self.order
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Bounded health report: a focused id that is not registered
    /// (only reachable if a caller mutated state inconsistently)
    /// and duplicate registrations. Cheap enough for debug UI.
    pub fn diagnose(&self) -> FocusDiagnosis {
        let mut seen = std::collections::HashSet::new();
        let duplicates = self.order.iter().filter(|id| !seen.insert(**id)).count();
        FocusDiagnosis {
            registered: self.order.len(),
            focused: self.focused,
            focused_registered: self.focused.is_none_or(|f| self.order.contains(&f)),
            duplicates,
        }
    }

    pub fn focus(&mut self, id: WidgetId) {
        self.register(id);
        // At the cap register() is a no-op for a new id; focusing
        // it anyway left is_focused() true for an unregistered
        // widget (diagnose() unhealthy, cycle() stranded).
        if self.is_registered(id) {
            self.focused = Some(id);
        }
    }

    pub fn blur(&mut self) {
        self.focused = None;
    }

    pub fn focused(&self) -> Option<WidgetId> {
        self.focused
    }

    pub fn is_focused(&self, id: WidgetId) -> bool {
        self.focused == Some(id)
    }

    /// Move focus to next (Tab) / previous (Shift+Tab), wrapping around.
    pub fn cycle(&mut self, forward: bool) -> Option<WidgetId> {
        if self.order.is_empty() {
            return None;
        }
        let next = match self
            .focused
            .and_then(|f| self.order.iter().position(|&x| x == f))
        {
            None => {
                if forward {
                    self.order[0]
                } else {
                    *self.order.last().unwrap()
                }
            }
            Some(i) => {
                let n = self.order.len();
                let j = if forward {
                    (i + 1) % n
                } else {
                    (i + n - 1) % n
                };
                self.order[j]
            }
        };
        self.focused = Some(next);
        Some(next)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusDiagnosis {
    pub registered: usize,
    pub focused: Option<WidgetId>,
    pub focused_registered: bool,
    pub duplicates: usize,
}

impl FocusDiagnosis {
    pub fn is_healthy(&self) -> bool {
        self.focused_registered && self.duplicates == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_cycles_and_wraps() {
        let mut fm = FocusManager::new();
        for i in 1..=3 {
            fm.register(WidgetId(i));
        }
        assert_eq!(fm.cycle(true), Some(WidgetId(1)));
        assert_eq!(fm.cycle(true), Some(WidgetId(2)));
        assert_eq!(fm.cycle(false), Some(WidgetId(1)));
        assert_eq!(fm.cycle(false), Some(WidgetId(3)));
        fm.unregister(WidgetId(3));
        // Focus advances (wrapping) instead of being dropped.
        assert_eq!(fm.focused(), Some(WidgetId(1)));
    }

    #[test]
    fn unregister_focused_advances_to_next_survivor() {
        let mut fm = FocusManager::new();
        for i in 1..=4 {
            fm.register(WidgetId(i));
        }
        fm.focus(WidgetId(2));
        fm.unregister(WidgetId(2));
        assert_eq!(fm.focused(), Some(WidgetId(3)));
        fm.unregister(WidgetId(4));
        assert_eq!(fm.focused(), Some(WidgetId(3)));
        fm.unregister(WidgetId(1));
        fm.unregister(WidgetId(3));
        assert_eq!(fm.focused(), None);
        assert_eq!(fm.cycle(true), None);
        assert!(fm.is_empty() && fm.diagnose().is_healthy());
    }

    #[test]
    fn duplicate_registration_is_idempotent_and_diagnosed() {
        let mut fm = FocusManager::new();
        fm.register(WidgetId(1));
        fm.register(WidgetId(1));
        assert_eq!(fm.order(), &[WidgetId(1)]);
        assert_eq!(fm.len(), 1);
        assert_eq!(fm.diagnose().duplicates, 0);
    }
    #[test]
    fn register_is_idempotent_at_scale_and_clearable() {
        let mut fm = FocusManager::new();
        for i in 0..50_000u32 {
            fm.register(WidgetId(i));
            fm.register(WidgetId(i)); // duplicate: no growth
        }
        assert_eq!(fm.len(), 50_000);
        assert!(fm.is_registered(WidgetId(49_999)));
        fm.focus(WidgetId(25_000));
        fm.unregister(WidgetId(25_000));
        assert_eq!(fm.focused(), Some(WidgetId(25_001)));
        assert!(!fm.is_registered(WidgetId(25_000)));
        fm.clear();
        assert!(fm.is_empty() && fm.focused().is_none());
        assert!(fm.diagnose().is_healthy());
    }
    #[test]
    fn proof62_focus_at_cap_does_not_focus_unregistered() {
        let mut fm = FocusManager::new();
        for i in 0..100_000u32 {
            fm.register(WidgetId(i));
        }
        fm.focus(WidgetId(999_999));
        assert!(!fm.is_focused(WidgetId(999_999)));
        assert!(fm.diagnose().is_healthy());
        // Focusing a registered id at cap still works.
        fm.focus(WidgetId(7));
        assert!(fm.is_focused(WidgetId(7)));
    }
}
