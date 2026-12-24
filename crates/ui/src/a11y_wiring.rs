//! Wiring layer: the one object a surface (Explorer, a suite app,
//! the shell) owns to actually *use* the accessibility model —
//! [`FocusRegistry`] traversal, [`AccessibilitySettings`]
//! resolution (high contrast / reduced motion / text scale /
//! focus indicator), the semantics audit + conversion, live-region
//! announcements, and the sticky/slow/bounce key aids.
//!
//! Before this module the model pieces existed but no surface
//! consumed them together: Explorer cycled a hand-built target
//! list, its high-contrast setting was stored but never applied
//! to the theme, the focus ring ignored pointer modality and the
//! focus-highlight preference, and suite apps had a click-hit
//! registry with no keyboard path at all. Surfaces now:
//!
//! 1. rebuild their [`FocusEntry`] list each layout and call
//!    [`A11ySurface::sync_entries`] (focus survives by stable
//!    `action_id`, so a relayout never drops the user's place);
//! 2. route Tab / Shift+Tab / arrows / Alt+letter through
//!    [`A11ySurface::handle_nav_key`] and activate the returned
//!    action id themselves (the registry moves focus, the surface
//!    activates — the same split AT commands use);
//! 3. paint [`A11ySurface::focus_ring`] when it returns one
//!    (keyboard/AT focus, or always when the user asked for a
//!    persistent highlight; suppressed after pointer focus);
//! 4. resolve every theme through
//!    [`A11ySurface::apply_to_theme`] and every animation
//!    duration through [`A11ySurface::motion_duration_ms`], so
//!    high contrast, reduced transparency, reduced motion and
//!    text scale cannot be forgotten per-surface;
//! 5. publish semantics via [`publish_semantics`], which audits
//!    the rich tree and converts it to the bridge snapshot.
//!
//! Honest limits: this is the in-app wiring. It does not verify
//! any platform bridge against a real screen reader (Orca /
//! Narrator / VoiceOver verification is still owed — see
//! `docs/ACCESSIBILITY.md`).

use foundation::Rect;

use crate::a11y_settings::{AccessibilitySettings, Modifier, StickyState, SystemPreferences};
use crate::accessibility::{A11yNode, LiveRegion, Role};
use crate::focus::WidgetId;
use crate::focus_nav::{
    FocusEntry, FocusModality, FocusRegistry, NavDirection, NavKey, NavOutcome,
};
use crate::input_aids::{DeliveredKey, InputAids, KeyDownOutcome, KeyUpOutcome};
use crate::semantics::{audit_tree, Announcement, AnnouncementQueue, SemanticIssue, SemanticNode};
use crate::theme::Theme;

/// What a navigation key did, in surface terms: the stable action
/// id that now holds focus (`None` when focus could not move but
/// the key was still consumed, e.g. Tab trapped in a modal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NavResult {
    /// Focus moved to (or was confirmed on) this action id.
    Focused(String),
    /// Navigation key consumed, focus unchanged (edge of a
    /// non-wrapping scope, single stop, ...). Swallow the key.
    Trapped,
    /// Not a navigation target: let the surface handle the key.
    Unhandled,
}

/// Geometry + style for painting the focus ring this frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FocusRing {
    pub rect: Rect,
    pub thickness: f32,
    pub radius: f32,
}

/// The per-surface accessibility controller. Cheap to keep for the
/// life of a window; entries are re-synced per layout.
pub struct A11ySurface {
    registry: FocusRegistry,
    pub settings: AccessibilitySettings,
    pub system: SystemPreferences,
    announcements: AnnouncementQueue,
    input_aids: InputAids,
}

impl Default for A11ySurface {
    fn default() -> Self {
        Self::new(
            AccessibilitySettings::default(),
            SystemPreferences::default(),
        )
    }
}

impl A11ySurface {
    pub fn new(settings: AccessibilitySettings, system: SystemPreferences) -> Self {
        Self {
            registry: FocusRegistry::new(),
            settings: settings.clamped(),
            system,
            announcements: AnnouncementQueue::default(),
            input_aids: InputAids::new(),
        }
    }

    /// Replace settings/system (Settings page edit, host
    /// preference change). Returns what changed so the surface
    /// only redoes the work it must.
    pub fn update_settings(
        &mut self,
        settings: AccessibilitySettings,
        system: SystemPreferences,
    ) -> crate::a11y_settings::SettingsChange {
        // Resolved diff: a host-side flip (OS high contrast /
        // reduce-motion / text scale) with unchanged Crabby
        // settings is still a change the surface must render.
        let change = self
            .settings
            .diff_resolved(&self.system, &settings, &system);
        self.settings = settings.clamped();
        self.system = system;
        self.input_aids.settings_changed(&self.settings);
        change
    }

    // ---------- focus registry sync ----------

    /// Replace the registered controls with this layout's list.
    /// Focus is preserved by stable `action_id` (falling back to
    /// widget id), including its modality, so rebuilding entries
    /// every frame/layout is safe. When the focused control
    /// vanished, focus advances to the first surviving Tab stop
    /// instead of being lost. Modal scopes are the caller's to
    /// manage via [`Self::registry_mut`] when a dialog opens; a
    /// plain sync keeps the scope stack intact.
    pub fn sync_entries(&mut self, entries: Vec<FocusEntry>) {
        let prev_action = self.focused_action_id().map(str::to_string);
        let prev_id = self.registry.focused();
        let prev_modality = self.registry.modality();
        let scopes = self.registry.modal_depth();
        // Rebuild in place: clear() would drop the scope stack, so
        // unregister everything instead.
        let old_ids: Vec<WidgetId> = self.registry.tab_order();
        // tab_order only lists stops; collect the rest via a
        // retain of a scope that cannot exist is not available, so
        // rebuild from scratch and restore scopes count only when
        // there were none (the common surface case). Modal users
        // re-push after sync; see registry_mut docs.
        let _ = old_ids;
        if scopes == 0 {
            self.registry = FocusRegistry::new();
        } else {
            // Keep the existing registry (and its modal trap) and
            // upsert; stale entries outside the new layout are
            // disabled by marking them hidden below.
            let new_ids: Vec<WidgetId> = entries.iter().map(|e| e.id).collect();
            for entry in entries {
                self.registry.register(entry);
            }
            // Hide anything the new layout no longer contains.
            // (Ids are surface-assigned and stable per control.)
            // Scan *all* entries, not just Tab stops: roving-group
            // members and tab_index<0 entries are not stops, and
            // stale ones previously stayed reachable by arrows,
            // access keys and AT focus after vanishing.
            let stale: Vec<WidgetId> = self
                .registry
                .entries()
                .iter()
                .map(|e| e.id)
                .filter(|id| !new_ids.contains(id))
                .collect();
            for id in stale {
                if let Some(mut e) = self.registry.entry(id).cloned() {
                    e.visible = false;
                    self.registry.register(e);
                }
            }
            self.restore_focus(prev_action.as_deref(), prev_id, prev_modality);
            return;
        }
        for entry in entries {
            self.registry.register(entry);
        }
        self.restore_focus(prev_action.as_deref(), prev_id, prev_modality);
    }

    fn restore_focus(
        &mut self,
        prev_action: Option<&str>,
        prev_id: Option<WidgetId>,
        modality: FocusModality,
    ) {
        if let Some(action) = prev_action {
            if self.focus_action(action, modality) {
                return;
            }
        }
        if let Some(id) = prev_id {
            if self.registry.focus(id, modality).is_some() || self.registry.focused() == Some(id) {
                return;
            }
        }
        // Focused control vanished: land on the first Tab stop so
        // keyboard users are never stranded with no focus.
        if prev_id.is_some() {
            if let Some(first) = self.registry.tab_order().into_iter().next() {
                self.registry.focus(first, FocusModality::Programmatic);
            }
        }
    }

    /// Bounded health report across the wiring: registry issues
    /// (duplicate ids, modal trap with no stop, bad bounds) plus
    /// settings values outside their clamped ranges. Empty is
    /// healthy. For debug UI and surface tests.
    pub fn diagnose(&self) -> Vec<&'static str> {
        let mut out = self.registry.diagnose();
        out.extend(self.settings.diagnose());
        out
    }

    pub fn registry(&self) -> &FocusRegistry {
        &self.registry
    }

    /// Direct registry access for modal scopes
    /// (`push_scope`/`pop_scope`) and other advanced routing.
    /// After a modal sync, re-push the scope if the surface
    /// rebuilt entries while the dialog was open.
    pub fn registry_mut(&mut self) -> &mut FocusRegistry {
        &mut self.registry
    }

    pub fn focused_action_id(&self) -> Option<&str> {
        let id = self.registry.focused()?;
        self.registry.entry(id)?.action_id.as_deref()
    }

    pub fn focused_id(&self) -> Option<WidgetId> {
        self.registry.focused()
    }

    pub fn modality(&self) -> FocusModality {
        self.registry.modality()
    }

    /// Focus a control by stable id. `Pointer` modality suppresses
    /// the ring (unless always-visible); keyboard/AT shows it.
    pub fn focus_action(&mut self, action_id: &str, modality: FocusModality) -> bool {
        let Some(id) = self
            .registry
            .tab_order()
            .into_iter()
            .chain(
                // Roving-group members are not Tab stops but are
                // still focusable by id (AT Focus on a file row).
                std::iter::empty(),
            )
            .find(|id| {
                self.registry
                    .entry(*id)
                    .and_then(|e| e.action_id.as_deref())
                    == Some(action_id)
            })
            .or_else(|| {
                // Fall back to the registry's own action lookup,
                // which scans every entry including group members.
                // It focuses with Programmatic modality; correct
                // the modality afterwards when needed.
                let before = self.registry.focused();
                let changed = self.registry.focus_by_action_id(action_id);
                if changed.is_some() || self.registry.focused() != before {
                    self.registry.focused()
                } else if self.focused_action_id() == Some(action_id) {
                    self.registry.focused()
                } else {
                    None
                }
            })
        else {
            return false;
        };
        if self.registry.focused() == Some(id) && self.registry.modality() == modality {
            return true;
        }
        // focus() refuses disabled/hidden/out-of-scope entries and
        // returns None when already focused; either way, confirm
        // the end state. Modality correction for the already-
        // focused case goes through blur+focus so the ring rule
        // follows the latest input device.
        if self.registry.focused() == Some(id) {
            self.registry.blur();
        }
        self.registry.focus(id, modality);
        self.registry.focused() == Some(id)
    }

    pub fn blur(&mut self) {
        self.registry.blur();
    }

    /// Route Tab / Shift+Tab / Home / End / PageUp / PageDown /
    /// Alt+letter through the registry (tab order, roving groups,
    /// access keys, modal trap). Arrows go through
    /// [`Self::handle_arrow`] so surfaces with their own list
    /// arrow semantics (Explorer's file list) can choose when
    /// spatial/group arrows apply.
    pub fn handle_nav_key(&mut self, key: NavKey, rtl: bool) -> NavResult {
        match self.registry.handle_key(key, rtl) {
            NavOutcome::Moved(_) => match self.focused_action_id() {
                Some(id) => NavResult::Focused(id.to_string()),
                None => NavResult::Trapped,
            },
            NavOutcome::Trapped => match self.focused_action_id() {
                // Single-match access key already focused counts
                // as focused (the caller may activate it).
                Some(id) if matches!(key, NavKey::AccessKey(_)) => {
                    NavResult::Focused(id.to_string())
                }
                _ => NavResult::Trapped,
            },
            NavOutcome::Unhandled => NavResult::Unhandled,
        }
    }

    /// Arrow-key focus movement: roving-group members move inside
    /// their group, everything else moves spatially to the best
    /// geometric neighbour. `spatial_only` skips the group rule
    /// (toolbar/sidebar surfaces where Left must leave a vertical
    /// group instead of cycling inside it).
    pub fn handle_arrow(&mut self, dir: NavDirection, rtl: bool, spatial_only: bool) -> NavResult {
        if spatial_only {
            let dir = if rtl { dir.mirrored_rtl() } else { dir };
            return match self.registry.spatial_neighbour(dir) {
                Some(id) => {
                    self.registry.focus(id, FocusModality::Keyboard);
                    match self.focused_action_id() {
                        Some(action) => NavResult::Focused(action.to_string()),
                        None => NavResult::Trapped,
                    }
                }
                None => NavResult::Trapped,
            };
        }
        self.handle_nav_key(NavKey::Arrow(dir), rtl)
    }

    /// The focus ring to paint now, honouring modality and the
    /// user's focus-indicator preference (thickness/offset/
    /// always-visible). `control_radius` is the focused control's
    /// corner radius.
    pub fn focus_ring(&self, control_radius: f32) -> Option<FocusRing> {
        let bounds = self.registry.focused_bounds()?;
        // Effective indicator: high contrast forces the ring
        // always-visible and >=2px (see a11y_settings).
        let indicator = self.settings.effective_focus_indicator(&self.system);
        if !indicator.always_visible && !self.registry.ring_visible() {
            return None;
        }
        Some(FocusRing {
            rect: indicator.ring_rect(bounds),
            thickness: indicator.thickness,
            radius: indicator.ring_radius(control_radius),
        })
    }

    // ---------- settings resolution ----------

    /// Theme with density/text-scale, reduced transparency and
    /// high contrast applied — the only way surfaces should
    /// resolve a base theme.
    pub fn apply_to_theme(&self, base: Theme) -> Theme {
        self.settings.apply_to_theme(base, &self.system)
    }

    pub fn reduced_motion(&self) -> bool {
        self.settings.motion_reduced(&self.system)
    }

    /// Animation duration after the motion preference (0 when
    /// reduced: instant state change, feedback preserved).
    pub fn motion_duration_ms(&self, base_ms: u32) -> u32 {
        self.settings.motion_duration_ms(&self.system, base_ms)
    }

    pub fn text_scale_pct(&self) -> u16 {
        self.settings.text_scale_pct(&self.system)
    }

    pub fn high_contrast(&self) -> Option<crate::a11y_settings::HighContrastTheme> {
        self.settings.high_contrast(&self.system)
    }

    /// Minimum interactive target size for this surface's text
    /// scale; floor control heights with it.
    pub fn min_target_px(&self) -> f32 {
        self.settings.min_target_px(&self.system)
    }

    // ---------- announcements ----------

    pub fn announce(&mut self, text: impl Into<String>, politeness: LiveRegion, at_ms: u64) {
        self.announcements.announce(text, politeness, at_ms);
    }

    pub fn next_announcement(&mut self, now_ms: u64) -> Option<Announcement> {
        self.announcements.next(now_ms)
    }

    // ---------- keyboard input aids ----------

    /// Route a real platform key-down through sticky/slow/bounce
    /// keys. This is the entry point surfaces must call before
    /// acting on a key; see [`crate::input_aids`] for outcomes.
    pub fn process_key_down(
        &mut self,
        key: platform::Key,
        modifiers: platform::Modifiers,
        now_ms: u64,
    ) -> KeyDownOutcome {
        self.input_aids
            .key_down(key, modifiers, now_ms, &self.settings)
    }

    pub fn process_key_up(&mut self, key: platform::Key, now_ms: u64) -> KeyUpOutcome {
        self.input_aids.key_up(key, now_ms, &self.settings)
    }

    /// Deliver a matured slow key (call every frame/tick).
    pub fn poll_input(&mut self, now_ms: u64) -> Option<DeliveredKey> {
        self.input_aids.poll(now_ms, &self.settings)
    }

    pub fn input_pending(&self) -> bool {
        self.input_aids.has_pending()
    }

    pub fn sticky_state(&self, m: Modifier) -> StickyState {
        self.input_aids.sticky_state(m)
    }

    pub fn sticky_active(&self) -> Vec<Modifier> {
        self.input_aids.sticky_active()
    }

    pub fn sticky_any(&self) -> bool {
        self.input_aids.sticky_any()
    }

    /// Sticky-keys tap (only when enabled in settings). Returns
    /// the modifiers now latched/locked for the next key.
    pub fn sticky_tap(&mut self, modifier: Modifier) -> Vec<Modifier> {
        self.input_aids.sticky_tap(modifier, &self.settings)
    }

    /// Modifiers sticky keys contributes to a non-modifier key
    /// press (latched ones are consumed, locked persist).
    pub fn sticky_consume(&mut self) -> Vec<Modifier> {
        self.input_aids.sticky_consume(&self.settings)
    }

    /// Slow/bounce key filter, gated by settings. `key` is a
    /// stable key code, `now_ms` a monotonic clock.
    pub fn key_down_accepted(&mut self, key: u32, now_ms: u64) -> bool {
        self.input_aids.filter_key_down(key, now_ms, &self.settings)
    }

    pub fn key_poll_accepted(&mut self, now_ms: u64) -> bool {
        self.input_aids.filter_poll(now_ms, &self.settings)
    }

    pub fn key_up(&mut self, key: u32, now_ms: u64) {
        self.input_aids.filter_key_up(key, now_ms, &self.settings);
    }
}

/// Enrich a semantics tree with the set/orientation facts
/// surfaces routinely forget, in place:
/// * children of List/TabList/Menu/Tree containers get
///   `pos_in_set`/`set_size` ("3 of 12") when unset;
/// * TabList/Toolbar containers default to horizontal
///   orientation, List/Tree/Menu to vertical (only when the
///   surface left the default and the layout is clearly that
///   way is unknowable here, so container role decides);
/// * a selected ListItem/Tab/place with no `current` marker gets
///   `Current::True`.
pub fn enrich_semantics(node: &mut SemanticNode) {
    use crate::semantics::{Current, Orientation};
    let container = matches!(
        node.role,
        Role::List | Role::TabList | Role::Menu | Role::Tree | Role::Toolbar
    );
    if container {
        node.orientation = match node.role {
            Role::TabList | Role::Toolbar => Orientation::Horizontal,
            _ => Orientation::Vertical,
        };
        let size = node
            .children
            .iter()
            .filter(|c| !c.hidden && c.is_interactive())
            .count() as u32;
        if size > 1 {
            let mut pos = 0u32;
            for child in node.children.iter_mut() {
                if child.hidden || !child.is_interactive() {
                    continue;
                }
                pos += 1;
                // Fill whichever half is missing, and repair a
                // stale size/position from a previous layout
                // (items added/removed since it was stamped):
                // "5 of 3" is worse than no announcement.
                match (child.pos_in_set, child.set_size) {
                    (None, _) => {
                        child.pos_in_set = Some(pos);
                        child.set_size = Some(size);
                    }
                    (Some(p), None) => {
                        child.pos_in_set = Some(if (1..=size).contains(&p) { p } else { pos });
                        child.set_size = Some(size);
                    }
                    (Some(p), Some(sz)) if sz != size || p == 0 || p > size => {
                        child.pos_in_set = Some(pos);
                        child.set_size = Some(size);
                    }
                    _ => {}
                }
            }
        }
    }
    if node.state.selected
        && matches!(node.role, Role::ListItem | Role::Tab | Role::TreeItem)
        && node.current == Current::None
    {
        node.current = Current::True;
    }
    for child in node.children.iter_mut() {
        enrich_semantics(child);
    }
}

/// Audit + enrich + convert a rich semantics tree to the bridge
/// snapshot. Returns the snapshot and every audit issue (errors
/// break AT users; surfaces should fail tests on them and log —
/// never silently ship — in production).
pub fn publish_semantics(mut root: SemanticNode) -> (Option<A11yNode>, Vec<SemanticIssue>) {
    enrich_semantics(&mut root);
    let issues = audit_tree(&root);
    let mut next_id = 0u64;
    (root.to_a11y_node(&mut next_id), issues)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::a11y_settings::{ContrastMode, FocusIndicator, HighContrastTheme, Preference};
    use crate::accessibility::A11yState;
    use crate::focus_nav::GroupId;
    use crate::semantics::Severity;
    use crate::theme::ThemeKind;

    fn entry(id: u32, action: &str, x: f32, y: f32) -> FocusEntry {
        FocusEntry::new(WidgetId(id), Rect::new(x, y, 100.0, 36.0)).action_id(action)
    }

    fn surface() -> A11ySurface {
        let mut s = A11ySurface::default();
        s.sync_entries(vec![
            entry(1, "nav.back", 0.0, 0.0).access_key('b'),
            entry(2, "field.address", 120.0, 0.0).access_key('d'),
            entry(3, "field.search", 240.0, 0.0).access_key('e'),
            entry(4, "place.home", 0.0, 60.0).group(GroupId(9)),
            entry(5, "place.docs", 0.0, 104.0).group(GroupId(9)),
        ]);
        s
    }

    #[test]
    fn tab_traversal_wraps_and_skips_roving_members() {
        let mut s = surface();
        // Tab stops: back, address, search, places-group (one stop).
        assert_eq!(
            s.handle_nav_key(NavKey::Tab, false),
            NavResult::Focused("nav.back".into())
        );
        assert_eq!(
            s.handle_nav_key(NavKey::Tab, false),
            NavResult::Focused("field.address".into())
        );
        assert_eq!(
            s.handle_nav_key(NavKey::ShiftTab, false),
            NavResult::Focused("nav.back".into())
        );
        // Access key jumps straight to search.
        assert_eq!(
            s.handle_nav_key(NavKey::AccessKey('e'), false),
            NavResult::Focused("field.search".into())
        );
        // Next Tab lands on the places group stop, then wraps.
        assert_eq!(
            s.handle_nav_key(NavKey::Tab, false),
            NavResult::Focused("place.home".into())
        );
        assert_eq!(
            s.handle_nav_key(NavKey::Tab, false),
            NavResult::Focused("nav.back".into())
        );
    }

    #[test]
    fn sync_preserves_focus_by_action_id_across_relayout() {
        let mut s = surface();
        assert!(s.focus_action("field.search", FocusModality::Keyboard));
        // Relayout: new ids, moved bounds, one control removed.
        s.sync_entries(vec![
            entry(11, "nav.back", 0.0, 0.0),
            entry(12, "field.search", 300.0, 40.0),
        ]);
        assert_eq!(s.focused_action_id(), Some("field.search"));
        assert!(s.focus_ring(8.0).is_some(), "keyboard modality kept");
        // Focused control vanishes: focus lands on a survivor.
        s.sync_entries(vec![entry(11, "nav.back", 0.0, 0.0)]);
        assert_eq!(s.focused_action_id(), Some("nav.back"));
    }

    #[test]
    fn ring_follows_modality_and_always_visible() {
        let mut s = surface();
        assert!(s.focus_action("nav.back", FocusModality::Pointer));
        assert!(s.focus_ring(8.0).is_none(), "pointer focus: no ring");
        assert!(s.focus_action("nav.back", FocusModality::Keyboard));
        let ring = s.focus_ring(8.0).expect("keyboard focus: ring");
        assert_eq!(ring.thickness, 2.0);
        // Always-visible highlight (focus_highlight) wins over
        // pointer modality and thickens the ring.
        s.update_settings(
            AccessibilitySettings {
                focus_indicator: FocusIndicator::new(3.5, 2.0, true),
                ..Default::default()
            },
            SystemPreferences::default(),
        );
        assert!(s.focus_action("field.address", FocusModality::Pointer));
        assert_eq!(s.focus_ring(8.0).unwrap().thickness, 3.5);
    }

    #[test]
    fn spatial_arrow_leaves_vertical_group() {
        let mut s = surface();
        assert!(s.focus_action("place.home", FocusModality::Keyboard));
        // Right from the sidebar must reach the toolbar area, not
        // cycle inside the places group.
        let out = s.handle_arrow(NavDirection::Right, false, true);
        assert!(matches!(out, NavResult::Focused(_)), "{out:?}");
        assert_ne!(s.focused_action_id(), Some("place.docs"));
        // Down inside the group (non-spatial) moves to next place.
        assert!(s.focus_action("place.home", FocusModality::Keyboard));
        assert_eq!(
            s.handle_arrow(NavDirection::Down, false, false),
            NavResult::Focused("place.docs".into())
        );
    }

    #[test]
    fn settings_resolve_theme_motion_and_text() {
        let settings = AccessibilitySettings {
            contrast: ContrastMode::Theme(HighContrastTheme::NightSky),
            reduced_motion: Preference::On,
            text_scale_follows_system: false,
            scale: crate::UiScaleSettings::new(crate::Density::Comfortable, 100, 150),
            ..Default::default()
        };
        let s = A11ySurface::new(settings, SystemPreferences::default());
        let theme = s.apply_to_theme(Theme::glass());
        assert_eq!(theme.kind, ThemeKind::Dark);
        assert_eq!(theme.background.a, 255, "HC is opaque even from Glass");
        assert!(s.reduced_motion());
        assert_eq!(s.motion_duration_ms(240), 0);
        assert_eq!(s.text_scale_pct(), 150);
        assert!(theme.font_size > 20.0, "150% text: {}", theme.font_size);
        assert_eq!(s.high_contrast(), Some(HighContrastTheme::NightSky));
    }

    #[test]
    fn announcements_and_input_aids_are_gated_by_settings() {
        let mut s = A11ySurface::default();
        s.announce("3 items selected", LiveRegion::Polite, 0);
        s.announce("3 items selected", LiveRegion::Polite, 10);
        assert_eq!(s.next_announcement(20).unwrap().text, "3 items selected");
        assert!(s.next_announcement(30).is_none(), "coalesced");
        // Sticky keys off by default: taps do nothing.
        assert!(s.sticky_tap(Modifier::Control).is_empty());
        s.update_settings(
            AccessibilitySettings {
                sticky_keys: true,
                ..Default::default()
            },
            SystemPreferences::default(),
        );
        assert_eq!(s.sticky_tap(Modifier::Control), vec![Modifier::Control]);
        assert_eq!(s.sticky_consume(), vec![Modifier::Control]);
        assert!(s.sticky_consume().is_empty(), "latch consumed");
    }

    #[test]
    fn publish_semantics_enriches_audits_and_converts() {
        let tree = SemanticNode::new(Role::Window, "Files", Rect::new(0.0, 0.0, 900.0, 600.0))
            .children(vec![
                SemanticNode::new(Role::List, "Places", Rect::new(0.0, 60.0, 200.0, 200.0))
                    .action_id("list.places")
                    .children(vec![
                        SemanticNode::new(
                            Role::ListItem,
                            "Home",
                            Rect::new(0.0, 60.0, 200.0, 36.0),
                        )
                        .action_id("place:/home")
                        .state(A11yState {
                            selected: true,
                            ..Default::default()
                        }),
                        SemanticNode::new(
                            Role::ListItem,
                            "Docs",
                            Rect::new(0.0, 100.0, 200.0, 36.0),
                        )
                        .action_id("place:/docs"),
                    ]),
                SemanticNode::new(Role::Button, "Search", Rect::new(240.0, 0.0, 100.0, 36.0))
                    .action_id("field.search")
                    .shortcut("Ctrl+F"),
                SemanticNode::new(
                    Role::StatusBar,
                    "2 places",
                    Rect::new(0.0, 560.0, 900.0, 32.0),
                )
                .live(LiveRegion::Polite),
            ]);
        let (node, issues) = publish_semantics(tree);
        assert!(
            issues.iter().all(|i| i.severity != Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("snapshot");
        let home = node.find_by_action_id("place:/home").unwrap();
        // Set position + current reach the bridge snapshot value.
        let v = home.value.clone().unwrap_or_default();
        assert!(v.contains("1 of 2"), "{v}");
        assert!(v.contains("current"), "{v}");
        let search = node.find_by_action_id("field.search").unwrap();
        assert!(
            search.value.as_deref().unwrap_or("").contains("Ctrl+F"),
            "{:?}",
            search.value
        );
        let status = &node.children[2];
        assert_eq!(status.live, LiveRegion::Polite);
    }

    #[test]
    fn publish_semantics_reports_unnamed_controls() {
        let tree = SemanticNode::new(Role::Window, "W", Rect::new(0.0, 0.0, 400.0, 300.0)).child(
            SemanticNode::new(Role::Button, "", Rect::new(0.0, 0.0, 80.0, 32.0))
                .action_id("mystery"),
        );
        let (_, issues) = publish_semantics(tree);
        assert!(
            issues
                .iter()
                .any(|i| i.severity == Severity::Error && i.code == "unnamed-interactive"),
            "{issues:?}"
        );
    }

    #[test]
    fn modal_sync_hides_stale_roving_members() {
        let mut s = surface();
        // Open a modal scope, then sync a layout without the
        // places group: its members (not Tab stops individually)
        // must not stay reachable.
        s.registry_mut()
            .push_scope(crate::focus_nav::ScopeId(1), true, None);
        s.sync_entries(vec![entry(1, "nav.back", 0.0, 0.0)]);
        assert!(
            s.registry()
                .entries()
                .iter()
                .filter(|e| e.id == WidgetId(4) || e.id == WidgetId(5))
                .all(|e| !e.visible),
            "stale roving members hidden"
        );
        assert!(!s.focus_action("place.home", FocusModality::Keyboard));
    }

    #[test]
    fn enrich_repairs_partial_and_stale_set_positions() {
        let mut partial = SemanticNode::new(Role::ListItem, "a", Rect::new(0.0, 0.0, 100.0, 30.0));
        partial.pos_in_set = Some(9);
        let mut stale = SemanticNode::new(Role::ListItem, "b", Rect::new(0.0, 30.0, 100.0, 30.0))
            .set_position(5, 3);
        stale.set_size = Some(3);
        let mut tree = SemanticNode::new(Role::List, "Files", Rect::new(0.0, 0.0, 200.0, 100.0))
            .children(vec![partial, stale]);
        enrich_semantics(&mut tree);
        assert_eq!(tree.children[0].pos_in_set, Some(1));
        assert_eq!(tree.children[0].set_size, Some(2));
        assert_eq!(tree.children[1].pos_in_set, Some(2));
        assert_eq!(tree.children[1].set_size, Some(2));
        // And the enriched tree audits without set-position errors.
        let issues = crate::semantics::audit_tree(&tree);
        assert!(
            issues
                .iter()
                .all(|i| i.code != "set-position-invalid" && i.code != "set-position-incomplete"),
            "{issues:?}"
        );
    }

    #[test]
    fn surface_diagnose_reports_registry_and_settings_issues() {
        let mut s = A11ySurface::new(
            AccessibilitySettings {
                cursor_scale: 99.0,
                ..Default::default()
            },
            SystemPreferences::default(),
        );
        // Constructor clamps settings, so only registry issues
        // can appear here; a duplicate action id is one.
        s.sync_entries(vec![entry(1, "dup", 0.0, 0.0), entry(2, "dup", 100.0, 0.0)]);
        assert!(s.diagnose().contains(&"duplicate-action-id"));
        let clean = surface();
        assert!(clean.diagnose().is_empty(), "{:?}", clean.diagnose());
    }
}
