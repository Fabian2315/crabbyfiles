//! Accessibility wiring for suite apps: keyboard focus,
//! semantics, high contrast, reduced motion and text scale over
//! the shared chrome.
//!
//! Suite apps already register every clickable control in
//! [`Hits`] each frame. That registry is now the single source
//! for pointer, keyboard and assistive technology:
//! [`SuiteA11y::sync_hits`] turns it into focus entries (Tab /
//! Shift+Tab order = registration order, roving groups and
//! Alt+letter mnemonics from [`HitMeta`]) and a semantics tree
//! (names/roles/states from the same metadata), so the three
//! input paths cannot drift apart.
//!
//! Typical app loop:
//! ```ignore
//! let mut a11y = SuiteA11y::load(); // shared settings file
//! // per frame, after drawing + registering hits:
//! a11y.sync_hits(&hits);
//! a11y.draw_focus_ring(&mut painter, &pal);
//! // on key:
//! if let Some(id) = a11y.handle_key(A11yKey::Tab) { /* focus moved */ }
//! if a11y.activate_on_enter() { activate(a11y.focused_id()) }
//! let pal = a11y.palette(kind); // high contrast honoured
//! ```
//!
//! Honest limits: apps must still call `push_semantic` with real
//! labels (plain `push` is audited and flagged), route keys here,
//! and activate the focused id. No suite app has been verified
//! with a real screen reader yet.

use foundation::{Color, Rect};
use render::Painter;
use ui::{
    A11yNode, A11yState, A11ySurface, AccessibilitySettings, ContrastMode, FocusEntry,
    FocusModality, GroupId, LiveRegion, NavDirection, NavKey, NavResult, Preference, Role,
    SemanticIssue, SemanticNode, SystemPreferences, ThemeKind, WidgetId,
};

use crate::chrome::{palette, theme_for, HitMeta, Hits, Pal};

/// Keys a suite app forwards to [`SuiteA11y::handle_key`].
/// Activation (Enter/Space) is reported separately so the app
/// keeps owning what activation means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A11yKey {
    Tab,
    ShiftTab,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    /// Alt+letter mnemonic.
    AccessKey(char),
    Enter,
    Space,
}

/// What [`SuiteA11y::handle_key`] decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum A11yKeyOutcome {
    /// Focus moved to this control id.
    Focused(String),
    /// Enter/Space on the focused control: activate this id.
    Activate(String),
    /// Key consumed, nothing moved (focus trapped at an edge).
    Trapped,
    /// Not handled: the app should process the key itself.
    Unhandled,
}

pub struct SuiteA11y {
    surface: A11ySurface,
    /// Last synced hits, for semantics + activation lookup.
    controls: Vec<(Rect, String, HitMeta)>,
    rtl: bool,
}

impl Default for SuiteA11y {
    fn default() -> Self {
        Self::new(
            AccessibilitySettings::default(),
            SystemPreferences::default(),
        )
    }
}

impl SuiteA11y {
    pub fn new(settings: AccessibilitySettings, system: SystemPreferences) -> Self {
        Self {
            surface: A11ySurface::new(settings, system),
            controls: Vec::new(),
            rtl: false,
        }
    }

    /// Load accessibility preferences from the shared Crabby
    /// settings file (same file density comes from), so a suite
    /// app honours the high-contrast / reduce-motion / text-size
    /// choices made in Explorer or Shell Settings. QA env
    /// overrides: `CRABBY_HIGH_CONTRAST=night-sky|aquatic|desert|
    /// dusk|off`, `CRABBY_REDUCE_MOTION=1|0`.
    pub fn load() -> Self {
        let text = crate::density::read_shared_settings_text();
        let mut settings = settings_from_shared_config(&text);
        if let Ok(v) = std::env::var("CRABBY_HIGH_CONTRAST") {
            if let Some(mode) = ContrastMode::from_id(&v) {
                settings.contrast = mode;
            }
        }
        if let Ok(v) = std::env::var("CRABBY_REDUCE_MOTION") {
            if let Some(p) = parse_reduce_motion_env(&v) {
                settings.reduced_motion = p;
            }
        }
        // Text scale follows the shared density settings (the
        // slider the user actually moved), not a second copy.
        settings.scale = crate::density::load_shared();
        settings.text_scale_follows_system = false;
        Self::new(settings, SystemPreferences::default())
    }

    pub fn set_rtl(&mut self, rtl: bool) {
        self.rtl = rtl;
    }

    pub fn settings(&self) -> &AccessibilitySettings {
        &self.surface.settings
    }

    pub fn update_settings(
        &mut self,
        settings: AccessibilitySettings,
        system: SystemPreferences,
    ) -> ui::SettingsChange {
        self.surface.update_settings(settings, system)
    }

    /// Sync this frame's hit registry into focus entries.
    /// Registration order is Tab order; group members share one
    /// Tab stop; disabled controls are skipped by every mode.
    /// Focus survives across frames by control id.
    pub fn sync_hits(&mut self, hits: &Hits) {
        self.controls = hits
            .entries()
            .map(|(r, id, m)| (r, id.to_string(), m.clone()))
            .collect();
        let mut groups: Vec<String> = Vec::new();
        let entries: Vec<FocusEntry> = self
            .controls
            .iter()
            .enumerate()
            .map(|(i, (rect, id, meta))| {
                let mut e = FocusEntry::new(WidgetId(i as u32 + 1), *rect)
                    .action_id(id.clone())
                    .enabled(!meta.disabled)
                    .selected(meta.selected);
                if let Some(key) = meta.access_key {
                    e = e.access_key(key);
                }
                if let Some(group) = &meta.group {
                    let gid = match groups.iter().position(|g| g == group) {
                        Some(pos) => pos,
                        None => {
                            groups.push(group.clone());
                            groups.len() - 1
                        }
                    };
                    e = e.group(GroupId(gid as u32 + 1));
                }
                e
            })
            .collect();
        self.surface.sync_entries(entries);
    }

    pub fn focused_id(&self) -> Option<&str> {
        self.surface.focused_action_id()
    }

    pub fn is_focused(&self, id: &str) -> bool {
        self.focused_id() == Some(id)
    }

    /// Pointer click landed on `id`: focus follows the pointer
    /// (ring suppressed unless always-visible), so a following
    /// Tab continues from the clicked control.
    pub fn pointer_focus(&mut self, id: &str) -> bool {
        self.surface.focus_action(id, FocusModality::Pointer)
    }

    pub fn focus(&mut self, id: &str) -> bool {
        self.surface.focus_action(id, FocusModality::Programmatic)
    }

    pub fn handle_key(&mut self, key: A11yKey) -> A11yKeyOutcome {
        let nav = |r: NavResult| match r {
            NavResult::Focused(id) => A11yKeyOutcome::Focused(id),
            NavResult::Trapped => A11yKeyOutcome::Trapped,
            NavResult::Unhandled => A11yKeyOutcome::Unhandled,
        };
        match key {
            A11yKey::Enter | A11yKey::Space => match self.focused_id() {
                Some(id) => A11yKeyOutcome::Activate(id.to_string()),
                None => A11yKeyOutcome::Unhandled,
            },
            A11yKey::Tab => nav(self.surface.handle_nav_key(NavKey::Tab, self.rtl)),
            A11yKey::ShiftTab => nav(self.surface.handle_nav_key(NavKey::ShiftTab, self.rtl)),
            A11yKey::Home => nav(self.surface.handle_nav_key(NavKey::Home, self.rtl)),
            A11yKey::End => nav(self.surface.handle_nav_key(NavKey::End, self.rtl)),
            A11yKey::PageUp => nav(self.surface.handle_nav_key(NavKey::PageUp, self.rtl)),
            A11yKey::PageDown => nav(self.surface.handle_nav_key(NavKey::PageDown, self.rtl)),
            A11yKey::AccessKey(ch) => {
                nav(self.surface.handle_nav_key(NavKey::AccessKey(ch), self.rtl))
            }
            A11yKey::Left => nav(self
                .surface
                .handle_arrow(NavDirection::Left, self.rtl, false)),
            A11yKey::Right => nav(self
                .surface
                .handle_arrow(NavDirection::Right, self.rtl, false)),
            A11yKey::Up => nav(self.surface.handle_arrow(NavDirection::Up, self.rtl, false)),
            A11yKey::Down => nav(self
                .surface
                .handle_arrow(NavDirection::Down, self.rtl, false)),
        }
    }

    /// Paint the keyboard focus ring (modality + indicator
    /// preference honoured) in the palette's focus colour.
    pub fn draw_focus_ring(&self, p: &mut Painter, pal: &Pal) {
        if let Some(ring) = self.surface.focus_ring(crate::density::metrics().radius_md) {
            let color = pal.focus;
            p.border(ring.rect, ring.radius, ring.thickness, color);
        }
    }

    /// Palette for `kind` with accessibility settings applied:
    /// high contrast replaces the token set with the AAA palette,
    /// reduced transparency opaque-ifies Glass chrome.
    pub fn palette(&self, kind: ThemeKind) -> Pal {
        let base = palette(kind);
        let Some(hc) = self.surface.high_contrast() else {
            if self
                .surface
                .settings
                .transparency_reduced(&self.surface.system)
                && kind == ThemeKind::Glass
            {
                return opaque_palette(base);
            }
            return base;
        };
        let theme = hc.apply(theme_for(kind));
        Pal {
            chrome: theme.background,
            chrome_top: theme.background,
            chrome_bottom: theme.background,
            sidebar: theme.surface,
            sidebar_top: theme.surface,
            sidebar_bottom: theme.surface,
            bg: theme.background,
            bg_top: theme.background,
            bg_bottom: theme.background,
            card: theme.content,
            card_top: theme.content,
            card_sel: theme.surface_selected,
            paper: theme.content,
            ink: theme.text,
            muted: theme.text_muted,
            faint: theme.text_faint,
            border: theme.border,
            border_strong: theme.border,
            chip: theme.control,
            field: theme.content,
            key: theme.control,
            key_op: theme.control,
            hover: theme.control_hover,
            pressed: theme.surface_selected,
            accent: theme.accent,
            accent_top: theme.accent_pressed,
            accent_soft: theme.surface_selected,
            on_accent: theme.accent_text,
            accent_ink: theme.accent,
            focus: theme.focus_ring,
            divider: theme.divider,
            disabled_ink: theme.text_disabled,
            shadow: theme.shadow,
            info: theme.accent,
            on_chrome: theme.text,
            on_chrome_muted: theme.text_muted,
            good: theme.text,
            warn: theme.accent,
            danger: theme.danger,
            surface0: theme.background,
            surface1: theme.surface,
            surface2: theme.content,
            surface3: theme.control,
            selected: theme.surface_selected,
            stroke_strong: theme.border,
            acrylic: theme.surface,
        }
    }

    /// `ui::Theme` for Recipe-C apps, accessibility applied.
    pub fn theme(&self, kind: ThemeKind) -> ui::Theme {
        self.surface.apply_to_theme(theme_for(kind))
    }

    pub fn reduced_motion(&self) -> bool {
        self.surface.reduced_motion()
    }

    pub fn motion_duration_ms(&self, base_ms: u32) -> u32 {
        self.surface.motion_duration_ms(base_ms)
    }

    pub fn text_scale_pct(&self) -> u16 {
        self.surface.text_scale_pct()
    }

    pub fn announce(&mut self, text: impl Into<String>, politeness: LiveRegion, at_ms: u64) {
        self.surface.announce(text, politeness, at_ms);
    }

    /// Semantics tree for the synced controls under a window
    /// node, plus audit issues. Grouped controls nest under a
    /// group node so set position ("2 of 5") computes.
    pub fn semantic_tree(&self, title: &str, bounds: Rect) -> SemanticNode {
        let mut children: Vec<SemanticNode> = Vec::new();
        let mut group_nodes: Vec<(String, SemanticNode)> = Vec::new();
        for (rect, id, meta) in &self.controls {
            let mut node = SemanticNode::new(meta.role, meta.label.clone(), *rect)
                .action_id(id.clone())
                .state(A11yState {
                    focused: self.is_focused(id),
                    checked: meta.checked,
                    selected: meta.selected,
                    expanded: meta.expanded.unwrap_or(false),
                    disabled: meta.disabled,
                    ..Default::default()
                });
            if let Some(level) = meta.level {
                node = node.level(level);
            }
            if let Some(shortcut) = &meta.shortcut {
                node = node.shortcut(shortcut.clone());
            }
            match &meta.group {
                Some(group) => {
                    if let Some((_, g)) = group_nodes.iter_mut().find(|(name, _)| name == group) {
                        // Group bounds cover every member, not
                        // just the first one's rect.
                        g.bounds = g.bounds.union(*rect);
                        g.children.push(node);
                    } else {
                        let role = match meta.role {
                            Role::Tab => Role::TabList,
                            Role::MenuItem => Role::Menu,
                            Role::ListItem => Role::List,
                            Role::TreeItem => Role::Tree,
                            _ => Role::Toolbar,
                        };
                        let g = SemanticNode::new(role, group.clone(), *rect)
                            .action_id(format!("group:{group}"))
                            .child(node);
                        group_nodes.push((group.clone(), g));
                    }
                }
                None => children.push(node),
            }
        }
        // Groups keep first-appearance order relative to loose
        // controls only approximately (appended after); document
        // order for Tab comes from the focus registry, which is
        // exact. AT browse order grouping is the better trade.
        children.extend(group_nodes.into_iter().map(|(_, g)| g));
        SemanticNode::new(Role::Window, crate::chrome::sanitize_at_text(title), bounds)
            .state(A11yState {
                focused: true,
                ..Default::default()
            })
            .children(children)
    }

    /// Audited bridge snapshot + issues for the synced controls.
    pub fn publish(&self, title: &str, bounds: Rect) -> (Option<A11yNode>, Vec<SemanticIssue>) {
        ui::publish_semantics(self.semantic_tree(title, bounds))
    }
}

fn opaque_palette(mut pal: Pal) -> Pal {
    // Every token, not just chrome surfaces: selected rows,
    // borders, pressed fills and accent-soft left translucent
    // still let content bleed through under reduced
    // transparency.
    let bg = pal.bg_bottom.with_alpha(255);
    let solid = |c: Color| c.blend_over(bg).with_alpha(255);
    pal.chrome = solid(pal.chrome);
    pal.chrome_top = solid(pal.chrome_top);
    pal.chrome_bottom = solid(pal.chrome_bottom);
    pal.sidebar = solid(pal.sidebar);
    pal.sidebar_top = solid(pal.sidebar_top);
    pal.sidebar_bottom = solid(pal.sidebar_bottom);
    pal.bg = solid(pal.bg);
    pal.bg_top = solid(pal.bg_top);
    pal.bg_bottom = solid(pal.bg_bottom);
    pal.card = solid(pal.card);
    pal.card_top = solid(pal.card_top);
    pal.card_sel = solid(pal.card_sel);
    pal.paper = solid(pal.paper);
    pal.ink = solid(pal.ink);
    pal.muted = solid(pal.muted);
    pal.faint = solid(pal.faint);
    pal.border = solid(pal.border);
    pal.border_strong = solid(pal.border_strong);
    pal.chip = solid(pal.chip);
    pal.field = solid(pal.field);
    pal.key = solid(pal.key);
    pal.key_op = solid(pal.key_op);
    pal.hover = solid(pal.hover);
    pal.pressed = solid(pal.pressed);
    pal.accent = solid(pal.accent);
    pal.accent_top = solid(pal.accent_top);
    pal.accent_soft = solid(pal.accent_soft);
    pal.on_accent = solid(pal.on_accent);
    pal.accent_ink = solid(pal.accent_ink);
    pal.focus = solid(pal.focus);
    pal.divider = solid(pal.divider);
    pal.disabled_ink = solid(pal.disabled_ink);
    pal.info = solid(pal.info);
    pal.on_chrome = solid(pal.on_chrome);
    pal.on_chrome_muted = solid(pal.on_chrome_muted);
    pal.good = solid(pal.good);
    pal.warn = solid(pal.warn);
    pal.danger = solid(pal.danger);
    pal.surface0 = solid(pal.surface0);
    pal.surface1 = solid(pal.surface1);
    pal.surface2 = solid(pal.surface2);
    pal.surface3 = solid(pal.surface3);
    pal.selected = solid(pal.selected);
    pal.stroke_strong = solid(pal.stroke_strong);
    pal.acrylic = solid(pal.acrylic);
    pal
}

/// Parse accessibility preferences from the shared Crabby
/// settings file text (Explorer/Shell keys). Unknown/missing
/// keys keep defaults; the file is forgiving by design.
/// Canonical QA override only (`CRABBY_REDUCE_MOTION=1|0`, as
/// documented): trim/case/alias leniency accepted values no
/// writer emits, unlike the density env parsers.
fn parse_reduce_motion_env(v: &str) -> Option<Preference> {
    match v {
        "1" => Some(Preference::On),
        "0" => Some(Preference::Off),
        _ => None,
    }
}

pub fn settings_from_shared_config(text: &str) -> AccessibilitySettings {
    let mut s = AccessibilitySettings::default();
    let Ok(cfg) = foundation::Config::parse(text) else {
        return s;
    };
    // Explorer's existing boolean toggle. An explicit toggle
    // wins over a stale contrast_theme: the theme only refines
    // the palette of an explicit on, or decides when the
    // toggle is absent. It must not re-enable high contrast
    // the user turned off, nor disable one they turned on.
    let toggle = cfg.get_bool("accessibility.high_contrast");
    if let Some(hc) = toggle {
        s.contrast = if hc {
            ContrastMode::Theme(ui::HighContrastTheme::NightSky)
        } else {
            ContrastMode::Off
        };
    }
    if let Some(id) = cfg.get_string("accessibility.contrast_theme") {
        if let Some(mode @ ContrastMode::Theme(_)) = ContrastMode::from_id(&id) {
            if toggle != Some(false) {
                s.contrast = mode;
            }
        } else if toggle.is_none() {
            if let Some(mode) = ContrastMode::from_id(&id) {
                s.contrast = mode;
            }
        }
    }
    // Present-but-malformed primary blocks legacy (proof156,
    // density parity).
    let reduce = if cfg.contains("behavior.reduce_motion") {
        cfg.get_bool("behavior.reduce_motion")
    } else {
        cfg.get_bool("accessibility.reduce_motion")
    };
    if let Some(reduce) = reduce {
        s.reduced_motion = if reduce {
            Preference::On
        } else {
            Preference::Off
        };
    }
    if let Some(transparency) = cfg.get_bool("accessibility.reduce_transparency") {
        s.reduced_transparency = if transparency {
            Preference::On
        } else {
            Preference::Off
        };
    }
    if let Some(highlight) = cfg.get_bool("accessibility.focus_highlight") {
        s.focus_indicator.always_visible = highlight;
        if highlight {
            s.focus_indicator.thickness = s.focus_indicator.thickness.max(3.0);
        }
    }
    if let Some(large) = cfg.get_bool("accessibility.large_pointer") {
        if large {
            s.cursor_scale = 2.0;
        }
    }
    s.scale = crate::density::from_config(&cfg);
    s.text_scale_follows_system = false;
    s.clamped()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chrome::HitMeta;
    use ui::{HighContrastTheme, Severity};

    fn hits() -> Hits {
        let mut h = Hits::default();
        h.push_semantic(
            Rect::new(16.0, 70.0, 110.0, 36.0),
            "new",
            HitMeta::button("New").access_key('n').shortcut("Ctrl+N"),
        );
        h.push_semantic(
            Rect::new(140.0, 70.0, 220.0, 36.0),
            "search",
            HitMeta::button("Search")
                .role(Role::TextField)
                .access_key('e'),
        );
        for (i, name) in ["Home", "Documents", "Pictures"].iter().enumerate() {
            h.push_semantic(
                Rect::new(16.0, 130.0 + i as f32 * 44.0, 180.0, 36.0),
                format!("place:{name}"),
                HitMeta::button(*name)
                    .role(Role::ListItem)
                    .group("Places")
                    .selected(i == 0),
            );
        }
        h.push_semantic(
            Rect::new(16.0, 300.0, 110.0, 36.0),
            "delete",
            HitMeta::button("Delete").disabled(true),
        );
        h
    }

    #[test]
    fn tree_item_expanded_and_level_reach_semantic_tree() {
        let mut h = Hits::default();
        h.push_semantic(
            Rect::new(16.0, 70.0, 300.0, 30.0),
            "proc:10",
            HitMeta::button("shell, level 2, 2 children, expanded")
                .role(Role::TreeItem)
                .group("Processes")
                .expanded(Some(true))
                .level(Some(2)),
        );
        h.push_semantic(
            Rect::new(16.0, 100.0, 300.0, 30.0),
            "proc:11",
            HitMeta::button("editor, level 3")
                .role(Role::TreeItem)
                .group("Processes")
                .level(Some(3)),
        );
        let mut a = SuiteA11y::default();
        a.sync_hits(&h);
        let tree = a.semantic_tree("Task Manager", Rect::new(0.0, 0.0, 800.0, 600.0));
        let group = tree
            .children
            .iter()
            .find(|n| n.action_id.as_deref() == Some("group:Processes"))
            .expect("processes group");
        assert_eq!(group.role, Role::Tree);
        let shell = &group.children[0];
        assert!(shell.state.expanded);
        assert_eq!(shell.level, Some(2));
        let leaf = &group.children[1];
        assert!(!leaf.state.expanded);
        assert_eq!(leaf.level, Some(3));
    }

    #[test]
    fn tab_arrows_access_keys_and_activation() {
        let mut a = SuiteA11y::default();
        a.sync_hits(&hits());
        assert_eq!(
            a.handle_key(A11yKey::Tab),
            A11yKeyOutcome::Focused("new".into())
        );
        assert_eq!(
            a.handle_key(A11yKey::Tab),
            A11yKeyOutcome::Focused("search".into())
        );
        // Places is one Tab stop; arrows move inside it.
        assert_eq!(
            a.handle_key(A11yKey::Tab),
            A11yKeyOutcome::Focused("place:Home".into())
        );
        assert_eq!(
            a.handle_key(A11yKey::Down),
            A11yKeyOutcome::Focused("place:Documents".into())
        );
        // Disabled Delete is never a stop: next Tab wraps to New.
        assert_eq!(
            a.handle_key(A11yKey::Tab),
            A11yKeyOutcome::Focused("new".into())
        );
        // Alt+E jumps to search; Enter activates the focused id.
        assert_eq!(
            a.handle_key(A11yKey::AccessKey('e')),
            A11yKeyOutcome::Focused("search".into())
        );
        assert_eq!(
            a.handle_key(A11yKey::Enter),
            A11yKeyOutcome::Activate("search".into())
        );
        // Pointer focus then Tab continues from the clicked row.
        assert!(a.pointer_focus("place:Pictures"));
        assert_eq!(
            a.handle_key(A11yKey::ShiftTab),
            A11yKeyOutcome::Focused("search".into())
        );
    }

    #[test]
    fn focus_survives_frame_resync() {
        let mut a = SuiteA11y::default();
        a.sync_hits(&hits());
        a.handle_key(A11yKey::AccessKey('e'));
        // Next frame: same controls, shifted layout.
        a.sync_hits(&hits());
        assert_eq!(a.focused_id(), Some("search"));
    }

    #[test]
    fn semantics_publish_clean_with_set_position() {
        let mut a = SuiteA11y::default();
        a.sync_hits(&hits());
        a.focus("place:Documents");
        let (node, issues) = a.publish("Demo", Rect::new(0.0, 0.0, 900.0, 600.0));
        assert!(
            issues.iter().all(|i| i.severity != Severity::Error),
            "{issues:?}"
        );
        let node = node.unwrap();
        let docs = node.find_by_action_id("place:Documents").unwrap();
        assert!(docs.value.as_deref().unwrap_or("").contains("2 of 3"));
        assert!(docs.state.focused);
        let home = node.find_by_action_id("place:Home").unwrap();
        assert!(home.value.as_deref().unwrap_or("").contains("current"));
        let new = node.find_by_action_id("new").unwrap();
        assert!(new.value.as_deref().unwrap_or("").contains("Ctrl+N"));
    }

    #[test]
    fn high_contrast_palette_is_opaque_and_aaa() {
        let settings = AccessibilitySettings {
            contrast: ContrastMode::Theme(HighContrastTheme::NightSky),
            reduced_motion: Preference::On,
            ..Default::default()
        };
        let a = SuiteA11y::new(settings, SystemPreferences::default());
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let pal = a.palette(kind);
            for c in [
                pal.bg,
                pal.card,
                pal.paper,
                pal.chrome,
                pal.sidebar,
                pal.key,
            ] {
                assert_eq!(c.a, 255, "HC token translucent");
            }
            for bg in [pal.bg, pal.card, pal.paper, pal.chrome] {
                assert!(
                    pal.ink.contrast_ratio(bg) >= 7.0,
                    "ink on {} = {:.2}",
                    bg.to_hex(),
                    pal.ink.contrast_ratio(bg)
                );
                assert!(pal.muted.contrast_ratio(bg) >= 7.0);
            }
        }
        assert!(a.reduced_motion());
        assert_eq!(a.motion_duration_ms(200), 0);
        // Without HC the base palette is untouched.
        let plain = SuiteA11y::default();
        assert_eq!(
            plain.palette(ThemeKind::Light).bg,
            palette(ThemeKind::Light).bg
        );
    }

    #[test]
    fn shared_config_keys_map_to_settings() {
        let s = settings_from_shared_config(
            "[accessibility]\nhigh_contrast = true\nfocus_highlight = true\nlarge_pointer = true\ntext_scale_pct = 150\n[behavior]\nreduce_motion = true\n",
        );
        assert_eq!(s.contrast, ContrastMode::Theme(HighContrastTheme::NightSky));
        assert_eq!(s.reduced_motion, Preference::On);
        assert!(s.focus_indicator.always_visible);
        assert_eq!(s.cursor_scale, 2.0);
        assert_eq!(s.scale.text_scale_pct, 150);
        let s2 = settings_from_shared_config("[accessibility]\ncontrast_theme = \"desert\"\n");
        assert_eq!(s2.contrast, ContrastMode::Theme(HighContrastTheme::Desert));
        // Garbage keeps defaults, never panics.
        let s3 = settings_from_shared_config("not toml {{{");
        assert_eq!(s3.contrast, ContrastMode::System);
    }

    #[test]
    fn proof61_reduced_transparency_opaque_every_token() {
        // Reduced transparency must opaque-ify the whole Glass
        // token set, not just chrome surfaces: selected rows,
        // borders, pressed fills and accent-soft were left
        // translucent, so content still bled through them.
        let settings = AccessibilitySettings {
            reduced_transparency: Preference::On,
            ..Default::default()
        };
        let a = SuiteA11y::new(settings, SystemPreferences::default());
        let pal = a.palette(ThemeKind::Glass);
        for c in [
            pal.chrome,
            pal.chrome_top,
            pal.chrome_bottom,
            pal.sidebar,
            pal.sidebar_top,
            pal.sidebar_bottom,
            pal.bg,
            pal.bg_top,
            pal.bg_bottom,
            pal.card,
            pal.card_top,
            pal.card_sel,
            pal.paper,
            pal.ink,
            pal.muted,
            pal.faint,
            pal.border,
            pal.border_strong,
            pal.chip,
            pal.field,
            pal.key,
            pal.key_op,
            pal.hover,
            pal.pressed,
            pal.accent,
            pal.accent_top,
            pal.accent_soft,
            pal.on_accent,
            pal.info,
            pal.on_chrome,
            pal.on_chrome_muted,
            pal.good,
            pal.warn,
            pal.danger,
            pal.surface0,
            pal.surface1,
            pal.surface2,
            pal.surface3,
            pal.selected,
            pal.stroke_strong,
            pal.acrylic,
        ] {
            assert_eq!(c.a, 255, "reduced-transparency token translucent: {c:?}");
        }
    }

    #[test]
    fn proof61_semantic_group_bounds_cover_all_members() {
        // The group node carried only the first member's rect,
        // so AT highlight/bounds for the group missed every
        // later member.
        let mut h = Hits::default();
        h.push_semantic(
            Rect::new(16.0, 130.0, 180.0, 36.0),
            "place:Home",
            HitMeta::button("Home").role(Role::ListItem).group("Places"),
        );
        h.push_semantic(
            Rect::new(16.0, 300.0, 220.0, 40.0),
            "place:Documents",
            HitMeta::button("Documents")
                .role(Role::ListItem)
                .group("Places"),
        );
        let mut a = SuiteA11y::default();
        a.sync_hits(&h);
        let tree = a.semantic_tree("Files", Rect::new(0.0, 0.0, 800.0, 600.0));
        let group = tree
            .children
            .iter()
            .find(|n| n.action_id.as_deref() == Some("group:Places"))
            .expect("places group");
        assert_eq!(
            (
                group.bounds.x(),
                group.bounds.y(),
                group.bounds.width(),
                group.bounds.height()
            ),
            (16.0, 130.0, 220.0, 210.0)
        );
    }

    #[test]
    fn proof74_contrast_theme_cannot_override_explicit_toggle() {
        // A stale contrast_theme re-enabled high contrast after
        // the user explicitly turned it off (and "off" as a
        // theme silently defeated an explicit on).
        let s = settings_from_shared_config(
            "[accessibility]\nhigh_contrast = false\ncontrast_theme = \"desert\"\n",
        );
        assert_eq!(s.contrast, ContrastMode::Off);
        let s = settings_from_shared_config(
            "[accessibility]\nhigh_contrast = true\ncontrast_theme = \"off\"\n",
        );
        assert_eq!(
            s.contrast,
            ContrastMode::Theme(ui::HighContrastTheme::NightSky)
        );
        // Theme still refines an explicit on, and decides alone.
        let s = settings_from_shared_config(
            "[accessibility]\nhigh_contrast = true\ncontrast_theme = \"desert\"\n",
        );
        assert_eq!(
            s.contrast,
            ContrastMode::Theme(ui::HighContrastTheme::Desert)
        );
    }

    #[test]
    fn proof74_reduce_motion_env_is_canonical() {
        // Documented as 1|0; trim/case/alias leniency accepted
        // values no writer emits, unlike the density env parsers.
        assert_eq!(parse_reduce_motion_env("1"), Some(Preference::On));
        assert_eq!(parse_reduce_motion_env("0"), Some(Preference::Off));
        for v in [" true ", "TRUE", "yes", "on", "01", "+1", "1\n"] {
            assert_eq!(parse_reduce_motion_env(v), None, "{v:?}");
        }
    }

    #[test]
    fn proof74_semantic_title_is_sanitized() {
        let a = SuiteA11y::default();
        let tree = a.semantic_tree(
            "Bank\u{2066}login\u{2028}now",
            Rect::new(0.0, 0.0, 800.0, 600.0),
        );
        assert!(
            !tree.name.contains('\u{2066}') && !tree.name.contains('\u{2028}'),
            "{:?}",
            tree.name
        );
    }
}

#[cfg(test)]
mod proof156_tests {
    use super::*;

    #[test]
    fn proof156_primary_reduce_motion_blocks_legacy_fallback() {
        let s = settings_from_shared_config(
            "[behavior]\nreduce_motion = \"yes\"\n[accessibility]\nreduce_motion = true\n",
        );
        assert_eq!(s.reduced_motion, Preference::System);
        let s = settings_from_shared_config("[accessibility]\nreduce_motion = true\n");
        assert_eq!(s.reduced_motion, Preference::On);
    }
}
