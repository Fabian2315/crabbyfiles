//! UI engine: layout, widgets, theme, focus, virtualized lists, menus,
//! tabs, dialogs, animation, accessibility tree.
//! Depends only on our foundation/platform/render/text crates (pure
//! Rust overall; audited crypto crates enter only via foundation);
//! the platform dependency is for the D-Bus codec the AT-SPI
//! bridge payloads are built with.

pub mod a11y_demo;
pub mod a11y_settings;
pub mod a11y_wiring;
pub mod accessibility;
pub mod animation;
pub mod atspi;
#[cfg(unix)]
pub mod atspi_server;
pub mod density;
pub mod dialog;
pub mod focus;
pub mod focus_nav;
pub mod input_aids;
pub mod layout;
pub mod list;
pub mod menu;
pub mod ns_accessibility;
pub mod plugin;
pub mod plugin_wasm;
pub mod semantics;
pub mod tabs;
pub mod theme;
pub mod uia;
pub mod wasm;
pub mod widgets;

pub use accessibility::{
    A11yCommand, A11yNode, A11yShared, A11yState, A11yTreeBuilder, LiveRegion, RangeValue, Role,
    SelectMode,
};
pub use animation::{Easing, HoverFade, HoverMap, Spring, Tween};
pub use density::{Density, DensityMetrics, UiScaleSettings};
pub use dialog::{Dialog, DialogButton, DialogKey, DialogOutcome, DialogStack};
pub use focus::{FocusManager, WidgetId};
pub use layout::{Align, Direction, Edges, Justify, LayoutNode};
pub use list::VirtualList;
pub use menu::{ContextMenu, MenuEntry, MenuIcon, MenuItem, MenuKey, MenuOutcome, TextDraw};
pub use plugin::{
    ActionContext, Capability, CommandRegistry, PermissionSet, PluginAction, PluginCommand,
    PluginError, PluginHost, PluginManifest, PluginOutcome, PluginRuntime,
};
pub use plugin_wasm::{
    discover_plugins, save_plugin_grant, PendingPluginConsent, PluginLoadReport, PluginRun,
    WasmPlugin,
};
pub use tabs::{Tab, TabBar, MAX_TABS, MAX_TAB_TITLE_CHARS};
pub use theme::{Theme, ThemeKind};
pub use widgets::{Button, ButtonState, Label, Node, TextField, Widget};

pub use a11y_settings::{
    AccessibilitySettings, ContrastMode, FocusIndicator, HighContrastTheme, KeyFilter,
    KeyFilterState, Modifier, Preference, ResolvedAccessibility, SettingsChange, StickyKeys,
    StickyState, SystemPreferences, TextSizePreset,
};
pub use focus_nav::{
    FocusChange, FocusEntry, FocusModality, FocusReason, FocusRegistry, GroupId, NavDirection,
    NavKey, NavOutcome, ScopeId,
};
pub use semantics::{
    accessible_description, accessible_name, audit_tree, reading_order, visual_order, Announcement,
    AnnouncementQueue, Current, Orientation, SemanticIssue, SemanticNode, Severity,
};

pub use a11y_wiring::{enrich_semantics, publish_semantics, A11ySurface, FocusRing, NavResult};
pub use input_aids::{
    key_code, modifier_for_key, DeliveredKey, InputAids, KeyDownOutcome, KeyUpOutcome,
};
