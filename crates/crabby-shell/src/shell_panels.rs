//! Shell panels (shell-next22/23/24/25/26): the non-Settings shell surfaces
//! that had no shared entry point — widgets board, clipboard
//! history panel, emoji/symbol/GIF picker and the snipping /
//! screenshot tool. Start, tray, notification center, taskbar
//! progress/pins, quick settings, Alt-Tab switcher, desktop
//! icons, lock policy, window/workspace and search-privacy
//! surfaces already exist in `shell_surfaces` and are not
//! rebuilt here; shell-next27 adds the layer below the
//! panels: extension/plugin host design surface, host-leg
//! executor registry, state repair/recovery, cross-surface
//! consistency audit, performance/resource budgets and
//! multi-user/guest session depth (models and plans only;
//! third-party code is never executed, probes/repairs/resets
//! are never run from a panel, estimates are labelled).
//! Shell-next28 adds the first real host legs in
//! `host_exec` (state-repair scan/quarantine/migrate/reset,
//! allowlisted read-only probes, layout export/diff/apply/
//! rollback, measured performance, extension checksum
//! verification + grant ledger, guest isolation proof/wipe)
//! executing only inside a scoped state directory with
//! confirm tokens bound to plan hashes; these panels show
//! the executor journal tail and their card buttons run the
//! non-destructive legs (scan/probes/measure/verify/diff/
//! proof), while destructive execution is host-confirmed
//! CLI only and never an agent verb.
//! Standalone crabby-widgets / crabby-clipboard
//! apps exist but the shell panels had no GUI/CLI/agent seam.
//!
//! One shared model per panel: the shell card, the
//! `surfaces widgets|clipboard|emoji|snip ...` CLI and the
//! agent verbs all read/write through `PanelSurface`, so they
//! cannot drift. Persistence is the guarded applet-backend
//! state file (canonicalized roots, atomic 0600, symlink and
//! corrupt state refused, strict parsers, bounds refuse with
//! out-of-bounds wording and are never clamped).
//!
//! Safety: agent writes are tighten-only (clipboard history /
//! sync, widget location/news, recording audio and cursor
//! capture cannot be enabled; caps and retention cannot grow;
//! sensitive masking cannot be turned off). Agent state rows
//! are counts/metadata only — clipboard previews, the coarse
//! widget city and the screenshot folder never cross the agent
//! seam. No capture-execute, paste, insert, share-send,
//! credential, PIN, unlock, print-execute or cancel-execute
//! verb exists: capture, paste, print and
//! insert are preview plans with honest host-leg refusals.
//! Precise location is never stored (city label only, and the
//! `precise` value refuses), weather/news/GIF data is local
//! seeded data labelled as such (no network fetch), password-
//! manager-flagged clipboard entries are never stored, and
//! sensitive-looking clipboard content is masked and its
//! preview is not persisted at all. No telemetry.

use crate::settings_applet_backends::{
    default_roots, read_bounded_regular, state_file, write_atomic_0600, BackendRoots,
};
use crate::shell_surfaces::{SurfaceOutcome, SurfaceStatus};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelKind {
    Widgets,
    Clipboard,
    Emoji,
    Snip,
    TaskView,
    QuickEdit,
    Share,
    Greeter,
    PrintQueue,
    Flyout,
    DesktopMenu,
    Oobe,
    StartRecs,
    TrayOverflow,
    NotifGroups,
    SearchProviders,
    SessionPower,
    WindowRules,
    InputMethod,
    LayoutBackup,
    Kiosk,
    Diagnostics,
    A11yShortcuts,
    Extensions,
    HostLegs,
    StateRepair,
    Consistency,
    PerfBudget,
    GuestSession,
}

impl PanelKind {
    pub fn name(self) -> &'static str {
        match self {
            PanelKind::Widgets => "widgets",
            PanelKind::Clipboard => "clipboard",
            PanelKind::Emoji => "emoji",
            PanelKind::Snip => "snip",
            PanelKind::TaskView => "taskview",
            PanelKind::QuickEdit => "quickedit",
            PanelKind::Share => "share",
            PanelKind::Greeter => "greeter",
            PanelKind::PrintQueue => "printqueue",
            PanelKind::Flyout => "flyout",
            PanelKind::DesktopMenu => "desktopmenu",
            PanelKind::Oobe => "oobe",
            PanelKind::StartRecs => "startrecs",
            PanelKind::TrayOverflow => "trayoverflow",
            PanelKind::NotifGroups => "notifgroups",
            PanelKind::SearchProviders => "searchproviders",
            PanelKind::SessionPower => "sessionpower",
            PanelKind::WindowRules => "windowrules",
            PanelKind::InputMethod => "inputmethod",
            PanelKind::LayoutBackup => "layoutbackup",
            PanelKind::Kiosk => "kiosk",
            PanelKind::Diagnostics => "shelldiag",
            PanelKind::A11yShortcuts => "a11yshortcuts",
            PanelKind::Extensions => "extensions",
            PanelKind::HostLegs => "hostlegs",
            PanelKind::StateRepair => "staterepair",
            PanelKind::Consistency => "consistency",
            PanelKind::PerfBudget => "perfbudget",
            PanelKind::GuestSession => "guestsession",
        }
    }
    /// Guarded applet-backend state file stem.
    pub fn module(self) -> &'static str {
        match self {
            PanelKind::Widgets => "widgets_board",
            PanelKind::Clipboard => "clipboard_panel",
            PanelKind::Emoji => "emoji_picker",
            PanelKind::Snip => "snip_tool",
            PanelKind::TaskView => "taskview_overview",
            PanelKind::QuickEdit => "quickedit_tiles",
            PanelKind::Share => "share_sheet",
            PanelKind::Greeter => "lock_greeter",
            PanelKind::PrintQueue => "print_queue_depth",
            PanelKind::Flyout => "flyout_depth",
            PanelKind::DesktopMenu => "desktop_menu_depth",
            PanelKind::Oobe => "oobe_depth",
            PanelKind::StartRecs => "start_recommendations_depth",
            PanelKind::TrayOverflow => "tray_overflow_depth",
            PanelKind::NotifGroups => "notification_grouping_depth",
            PanelKind::SearchProviders => "search_provider_depth",
            PanelKind::SessionPower => "session_power_depth",
            PanelKind::WindowRules => "window_rules_depth",
            PanelKind::InputMethod => "input_method_depth",
            PanelKind::LayoutBackup => "shell_layout_backup",
            PanelKind::Kiosk => "kiosk_assigned_access",
            PanelKind::Diagnostics => "shell_diagnostics_depth",
            PanelKind::A11yShortcuts => "accessibility_shortcuts_depth",
            PanelKind::Extensions => "shell_extension_host",
            PanelKind::HostLegs => "host_leg_executor",
            PanelKind::StateRepair => "shell_state_repair",
            PanelKind::Consistency => "shell_consistency_audit",
            PanelKind::PerfBudget => "shell_perf_budget",
            PanelKind::GuestSession => "guest_session_depth",
        }
    }
    pub fn owed(self) -> &'static str {
        match self {
            PanelKind::Widgets => {
                "compositor/widgets host leg owed (board layout stored; no widget was rendered, fetched or refreshed live, weather/news are seeded local data)"
            }
            PanelKind::Clipboard => {
                "clipboard portal host leg owed (panel state stored; nothing was captured from, pasted to or synced with a real clipboard)"
            }
            PanelKind::Emoji => {
                "input-method host leg owed (picker state stored; nothing was typed, pasted or fetched, GIFs are local seeded entries)"
            }
            PanelKind::Snip => {
                "capture pipeline host leg owed (tool prefs stored; no screenshot or recording was taken, saved, copied or shared)"
            }
            PanelKind::TaskView => {
                "compositor overview host leg owed (desktop layout stored; no window was thumbnailed, moved or switched live)"
            }
            PanelKind::QuickEdit => {
                "quick-settings host leg owed (tile layout and slider prefs stored; no radio, brightness or volume changed live)"
            }
            PanelKind::Share => {
                "nearby radio host leg owed (share prefs stored; nothing was discovered, paired or sent, no PIN or QR code was issued)"
            }
            PanelKind::Greeter => {
                "greeter/session host leg owed (lock prefs stored; nobody was signed in, unlocked or powered off, no credential was handled)"
            }
            PanelKind::PrintQueue => {
                "real CUPS proof owed (read-only lpstat/socket/PPD probes execute in host_exec with counts only; nothing was printed, paused, resumed, cancelled or reordered)"
            }
            PanelKind::Flyout => {
                "compositor flyout host leg owed (flyout model stored; no battery, radio, VPN or audio device changed live)"
            }
            PanelKind::DesktopMenu => {
                "compositor desktop host leg owed (arrangement and menu model stored; no icon moved and no file was created on the real desktop)"
            }
            PanelKind::Oobe => {
                "installer/OOBE session host leg owed (first-run model stored; no account, network or privacy choice was applied to a real session)"
            }
            PanelKind::StartRecs => {
                "compositor Start host leg owed (recommendations model stored; nothing was launched, opened or tracked live)"
            }
            PanelKind::TrayOverflow => {
                "compositor taskbar host leg owed (overflow and jump-list model stored; no tray icon, badge or jump list changed live)"
            }
            PanelKind::NotifGroups => {
                "notification daemon host leg owed (grouping model stored; no notification was shown, grouped or acted on live, contents never stored)"
            }
            PanelKind::SearchProviders => {
                "real-host indexer proof owed (scoped indexer build/query executes in host_exec with caps, skip rules and measured timing; queries are never logged or sent to a web provider)"
            }
            PanelKind::SessionPower => {
                "display-manager/session enforcement owed (read-only loginctl/session/power-capability probes execute in host_exec; action plans never execute, nobody was signed out, switched, locked, slept, restarted or shut down)"
            }
            PanelKind::WindowRules => {
                "compositor control proof owed (read-only display/DRM probes and the window/desktop sync plan execute in host_exec; no window was moved, restyled, focused or launched live)"
            }
            PanelKind::InputMethod => {
                "real IME proof owed (environment/AT-SPI probes and the candidate-window model execute in host_exec; nothing was typed, composed or logged, typed content never stored)"
            }
            PanelKind::LayoutBackup => {
                "compositor layout proof owed (layout export/diff/apply/rollback execute in host_exec on scoped state files with backup-first and diff-bound confirm tokens; contents counts-only for agents)"
            }
            PanelKind::Kiosk => {
                "compositor/session kiosk enforcement owed (launch-plan decisions and exit-gesture model execute in scoped state in host_exec; kiosk was not enabled, disabled or enforced live)"
            }
            PanelKind::Diagnostics => {
                "shell diagnostics host leg owed (health model stored; no live probe, repair, export or telemetry ran, counters are estimates)"
            }
            PanelKind::A11yShortcuts => {
                "input/accessibility host proof owed (AT-SPI socket probe and shortcut conflict re-check execute in host_exec; no shortcut, contrast, magnifier or narrator changed live)"
            }
            PanelKind::Extensions => {
                "extension runtime enforcement owed (offline checksum verification, grant-ledger recording and the sandbox capability proof harness execute in host_exec; no third-party code is installed, enabled or executed)"
            }
            PanelKind::HostLegs => {
                "real-host proof owed for every leg (session/CUPS/indexer/IME/compositor/kiosk/accessibility/sandbox executors run in host_exec: fixed-argv read-only probes, scoped indexer/model execution; absent services report unavailable, no D-Bus call is made)"
            }
            PanelKind::StateRepair => {
                "real-host repair proof owed (scan/quarantine-rename-aside/migrate/reset execute in host_exec inside a scoped state dir with backup-first and confirm tokens; nothing is ever deleted)"
            }
            PanelKind::Consistency => {
                "consistency audit is report-only (findings model stored; nothing was auto-fixed, renamed or deleted)"
            }
            PanelKind::PerfBudget => {
                "real-host frame/startup measurement owed (local measured harness executes in host_exec with labelled methodology/percentiles; panel figures remain labelled estimates, proxies are labelled)"
            }
            PanelKind::GuestSession => {
                "display-manager/session enforcement owed (guest isolation proof and scoped guest wipe execute in host_exec; no session is started, switched or signed in, no credential is handled)"
            }
        }
    }
    fn item_key(self) -> &'static str {
        match self {
            PanelKind::Widgets => "widget",
            PanelKind::Clipboard => "entry",
            PanelKind::Emoji => "item",
            PanelKind::Snip => "capture",
            PanelKind::TaskView => "desktop",
            PanelKind::QuickEdit => "tile",
            PanelKind::Share => "target",
            PanelKind::Greeter => "user",
            PanelKind::PrintQueue => "job",
            PanelKind::Flyout => "device",
            PanelKind::DesktopMenu => "entry",
            PanelKind::Oobe => "step",
            PanelKind::StartRecs => "recommendation",
            PanelKind::TrayOverflow => "icon",
            PanelKind::NotifGroups => "group",
            PanelKind::SearchProviders => "provider",
            PanelKind::SessionPower => "entry",
            PanelKind::WindowRules => "rule",
            PanelKind::InputMethod => "method",
            PanelKind::LayoutBackup => "snapshot",
            PanelKind::Kiosk => "app",
            PanelKind::Diagnostics => "component",
            PanelKind::A11yShortcuts => "shortcut",
            PanelKind::Extensions => "extension",
            PanelKind::HostLegs => "leg",
            PanelKind::StateRepair => "statefile",
            PanelKind::Consistency => "surface",
            PanelKind::PerfBudget => "budget",
            PanelKind::GuestSession => "account",
        }
    }
}

#[derive(Clone, Copy)]
enum PrefKind {
    Bool,
    Num(i64, i64),
    Choice(&'static [&'static str]),
    Text(usize),
}

struct PrefSpec {
    key: &'static str,
    kind: PrefKind,
    default: &'static str,
}

const WIDGET_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "open_on_hover",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "location_mode",
        kind: PrefKind::Choice(&["none", "city"]),
        default: "none",
    },
    PrefSpec {
        key: "city",
        kind: PrefKind::Text(64),
        default: "",
    },
    PrefSpec {
        key: "weather_source",
        kind: PrefKind::Choice(&["seeded", "none"]),
        default: "seeded",
    },
    PrefSpec {
        key: "refresh_policy",
        kind: PrefKind::Choice(&["manual", "hourly", "daily"]),
        default: "hourly",
    },
    PrefSpec {
        key: "show_news",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "telemetry",
        kind: PrefKind::Bool,
        default: "false",
    },
];
const CLIPBOARD_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "history_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "sync_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "mask_sensitive",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "confirm_clear",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "max_entries",
        kind: PrefKind::Num(1, 200),
        default: "50",
    },
    PrefSpec {
        key: "retention_days",
        kind: PrefKind::Num(1, 365),
        default: "30",
    },
    PrefSpec {
        key: "max_entry_kb",
        kind: PrefKind::Num(1, 1024),
        default: "256",
    },
];
const EMOJI_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "tab",
        kind: PrefKind::Choice(&["emoji", "symbols", "kaomoji", "gifs"]),
        default: "emoji",
    },
    PrefSpec {
        key: "skin_tone",
        kind: PrefKind::Choice(&[
            "default",
            "light",
            "medium-light",
            "medium",
            "medium-dark",
            "dark",
        ]),
        default: "default",
    },
    PrefSpec {
        key: "recent_cap",
        kind: PrefKind::Num(1, 64),
        default: "24",
    },
    PrefSpec {
        key: "gif_source",
        kind: PrefKind::Choice(&["local", "none"]),
        default: "local",
    },
    PrefSpec {
        key: "insert_mode",
        kind: PrefKind::Choice(&["paste", "type"]),
        default: "paste",
    },
];
const SNIP_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "mode",
        kind: PrefKind::Choice(&["rectangle", "window", "fullscreen", "freeform"]),
        default: "rectangle",
    },
    PrefSpec {
        key: "delay_secs",
        kind: PrefKind::Num(0, 30),
        default: "0",
    },
    PrefSpec {
        key: "tool",
        kind: PrefKind::Choice(&["pen", "highlighter", "eraser", "crop", "none"]),
        default: "pen",
    },
    PrefSpec {
        key: "pen_colour",
        kind: PrefKind::Choice(&["accent", "red", "black", "white", "blue"]),
        default: "accent",
    },
    PrefSpec {
        key: "thickness_px",
        kind: PrefKind::Num(1, 24),
        default: "4",
    },
    PrefSpec {
        key: "auto_copy",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "auto_save",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "include_cursor",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "save_folder",
        kind: PrefKind::Text(96),
        default: "~/Pictures/Screenshots",
    },
    PrefSpec {
        key: "recording_fps",
        kind: PrefKind::Num(5, 60),
        default: "30",
    },
    PrefSpec {
        key: "recording_audio",
        kind: PrefKind::Bool,
        default: "false",
    },
];

const TASKVIEW_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "active_desktop",
        kind: PrefKind::Text(8),
        default: "d1",
    },
    PrefSpec {
        key: "show_timeline",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "timeline_days",
        kind: PrefKind::Num(1, 90),
        default: "30",
    },
    PrefSpec {
        key: "show_all_desktops",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "thumbnail_labels",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "per_desktop_wallpaper",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "overview_shortcut",
        kind: PrefKind::Choice(&["super-tab", "super", "alt-tab"]),
        default: "super-tab",
    },
    PrefSpec {
        key: "close_migrates_to",
        kind: PrefKind::Choice(&["previous", "first", "new"]),
        default: "previous",
    },
];
const QUICKEDIT_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "edit_mode",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "brightness_pct",
        kind: PrefKind::Num(0, 100),
        default: "70",
    },
    PrefSpec {
        key: "volume_pct",
        kind: PrefKind::Num(0, 100),
        default: "50",
    },
    PrefSpec {
        key: "show_sliders",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "tile_columns",
        kind: PrefKind::Num(2, 4),
        default: "3",
    },
    PrefSpec {
        key: "persist_layout",
        kind: PrefKind::Bool,
        default: "true",
    },
];
const SHARE_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "nearby_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "discoverability",
        kind: PrefKind::Choice(&["off", "contacts", "everyone"]),
        default: "off",
    },
    PrefSpec {
        key: "require_pin",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "require_qr_confirm",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "encryption",
        kind: PrefKind::Choice(&["required", "preferred"]),
        default: "required",
    },
    PrefSpec {
        key: "auto_accept",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "max_transfer_mb",
        kind: PrefKind::Num(1, 8192),
        default: "512",
    },
    PrefSpec {
        key: "history_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
];
const GREETER_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_users",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_notifications",
        kind: PrefKind::Choice(&["none", "count", "preview"]),
        default: "count",
    },
    PrefSpec {
        key: "show_media",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_widgets",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "accessibility_shortcuts",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "power_menu",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "wallpaper",
        kind: PrefKind::Choice(&["personalization", "default", "dark", "light"]),
        default: "personalization",
    },
    PrefSpec {
        key: "password_option",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "pin_option",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "biometric_option",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "smartcard_option",
        kind: PrefKind::Bool,
        default: "false",
    },
];

const PRINTQUEUE_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "default_printer",
        kind: PrefKind::Text(40),
        default: "Office printer",
    },
    PrefSpec {
        key: "sharing_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "pause_all",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "notify_done",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "notify_error",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "keep_done_days",
        kind: PrefKind::Num(0, 90),
        default: "7",
    },
    PrefSpec {
        key: "max_jobs",
        kind: PrefKind::Num(1, 200),
        default: "50",
    },
    PrefSpec {
        key: "duplex_default",
        kind: PrefKind::Choice(&["off", "long-edge", "short-edge"]),
        default: "long-edge",
    },
    PrefSpec {
        key: "colour_default",
        kind: PrefKind::Choice(&["colour", "mono"]),
        default: "colour",
    },
    PrefSpec {
        key: "toner_warn_pct",
        kind: PrefKind::Num(1, 50),
        default: "20",
    },
    PrefSpec {
        key: "paper_warn_sheets",
        kind: PrefKind::Num(0, 500),
        default: "50",
    },
];
const FLYOUT_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "battery_saver",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "saver_threshold_pct",
        kind: PrefKind::Num(10, 90),
        default: "20",
    },
    PrefSpec {
        key: "airplane_mode",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "vpn_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "network_discoverable",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "volume_pct",
        kind: PrefKind::Num(0, 100),
        default: "50",
    },
    PrefSpec {
        key: "volume_cap_pct",
        kind: PrefKind::Num(0, 100),
        default: "80",
    },
    PrefSpec {
        key: "brightness_pct",
        kind: PrefKind::Num(0, 100),
        default: "70",
    },
    PrefSpec {
        key: "spatial_audio",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_battery_pct",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "data_usage_warn_gb",
        kind: PrefKind::Num(1, 1000),
        default: "50",
    },
];
const DESKTOPMENU_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "sort_by",
        kind: PrefKind::Choice(&["name", "date", "size", "type", "none"]),
        default: "name",
    },
    PrefSpec {
        key: "group_by",
        kind: PrefKind::Choice(&["none", "type", "date"]),
        default: "none",
    },
    PrefSpec {
        key: "auto_arrange",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "align_to_grid",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "icon_size",
        kind: PrefKind::Choice(&["small", "medium", "large"]),
        default: "medium",
    },
    PrefSpec {
        key: "icon_spacing_px",
        kind: PrefKind::Num(48, 160),
        default: "88",
    },
    PrefSpec {
        key: "show_system_icons",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_this_pc",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_recycle_bin",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_user_folder",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_network",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "desktop_folder",
        kind: PrefKind::Text(96),
        default: "~/Desktop",
    },
    PrefSpec {
        key: "context_menu_enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "new_file_templates",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_hidden_files",
        kind: PrefKind::Bool,
        default: "false",
    },
];
const OOBE_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "completed",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "current_step",
        kind: PrefKind::Choice(&[
            "language", "keyboard", "network", "account", "privacy", "apps", "finish",
        ]),
        default: "language",
    },
    PrefSpec {
        key: "language",
        kind: PrefKind::Text(16),
        default: "en",
    },
    PrefSpec {
        key: "keyboard",
        kind: PrefKind::Text(16),
        default: "us",
    },
    PrefSpec {
        key: "network_setup",
        kind: PrefKind::Choice(&["pending", "connected", "skipped", "offline"]),
        default: "pending",
    },
    PrefSpec {
        key: "account_setup",
        kind: PrefKind::Choice(&["pending", "present", "skipped"]),
        default: "pending",
    },
    PrefSpec {
        key: "privacy_reviewed",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "diagnostics",
        kind: PrefKind::Choice(&["off", "basic", "full"]),
        default: "off",
    },
    PrefSpec {
        key: "location_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "advertising_id",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "tailored_experiences",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "app_suggestions",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "resume_on_boot",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "never_block_existing",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "progress_pct",
        kind: PrefKind::Num(0, 100),
        default: "0",
    },
];
/// Desktop context-menu catalogue: (id, label, kind).
pub const DESKTOP_MENU_CATALOGUE: &[(&str, &str, &str)] = &[
    ("new-folder", "New folder", "template"),
    ("new-text", "New text document", "template"),
    ("sort", "Sort by", "action"),
    ("group", "Group by", "action"),
    ("refresh", "Refresh", "action"),
    ("display", "Display settings", "link"),
    ("personalize", "Personalize", "link"),
    ("terminal", "Open terminal here", "action"),
];
/// OOBE step catalogue: (id, label, skippable).
pub const OOBE_STEP_CATALOGUE: &[(&str, &str, bool)] = &[
    ("language", "Language", false),
    ("keyboard", "Keyboard", true),
    ("network", "Network", true),
    ("account", "Account", true),
    ("privacy", "Privacy", false),
    ("apps", "Apps", true),
    ("finish", "Finish", false),
];

/// Quick-settings tile catalogue: (id, label, source surface).
pub const TILE_CATALOGUE: &[(&str, &str, &str)] = &[
    ("wifi", "Wi-Fi", "Network surface"),
    ("bluetooth", "Bluetooth", "Devices surface"),
    ("airplane", "Airplane mode", "Network surface"),
    ("night-light", "Night light", "Display surface"),
    ("focus", "Focus", "Focus surface"),
    ("dnd", "Do not disturb", "Notifications surface"),
    ("rotation", "Rotation lock", "Display surface"),
    ("location", "Location", "Privacy surface"),
    ("hotspot", "Mobile hotspot", "Network surface"),
    ("vpn", "VPN", "Network surface"),
    ("captions", "Live captions", "Accessibility surface"),
    ("battery-saver", "Battery saver", "Power surface"),
];

const STARTRECS_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_apps",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_files",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_websites",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_recent",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_most_used",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_pinned_folders",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "history_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "max_items",
        kind: PrefKind::Num(1, 50),
        default: "12",
    },
    PrefSpec {
        key: "retention_days",
        kind: PrefKind::Num(1, 365),
        default: "30",
    },
    PrefSpec {
        key: "clear_on_signout",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "layout",
        kind: PrefKind::Choice(&["more-pins", "balanced", "more-recommendations"]),
        default: "balanced",
    },
    PrefSpec {
        key: "reason_labels",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "telemetry",
        kind: PrefKind::Bool,
        default: "false",
    },
];
const TRAYOVERFLOW_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "overflow_enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "corner_behaviour",
        kind: PrefKind::Choice(&["chevron", "always-show-all", "hide-overflow"]),
        default: "chevron",
    },
    PrefSpec {
        key: "combine_mode",
        kind: PrefKind::Choice(&["always", "when-full", "never"]),
        default: "when-full",
    },
    PrefSpec {
        key: "show_labels",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_badges",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "alignment",
        kind: PrefKind::Choice(&["center", "left"]),
        default: "center",
    },
    PrefSpec {
        key: "multi_monitor",
        kind: PrefKind::Choice(&["all", "primary", "per-monitor"]),
        default: "all",
    },
    PrefSpec {
        key: "show_on_all_monitors",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "jump_lists_enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "jump_recent_max",
        kind: PrefKind::Num(0, 30),
        default: "10",
    },
    PrefSpec {
        key: "attention_flash",
        kind: PrefKind::Bool,
        default: "true",
    },
];
const NOTIFGROUPS_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "grouping_enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "group_by",
        kind: PrefKind::Choice(&["app", "priority", "none"]),
        default: "app",
    },
    PrefSpec {
        key: "sort_by",
        kind: PrefKind::Choice(&["priority", "time", "app"]),
        default: "priority",
    },
    PrefSpec {
        key: "expand_default",
        kind: PrefKind::Choice(&["collapsed", "expanded"]),
        default: "collapsed",
    },
    PrefSpec {
        key: "quiet_hours_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "quiet_start_hour",
        kind: PrefKind::Num(0, 23),
        default: "22",
    },
    PrefSpec {
        key: "quiet_end_hour",
        kind: PrefKind::Num(0, 23),
        default: "7",
    },
    PrefSpec {
        key: "history_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "retention_days",
        kind: PrefKind::Num(0, 90),
        default: "7",
    },
    PrefSpec {
        key: "banner_actions",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "critical_breakthrough",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_previews",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "max_groups",
        kind: PrefKind::Num(1, 100),
        default: "20",
    },
];
const SEARCHPROVIDERS_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "web_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "web_provider",
        kind: PrefKind::Choice(&["none", "duckduckgo", "bing", "google"]),
        default: "none",
    },
    PrefSpec {
        key: "safe_search",
        kind: PrefKind::Choice(&["strict", "moderate", "off"]),
        default: "strict",
    },
    PrefSpec {
        key: "query_logging",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "history_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "show_highlights",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_tips",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "indexing_scope",
        kind: PrefKind::Choice(&["classic", "enhanced", "off"]),
        default: "classic",
    },
    PrefSpec {
        key: "max_results",
        kind: PrefKind::Num(1, 100),
        default: "20",
    },
    PrefSpec {
        key: "show_recent_searches",
        kind: PrefKind::Bool,
        default: "false",
    },
];
/// Search provider catalogue: (id, label, kind).
pub const SEARCH_PROVIDER_CATALOGUE: &[(&str, &str, &str)] = &[
    ("apps", "Apps", "apps"),
    ("files", "Files", "files"),
    ("settings", "Settings", "settings"),
    ("web", "Web", "web"),
    ("calendar", "Calendar", "calendar"),
    ("mail", "Mail", "mail"),
    ("contacts", "Contacts", "contacts"),
];

const SESSIONPOWER_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "confirm_signout",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "confirm_restart",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "confirm_shutdown",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "fast_user_switching",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_switch_user",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "session_restore",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "restore_sensitive_apps",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "restore_on_signin",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "lock_on_sleep",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "idle_lock_minutes",
        kind: PrefKind::Num(1, 120),
        default: "15",
    },
    PrefSpec {
        key: "power_menu_order",
        kind: PrefKind::Choice(&["session-first", "power-first", "alphabetical"]),
        default: "session-first",
    },
    PrefSpec {
        key: "show_user_picture",
        kind: PrefKind::Bool,
        default: "true",
    },
];
const WINDOWRULES_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "remember_position",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "remember_size",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "apply_on_launch",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "focus_mode",
        kind: PrefKind::Choice(&["default", "activate", "prevent-steal"]),
        default: "prevent-steal",
    },
    PrefSpec {
        key: "conflict_strategy",
        kind: PrefKind::Choice(&["ask", "first", "last"]),
        default: "ask",
    },
    PrefSpec {
        key: "opacity_floor",
        kind: PrefKind::Num(30, 100),
        default: "70",
    },
    PrefSpec {
        key: "snap_to_desktop",
        kind: PrefKind::Bool,
        default: "false",
    },
];
const INPUTMETHOD_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "candidate_window",
        kind: PrefKind::Choice(&["below", "above", "floating"]),
        default: "below",
    },
    PrefSpec {
        key: "candidate_count",
        kind: PrefKind::Num(3, 9),
        default: "5",
    },
    PrefSpec {
        key: "composition_mode",
        kind: PrefKind::Choice(&["preedit", "direct"]),
        default: "preedit",
    },
    PrefSpec {
        key: "per_app_memory",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "switching_shortcut",
        kind: PrefKind::Choice(&["super-space", "alt-shift", "ctrl-space"]),
        default: "super-space",
    },
    PrefSpec {
        key: "show_indicator",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "prediction",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "typed_content_logging",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "keylogging",
        kind: PrefKind::Bool,
        default: "false",
    },
];
const LAYOUTBACKUP_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_start",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_taskbar",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_widgets",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_desktops",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_panels",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_secrets",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "include_contents",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "conflict_strategy",
        kind: PrefKind::Choice(&["ask", "merge", "replace"]),
        default: "ask",
    },
    PrefSpec {
        key: "auto_backup",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "retention_count",
        kind: PrefKind::Num(1, 30),
        default: "5",
    },
    PrefSpec {
        key: "export_format",
        kind: PrefKind::Choice(&["json-v1"]),
        default: "json-v1",
    },
];
const KIOSK_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "mode",
        kind: PrefKind::Choice(&["single", "multi"]),
        default: "single",
    },
    PrefSpec {
        key: "exit_gesture",
        kind: PrefKind::Choice(&["admin-combo", "edge-swipe-admin"]),
        default: "admin-combo",
    },
    PrefSpec {
        key: "exit_requires_admin",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "lockdown_taskbar",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "lockdown_start",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "lockdown_settings",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "lockdown_shortcuts",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "allow_usb",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "allow_network",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "idle_reset_minutes",
        kind: PrefKind::Num(0, 120),
        default: "10",
    },
];
const DIAGNOSTICS_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "counters_enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "export_redacted",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_paths",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "include_contents",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "health_check_on_start",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "retention_days",
        kind: PrefKind::Num(1, 90),
        default: "14",
    },
    PrefSpec {
        key: "estimate_labels",
        kind: PrefKind::Bool,
        default: "true",
    },
];
const A11YSHORTCUTS_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "high_contrast",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "contrast_theme",
        kind: PrefKind::Choice(&["aquatic", "desert", "dusk", "night-sky"]),
        default: "aquatic",
    },
    PrefSpec {
        key: "magnifier_level",
        kind: PrefKind::Num(100, 800),
        default: "200",
    },
    PrefSpec {
        key: "narrator_rate",
        kind: PrefKind::Num(0, 100),
        default: "50",
    },
    PrefSpec {
        key: "sticky_keys",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "conflict_check",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "show_hints",
        kind: PrefKind::Bool,
        default: "true",
    },
];

const EXTENSIONS_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "require_signature",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "sandbox_mode",
        kind: PrefKind::Choice(&["deny-all", "capability"]),
        default: "deny-all",
    },
    PrefSpec {
        key: "network_default",
        kind: PrefKind::Choice(&["deny"]),
        default: "deny",
    },
    PrefSpec {
        key: "filesystem_default",
        kind: PrefKind::Choice(&["deny"]),
        default: "deny",
    },
    PrefSpec {
        key: "credential_access",
        kind: PrefKind::Choice(&["deny"]),
        default: "deny",
    },
    PrefSpec {
        key: "auto_update",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "update_channel",
        kind: PrefKind::Choice(&["stable", "beta"]),
        default: "stable",
    },
    PrefSpec {
        key: "max_extensions",
        kind: PrefKind::Num(1, 64),
        default: "16",
    },
    PrefSpec {
        key: "install_requires_confirm",
        kind: PrefKind::Bool,
        default: "true",
    },
];
const HOSTLEGS_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "probe_mode",
        kind: PrefKind::Choice(&["plan-only", "manual"]),
        default: "plan-only",
    },
    PrefSpec {
        key: "journal_enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "journal_retention_days",
        kind: PrefKind::Num(1, 90),
        default: "14",
    },
    PrefSpec {
        key: "fallback_mode",
        kind: PrefKind::Choice(&["degrade", "block", "ask"]),
        default: "degrade",
    },
    PrefSpec {
        key: "timeout_secs",
        kind: PrefKind::Num(1, 120),
        default: "15",
    },
    PrefSpec {
        key: "confirm_before_execute",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "redact_journal",
        kind: PrefKind::Bool,
        default: "true",
    },
];
const STATEREPAIR_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "scan_on_start",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "quarantine_mode",
        kind: PrefKind::Choice(&["rename-aside", "report-only"]),
        default: "rename-aside",
    },
    PrefSpec {
        key: "backup_before_repair",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "confirm_reset",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "auto_repair",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "schema_registry",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "retention_backups",
        kind: PrefKind::Num(1, 30),
        default: "5",
    },
];
const CONSISTENCY_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "auto_fix",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "severity_floor",
        kind: PrefKind::Choice(&["info", "warning", "error"]),
        default: "info",
    },
    PrefSpec {
        key: "include_gallery",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_i18n",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "include_agent",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "orphan_scan",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "max_findings",
        kind: PrefKind::Num(1, 500),
        default: "100",
    },
];
const PERFBUDGET_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "estimate_labels",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "memory_budget_mb",
        kind: PrefKind::Num(64, 4096),
        default: "512",
    },
    PrefSpec {
        key: "startup_budget_ms",
        kind: PrefKind::Num(100, 10000),
        default: "1500",
    },
    PrefSpec {
        key: "frame_budget_ms",
        kind: PrefKind::Num(4, 100),
        default: "16",
    },
    PrefSpec {
        key: "cpu_warn_pct",
        kind: PrefKind::Num(1, 100),
        default: "70",
    },
    PrefSpec {
        key: "memory_warn_pct",
        kind: PrefKind::Num(1, 100),
        default: "80",
    },
    PrefSpec {
        key: "animation_mode",
        kind: PrefKind::Choice(&["full", "reduced", "off"]),
        default: "full",
    },
    PrefSpec {
        key: "warn_on_exceed",
        kind: PrefKind::Bool,
        default: "true",
    },
];
const GUESTSESSION_PREFS: &[PrefSpec] = &[
    PrefSpec {
        key: "enabled",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "guest_sessions",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "isolate_state",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "wipe_on_signout",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "shared_device",
        kind: PrefKind::Bool,
        default: "false",
    },
    PrefSpec {
        key: "allow_switching",
        kind: PrefKind::Bool,
        default: "true",
    },
    PrefSpec {
        key: "guest_network",
        kind: PrefKind::Choice(&["deny", "allow"]),
        default: "deny",
    },
    PrefSpec {
        key: "guest_storage_mb",
        kind: PrefKind::Num(0, 8192),
        default: "512",
    },
    PrefSpec {
        key: "session_timeout_minutes",
        kind: PrefKind::Num(0, 480),
        default: "60",
    },
    PrefSpec {
        key: "link_session_power",
        kind: PrefKind::Bool,
        default: "true",
    },
];

/// Host-leg probe plans as data: (leg id, exact command or
/// D-Bus name the executor leg would use). These strings are
/// never executed, sent or spawned from the panel, CLI or
/// agent seam; they exist so the plan is auditable.
pub const HOST_LEG_PROBES: &[(&str, &str)] = &[
    (
        "compositor",
        "WAYLAND_DISPLAY presence check in the compositor leg",
    ),
    ("session", "org.freedesktop.login1.Manager (system bus)"),
    ("cups", "lpstat -r"),
    (
        "indexer",
        "org.freedesktop.Tracker3.Miner.Files (session bus)",
    ),
    ("ime", "org.freedesktop.IBus (session bus)"),
    ("kiosk", "org.freedesktop.login1.Session (system bus)"),
    ("accessibility", "org.a11y.Bus (session bus)"),
    (
        "layout",
        "guarded state-file presence check in the layout leg (paths never shown to agents)",
    ),
    ("diagnostics", "crabby-shell surfaces shelldiag state"),
];
/// Capability tokens an extension manifest may declare.
/// Declaring is requesting: the sandbox grants none of them
/// by default, and `credentials` is refused outright.
pub const EXTENSION_CAPABILITIES: &[&str] = &[
    "none",
    "panel",
    "actions",
    "tray",
    "search",
    "network",
    "filesystem",
];

fn prefs(kind: PanelKind) -> &'static [PrefSpec] {
    match kind {
        PanelKind::Widgets => WIDGET_PREFS,
        PanelKind::Clipboard => CLIPBOARD_PREFS,
        PanelKind::Emoji => EMOJI_PREFS,
        PanelKind::Snip => SNIP_PREFS,
        PanelKind::TaskView => TASKVIEW_PREFS,
        PanelKind::QuickEdit => QUICKEDIT_PREFS,
        PanelKind::Share => SHARE_PREFS,
        PanelKind::Greeter => GREETER_PREFS,
        PanelKind::PrintQueue => PRINTQUEUE_PREFS,
        PanelKind::Flyout => FLYOUT_PREFS,
        PanelKind::DesktopMenu => DESKTOPMENU_PREFS,
        PanelKind::Oobe => OOBE_PREFS,
        PanelKind::StartRecs => STARTRECS_PREFS,
        PanelKind::TrayOverflow => TRAYOVERFLOW_PREFS,
        PanelKind::NotifGroups => NOTIFGROUPS_PREFS,
        PanelKind::SearchProviders => SEARCHPROVIDERS_PREFS,
        PanelKind::SessionPower => SESSIONPOWER_PREFS,
        PanelKind::WindowRules => WINDOWRULES_PREFS,
        PanelKind::InputMethod => INPUTMETHOD_PREFS,
        PanelKind::LayoutBackup => LAYOUTBACKUP_PREFS,
        PanelKind::Kiosk => KIOSK_PREFS,
        PanelKind::Diagnostics => DIAGNOSTICS_PREFS,
        PanelKind::A11yShortcuts => A11YSHORTCUTS_PREFS,
        PanelKind::Extensions => EXTENSIONS_PREFS,
        PanelKind::HostLegs => HOSTLEGS_PREFS,
        PanelKind::StateRepair => STATEREPAIR_PREFS,
        PanelKind::Consistency => CONSISTENCY_PREFS,
        PanelKind::PerfBudget => PERFBUDGET_PREFS,
        PanelKind::GuestSession => GUESTSESSION_PREFS,
    }
}

/// Widget catalogue: (id, label, data source, default refresh
/// minutes; 0 = manual only). Weather/news/traffic are seeded
/// local data, never a network fetch from the shell.
pub const WIDGET_CATALOGUE: &[(&str, &str, &str, u32)] = &[
    ("clock", "Clock", "local clock", 1),
    ("weather", "Weather", "seeded local data, no network", 60),
    ("calendar", "Calendar", "local calendar", 15),
    ("tasks", "Tasks", "local tasks", 15),
    ("photos", "Photos", "local photo library", 0),
    ("system", "System stats", "local system counters", 1),
    ("news", "News", "seeded local headlines, no network", 120),
    ("traffic", "Traffic", "seeded local data, no network", 60),
];

/// Emoji catalogue as data: (glyph, name, category, supports
/// skin-tone variants). Chrome itself uses SVG icons, never
/// emoji; these glyphs are picker content only.
pub const EMOJI_CATALOGUE: &[(&str, &str, &str, bool)] = &[
    ("😀", "grinning face", "smileys", false),
    ("😂", "face with tears of joy", "smileys", false),
    ("🙂", "slightly smiling face", "smileys", false),
    ("😍", "smiling face with heart-eyes", "smileys", false),
    ("🤔", "thinking face", "smileys", false),
    ("😴", "sleepy face", "smileys", false),
    ("👍", "thumbs up", "people", true),
    ("👏", "clapping hands", "people", true),
    ("🙏", "folded hands", "people", true),
    ("👋", "waving hand", "people", true),
    ("🧑", "person", "people", true),
    ("❤️", "red heart", "symbols", false),
    ("🔥", "fire", "objects", false),
    ("⭐", "star", "symbols", false),
    ("✅", "check mark button", "symbols", false),
    ("🎉", "party popper", "objects", false),
    ("🚀", "rocket", "objects", false),
    ("🐛", "bug", "nature", false),
    ("🌧️", "cloud with rain", "nature", false),
    ("☀️", "sun", "nature", false),
    ("🍕", "pizza", "food", false),
    ("☕", "hot beverage", "food", false),
    ("⚽", "soccer ball", "activity", false),
    ("🎵", "musical note", "activity", false),
];
pub const SYMBOL_CATALOGUE: &[(&str, &str)] = &[
    ("©", "copyright"),
    ("®", "registered"),
    ("™", "trade mark"),
    ("°", "degree"),
    ("±", "plus-minus"),
    ("×", "multiplication"),
    ("÷", "division"),
    ("→", "right arrow"),
    ("←", "left arrow"),
    ("↑", "up arrow"),
    ("↓", "down arrow"),
    ("✓", "check mark"),
    ("✗", "ballot x"),
    ("★", "black star"),
    ("♥", "heart suit"),
    ("€", "euro sign"),
    ("£", "pound sign"),
    ("¥", "yen sign"),
];
pub const KAOMOJI_CATALOGUE: &[(&str, &str)] = &[
    ("(◕‿◕)", "happy"),
    ("¯\\_(ツ)_/¯", "shrug"),
    ("(╯°□°)╯", "table flip"),
    ("(¬_¬)", "unamused"),
    ("(^_^)", "smile"),
    ("(>_<)", "ouch"),
    ("(T_T)", "crying"),
    ("(o_o)", "surprised"),
];
/// Local seeded GIF entries (names only; no network fetch).
pub const GIF_CATALOGUE: &[&str] = &["wave", "thumbs-up", "celebrate", "facepalm", "nod", "shrug"];

fn skin_tone_modifier(tone: &str) -> &'static str {
    match tone {
        "light" => "\u{1F3FB}",
        "medium-light" => "\u{1F3FC}",
        "medium" => "\u{1F3FD}",
        "medium-dark" => "\u{1F3FE}",
        "dark" => "\u{1F3FF}",
        _ => "",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanelState {
    pub prefs: Vec<(String, String)>,
    /// Encoded items, one per line in the state file.
    pub items: Vec<String>,
}

impl PanelState {
    pub fn default_for(kind: PanelKind) -> PanelState {
        let items = match kind {
            PanelKind::Widgets => vec![
                "clock:medium:1".into(),
                "calendar:medium:15".into(),
                "system:small:1".into(),
            ],
            PanelKind::Clipboard => Vec::new(),
            PanelKind::Emoji => vec![
                "recent:👍".into(),
                "recent:😀".into(),
                "recent:🎉".into(),
                "fav:⭐".into(),
                "fav:✅".into(),
            ],
            PanelKind::Snip => vec![
                "s1:rectangle:1280:720:0".into(),
                "s2:window:1024:768:1".into(),
            ],
            PanelKind::TaskView => vec!["d1:Desktop 1:3:default".into(), "d2:Work:2:accent".into()],
            PanelKind::QuickEdit => vec![
                "wifi:on".into(),
                "bluetooth:off".into(),
                "night-light:on".into(),
                "focus:off".into(),
                "dnd:off".into(),
                "airplane:off".into(),
            ],
            PanelKind::Share => vec![
                "nearby-device:nearby:unavailable".into(),
                "mail:mail:available".into(),
                "messages:app:available".into(),
                "bluetooth:device:unavailable".into(),
            ],
            PanelKind::Greeter => vec![
                "user1:Primary user:admin:0".into(),
                "user2:Guest user:standard:3".into(),
            ],
            PanelKind::PrintQueue => vec![
                "j1:Quarterly report:printing:12:1:long-edge:colour:Office printer".into(),
                "j2:Boarding pass:queued:2:2:off:mono:Office printer".into(),
                "j3:Photo set:paused:6:1:off:colour:Photo printer".into(),
                "j4:Invoice batch:error:30:1:long-edge:mono:Office printer".into(),
                "j5:Meeting notes:done:4:3:long-edge:mono:Office printer".into(),
            ],
            PanelKind::Flyout => vec![
                "laptop:battery:Laptop battery:82:on".into(),
                "mouse:battery:Wireless mouse:64:on".into(),
                "home-wifi:network:Home Wi-Fi:76:connected".into(),
                "work-vpn:network:Work VPN:0:disconnected".into(),
                "speakers:output:Speakers:50:on".into(),
                "mic:input:Microphone:40:muted".into(),
                "browser:app:Browser:60:on".into(),
                "mail:app:Mail:30:on".into(),
            ],
            PanelKind::DesktopMenu => vec![
                "new-folder:New folder:template:shown".into(),
                "new-text:New text document:template:shown".into(),
                "sort:Sort by:action:shown".into(),
                "group:Group by:action:shown".into(),
                "refresh:Refresh:action:shown".into(),
                "display:Display settings:link:shown".into(),
                "personalize:Personalize:link:shown".into(),
                "terminal:Open terminal here:action:hidden".into(),
            ],
            PanelKind::StartRecs => vec![
                "r1:app:Files:recent:0:14".into(),
                "r2:app:Terminal:frequent:1:42".into(),
                "r3:file:Quarterly budget.xlsx:recent:0:3".into(),
                "r4:file:Trip notes.md:frequent:2:9".into(),
                "r5:website:Example docs:heuristic:5:2".into(),
                "r6:folder:Documents:pinned:0:0".into(),
                "r7:folder:Downloads:pinned:0:0".into(),
                "r8:app:Calendar:heuristic:3:6".into(),
            ],
            PanelKind::TrayOverflow => vec![
                "network:tray:Network:always:false:0".into(),
                "volume:tray:Volume:always:false:0".into(),
                "battery:tray:Battery:always:false:0".into(),
                "bluetooth:tray:Bluetooth:overflow:false:0".into(),
                "location:tray:Location:overflow:true:0".into(),
                "microphone:tray:Microphone:overflow:true:0".into(),
                "sync:tray:Sync:hidden:false:2".into(),
                "jump-files:jump:Files jump list:recent:false:6".into(),
                "jump-browser:jump:Browser jump list:pinned:false:4".into(),
            ],
            PanelKind::NotifGroups => vec![
                "mail:Mail:high:5:collapsed:false:2".into(),
                "calendar:Calendar:normal:2:expanded:false:1".into(),
                "chat:Chat:normal:9:collapsed:false:3".into(),
                "system:System:critical:1:expanded:true:0".into(),
                "updates:Updates:low:3:collapsed:false:1".into(),
            ],
            PanelKind::SearchProviders => vec![
                "apps:apps:Apps:true:8".into(),
                "files:files:Files:true:8".into(),
                "settings:settings:Settings:true:5".into(),
                "calendar:calendar:Calendar:true:4".into(),
                "mail:mail:Mail:true:4".into(),
                "contacts:contacts:Contacts:true:4".into(),
                "web:web:Web:false:5".into(),
            ],
            PanelKind::SessionPower => vec![
                "lock:Lock:action:shown:no:false".into(),
                "switch-user:Switch user:action:shown:no:false".into(),
                "sign-out:Sign out:action:shown:yes:false".into(),
                "sleep:Sleep:action:shown:no:false".into(),
                "restart:Restart:action:shown:yes:false".into(),
                "shutdown:Shut down:action:shown:yes:false".into(),
                "restore-files:Files:restore:shown:no:false".into(),
                "restore-bank:Banking app:restore:hidden:yes:true".into(),
                "user-primary:Primary user:user:shown:no:true".into(),
                "user-guest:Guest user:user:shown:no:false".into(),
            ],
            PanelKind::WindowRules => vec![
                "rule1:Files:d1:false:100:default:true".into(),
                "rule2:Terminal:d2:true:95:activate:true".into(),
                "rule3:Files:d2:false:90:prevent:true".into(),
                "rule4:Browser:d1:false:100:default:true".into(),
                "rule5:Notes:d3:false:85:prevent:false".into(),
            ],
            PanelKind::InputMethod => vec![
                "us:English (US):keyboard:true:false".into(),
                "us-intl:English (Intl):keyboard:true:true".into(),
                "jp:Japanese:ime:false:false".into(),
                "zh:Chinese Pinyin:ime:false:false".into(),
                "hand:Handwriting:handwriting:false:false".into(),
                "emoji:Emoji:emoji:true:false".into(),
            ],
            PanelKind::LayoutBackup => vec![
                "snap1:Weekly layout:full:42:3:true".into(),
                "snap2:Start pins:start:12:9:false".into(),
                "snap3:Work desktops:desktops:4:1:true".into(),
            ],
            PanelKind::Kiosk => vec![
                "browser:Browser:true:primary".into(),
                "files:Files:false:secondary".into(),
                "settings:Settings:false:secondary".into(),
                "terminal:Terminal:false:secondary".into(),
            ],
            PanelKind::Diagnostics => vec![
                "start:Start:ok:128:98".into(),
                "taskbar:Taskbar:ok:96:97".into(),
                "notifications:Notifications:degraded:54:82".into(),
                "search:Search:ok:77:95".into(),
                "widgets:Widgets:corrupt:31:64".into(),
                "session:Session:ok:22:99".into(),
            ],
            PanelKind::A11yShortcuts => vec![
                "magnifier:Magnifier:super-plus:true:accessibility".into(),
                "narrator:Narrator:super-enter:true:accessibility".into(),
                "contrast:High contrast:alt-shift-print:true:accessibility".into(),
                "sticky:Sticky keys:shift-x5:false:accessibility".into(),
                "osk:On-screen keyboard:super-ctrl-o:true:accessibility".into(),
                "input-contrast:Input contrast:alt-shift-print:true:input".into(),
            ],
            PanelKind::Extensions => vec![
                "ext-clock:Clock widget pack:1.2.0:disabled:signed:panel".into(),
                "ext-weather:Weather tiles:0.9.1:disabled:unsigned:panel+network".into(),
                "ext-notes:Notes actions:2.0.0:disabled:signed:actions".into(),
                "ext-legacy:Legacy tray bridge:0.3.0:quarantined:revoked:tray".into(),
            ],
            PanelKind::HostLegs => vec![
                "compositor:Compositor:unknown:degrade:env".into(),
                "session:Session and power:unknown:ask:dbus".into(),
                "cups:Print (CUPS):degraded:degrade:command".into(),
                "indexer:Search indexer:unknown:degrade:dbus".into(),
                "ime:Input method:unknown:degrade:dbus".into(),
                "kiosk:Kiosk enforcement:unknown:block:session".into(),
                "accessibility:Accessibility:unknown:degrade:dbus".into(),
                "layout:Layout apply:unknown:degrade:file".into(),
                "diagnostics:Diagnostics probes:unknown:degrade:command".into(),
            ],
            PanelKind::StateRepair => vec![
                "session_power_depth:Session power state:1:ok:none".into(),
                "widgets_board:Widgets board state:1:ok:none".into(),
                "clipboard_panel:Clipboard panel state:1:corrupt:quarantine".into(),
                "search_provider_depth:Search providers state:2:migration-available:migrate".into(),
                "shell_diagnostics_depth:Diagnostics state:1:unknown:scan".into(),
                "kiosk_assigned_access:Kiosk state:1:ok:none".into(),
            ],
            PanelKind::Consistency => vec![
                "sessionpower:Session power:5:ok:none".into(),
                "extensions:Extension host:5:ok:none".into(),
                "legacy-widgets:Legacy widgets:3:warning:missing-seam".into(),
                "orphan-cache:Orphan state file:1:warning:orphan-state".into(),
                "dup-verb:Duplicate verb check:4:error:duplicate-verb".into(),
                "i18n-ar:Arabic chrome parity:4:info:i18n-parity".into(),
                "gallery:Gallery coverage:5:ok:none".into(),
            ],
            PanelKind::PerfBudget => vec![
                "start:Start menu:64:4:320:within".into(),
                "taskbar:Taskbar:48:3:210:within".into(),
                "widgets:Widgets board:180:12:640:over".into(),
                "search:Search overlay:96:8:410:within".into(),
                "notifications:Notifications:32:2:150:within".into(),
                "session:Session services:40:2:260:within".into(),
            ],
            PanelKind::GuestSession => vec![
                "primary:Primary user:admin:isolated:active".into(),
                "guest:Guest:guest:isolated:disabled".into(),
                "family:Family member:standard:isolated:available".into(),
                "shared:Shared kiosk user:shared:shared:disabled".into(),
            ],
            PanelKind::Oobe => vec![
                "language:Language:current:no".into(),
                "keyboard:Keyboard:pending:yes".into(),
                "network:Network:pending:yes".into(),
                "account:Account:pending:yes".into(),
                "privacy:Privacy:pending:no".into(),
                "apps:Apps:pending:yes".into(),
                "finish:Finish:pending:no".into(),
            ],
        };
        PanelState {
            prefs: prefs(kind)
                .iter()
                .map(|p| (p.key.to_string(), p.default.to_string()))
                .collect(),
            items,
        }
    }
    pub fn pref(&self, key: &str) -> &str {
        self.prefs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }
    fn set_pref(&mut self, key: &str, value: String) {
        if let Some(slot) = self.prefs.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        }
    }
    /// Canonical state text (applet-backend round-trip).
    pub fn to_text_for(&self, kind: PanelKind) -> String {
        self.to_text(kind)
    }
    /// Strict checked parse (applet-backend canonicalizer).
    pub fn parse_checked(kind: PanelKind, text: &str) -> Result<PanelState, String> {
        parse_state(kind, text)
    }
    fn to_text(&self, kind: PanelKind) -> String {
        let mut s = format!("panel={}\n", kind.name());
        for spec in prefs(kind) {
            s.push_str(&format!("{}={}\n", spec.key, self.pref(spec.key)));
        }
        for item in &self.items {
            s.push_str(&format!("{}={}\n", kind.item_key(), item));
        }
        s
    }
}

fn validate_pref(kind: PanelKind, key: &str, value: &str) -> Result<String, String> {
    let name = kind.name();
    if key == "location_mode" && value == "precise" {
        return Err(format!(
            "{name} location_mode refused: precise location is never stored; use none or a coarse city label"
        ));
    }
    if key == "auto_accept" && value == "true" {
        return Err(format!(
            "{name} auto_accept refused: nearby transfers always need the PIN/QR accept flow"
        ));
    }
    if key == "never_block_existing" && value == "false" {
        return Err(format!(
            "{name} never_block_existing refused: first-run setup never blocks existing users"
        ));
    }
    if (key == "desktop_folder" || key == "save_folder") && value.split('/').any(|p| p == "..") {
        return Err(format!(
            "{name} {key} refused: parent-directory components are not stored"
        ));
    }
    if matches!(key, "typed_content_logging" | "keylogging") && value == "true" {
        return Err(format!(
            "{name} {key} refused: typed content is never logged and no keylogging exists"
        ));
    }
    if matches!(
        key,
        "include_secrets" | "include_contents" | "include_paths"
    ) && value == "true"
    {
        return Err(format!(
            "{name} {key} refused: secrets, contents and paths are always excluded"
        ));
    }
    if key == "query_logging" && value == "true" {
        return Err(format!(
            "{name} query_logging refused: search queries are never logged"
        ));
    }
    if key == "telemetry" && value == "true" {
        return Err(format!(
            "{name} telemetry refused: the widgets board never collects telemetry"
        ));
    }
    if matches!(
        key,
        "network_default" | "filesystem_default" | "credential_access"
    ) && value != "deny"
    {
        return Err(format!(
            "{name} {key} refused: extension sandbox defaults are deny-by-default; network, filesystem and credential access are never granted by default"
        ));
    }
    if key == "auto_fix" && value == "true" {
        return Err(format!(
            "{name} auto_fix refused: the consistency audit is report-only and never auto-fixes"
        ));
    }
    let Some(spec) = prefs(kind).iter().find(|p| p.key == key) else {
        return Err(format!("{name} key {key:?} refused: unknown preference"));
    };
    match spec.kind {
        PrefKind::Bool => match value {
            "true" | "false" => Ok(value.to_string()),
            _ => Err(format!(
                "{name} {key} refused: expected true or false, got {value:?}"
            )),
        },
        PrefKind::Num(lo, hi) => {
            let n: i64 = value
                .parse()
                .map_err(|_| format!("{name} {key} refused: {value:?} is not a whole number"))?;
            if n < lo || n > hi {
                return Err(format!(
                    "{name} {key}={n} is out of bounds ({lo}..={hi}); refusing, not clamping"
                ));
            }
            Ok(n.to_string())
        }
        PrefKind::Choice(choices) => {
            if choices.contains(&value) {
                Ok(value.to_string())
            } else {
                Err(format!(
                    "{name} {key} refused: {value:?} is not one of {}",
                    choices.join("|")
                ))
            }
        }
        PrefKind::Text(max) => {
            if value.chars().count() > max || value.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "{name} {key} refused: text must be at most {max} characters with no control characters"
                ));
            }
            if key == "save_folder" && value.split('/').any(|p| p == "..") {
                return Err(format!(
                    "{name} save_folder refused: parent-directory components are not stored"
                ));
            }
            Ok(value.to_string())
        }
    }
}

fn escape_preview(text: &str) -> String {
    text.replace('%', "%25")
        .replace(':', "%3A")
        .replace(['\n', '\r', '\t'], " ")
}
fn unescape_preview(text: &str) -> String {
    text.replace("%3A", ":").replace("%25", "%")
}

/// Sensitive-content heuristic for clipboard previews: reuses
/// the shell's secret-shape check and adds card/OTP shapes.
/// Masked entries never persist their preview.
pub fn clipboard_sensitive(text: &str) -> bool {
    if crate::looks_sensitive_clipboard(text) {
        return true;
    }
    let t = text.trim();
    let digits: String = t.chars().filter(|c| c.is_ascii_digit()).collect();
    let only_card_chars = t
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-');
    if only_card_chars && (13..=19).contains(&digits.len()) {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    (lower.contains("password") || lower.contains("one-time code") || lower.contains("otp"))
        && t.chars().any(|c| c.is_ascii_digit())
}

fn validate_item(kind: PanelKind, item: &str) -> Result<String, String> {
    let name = kind.name();
    if item.is_empty() || item.chars().count() > 512 || item.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{name} item refused: empty, oversized or control characters"
        ));
    }
    match kind {
        PanelKind::Widgets => {
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 3 || !WIDGET_CATALOGUE.iter().any(|(id, ..)| *id == parts[0]) {
                return Err(format!(
                    "{name} widget refused: {item:?} is not a catalogue widget"
                ));
            }
            if !matches!(parts[1], "small" | "medium" | "large") {
                return Err(format!("{name} widget size refused: {:?}", parts[1]));
            }
            let refresh: i64 = parts[2]
                .parse()
                .map_err(|_| format!("{name} widget refresh refused: {:?}", parts[2]))?;
            if !(0..=1440).contains(&refresh) {
                return Err(format!(
                    "{name} widget refresh={refresh} is out of bounds (0..=1440); refusing, not clamping"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::Clipboard => {
            // id:kind:bytes:pinned:sensitive:age_days:preview
            let parts: Vec<&str> = item.splitn(7, ':').collect();
            if parts.len() != 7
                || parts[0].is_empty()
                || !matches!(parts[1], "text" | "image" | "file")
                || parts[2].parse::<u64>().is_err()
                || !matches!(parts[3], "true" | "false")
                || !matches!(parts[4], "true" | "false")
                || parts[5].parse::<u32>().is_err()
            {
                return Err(format!("{name} entry refused: malformed entry record"));
            }
            if parts[4] == "true" && parts[6] != "<masked>" {
                return Err(format!(
                    "{name} entry refused: a sensitive entry must not persist its preview"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::Emoji => {
            let Some((tag, glyph)) = item.split_once(':') else {
                return Err(format!(
                    "{name} item refused: expected recent:<glyph> or fav:<glyph>"
                ));
            };
            if !matches!(tag, "recent" | "fav") || glyph.is_empty() || glyph.chars().count() > 8 {
                return Err(format!(
                    "{name} item refused: malformed recent/favourite record"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::Snip => {
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 5
                || parts[0].is_empty()
                || !matches!(parts[1], "rectangle" | "window" | "fullscreen" | "freeform")
                || parts[2]
                    .parse::<u32>()
                    .map(|w| w == 0 || w > 16384)
                    .unwrap_or(true)
                || parts[3]
                    .parse::<u32>()
                    .map(|h| h == 0 || h > 16384)
                    .unwrap_or(true)
                || parts[4].parse::<u32>().is_err()
            {
                return Err(format!(
                    "{name} capture refused: malformed capture metadata record"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::TaskView => {
            // id:name:windows:wallpaper
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 4
                || parts[0].is_empty()
                || parts[1].is_empty()
                || parts[1].chars().count() > 32
                || parts[2].parse::<u32>().map(|w| w > 64).unwrap_or(true)
                || !matches!(
                    parts[3],
                    "default" | "accent" | "dark" | "light" | "personalization"
                )
            {
                return Err(format!("{name} desktop refused: malformed desktop record"));
            }
            Ok(item.to_string())
        }
        PanelKind::QuickEdit => {
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 2
                || !TILE_CATALOGUE.iter().any(|(id, ..)| *id == parts[0])
                || !matches!(parts[1], "on" | "off" | "unavailable")
            {
                return Err(format!(
                    "{name} tile refused: not a catalogue tile with on|off|unavailable state"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::Share => {
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 3
                || parts[0].is_empty()
                || parts[0].chars().count() > 40
                || !parts[0]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
                || !matches!(parts[1], "app" | "device" | "mail" | "nearby")
                || !matches!(parts[2], "available" | "unavailable" | "off")
            {
                return Err(format!(
                    "{name} target refused: malformed share-target record"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::Greeter => {
            // id:label:role:last-signin-days (presence only, no credential)
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 4
                || parts[0].is_empty()
                || parts[1].is_empty()
                || parts[1].chars().count() > 40
                || !matches!(parts[2], "admin" | "standard" | "guest")
                || parts[3].parse::<u32>().map(|d| d > 3650).unwrap_or(true)
            {
                return Err(format!("{name} user refused: malformed user record (labels and roles only, never credentials)"));
            }
            Ok(item.to_string())
        }

        PanelKind::PrintQueue => {
            // id:title:status:pages:copies:duplex:colour:printer
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 8
                || parts[0].is_empty()
                || parts[1].is_empty()
                || parts[1].chars().count() > 64
                || !matches!(
                    parts[2],
                    "queued" | "printing" | "paused" | "error" | "done"
                )
                || parts[3]
                    .parse::<u32>()
                    .map(|n| n == 0 || n > 10000)
                    .unwrap_or(true)
                || parts[4]
                    .parse::<u32>()
                    .map(|n| n == 0 || n > 99)
                    .unwrap_or(true)
                || !matches!(parts[5], "off" | "long-edge" | "short-edge")
                || !matches!(parts[6], "colour" | "mono")
                || parts[7].is_empty()
                || parts[7].chars().count() > 40
            {
                return Err(format!("{name} job refused: malformed print-job record (title, status, pages, copies, duplex, colour, printer)"));
            }
            Ok(item.to_string())
        }
        PanelKind::Flyout => {
            // id:kind:label:level:state
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 5
                || parts[0].is_empty()
                || !matches!(parts[1], "battery" | "network" | "output" | "input" | "app")
                || parts[2].is_empty()
                || parts[2].chars().count() > 40
                || parts[3].parse::<u32>().map(|n| n > 100).unwrap_or(true)
                || !matches!(
                    parts[4],
                    "on" | "off" | "connected" | "disconnected" | "muted" | "unavailable"
                )
            {
                return Err(format!(
                    "{name} device refused: malformed flyout device record"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::DesktopMenu => {
            // id:label:kind:state
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 4
                || parts[0].is_empty()
                || parts[1].is_empty()
                || parts[1].chars().count() > 48
                || !matches!(parts[2], "action" | "template" | "link")
                || !matches!(parts[3], "shown" | "hidden")
            {
                return Err(format!(
                    "{name} entry refused: malformed context-menu entry record"
                ));
            }
            Ok(item.to_string())
        }

        PanelKind::StartRecs => {
            // id:kind:label:reason:age_days:uses (no paths/URLs stored)
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 6
                || parts[0].is_empty()
                || !matches!(parts[1], "app" | "file" | "website" | "folder")
                || parts[2].is_empty()
                || parts[2].chars().count() > 64
                || parts[2].contains('/')
                || parts[2].contains('\\')
                || !matches!(parts[3], "recent" | "frequent" | "pinned" | "heuristic")
                || parts[4].parse::<u32>().map(|d| d > 3650).unwrap_or(true)
                || parts[5].parse::<u32>().map(|n| n > 100000).unwrap_or(true)
            {
                return Err(format!("{name} recommendation refused: malformed recommendation record (labels only, never paths or URLs)"));
            }
            Ok(item.to_string())
        }
        PanelKind::TrayOverflow => {
            // id:kind:label:visibility:sensitive:badge (no jump paths)
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 6
                || parts[0].is_empty()
                || !matches!(parts[1], "tray" | "jump")
                || parts[2].is_empty()
                || parts[2].chars().count() > 48
                || parts[2].contains('/')
                || parts[2].contains('\\')
                || !matches!(
                    parts[3],
                    "always" | "overflow" | "hidden" | "recent" | "pinned"
                )
                || (parts[1] == "tray" && !matches!(parts[3], "always" | "overflow" | "hidden"))
                || (parts[1] == "jump" && !matches!(parts[3], "recent" | "pinned"))
                || !matches!(parts[4], "true" | "false")
                || parts[5].parse::<u32>().map(|n| n > 999).unwrap_or(true)
            {
                return Err(format!("{name} icon refused: malformed tray/jump-list record (counts only, never jump-list paths)"));
            }
            Ok(item.to_string())
        }
        PanelKind::NotifGroups => {
            // id:app:priority:count:state:breakthrough:banner_actions (no contents)
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 7
                || parts[0].is_empty()
                || parts[1].is_empty()
                || parts[1].chars().count() > 48
                || !matches!(parts[2], "critical" | "high" | "normal" | "low")
                || parts[3].parse::<u32>().map(|n| n > 9999).unwrap_or(true)
                || !matches!(parts[4], "collapsed" | "expanded")
                || !matches!(parts[5], "true" | "false")
                || parts[6].parse::<u32>().map(|n| n > 8).unwrap_or(true)
            {
                return Err(format!("{name} group refused: malformed notification-group record (counts only, contents are never stored)"));
            }
            Ok(item.to_string())
        }
        PanelKind::SearchProviders => {
            // id:kind:label:enabled:cap
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 5
                || parts[0].is_empty()
                || !matches!(
                    parts[1],
                    "apps" | "files" | "settings" | "web" | "calendar" | "mail" | "contacts"
                )
                || parts[2].is_empty()
                || parts[2].chars().count() > 48
                || !matches!(parts[3], "true" | "false")
                || parts[4]
                    .parse::<u32>()
                    .map(|n| n == 0 || n > 50)
                    .unwrap_or(true)
            {
                return Err(format!("{name} provider refused: malformed search-provider record (queries are never stored)"));
            }
            Ok(item.to_string())
        }

        PanelKind::SessionPower => {
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 6
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[1].contains('/')
                || !matches!(p[2], "action" | "restore" | "user")
                || !matches!(p[3], "shown" | "hidden")
                || !matches!(p[4], "yes" | "no")
                || !matches!(p[5], "true" | "false")
            {
                return Err(format!("{name} entry refused: malformed session/power record (labels only, never credentials)"));
            }
            Ok(item.to_string())
        }
        PanelKind::WindowRules => {
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 7
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[1].contains('/')
                || p[2].is_empty()
                || p[2].chars().count() > 16
                || !p[2].chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || !matches!(p[3], "true" | "false")
                || p[4]
                    .parse::<u32>()
                    .map(|n| !(30..=100).contains(&n))
                    .unwrap_or(true)
                || !matches!(p[5], "default" | "activate" | "prevent")
                || !matches!(p[6], "true" | "false")
            {
                return Err(format!("{name} rule refused: malformed window-rule record (opacity 30..=100, refusing not clamping; titles never stored)"));
            }
            Ok(item.to_string())
        }
        PanelKind::InputMethod => {
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 5
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || !matches!(p[2], "keyboard" | "ime" | "handwriting" | "emoji")
                || !matches!(p[3], "true" | "false")
                || !matches!(p[4], "true" | "false")
            {
                return Err(format!("{name} method refused: malformed input-method record (typed content is never stored)"));
            }
            Ok(item.to_string())
        }
        PanelKind::LayoutBackup => {
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 6
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[1].contains('/')
                || !matches!(
                    p[2],
                    "full" | "start" | "taskbar" | "widgets" | "desktops" | "panels"
                )
                || p[3].parse::<u32>().map(|n| n > 10000).unwrap_or(true)
                || p[4].parse::<u32>().map(|n| n > 3650).unwrap_or(true)
                || !matches!(p[5], "true" | "false")
            {
                return Err(format!("{name} snapshot refused: malformed layout-snapshot record (counts only, secrets/contents excluded)"));
            }
            Ok(item.to_string())
        }
        PanelKind::Kiosk => {
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 4
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[1].contains('/')
                || !matches!(p[2], "true" | "false")
                || !matches!(p[3], "primary" | "secondary")
            {
                return Err(format!(
                    "{name} app refused: malformed assigned-access app record"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::Diagnostics => {
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 5
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || !matches!(p[2], "ok" | "degraded" | "corrupt" | "unknown")
                || p[3].parse::<u32>().map(|n| n > 100000).unwrap_or(true)
                || p[4].parse::<u32>().map(|n| n > 100).unwrap_or(true)
            {
                return Err(format!("{name} component refused: malformed diagnostics component record (counts and estimates only)"));
            }
            Ok(item.to_string())
        }
        PanelKind::A11yShortcuts => {
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 5
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[2].is_empty()
                || p[2].chars().count() > 32
                || !p[2]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+'))
                || !matches!(p[3], "true" | "false")
                || !matches!(p[4], "accessibility" | "input")
            {
                return Err(format!(
                    "{name} shortcut refused: malformed accessibility-shortcut record"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::Extensions => {
            // id:label:version:state:trust:declared-caps (manifest only)
            let p: Vec<&str> = item.split(':').collect();
            let version_ok = p.len() == 6
                && p[2].split('.').count() == 3
                && p[2]
                    .split('.')
                    .all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            let caps_ok = p.len() == 6
                && !p[5].is_empty()
                && p[5].split('+').all(|c| EXTENSION_CAPABILITIES.contains(&c))
                && (p[5] == "none" || !p[5].split('+').any(|c| c == "none"));
            if p.len() != 6
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[1].contains('/')
                || !version_ok
                || !matches!(p[3], "disabled" | "enabled" | "quarantined")
                || !matches!(p[4], "signed" | "unsigned" | "revoked" | "unknown")
                || !caps_ok
                || (p[3] == "enabled" && matches!(p[4], "revoked" | "unknown"))
                || (p[3] == "enabled"
                    && p[5]
                        .split('+')
                        .any(|c| matches!(c, "network" | "filesystem")))
            {
                return Err(format!("{name} extension refused: malformed manifest record (id, label, x.y.z version, state, trust, declared capabilities; credential access is never declarable, revoked/unknown or network/filesystem-declaring extensions cannot be enabled)"));
            }
            Ok(item.to_string())
        }
        PanelKind::HostLegs => {
            // id:label:health:fallback:probe-kind
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 5
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || !matches!(p[2], "ok" | "degraded" | "down" | "unknown")
                || !matches!(p[3], "degrade" | "block" | "ask")
                || !matches!(p[4], "dbus" | "command" | "env" | "file" | "session")
            {
                return Err(format!(
                    "{name} leg refused: malformed host-leg record (health is modelled, probes are plan data)"
                ));
            }
            Ok(item.to_string())
        }
        PanelKind::StateRepair => {
            // id:label:schema:status:planned-action (paths never stored)
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 5
                || p[0].is_empty()
                || p[0].contains('/')
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[1].contains('/')
                || p[2]
                    .parse::<u32>()
                    .map(|n| n == 0 || n > 99)
                    .unwrap_or(true)
                || !matches!(
                    p[3],
                    "ok" | "corrupt" | "unknown" | "migration-available" | "orphan"
                )
                || !matches!(
                    p[4],
                    "none" | "scan" | "quarantine" | "migrate" | "reset" | "backup"
                )
            {
                return Err(format!("{name} statefile refused: malformed state-file record (schema 1..=99 refusing not clamping; paths and contents are never stored)"));
            }
            Ok(item.to_string())
        }
        PanelKind::Consistency => {
            // id:label:seams-present(0..=5):severity:finding-kind
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 5
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[2].parse::<u32>().map(|n| n > 5).unwrap_or(true)
                || !matches!(p[3], "ok" | "info" | "warning" | "error")
                || !matches!(
                    p[4],
                    "none"
                        | "missing-seam"
                        | "orphan-state"
                        | "duplicate-verb"
                        | "i18n-parity"
                        | "gallery-gap"
                )
                || (p[3] == "ok") != (p[4] == "none")
            {
                return Err(format!("{name} surface refused: malformed consistency record (seams 0..=5 refusing not clamping; findings are report-only)"));
            }
            Ok(item.to_string())
        }
        PanelKind::PerfBudget => {
            // id:label:memory-mb-est:cpu-pct-est:startup-ms-est:status
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 6
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[2].parse::<u32>().map(|n| n > 4096).unwrap_or(true)
                || p[3].parse::<u32>().map(|n| n > 100).unwrap_or(true)
                || p[4].parse::<u32>().map(|n| n > 10000).unwrap_or(true)
                || !matches!(p[5], "within" | "over" | "unknown")
            {
                return Err(format!("{name} budget refused: malformed budget record (labelled estimates only, bounds refuse not clamp)"));
            }
            Ok(item.to_string())
        }
        PanelKind::GuestSession => {
            // id:label:kind:isolation:state (labels only, no credentials)
            let p: Vec<&str> = item.split(':').collect();
            if p.len() != 5
                || p[0].is_empty()
                || p[1].is_empty()
                || p[1].chars().count() > 48
                || p[1].contains('/')
                || !matches!(p[2], "admin" | "standard" | "guest" | "shared")
                || !matches!(p[3], "isolated" | "shared")
                || !matches!(p[4], "active" | "available" | "disabled")
                || (p[2] == "guest" && p[3] != "isolated")
            {
                return Err(format!("{name} account refused: malformed account record (labels only, never credentials; guest state is always isolated)"));
            }
            Ok(item.to_string())
        }
        PanelKind::Oobe => {
            // id:label:state:skippable
            let parts: Vec<&str> = item.split(':').collect();
            if parts.len() != 4
                || parts[0].is_empty()
                || parts[1].is_empty()
                || parts[1].chars().count() > 40
                || !matches!(parts[2], "pending" | "current" | "done" | "skipped")
                || !matches!(parts[3], "yes" | "no")
                || (parts[0] == "privacy" && (parts[3] != "no" || parts[2] == "skipped"))
            {
                return Err(format!("{name} step refused: malformed first-run step record (the privacy step is never skippable)"));
            }
            Ok(item.to_string())
        }
    }
}

fn parse_state(kind: PanelKind, text: &str) -> Result<PanelState, String> {
    let name = kind.name();
    let mut state = PanelState::default_for(kind);
    state.items.clear();
    let mut seen_prefs: Vec<&str> = Vec::new();
    let mut seen_header = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("{name} state refused: malformed line {line:?}"));
        };
        let (key, value) = (key.trim(), value.trim());
        if key == "panel" {
            if seen_header || value != name {
                return Err(format!(
                    "{name} state refused: wrong or duplicate panel header"
                ));
            }
            seen_header = true;
        } else if key == kind.item_key() {
            state.items.push(validate_item(kind, value)?);
            if state.items.len() > 512 {
                return Err(format!("{name} state refused: more than 512 items"));
            }
        } else {
            if seen_prefs.contains(&key) {
                return Err(format!("{name} state refused: duplicate key {key}"));
            }
            seen_prefs.push(key);
            let canonical = validate_pref(kind, key, value)?;
            state.set_pref(key, canonical);
        }
    }
    if !seen_header {
        return Err(format!("{name} state refused: missing panel header"));
    }
    if kind == PanelKind::Extensions
        && state.pref("require_signature") == "true"
        && state.items.iter().any(|i| {
            i.split(':').nth(3) == Some("enabled") && i.split(':').nth(4) != Some("signed")
        })
    {
        return Err(format!(
            "{name} state refused: an enabled extension is not signed while require_signature is on"
        ));
    }
    // Duplicate board widgets / entry ids are corrupt state.
    let mut ids: Vec<&str> = Vec::new();
    for item in &state.items {
        let id = item.split(':').next().unwrap_or("");
        let scoped = if kind == PanelKind::Emoji {
            item.as_str()
        } else {
            id
        };
        if ids.contains(&scoped) {
            return Err(format!("{name} state refused: duplicate item {scoped}"));
        }
        ids.push(scoped);
    }
    Ok(state)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanelAction {
    /// Preference key, or `size:<widget>`, `refresh:<widget>`,
    /// `pin:<entry-id>`, `fav:<glyph>`.
    Set {
        key: String,
        value: String,
    },
    /// Widgets: widget id. Clipboard:
    /// `text|image|file:<bytes>:<age-days>:<normal|password-manager>:<preview>`.
    /// Emoji: glyph (records a recent). Snip:
    /// `mode:<width>x<height>:<age-days>` capture metadata.
    Add {
        value: String,
    },
    /// Widget id / entry id / recent glyph / capture id.
    Remove {
        value: String,
    },
    Move {
        value: String,
        delta: i64,
    },
    /// Clipboard clear-all requires the `confirm-clear` token.
    Clear {
        value: String,
    },
    Reset,
}

pub struct PanelSurface {
    pub kind: PanelKind,
    roots: Option<BackendRoots>,
    pub state: PanelState,
    pub load_error: Option<String>,
}

impl PanelSurface {
    pub fn load(kind: PanelKind) -> PanelSurface {
        PanelSurface::with_roots(kind, default_roots())
    }
    pub fn with_roots(kind: PanelKind, roots: BackendRoots) -> PanelSurface {
        let mut state = PanelState::default_for(kind);
        let mut load_error = None;
        match read_bounded_regular(&state_file(&roots, kind.module())) {
            Ok(Some(text)) => match parse_state(kind, &text) {
                Ok(parsed) => state = parsed,
                Err(e) => load_error = Some(e),
            },
            Ok(None) => {}
            Err(e) => load_error = Some(e),
        }
        PanelSurface {
            kind,
            roots: Some(roots),
            state,
            load_error,
        }
    }
    pub fn in_memory(kind: PanelKind) -> PanelSurface {
        PanelSurface {
            kind,
            roots: None,
            state: PanelState::default_for(kind),
            load_error: None,
        }
    }
    pub fn reload(&mut self) {
        if let Some(roots) = self.roots.clone() {
            *self = PanelSurface::with_roots(self.kind, roots);
        }
    }
    pub fn attached(&self) -> bool {
        self.roots.is_some()
    }

    /// Full rows for the shell card / CLI. Clipboard previews
    /// are masked for sensitive entries.
    pub fn state_rows(&self) -> Vec<String> {
        self.rows(false)
    }
    /// Agent rows: counts/metadata only. Clipboard previews,
    /// the widget city and the screenshot folder never appear.
    pub fn agent_rows(&self) -> Vec<String> {
        self.rows(true)
    }

    fn rows(&self, redacted: bool) -> Vec<String> {
        let kind = self.kind;
        let s = &self.state;
        let mut out = vec![format!("attached:{}", self.attached())];
        for spec in prefs(kind) {
            let value = s.pref(spec.key);
            let shown = if redacted
                && matches!(
                    spec.key,
                    "city" | "save_folder" | "desktop_folder" | "default_printer"
                ) {
                if value.is_empty() {
                    "<unset>".to_string()
                } else {
                    "<redacted>".to_string()
                }
            } else {
                value.to_string()
            };
            out.push(format!("{}:{}", spec.key, shown));
        }
        match kind {
            PanelKind::Widgets => {
                out.push(format!("widgets:{}", s.items.len()));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let source = WIDGET_CATALOGUE
                        .iter()
                        .find(|(id, ..)| *id == p[0])
                        .map(|(_, _, src, _)| *src)
                        .unwrap_or("");
                    out.push(format!(
                        "widget:{}:{}:refresh {} min:{}",
                        p[0], p[1], p[2], source
                    ));
                }
                for (id, label, source, refresh) in WIDGET_CATALOGUE {
                    out.push(format!(
                        "catalogue:{id}:{label}:{source}:default refresh {refresh} min"
                    ));
                }
                out.push("privacy:no precise location stored, no telemetry; weather/news/traffic are seeded local data".into());
            }
            PanelKind::Clipboard => {
                let pinned = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("true"))
                    .count();
                let sensitive = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(4) == Some("true"))
                    .count();
                out.push(format!("entries:{}", s.items.len()));
                out.push(format!("pinned:{pinned}"));
                out.push(format!("sensitive_masked:{sensitive}"));
                for item in &s.items {
                    let p: Vec<&str> = item.splitn(7, ':').collect();
                    let preview = if redacted || p[4] == "true" {
                        "<masked>".to_string()
                    } else {
                        unescape_preview(p[6]).chars().take(48).collect()
                    };
                    out.push(format!(
                        "entry:{}:{}:{} bytes:pinned {}:sensitive {}:{} days old:{}",
                        p[0], p[1], p[2], p[3], p[4], p[5], preview
                    ));
                }
                out.push(
                    "sync_link:history/sync toggles mirror Advanced & system clipboard prefs"
                        .into(),
                );
                out.push("privacy:password-manager entries are never stored; sensitive previews are masked and not persisted".into());
            }
            PanelKind::Emoji => {
                let recents: Vec<&str> = s
                    .items
                    .iter()
                    .filter_map(|i| i.strip_prefix("recent:"))
                    .collect();
                let favs: Vec<&str> = s
                    .items
                    .iter()
                    .filter_map(|i| i.strip_prefix("fav:"))
                    .collect();
                out.push(format!("recents:{}", recents.len()));
                // Names, not glyphs: the shell UI font has no
                // colour-emoji coverage and tofu boxes in the
                // card would read as broken icons.
                let name_of = |g: &str| {
                    EMOJI_CATALOGUE
                        .iter()
                        .find(|(glyph, ..)| *glyph == g)
                        .map(|(_, name, ..)| *name)
                        .unwrap_or("custom glyph")
                };
                out.push(format!(
                    "recent_names:{}",
                    recents
                        .iter()
                        .map(|g| name_of(g))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                out.push(format!("favourites:{}", favs.len()));
                out.push(format!(
                    "favourite_names:{}",
                    favs.iter()
                        .map(|g| name_of(g))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                out.push(format!("catalogue_emoji:{}", EMOJI_CATALOGUE.len()));
                out.push(format!("catalogue_symbols:{}", SYMBOL_CATALOGUE.len()));
                out.push(format!("catalogue_kaomoji:{}", KAOMOJI_CATALOGUE.len()));
                out.push(format!(
                    "catalogue_gifs:{} local seeded, no network fetch",
                    GIF_CATALOGUE.len()
                ));
            }
            PanelKind::Snip => {
                out.push(format!("capture_count:{}", s.items.len()));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    out.push(format!(
                        "capture:{}:{}:{}x{}:{} days old (metadata only, no pixels stored)",
                        p[0], p[1], p[2], p[3], p[4]
                    ));
                }
                out.push("annotation_tools:pen, highlighter, eraser, crop".into());
            }
            PanelKind::TaskView => {
                let windows: u32 = s
                    .items
                    .iter()
                    .filter_map(|i| i.split(':').nth(2)?.parse::<u32>().ok())
                    .sum();
                out.push(format!("desktops:{}", s.items.len()));
                out.push(format!("windows_modelled:{windows}"));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "desktop:{}:{}:{} window thumbnail(s):wallpaper {}",
                        p[0], label, p[2], p[3]
                    ));
                }
                out.push(
                    "timeline_link:activity/timeline integration mirrors the multitasking surface"
                        .into(),
                );
                out.push("wallpaper_link:per-desktop wallpaper follows Personalization".into());
                out.push(
                    "privacy:window titles and contents are never stored in the overview model"
                        .into(),
                );
            }
            PanelKind::QuickEdit => {
                out.push(format!("tile_count:{}", s.items.len()));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let (label, source) = TILE_CATALOGUE
                        .iter()
                        .find(|(id, ..)| *id == p[0])
                        .map(|(_, l, src)| (*l, *src))
                        .unwrap_or(("", ""));
                    out.push(format!(
                        "tile:{}:{}:{}:state from {}",
                        p[0], label, p[1], source
                    ));
                }
                for (id, label, source) in TILE_CATALOGUE {
                    if !s.items.iter().any(|i| i.split(':').next() == Some(id)) {
                        out.push(format!("catalogue:{id}:{label}:state from {source}"));
                    }
                }
                out.push("sliders_link:brightness mirrors Display, volume mirrors Sound".into());
            }
            PanelKind::Share => {
                out.push(format!("targets:{}", s.items.len()));
                out.push(format!("transfer_encryption:{}", s.pref("encryption")));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[0] };
                    out.push(format!("target:{}:{}:{}", label, p[1], p[2]));
                }
                out.push("nearby_state:no radio discovery has run; nearby devices are unavailable until the host leg scans".into());
                out.push("privacy:nothing is sent from the share sheet model; file contents are never stored".into());
            }
            PanelKind::Greeter => {
                out.push(format!("users:{}", s.items.len()));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "user:{}:{}:{}:last sign-in {} day(s) ago",
                        p[0], label, p[2], p[3]
                    ));
                }
                out.push(
                    "signin_options:presence flags only; no credential stored or handled".into(),
                );
                out.push("wallpaper_link:lock wallpaper and status follow Personalization".into());
                out.push("privacy:lock notifications follow the show_notifications setting; contents never cross the agent seam".into());
            }

            PanelKind::PrintQueue => {
                let count = |st: &str| {
                    s.items
                        .iter()
                        .filter(|i| i.split(':').nth(2) == Some(st))
                        .count()
                };
                out.push(format!("jobs:{}", s.items.len()));
                out.push(format!(
                    "queued:{} printing:{} paused:{} error:{} done:{}",
                    count("queued"),
                    count("printing"),
                    count("paused"),
                    count("error"),
                    count("done")
                ));
                let pages: u32 = s
                    .items
                    .iter()
                    .filter_map(|i| {
                        let p: Vec<&str> = i.split(':').collect();
                        Some(p[3].parse::<u32>().ok()? * p[4].parse::<u32>().ok()?)
                    })
                    .sum();
                out.push(format!("pages_modelled:{pages}"));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let title = if redacted { "<redacted>" } else { p[1] };
                    let printer = if redacted { "<redacted>" } else { p[7] };
                    out.push(format!(
                        "job:{}:{}:{}:{} page(s) x{} copies:duplex {}:{}:{}",
                        p[0], title, p[2], p[3], p[4], p[5], p[6], printer
                    ));
                }
                out.push(format!(
                    "printer_status:{} (modelled; CUPS leg reports the real printer)",
                    if s.pref("pause_all") == "true" {
                        "paused"
                    } else if count("error") > 0 {
                        "error present"
                    } else if count("printing") > 0 {
                        "printing"
                    } else {
                        "idle"
                    }
                ));
                out.push(format!("supplies_warn:toner below {}% or paper below {} sheet(s) warns (modelled levels, no sensor read)", s.pref("toner_warn_pct"), s.pref("paper_warn_sheets")));
                out.push(
                    "devices_link:default printer and sharing mirror the Devices surface".into(),
                );
                out.push("privacy:document titles are redacted for agents and never logged; nothing prints from the queue model".into());
            }
            PanelKind::Flyout => {
                out.push(format!("devices:{}", s.items.len()));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[2] };
                    out.push(format!(
                        "device:{}:{}:{}:{}%:{}",
                        p[0], p[1], label, p[3], p[4]
                    ));
                }
                let laptop = s
                    .items
                    .iter()
                    .find(|i| i.split(':').next() == Some("laptop"))
                    .and_then(|i| i.split(':').nth(3))
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(0);
                out.push(format!("battery_estimate:about {} hour(s) remaining at current modelled level (estimate only, not a sensor reading)", laptop / 12));
                out.push(format!(
                    "volume_cap:volume {}% capped at {}% (Sound surface)",
                    s.pref("volume_pct"),
                    s.pref("volume_cap_pct")
                ));
                out.push("links:battery saver follows Power, known networks and data usage follow Network, per-app mixer follows Sound".into());
                out.push("privacy:network and device labels are redacted for agents; one flyout model, no divergent state".into());
            }
            PanelKind::DesktopMenu => {
                let shown = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("shown"))
                    .count();
                out.push(format!("menu_entries:{} shown:{}", s.items.len(), shown));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    out.push(format!("entry:{}:{}:{}:{}", p[0], p[1], p[2], p[3]));
                }
                out.push(format!("arrangement:sort {}, group {}, auto-arrange {}, align to grid {}, icon {} spacing {}px", s.pref("sort_by"), s.pref("group_by"), s.pref("auto_arrange"), s.pref("align_to_grid"), s.pref("icon_size"), s.pref("icon_spacing_px")));
                out.push(format!(
                    "system_icons:this-pc {}, recycle-bin {}, user-folder {}, network {}",
                    s.pref("show_this_pc"),
                    s.pref("show_recycle_bin"),
                    s.pref("show_user_folder"),
                    s.pref("show_network")
                ));
                out.push("links:display and personalize entries deep-link to Display and Personalization".into());
                out.push("privacy:desktop folder path is redacted for agents; templates create nothing from the model".into());
            }

            PanelKind::StartRecs => {
                let count = |k: &str| {
                    s.items
                        .iter()
                        .filter(|i| i.split(':').nth(1) == Some(k))
                        .count()
                };
                out.push(format!(
                    "recommendations:{} apps:{} files:{} websites:{} folders:{}",
                    s.items.len(),
                    count("app"),
                    count("file"),
                    count("website"),
                    count("folder")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted && matches!(p[1], "file" | "website" | "folder") {
                        "<redacted>"
                    } else {
                        p[2]
                    };
                    out.push(format!("recommendation:{}:{}:{}:reason {} (heuristic, on-device):{} day(s) ago:{} use(s)", p[0], p[1], label, p[3], p[4], p[5]));
                }
                out.push(format!("most_used:{} most-used list follows show_most_used; pinned folders follow show_pinned_folders", s.items.iter().filter(|i| i.split(':').nth(3) == Some("frequent")).count()));
                out.push("layout_link:Start layout (more pins / balanced / more recommendations) links to Personalization".into());
                out.push("privacy:file, website and folder names are redacted for agents; reasons are labelled heuristics, no telemetry, clear history removes every recommendation".into());
            }
            PanelKind::TrayOverflow => {
                let count = |v: &str| {
                    s.items
                        .iter()
                        .filter(|i| i.split(':').nth(3) == Some(v))
                        .count()
                };
                out.push(format!(
                    "icons:{} always:{} overflow:{} hidden:{} jump_lists:{}",
                    s.items.len(),
                    count("always"),
                    count("overflow"),
                    count("hidden"),
                    s.items
                        .iter()
                        .filter(|i| i.split(':').nth(1) == Some("jump"))
                        .count()
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted && p[1] == "jump" {
                        "<redacted>"
                    } else {
                        p[2]
                    };
                    out.push(format!(
                        "icon:{}:{}:{}:{}:sensitive {}:badge {}",
                        p[0], p[1], label, p[3], p[4], p[5]
                    ));
                }
                out.push(format!("buttons:combine {}, labels {}, badges {}; alignment links to Personalization taskbar settings", s.pref("combine_mode"), s.pref("show_labels"), s.pref("show_badges")));
                out.push(format!(
                    "multi_monitor:{} taskbar on all monitors {}; overflow corner {}",
                    s.pref("multi_monitor"),
                    s.pref("show_on_all_monitors"),
                    s.pref("corner_behaviour")
                ));
                out.push("privacy:jump-list paths are never stored or returned to agents, counts only; sensitive indicators stay in overflow unless the user always-shows them".into());
            }
            PanelKind::NotifGroups => {
                let total: u32 = s
                    .items
                    .iter()
                    .filter_map(|i| i.split(':').nth(3)?.parse::<u32>().ok())
                    .sum();
                out.push(format!(
                    "groups:{} notifications_modelled:{}",
                    s.items.len(),
                    total
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "group:{}:{}:priority {}:{} item(s):{}:breakthrough {}:{} action(s)",
                        p[0], label, p[2], p[3], p[4], p[5], p[6]
                    ));
                }
                out.push(format!(
                    "ordering:group by {}, sort by {}, expand default {}; critical first",
                    s.pref("group_by"),
                    s.pref("sort_by"),
                    s.pref("expand_default")
                ));
                out.push("links:quiet hours link to Focus, history retention links to Notifications settings".into());
                out.push("privacy:notification contents are never stored or returned to agents, counts and priorities only".into());
            }
            PanelKind::SearchProviders => {
                let enabled = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("true"))
                    .count();
                out.push(format!("providers:{} enabled:{}", s.items.len(), enabled));
                for (idx, item) in s.items.iter().enumerate() {
                    let p: Vec<&str> = item.split(':').collect();
                    out.push(format!(
                        "provider:{}:{}:{}:enabled {}:cap {}:order {}",
                        p[0],
                        p[1],
                        p[2],
                        p[3],
                        p[4],
                        idx + 1
                    ));
                }
                out.push(format!("web_privacy:web {}, provider {}, safe search {}; queries are never logged or returned to agents", s.pref("web_enabled"), s.pref("web_provider"), s.pref("safe_search")));
                out.push("indexing_link:indexing scope links to the Search settings surface; highlights and tips are local toggles".into());
                out.push("privacy:no search query or recent search is stored in the provider model; web results need the indexer/search host leg".into());
            }

            PanelKind::SessionPower => {
                let count = |k: &str| {
                    s.items
                        .iter()
                        .filter(|i| i.split(':').nth(2) == Some(k))
                        .count()
                };
                out.push(format!("session:{} action(s), {} restore entr(ies), {} user(s); fast switching {}, restore {}", count("action"), count("restore"), count("user"), s.pref("fast_user_switching"), s.pref("session_restore")));
                for (idx, item) in s.items.iter().enumerate() {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted && p[2] != "action" {
                        "<redacted>"
                    } else {
                        p[1]
                    };
                    out.push(format!(
                        "entry:{}:{}:{}:{}:confirm {}:sensitive {}:order {}",
                        p[0],
                        label,
                        p[2],
                        p[3],
                        p[4],
                        p[5],
                        idx + 1
                    ));
                }
                out.push(format!("confirmations:sign-out {}, restart {}, shutdown {}; lock on sleep {}, idle lock {} min", s.pref("confirm_signout"), s.pref("confirm_restart"), s.pref("confirm_shutdown"), s.pref("lock_on_sleep"), s.pref("idle_lock_minutes")));
                out.push("privacy:user and restore labels are redacted for agents; no credential, unlock, sign-out or power action exists here, plans only".into());
            }
            PanelKind::WindowRules => {
                let mut apps: Vec<&str> = Vec::new();
                let mut conflicts = 0usize;
                for item in &s.items {
                    let app = item.split(':').nth(1).unwrap_or("");
                    if apps.contains(&app) {
                        conflicts += 1;
                    } else {
                        apps.push(app);
                    }
                }
                out.push(format!(
                    "rules:{} conflict(s):{} strategy:{}",
                    s.items.len(),
                    conflicts,
                    s.pref("conflict_strategy")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "rule:{}:{}:desktop {}:always-on-top {}:opacity {}:focus {}:enabled {}",
                        p[0], label, p[2], p[3], p[4], p[5], p[6]
                    ));
                }
                out.push(format!(
                    "memory:position {}, size {}, apply on launch {}; opacity floor {}",
                    s.pref("remember_position"),
                    s.pref("remember_size"),
                    s.pref("apply_on_launch"),
                    s.pref("opacity_floor")
                ));
                out.push("privacy:app labels are redacted for agents; window titles and contents are never stored".into());
            }
            PanelKind::InputMethod => {
                let enabled = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("true"))
                    .count();
                out.push(format!(
                    "methods:{} enabled:{} candidate {} x{} composition {}",
                    s.items.len(),
                    enabled,
                    s.pref("candidate_window"),
                    s.pref("candidate_count"),
                    s.pref("composition_mode")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    out.push(format!(
                        "method:{}:{}:{}:enabled {}:per-app {}",
                        p[0], p[1], p[2], p[3], p[4]
                    ));
                }
                out.push(format!(
                    "switching:{} per-app memory {}, indicator {}, prediction {}",
                    s.pref("switching_shortcut"),
                    s.pref("per_app_memory"),
                    s.pref("show_indicator"),
                    s.pref("prediction")
                ));
                out.push("privacy:typed content is never stored or logged; no keylogging exists in this model".into());
            }
            PanelKind::LayoutBackup => {
                let total: u32 = s
                    .items
                    .iter()
                    .filter_map(|i| i.split(':').nth(3)?.parse::<u32>().ok())
                    .sum();
                out.push(format!(
                    "snapshots:{} modelled_entries:{} format:{} conflict:{}",
                    s.items.len(),
                    total,
                    s.pref("export_format"),
                    s.pref("conflict_strategy")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "snapshot:{}:{}:scope {}:{} entr(ies):{} day(s) old:verified {}",
                        p[0], label, p[2], p[3], p[4], p[5]
                    ));
                }
                out.push(format!(
                    "scope:start {}, taskbar {}, widgets {}, desktops {}, panels {}",
                    s.pref("include_start"),
                    s.pref("include_taskbar"),
                    s.pref("include_widgets"),
                    s.pref("include_desktops"),
                    s.pref("include_panels")
                ));
                out.push("privacy:secrets and file contents are always excluded; agents see counts only, never layout contents".into());
            }
            PanelKind::Kiosk => {
                let allowed = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(2) == Some("true"))
                    .count();
                out.push(format!(
                    "kiosk:enabled {} mode {} allowed:{} of {}",
                    s.pref("enabled"),
                    s.pref("mode"),
                    allowed,
                    s.items.len()
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!("app:{}:{}:allowed {}:{}", p[0], label, p[2], p[3]));
                }
                out.push(format!(
                    "lockdown:taskbar {}, start {}, settings {}, shortcuts {}; exit {} admin {}",
                    s.pref("lockdown_taskbar"),
                    s.pref("lockdown_start"),
                    s.pref("lockdown_settings"),
                    s.pref("lockdown_shortcuts"),
                    s.pref("exit_gesture"),
                    s.pref("exit_requires_admin")
                ));
                out.push("enforcement:model only until the compositor/session leg enforces it; agents cannot enable, disable or weaken kiosk".into());
            }
            PanelKind::Diagnostics => {
                let degraded = s
                    .items
                    .iter()
                    .filter(|i| matches!(i.split(':').nth(2), Some("degraded" | "corrupt")))
                    .count();
                out.push(format!(
                    "components:{} degraded_or_corrupt:{} counters:{}",
                    s.items.len(),
                    degraded,
                    s.pref("counters_enabled")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    out.push(format!(
                        "component:{}:{}:{}:{} entr(ies):health {}%",
                        p[0], p[1], p[2], p[3], p[4]
                    ));
                }
                out.push(format!("state_files:corrupt detection is report-only; export redacted {}, paths {}, contents {}", s.pref("export_redacted"), s.pref("include_paths"), s.pref("include_contents")));
                out.push("privacy:performance counters are labelled estimates; no paths, contents or telemetry are exported".into());
            }
            PanelKind::A11yShortcuts => {
                let mut bindings: Vec<&str> = Vec::new();
                let mut conflicts = 0usize;
                for item in &s.items {
                    if item.split(':').nth(3) != Some("true") {
                        continue;
                    }
                    let b = item.split(':').nth(2).unwrap_or("");
                    if bindings.contains(&b) {
                        conflicts += 1;
                    } else {
                        bindings.push(b);
                    }
                }
                out.push(format!(
                    "shortcuts:{} conflict(s):{} high_contrast:{}",
                    s.items.len(),
                    conflicts,
                    s.pref("high_contrast")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    out.push(format!(
                        "shortcut:{}:{}:{}:enabled {}:source {}",
                        p[0], p[1], p[2], p[3], p[4]
                    ));
                }
                out.push(format!(
                    "contrast:{} magnifier {}% narrator rate {} sticky {}",
                    s.pref("contrast_theme"),
                    s.pref("magnifier_level"),
                    s.pref("narrator_rate"),
                    s.pref("sticky_keys")
                ));
                out.push("conflicts:checked against Input; duplicates flagged".into());
            }
            PanelKind::Extensions => {
                let enabled = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("enabled"))
                    .count();
                out.push(format!(
                    "extensions:{} enabled:{} host:{} signature_required:{}",
                    s.items.len(),
                    enabled,
                    s.pref("enabled"),
                    s.pref("require_signature")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "extension:{}:{}:v{}:{}:{}:declared {}",
                        p[0], label, p[2], p[3], p[4], p[5]
                    ));
                }
                out.push(format!(
                    "sandbox:{}; network {}, filesystem {}, credentials {}; granted none",
                    s.pref("sandbox_mode"),
                    s.pref("network_default"),
                    s.pref("filesystem_default"),
                    s.pref("credential_access")
                ));
                out.push(
                    "privacy:labels redacted for agents; no code installed, enabled or executed"
                        .into(),
                );
            }
            PanelKind::HostLegs => {
                let degraded = s
                    .items
                    .iter()
                    .filter(|i| matches!(i.split(':').nth(2), Some("degraded" | "down")))
                    .count();
                out.push(format!(
                    "legs:{} degraded_or_down:{} probe_mode:{} journal:{}",
                    s.items.len(),
                    degraded,
                    s.pref("probe_mode"),
                    s.pref("journal_enabled")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "leg:{}:{}:health {}:fallback {}:probe {}",
                        p[0], label, p[2], p[3], p[4]
                    ));
                }
                out.push(format!(
                    "journal:append-only, retention {} day(s), redacted {}; modelled outcomes",
                    s.pref("journal_retention_days"),
                    s.pref("redact_journal")
                ));
                out.push(
                    "privacy:probes are plan data, never executed here; health cannot be faked"
                        .into(),
                );
            }
            PanelKind::StateRepair => {
                let corrupt = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("corrupt"))
                    .count();
                let migrations = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("migration-available"))
                    .count();
                out.push(format!(
                    "state_files:{} corrupt:{} migrations:{} scan_on_start:{}",
                    s.items.len(),
                    corrupt,
                    migrations,
                    s.pref("scan_on_start")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "statefile:{}:{}:schema v{}:{}:planned {}",
                        p[0], label, p[2], p[3], p[4]
                    ));
                }
                out.push(format!(
                    "repair:quarantine {} (never deletes), backup {}, confirm reset {}",
                    s.pref("quarantine_mode"),
                    s.pref("backup_before_repair"),
                    s.pref("confirm_reset")
                ));
                out.push(
                    "privacy:paths/contents never stored; repair is a user-confirmed plan".into(),
                );
            }
            PanelKind::Consistency => {
                let findings = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) != Some("ok"))
                    .count();
                out.push(format!(
                    "surfaces:{} findings:{} severity_floor:{} auto_fix:{}",
                    s.items.len(),
                    findings,
                    s.pref("severity_floor"),
                    s.pref("auto_fix")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "surface:{}:{}:seams {}/5:{}:{}",
                        p[0], label, p[2], p[3], p[4]
                    ));
                }
                out.push(format!(
                    "findings:seams, orphans, duplicate verbs, i18n, gallery; gallery {}, i18n {}",
                    s.pref("include_gallery"),
                    s.pref("include_i18n")
                ));
                out.push(
                    "privacy:report-only findings; nothing auto-fixed, renamed or deleted".into(),
                );
            }
            PanelKind::PerfBudget => {
                let total_mb: u32 = s
                    .items
                    .iter()
                    .filter_map(|i| i.split(':').nth(2)?.parse::<u32>().ok())
                    .sum();
                let over = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(5) == Some("over"))
                    .count();
                out.push(format!(
                    "budgets:{} over:{} memory_estimate:{}MB of {}MB budget",
                    s.items.len(),
                    over,
                    total_mb,
                    s.pref("memory_budget_mb")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "budget:{}:{}:{}MB est:{}% cpu est:{}ms startup est:{}",
                        p[0], label, p[2], p[3], p[4], p[5]
                    ));
                }
                out.push(format!(
                    "warnings:startup {}ms, frame {}ms, warn {}% cpu / {}% mem, anim {}",
                    s.pref("startup_budget_ms"),
                    s.pref("frame_budget_ms"),
                    s.pref("cpu_warn_pct"),
                    s.pref("memory_warn_pct"),
                    s.pref("animation_mode")
                ));
                out.push(
                    "privacy:labelled estimates, not measurements; no telemetry collected".into(),
                );
            }
            PanelKind::GuestSession => {
                let guests = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(2) == Some("guest"))
                    .count();
                out.push(format!(
                    "accounts:{} guest:{} guest_sessions:{} isolate:{}",
                    s.items.len(),
                    guests,
                    s.pref("guest_sessions"),
                    s.pref("isolate_state")
                ));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    let label = if redacted { "<redacted>" } else { p[1] };
                    out.push(format!(
                        "account:{}:{}:{}:{}:{}",
                        p[0], label, p[2], p[3], p[4]
                    ));
                }
                out.push(format!(
                    "isolation:isolated {}, wipe {}, guest net {}, {}MB, {} min",
                    s.pref("isolate_state"),
                    s.pref("wipe_on_signout"),
                    s.pref("guest_network"),
                    s.pref("guest_storage_mb"),
                    s.pref("session_timeout_minutes")
                ));
                out.push("privacy:labels redacted for agents; no credential handled here".into());
            }
            PanelKind::Oobe => {
                let done = s
                    .items
                    .iter()
                    .filter(|i| matches!(i.split(':').nth(2), Some("done" | "skipped")))
                    .count();
                out.push(format!("steps:{} settled:{}", s.items.len(), done));
                for item in &s.items {
                    let p: Vec<&str> = item.split(':').collect();
                    out.push(format!(
                        "step:{}:{}:{}:skippable {}",
                        p[0], p[1], p[2], p[3]
                    ));
                }
                out.push(format!(
                    "resume:progress {}%, resume on boot {}, never blocks existing users",
                    s.pref("progress_pct"),
                    s.pref("resume_on_boot")
                ));
                out.push(
                    "account_presence:presence flag only; no credential is stored or handled"
                        .into(),
                );
                out.push(
                    "privacy:the privacy step is never skippable, by the user flow or by an agent"
                        .into(),
                );
            }
        }
        // Shell-next28: executor journal tail for the legs
        // that now execute for real in host_exec. Counts and
        // module names only; in-memory surfaces say so.
        let exec_leg = match kind {
            PanelKind::Extensions => Some("extensions"),
            PanelKind::HostLegs => Some("probes"),
            PanelKind::StateRepair => Some("staterepair"),
            PanelKind::LayoutBackup => Some("layout"),
            PanelKind::PerfBudget => Some("perf"),
            PanelKind::GuestSession => Some("guest"),
            // Shell-next29 executor legs.
            PanelKind::SessionPower => Some("session"),
            PanelKind::PrintQueue => Some("cups"),
            PanelKind::SearchProviders => Some("indexer"),
            PanelKind::InputMethod => Some("ime"),
            PanelKind::A11yShortcuts => Some("ime"),
            PanelKind::WindowRules => Some("compositor"),
            PanelKind::Kiosk => Some("kiosk"),
            _ => None,
        };
        if let Some(leg) = exec_leg {
            let tail = self.roots.as_ref().and_then(|r| {
                let dir = if leg == "guest" {
                    r.state_dir.join("users")
                } else {
                    r.state_dir.clone()
                };
                crate::host_exec::journal_tail(&dir, leg)
            });
            match tail {
                Some(entry) => out.push(format!("executor:last {leg} run executed: {entry}")),
                None => out.push(format!(
                    "executor:no {leg} run recorded yet; card button runs the non-destructive leg, destructive execution is host-confirmed CLI (surfaces hostexec)"
                )),
            }
        }
        if let Some(e) = &self.load_error {
            out.push(format!("load_error:{e}"));
        }
        out.push(format!("backend:stored panel state; {}", kind.owed()));
        out
    }

    pub fn plan_rows(&self, what: &str, arg: &str) -> Vec<String> {
        let s = &self.state;
        let mut out = vec![format!("plan:{what}")];
        let preview = |out: &mut Vec<String>, note: &str| {
            out.push(format!("execution:preview only; {note}"));
        };
        match (self.kind, what) {
            (PanelKind::Widgets, "board-plan") => {
                out.push(format!(
                    "plan_board:{} widget(s) in order {}; enabled {}; open on hover {}",
                    s.items.len(),
                    s.items
                        .iter()
                        .map(|i| i.split(':').next().unwrap_or(""))
                        .collect::<Vec<_>>()
                        .join(", "),
                    s.pref("enabled"),
                    s.pref("open_on_hover")
                ));
                preview(&mut out, "the compositor leg renders the board");
            }
            (PanelKind::Widgets, "refresh-plan") => {
                out.push(format!(
                    "plan_refresh:policy {}; per-widget minutes {}",
                    s.pref("refresh_policy"),
                    s.items
                        .iter()
                        .map(|i| {
                            let p: Vec<&str> = i.split(':').collect();
                            format!("{}={}", p[0], p[2])
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                preview(&mut out, "no widget was refreshed and nothing was fetched");
            }
            (PanelKind::Widgets, "weather-plan") => {
                out.push(format!(
                    "plan_weather:source {}; location mode {}; seeded local forecast shown, no network fetch and no precise location",
                    s.pref("weather_source"),
                    s.pref("location_mode")
                ));
                preview(&mut out, "a weather provider leg is owed before live data");
            }
            (PanelKind::Widgets, "privacy-plan") => {
                out.push(
                    "plan_privacy:no precise location stored, no telemetry, news off unless the user enables it".into(),
                );
                preview(&mut out, "nothing was collected or sent");
            }
            (PanelKind::Clipboard, "keyboard-plan") => {
                out.push(
                    "plan_keyboard:open panel, arrow keys move, Enter pastes, P pins, Delete removes, Esc closes".into(),
                );
                preview(&mut out, "keyboard routing is a compositor leg");
            }
            (PanelKind::Clipboard, "sync-plan") => {
                out.push(format!(
                    "plan_sync:history {}; sync {}; mirrors Advanced & system clipboard prefs; sensitive and password-manager entries never sync",
                    s.pref("history_enabled"),
                    s.pref("sync_enabled")
                ));
                preview(&mut out, "no clipboard content left this device");
            }
            (PanelKind::Clipboard, "retention-plan") => {
                let expired = s
                    .items
                    .iter()
                    .filter(|i| {
                        i.split(':')
                            .nth(5)
                            .and_then(|d| d.parse::<i64>().ok())
                            .map(|d| d > s.pref("retention_days").parse::<i64>().unwrap_or(30))
                            .unwrap_or(false)
                            && i.split(':').nth(3) != Some("true")
                    })
                    .count();
                out.push(format!(
                    "plan_retention:keep {} entries for {} days, max {} KB each; {} unpinned entr(ies) past retention",
                    s.pref("max_entries"),
                    s.pref("retention_days"),
                    s.pref("max_entry_kb"),
                    expired
                ));
                preview(
                    &mut out,
                    "pruning is a confirmed user action, nothing was deleted",
                );
            }
            (PanelKind::Clipboard, "paste-plan") => {
                match s.items.iter().find(|i| i.split(':').next() == Some(arg)) {
                    Some(item) => {
                        let p: Vec<&str> = item.splitn(7, ':').collect();
                        out.push(format!(
                            "plan_paste:entry {} ({}, {} bytes, sensitive {}) would paste via the clipboard portal",
                            p[0], p[1], p[2], p[4]
                        ));
                    }
                    None => out.push(format!("plan_paste:no entry {arg:?} in the panel")),
                }
                preview(&mut out, "nothing was pasted; the portal leg is owed");
            }
            (PanelKind::Emoji, "search") => {
                let q = arg.to_ascii_lowercase();
                let mut hits = 0;
                for (glyph, name, category, tones) in EMOJI_CATALOGUE {
                    if q.is_empty() || name.contains(&q) || category.contains(&q) {
                        hits += 1;
                        out.push(format!(
                            "hit:{glyph}:{name}:{category}{}",
                            if *tones { ":skin-tone variants" } else { "" }
                        ));
                    }
                }
                for (glyph, name) in SYMBOL_CATALOGUE {
                    if !q.is_empty() && name.contains(&q) {
                        hits += 1;
                        out.push(format!("hit:{glyph}:{name}:symbols"));
                    }
                }
                out.push(format!("plan_search:{hits} hit(s) for {arg:?}"));
                preview(&mut out, "search is local catalogue only");
            }
            (PanelKind::Emoji, "insert-plan") => {
                let tone = s.pref("skin_tone");
                let supports = EMOJI_CATALOGUE.iter().any(|(g, _, _, t)| *g == arg && *t);
                let rendered = if supports {
                    format!("{arg}{}", skin_tone_modifier(tone))
                } else {
                    arg.to_string()
                };
                out.push(format!(
                    "plan_insert:{rendered} via {} mode, skin tone {tone}",
                    s.pref("insert_mode")
                ));
                preview(
                    &mut out,
                    "nothing was typed or pasted; the input-method leg is owed",
                );
            }
            (PanelKind::Emoji, "gif-plan") => {
                out.push(format!(
                    "plan_gifs:source {}; local seeded entries {}; no network GIF fetch",
                    s.pref("gif_source"),
                    GIF_CATALOGUE.join(", ")
                ));
                preview(&mut out, "nothing was fetched or inserted");
            }
            (PanelKind::Emoji, "categories") => {
                out.push(
                    "plan_categories:smileys, people, nature, food, activity, objects, symbols, kaomoji, gifs".into(),
                );
                preview(&mut out, "category browsing is local");
            }
            (PanelKind::Snip, "capture-plan") => {
                out.push(format!(
                    "plan_capture:mode {}; delay {} s; include cursor {}; auto-copy {}; auto-save {} to the configured folder",
                    s.pref("mode"),
                    s.pref("delay_secs"),
                    s.pref("include_cursor"),
                    s.pref("auto_copy"),
                    s.pref("auto_save")
                ));
                preview(
                    &mut out,
                    "no screenshot was taken; the capture pipeline leg is owed",
                );
            }
            (PanelKind::Snip, "annotate-plan") => {
                out.push(format!(
                    "plan_annotate:tool {}; colour {}; thickness {} px; toolbar pen, highlighter, eraser, crop",
                    s.pref("tool"),
                    s.pref("pen_colour"),
                    s.pref("thickness_px")
                ));
                preview(
                    &mut out,
                    "annotation edits a captured image in the host leg",
                );
            }
            (PanelKind::Snip, "recording-plan") => {
                out.push(format!(
                    "plan_recording:{} fps; audio {}; recording is a preview plan only",
                    s.pref("recording_fps"),
                    s.pref("recording_audio")
                ));
                preview(&mut out, "nothing was recorded");
            }
            (PanelKind::Snip, "share-plan") => {
                out.push(
                    "plan_share:save, copy or share-sheet targets are offered after a capture; nearby sharing needs its PIN/QR accept flow".into(),
                );
                preview(&mut out, "nothing was saved, copied or sent");
            }
            (PanelKind::TaskView, "overview-plan") => {
                out.push(format!(
                    "plan_overview:{} desktop(s), active {}; window thumbnails modelled per desktop with labels {}; show all desktops {}",
                    s.items.len(), s.pref("active_desktop"), s.pref("thumbnail_labels"), s.pref("show_all_desktops")
                ));
                preview(
                    &mut out,
                    "the compositor leg renders live thumbnails; no window was switched",
                );
            }
            (PanelKind::TaskView, "desktop-plan") => {
                match s.items.iter().find(|i| i.split(':').next() == Some(arg)) {
                    Some(item) => {
                        let p: Vec<&str> = item.split(':').collect();
                        out.push(format!(
                            "plan_desktop:{} ({}) holds {} window(s); rename keeps its windows, closing migrates them to the {} desktop",
                            p[0], p[1], p[2], s.pref("close_migrates_to")
                        ));
                    }
                    None => out.push(format!("plan_desktop:no desktop {arg:?}; creating one adds an empty desktop to the strip")),
                }
                preview(
                    &mut out,
                    "no desktop was created, renamed, closed or migrated",
                );
            }
            (PanelKind::TaskView, "timeline-plan") => {
                out.push(format!(
                    "plan_timeline:timeline {}; {} day(s) of activity integrated under the desktop strip, mirroring multitasking prefs",
                    s.pref("show_timeline"), s.pref("timeline_days")
                ));
                preview(&mut out, "activity contents are not read here");
            }
            (PanelKind::TaskView, "shortcuts-plan") => {
                out.push(format!(
                    "plan_shortcuts:overview {}; new desktop, close desktop and switch-desktop chords follow the input surface",
                    s.pref("overview_shortcut")
                ));
                preview(&mut out, "keyboard routing is a compositor leg");
            }
            (PanelKind::TaskView, "wallpaper-plan") => {
                out.push(format!(
                    "plan_wallpaper:per-desktop wallpaper {}; each desktop links its wallpaper choice to Personalization",
                    s.pref("per_desktop_wallpaper")
                ));
                preview(&mut out, "no wallpaper was changed");
            }
            (PanelKind::QuickEdit, "edit-plan") => {
                out.push(format!(
                    "plan_edit:edit mode {}; {} tile(s) in {} column(s); add, remove and reorder persist when persist_layout is {}",
                    s.pref("edit_mode"), s.items.len(), s.pref("tile_columns"), s.pref("persist_layout")
                ));
                preview(
                    &mut out,
                    "the quick-settings host leg renders the edited grid",
                );
            }
            (PanelKind::QuickEdit, "sliders-plan") => {
                out.push(format!(
                    "plan_sliders:brightness {}% mirrors Display; volume {}% mirrors Sound; sliders shown {}",
                    s.pref("brightness_pct"), s.pref("volume_pct"), s.pref("show_sliders")
                ));
                preview(&mut out, "no backlight or mixer level changed live");
            }
            (PanelKind::QuickEdit, "tile-plan") => {
                match TILE_CATALOGUE.iter().find(|(id, ..)| *id == arg) {
                    Some((id, label, source)) => {
                        let state = s
                            .items
                            .iter()
                            .find(|i| i.split(':').next() == Some(id))
                            .map(|i| i.split(':').nth(1).unwrap_or(""))
                            .unwrap_or("not on grid");
                        out.push(format!("plan_tile:{id} ({label}) is {state}; its live state is sourced from the {source}"));
                    }
                    None => out.push(format!("plan_tile:no catalogue tile {arg:?}")),
                }
                preview(&mut out, "no tile was toggled live");
            }
            (PanelKind::QuickEdit, "persistence-plan") => {
                out.push(format!(
                    "plan_persistence:edit-mode layout persists {}; tile order {}",
                    s.pref("persist_layout"),
                    s.items
                        .iter()
                        .map(|i| i.split(':').next().unwrap_or(""))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                preview(&mut out, "layout prefs are stored only");
            }
            (PanelKind::Share, "targets-plan") => {
                out.push(format!(
                    "plan_targets:{} share target(s); unavailable targets stay listed honestly instead of pretending to work",
                    s.items.len()
                ));
                preview(&mut out, "nothing was shared or sent");
            }
            (PanelKind::Share, "nearby-plan") => {
                out.push(format!(
                    "plan_nearby:nearby {}; discoverability {}; no radio discovery has run, so no nearby device is claimed",
                    s.pref("nearby_enabled"), s.pref("discoverability")
                ));
                preview(
                    &mut out,
                    "the nearby radio leg discovers devices; nothing was scanned",
                );
            }
            (PanelKind::Share, "accept-plan") => {
                out.push(format!(
                    "plan_accept:receiver confirms with PIN {} and QR {}; auto-accept is always refused; no PIN or QR code exists in this model",
                    s.pref("require_pin"), s.pref("require_qr_confirm")
                ));
                preview(&mut out, "no pairing was started");
            }
            (PanelKind::Share, "transfer-plan") => {
                out.push(format!(
                    "plan_transfer:encryption {}; max {} MB; the encrypted transfer runs only after the accept flow",
                    s.pref("encryption"), s.pref("max_transfer_mb")
                ));
                preview(&mut out, "nothing was sent or received");
            }
            (PanelKind::Share, "privacy-plan") => {
                out.push(format!(
                    "plan_privacy:share history {}; file names and contents are never stored in the sheet model",
                    s.pref("history_enabled")
                ));
                preview(&mut out, "nothing was collected or sent");
            }
            (PanelKind::Greeter, "greeter-plan") => {
                out.push(format!(
                    "plan_greeter:{} user(s) listed {}; wallpaper {} via Personalization; status widgets {}",
                    s.items.len(), s.pref("show_users"), s.pref("wallpaper"), s.pref("show_widgets")
                ));
                preview(
                    &mut out,
                    "the greeter/session leg renders the lock screen; nobody was signed in",
                );
            }
            (PanelKind::Greeter, "signin-plan") => {
                out.push(format!(
                    "plan_signin:options present password {}, PIN {}, biometric {}, smartcard {}; presence flags only, no credential is stored, checked or handled here",
                    s.pref("password_option"), s.pref("pin_option"), s.pref("biometric_option"), s.pref("smartcard_option")
                ));
                preview(
                    &mut out,
                    "authentication is a session-host leg; no unlock verb exists",
                );
            }
            (PanelKind::Greeter, "privacy-plan") => {
                out.push(format!(
                    "plan_privacy:lock notifications {}; media {}; notification contents are never exposed beyond that setting",
                    s.pref("show_notifications"), s.pref("show_media")
                ));
                preview(&mut out, "no notification content was read");
            }
            (PanelKind::Greeter, "accessibility-plan") => {
                out.push(format!(
                    "plan_accessibility:lock-screen accessibility entry points {}; narrator, magnifier and on-screen keyboard follow the accessibility surface",
                    s.pref("accessibility_shortcuts")
                ));
                preview(&mut out, "no accessibility tool was started");
            }
            (PanelKind::Greeter, "power-plan") => {
                out.push(format!(
                    "plan_power:lock power menu {}; sleep, restart and shut down are planned entries only",
                    s.pref("power_menu")
                ));
                preview(&mut out, "no power action was executed");
            }
            (PanelKind::Greeter, "wallpaper-plan") => {
                out.push(format!(
                    "plan_wallpaper:lock wallpaper {} and status link to Personalization",
                    s.pref("wallpaper")
                ));
                preview(&mut out, "no wallpaper was changed");
            }

            (PanelKind::PrintQueue, "queue-plan") => {
                out.push(format!("plan_queue:{} job(s) in order {}; pause-all {}; default printer follows Devices", s.items.len(), s.items.iter().map(|i| i.split(':').next().unwrap_or("")).collect::<Vec<_>>().join(", "), s.pref("pause_all")));
                preview(
                    &mut out,
                    "the CUPS leg prints; nothing was printed, paused or cancelled",
                );
            }
            (PanelKind::PrintQueue, "job-plan") => {
                match s.items.iter().find(|i| i.split(':').next() == Some(arg)) {
                    Some(item) => {
                        let p: Vec<&str> = item.split(':').collect();
                        out.push(format!("plan_job:{} is {}; {} page(s) x{} copies, duplex {}, {}; pause, resume, cancel and reorder are plans until the CUPS leg confirms", p[0], p[2], p[3], p[4], p[5], p[6]));
                    }
                    None => out.push(format!("plan_job:no job {arg:?} in the modelled queue")),
                }
                preview(&mut out, "no job state changed on a real printer");
            }
            (PanelKind::PrintQueue, "pause-plan") => {
                out.push(format!("plan_pause:pause-all {}; a paused queue holds queued jobs and lets the printing job finish in the CUPS leg", s.pref("pause_all")));
                preview(&mut out, "nothing was paused or resumed");
            }
            (PanelKind::PrintQueue, "reorder-plan") => {
                out.push("plan_reorder:move a queued job up or down; printing, paused, error and done jobs keep their place".into());
                preview(&mut out, "the real queue order was not changed");
            }
            (PanelKind::PrintQueue, "printer-plan") => {
                out.push(format!("plan_printer:default printer and sharing {} mirror Devices; printer status is modelled until CUPS reports it", s.pref("sharing_enabled")));
                preview(&mut out, "no printer was added, shared or made default");
            }
            (PanelKind::PrintQueue, "supplies-plan") => {
                out.push(format!("plan_supplies:warn below {}% toner or {} sheet(s) of paper; levels are modelled, no sensor was read", s.pref("toner_warn_pct"), s.pref("paper_warn_sheets")));
                preview(&mut out, "no supplies level was measured");
            }
            (PanelKind::PrintQueue, "sharing-plan") => {
                out.push(format!("plan_sharing:printer sharing {}; enabling sharing is a user action in Devices, never an agent action", s.pref("sharing_enabled")));
                preview(&mut out, "nothing was shared on the network");
            }
            (PanelKind::Flyout, "battery-plan") => {
                let levels: Vec<String> = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(1) == Some("battery"))
                    .map(|i| {
                        let p: Vec<&str> = i.split(':').collect();
                        format!("{} {}%", p[0], p[3])
                    })
                    .collect();
                out.push(format!("plan_battery:{}; saver {} below {}% links to Power; time remaining is a labelled estimate", levels.join(", "), s.pref("battery_saver"), s.pref("saver_threshold_pct")));
                preview(&mut out, "no battery or power plan changed live");
            }
            (PanelKind::Flyout, "network-plan") => {
                out.push(format!("plan_network:airplane {}, VPN {}, discoverable {}; known networks and data usage (warn at {} GB) link to Network", s.pref("airplane_mode"), s.pref("vpn_enabled"), s.pref("network_discoverable"), s.pref("data_usage_warn_gb")));
                preview(&mut out, "no radio, VPN or network changed live");
            }
            (PanelKind::Flyout, "volume-plan") => {
                out.push(format!("plan_volume:volume {}% capped at {}%, spatial {}; output and input devices link to Sound", s.pref("volume_pct"), s.pref("volume_cap_pct"), s.pref("spatial_audio")));
                preview(&mut out, "no mixer level changed live");
            }
            (PanelKind::Flyout, "mixer-plan") => {
                let apps: Vec<String> = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(1) == Some("app"))
                    .map(|i| {
                        let p: Vec<&str> = i.split(':').collect();
                        format!("{} {}%", p[0], p[3])
                    })
                    .collect();
                out.push(format!("plan_mixer:per-app levels {}; the full mixer lives in Sound, this flyout mirrors it", apps.join(", ")));
                preview(&mut out, "no app level changed live");
            }
            (PanelKind::Flyout, "saver-plan") => {
                out.push(format!(
                    "plan_saver:battery saver {} at {}%; brightness {}% mirrors Display",
                    s.pref("battery_saver"),
                    s.pref("saver_threshold_pct"),
                    s.pref("brightness_pct")
                ));
                preview(&mut out, "no power or brightness setting changed live");
            }
            (PanelKind::Flyout, "privacy-plan") => {
                out.push(format!("plan_privacy:discoverable {}; device and network labels stay on this device and are redacted for agents", s.pref("network_discoverable")));
                preview(&mut out, "nothing was broadcast or collected");
            }
            (PanelKind::DesktopMenu, "arrange-plan") => {
                out.push(format!("plan_arrange:sort {}, group {}, auto-arrange {}, align to grid {}; icons reflow on the alignment grid in the compositor leg", s.pref("sort_by"), s.pref("group_by"), s.pref("auto_arrange"), s.pref("align_to_grid")));
                preview(&mut out, "no icon moved on the real desktop");
            }
            (PanelKind::DesktopMenu, "icons-plan") => {
                out.push(format!("plan_icons:size {}, spacing {}px, system icons {}; this-pc {}, recycle-bin {}, user-folder {}, network {}", s.pref("icon_size"), s.pref("icon_spacing_px"), s.pref("show_system_icons"), s.pref("show_this_pc"), s.pref("show_recycle_bin"), s.pref("show_user_folder"), s.pref("show_network")));
                preview(&mut out, "no desktop icon appeared or disappeared");
            }
            (PanelKind::DesktopMenu, "menu-plan") => {
                let shown: Vec<&str> = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("shown"))
                    .map(|i| i.split(':').next().unwrap_or(""))
                    .collect();
                out.push(format!(
                    "plan_menu:context menu {}; entries in order {}",
                    s.pref("context_menu_enabled"),
                    shown.join(", ")
                ));
                preview(&mut out, "the compositor leg renders the real context menu");
            }
            (PanelKind::DesktopMenu, "templates-plan") => {
                out.push(format!("plan_templates:new folder/file templates {}; choosing one creates the file in the desktop folder via the compositor leg", s.pref("new_file_templates")));
                preview(&mut out, "no folder or file was created");
            }
            (PanelKind::DesktopMenu, "locations-plan") => {
                out.push("plan_locations:desktop icons come from the desktop folder; display and personalize entries deep-link to their Settings surfaces".into());
                preview(&mut out, "no folder was opened or moved");
            }
            (PanelKind::DesktopMenu, "grid-plan") => {
                out.push(format!("plan_grid:alignment grid spacing {}px with {} icons; snap keeps labels clear of the taskbar", s.pref("icon_spacing_px"), s.pref("icon_size")));
                preview(&mut out, "no icon snapped anywhere");
            }

            (PanelKind::StartRecs, "recommended-plan") => {
                out.push(format!("plan_recommended:{} item(s) capped at {}; apps {}, files {}, websites {}; reasons labelled heuristic", s.items.len(), s.pref("max_items"), s.pref("show_apps"), s.pref("show_files"), s.pref("show_websites")));
                preview(&mut out, "the compositor Start leg renders recommendations; nothing was launched or opened");
            }
            (PanelKind::StartRecs, "recent-plan") => {
                out.push(format!("plan_recent:recent apps and files {}; retention {} day(s); clear-on-signout {}", s.pref("show_recent"), s.pref("retention_days"), s.pref("clear_on_signout")));
                preview(&mut out, "history is modelled locally; no file was opened");
            }
            (PanelKind::StartRecs, "most-used-plan") => {
                out.push(format!("plan_most_used:most-used list {}; remove an entry to drop it from the list, clear history empties it", s.pref("show_most_used")));
                preview(
                    &mut out,
                    "usage counts are modelled, no telemetry was collected",
                );
            }
            (PanelKind::StartRecs, "folders-plan") => {
                out.push(format!("plan_folders:pinned folders {}; choose folders in Start, layout links to Personalization", s.pref("show_pinned_folders")));
                preview(&mut out, "no folder was opened");
            }
            (PanelKind::StartRecs, "layout-plan") => {
                out.push(format!("plan_layout:layout {}; Start layout lives in Personalization, this panel mirrors it", s.pref("layout")));
                preview(&mut out, "Start was not resized or rearranged live");
            }
            (PanelKind::StartRecs, "privacy-plan") => {
                out.push(format!("plan_privacy:history {}; per-type toggles apps/files/websites; file names redacted for agents; telemetry always off", s.pref("history_enabled")));
                preview(&mut out, "nothing was tracked or sent");
            }
            (PanelKind::TrayOverflow, "overflow-plan") => {
                let over: Vec<&str> = s
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(3) == Some("overflow"))
                    .map(|i| i.split(':').next().unwrap_or(""))
                    .collect();
                out.push(format!(
                    "plan_overflow:corner {}; in overflow {}",
                    s.pref("corner_behaviour"),
                    over.join(", ")
                ));
                preview(
                    &mut out,
                    "the compositor taskbar leg renders the overflow flyout",
                );
            }
            (PanelKind::TrayOverflow, "tray-plan") => {
                out.push(format!("plan_tray:show/hide per icon, always-show list is user-chosen; sensitive indicators need the user to always-show"));
                preview(&mut out, "no tray icon changed live");
            }
            (PanelKind::TrayOverflow, "buttons-plan") => {
                out.push(format!(
                    "plan_buttons:combine {}, labels {}, badges {}, attention flash {}",
                    s.pref("combine_mode"),
                    s.pref("show_labels"),
                    s.pref("show_badges"),
                    s.pref("attention_flash")
                ));
                preview(&mut out, "taskbar buttons were not regrouped live");
            }
            (PanelKind::TrayOverflow, "jump-plan") => {
                out.push(format!("plan_jump:jump lists {}, recent cap {}; recent/pinned counts only, paths never stored; clear removes jump entries", s.pref("jump_lists_enabled"), s.pref("jump_recent_max")));
                preview(&mut out, "no jump-list entry was opened");
            }
            (PanelKind::TrayOverflow, "alignment-plan") => {
                out.push(format!(
                    "plan_alignment:alignment {}; taskbar alignment links to Personalization",
                    s.pref("alignment")
                ));
                preview(&mut out, "the taskbar was not realigned live");
            }
            (PanelKind::TrayOverflow, "monitors-plan") => {
                out.push(format!("plan_monitors:multi-monitor {}; taskbar on all monitors {}; per-monitor buttons follow the window's display in the compositor leg", s.pref("multi_monitor"), s.pref("show_on_all_monitors")));
                preview(&mut out, "no display or taskbar changed live");
            }
            (PanelKind::NotifGroups, "grouping-plan") => {
                out.push(format!("plan_grouping:grouping {}, group by {}, {} group(s); per-app rules set priority, expand state and breakthrough", s.pref("grouping_enabled"), s.pref("group_by"), s.items.len()));
                preview(&mut out, "the notification daemon leg groups live notifications; contents never stored here");
            }
            (PanelKind::NotifGroups, "expand-plan") => {
                out.push(format!("plan_expand:expand default {}; expand or collapse a group to show its modelled count, never its contents to agents", s.pref("expand_default")));
                preview(&mut out, "no notification was expanded live");
            }
            (PanelKind::NotifGroups, "priority-plan") => {
                out.push(format!("plan_priority:sort {}; critical, then high, normal, low under priority ordering", s.pref("sort_by")));
                preview(&mut out, "notification order was not changed live");
            }
            (PanelKind::NotifGroups, "quiet-plan") => {
                out.push(format!("plan_quiet:quiet hours {} {}:00-{}:00 links to Focus; breakthrough list is user-chosen", s.pref("quiet_hours_enabled"), s.pref("quiet_start_hour"), s.pref("quiet_end_hour")));
                preview(&mut out, "Focus was not started");
            }
            (PanelKind::NotifGroups, "history-plan") => {
                out.push(format!(
                    "plan_history:history {}, retention {} day(s) links to Notifications settings",
                    s.pref("history_enabled"),
                    s.pref("retention_days")
                ));
                preview(&mut out, "no notification history was read");
            }
            (PanelKind::NotifGroups, "banner-plan") => {
                out.push(format!("plan_banner:banner actions {}; actions are modelled counts, invoking one is a daemon-leg action", s.pref("banner_actions")));
                preview(&mut out, "no banner action was invoked");
            }
            (PanelKind::SearchProviders, "providers-plan") => {
                let order: Vec<&str> = s
                    .items
                    .iter()
                    .map(|i| i.split(':').next().unwrap_or(""))
                    .collect();
                out.push(format!("plan_providers:order {}; per-provider enable and result caps apply in the search leg", order.join(", ")));
                preview(&mut out, "no search was run");
            }
            (PanelKind::SearchProviders, "web-plan") => {
                out.push(format!("plan_web:web {}, provider {}, safe search {}; enabling web search is a user choice, queries are never logged", s.pref("web_enabled"), s.pref("web_provider"), s.pref("safe_search")));
                preview(&mut out, "no query was sent to a web provider");
            }
            (PanelKind::SearchProviders, "privacy-plan") => {
                out.push("plan_privacy:query logging always off, recent searches off unless the user enables them; queries never cross the agent seam".into());
                preview(&mut out, "no query was recorded");
            }
            (PanelKind::SearchProviders, "indexing-plan") => {
                out.push(format!(
                    "plan_indexing:indexing scope {} links to the Search settings surface",
                    s.pref("indexing_scope")
                ));
                preview(&mut out, "the indexer was not started or rescoped live");
            }
            (PanelKind::SearchProviders, "highlights-plan") => {
                out.push(format!("plan_highlights:search highlights {}, tips {}; both are local presentation toggles", s.pref("show_highlights"), s.pref("show_tips")));
                preview(&mut out, "no highlight content was fetched");
            }
            (PanelKind::SearchProviders, "caps-plan") => {
                out.push(format!("plan_caps:overall cap {}; per-provider caps bound each provider's modelled results, refusing never clamping", s.pref("max_results")));
                preview(&mut out, "no results were produced");
            }

            (PanelKind::SessionPower, "power-plan") => {
                out.push(format!("plan_power:menu order {}; lock, switch user, sign out, sleep, restart, shutdown are plans with confirmations, never executed here", s.pref("power_menu_order")));
                preview(&mut out, "nobody was signed out and no power action ran");
            }
            (PanelKind::SessionPower, "switch-plan") => {
                out.push(format!("plan_switch:fast user switching {}, show switch user {}; the display-manager leg owns other sessions", s.pref("fast_user_switching"), s.pref("show_switch_user")));
                preview(&mut out, "no user was switched");
            }
            (PanelKind::SessionPower, "restore-plan") => {
                out.push(format!("plan_restore:session restore {}, sensitive apps {}, on sign-in {}; restore list is counts for agents", s.pref("session_restore"), s.pref("restore_sensitive_apps"), s.pref("restore_on_signin")));
                preview(&mut out, "no app was relaunched");
            }
            (PanelKind::SessionPower, "confirm-plan") => {
                out.push(format!("plan_confirm:sign-out {}, restart {}, shutdown {} confirmations gate the session leg", s.pref("confirm_signout"), s.pref("confirm_restart"), s.pref("confirm_shutdown")));
                preview(&mut out, "no confirmation dialog was shown live");
            }
            (PanelKind::SessionPower, "lock-plan") => {
                out.push(format!("plan_lock:lock on sleep {}, idle lock {} min; unlocking is a greeter-leg credential flow, never here", s.pref("lock_on_sleep"), s.pref("idle_lock_minutes")));
                preview(&mut out, "the session was not locked or unlocked");
            }
            (PanelKind::SessionPower, "users-plan") => {
                out.push("plan_users:user entries are labels and presence only; account management links to Accounts settings".into());
                preview(&mut out, "no account was read or changed");
            }
            (PanelKind::WindowRules, "rules-plan") => {
                out.push(format!("plan_rules:{} rule(s); desktop assignment, always-on-top, opacity and focus apply in the compositor leg", s.items.len()));
                preview(&mut out, "no window was moved or restyled live");
            }
            (PanelKind::WindowRules, "conflicts-plan") => {
                out.push(format!("plan_conflicts:duplicate-app rules are flagged; strategy {} decides in the compositor leg, ask never guesses", s.pref("conflict_strategy")));
                preview(&mut out, "no rule was applied or dropped");
            }
            (PanelKind::WindowRules, "memory-plan") => {
                out.push(format!("plan_memory:position {}, size {}; geometry memory is per app, titles never stored", s.pref("remember_position"), s.pref("remember_size")));
                preview(&mut out, "no window geometry was captured");
            }
            (PanelKind::WindowRules, "focus-plan") => {
                out.push(format!(
                    "plan_focus:focus mode {}; prevent-steal keeps focus with the user",
                    s.pref("focus_mode")
                ));
                preview(&mut out, "focus was not changed live");
            }
            (PanelKind::WindowRules, "opacity-plan") => {
                out.push(format!(
                    "plan_opacity:opacity floor {}%; rules below the floor refuse, never clamp",
                    s.pref("opacity_floor")
                ));
                preview(&mut out, "no window opacity changed live");
            }
            (PanelKind::WindowRules, "apply-plan") => {
                out.push(format!("plan_apply:apply on launch {}; preview shows the matching rule before the compositor leg acts", s.pref("apply_on_launch")));
                preview(&mut out, "nothing was launched");
            }
            (PanelKind::InputMethod, "methods-plan") => {
                out.push(format!("plan_methods:{} input method(s); the input-method leg activates the chosen engine", s.items.len()));
                preview(&mut out, "no input method was activated live");
            }
            (PanelKind::InputMethod, "candidate-plan") => {
                out.push(format!("plan_candidate:candidate window {} with {} candidate(s); candidates are composition state, never stored", s.pref("candidate_window"), s.pref("candidate_count")));
                preview(&mut out, "no candidate window was shown");
            }
            (PanelKind::InputMethod, "composition-plan") => {
                out.push(format!("plan_composition:composition {}; preedit text stays in the input leg and is never persisted", s.pref("composition_mode")));
                preview(&mut out, "nothing was typed or composed");
            }
            (PanelKind::InputMethod, "per-app-plan") => {
                out.push(format!("plan_per_app:per-app input source memory {}; only the chosen method per app would be remembered, never typed content", s.pref("per_app_memory")));
                preview(&mut out, "no per-app source was switched");
            }
            (PanelKind::InputMethod, "switching-plan") => {
                out.push(format!(
                    "plan_switching:switching shortcut {}; indicator {}",
                    s.pref("switching_shortcut"),
                    s.pref("show_indicator")
                ));
                preview(&mut out, "the input source was not switched");
            }
            (PanelKind::InputMethod, "privacy-plan") => {
                out.push("plan_privacy:typed-content logging and keylogging are always off and refuse to enable".into());
                preview(&mut out, "no keystroke was recorded");
            }
            (PanelKind::LayoutBackup, "export-plan") => {
                out.push(format!("plan_export:{{\"format\":\"{}\",\"start\":{},\"taskbar\":{},\"widgets\":{},\"desktops\":{},\"panels\":{},\"secrets\":false,\"contents\":false}} validated JSON plan, counts only for agents", s.pref("export_format"), s.pref("include_start"), s.pref("include_taskbar"), s.pref("include_widgets"), s.pref("include_desktops"), s.pref("include_panels")));
                preview(&mut out, "no file was written or exported");
            }
            (PanelKind::LayoutBackup, "import-plan") => {
                out.push(format!("plan_import:import validates the JSON schema first; conflict strategy {} then previews a diff before anything changes", s.pref("conflict_strategy")));
                preview(&mut out, "no layout was imported or applied");
            }
            (PanelKind::LayoutBackup, "diff-plan") => {
                out.push(format!("plan_diff:{} snapshot(s) modelled; diff preview lists added/removed/changed counts per scope, contents stay local", s.items.len()));
                preview(&mut out, "no diff was applied");
            }
            (PanelKind::LayoutBackup, "conflicts-plan") => {
                out.push(format!("plan_conflicts:strategy {}; replace needs the user in the panel, agents cannot choose it", s.pref("conflict_strategy")));
                preview(&mut out, "no conflict was resolved live");
            }
            (PanelKind::LayoutBackup, "retention-plan") => {
                out.push(format!("plan_retention:keep {} snapshot(s), auto backup {}; pruning is a user-confirmed panel action", s.pref("retention_count"), s.pref("auto_backup")));
                preview(&mut out, "no snapshot was pruned");
            }
            (PanelKind::LayoutBackup, "privacy-plan") => {
                out.push("plan_privacy:secrets, credentials and file contents are always excluded from layout export".into());
                preview(&mut out, "nothing left this device");
            }
            (PanelKind::Kiosk, "kiosk-plan") => {
                out.push(format!("plan_kiosk:enabled {}, mode {}; enabling or disabling kiosk is a user/admin session-leg action, never an agent action", s.pref("enabled"), s.pref("mode")));
                preview(&mut out, "kiosk was not enabled or disabled");
            }
            (PanelKind::Kiosk, "apps-plan") => {
                out.push(format!(
                    "plan_apps:{} app entr(ies); only allowed apps would launch in the session leg",
                    s.items.len()
                ));
                preview(&mut out, "no app was launched or blocked live");
            }
            (PanelKind::Kiosk, "exit-plan") => {
                out.push(format!("plan_exit:exit gesture {}, admin required {}; the exit flow is a credential leg, never modelled here", s.pref("exit_gesture"), s.pref("exit_requires_admin")));
                preview(&mut out, "no exit was attempted");
            }
            (PanelKind::Kiosk, "lockdown-plan") => {
                out.push(format!("plan_lockdown:taskbar {}, start {}, settings {}, shortcuts {}; enforcement is owed by the compositor/session leg", s.pref("lockdown_taskbar"), s.pref("lockdown_start"), s.pref("lockdown_settings"), s.pref("lockdown_shortcuts")));
                preview(&mut out, "no lockdown was enforced live");
            }
            (PanelKind::Kiosk, "idle-plan") => {
                out.push(format!(
                    "plan_idle:idle reset {} min; session data clearing is a session-leg plan",
                    s.pref("idle_reset_minutes")
                ));
                preview(&mut out, "no session was reset");
            }
            (PanelKind::Kiosk, "honesty-plan") => {
                out.push("plan_honesty:this panel stores the assigned-access model only; it does not claim live enforcement".into());
                preview(&mut out, "nothing was locked down live");
            }
            (PanelKind::Diagnostics, "health-plan") => {
                out.push(format!("plan_health:{} component(s); health percentages are modelled estimates, labelled as such", s.items.len()));
                preview(&mut out, "no live probe ran");
            }
            (PanelKind::Diagnostics, "state-files-plan") => {
                out.push("plan_state_files:guarded state files refuse symlink/corrupt content; this report counts modelled findings, contents never shown".into());
                preview(&mut out, "no state file was repaired or deleted");
            }
            (PanelKind::Diagnostics, "counters-plan") => {
                out.push(format!("plan_counters:counters {}, estimate labels {}; counters are estimates, not telemetry", s.pref("counters_enabled"), s.pref("estimate_labels")));
                preview(&mut out, "no counter was sampled live");
            }
            (PanelKind::Diagnostics, "export-plan") => {
                out.push(format!("plan_export:redacted {}, paths excluded, contents excluded; export is a local plan, nothing is sent", s.pref("export_redacted")));
                preview(&mut out, "no diagnostic bundle was written or sent");
            }
            (PanelKind::Diagnostics, "inventory-plan") => {
                out.push("plan_inventory:surface inventory counts come from the shell model; version/component rows are labels only".into());
                preview(&mut out, "no inventory scan ran");
            }
            (PanelKind::Diagnostics, "privacy-plan") => {
                out.push("plan_privacy:paths, contents and credentials never enter diagnostics; retention is local".into());
                preview(&mut out, "nothing was collected");
            }
            (PanelKind::A11yShortcuts, "shortcuts-plan") => {
                out.push(format!("plan_shortcuts:{} shortcut(s) for magnifier, narrator, contrast and sticky keys; the input leg binds them live", s.items.len()));
                preview(&mut out, "no shortcut was bound live");
            }
            (PanelKind::A11yShortcuts, "conflicts-plan") => {
                out.push(format!("plan_conflicts:conflict check {}; duplicates against Input bindings are flagged for the user to resolve", s.pref("conflict_check")));
                preview(&mut out, "no binding was changed");
            }
            (PanelKind::A11yShortcuts, "contrast-plan") => {
                out.push(format!(
                    "plan_contrast:high contrast {}, theme {}; quick toggle is a user panel action",
                    s.pref("high_contrast"),
                    s.pref("contrast_theme")
                ));
                preview(&mut out, "contrast was not toggled live");
            }
            (PanelKind::A11yShortcuts, "magnifier-plan") => {
                out.push(format!(
                    "plan_magnifier:magnifier level {}%; the compositor leg renders magnification",
                    s.pref("magnifier_level")
                ));
                preview(&mut out, "the screen was not magnified");
            }
            (PanelKind::A11yShortcuts, "narrator-plan") => {
                out.push(format!(
                    "plan_narrator:narrator rate {}; speech output is an accessibility-leg plan",
                    s.pref("narrator_rate")
                ));
                preview(&mut out, "nothing was spoken");
            }
            (PanelKind::A11yShortcuts, "sticky-plan") => {
                out.push(format!(
                    "plan_sticky:sticky keys {}; hints {}",
                    s.pref("sticky_keys"),
                    s.pref("show_hints")
                ));
                preview(&mut out, "keyboard behaviour was not changed live");
            }
            (PanelKind::Extensions, "inventory-plan") => {
                out.push(format!("plan_inventory:{} extension manifest(s) inventoried; host {}, install requires confirm {}, cap {} extension(s)", s.items.len(), s.pref("enabled"), s.pref("install_requires_confirm"), s.pref("max_extensions")));
                preview(&mut out, "no extension was installed, removed or executed");
            }
            (PanelKind::Extensions, "manifest-plan") => {
                out.push("plan_manifest:manifest is id, version, declared capabilities and trust state; declaring a capability requests it, the sandbox grants none by default".into());
                preview(&mut out, "no manifest was fetched or trusted");
            }
            (PanelKind::Extensions, "sandbox-plan") => {
                out.push(format!("plan_sandbox:{} sandbox; network {}, filesystem {}, credentials {} by default; capability grants are a user panel decision in the host leg", s.pref("sandbox_mode"), s.pref("network_default"), s.pref("filesystem_default"), s.pref("credential_access")));
                preview(&mut out, "no capability was granted and no code ran");
            }
            (PanelKind::Extensions, "install-plan") => {
                out.push(format!("plan_install:install, enable, disable and remove are user-confirmed host-leg plans; signature required {}, auto update {} on the {} channel", s.pref("require_signature"), s.pref("auto_update"), s.pref("update_channel")));
                preview(&mut out, "nothing was downloaded, installed or enabled");
            }
            (PanelKind::Extensions, "enable-plan") => {
                out.push("plan_enable:only a signed extension declaring no network/filesystem capability can be enabled in this model, and only by the user with the host on".into());
                preview(&mut out, "no extension was enabled");
            }
            (PanelKind::Extensions, "trust-plan") => {
                out.push("plan_trust:trust states are signed, unsigned, revoked and unknown; revoked or unknown extensions stay quarantined and cannot be enabled".into());
                preview(&mut out, "verification executes offline in host_exec (checksum/structure evidence, not cryptographic trust); this plan row verified nothing");
            }
            (PanelKind::HostLegs, "registry-plan") => {
                out.push(format!("plan_registry:{} host leg(s) registered (compositor, session/power, CUPS, indexer, IME, kiosk, accessibility, layout, diagnostics); fallback mode {}", s.items.len(), s.pref("fallback_mode")));
                preview(&mut out, "no leg was started or contacted");
            }
            (PanelKind::HostLegs, "probe-plan") => {
                let probes = HOST_LEG_PROBES
                    .iter()
                    .map(|(id, probe)| format!("{id} -> {probe}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                out.push(format!(
                    "plan_probe:probe mode {}; exact probe data: {probes}",
                    s.pref("probe_mode")
                ));
                preview(&mut out, "allowlisted read-only probes execute in host_exec (fixed argv, timeout, redaction; absent = unavailable); this plan row executed nothing");
            }
            (PanelKind::HostLegs, "health-plan") => {
                out.push("plan_health:leg health is unknown until the executor leg probes it; modelled health is never presented as measured".into());
                preview(&mut out, "no health was sampled live");
            }
            (PanelKind::HostLegs, "fallback-plan") => {
                out.push(format!("plan_fallback:per-leg fallback degrade, block or ask; shell-wide default {}; a down leg degrades its surface honestly instead of faking success", s.pref("fallback_mode")));
                preview(&mut out, "no fallback was triggered live");
            }
            (PanelKind::HostLegs, "journal-plan") => {
                out.push(format!("plan_journal:executor journal enabled {}, retention {} day(s), redacted {}; entries record leg, outcome and refusal reason, never contents or credentials", s.pref("journal_enabled"), s.pref("journal_retention_days"), s.pref("redact_journal")));
                preview(&mut out, "no journal entry was written live");
            }
            (PanelKind::HostLegs, "executor-plan") => {
                out.push(format!("plan_executor:executor timeout {}s, confirm before execute {}; execution is a host-leg action with confirmation, never a panel, CLI or agent action", s.pref("timeout_secs"), s.pref("confirm_before_execute")));
                preview(&mut out, "execution is host-confirmed in host_exec with plan-bound confirm tokens; agents are assess-only");
            }
            (PanelKind::StateRepair, "scan-plan") => {
                out.push(format!("plan_scan:integrity scan across {} modelled state file(s), scan on start {}; guarded files refuse symlink/corrupt content and contents are never shown", s.items.len(), s.pref("scan_on_start")));
                preview(&mut out, "the real scan executes in host_exec on the scoped state dir; this plan row read nothing");
            }
            (PanelKind::StateRepair, "quarantine-plan") => {
                out.push(format!("plan_quarantine:corrupt files are quarantined via {} (rename-aside with a timestamp suffix, never deleted) after a backup, with user confirmation", s.pref("quarantine_mode")));
                preview(&mut out, "no file was renamed, quarantined or deleted");
            }
            (PanelKind::StateRepair, "migration-plan") => {
                out.push(format!("plan_migration:schema registry {} records a version per state file; migrations are planned per file with a diff preview before the host leg applies them", s.pref("schema_registry")));
                preview(&mut out, "no schema was migrated");
            }
            (PanelKind::StateRepair, "reset-plan") => {
                out.push(format!("plan_reset:reset-to-default is per surface with confirm {}; a backup is taken first and other surfaces are untouched", s.pref("confirm_reset")));
                preview(&mut out, "no surface was reset");
            }
            (PanelKind::StateRepair, "backup-plan") => {
                out.push(format!("plan_backup:backup before repair {}, keep {} backup(s); backups are local, atomic and 0600 like the state files they protect", s.pref("backup_before_repair"), s.pref("retention_backups")));
                preview(&mut out, "no backup was written");
            }
            (PanelKind::StateRepair, "integrity-plan") => {
                out.push(format!("plan_integrity:auto repair {}; findings stay visible until the user confirms a quarantine, migration or reset plan", s.pref("auto_repair")));
                preview(&mut out, "nothing was repaired automatically");
            }
            (PanelKind::Consistency, "inventory-plan") => {
                out.push(format!("plan_inventory:{} surface(s) inventoried with card, CLI, agent, i18n and screenshot seam completeness per surface", s.items.len()));
                preview(&mut out, "no surface was changed");
            }
            (PanelKind::Consistency, "seams-plan") => {
                out.push("plan_seams:a complete surface has all five seams (card, CLI, agent verbs, chrome i18n, screenshots); missing seams are findings with severity".into());
                preview(&mut out, "no seam was added or removed");
            }
            (PanelKind::Consistency, "orphans-plan") => {
                out.push(format!("plan_orphans:orphan scan {} flags state files with no owning surface; orphans are reported, never deleted by the audit", s.pref("orphan_scan")));
                preview(&mut out, "no state file was touched");
            }
            (PanelKind::Consistency, "verbs-plan") => {
                out.push(format!("plan_verbs:duplicate agent verb detection across the catalog; agent seam included {}; duplicates are error findings for a human to resolve", s.pref("include_agent")));
                preview(&mut out, "no verb was renamed or removed");
            }
            (PanelKind::Consistency, "i18n-plan") => {
                out.push(format!("plan_i18n:chrome i18n key parity across en, es, fr, de and ar where the surrounding surface carries ar; i18n included {}", s.pref("include_i18n")));
                preview(&mut out, "no translation was edited");
            }
            (PanelKind::Consistency, "gallery-plan") => {
                out.push(format!("plan_gallery:gallery coverage compares header, references and disk counts exactly; gallery included {}; grouped entries are noted, never silently recounted", s.pref("include_gallery")));
                preview(&mut out, "no screenshot was added or removed");
            }
            (PanelKind::PerfBudget, "budget-plan") => {
                out.push(format!("plan_budget:memory budget {}MB across {} surface(s); per-surface figures are labelled estimates, not measurements", s.pref("memory_budget_mb"), s.items.len()));
                preview(&mut out, "the measured harness executes in host_exec with labelled methodology; panel figures stay estimates");
            }
            (PanelKind::PerfBudget, "startup-plan") => {
                out.push(format!("plan_startup:startup-time budget {}ms shell-wide; per-surface startup estimates show where the budget would go", s.pref("startup_budget_ms")));
                preview(&mut out, "no startup was timed live");
            }
            (PanelKind::PerfBudget, "frame-plan") => {
                out.push(format!("plan_frame:animation frame budget {}ms with animation {}; reduced or off animation is the tightening direction", s.pref("frame_budget_ms"), s.pref("animation_mode")));
                preview(&mut out, "no frame was rendered or timed");
            }
            (PanelKind::PerfBudget, "warnings-plan") => {
                out.push(format!("plan_warnings:warn on exceed {}, thresholds {}% cpu and {}% memory of budget; warnings are advisory, never kill or throttle a surface", s.pref("warn_on_exceed"), s.pref("cpu_warn_pct"), s.pref("memory_warn_pct")));
                preview(&mut out, "no warning was raised live");
            }
            (PanelKind::PerfBudget, "surfaces-plan") => {
                out.push("plan_surfaces:per-surface memory, CPU and startup budgets rank the heavy surfaces first so optimisation targets estimates honestly".into());
                preview(&mut out, "no surface was profiled");
            }
            (PanelKind::PerfBudget, "honesty-plan") => {
                out.push(format!("plan_honesty:estimate labels {}; budgets are planning figures until the measurement host leg exists, and no telemetry leaves the device", s.pref("estimate_labels")));
                preview(&mut out, "nothing was collected or sent");
            }
            (PanelKind::GuestSession, "guest-plan") => {
                out.push(format!("plan_guest:guest sessions {}, guest network {}, storage {}MB, timeout {} min; starting a guest session is a display-manager leg action", s.pref("guest_sessions"), s.pref("guest_network"), s.pref("guest_storage_mb"), s.pref("session_timeout_minutes")));
                preview(&mut out, "no guest session was started");
            }
            (PanelKind::GuestSession, "isolation-plan") => {
                out.push(format!("plan_isolation:per-user shell state isolation {}; each account keeps its own panels, layout and history, guest state is always isolated", s.pref("isolate_state")));
                preview(&mut out, "no state was copied between users");
            }
            (PanelKind::GuestSession, "shared-plan") => {
                out.push(format!("plan_shared:shared-device rules {}; shared accounts see shared surfaces only and never another user's isolated state", s.pref("shared_device")));
                preview(&mut out, "no shared session was opened");
            }
            (PanelKind::GuestSession, "switching-plan") => {
                out.push(format!("plan_switching:account switching allowed {}, linked to session/power {}; switching is a session-leg plan with confirmations there", s.pref("allow_switching"), s.pref("link_session_power")));
                preview(&mut out, "no account was switched");
            }
            (PanelKind::GuestSession, "wipe-plan") => {
                out.push(format!("plan_wipe:wipe guest state on sign-out {}; wiping is a session-leg plan, the panel never deletes another user's state", s.pref("wipe_on_signout")));
                preview(&mut out, "scoped guest wipe executes in host_exec with a file-list-bound confirm token; this plan row wiped nothing");
            }
            (PanelKind::GuestSession, "privacy-plan") => {
                out.push("plan_privacy:no credential is handled here; account labels are redacted for agents and guest isolation cannot be weakened by an agent".into());
                preview(&mut out, "no credential was read or stored");
            }
            (PanelKind::Oobe, "steps-plan") => {
                out.push(format!("plan_steps:language, keyboard, network, account, privacy, apps, finish; current {}; completed {}", s.pref("current_step"), s.pref("completed")));
                preview(
                    &mut out,
                    "the installer/OOBE session leg runs the real steps",
                );
            }
            (PanelKind::Oobe, "resume-plan") => {
                out.push(format!("plan_resume:progress {}% persists; resume on boot {}; an interrupted setup resumes at {} and never blocks existing users", s.pref("progress_pct"), s.pref("resume_on_boot"), s.pref("current_step")));
                preview(&mut out, "no session was started or resumed");
            }
            (PanelKind::Oobe, "privacy-plan") => {
                out.push(format!("plan_privacy:privacy reviewed {}; diagnostics {}, location {}, advertising {}, tailored {}; the privacy step is never skippable", s.pref("privacy_reviewed"), s.pref("diagnostics"), s.pref("location_enabled"), s.pref("advertising_id"), s.pref("tailored_experiences")));
                preview(&mut out, "no privacy choice was applied");
            }
            (PanelKind::Oobe, "account-plan") => {
                out.push(format!("plan_account:account setup {}; presence flag only, the account step handles credentials in the session leg, never here", s.pref("account_setup")));
                preview(
                    &mut out,
                    "no account was created and no credential was handled",
                );
            }
            (PanelKind::Oobe, "network-plan") => {
                out.push(format!("plan_network:network setup {}; joining a network happens in the session leg and links to Network afterwards", s.pref("network_setup")));
                preview(&mut out, "no network was joined");
            }
            (PanelKind::Oobe, "finish-plan") => {
                out.push(format!("plan_finish:finish needs the privacy step done; app suggestions {}; completion is stored so setup does not run again", s.pref("app_suggestions")));
                preview(&mut out, "setup was not finished");
            }
            _ => {
                out.push(format!(
                    "execution:refused: unknown {} plan {what:?}",
                    self.kind.name()
                ));
            }
        }
        out
    }

    pub fn apply(&mut self, action: PanelAction, allow_loosen: bool) -> SurfaceOutcome {
        let kind = self.kind;
        let name = kind.name();
        if let Some(e) = &self.load_error {
            return SurfaceOutcome::refused(format!("{name} write refused: {e}"));
        }
        let mut next = self.state.clone();
        let result: Result<String, String> = (|| match &action {
            PanelAction::Set { key, value } => apply_set(kind, &mut next, key, value, allow_loosen),
            PanelAction::Add { value } => {
                if !allow_loosen {
                    return Err(refuse_loosen(name, "adding panel entries"));
                }
                apply_add(kind, &mut next, value)
            }
            PanelAction::Remove { value } => {
                if !allow_loosen
                    && !matches!(
                        kind,
                        PanelKind::Clipboard
                            | PanelKind::StartRecs
                            | PanelKind::NotifGroups
                            | PanelKind::SessionPower
                            | PanelKind::WindowRules
                            | PanelKind::A11yShortcuts
                            | PanelKind::Extensions
                    )
                {
                    return Err(refuse_loosen(name, "removing panel entries"));
                }
                apply_remove(kind, &mut next, value)
            }
            PanelAction::Move { value, delta } => {
                if !allow_loosen {
                    return Err(refuse_loosen(name, "reordering the panel"));
                }
                apply_move(kind, &mut next, value, *delta)
            }
            PanelAction::Clear { value } => {
                if matches!(
                    kind,
                    PanelKind::Clipboard | PanelKind::StartRecs | PanelKind::LayoutBackup
                ) && value != "confirm-clear"
                {
                    return Err(format!(
                        "{name} clear-all refused: re-run with the confirm-clear token"
                    ));
                }
                if !allow_loosen
                    && !matches!(
                        kind,
                        PanelKind::Clipboard
                            | PanelKind::StartRecs
                            | PanelKind::NotifGroups
                            | PanelKind::SessionPower
                            | PanelKind::WindowRules
                    )
                {
                    return Err(refuse_loosen(name, "clearing the panel"));
                }
                if matches!(
                    kind,
                    PanelKind::TaskView
                        | PanelKind::Greeter
                        | PanelKind::Flyout
                        | PanelKind::Oobe
                        | PanelKind::SearchProviders
                        | PanelKind::InputMethod
                        | PanelKind::Kiosk
                        | PanelKind::Diagnostics
                        | PanelKind::A11yShortcuts
                        | PanelKind::Extensions
                        | PanelKind::HostLegs
                        | PanelKind::StateRepair
                        | PanelKind::Consistency
                        | PanelKind::PerfBudget
                        | PanelKind::GuestSession
                ) {
                    return Err(format!(
                        "{name} clear refused: at least one {} must remain; remove entries one at a time or reset",
                        match kind { PanelKind::TaskView => "desktop", PanelKind::Greeter => "user", PanelKind::Flyout => "device", PanelKind::SearchProviders => "provider (disable providers instead)", PanelKind::InputMethod => "input method (disable methods instead)", PanelKind::Kiosk => "kiosk app (kiosk cannot be cleared)", PanelKind::Diagnostics => "component (diagnostics cannot be cleared)", PanelKind::A11yShortcuts => "shortcut (disable shortcuts instead)", PanelKind::Extensions => "extension (inventory cannot be cleared)", PanelKind::HostLegs => "host leg (registry cannot be cleared)", PanelKind::StateRepair => "state file (repair inventory cannot be cleared)", PanelKind::Consistency => "surface (audit inventory cannot be cleared)", PanelKind::PerfBudget => "budget (budgets cannot be cleared)", PanelKind::GuestSession => "account (accounts cannot be cleared)", _ => "step" }
                    ));
                }
                let n = match kind {
                    PanelKind::PrintQueue => {
                        // Clear only finished jobs; active work stays.
                        let before = next.items.len();
                        next.items.retain(|i| i.split(':').nth(2) != Some("done"));
                        before - next.items.len()
                    }
                    PanelKind::Emoji => {
                        let before = next.items.len();
                        next.items.retain(|i| i.starts_with("fav:"));
                        before - next.items.len()
                    }
                    PanelKind::SessionPower => {
                        // Clear restore entries; actions/users stay.
                        let before = next.items.len();
                        next.items
                            .retain(|i| i.split(':').nth(2) != Some("restore"));
                        before - next.items.len()
                    }
                    PanelKind::TrayOverflow => {
                        // Clear jump-list entries; tray icons stay.
                        let before = next.items.len();
                        next.items.retain(|i| i.split(':').nth(1) != Some("jump"));
                        before - next.items.len()
                    }
                    _ => {
                        let n = next.items.len();
                        next.items.clear();
                        n
                    }
                };
                Ok(format!("{name} cleared {n} entr(ies) stored"))
            }
            PanelAction::Reset => {
                if !allow_loosen {
                    return Err(refuse_loosen(name, "reset"));
                }
                next = PanelState::default_for(kind);
                Ok(format!("{name} panel reset stored"))
            }
        })();
        match result {
            Err(e) => SurfaceOutcome::refused(e),
            Ok(message) => {
                if let Some(roots) = &self.roots {
                    let path = state_file(roots, kind.module());
                    if let Err(e) = write_atomic_0600(&path, &next.to_text(kind)) {
                        return SurfaceOutcome::refused(format!("{name} write refused: {e}"));
                    }
                    self.state = next;
                    SurfaceOutcome::applied(format!(
                        "{message}; saved (atomic, 0600); {}",
                        kind.owed()
                    ))
                } else {
                    self.state = next;
                    SurfaceOutcome::applied(format!("{message}; {}", kind.owed()))
                }
            }
        }
    }
}

fn refuse_loosen(name: &str, what: &str) -> String {
    format!("{name} {what} refused for agents: tighten-only, the user does this in the shell panel")
}

fn discoverability_rank(v: &str) -> i64 {
    match v {
        "contacts" => 1,
        "everyone" => 2,
        _ => 0,
    }
}
fn notification_rank(v: &str) -> i64 {
    match v {
        "count" => 1,
        "preview" => 2,
        _ => 0,
    }
}

fn safe_search_rank(v: &str) -> i64 {
    match v {
        "moderate" => 1,
        "off" => 2,
        _ => 0,
    }
}

fn apply_set(
    kind: PanelKind,
    state: &mut PanelState,
    key: &str,
    value: &str,
    allow_loosen: bool,
) -> Result<String, String> {
    let name = kind.name();
    // Item-scoped sets.
    if let Some((scope, target)) = key.split_once(':') {
        match (kind, scope) {
            (PanelKind::Widgets, "size") | (PanelKind::Widgets, "refresh") => {
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} {scope} refused: no widget {target:?} on the board")
                    })?;
                let p: Vec<&str> = item.split(':').collect();
                let candidate = if scope == "size" {
                    format!("{}:{}:{}", p[0], value, p[2])
                } else {
                    format!("{}:{}:{}", p[0], p[1], value)
                };
                *item = validate_item(kind, &candidate)?;
                return Ok(format!("{name} widget {target} {scope} stored: {value}"));
            }
            (PanelKind::Clipboard, "pin") => {
                if !matches!(value, "true" | "false") {
                    return Err(format!("{name} pin refused: expected true or false"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} pin refused: no entry {target:?}"))?;
                let p: Vec<&str> = item.splitn(7, ':').collect();
                *item = format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    p[0], p[1], p[2], value, p[4], p[5], p[6]
                );
                return Ok(format!("{name} entry {target} pinned stored: {value}"));
            }
            (PanelKind::Emoji, "fav") => {
                if !matches!(value, "true" | "false") {
                    return Err(format!("{name} fav refused: expected true or false"));
                }
                let record = format!("fav:{target}");
                validate_item(kind, &record)?;
                state.items.retain(|i| i != &record);
                if value == "true" {
                    state.items.push(record);
                }
                return Ok(format!("{name} favourite {target} stored: {value}"));
            }
            (PanelKind::TaskView, "rename") | (PanelKind::TaskView, "wallpaper") => {
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no desktop {target:?}"))?;
                let p: Vec<&str> = item.split(':').collect();
                let candidate = if scope == "rename" {
                    if value.contains(':') {
                        return Err(format!("{name} rename refused: names cannot contain ':'"));
                    }
                    format!("{}:{}:{}:{}", p[0], value, p[2], p[3])
                } else {
                    format!("{}:{}:{}:{}", p[0], p[1], p[2], value)
                };
                *item = validate_item(kind, &candidate)?;
                return Ok(format!("{name} desktop {target} {scope} stored"));
            }
            (PanelKind::QuickEdit, "state") => {
                if !allow_loosen && value == "on" {
                    return Err(refuse_loosen(name, "turning a tile on"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} state refused: no tile {target:?} on the grid")
                    })?;
                *item = validate_item(kind, &format!("{target}:{value}"))?;
                return Ok(format!("{name} tile {target} state stored: {value}"));
            }
            (PanelKind::Share, "target") => {
                if !allow_loosen && value == "available" {
                    return Err(refuse_loosen(name, "enabling a share target"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} target refused: no share target {target:?}"))?;
                let p: Vec<&str> = item.split(':').collect();
                *item = validate_item(kind, &format!("{}:{}:{}", p[0], p[1], value))?;
                return Ok(format!("{name} target {target} stored: {value}"));
            }
            (PanelKind::Greeter, "role") => {
                if !allow_loosen {
                    return Err(refuse_loosen(name, "changing a user role"));
                }
                let admins = state
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(2) == Some("admin"))
                    .count();
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} role refused: no user {target:?}"))?;
                let p: Vec<&str> = item.split(':').collect();
                if p[2] == "admin" && value != "admin" && admins <= 1 {
                    return Err(format!(
                        "{name} role refused: the last admin cannot be demoted"
                    ));
                }
                *item = validate_item(kind, &format!("{}:{}:{}:{}", p[0], p[1], value, p[3]))?;
                return Ok(format!("{name} user {target} role stored: {value}"));
            }

            (PanelKind::PrintQueue, "status")
            | (PanelKind::PrintQueue, "copies")
            | (PanelKind::PrintQueue, "duplex")
            | (PanelKind::PrintQueue, "colour") => {
                if !allow_loosen && scope == "status" && value != "paused" {
                    return Err(refuse_loosen(
                        name,
                        "resuming or printing a job (agents may only pause)",
                    ));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} {scope} refused: no job {target:?} in the queue")
                    })?;
                let p: Vec<&str> = item.split(':').collect();
                if !allow_loosen && scope == "copies" {
                    let new: i64 = value.parse().unwrap_or(i64::MAX);
                    let old: i64 = p[4].parse().unwrap_or(0);
                    if new > old {
                        return Err(refuse_loosen(name, "raising copies"));
                    }
                }
                if scope == "status" && p[2] == "done" && value != "done" {
                    return Err(format!(
                        "{name} status refused: a done job cannot change state; add a new job"
                    ));
                }
                let candidate = match scope {
                    "status" => format!(
                        "{}:{}:{}:{}:{}:{}:{}:{}",
                        p[0], p[1], value, p[3], p[4], p[5], p[6], p[7]
                    ),
                    "copies" => format!(
                        "{}:{}:{}:{}:{}:{}:{}:{}",
                        p[0], p[1], p[2], p[3], value, p[5], p[6], p[7]
                    ),
                    "duplex" => format!(
                        "{}:{}:{}:{}:{}:{}:{}:{}",
                        p[0], p[1], p[2], p[3], p[4], value, p[6], p[7]
                    ),
                    _ => format!(
                        "{}:{}:{}:{}:{}:{}:{}:{}",
                        p[0], p[1], p[2], p[3], p[4], p[5], value, p[7]
                    ),
                };
                *item = validate_item(kind, &candidate)?;
                return Ok(format!("{name} job {target} {scope} stored: {value} (plan until the CUPS leg confirms)"));
            }
            (PanelKind::Flyout, "level") | (PanelKind::Flyout, "state") => {
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} {scope} refused: no flyout device {target:?}")
                    })?;
                let p: Vec<&str> = item.split(':').collect();
                if !allow_loosen && scope == "level" {
                    let new: i64 = value.parse().unwrap_or(i64::MAX);
                    let old: i64 = p[3].parse().unwrap_or(0);
                    if new > old {
                        return Err(refuse_loosen(name, "raising a flyout level"));
                    }
                }
                if !allow_loosen && scope == "state" && matches!(value, "on" | "connected") {
                    return Err(refuse_loosen(
                        name,
                        "turning a flyout device on or connecting it",
                    ));
                }
                let candidate = if scope == "level" {
                    format!("{}:{}:{}:{}:{}", p[0], p[1], p[2], value, p[4])
                } else {
                    format!("{}:{}:{}:{}:{}", p[0], p[1], p[2], p[3], value)
                };
                *item = validate_item(kind, &candidate)?;
                return Ok(format!("{name} device {target} {scope} stored: {value}"));
            }
            (PanelKind::DesktopMenu, "state") => {
                if !allow_loosen && value == "shown" {
                    return Err(refuse_loosen(name, "showing a context-menu entry"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} state refused: no menu entry {target:?}"))?;
                let p: Vec<&str> = item.split(':').collect();
                *item = validate_item(kind, &format!("{}:{}:{}:{}", p[0], p[1], p[2], value))?;
                return Ok(format!("{name} entry {target} stored: {value}"));
            }

            (PanelKind::StartRecs, "reason") => {
                if !allow_loosen {
                    return Err(refuse_loosen(name, "changing a recommendation reason"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} reason refused: no recommendation {target:?}")
                    })?;
                let p: Vec<&str> = item.split(':').collect();
                *item = validate_item(
                    kind,
                    &format!("{}:{}:{}:{}:{}:{}", p[0], p[1], p[2], value, p[4], p[5]),
                )?;
                return Ok(format!(
                    "{name} recommendation {target} reason stored: {value} (heuristic)"
                ));
            }
            (PanelKind::TrayOverflow, "visibility") | (PanelKind::TrayOverflow, "badge") => {
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no tray icon {target:?}"))?;
                let p: Vec<&str> = item.split(':').collect();
                if !allow_loosen && scope == "visibility" && value == "always" && p[4] == "true" {
                    return Err(refuse_loosen(
                        name,
                        "always-showing a sensitive tray indicator",
                    ));
                }
                if !allow_loosen && scope == "badge" {
                    return Err(refuse_loosen(name, "setting a badge count"));
                }
                let candidate = if scope == "visibility" {
                    format!("{}:{}:{}:{}:{}:{}", p[0], p[1], p[2], value, p[4], p[5])
                } else {
                    format!("{}:{}:{}:{}:{}:{}", p[0], p[1], p[2], p[3], p[4], value)
                };
                *item = validate_item(kind, &candidate)?;
                return Ok(format!("{name} icon {target} {scope} stored: {value}"));
            }
            (PanelKind::NotifGroups, "priority")
            | (PanelKind::NotifGroups, "expanded")
            | (PanelKind::NotifGroups, "breakthrough") => {
                if !allow_loosen && scope == "breakthrough" && value == "true" {
                    return Err(refuse_loosen(name, "enabling notification breakthrough"));
                }
                if !allow_loosen && scope == "priority" && value == "critical" {
                    return Err(refuse_loosen(name, "raising a group to critical priority"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} {scope} refused: no notification group {target:?}")
                    })?;
                let p: Vec<&str> = item.split(':').collect();
                let candidate = match scope {
                    "priority" => format!(
                        "{}:{}:{}:{}:{}:{}:{}",
                        p[0], p[1], value, p[3], p[4], p[5], p[6]
                    ),
                    "expanded" => format!(
                        "{}:{}:{}:{}:{}:{}:{}",
                        p[0], p[1], p[2], p[3], value, p[5], p[6]
                    ),
                    _ => format!(
                        "{}:{}:{}:{}:{}:{}:{}",
                        p[0], p[1], p[2], p[3], p[4], value, p[6]
                    ),
                };
                *item = validate_item(kind, &candidate)?;
                return Ok(format!("{name} group {target} {scope} stored: {value}"));
            }
            (PanelKind::SearchProviders, "enabled") | (PanelKind::SearchProviders, "cap") => {
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} {scope} refused: no search provider {target:?}")
                    })?;
                let p: Vec<&str> = item.split(':').collect();
                if !allow_loosen && scope == "enabled" && value == "true" && p[1] == "web" {
                    return Err(refuse_loosen(name, "enabling the web search provider"));
                }
                if !allow_loosen && scope == "cap" {
                    let new: i64 = value.parse().unwrap_or(i64::MAX);
                    let old: i64 = p[4].parse().unwrap_or(0);
                    if new > old {
                        return Err(refuse_loosen(name, "raising a provider result cap"));
                    }
                }
                let candidate = if scope == "enabled" {
                    format!("{}:{}:{}:{}:{}", p[0], p[1], p[2], value, p[4])
                } else {
                    format!("{}:{}:{}:{}:{}", p[0], p[1], p[2], p[3], value)
                };
                *item = validate_item(kind, &candidate)?;
                return Ok(format!("{name} provider {target} {scope} stored: {value}"));
            }

            (PanelKind::SessionPower, "visibility") | (PanelKind::SessionPower, "confirm") => {
                let idx = if scope == "visibility" { 3 } else { 4 };
                if !allow_loosen && scope == "confirm" && value == "no" {
                    return Err(refuse_loosen(name, "dropping a power confirmation"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| {
                        format!("{name} {scope} refused: no session entry {target:?}")
                    })?;
                if !allow_loosen
                    && scope == "visibility"
                    && value == "shown"
                    && item.split(':').nth(5) == Some("true")
                {
                    return Err(refuse_loosen(name, "showing a sensitive restore entry"));
                }
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} entry {target} {scope} stored: {value} (plan only)"
                ));
            }
            (PanelKind::WindowRules, "desktop")
            | (PanelKind::WindowRules, "ontop")
            | (PanelKind::WindowRules, "opacity")
            | (PanelKind::WindowRules, "focus")
            | (PanelKind::WindowRules, "enabled") => {
                let idx = match scope {
                    "desktop" => 2,
                    "ontop" => 3,
                    "opacity" => 4,
                    "focus" => 5,
                    _ => 6,
                };
                if !allow_loosen
                    && ((scope == "ontop" && value == "true")
                        || (scope == "enabled" && value == "true")
                        || matches!(scope, "desktop" | "focus"))
                {
                    return Err(refuse_loosen(name, "enabling or retargeting a window rule"));
                }
                let floor: i64 = state.pref("opacity_floor").parse().unwrap_or(70);
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no window rule {target:?}"))?;
                if !allow_loosen && scope == "opacity" {
                    let new: i64 = value.parse().unwrap_or(i64::MAX);
                    let old: i64 = item.split(':').nth(4).unwrap_or("0").parse().unwrap_or(0);
                    if new < old {
                        return Err(refuse_loosen(name, "making a window more transparent"));
                    }
                }
                if scope == "opacity" {
                    let new: i64 = value.parse().unwrap_or(-1);
                    if new < floor {
                        return Err(format!("{name} opacity={value} is out of bounds (floor {floor}..=100); refusing, not clamping"));
                    }
                }
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} rule {target} {scope} stored: {value} (plan only)"
                ));
            }
            (PanelKind::InputMethod, "enabled") | (PanelKind::InputMethod, "perapp") => {
                let idx = if scope == "enabled" { 3 } else { 4 };
                if !allow_loosen && value == "true" {
                    return Err(refuse_loosen(
                        name,
                        "enabling an input method or per-app memory",
                    ));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no input method {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} method {target} {scope} stored: {value} (plan only)"
                ));
            }
            (PanelKind::LayoutBackup, "verified") => {
                if !allow_loosen && value == "true" {
                    return Err(refuse_loosen(name, "marking a layout snapshot verified"));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} verified refused: no snapshot {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[5] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} snapshot {target} verified stored: {value} (counts only)"
                ));
            }
            (PanelKind::Kiosk, "allowed") => {
                if !allow_loosen && value == "true" {
                    return Err(refuse_loosen(name, "allowing a kiosk app"));
                }
                if value == "false"
                    && state
                        .items
                        .iter()
                        .filter(|i| i.split(':').nth(2) == Some("true"))
                        .count()
                        <= 1
                    && state.items.iter().any(|i| {
                        i.split(':').next() == Some(target) && i.split(':').nth(2) == Some("true")
                    })
                {
                    return Err(format!(
                        "{name} allowed refused: at least one allowed app must remain"
                    ));
                }
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} allowed refused: no kiosk app {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[2] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} app {target} allowed stored: {value} (model only)"
                ));
            }
            (PanelKind::Diagnostics, "status") | (PanelKind::Diagnostics, "health") => {
                if !allow_loosen {
                    return Err(refuse_loosen(
                        name,
                        "setting diagnostics health (agents cannot fake a healthy report)",
                    ));
                }
                let idx = if scope == "status" { 2 } else { 4 };
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no component {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} component {target} {scope} stored: {value} (estimate)"
                ));
            }
            (PanelKind::A11yShortcuts, "enabled") | (PanelKind::A11yShortcuts, "binding") => {
                if !allow_loosen && (scope == "binding" || value == "true") {
                    return Err(refuse_loosen(
                        name,
                        "enabling or rebinding an accessibility shortcut",
                    ));
                }
                let idx = if scope == "enabled" { 3 } else { 2 };
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no shortcut {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} shortcut {target} {scope} stored: {value} (plan only)"
                ));
            }
            (PanelKind::Extensions, "enabled")
            | (PanelKind::Extensions, "trust")
            | (PanelKind::Extensions, "caps") => {
                if !allow_loosen
                    && ((scope == "enabled" && value == "true")
                        || scope == "trust"
                        || (scope == "caps" && value != "none"))
                {
                    return Err(refuse_loosen(
                        name,
                        "enabling an extension, changing trust or granting capabilities",
                    ));
                }
                let host_on = state.pref("enabled") == "true";
                let signature_required = state.pref("require_signature") == "true";
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no extension {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                match scope {
                    "enabled" => {
                        if !matches!(value, "true" | "false") {
                            return Err(format!("{name} enabled refused: expected true or false"));
                        }
                        if value == "true" {
                            if !host_on {
                                return Err(format!(
                                    "{name} enabled refused: the extension host is off; the user enables the host first"
                                ));
                            }
                            if signature_required && p[4] != "signed" {
                                return Err(format!(
                                    "{name} enabled refused: signature required and this extension is {}",
                                    p[4]
                                ));
                            }
                        }
                        p[3] = if value == "true" {
                            "enabled".into()
                        } else {
                            "disabled".into()
                        };
                    }
                    "trust" => p[4] = value.to_string(),
                    _ => p[5] = value.to_string(),
                }
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} extension {target} {scope} stored: {value} (manifest only, nothing executed)"
                ));
            }
            (PanelKind::HostLegs, "health")
            | (PanelKind::HostLegs, "fallback")
            | (PanelKind::HostLegs, "probe") => {
                if !allow_loosen && matches!(scope, "health" | "probe") {
                    return Err(refuse_loosen(
                        name,
                        "setting leg health or probe kind (agents cannot fake health or execute probes)",
                    ));
                }
                let rank = |v: &str| match v {
                    "block" => 2,
                    "ask" => 1,
                    _ => 0,
                };
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no host leg {target:?}"))?;
                if !allow_loosen && scope == "fallback" {
                    let old = item.split(':').nth(3).unwrap_or("degrade");
                    if rank(value) < rank(old) {
                        return Err(refuse_loosen(name, "weakening a leg fallback"));
                    }
                }
                let idx = match scope {
                    "health" => 2,
                    "fallback" => 3,
                    _ => 4,
                };
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} leg {target} {scope} stored: {value} (plan data only)"
                ));
            }
            (PanelKind::StateRepair, "status") | (PanelKind::StateRepair, "action") => {
                if !allow_loosen && (scope == "status" || value != "scan") {
                    return Err(refuse_loosen(
                        name,
                        "setting state-file status or choosing a repair (agents cannot fake integrity or execute repairs/resets)",
                    ));
                }
                let idx = if scope == "status" { 3 } else { 4 };
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no state file {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} statefile {target} {scope} stored: {value} (plan only)"
                ));
            }
            (PanelKind::Consistency, "severity") | (PanelKind::Consistency, "seams") => {
                if !allow_loosen {
                    return Err(refuse_loosen(
                        name,
                        "setting finding severity or seam count (agents cannot fake a clean audit)",
                    ));
                }
                let idx = if scope == "severity" { 3 } else { 2 };
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no surface {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} surface {target} {scope} stored: {value} (report only)"
                ));
            }
            (PanelKind::PerfBudget, "memory")
            | (PanelKind::PerfBudget, "cpu")
            | (PanelKind::PerfBudget, "startup")
            | (PanelKind::PerfBudget, "status") => {
                if !allow_loosen {
                    return Err(refuse_loosen(
                        name,
                        "setting budget estimates or status (agents cannot fake measurements)",
                    ));
                }
                let idx = match scope {
                    "memory" => 2,
                    "cpu" => 3,
                    "startup" => 4,
                    _ => 5,
                };
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no budget {target:?}"))?;
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} budget {target} {scope} stored: {value} (estimate)"
                ));
            }
            (PanelKind::GuestSession, "state") | (PanelKind::GuestSession, "isolation") => {
                let guest_on = state.pref("guest_sessions") == "true";
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} {scope} refused: no account {target:?}"))?;
                if !allow_loosen {
                    let is_guest = item.split(':').nth(2) == Some("guest");
                    if (scope == "state" && value != "disabled" && is_guest)
                        || (scope == "isolation" && value == "shared")
                    {
                        return Err(refuse_loosen(
                            name,
                            "enabling a guest session or weakening isolation",
                        ));
                    }
                }
                if scope == "state"
                    && value != "disabled"
                    && item.split(':').nth(2) == Some("guest")
                    && !guest_on
                {
                    return Err(format!(
                        "{name} state refused: guest sessions are off; the user enables them first"
                    ));
                }
                let idx = if scope == "state" { 4 } else { 3 };
                let mut p: Vec<String> = item.split(':').map(str::to_string).collect();
                p[idx] = value.to_string();
                *item = validate_item(kind, &p.join(":"))?;
                return Ok(format!(
                    "{name} account {target} {scope} stored: {value} (plan only)"
                ));
            }
            (PanelKind::Oobe, "state") => {
                if target == "privacy" && value == "skipped" {
                    return Err(format!(
                        "{name} state refused: the privacy step is never skippable"
                    ));
                }
                if !allow_loosen && matches!(value, "done" | "skipped" | "current") {
                    return Err(refuse_loosen(name, "settling or skipping a first-run step (privacy steps are never agent-skippable)"));
                }
                let privacy_done = state.items.iter().any(|i| {
                    i.split(':').next() == Some("privacy") && i.split(':').nth(2) == Some("done")
                });
                let item = state
                    .items
                    .iter_mut()
                    .find(|i| i.split(':').next() == Some(target))
                    .ok_or_else(|| format!("{name} state refused: no first-run step {target:?}"))?;
                let p: Vec<&str> = item.split(':').collect();
                if value == "skipped" && p[3] != "yes" {
                    return Err(format!(
                        "{name} state refused: step {target} is not skippable"
                    ));
                }
                if target == "finish" && value == "done" && !privacy_done {
                    return Err(format!(
                        "{name} state refused: finish needs the privacy step done first"
                    ));
                }
                *item = validate_item(kind, &format!("{}:{}:{}:{}", p[0], p[1], value, p[3]))?;
                return Ok(format!("{name} step {target} stored: {value}"));
            }
            _ => {
                return Err(format!(
                    "{name} key {key:?} refused: unknown scoped key for this panel"
                ))
            }
        }
    }
    let canonical = validate_pref(kind, key, value)?;
    if !allow_loosen {
        let old = state.pref(key).to_string();
        let enabling = canonical == "true"
            && old != "true"
            && matches!(
                key,
                "open_on_hover"
                    | "show_news"
                    | "history_enabled"
                    | "sync_enabled"
                    | "auto_copy"
                    | "auto_save"
                    | "include_cursor"
                    | "recording_audio"
                    | "show_timeline"
                    | "show_all_desktops"
                    | "thumbnail_labels"
                    | "per_desktop_wallpaper"
                    | "edit_mode"
                    | "nearby_enabled"
                    | "show_users"
                    | "show_media"
                    | "show_widgets"
                    | "power_menu"
                    | "sharing_enabled"
                    | "notify_done"
                    | "notify_error"
                    | "vpn_enabled"
                    | "network_discoverable"
                    | "spatial_audio"
                    | "show_battery_pct"
                    | "show_system_icons"
                    | "show_this_pc"
                    | "show_user_folder"
                    | "show_network"
                    | "context_menu_enabled"
                    | "new_file_templates"
                    | "show_hidden_files"
                    | "auto_arrange"
                    | "align_to_grid"
                    | "location_enabled"
                    | "advertising_id"
                    | "tailored_experiences"
                    | "app_suggestions"
                    | "privacy_reviewed"
                    | "completed"
                    | "pin_option"
                    | "biometric_option"
                    | "smartcard_option"
                    | "show_apps"
                    | "show_files"
                    | "show_websites"
                    | "show_recent"
                    | "show_most_used"
                    | "show_pinned_folders"
                    | "reason_labels"
                    | "overflow_enabled"
                    | "show_labels"
                    | "show_badges"
                    | "show_on_all_monitors"
                    | "jump_lists_enabled"
                    | "attention_flash"
                    | "grouping_enabled"
                    | "banner_actions"
                    | "critical_breakthrough"
                    | "show_previews"
                    | "enabled"
                    | "web_enabled"
                    | "show_highlights"
                    | "show_tips"
                    | "show_recent_searches"
                    | "fast_user_switching"
                    | "show_switch_user"
                    | "session_restore"
                    | "restore_sensitive_apps"
                    | "restore_on_signin"
                    | "show_user_picture"
                    | "remember_position"
                    | "remember_size"
                    | "apply_on_launch"
                    | "snap_to_desktop"
                    | "per_app_memory"
                    | "show_indicator"
                    | "prediction"
                    | "include_start"
                    | "include_taskbar"
                    | "include_widgets"
                    | "include_desktops"
                    | "include_panels"
                    | "auto_backup"
                    | "allow_usb"
                    | "allow_network"
                    | "counters_enabled"
                    | "health_check_on_start"
                    | "high_contrast"
                    | "sticky_keys"
                    | "show_hints"
                    | "auto_update"
                    | "auto_repair"
                    | "guest_sessions"
                    | "shared_device"
                    | "allow_switching"
            );
        let weakening = canonical == "false"
            && old == "true"
            && matches!(
                key,
                "mask_sensitive"
                    | "confirm_clear"
                    | "require_pin"
                    | "require_qr_confirm"
                    | "accessibility_shortcuts"
                    | "show_sliders"
                    | "persist_layout"
                    | "pause_all"
                    | "airplane_mode"
                    | "battery_saver"
                    | "resume_on_boot"
                    | "password_option"
                    | "clear_on_signout"
                    | "quiet_hours_enabled"
                    | "confirm_signout"
                    | "confirm_restart"
                    | "confirm_shutdown"
                    | "lock_on_sleep"
                    | "exit_requires_admin"
                    | "lockdown_taskbar"
                    | "lockdown_start"
                    | "lockdown_settings"
                    | "lockdown_shortcuts"
                    | "conflict_check"
                    | "export_redacted"
                    | "estimate_labels"
                    | "require_signature"
                    | "install_requires_confirm"
                    | "journal_enabled"
                    | "confirm_before_execute"
                    | "redact_journal"
                    | "backup_before_repair"
                    | "confirm_reset"
                    | "scan_on_start"
                    | "schema_registry"
                    | "include_gallery"
                    | "include_i18n"
                    | "include_agent"
                    | "orphan_scan"
                    | "warn_on_exceed"
                    | "isolate_state"
                    | "wipe_on_signout"
                    | "link_session_power"
            );
        let growing = matches!(
            key,
            "max_entries"
                | "retention_days"
                | "max_entry_kb"
                | "recent_cap"
                | "timeline_days"
                | "brightness_pct"
                | "volume_pct"
                | "volume_cap_pct"
                | "keep_done_days"
                | "max_jobs"
                | "paper_warn_sheets"
                | "data_usage_warn_gb"
                | "icon_spacing_px"
                | "progress_pct"
                | "max_transfer_mb"
                | "max_items"
                | "jump_recent_max"
                | "max_groups"
                | "max_results"
                | "idle_lock_minutes"
                | "candidate_count"
                | "retention_count"
                | "magnifier_level"
                | "narrator_rate"
                | "idle_reset_minutes"
                | "max_extensions"
                | "journal_retention_days"
                | "timeout_secs"
                | "retention_backups"
                | "max_findings"
                | "memory_budget_mb"
                | "startup_budget_ms"
                | "frame_budget_ms"
                | "cpu_warn_pct"
                | "memory_warn_pct"
                | "guest_storage_mb"
                | "session_timeout_minutes"
        ) && canonical.parse::<i64>().unwrap_or(0) > old.parse::<i64>().unwrap_or(0);
        let exposing = (key == "location_mode" && canonical != "none")
            || (key == "city" && !canonical.is_empty())
            || (key == "weather_source" && canonical == "seeded" && old == "none")
            || (key == "gif_source" && canonical == "local" && old == "none")
            || (key == "discoverability"
                && discoverability_rank(&canonical) > discoverability_rank(&old))
            || (key == "show_notifications"
                && notification_rank(&canonical) > notification_rank(&old))
            || (key == "encryption" && canonical == "preferred" && old == "required")
            || (matches!(
                key,
                "default_printer"
                    | "desktop_folder"
                    | "language"
                    | "keyboard"
                    | "current_step"
                    | "sort_by"
                    | "group_by"
                    | "icon_size"
                    | "duplex_default"
                    | "colour_default"
                    | "network_setup"
                    | "account_setup"
            ) && canonical != old)
            || (key == "diagnostics" && canonical != "off" && canonical != old)
            || (key == "layout"
                && canonical == "more-recommendations"
                && old != "more-recommendations")
            || (key == "corner_behaviour"
                && canonical == "always-show-all"
                && old != "always-show-all")
            || (matches!(
                key,
                "combine_mode"
                    | "alignment"
                    | "multi_monitor"
                    | "group_by"
                    | "sort_by"
                    | "expand_default"
                    | "web_provider"
                    | "indexing_scope"
                    | "power_menu_order"
                    | "focus_mode"
                    | "conflict_strategy"
                    | "candidate_window"
                    | "composition_mode"
                    | "switching_shortcut"
                    | "mode"
                    | "exit_gesture"
                    | "contrast_theme"
                    | "export_format"
                    | "sandbox_mode"
                    | "update_channel"
                    | "probe_mode"
                    | "fallback_mode"
                    | "quarantine_mode"
                    | "severity_floor"
                    | "guest_network"
            ) && canonical != old)
            || (key == "safe_search" && safe_search_rank(&canonical) > safe_search_rank(&old));
        if enabling || weakening || growing || exposing {
            return Err(refuse_loosen(name, &format!("setting {key}")));
        }
    }
    if kind == PanelKind::Flyout && (key == "volume_pct" || key == "volume_cap_pct") {
        let vol: i64 = if key == "volume_pct" {
            canonical.parse().unwrap_or(0)
        } else {
            state.pref("volume_pct").parse().unwrap_or(0)
        };
        let cap: i64 = if key == "volume_cap_pct" {
            canonical.parse().unwrap_or(0)
        } else {
            state.pref("volume_cap_pct").parse().unwrap_or(100)
        };
        if vol > cap {
            return Err(format!("{name} {key}={} is out of bounds (volume {vol}% over cap {cap}%); refusing, not clamping", canonical));
        }
    }
    if kind == PanelKind::SearchProviders && (key == "web_enabled" || key == "web_provider") {
        let web = if key == "web_enabled" {
            canonical.as_str()
        } else {
            state.pref("web_enabled")
        };
        let provider = if key == "web_provider" {
            canonical.as_str()
        } else {
            state.pref("web_provider")
        };
        if web == "true" && provider == "none" {
            return Err(format!(
                "{name} {key} refused: choose a web provider before enabling web search"
            ));
        }
    }
    if kind == PanelKind::NotifGroups && (key == "quiet_start_hour" || key == "quiet_end_hour") {
        let start: i64 = if key == "quiet_start_hour" {
            canonical.parse().unwrap_or(0)
        } else {
            state.pref("quiet_start_hour").parse().unwrap_or(0)
        };
        let end: i64 = if key == "quiet_end_hour" {
            canonical.parse().unwrap_or(0)
        } else {
            state.pref("quiet_end_hour").parse().unwrap_or(0)
        };
        if start == end {
            return Err(format!("{name} {key}={canonical} is out of bounds (quiet hours need distinct start and end); refusing, not clamping"));
        }
    }
    if kind == PanelKind::Oobe && key == "completed" && canonical == "true" {
        let privacy_done = state
            .items
            .iter()
            .any(|i| i.split(':').next() == Some("privacy") && i.split(':').nth(2) == Some("done"));
        if !privacy_done {
            return Err(format!(
                "{name} completed refused: the privacy step must be done before setup completes"
            ));
        }
    }
    if kind == PanelKind::Kiosk && key == "enabled" && !allow_loosen {
        return Err(refuse_loosen(
            name,
            "enabling or disabling kiosk (user/admin only)",
        ));
    }
    if kind == PanelKind::SessionPower
        && key == "restore_sensitive_apps"
        && canonical == "true"
        && state.pref("session_restore") != "true"
    {
        return Err(format!(
            "{name} restore_sensitive_apps refused: enable session restore first"
        ));
    }
    if kind == PanelKind::Kiosk && key == "enabled" && canonical == "true" {
        if state.pref("exit_requires_admin") != "true" {
            return Err(format!(
                "{name} enabled refused: kiosk exit must require an admin"
            ));
        }
        if !state
            .items
            .iter()
            .any(|i| i.split(':').nth(2) == Some("true"))
        {
            return Err(format!(
                "{name} enabled refused: at least one allowed app is required"
            ));
        }
    }
    if kind == PanelKind::Diagnostics
        && key == "counters_enabled"
        && canonical == "true"
        && state.pref("estimate_labels") != "true"
    {
        return Err(format!(
            "{name} counters_enabled refused: estimate labels must stay on"
        ));
    }
    if kind == PanelKind::Extensions && key == "max_extensions" {
        let cap: usize = canonical.parse().unwrap_or(0);
        if cap < state.items.len() {
            return Err(format!(
                "{name} max_extensions={cap} is out of bounds ({} extension(s) inventoried); refusing, not clamping",
                state.items.len()
            ));
        }
    }
    if kind == PanelKind::PerfBudget && key == "animation_mode" && !allow_loosen {
        let rank = |v: &str| match v {
            "full" => 2,
            "reduced" => 1,
            _ => 0,
        };
        if rank(&canonical) > rank(state.pref("animation_mode")) {
            return Err(refuse_loosen(name, "raising the animation mode"));
        }
    }
    if kind == PanelKind::GuestSession
        && key == "guest_sessions"
        && canonical == "true"
        && state.pref("isolate_state") != "true"
    {
        return Err(format!(
            "{name} guest_sessions refused: guest state isolation must stay on"
        ));
    }
    if kind == PanelKind::GuestSession
        && key == "isolate_state"
        && canonical == "false"
        && state.pref("guest_sessions") == "true"
    {
        return Err(format!(
            "{name} isolate_state refused: disable guest sessions before weakening isolation"
        ));
    }
    if kind == PanelKind::StateRepair
        && key == "auto_repair"
        && canonical == "true"
        && (state.pref("backup_before_repair") != "true" || state.pref("confirm_reset") != "true")
    {
        return Err(format!(
            "{name} auto_repair refused: backup-before-repair and confirm-reset must stay on"
        ));
    }
    if kind == PanelKind::HostLegs
        && key == "probe_mode"
        && canonical == "manual"
        && state.pref("confirm_before_execute") != "true"
    {
        return Err(format!(
            "{name} probe_mode refused: manual probes need confirm-before-execute"
        ));
    }
    state.set_pref(key, canonical.clone());
    let shown = if matches!(
        key,
        "city" | "save_folder" | "desktop_folder" | "default_printer"
    ) && !canonical.is_empty()
    {
        "<redacted>".to_string()
    } else {
        canonical
    };
    Ok(format!("{name} {key} stored: {shown}"))
}

fn apply_add(kind: PanelKind, state: &mut PanelState, value: &str) -> Result<String, String> {
    let name = kind.name();
    match kind {
        PanelKind::Widgets => {
            let Some((_, _, _, refresh)) = WIDGET_CATALOGUE.iter().find(|(id, ..)| *id == value)
            else {
                return Err(format!(
                    "{name} add refused: {value:?} is not a catalogue widget"
                ));
            };
            if state
                .items
                .iter()
                .any(|i| i.split(':').next() == Some(value))
            {
                return Err(format!(
                    "{name} add refused: widget {value} is already on the board"
                ));
            }
            if state.items.len() >= 24 {
                return Err(format!("{name} add refused: board is full (24 widgets)"));
            }
            state.items.push(format!("{value}:medium:{refresh}"));
            Ok(format!("{name} widget {value} added stored"))
        }
        PanelKind::Clipboard => {
            // kind:bytes:age-days:source:preview
            let parts: Vec<&str> = value.splitn(5, ':').collect();
            if parts.len() != 5 || !matches!(parts[0], "text" | "image" | "file") {
                return Err(format!(
                    "{name} add refused: use text|image|file:<bytes>:<age-days>:<normal|password-manager>:<preview>"
                ));
            }
            if parts[3] == "password-manager" {
                return Err(format!(
                    "{name} add refused: password-manager entries are never stored in history"
                ));
            }
            if parts[3] != "normal" {
                return Err(format!(
                    "{name} add refused: unknown source flag {:?}",
                    parts[3]
                ));
            }
            let bytes: u64 = parts[1]
                .parse()
                .map_err(|_| format!("{name} add refused: bytes {:?} is not a number", parts[1]))?;
            let max_kb: u64 = state.pref("max_entry_kb").parse().unwrap_or(256);
            if bytes > max_kb * 1024 {
                return Err(format!(
                    "{name} add refused: entry of {bytes} bytes is out of bounds (max {max_kb} KB); refusing, not truncating"
                ));
            }
            let age: u32 = parts[2]
                .parse()
                .map_err(|_| format!("{name} add refused: age {:?} is not a number", parts[2]))?;
            let preview = parts[4];
            if preview.chars().count() > 256 {
                return Err(format!("{name} add refused: preview over 256 characters"));
            }
            let sensitive = clipboard_sensitive(preview);
            let stored_preview = if sensitive {
                "<masked>".to_string()
            } else {
                escape_preview(preview)
            };
            let next_id = state
                .items
                .iter()
                .filter_map(|i| i.split(':').next()?.strip_prefix('c')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0)
                + 1;
            state.items.push(format!(
                "c{next_id}:{}:{}:false:{}:{}:{}",
                parts[0], bytes, sensitive, age, stored_preview
            ));
            // Cap: drop oldest unpinned beyond max_entries.
            let cap: usize = state.pref("max_entries").parse().unwrap_or(50);
            while state.items.len() > cap {
                match state
                    .items
                    .iter()
                    .position(|i| i.split(':').nth(3) != Some("true"))
                {
                    Some(pos) => {
                        state.items.remove(pos);
                    }
                    None => break,
                }
            }
            Ok(format!(
                "{name} entry c{next_id} added stored{}",
                if sensitive {
                    " (sensitive, preview masked and not persisted)"
                } else {
                    ""
                }
            ))
        }
        PanelKind::Emoji => {
            let record = format!("recent:{value}");
            validate_item(kind, &record)?;
            state.items.retain(|i| i != &record);
            state.items.insert(0, record);
            let cap: usize = state.pref("recent_cap").parse().unwrap_or(24);
            let mut seen = 0;
            state.items.retain(|i| {
                if i.starts_with("recent:") {
                    seen += 1;
                    seen <= cap
                } else {
                    true
                }
            });
            Ok(format!("{name} recent {value} stored"))
        }
        PanelKind::Snip => {
            // mode:<width>x<height>:<age-days>
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 3 {
                return Err(format!(
                    "{name} add refused: use mode:<width>x<height>:<age-days> capture metadata"
                ));
            }
            let Some((w, h)) = parts[1].split_once('x') else {
                return Err(format!(
                    "{name} add refused: dimensions {:?} are not <width>x<height>",
                    parts[1]
                ));
            };
            let next_id = state
                .items
                .iter()
                .filter_map(|i| i.split(':').next()?.strip_prefix('s')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("s{next_id}:{}:{}:{}:{}", parts[0], w, h, parts[2]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} capture s{next_id} metadata stored (no pixels)"
            ))
        }
        PanelKind::TaskView => {
            if value.is_empty() || value.contains(':') || value.chars().count() > 32 {
                return Err(format!(
                    "{name} add refused: desktop name must be 1..=32 characters without ':'"
                ));
            }
            if state.items.len() >= 16 {
                return Err(format!(
                    "{name} add refused: desktop strip is full (16 desktops)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| i.split(':').next()?.strip_prefix('d')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("d{next_id}:{value}:0:default");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!("{name} desktop d{next_id} added stored"))
        }
        PanelKind::QuickEdit => {
            if !TILE_CATALOGUE.iter().any(|(id, ..)| *id == value) {
                return Err(format!(
                    "{name} add refused: {value:?} is not a catalogue tile"
                ));
            }
            if state
                .items
                .iter()
                .any(|i| i.split(':').next() == Some(value))
            {
                return Err(format!(
                    "{name} add refused: tile {value} is already on the grid"
                ));
            }
            if state.items.len() >= 12 {
                return Err(format!("{name} add refused: tile grid is full (12 tiles)"));
            }
            state.items.push(format!("{value}:off"));
            Ok(format!(
                "{name} tile {value} added stored (off until the user turns it on)"
            ))
        }
        PanelKind::Share => {
            // id:kind:state
            validate_item(kind, value)?;
            let id = value.split(':').next().unwrap_or("");
            if state.items.iter().any(|i| i.split(':').next() == Some(id)) {
                return Err(format!("{name} add refused: target {id} already exists"));
            }
            if state.items.len() >= 32 {
                return Err(format!(
                    "{name} add refused: share sheet is full (32 targets)"
                ));
            }
            state.items.push(value.to_string());
            Ok(format!("{name} target {id} added stored"))
        }
        PanelKind::Greeter => {
            // label:role
            let Some((label, role)) = value.rsplit_once(':') else {
                return Err(format!(
                    "{name} add refused: use <label>:<admin|standard|guest>"
                ));
            };
            if label.contains(':') {
                return Err(format!("{name} add refused: labels cannot contain ':'"));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("user")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("user{next_id}:{label}:{role}:0");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} user user{next_id} added stored (presence only, no credential)"
            ))
        }

        PanelKind::PrintQueue => {
            // title:pages:copies:duplex:colour:printer (queued)
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 6 {
                return Err(format!(
                    "{name} add refused: use <title>:<pages>:<copies>:<duplex>:<colour>:<printer>"
                ));
            }
            let cap: usize = state.pref("max_jobs").parse().unwrap_or(50);
            if state.items.len() >= cap {
                return Err(format!(
                    "{name} add refused: queue is full ({cap} jobs); refusing, not dropping"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| i.split(':').next()?.strip_prefix('j')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "j{next_id}:{}:queued:{}:{}:{}:{}:{}",
                parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} job j{next_id} queued stored (plan until the CUPS leg prints)"
            ))
        }
        PanelKind::Flyout => {
            // kind:label:level:state
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 4 {
                return Err(format!("{name} add refused: use <battery|network|output|input|app>:<label>:<level>:<state>"));
            }
            if state.items.len() >= 32 {
                return Err(format!("{name} add refused: flyout is full (32 devices)"));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("dev")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "dev{next_id}:{}:{}:{}:{}",
                parts[0], parts[1], parts[2], parts[3]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!("{name} device dev{next_id} added stored"))
        }
        PanelKind::DesktopMenu => {
            // label:kind  (or a catalogue id)
            if let Some((id, label, mkind)) =
                DESKTOP_MENU_CATALOGUE.iter().find(|(id, ..)| *id == value)
            {
                if state.items.iter().any(|i| i.split(':').next() == Some(id)) {
                    return Err(format!("{name} add refused: entry {id} already exists"));
                }
                state.items.push(format!("{id}:{label}:{mkind}:shown"));
                return Ok(format!("{name} entry {id} added stored"));
            }
            let Some((label, mkind)) = value.rsplit_once(':') else {
                return Err(format!(
                    "{name} add refused: use a catalogue id or <label>:<action|template|link>"
                ));
            };
            if label.contains(':') || state.items.len() >= 32 {
                return Err(format!(
                    "{name} add refused: labels cannot contain ':' and the menu holds 32 entries"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("entry")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("entry{next_id}:{label}:{mkind}:shown");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!("{name} entry entry{next_id} added stored"))
        }

        PanelKind::StartRecs => {
            // kind:label:reason
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 3 {
                return Err(format!("{name} add refused: use <app|file|website|folder>:<label>:<recent|frequent|pinned|heuristic>"));
            }
            let cap: usize = state.pref("max_items").parse().unwrap_or(12);
            if state.items.len() >= cap.max(32) {
                return Err(format!(
                    "{name} add refused: recommendations are full; refusing, not dropping"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| i.split(':').next()?.strip_prefix('r')?.parse::<u64>().ok())
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("r{next_id}:{}:{}:{}:0:0", parts[0], parts[1], parts[2]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!("{name} recommendation r{next_id} added stored"))
        }
        PanelKind::TrayOverflow => {
            // kind:label:visibility  (tray) or jump:label:recent|pinned
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 3 {
                return Err(format!(
                    "{name} add refused: use <tray|jump>:<label>:<visibility>"
                ));
            }
            if state.items.len() >= 64 {
                return Err(format!(
                    "{name} add refused: taskbar model is full (64 entries)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("icon")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "icon{next_id}:{}:{}:{}:false:0",
                parts[0], parts[1], parts[2]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!("{name} icon icon{next_id} added stored"))
        }
        PanelKind::NotifGroups => {
            // app:priority
            let Some((label, priority)) = value.rsplit_once(':') else {
                return Err(format!(
                    "{name} add refused: use <app>:<critical|high|normal|low>"
                ));
            };
            if label.contains(':') {
                return Err(format!("{name} add refused: labels cannot contain ':'"));
            }
            let cap: usize = state.pref("max_groups").parse().unwrap_or(20);
            if state.items.len() >= cap.max(32) {
                return Err(format!(
                    "{name} add refused: notification groups are full; refusing, not dropping"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("group")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("group{next_id}:{label}:{priority}:0:collapsed:false:0");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} group group{next_id} added stored (counts only)"
            ))
        }
        PanelKind::SearchProviders => {
            // catalogue id, or kind:label:cap
            if let Some((id, label, pkind)) = SEARCH_PROVIDER_CATALOGUE
                .iter()
                .find(|(id, ..)| *id == value)
            {
                if state.items.iter().any(|i| i.split(':').next() == Some(id)) {
                    return Err(format!("{name} add refused: provider {id} already exists"));
                }
                let enabled = if *pkind == "web" { "false" } else { "true" };
                state
                    .items
                    .push(format!("{id}:{pkind}:{label}:{enabled}:5"));
                return Ok(format!("{name} provider {id} added stored"));
            }
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 3 || state.items.len() >= 16 {
                return Err(format!("{name} add refused: use a catalogue id or <kind>:<label>:<cap> (16 providers max)"));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("provider")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "provider{next_id}:{}:{}:false:{}",
                parts[0], parts[1], parts[2]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} provider provider{next_id} added stored (disabled)"
            ))
        }

        PanelKind::SessionPower => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 64 {
                return Err(format!(
                    "{name} add refused: use <action|restore|user>:<label> (64 entries max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("entry")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("entry{next_id}:{}:{}:shown:yes:false", parts[1], parts[0]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} entry entry{next_id} added stored (plan only)"
            ))
        }
        PanelKind::WindowRules => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 128 {
                return Err(format!(
                    "{name} add refused: use <app>:<desktop> (128 rules max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("rule")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "rule{next_id}:{}:{}:false:100:default:true",
                parts[0], parts[1]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} rule rule{next_id} added stored (plan only)"
            ))
        }
        PanelKind::InputMethod => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 32 {
                return Err(format!("{name} add refused: use <label>:<keyboard|ime|handwriting|emoji> (32 methods max)"));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("method")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("method{next_id}:{}:{}:false:false", parts[0], parts[1]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} method method{next_id} added stored (disabled)"
            ))
        }
        PanelKind::LayoutBackup => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 64 {
                return Err(format!("{name} add refused: use <label>:<full|start|taskbar|widgets|desktops|panels> (64 snapshots max)"));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("snap")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("snap{next_id}:{}:{}:0:0:false", parts[0], parts[1]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} snapshot snap{next_id} added stored (counts only)"
            ))
        }
        PanelKind::Kiosk => {
            if value.is_empty() || value.contains(':') || state.items.len() >= 32 {
                return Err(format!(
                    "{name} add refused: use an app label without ':' (32 apps max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("app")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("app{next_id}:{value}:false:secondary");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} app app{next_id} added stored (not allowed)"
            ))
        }
        PanelKind::Diagnostics => {
            if value.is_empty() || value.contains(':') || state.items.len() >= 64 {
                return Err(format!(
                    "{name} add refused: use a component label without ':' (64 components max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("comp")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("comp{next_id}:{value}:unknown:0:0");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} component comp{next_id} added stored (estimate)"
            ))
        }
        PanelKind::A11yShortcuts => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 64 {
                return Err(format!(
                    "{name} add refused: use <label>:<binding> (64 shortcuts max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("a11y")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "a11y{next_id}:{}:{}:false:accessibility",
                parts[0], parts[1]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} shortcut a11y{next_id} added stored (disabled)"
            ))
        }
        PanelKind::Extensions => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 64 {
                return Err(format!(
                    "{name} add refused: use <label>:<x.y.z version> (64 manifests max; added disabled, unsigned, no capabilities)"
                ));
            }
            let cap: usize = state.pref("max_extensions").parse().unwrap_or(16);
            if state.items.len() >= cap {
                return Err(format!(
                    "{name} add refused: extension cap {cap} reached; refusing, not evicting"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("ext")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "ext{next_id}:{}:{}:disabled:unsigned:none",
                parts[0], parts[1]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} extension ext{next_id} added stored (disabled, unsigned, manifest only)"
            ))
        }
        PanelKind::HostLegs => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 32 {
                return Err(format!(
                    "{name} add refused: use <label>:<dbus|command|env|file|session> (32 legs max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("leg")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("leg{next_id}:{}:unknown:degrade:{}", parts[0], parts[1]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} leg leg{next_id} added stored (health unknown, plan data only)"
            ))
        }
        PanelKind::StateRepair => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 128 {
                return Err(format!(
                    "{name} add refused: use <label>:<schema version> (128 state files max; paths never stored)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("state")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("state{next_id}:{}:{}:unknown:scan", parts[0], parts[1]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} statefile state{next_id} added stored (unknown, scan planned)"
            ))
        }
        PanelKind::Consistency => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 128 {
                return Err(format!(
                    "{name} add refused: use <label>:<missing-seam|orphan-state|duplicate-verb|i18n-parity|gallery-gap> (128 surfaces max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("surface")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("surface{next_id}:{}:0:warning:{}", parts[0], parts[1]);
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} surface surface{next_id} added stored (finding, report only)"
            ))
        }
        PanelKind::PerfBudget => {
            if value.is_empty() || value.contains(':') || state.items.len() >= 64 {
                return Err(format!(
                    "{name} add refused: use a surface label without ':' (64 budgets max)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("budget")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("budget{next_id}:{value}:0:0:0:unknown");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} budget budget{next_id} added stored (estimate unknown)"
            ))
        }
        PanelKind::GuestSession => {
            let parts: Vec<&str> = value.split(':').collect();
            if parts.len() != 2 || state.items.len() >= 32 {
                return Err(format!(
                    "{name} add refused: use <label>:<admin|standard|guest|shared> (32 accounts max; added isolated and disabled)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("account")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!(
                "account{next_id}:{}:{}:isolated:disabled",
                parts[0], parts[1]
            );
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!(
                "{name} account account{next_id} added stored (isolated, disabled, plan only)"
            ))
        }
        PanelKind::Oobe => {
            // label (optional extra step, skippable)
            if value.is_empty() || value.contains(':') || value.chars().count() > 40 {
                return Err(format!(
                    "{name} add refused: step label must be 1..=40 characters without ':'"
                ));
            }
            if state.items.len() >= 16 {
                return Err(format!(
                    "{name} add refused: first-run flow is full (16 steps)"
                ));
            }
            let next_id = state
                .items
                .iter()
                .filter_map(|i| {
                    i.split(':')
                        .next()?
                        .strip_prefix("step")?
                        .parse::<u64>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
                + 1;
            let record = format!("step{next_id}:{value}:pending:yes");
            validate_item(kind, &record)?;
            state.items.push(record);
            Ok(format!("{name} step step{next_id} added stored"))
        }
    }
}

fn apply_remove(kind: PanelKind, state: &mut PanelState, value: &str) -> Result<String, String> {
    let name = kind.name();
    if kind == PanelKind::HostLegs && matches!(value, "compositor" | "session") {
        return Err(format!(
            "{name} remove refused: the {value} leg cannot be removed from the registry"
        ));
    }
    if kind == PanelKind::GuestSession && value == "primary" {
        return Err(format!(
            "{name} remove refused: the primary account cannot be removed"
        ));
    }
    if kind == PanelKind::SessionPower && value == "lock" {
        return Err(format!(
            "{name} remove refused: the lock action cannot be removed"
        ));
    }
    if kind == PanelKind::Kiosk {
        if let Some(item) = state
            .items
            .iter()
            .find(|i| i.split(':').next() == Some(value))
        {
            if item.split(':').nth(2) == Some("true")
                && state
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(2) == Some("true"))
                    .count()
                    <= 1
            {
                return Err(format!(
                    "{name} remove refused: the last allowed kiosk app cannot be removed"
                ));
            }
        }
    }
    if kind == PanelKind::InputMethod && state.items.len() <= 1 {
        return Err(format!(
            "{name} remove refused: the last input method cannot be removed"
        ));
    }
    if kind == PanelKind::SearchProviders && value == "apps" {
        return Err(format!(
            "{name} remove refused: the apps provider cannot be removed (disable it instead)"
        ));
    }
    if kind == PanelKind::NotifGroups && value == "system" {
        return Err(format!(
            "{name} remove refused: the system group cannot be removed"
        ));
    }
    if kind == PanelKind::Oobe && matches!(value, "language" | "privacy" | "finish") {
        return Err(format!("{name} remove refused: core step {value} cannot be removed (the privacy step is never skippable)"));
    }
    if kind == PanelKind::PrintQueue {
        if let Some(item) = state
            .items
            .iter()
            .find(|i| i.split(':').next() == Some(value))
        {
            if item.split(':').nth(2) == Some("printing") {
                return Err(format!("{name} remove refused: job {value} is printing in the model; pause it first (cancel is a CUPS-leg plan)"));
            }
        }
    }
    if kind == PanelKind::TaskView && state.items.len() <= 1 {
        return Err(format!(
            "{name} remove refused: the last desktop cannot be closed"
        ));
    }
    if kind == PanelKind::Greeter {
        if state.items.len() <= 1 {
            return Err(format!(
                "{name} remove refused: the last user cannot be removed"
            ));
        }
        if let Some(item) = state
            .items
            .iter()
            .find(|i| i.split(':').next() == Some(value))
        {
            if item.split(':').nth(2) == Some("admin")
                && state
                    .items
                    .iter()
                    .filter(|i| i.split(':').nth(2) == Some("admin"))
                    .count()
                    <= 1
            {
                return Err(format!(
                    "{name} remove refused: the last admin cannot be removed"
                ));
            }
        }
    }
    let migration = if kind == PanelKind::TaskView {
        state
            .items
            .iter()
            .find(|i| i.split(':').next() == Some(value))
            .map(|i| {
                format!(
                    "; its {} window(s) migrate to the {} desktop (plan)",
                    i.split(':').nth(2).unwrap_or("0"),
                    state.pref("close_migrates_to")
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    let before = state.items.len();
    match kind {
        PanelKind::Emoji => {
            state
                .items
                .retain(|i| i != &format!("recent:{value}") && i != &format!("fav:{value}"));
        }
        _ => {
            state.items.retain(|i| i.split(':').next() != Some(value));
        }
    }
    if state.items.len() == before {
        return Err(format!("{name} remove refused: no such entry {value:?}"));
    }
    Ok(format!("{name} entry {value} removed stored{migration}"))
}

fn apply_move(
    kind: PanelKind,
    state: &mut PanelState,
    value: &str,
    delta: i64,
) -> Result<String, String> {
    let name = kind.name();
    if delta == 0 || !(-512..=512).contains(&delta) {
        return Err(format!(
            "{name} move refused: delta {delta} is out of bounds (-512..=512 excluding 0); refusing, not clamping"
        ));
    }
    let pos = state
        .items
        .iter()
        .position(|i| {
            i.split(':').next() == Some(value)
                || (kind == PanelKind::Emoji && i == &format!("recent:{value}"))
        })
        .ok_or_else(|| format!("{name} move refused: no such entry {value:?}"))?;
    let target = pos as i64 + delta;
    if target < 0 || target >= state.items.len() as i64 {
        return Err(format!(
            "{name} move refused: target position {target} is out of bounds (0..{}); refusing, not clamping",
            state.items.len().saturating_sub(1)
        ));
    }
    let item = state.items.remove(pos);
    state.items.insert(target as usize, item);
    Ok(format!(
        "{name} entry {value} moved to position {target} stored"
    ))
}

/// Shared op parsing for GUI/CLI/agent (one grammar):
/// set <key> <value> | add <value> | remove <value> |
/// move <value> <delta> | clear [confirm-clear] | reset.
pub fn parse_panel_action(
    op: &str,
    name: &str,
    value: &str,
    number: i64,
) -> Result<PanelAction, String> {
    match op {
        "set" => {
            if name.is_empty() {
                Err("set needs a key".into())
            } else {
                Ok(PanelAction::Set { key: name.to_string(), value: value.to_string() })
            }
        }
        "add" => {
            let v = if value.is_empty() { name } else { value };
            if v.is_empty() {
                Err("add needs a value".into())
            } else {
                Ok(PanelAction::Add { value: v.to_string() })
            }
        }
        "remove" => {
            let v = if value.is_empty() { name } else { value };
            if v.is_empty() {
                Err("remove needs a value".into())
            } else {
                Ok(PanelAction::Remove { value: v.to_string() })
            }
        }
        "move" => {
            let v = if value.is_empty() { name } else { value };
            if v.is_empty() {
                Err("move needs a value".into())
            } else {
                Ok(PanelAction::Move { value: v.to_string(), delta: number })
            }
        }
        "clear" => Ok(PanelAction::Clear {
            value: if value.is_empty() { name.to_string() } else { value.to_string() },
        }),
        "reset" => Ok(PanelAction::Reset),
        other => Err(format!(
            "unknown panel op {other:?}: use set|add|remove|move|clear|reset (no capture, paste, insert, share-send, unlock, credential, PIN, print-execute, cancel-execute, launch, open-file, search-execute, power, sign-out, switch-user, kiosk-exit, layout-import-execute, extension-execute, probe-execute, repair-execute, reset-execute or delete op exists)"
        )),
    }
}

impl PanelSurface {
    pub fn status_applied(&self, out: &SurfaceOutcome) -> bool {
        out.status == SurfaceStatus::Applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(key: &str, value: &str) -> PanelAction {
        PanelAction::Set {
            key: key.into(),
            value: value.into(),
        }
    }

    #[test]
    fn shell_next22_widgets_board() {
        let mut w = PanelSurface::in_memory(PanelKind::Widgets);
        assert_eq!(w.state.items.len(), 3);
        assert!(w
            .apply(
                PanelAction::Add {
                    value: "weather".into()
                },
                true
            )
            .is_applied());
        assert!(!w
            .apply(
                PanelAction::Add {
                    value: "weather".into()
                },
                true
            )
            .is_applied());
        assert!(w.apply(set("size:weather", "large"), true).is_applied());
        assert!(w.apply(set("refresh:weather", "30"), true).is_applied());
        let oob = w.apply(set("refresh:weather", "9999"), true);
        assert!(!oob.is_applied() && oob.message.contains("out of bounds"));
        assert!(w
            .apply(
                PanelAction::Move {
                    value: "weather".into(),
                    delta: -1
                },
                true
            )
            .is_applied());
        assert!(!w
            .apply(
                PanelAction::Move {
                    value: "weather".into(),
                    delta: -99
                },
                true
            )
            .is_applied());
        // Precise location and telemetry refuse for everyone.
        assert!(!w.apply(set("location_mode", "precise"), true).is_applied());
        assert!(!w.apply(set("telemetry", "true"), true).is_applied());
        assert!(w.apply(set("location_mode", "city"), true).is_applied());
        assert!(w.apply(set("city", "Bethlehem"), true).is_applied());
        // Agent tighten-only: no news, no location, no add.
        assert!(!w.apply(set("show_news", "true"), false).is_applied());
        assert!(!w.apply(set("location_mode", "city"), false).is_applied());
        assert!(!w
            .apply(
                PanelAction::Add {
                    value: "news".into()
                },
                false
            )
            .is_applied());
        assert!(w.apply(set("show_news", "false"), false).is_applied());
        // Agent rows never carry the city.
        assert!(w.agent_rows().iter().all(|r| !r.contains("Bethlehem")));
        assert!(w
            .state_rows()
            .iter()
            .any(|r| r.contains("seeded local data")));
        assert!(w
            .plan_rows("weather-plan", "")
            .iter()
            .any(|r| r.contains("no network fetch")));
    }

    #[test]
    fn shell_next22_clipboard_panel() {
        let mut c = PanelSurface::in_memory(PanelKind::Clipboard);
        assert_eq!(c.state.pref("history_enabled"), "false");
        assert!(c
            .apply(
                PanelAction::Add {
                    value: "text:12:0:normal:hello world".into()
                },
                true
            )
            .is_applied());
        // Sensitive content: masked, preview not persisted.
        let secret = "ghp_1234567890abcdefghij";
        let out = c.apply(
            PanelAction::Add {
                value: format!("text:24:0:normal:{secret}"),
            },
            true,
        );
        assert!(out.is_applied() && out.message.contains("masked"));
        assert!(c.state.items.iter().all(|i| !i.contains(secret)));
        assert!(c.state_rows().iter().all(|r| !r.contains(secret)));
        // Password-manager entries are never stored.
        assert!(!c
            .apply(
                PanelAction::Add {
                    value: "text:8:0:password-manager:hunter2x".into()
                },
                true
            )
            .is_applied());
        // Oversized entry refuses, never truncates.
        assert!(!c
            .apply(
                PanelAction::Add {
                    value: "image:999999999:0:normal:big".into()
                },
                true
            )
            .is_applied());
        // Pin, agent metadata-only rows, tighten-only toggles.
        assert!(c.apply(set("pin:c1", "true"), true).is_applied());
        assert!(c.agent_rows().iter().all(|r| !r.contains("hello world")));
        assert!(c.agent_rows().iter().any(|r| r == "entries:2"));
        assert!(!c.apply(set("history_enabled", "true"), false).is_applied());
        assert!(!c.apply(set("sync_enabled", "true"), false).is_applied());
        assert!(!c.apply(set("mask_sensitive", "false"), false).is_applied());
        assert!(!c.apply(set("max_entries", "200"), false).is_applied());
        assert!(c.apply(set("max_entries", "10"), false).is_applied());
        assert!(!c
            .apply(
                PanelAction::Add {
                    value: "text:1:0:normal:x".into()
                },
                false
            )
            .is_applied());
        // Clear-all needs the confirm token; agent may clear
        // (privacy-tightening, host-confirmation gated above).
        assert!(!c
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        assert!(c
            .apply(
                PanelAction::Clear {
                    value: "confirm-clear".into()
                },
                false
            )
            .is_applied());
        assert!(c.state.items.is_empty());
        assert!(c
            .plan_rows("paste-plan", "c1")
            .iter()
            .any(|r| r.contains("preview only")));
    }

    #[test]
    fn shell_next22_emoji_picker() {
        let mut e = PanelSurface::in_memory(PanelKind::Emoji);
        let hits = e.plan_rows("search", "thumbs");
        assert!(hits.iter().any(|r| r.contains("thumbs up")));
        assert!(e.apply(set("skin_tone", "medium"), true).is_applied());
        let insert = e.plan_rows("insert-plan", "👍");
        assert!(insert.iter().any(|r| r.contains("👍\u{1F3FD}")));
        assert!(insert.iter().any(|r| r.contains("preview only")));
        assert!(e
            .apply(
                PanelAction::Add {
                    value: "🚀".into()
                },
                true
            )
            .is_applied());
        assert_eq!(e.state.items[0], "recent:🚀");
        assert!(e.apply(set("fav:🚀", "true"), true).is_applied());
        assert!(e.apply(set("tab", "kaomoji"), true).is_applied());
        assert!(!e.apply(set("tab", "stickers"), true).is_applied());
        assert!(!e.apply(set("recent_cap", "999"), true).is_applied());
        // Agent cannot grow recents cap or re-enable GIF source.
        assert!(e.apply(set("gif_source", "none"), false).is_applied());
        assert!(!e.apply(set("gif_source", "local"), false).is_applied());
        assert!(e
            .plan_rows("gif-plan", "")
            .iter()
            .any(|r| r.contains("no network GIF fetch")));
    }

    #[test]
    fn shell_next22_snip_tool() {
        let mut s = PanelSurface::in_memory(PanelKind::Snip);
        assert!(s.apply(set("mode", "freeform"), true).is_applied());
        assert!(s.apply(set("delay_secs", "5"), true).is_applied());
        let oob = s.apply(set("delay_secs", "99"), true);
        assert!(!oob.is_applied() && oob.message.contains("out of bounds"));
        assert!(s.apply(set("tool", "highlighter"), true).is_applied());
        assert!(!s.apply(set("save_folder", "../escape"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "fullscreen:1920x1080:0".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(
                PanelAction::Add {
                    value: "fullscreen:0x0:0".into()
                },
                true
            )
            .is_applied());
        // Agent cannot enable audio/cursor capture or add captures.
        assert!(!s.apply(set("recording_audio", "true"), false).is_applied());
        assert!(!s.apply(set("include_cursor", "true"), false).is_applied());
        assert!(!s
            .apply(
                PanelAction::Add {
                    value: "window:800x600:0".into()
                },
                false
            )
            .is_applied());
        for plan in [
            "capture-plan",
            "annotate-plan",
            "recording-plan",
            "share-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        // No capture-execute op in the grammar.
        assert!(parse_panel_action("capture", "", "", 0).is_err());
        assert!(parse_panel_action("paste", "", "", 0).is_err());
    }

    #[test]
    fn shell_next23_taskview_overview() {
        let mut t = PanelSurface::in_memory(PanelKind::TaskView);
        assert_eq!(t.state.items.len(), 2);
        assert!(t
            .apply(
                PanelAction::Add {
                    value: "Research".into()
                },
                true
            )
            .is_applied());
        assert!(t.apply(set("rename:d3", "Reading"), true).is_applied());
        assert!(t.apply(set("wallpaper:d3", "dark"), true).is_applied());
        assert!(!t.apply(set("wallpaper:d3", "photo"), true).is_applied());
        assert!(!t.apply(set("timeline_days", "999"), true).is_applied());
        let rm = t.apply(PanelAction::Remove { value: "d2".into() }, true);
        assert!(rm.is_applied() && rm.message.contains("migrate"));
        assert!(t
            .apply(
                PanelAction::Move {
                    value: "d3".into(),
                    delta: -1
                },
                true
            )
            .is_applied());
        // Agent tighten-only + redacted desktop names.
        assert!(!t
            .apply(set("per_desktop_wallpaper", "true"), false)
            .is_applied());
        assert!(!t.apply(set("timeline_days", "90"), false).is_applied());
        assert!(t.apply(set("timeline_days", "7"), false).is_applied());
        assert!(!t
            .apply(PanelAction::Add { value: "X".into() }, false)
            .is_applied());
        assert!(t.agent_rows().iter().all(|r| !r.contains("Reading")));
        assert!(!t
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        for plan in [
            "overview-plan",
            "timeline-plan",
            "shortcuts-plan",
            "wallpaper-plan",
        ] {
            assert!(
                t.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(t
            .plan_rows("desktop-plan", "d1")
            .iter()
            .any(|r| r.contains("migrates")));
    }

    #[test]
    fn shell_next23_quickedit_tiles() {
        let mut q = PanelSurface::in_memory(PanelKind::QuickEdit);
        assert_eq!(q.state.items.len(), 6);
        assert!(q
            .apply(
                PanelAction::Add {
                    value: "vpn".into()
                },
                true
            )
            .is_applied());
        assert!(!q
            .apply(
                PanelAction::Add {
                    value: "vpn".into()
                },
                true
            )
            .is_applied());
        assert!(!q
            .apply(
                PanelAction::Add {
                    value: "torch".into()
                },
                true
            )
            .is_applied());
        assert!(q.apply(set("state:vpn", "on"), true).is_applied());
        assert!(q
            .apply(
                PanelAction::Move {
                    value: "vpn".into(),
                    delta: -2
                },
                true
            )
            .is_applied());
        assert!(q.apply(set("brightness_pct", "80"), true).is_applied());
        assert!(!q.apply(set("brightness_pct", "101"), true).is_applied());
        assert!(q.apply(set("edit_mode", "true"), true).is_applied());
        // Agent cannot turn tiles on, enter edit mode, or raise sliders.
        assert!(!q.apply(set("state:bluetooth", "on"), false).is_applied());
        assert!(q.apply(set("state:wifi", "off"), false).is_applied());
        assert!(!q.apply(set("volume_pct", "90"), false).is_applied());
        assert!(q.apply(set("volume_pct", "20"), false).is_applied());
        assert!(q
            .state_rows()
            .iter()
            .any(|r| r.contains("brightness mirrors Display")));
        for plan in ["edit-plan", "sliders-plan", "persistence-plan"] {
            assert!(
                q.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(q
            .plan_rows("tile-plan", "wifi")
            .iter()
            .any(|r| r.contains("Network surface")));
    }

    #[test]
    fn shell_next23_share_sheet() {
        let mut s = PanelSurface::in_memory(PanelKind::Share);
        assert_eq!(s.state.items.len(), 4);
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "drive:app:available".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(
                PanelAction::Add {
                    value: "drive:app:available".into()
                },
                true
            )
            .is_applied());
        assert!(s.apply(set("target:bluetooth", "off"), true).is_applied());
        // Auto-accept refuses for everyone; encryption cannot be none.
        assert!(!s.apply(set("auto_accept", "true"), true).is_applied());
        assert!(!s.apply(set("encryption", "none"), true).is_applied());
        assert!(s.apply(set("nearby_enabled", "true"), true).is_applied());
        assert!(s
            .apply(set("discoverability", "contacts"), true)
            .is_applied());
        // Agent tighten-only: no nearby/discoverability/target/history,
        // cannot drop PIN/QR or weaken encryption.
        assert!(!s
            .apply(set("discoverability", "everyone"), false)
            .is_applied());
        assert!(s.apply(set("discoverability", "off"), false).is_applied());
        assert!(!s.apply(set("require_pin", "false"), false).is_applied());
        assert!(!s
            .apply(set("require_qr_confirm", "false"), false)
            .is_applied());
        assert!(!s.apply(set("encryption", "preferred"), false).is_applied());
        assert!(!s.apply(set("history_enabled", "true"), false).is_applied());
        assert!(!s
            .apply(set("target:bluetooth", "available"), false)
            .is_applied());
        assert!(!s.apply(set("max_transfer_mb", "8192"), false).is_applied());
        assert!(s.agent_rows().iter().all(|r| !r.contains("nearby-device")));
        assert!(s
            .state_rows()
            .iter()
            .any(|r| r.contains("no radio discovery")));
        for plan in [
            "targets-plan",
            "nearby-plan",
            "accept-plan",
            "transfer-plan",
            "privacy-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("send", "", "", 0).is_err());
        assert!(parse_panel_action("pair", "", "", 0).is_err());
    }

    #[test]
    fn shell_next23_lock_greeter() {
        let mut g = PanelSurface::in_memory(PanelKind::Greeter);
        assert_eq!(g.state.items.len(), 2);
        assert!(g
            .apply(
                PanelAction::Add {
                    value: "Family user:standard".into()
                },
                true
            )
            .is_applied());
        assert!(g.apply(set("role:user3", "guest"), true).is_applied());
        // Last admin protected.
        assert!(!g.apply(set("role:user1", "standard"), true).is_applied());
        assert!(!g
            .apply(
                PanelAction::Remove {
                    value: "user1".into()
                },
                true
            )
            .is_applied());
        assert!(g
            .apply(set("show_notifications", "preview"), true)
            .is_applied());
        assert!(g.apply(set("pin_option", "true"), true).is_applied());
        // Agent tighten-only: no content exposure, no sign-in options,
        // no power menu enable, cannot weaken accessibility.
        assert!(!g.apply(set("show_media", "true"), false).is_applied());
        assert!(!g.apply(set("show_widgets", "true"), false).is_applied());
        assert!(!g.apply(set("biometric_option", "true"), false).is_applied());
        assert!(!g
            .apply(set("accessibility_shortcuts", "false"), false)
            .is_applied());
        assert!(g
            .apply(set("show_notifications", "none"), false)
            .is_applied());
        assert!(!g
            .apply(set("show_notifications", "preview"), false)
            .is_applied());
        assert!(g.agent_rows().iter().all(|r| !r.contains("Primary user")));
        assert!(g
            .state_rows()
            .iter()
            .any(|r| r.contains("presence flags only")));
        for plan in [
            "greeter-plan",
            "signin-plan",
            "privacy-plan",
            "accessibility-plan",
            "power-plan",
            "wallpaper-plan",
        ] {
            assert!(
                g.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("unlock", "", "", 0).is_err());
        assert!(parse_panel_action("poweroff", "", "", 0).is_err());
        assert!(!g
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
    }

    #[test]
    fn shell_next24_print_queue_depth() {
        let mut q = PanelSurface::in_memory(PanelKind::PrintQueue);
        assert_eq!(q.state.items.len(), 5);
        assert!(q
            .apply(
                PanelAction::Add {
                    value: "Slides:10:2:long-edge:colour:Office printer".into()
                },
                true
            )
            .is_applied());
        assert!(!q
            .apply(
                PanelAction::Add {
                    value: "Bad:0:1:off:mono:P".into()
                },
                true
            )
            .is_applied());
        assert!(q.apply(set("status:j2", "paused"), true).is_applied());
        assert!(q.apply(set("status:j2", "queued"), true).is_applied());
        assert!(q.apply(set("copies:j2", "5"), true).is_applied());
        assert!(q.apply(set("duplex:j2", "short-edge"), true).is_applied());
        assert!(!q.apply(set("status:j5", "queued"), true).is_applied());
        assert!(!q
            .apply(PanelAction::Remove { value: "j1".into() }, true)
            .is_applied());
        assert!(q
            .apply(
                PanelAction::Move {
                    value: "j6".into(),
                    delta: -1
                },
                true
            )
            .is_applied());
        assert!(!q.apply(set("max_jobs", "999"), true).is_applied());
        // Clear removes only done jobs.
        assert!(q
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        assert!(q
            .state
            .items
            .iter()
            .all(|i| i.split(':').nth(2) != Some("done")));
        // Agent: pause only, no sharing, no resume/print, no copies raise, titles redacted.
        assert!(q.apply(set("status:j2", "paused"), false).is_applied());
        assert!(!q.apply(set("status:j2", "queued"), false).is_applied());
        assert!(!q.apply(set("status:j2", "printing"), false).is_applied());
        assert!(!q.apply(set("sharing_enabled", "true"), false).is_applied());
        assert!(!q.apply(set("copies:j2", "9"), false).is_applied());
        assert!(!q
            .apply(PanelAction::Remove { value: "j2".into() }, false)
            .is_applied());
        assert!(q
            .agent_rows()
            .iter()
            .all(|r| !r.contains("Quarterly report") && !r.contains("Office printer")));
        assert!(q.state_rows().iter().any(|r| r.contains("CUPS leg")));
        for plan in [
            "queue-plan",
            "pause-plan",
            "reorder-plan",
            "printer-plan",
            "supplies-plan",
            "sharing-plan",
        ] {
            assert!(
                q.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(q
            .plan_rows("job-plan", "j2")
            .iter()
            .any(|r| r.contains("preview only")));
        assert!(parse_panel_action("print", "", "", 0).is_err());
        assert!(parse_panel_action("cancel", "", "", 0).is_err());
    }

    #[test]
    fn shell_next24_flyout_depth() {
        let mut f = PanelSurface::in_memory(PanelKind::Flyout);
        assert_eq!(f.state.items.len(), 8);
        assert!(f
            .apply(
                PanelAction::Add {
                    value: "battery:Keyboard:55:on".into()
                },
                true
            )
            .is_applied());
        assert!(!f
            .apply(
                PanelAction::Add {
                    value: "battery:Bad:101:on".into()
                },
                true
            )
            .is_applied());
        assert!(f.apply(set("level:browser", "40"), true).is_applied());
        assert!(f.apply(set("state:mic", "on"), true).is_applied());
        assert!(f.apply(set("volume_pct", "80"), true).is_applied());
        let oob = f.apply(set("volume_pct", "90"), true);
        assert!(!oob.is_applied() && oob.message.contains("out of bounds"));
        assert!(!f.apply(set("volume_cap_pct", "10"), true).is_applied());
        assert!(!f
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        // Agent: no discoverability/VPN/spatial, no raise volume/brightness/level, no connect.
        assert!(!f
            .apply(set("network_discoverable", "true"), false)
            .is_applied());
        assert!(!f.apply(set("vpn_enabled", "true"), false).is_applied());
        assert!(!f.apply(set("spatial_audio", "true"), false).is_applied());
        assert!(!f.apply(set("volume_cap_pct", "100"), false).is_applied());
        assert!(f.apply(set("volume_pct", "20"), false).is_applied());
        assert!(!f.apply(set("level:browser", "90"), false).is_applied());
        assert!(!f
            .apply(set("state:work-vpn", "connected"), false)
            .is_applied());
        assert!(f
            .apply(set("state:home-wifi", "disconnected"), false)
            .is_applied());
        assert!(f.apply(set("airplane_mode", "true"), false).is_applied());
        assert!(!f.apply(set("airplane_mode", "false"), false).is_applied());
        assert!(f.agent_rows().iter().all(|r| !r.contains("Home Wi-Fi")));
        assert!(f.state_rows().iter().any(|r| r.contains("estimate only")));
        for plan in [
            "battery-plan",
            "network-plan",
            "volume-plan",
            "mixer-plan",
            "saver-plan",
            "privacy-plan",
        ] {
            assert!(
                f.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }

    #[test]
    fn shell_next24_desktop_menu_depth() {
        let mut d = PanelSurface::in_memory(PanelKind::DesktopMenu);
        assert_eq!(d.state.items.len(), 8);
        assert!(d
            .apply(
                PanelAction::Remove {
                    value: "terminal".into()
                },
                true
            )
            .is_applied());
        assert!(d
            .apply(
                PanelAction::Add {
                    value: "terminal".into()
                },
                true
            )
            .is_applied());
        assert!(!d
            .apply(
                PanelAction::Add {
                    value: "terminal".into()
                },
                true
            )
            .is_applied());
        assert!(d.apply(set("state:terminal", "shown"), true).is_applied());
        assert!(d.apply(set("sort_by", "date"), true).is_applied());
        assert!(d.apply(set("group_by", "type"), true).is_applied());
        assert!(!d.apply(set("icon_spacing_px", "999"), true).is_applied());
        assert!(!d
            .apply(set("desktop_folder", "../escape"), true)
            .is_applied());
        assert!(d
            .apply(
                PanelAction::Move {
                    value: "terminal".into(),
                    delta: -1
                },
                true
            )
            .is_applied());
        // Agent: cannot expose system locations/hidden files, show entries, or rearrange.
        assert!(!d.apply(set("show_this_pc", "true"), false).is_applied());
        assert!(!d.apply(set("show_user_folder", "true"), false).is_applied());
        assert!(!d.apply(set("show_network", "true"), false).is_applied());
        assert!(!d
            .apply(set("show_hidden_files", "true"), false)
            .is_applied());
        assert!(d.apply(set("state:terminal", "hidden"), false).is_applied());
        assert!(!d.apply(set("state:terminal", "shown"), false).is_applied());
        assert!(!d.apply(set("icon_spacing_px", "160"), false).is_applied());
        assert!(d.agent_rows().iter().all(|r| !r.contains("~/Desktop")));
        for plan in [
            "arrange-plan",
            "icons-plan",
            "menu-plan",
            "templates-plan",
            "locations-plan",
            "grid-plan",
        ] {
            assert!(
                d.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }

    #[test]
    fn shell_next24_oobe_depth() {
        let mut o = PanelSurface::in_memory(PanelKind::Oobe);
        assert_eq!(o.state.items.len(), 7);
        // Privacy never skippable, core steps never removed, finish gated.
        assert!(!o.apply(set("state:privacy", "skipped"), true).is_applied());
        assert!(!o
            .apply(
                PanelAction::Remove {
                    value: "privacy".into()
                },
                true
            )
            .is_applied());
        assert!(!o.apply(set("state:finish", "done"), true).is_applied());
        assert!(!o.apply(set("completed", "true"), true).is_applied());
        assert!(!o
            .apply(set("never_block_existing", "false"), true)
            .is_applied());
        assert!(o.apply(set("state:keyboard", "skipped"), true).is_applied());
        assert!(o.apply(set("state:privacy", "done"), true).is_applied());
        assert!(o.apply(set("privacy_reviewed", "true"), true).is_applied());
        assert!(o.apply(set("state:finish", "done"), true).is_applied());
        assert!(o.apply(set("completed", "true"), true).is_applied());
        assert!(o
            .apply(
                PanelAction::Add {
                    value: "Accessibility".into()
                },
                true
            )
            .is_applied());
        assert!(!o
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        // Agent: no privacy skip/settle, no diagnostics/location/ads, no progress raise.
        let mut o2 = PanelSurface::in_memory(PanelKind::Oobe);
        assert!(!o2
            .apply(set("state:privacy", "skipped"), false)
            .is_applied());
        assert!(!o2.apply(set("state:privacy", "done"), false).is_applied());
        assert!(!o2
            .apply(set("state:network", "skipped"), false)
            .is_applied());
        assert!(!o2.apply(set("diagnostics", "basic"), false).is_applied());
        assert!(!o2
            .apply(set("location_enabled", "true"), false)
            .is_applied());
        assert!(!o2.apply(set("advertising_id", "true"), false).is_applied());
        assert!(!o2
            .apply(set("privacy_reviewed", "true"), false)
            .is_applied());
        assert!(!o2.apply(set("progress_pct", "50"), false).is_applied());
        assert!(o2
            .state_rows()
            .iter()
            .any(|r| r.contains("never skippable")));
        assert!(o2
            .state_rows()
            .iter()
            .any(|r| r.contains("presence flag only")));
        for plan in [
            "steps-plan",
            "resume-plan",
            "privacy-plan",
            "account-plan",
            "network-plan",
            "finish-plan",
        ] {
            assert!(
                o2.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("unlock", "", "", 0).is_err());
    }

    #[test]
    fn shell_next25_start_recommendations_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::StartRecs);
        assert_eq!(s.state.items.len(), 8);
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "app:Notes:recent".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(
                PanelAction::Add {
                    value: "file:/home/user/secret.txt:recent".into()
                },
                true
            )
            .is_applied());
        assert!(s.apply(set("reason:r9", "frequent"), true).is_applied());
        assert!(s.apply(set("show_websites", "true"), true).is_applied());
        assert!(s
            .apply(set("layout", "more-recommendations"), true)
            .is_applied());
        assert!(!s.apply(set("max_items", "999"), true).is_applied());
        assert!(!s.apply(set("telemetry", "true"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Move {
                    value: "r9".into(),
                    delta: -1
                },
                true
            )
            .is_applied());
        // Clear history needs the confirm token; agent may clear (tightening).
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        // Agent: cannot enable recommendations/history/websites/layout exposure.
        let mut a = PanelSurface::in_memory(PanelKind::StartRecs);
        assert!(a.apply(set("show_files", "false"), false).is_applied());
        assert!(!a.apply(set("show_files", "true"), false).is_applied());
        assert!(!a.apply(set("show_websites", "true"), false).is_applied());
        assert!(!a.apply(set("history_enabled", "true"), false).is_applied());
        assert!(!a
            .apply(set("layout", "more-recommendations"), false)
            .is_applied());
        assert!(!a.apply(set("max_items", "50"), false).is_applied());
        assert!(!a.apply(set("reason:r1", "pinned"), false).is_applied());
        assert!(a
            .agent_rows()
            .iter()
            .all(|r| !r.contains("Quarterly budget")
                && !r.contains("Example docs")
                && !r.contains("Documents")));
        assert!(a.state_rows().iter().any(|r| r.contains("heuristic")));
        assert!(a
            .apply(PanelAction::Remove { value: "r3".into() }, false)
            .is_applied());
        assert!(a
            .apply(
                PanelAction::Clear {
                    value: "confirm-clear".into()
                },
                false
            )
            .is_applied());
        assert!(a.state.items.is_empty());
        for plan in [
            "recommended-plan",
            "recent-plan",
            "most-used-plan",
            "folders-plan",
            "layout-plan",
            "privacy-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("launch", "", "", 0).is_err());
        assert!(parse_panel_action("open-file", "", "", 0).is_err());
    }

    #[test]
    fn shell_next25_taskbar_overflow_depth() {
        let mut t = PanelSurface::in_memory(PanelKind::TrayOverflow);
        assert_eq!(t.state.items.len(), 9);
        assert!(t
            .apply(
                PanelAction::Add {
                    value: "tray:Printer:overflow".into()
                },
                true
            )
            .is_applied());
        assert!(!t
            .apply(
                PanelAction::Add {
                    value: "jump:/home/user/doc:recent".into()
                },
                true
            )
            .is_applied());
        assert!(t
            .apply(set("visibility:bluetooth", "always"), true)
            .is_applied());
        assert!(t
            .apply(set("visibility:location", "always"), true)
            .is_applied());
        assert!(t.apply(set("badge:sync", "5"), true).is_applied());
        assert!(t.apply(set("combine_mode", "never"), true).is_applied());
        assert!(t.apply(set("alignment", "left"), true).is_applied());
        assert!(!t.apply(set("jump_recent_max", "99"), true).is_applied());
        // Clear removes only jump-list entries.
        assert!(t
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        assert!(t
            .state
            .items
            .iter()
            .all(|i| i.split(':').nth(1) != Some("jump")));
        // Agent: cannot always-show sensitive indicators, show labels/badges, or raise jump cap.
        let mut a = PanelSurface::in_memory(PanelKind::TrayOverflow);
        assert!(!a
            .apply(set("visibility:location", "always"), false)
            .is_applied());
        assert!(!a
            .apply(set("visibility:microphone", "always"), false)
            .is_applied());
        assert!(a
            .apply(set("visibility:bluetooth", "always"), false)
            .is_applied());
        assert!(a
            .apply(set("visibility:network", "overflow"), false)
            .is_applied());
        assert!(!a.apply(set("show_labels", "true"), false).is_applied());
        assert!(!a
            .apply(set("corner_behaviour", "always-show-all"), false)
            .is_applied());
        assert!(!a.apply(set("jump_recent_max", "30"), false).is_applied());
        assert!(!a.apply(set("badge:sync", "9"), false).is_applied());
        assert!(a
            .agent_rows()
            .iter()
            .all(|r| !r.contains("Files jump list")));
        assert!(a
            .state_rows()
            .iter()
            .any(|r| r.contains("paths are never stored")));
        for plan in [
            "overflow-plan",
            "tray-plan",
            "buttons-plan",
            "jump-plan",
            "alignment-plan",
            "monitors-plan",
        ] {
            assert!(
                t.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }

    #[test]
    fn shell_next25_notification_grouping_depth() {
        let mut n = PanelSurface::in_memory(PanelKind::NotifGroups);
        assert_eq!(n.state.items.len(), 5);
        assert!(n
            .apply(
                PanelAction::Add {
                    value: "News:low".into()
                },
                true
            )
            .is_applied());
        assert!(n.apply(set("priority:chat", "high"), true).is_applied());
        assert!(n.apply(set("expanded:chat", "expanded"), true).is_applied());
        assert!(n
            .apply(set("breakthrough:calendar", "true"), true)
            .is_applied());
        assert!(n
            .apply(set("quiet_hours_enabled", "true"), true)
            .is_applied());
        assert!(!n.apply(set("quiet_end_hour", "22"), true).is_applied());
        assert!(!n.apply(set("max_groups", "999"), true).is_applied());
        assert!(!n
            .apply(
                PanelAction::Remove {
                    value: "system".into()
                },
                true
            )
            .is_applied());
        assert!(n
            .apply(
                PanelAction::Move {
                    value: "updates".into(),
                    delta: -1
                },
                true
            )
            .is_applied());
        // Agent: no breakthrough, no previews/history, no critical raise; quiet hours may tighten.
        let mut a = PanelSurface::in_memory(PanelKind::NotifGroups);
        assert!(!a
            .apply(set("breakthrough:mail", "true"), false)
            .is_applied());
        assert!(!a
            .apply(set("critical_breakthrough", "true"), false)
            .is_applied());
        assert!(!a.apply(set("show_previews", "true"), false).is_applied());
        assert!(!a.apply(set("history_enabled", "true"), false).is_applied());
        assert!(!a
            .apply(set("priority:mail", "critical"), false)
            .is_applied());
        assert!(a
            .apply(set("quiet_hours_enabled", "true"), false)
            .is_applied());
        assert!(!a
            .apply(set("quiet_hours_enabled", "false"), false)
            .is_applied());
        assert!(a
            .agent_rows()
            .iter()
            .all(|r| !r.contains("group:mail:Mail")));
        assert!(a
            .state_rows()
            .iter()
            .any(|r| r.contains("contents are never stored")));
        assert!(a
            .apply(PanelAction::Clear { value: "".into() }, false)
            .is_applied());
        assert!(a.state.items.is_empty());
        for plan in [
            "grouping-plan",
            "expand-plan",
            "priority-plan",
            "quiet-plan",
            "history-plan",
            "banner-plan",
        ] {
            assert!(
                n.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }

    #[test]
    fn shell_next25_search_provider_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::SearchProviders);
        assert_eq!(s.state.items.len(), 7);
        assert!(!s.apply(set("web_enabled", "true"), true).is_applied());
        assert!(s
            .apply(set("web_provider", "duckduckgo"), true)
            .is_applied());
        assert!(s.apply(set("web_enabled", "true"), true).is_applied());
        assert!(s.apply(set("enabled:web", "true"), true).is_applied());
        assert!(s.apply(set("cap:files", "12"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "files:Work files:6".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(
                PanelAction::Add {
                    value: "web".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(
                PanelAction::Remove {
                    value: "apps".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        assert!(!s.apply(set("query_logging", "true"), true).is_applied());
        assert!(!s.apply(set("max_results", "999"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Move {
                    value: "web".into(),
                    delta: -1
                },
                true
            )
            .is_applied());
        // Agent: cannot enable web, weaken safe search, enable logging/history, raise caps.
        let mut a = PanelSurface::in_memory(PanelKind::SearchProviders);
        assert!(!a.apply(set("web_enabled", "true"), false).is_applied());
        assert!(!a.apply(set("enabled:web", "true"), false).is_applied());
        assert!(a.apply(set("enabled:mail", "false"), false).is_applied());
        assert!(!a.apply(set("safe_search", "off"), false).is_applied());
        assert!(!a.apply(set("web_provider", "bing"), false).is_applied());
        assert!(!a.apply(set("history_enabled", "true"), false).is_applied());
        assert!(!a
            .apply(set("show_recent_searches", "true"), false)
            .is_applied());
        assert!(!a.apply(set("cap:files", "50"), false).is_applied());
        assert!(a.apply(set("cap:files", "3"), false).is_applied());
        assert!(a
            .state_rows()
            .iter()
            .any(|r| r.contains("queries are never logged")));
        for plan in [
            "providers-plan",
            "web-plan",
            "privacy-plan",
            "indexing-plan",
            "highlights-plan",
            "caps-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("search", "", "", 0).is_err());
    }

    #[test]
    fn shell_next26_session_power_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::SessionPower);
        assert_eq!(s.state.items.len(), 10);
        assert!(s
            .apply(set("visibility:sleep", "hidden"), true)
            .is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "restore:Notes".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(
                PanelAction::Remove {
                    value: "lock".into()
                },
                true
            )
            .is_applied());
        assert!(s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        assert!(s
            .state
            .items
            .iter()
            .all(|i| i.split(':').nth(2) != Some("restore")));
        assert!(!s.apply(set("idle_lock_minutes", "999"), true).is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::SessionPower);
        assert!(!a
            .apply(set("confirm_shutdown", "false"), false)
            .is_applied());
        assert!(!a.apply(set("confirm:shutdown", "no"), false).is_applied());
        assert!(!a
            .apply(set("visibility:restore-bank", "shown"), false)
            .is_applied());
        assert!(!a
            .apply(set("restore_sensitive_apps", "true"), false)
            .is_applied());
        assert!(
            !a.apply(set("fast_user_switching", "true"), false)
                .is_applied()
                || a.state.pref("fast_user_switching") == "true"
        );
        assert!(a.agent_rows().iter().all(|r| !r.contains("Banking")));
        for plan in [
            "power-plan",
            "switch-plan",
            "restore-plan",
            "confirm-plan",
            "lock-plan",
            "users-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("shutdown", "", "", 0).is_err());
        assert!(parse_panel_action("sign-out", "", "", 0).is_err());
    }
    #[test]
    fn shell_next26_window_rules_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::WindowRules);
        assert!(s.state_rows().iter().any(|r| r.contains("conflict(s):1")));
        assert!(s.apply(set("ontop:rule1", "true"), true).is_applied());
        assert!(!s.apply(set("opacity:rule1", "50"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "Mail:d2".into()
                },
                true
            )
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::WindowRules);
        assert!(!a.apply(set("ontop:rule1", "true"), false).is_applied());
        assert!(!a.apply(set("desktop:rule1", "d2"), false).is_applied());
        assert!(a.apply(set("enabled:rule1", "false"), false).is_applied());
        assert!(a.agent_rows().iter().all(|r| !r.contains("Files")));
        for plan in [
            "rules-plan",
            "conflicts-plan",
            "memory-plan",
            "focus-plan",
            "opacity-plan",
            "apply-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next26_input_method_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::InputMethod);
        assert!(s.apply(set("enabled:jp", "true"), true).is_applied());
        assert!(!s.apply(set("candidate_count", "99"), true).is_applied());
        assert!(!s
            .apply(set("typed_content_logging", "true"), true)
            .is_applied());
        assert!(!s.apply(set("keylogging", "true"), true).is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::InputMethod);
        assert!(!a.apply(set("enabled:jp", "true"), false).is_applied());
        assert!(!a.apply(set("per_app_memory", "true"), false).is_applied());
        assert!(!a.apply(set("prediction", "true"), false).is_applied());
        assert!(a.apply(set("enabled:us-intl", "false"), false).is_applied());
        for plan in [
            "methods-plan",
            "candidate-plan",
            "composition-plan",
            "per-app-plan",
            "switching-plan",
            "privacy-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next26_layout_backup_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::LayoutBackup);
        assert!(s
            .plan_rows("export-plan", "")
            .iter()
            .any(|r| r.contains("\"secrets\":false")));
        assert!(!s.apply(set("include_secrets", "true"), true).is_applied());
        assert!(!s.apply(set("include_contents", "true"), true).is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "Before update:full".into()
                },
                true
            )
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::LayoutBackup);
        assert!(!a.apply(set("auto_backup", "true"), false).is_applied());
        assert!(!a
            .apply(set("conflict_strategy", "replace"), false)
            .is_applied());
        assert!(!a.apply(set("verified:snap2", "true"), false).is_applied());
        assert!(a.agent_rows().iter().all(|r| !r.contains("Weekly")));
        for plan in [
            "export-plan",
            "import-plan",
            "diff-plan",
            "conflicts-plan",
            "retention-plan",
            "privacy-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next26_kiosk_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::Kiosk);
        assert_eq!(s.state.pref("enabled"), "false");
        assert!(s.apply(set("enabled", "true"), true).is_applied());
        assert!(!s.apply(set("allowed:browser", "false"), true).is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::Kiosk);
        assert!(!a.apply(set("enabled", "true"), false).is_applied());
        assert!(!a.apply(set("lockdown_start", "false"), false).is_applied());
        assert!(!a
            .apply(set("exit_requires_admin", "false"), false)
            .is_applied());
        assert!(!a.apply(set("allowed:files", "true"), false).is_applied());
        assert!(!a.apply(set("allow_usb", "true"), false).is_applied());
        let mut on = PanelSurface::in_memory(PanelKind::Kiosk);
        assert!(on.apply(set("enabled", "true"), true).is_applied());
        assert!(!on.apply(set("enabled", "false"), false).is_applied());
        for plan in [
            "kiosk-plan",
            "apps-plan",
            "exit-plan",
            "lockdown-plan",
            "idle-plan",
            "honesty-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next26_diagnostics_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::Diagnostics);
        assert!(!s.apply(set("include_paths", "true"), true).is_applied());
        assert!(!s.apply(set("include_contents", "true"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "Indexer".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::Diagnostics);
        assert!(!a.apply(set("counters_enabled", "true"), false).is_applied());
        assert!(!a.apply(set("status:widgets", "ok"), false).is_applied());
        assert!(!a.apply(set("health:widgets", "100"), false).is_applied());
        assert!(!a.apply(set("export_redacted", "false"), false).is_applied());
        for plan in [
            "health-plan",
            "state-files-plan",
            "counters-plan",
            "export-plan",
            "inventory-plan",
            "privacy-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next26_accessibility_shortcuts_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::A11yShortcuts);
        assert!(s.state_rows().iter().any(|r| r.contains("conflict(s):1")));
        assert!(s
            .apply(set("binding:contrast", "alt-shift-c"), true)
            .is_applied());
        assert!(s.state_rows().iter().any(|r| r.contains("conflict(s):0")));
        assert!(!s.apply(set("magnifier_level", "9999"), true).is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::A11yShortcuts);
        assert!(!a.apply(set("enabled:sticky", "true"), false).is_applied());
        assert!(!a
            .apply(set("binding:contrast", "alt-shift-c"), false)
            .is_applied());
        assert!(!a.apply(set("high_contrast", "true"), false).is_applied());
        assert!(!a.apply(set("conflict_check", "false"), false).is_applied());
        assert!(a
            .apply(set("enabled:magnifier", "false"), false)
            .is_applied());
        for plan in [
            "shortcuts-plan",
            "conflicts-plan",
            "contrast-plan",
            "magnifier-plan",
            "narrator-plan",
            "sticky-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next27_extension_host_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::Extensions);
        assert_eq!(s.state.pref("enabled"), "false");
        assert_eq!(s.state.pref("network_default"), "deny");
        // Enabling needs host on + signed + no network/filesystem caps.
        assert!(!s.apply(set("enabled:ext-notes", "true"), true).is_applied());
        assert!(s.apply(set("enabled", "true"), true).is_applied());
        assert!(s.apply(set("enabled:ext-notes", "true"), true).is_applied());
        assert!(!s
            .apply(set("enabled:ext-weather", "true"), true)
            .is_applied());
        assert!(!s
            .apply(set("enabled:ext-legacy", "true"), true)
            .is_applied());
        assert!(!s.apply(set("network_default", "allow"), true).is_applied());
        assert!(!s
            .apply(set("credential_access", "allow"), true)
            .is_applied());
        assert!(!s
            .apply(set("caps:ext-clock", "credentials"), true)
            .is_applied());
        assert!(!s.apply(set("max_extensions", "2"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "Calendar pack:1.0.0".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::Extensions);
        assert!(!a.apply(set("enabled", "true"), false).is_applied());
        assert!(!a
            .apply(set("enabled:ext-notes", "true"), false)
            .is_applied());
        assert!(!a
            .apply(set("caps:ext-clock", "network"), false)
            .is_applied());
        assert!(a.apply(set("caps:ext-weather", "none"), false).is_applied());
        assert!(!a
            .apply(set("trust:ext-weather", "signed"), false)
            .is_applied());
        assert!(!a
            .apply(set("require_signature", "false"), false)
            .is_applied());
        assert!(!a.apply(set("auto_update", "true"), false).is_applied());
        assert!(!a
            .apply(set("sandbox_mode", "capability"), false)
            .is_applied());
        assert!(a.agent_rows().iter().all(|r| !r.contains("Weather")));
        for plan in [
            "inventory-plan",
            "manifest-plan",
            "sandbox-plan",
            "install-plan",
            "enable-plan",
            "trust-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("execute-extension", "", "", 0).is_err());
        assert!(parse_panel_action("grant", "", "", 0).is_err());
    }
    #[test]
    fn shell_next27_host_leg_executor_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::HostLegs);
        assert_eq!(s.state.items.len(), 9);
        assert!(s
            .plan_rows("probe-plan", "")
            .iter()
            .any(|r| r.contains("lpstat -r") && r.contains("org.freedesktop.login1")));
        assert!(s.apply(set("health:cups", "ok"), true).is_applied());
        assert!(s.apply(set("fallback:cups", "block"), true).is_applied());
        assert!(!s
            .apply(
                PanelAction::Remove {
                    value: "compositor".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "Bluetooth leg:dbus".into()
                },
                true
            )
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::HostLegs);
        assert!(!a.apply(set("health:cups", "ok"), false).is_applied());
        assert!(!a.apply(set("probe:cups", "dbus"), false).is_applied());
        assert!(!a
            .apply(set("fallback:kiosk", "degrade"), false)
            .is_applied());
        assert!(a.apply(set("fallback:cups", "ask"), false).is_applied());
        assert!(!a.apply(set("journal_enabled", "false"), false).is_applied());
        assert!(!a
            .apply(set("confirm_before_execute", "false"), false)
            .is_applied());
        assert!(!a.apply(set("probe_mode", "manual"), false).is_applied());
        assert!(!a.apply(set("timeout_secs", "999"), false).is_applied());
        for plan in [
            "registry-plan",
            "probe-plan",
            "health-plan",
            "fallback-plan",
            "journal-plan",
            "executor-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("probe", "", "", 0).is_err());
        assert!(parse_panel_action("execute", "", "", 0).is_err());
    }
    #[test]
    fn shell_next27_state_repair_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::StateRepair);
        assert!(s.state_rows().iter().any(|r| r.contains("corrupt:1")));
        assert!(s
            .apply(set("action:clipboard_panel", "backup"), true)
            .is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "Tray overflow state:1".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::StateRepair);
        assert!(!a
            .apply(set("status:clipboard_panel", "ok"), false)
            .is_applied());
        assert!(!a
            .apply(set("action:clipboard_panel", "quarantine"), false)
            .is_applied());
        assert!(!a
            .apply(set("action:clipboard_panel", "reset"), false)
            .is_applied());
        assert!(a
            .apply(set("action:clipboard_panel", "scan"), false)
            .is_applied());
        assert!(!a.apply(set("auto_repair", "true"), false).is_applied());
        assert!(!a
            .apply(set("backup_before_repair", "false"), false)
            .is_applied());
        assert!(!a.apply(set("confirm_reset", "false"), false).is_applied());
        assert!(a
            .agent_rows()
            .iter()
            .all(|r| !r.contains("Clipboard panel")));
        for plan in [
            "scan-plan",
            "quarantine-plan",
            "migration-plan",
            "reset-plan",
            "backup-plan",
            "integrity-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("repair", "", "", 0).is_err());
        assert!(parse_panel_action("delete", "", "", 0).is_err());
    }
    #[test]
    fn shell_next27_consistency_audit_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::Consistency);
        assert!(s.state_rows().iter().any(|r| r.contains("findings:4")));
        assert!(!s.apply(set("auto_fix", "true"), true).is_applied());
        assert!(s.apply(set("seams:legacy-widgets", "5"), true).is_applied());
        assert!(!s.apply(set("seams:legacy-widgets", "9"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "New surface:missing-seam".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::Consistency);
        assert!(!a.apply(set("severity:dup-verb", "ok"), false).is_applied());
        assert!(!a
            .apply(set("seams:legacy-widgets", "5"), false)
            .is_applied());
        assert!(!a.apply(set("include_gallery", "false"), false).is_applied());
        assert!(!a.apply(set("orphan_scan", "false"), false).is_applied());
        assert!(!a.apply(set("severity_floor", "error"), false).is_applied());
        for plan in [
            "inventory-plan",
            "seams-plan",
            "orphans-plan",
            "verbs-plan",
            "i18n-plan",
            "gallery-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next27_perf_budget_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::PerfBudget);
        assert!(s.state_rows().iter().any(|r| r.contains("over:1")));
        assert!(s
            .state_rows()
            .iter()
            .any(|r| r.contains("labelled estimates")));
        assert!(s.apply(set("memory:widgets", "120"), true).is_applied());
        assert!(!s.apply(set("cpu:widgets", "101"), true).is_applied());
        assert!(s
            .apply(
                PanelAction::Add {
                    value: "Tray overflow".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::PerfBudget);
        assert!(!a.apply(set("status:widgets", "within"), false).is_applied());
        assert!(!a.apply(set("memory:widgets", "10"), false).is_applied());
        assert!(!a.apply(set("memory_budget_mb", "4096"), false).is_applied());
        assert!(a.apply(set("memory_budget_mb", "256"), false).is_applied());
        assert!(!a.apply(set("estimate_labels", "false"), false).is_applied());
        assert!(a
            .apply(set("animation_mode", "reduced"), false)
            .is_applied());
        assert!(!a.apply(set("animation_mode", "full"), false).is_applied());
        for plan in [
            "budget-plan",
            "startup-plan",
            "frame-plan",
            "warnings-plan",
            "surfaces-plan",
            "honesty-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
    }
    #[test]
    fn shell_next27_guest_session_depth() {
        let mut s = PanelSurface::in_memory(PanelKind::GuestSession);
        assert_eq!(s.state.pref("guest_sessions"), "false");
        assert!(!s.apply(set("state:guest", "available"), true).is_applied());
        assert!(s.apply(set("guest_sessions", "true"), true).is_applied());
        assert!(s.apply(set("state:guest", "available"), true).is_applied());
        assert!(!s.apply(set("isolation:guest", "shared"), true).is_applied());
        assert!(!s.apply(set("isolate_state", "false"), true).is_applied());
        assert!(!s
            .apply(
                PanelAction::Remove {
                    value: "primary".into()
                },
                true
            )
            .is_applied());
        assert!(!s
            .apply(PanelAction::Clear { value: "".into() }, true)
            .is_applied());
        let mut a = PanelSurface::in_memory(PanelKind::GuestSession);
        assert!(!a.apply(set("guest_sessions", "true"), false).is_applied());
        assert!(!a.apply(set("state:guest", "available"), false).is_applied());
        assert!(!a
            .apply(set("isolation:family", "shared"), false)
            .is_applied());
        assert!(!a.apply(set("isolate_state", "false"), false).is_applied());
        assert!(!a.apply(set("wipe_on_signout", "false"), false).is_applied());
        assert!(!a.apply(set("guest_network", "allow"), false).is_applied());
        assert!(!a.apply(set("shared_device", "true"), false).is_applied());
        assert!(a.agent_rows().iter().all(|r| !r.contains("Family")));
        for plan in [
            "guest-plan",
            "isolation-plan",
            "shared-plan",
            "switching-plan",
            "wipe-plan",
            "privacy-plan",
        ] {
            assert!(
                s.plan_rows(plan, "")
                    .iter()
                    .any(|r| r.contains("preview only")),
                "{plan}"
            );
        }
        assert!(parse_panel_action("switch-user", "", "", 0).is_err());
        assert!(parse_panel_action("unlock", "", "", 0).is_err());
    }
    #[test]
    fn shell_next27_panel_persistence_guards() {
        let dir = std::env::temp_dir().join(format!("crabby-panels27-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roots = BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.clone(),
        };
        for (kind, module) in [
            (PanelKind::Extensions, "shell_extension_host"),
            (PanelKind::HostLegs, "host_leg_executor"),
            (PanelKind::StateRepair, "shell_state_repair"),
            (PanelKind::Consistency, "shell_consistency_audit"),
            (PanelKind::PerfBudget, "shell_perf_budget"),
            (PanelKind::GuestSession, "guest_session_depth"),
        ] {
            let mut surf = PanelSurface::with_roots(kind, roots.clone());
            assert!(
                surf.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
            let path = state_file(&roots, module);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{module}"
                );
            }
            assert!(
                PanelSurface::with_roots(kind, roots.clone())
                    .load_error
                    .is_none(),
                "{module}"
            );
            std::fs::write(&path, format!("panel={}\nbogus=1\n", kind.name())).unwrap();
            let mut corrupt = PanelSurface::with_roots(kind, roots.clone());
            assert!(corrupt.load_error.is_some(), "{module}");
            assert!(
                !corrupt.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
        }
        // Hand-edited sandbox loosening and auto-fix refuse.
        let epath = state_file(&roots, "shell_extension_host");
        std::fs::write(&epath, "panel=extensions\nnetwork_default=allow\n").unwrap();
        assert!(
            PanelSurface::with_roots(PanelKind::Extensions, roots.clone())
                .load_error
                .is_some()
        );
        std::fs::write(
            &epath,
            "panel=extensions\nextension=ext1:Evil:1.0.0:enabled:unsigned:panel\n",
        )
        .unwrap();
        assert!(
            PanelSurface::with_roots(PanelKind::Extensions, roots.clone())
                .load_error
                .is_some()
        );
        let cpath = state_file(&roots, "shell_consistency_audit");
        std::fs::write(&cpath, "panel=consistency\nauto_fix=true\n").unwrap();
        assert!(PanelSurface::with_roots(PanelKind::Consistency, roots)
            .load_error
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next26_panel_persistence_guards() {
        let dir = std::env::temp_dir().join(format!("crabby-panels26-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roots = BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.clone(),
        };
        for (kind, module) in [
            (PanelKind::SessionPower, "session_power_depth"),
            (PanelKind::WindowRules, "window_rules_depth"),
            (PanelKind::InputMethod, "input_method_depth"),
            (PanelKind::LayoutBackup, "shell_layout_backup"),
            (PanelKind::Kiosk, "kiosk_assigned_access"),
            (PanelKind::Diagnostics, "shell_diagnostics_depth"),
            (PanelKind::A11yShortcuts, "accessibility_shortcuts_depth"),
        ] {
            let mut surf = PanelSurface::with_roots(kind, roots.clone());
            assert!(
                surf.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
            let path = state_file(&roots, module);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{module}"
                );
            }
            assert!(
                PanelSurface::with_roots(kind, roots.clone())
                    .load_error
                    .is_none(),
                "{module}"
            );
            std::fs::write(&path, format!("panel={}\nbogus=1\n", kind.name())).unwrap();
            let mut corrupt = PanelSurface::with_roots(kind, roots.clone());
            assert!(corrupt.load_error.is_some(), "{module}");
            assert!(
                !corrupt.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
        }
        let kpath = state_file(&roots, "input_method_depth");
        std::fs::write(&kpath, "panel=inputmethod\nkeylogging=true\n").unwrap();
        assert!(PanelSurface::with_roots(PanelKind::InputMethod, roots)
            .load_error
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next25_panel_persistence_guards() {
        let dir = std::env::temp_dir().join(format!("crabby-panels25-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roots = BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.clone(),
        };
        for (kind, module) in [
            (PanelKind::StartRecs, "start_recommendations_depth"),
            (PanelKind::TrayOverflow, "tray_overflow_depth"),
            (PanelKind::NotifGroups, "notification_grouping_depth"),
            (PanelKind::SearchProviders, "search_provider_depth"),
        ] {
            let mut surf = PanelSurface::with_roots(kind, roots.clone());
            assert!(
                surf.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
            let path = state_file(&roots, module);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{module}"
                );
            }
            assert!(
                PanelSurface::with_roots(kind, roots.clone())
                    .load_error
                    .is_none(),
                "{module}"
            );
            std::fs::write(&path, format!("panel={}\nbogus=1\n", kind.name())).unwrap();
            let mut corrupt = PanelSurface::with_roots(kind, roots.clone());
            assert!(corrupt.load_error.is_some(), "{module}");
            assert!(
                !corrupt.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
        }
        // Hand-edited query logging refuses.
        let spath = state_file(&roots, "search_provider_depth");
        std::fs::write(&spath, "panel=searchproviders\nquery_logging=true\n").unwrap();
        assert!(PanelSurface::with_roots(PanelKind::SearchProviders, roots)
            .load_error
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next24_panel_persistence_guards() {
        let dir = std::env::temp_dir().join(format!("crabby-panels24-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roots = BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.clone(),
        };
        for (kind, module) in [
            (PanelKind::PrintQueue, "print_queue_depth"),
            (PanelKind::Flyout, "flyout_depth"),
            (PanelKind::DesktopMenu, "desktop_menu_depth"),
            (PanelKind::Oobe, "oobe_depth"),
        ] {
            let mut surf = PanelSurface::with_roots(kind, roots.clone());
            assert!(
                surf.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
            let path = state_file(&roots, module);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{module}"
                );
            }
            assert!(
                PanelSurface::with_roots(kind, roots.clone())
                    .load_error
                    .is_none(),
                "{module}"
            );
            std::fs::write(&path, format!("panel={}\nbogus=1\n", kind.name())).unwrap();
            let mut corrupt = PanelSurface::with_roots(kind, roots.clone());
            assert!(corrupt.load_error.is_some(), "{module}");
            assert!(
                !corrupt.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
        }
        // Hand-edited privacy skip refuses.
        let opath = state_file(&roots, "oobe_depth");
        std::fs::write(&opath, "panel=oobe\nstep=privacy:Privacy:skipped:no\n").unwrap();
        assert!(PanelSurface::with_roots(PanelKind::Oobe, roots)
            .load_error
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next23_panel_persistence_guards() {
        let dir = std::env::temp_dir().join(format!("crabby-panels23-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roots = BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.clone(),
        };
        for (kind, module) in [
            (PanelKind::TaskView, "taskview_overview"),
            (PanelKind::QuickEdit, "quickedit_tiles"),
            (PanelKind::Share, "share_sheet"),
            (PanelKind::Greeter, "lock_greeter"),
        ] {
            let mut surf = PanelSurface::with_roots(kind, roots.clone());
            assert!(
                surf.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
            let path = state_file(&roots, module);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{module}"
                );
            }
            let reloaded = PanelSurface::with_roots(kind, roots.clone());
            assert!(reloaded.load_error.is_none(), "{module}");
            // Corrupt state refuses writes.
            std::fs::write(&path, format!("panel={}\nbogus=1\n", kind.name())).unwrap();
            let mut corrupt = PanelSurface::with_roots(kind, roots.clone());
            assert!(corrupt.load_error.is_some(), "{module}");
            assert!(
                !corrupt.apply(PanelAction::Reset, true).is_applied(),
                "{module}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shell_next22_panel_persistence_guards() {
        let dir = std::env::temp_dir().join(format!("crabby-panels22-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let roots = BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.clone(),
        };
        let mut w = PanelSurface::with_roots(PanelKind::Widgets, roots.clone());
        assert!(w.apply(set("refresh_policy", "daily"), true).is_applied());
        let path = state_file(&roots, "widgets_board");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let reloaded = PanelSurface::with_roots(PanelKind::Widgets, roots.clone());
        assert_eq!(reloaded.state.pref("refresh_policy"), "daily");
        // Corrupt state refuses writes instead of resetting.
        std::fs::write(&path, "panel=widgets\nbogus_key=1\n").unwrap();
        let mut corrupt = PanelSurface::with_roots(PanelKind::Widgets, roots.clone());
        assert!(corrupt.load_error.is_some());
        assert!(!corrupt.apply(set("enabled", "false"), true).is_applied());
        // Symlinked state file is refused.
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&path);
            std::os::unix::fs::symlink("/etc/hostname", &path).unwrap();
            let linked = PanelSurface::with_roots(PanelKind::Widgets, roots.clone());
            assert!(linked.load_error.is_some());
        }
        // Sensitive clipboard preview in a hand-edited file refuses.
        let cpath = state_file(&roots, "clipboard_panel");
        std::fs::create_dir_all(cpath.parent().unwrap()).unwrap();
        std::fs::write(
            &cpath,
            "panel=clipboard\nentry=c1:text:4:false:true:0:leaked\n",
        )
        .unwrap();
        let clip = PanelSurface::with_roots(PanelKind::Clipboard, roots);
        assert!(clip.load_error.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn panel_move_i64_min_delta_refused_not_panic() {
        let mut w = PanelSurface::in_memory(PanelKind::Widgets);
        let out = w.apply(
            PanelAction::Move {
                value: "weather".into(),
                delta: i64::MIN,
            },
            true,
        );
        assert!(!out.is_applied(), "{}", out.message);
    }
}
