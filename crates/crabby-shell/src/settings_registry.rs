//! Settings page registry: renders the `settings_*.rs` model
//! modules that previously existed only as tested models.
//!
//! Each module registers one page under a core [`Category`]; the
//! shell appends its rows (converted to the generic [`Row`] the
//! panel already draws) below the core rows, with scrolling,
//! search across every category, and deep-links
//! (`settings://<category>/<row-id>`).
//!
//! Honesty: extension rows are stored preferences until a backend
//! applies them — their descriptions say so, every write is
//! confirmation-gated. The twenty host-executor surfaces apply
//! to the host on every confirmed write, reporting the
//! executor's outcome: seventeen through this registry (the
//! round-1 input, accessibility, time & language, multitasking,
//! privacy, search, storage and apps pages, plus the round-2
//! accounts, devices, display, gaming, notifications,
//! personalization, power, sound and system-update pages, the
//! latter dispatched via
//! `settings_applet_backends::non_applet_host_outcome`), and
//! explorer options, speech and advanced/environment through
//! the applet-backend dispatch
//! (`settings_applet_backends::applet_host_outcome`) after
//! their backend state syncs. Registry host pages also carry
//! an "Apply to host now" button, reporting the executor's
//! Applied/Partial/Refused outcome per leg. Backend button/write
//! rows are the
//! exception: confirming runs the allowlisted backend executor
//! (devices, power session/profile, network radios/proxy/DNS,
//! update check/reset, sound test/reset/mono/spatial/EQ/mic,
//! gaming game mode, account sign-in; dispatched personalization
//! theme/accent/wallpaper, notifications DND, and Win/mac display
//! mode/scale likewise) and reports its parsed outcome instead of
//! storing a "requested" override. Every other write is
//! confirmation-gated by the shell, and confirmed writes persist
//! as `ext.<module>.<row-id>` overrides in the shared settings
//! file via the merge-save in [`crate::settings`], never by
//! truncating it. Confirmed writes and clears are journaled
//! (`settings-journal.txt`, sensitive values dropped) so
//! [`undo_last_ext_write`] / [`redo_last_ext_write`] can
//! restore the previous override. Dispatched rows share the
//! core backend; the
//! 16 text-form Control Panel applet modules sync into guarded
//! backend state files (plus environment.d / fontconfig /
//! systemd user units where a real consumer exists) via
//! [`crate::settings_applet_backends`], with applied-vs-stored
//! status reported per write. Modules with a native `rows()`
//! use it; modules without one render their serialized model
//! defaults; the Control Panel applet catalogue renders as
//! deep-link rows.

use foundation::{Config, ConfigValue};

use crate::settings::{self, Action, Category, Confirmation, Row, RowKind};
use crate::{
    settings_accessibility, settings_accounts, settings_applet_backends, settings_apps,
    settings_charmap, settings_color, settings_config_editor, settings_control_applets,
    settings_devices, settings_display, settings_env, settings_explorer_options, settings_family,
    settings_fonts, settings_gaming, settings_input, settings_multitasking, settings_network,
    settings_notifications, settings_optimize, settings_personalization, settings_phone_modem,
    settings_policy, settings_power, settings_power_plans, settings_privacy_security,
    settings_remote, settings_scheduler, settings_search, settings_sound, settings_speech,
    settings_storage, settings_storage_spaces, settings_system_update, settings_time_language,
    settings_troubleshoot,
};

/// One registered extension page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    /// Module slug; row ids are `ext.<module>.<native-id>`.
    pub module: &'static str,
    pub title: &'static str,
    pub category: Category,
    /// Search synonyms beyond the title.
    pub keywords: &'static str,
}

pub const PAGES: &[Page] = &[
    Page {
        module: "display",
        title: "Display (advanced)",
        category: Category::Display,
        keywords: "resolution scale orientation hdr night light monitor refresh",
    },
    Page {
        module: "sound",
        title: "Sound (advanced)",
        category: Category::Sound,
        keywords: "audio output input microphone volume balance device",
    },
    Page {
        module: "notifications",
        title: "Notifications & Focus",
        category: Category::Sound,
        keywords: "alerts banner do not disturb focus lock screen badge",
    },
    Page {
        module: "network",
        title: "Network (advanced)",
        category: Category::Network,
        keywords: "wifi ethernet vpn proxy dns ip firewall hotspot metered",
    },
    Page {
        module: "power",
        title: "Power & Battery (advanced)",
        category: Category::Power,
        keywords: "battery saver sleep hibernate lid charge wake energy",
    },
    Page {
        module: "storage",
        title: "Storage (advanced)",
        category: Category::Storage,
        keywords: "disk cleanup sense save locations temp low space",
    },
    Page {
        module: "devices",
        title: "Bluetooth & Devices",
        category: Category::Bluetooth,
        keywords: "bluetooth usb printer scanner camera pen autoplay pairing",
    },
    Page {
        module: "apps",
        title: "Apps",
        category: Category::DefaultApps,
        keywords: "installed defaults startup optional features permissions uninstall",
    },
    Page {
        module: "control_applets",
        title: "Control Panel",
        category: Category::DefaultApps,
        keywords: "control panel applets classic cpl msc device manager programs",
    },
    Page {
        module: "search",
        title: "Search",
        category: Category::Startup,
        keywords: "indexing semantic web search history find files",
    },
    Page {
        module: "personalization",
        title: "Personalization (advanced)",
        category: Category::Personalization,
        keywords: "theme accent wallpaper start taskbar font cursor lock screen",
    },
    Page {
        module: "multitasking",
        title: "Multitasking",
        category: Category::Personalization,
        keywords: "snap alt-tab workspaces tiling virtual desktops shake",
    },
    Page {
        module: "gaming",
        title: "Gaming (advanced)",
        category: Category::Gaming,
        keywords: "game mode overlay capture gpu controller proton fps",
    },
    Page {
        module: "accounts",
        title: "Accounts",
        category: Category::Users,
        keywords: "sign-in family sync email agent access password pin",
    },
    Page {
        module: "time_language",
        title: "Time & Language (advanced)",
        category: Category::TimeLanguage,
        keywords: "date time region language keyboard speech timezone",
    },
    Page {
        module: "system_update",
        title: "System & Update",
        category: Category::Update,
        keywords: "about recovery remote desktop clipboard update restart",
    },
    Page {
        module: "privacy_security",
        title: "Privacy & Security",
        category: Category::Privacy,
        keywords: "permissions location microphone camera security agent",
    },
    Page {
        module: "accessibility",
        title: "Accessibility (advanced)",
        category: Category::Accessibility,
        keywords: "vision hearing mobility magnifier narrator captions sticky keys contrast",
    },
    Page {
        module: "input",
        title: "Input",
        category: Category::Accessibility,
        keywords: "mouse pointer touchpad keyboard pen touch speed scroll",
    },
    Page {
        module: "advanced",
        title: "Advanced System Settings",
        category: Category::Update,
        keywords: "environment variables performance startup recovery sysdm advanced",
    },
    Page {
        module: "scheduler",
        title: "Task Scheduler",
        category: Category::Startup,
        keywords: "scheduled tasks cron trigger logon boot timer automation",
    },
    Page {
        module: "optimize",
        title: "Optimize Drives",
        category: Category::Storage,
        keywords: "defrag trim ssd hdd fragmentation optimize drives dfrgui",
    },
    Page {
        module: "troubleshooting",
        title: "Troubleshooting",
        category: Category::Update,
        keywords: "troubleshooter diagnostics fix problems guided repair",
    },
    Page {
        module: "storage_spaces",
        title: "Storage Spaces",
        category: Category::Storage,
        keywords: "storage pool raid mirror parity pooled volumes resiliency",
    },
    Page {
        module: "policy",
        title: "Group Policy",
        category: Category::Update,
        keywords: "group policy gpedit administrative templates computer user configuration",
    },
    Page {
        module: "config_editor",
        title: "Configuration Editor",
        category: Category::Update,
        keywords: "registry regedit configuration tree keys values export import",
    },
    Page {
        module: "color",
        title: "Color Management",
        category: Category::Display,
        keywords: "icc profile color management calibrate display printer rendering intent",
    },
    Page {
        module: "fonts",
        title: "Fonts",
        category: Category::Personalization,
        keywords: "fonts install font preview typefaces families hide",
    },
    Page {
        module: "charmap",
        title: "Character Map",
        category: Category::Accessibility,
        keywords: "character map charmap unicode symbols special characters copy glyph",
    },
    Page {
        module: "remote",
        title: "Remote Settings",
        category: Category::Network,
        keywords: "remote desktop remote assistance allow remote connections rdp",
    },
    Page {
        module: "power_plans",
        title: "Power Options",
        category: Category::Power,
        keywords: "power plan sleep hibernate screen timeout battery powercfg",
    },
    Page {
        module: "phone_modem",
        title: "Phone and Modem",
        category: Category::Network,
        keywords: "phone modem dialing rules area code telephon",
    },
    Page {
        module: "graphics_diag",
        title: "Graphics Diagnostic",
        category: Category::Display,
        keywords: "dxdiag graphics diagnostics gpu driver display adapter report",
    },
    Page {
        module: "family",
        title: "Family Safety",
        category: Category::Users,
        keywords: "family safety parental controls child account screen time limits",
    },
    Page {
        module: "explorer_options",
        title: "File Explorer Options",
        category: Category::Personalization,
        keywords: "folder options file explorer show hidden files extensions single click",
    },
    Page {
        module: "speech",
        title: "Speech Recognition",
        category: Category::Accessibility,
        keywords: "speech recognition voice control dictation microphone setup",
    },
];

pub fn page_for_module(module: &str) -> Option<&'static Page> {
    PAGES.iter().find(|p| p.module == module)
}

pub fn pages_for_category(cat: Category) -> Vec<&'static Page> {
    PAGES.iter().filter(|p| p.category == cat).collect()
}

fn ext_id(module: &str, native: &str) -> String {
    format!("ext.{module}.{native}")
}

pub fn is_ext_id(id: &str) -> bool {
    id.starts_with("ext.")
}

/// Config key holding a confirmed override for an extension row.
fn override_key(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn row(module: &str, native: &str, label: String, desc: String, kind: RowKind) -> Row {
    Row {
        id: ext_id(module, native),
        label,
        desc,
        kind,
    }
}

/// Convert a model module's native rows (unprefixed ids) to
/// registry rows.
fn native(module: &str, rows: Vec<Row>) -> Vec<Row> {
    rows.into_iter()
        .map(|r| row(module, &r.id, r.label, r.desc, r.kind))
        .collect()
}

fn header(page: &Page) -> Row {
    Row {
        id: format!("ext.{}.__header", page.module),
        label: page.title.to_string(),
        desc: if is_host_module(page.module) {
            "Advanced rows: confirmed changes apply to the host; partial/refused legs are reported by name"
                .into()
        } else {
            "Advanced rows: shared core settings apply live; the rest are stored preferences".into()
        },
        kind: RowKind::Info("More".into()),
    }
}

// ---------- stepper specs (shell-next10) ----------
//
// Steppers were percent-only in the registry: non-percent rows
// (hover delay ms, snap gap px, repeat rate /s, retention days)
// refused every write, percent rows outside 0..=100 (speaking
// rate 50..=200%, master ratio 20..=80%) were clamped to the
// wrong range, and host-apply replay divided every delta by 5
// regardless of the native step size. The table below is sourced
// from the native `apply` functions in settings_multitasking and
// settings_time_language (step, min, max per native id); unknown
// percent steppers keep the historic 5%/0..=100 behaviour and
// unknown unit steppers step by unit with wide bounds. One spec
// drives the GUI write, the stored-override overlay, and replay,
// so the three cannot drift.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepperSpec {
    pub step: i64,
    pub min: i64,
    pub max: i64,
    pub unit: &'static str,
}

/// (native id suffix, step, min, max, unit) from native apply().
const STEPPER_SPECS: &[(&str, i64, i64, i64, &str)] = &[
    // settings_multitasking::apply
    ("snap.hover_delay_ms", 100, 0, 2000, "ms"),
    ("snap.gap_px", 2, 0, 32, "px"),
    ("alt_tab.thumbnail_width_px", 20, 96, 480, "px"),
    ("alt_tab.delay_ms", 50, 0, 1000, "ms"),
    ("workspaces.count", 1, 1, 16, ""),
    ("tiling.inner_gap_px", 2, 0, 64, "px"),
    ("tiling.outer_gap_px", 2, 0, 64, "px"),
    ("tiling.master_ratio_pct", 5, 20, 80, "%"),
    ("tiling.master_count", 1, 1, 4, ""),
    ("tiling.border_width_px", 1, 0, 8, "px"),
    ("tiling.focus_delay_ms", 100, 0, 2000, "ms"),
    ("shake.threshold_px", 5, 8, 200, "px"),
    ("shake.required_reversals", 1, 2, 8, ""),
    ("shake.window_ms", 100, 300, 3000, "ms"),
    ("backgrounds.slideshow_interval_min", 5, 1, 1440, "min"),
    ("agent.session_grant_minutes", 5, 0, 480, "min"),
    ("audit.retention_days", 5, 1, 365, "days"),
    ("audit.max_entries", 1000, 100, 100_000, ""),
    // settings_time_language::apply
    ("keyboard.repeat_delay_ms", 50, 100, 1000, "ms"),
    ("keyboard.repeat_rate_per_sec", 5, 1, 50, "/s"),
    ("speech.tts_rate_pct", 10, 50, 200, "%"),
    ("agent.audit.retention_days", 30, 7, 3650, "days"),
    // settings_gaming model bound (replay buffer <= 3600 s)
    ("gaming.captures.replay_buffer", 5, 0, 3600, "s"),
];

/// Spec for a stepper row id + current value label. `None` only
/// when the label carries no number at all (not a real stepper).
pub fn stepper_spec(row_id: &str, label: &str) -> Option<StepperSpec> {
    for (suffix, step, min, max, unit) in STEPPER_SPECS {
        if row_id == *suffix || row_id.ends_with(&format!(".{suffix}")) {
            return Some(StepperSpec {
                step: *step,
                min: *min,
                max: *max,
                unit,
            });
        }
    }
    parse_stepper_number(label)?;
    let unit = stepper_unit(label);
    Some(match unit {
        "%" => StepperSpec {
            step: 5,
            min: 0,
            max: 100,
            unit: "%",
        },
        "ms" => StepperSpec {
            step: 50,
            min: 0,
            max: 10_000,
            unit: "ms",
        },
        "px" => StepperSpec {
            step: 2,
            min: 0,
            max: 512,
            unit: "px",
        },
        "min" => StepperSpec {
            step: 5,
            min: 0,
            max: 1440,
            unit: "min",
        },
        "s" => StepperSpec {
            step: 5,
            min: 0,
            max: 3600,
            unit: "s",
        },
        "days" => StepperSpec {
            step: 5,
            min: 0,
            max: 3650,
            unit: "days",
        },
        "/s" => StepperSpec {
            step: 1,
            min: 0,
            max: 240,
            unit: "/s",
        },
        _ => StepperSpec {
            step: 1,
            min: 0,
            max: 1000,
            unit: "",
        },
    })
}

/// Leading integer of a stepper label/value ("600 ms" -> 600,
/// "110%" -> 110, "30/s" -> 30). None when there is no number.
pub fn parse_stepper_number(s: &str) -> Option<i64> {
    let t = s.trim();
    let end = t
        .char_indices()
        .find(|(i, c)| !(c.is_ascii_digit() || (*i == 0 && *c == '-')))
        .map(|(i, _)| i)
        .unwrap_or(t.len());
    if end == 0 || (end == 1 && t.starts_with('-')) {
        return None;
    }
    t[..end].parse().ok()
}

fn stepper_unit(label: &str) -> &'static str {
    let t = label.trim();
    for unit in ["%", "/s", "ms", "px", "min", "days", "s"] {
        if t.ends_with(unit) {
            return unit;
        }
    }
    ""
}

pub fn format_stepper_value(spec: &StepperSpec, n: i64) -> String {
    match spec.unit {
        "" => format!("{n}"),
        "%" | "/s" => format!("{n}{}", spec.unit),
        unit => format!("{n} {unit}"),
    }
}

/// One stepper write: current label + delta steps -> stored
/// value, clamped to the spec range. Shared by GUI/agent/batch.
pub fn stepper_write_value(row_id: &str, label: &str, delta: i32) -> Option<String> {
    let spec = stepper_spec(row_id, label)?;
    let cur = parse_stepper_number(label)?;
    // Saturating: a forged label at i64::MAX must clamp to the
    // spec range, not panic on add-overflow before the clamp.
    let next = cur
        .saturating_add((delta as i64).saturating_mul(spec.step))
        .clamp(spec.min, spec.max);
    Some(format_stepper_value(&spec, next))
}

/// Apply a persisted override (if any) to a converted row so the
/// panel shows the confirmed stored value, not the model default.
fn apply_override(cfg: &Config, r: &mut Row) {
    let Some(v) = cfg.get_string(&override_key(&r.id)) else {
        return;
    };
    apply_value(r, v, "stored override");
}

/// Apply one stored/backend scalar value to a row, strict by
/// kind: a value that does not match the row kind is ignored
/// (model default shows), never coerced. Backend state stores
/// booleans as true/false where overrides store on/off; both
/// spellings are accepted for toggles here because both sources
/// are Crabby-written, and the desc suffix says which one won.
fn apply_value(r: &mut Row, v: &str, source: &str) {
    // Strict: a hand-edited/corrupt override that does not match
    // the row kind is ignored (model default shows), never
    // coerced — "yes"/"1"/"150%" must not silently flip a toggle
    // or peg a stepper.
    let row_id = r.id.clone();
    let applied = match &mut r.kind {
        RowKind::Toggle { on, .. } => match v {
            "on" | "true" => {
                *on = true;
                true
            }
            "off" | "false" => {
                *on = false;
                true
            }
            _ => false,
        },
        RowKind::Choice { options, selected } => match options.iter().position(|o| o == v) {
            Some(i) => {
                *selected = i;
                true
            }
            None => false,
        },
        RowKind::Stepper { label, frac } => {
            // Spec-driven: non-percent units and ranges outside
            // 0..=100 are real values, not corruption. A stored
            // value outside the spec range is still ignored.
            match (stepper_spec(&row_id, label), parse_stepper_number(v)) {
                (Some(spec), Some(n)) if (spec.min..=spec.max).contains(&n) => {
                    *label = format_stepper_value(&spec, n);
                    *frac = if spec.max > spec.min {
                        (n - spec.min) as f32 / (spec.max - spec.min) as f32
                    } else {
                        0.0
                    };
                    true
                }
                _ => false,
            }
        }
        _ => false,
    };
    if !applied {
        return;
    }
    if !r.desc.contains(source) {
        r.desc = format!("{} ({source})", r.desc);
    }
}

/// Rows for one registered page, overrides applied.
pub fn module_rows(page: &Page) -> Vec<Row> {
    let cfg = settings::load_config_file();
    module_rows_with(page, &cfg)
}

pub fn module_rows_with(page: &Page, cfg: &Config) -> Vec<Row> {
    module_rows_with_snapshot(page, cfg, &settings::Snapshot::default())
}

/// Like `module_rows_with`, but dispatched core rows read their
/// live value through the caller's real hardware snapshot, so
/// conditionally-writable rows (resolution / printers /
/// default apps, which only exist when the snapshot sees the
/// hardware) get the core-value overlay instead of silently
/// keeping the extension model default.
pub fn module_rows_with_snapshot(page: &Page, cfg: &Config, snap: &settings::Snapshot) -> Vec<Row> {
    let mut rows = native_rows(page.module);
    if is_host_module(page.module) {
        rows.insert(0, host_apply_row(page.module, cfg));
        if page.module == "storage" {
            use crate::settings_bundle::{chrome, Chrome, Lang};
            let lang = Lang::from_id(cfg.get_string("time.language").unwrap_or("en-us"));
            rows.insert(
                1,
                row(
                    page.module,
                    "host.cleanup_now",
                    chrome(Chrome::CleanupNow, lang).to_string(),
                    "Permanently deletes trash contents and the thumbnail cache now. Asks first; counts are measured after deletion."
                        .into(),
                    RowKind::Button {
                        label: "Clean up".into(),
                        danger: true,
                    },
                ),
            );
        }
    }
    // Dedupe by id (some modules repeat ids across sections).
    let mut seen = std::collections::BTreeSet::new();
    rows.retain(|r| seen.insert(r.id.clone()));
    // Applet backend state overlays under confirmed overrides:
    // the panel shows what the backend file actually holds, and
    // an override that has not synced yet still wins.
    let backend_scalars = if settings_applet_backends::has_backend(page.module) {
        settings_applet_backends::state_scalars(
            &settings_applet_backends::default_roots(),
            page.module,
        )
    } else {
        Vec::new()
    };
    for r in &mut rows {
        if core_dispatch_target(&r.id).is_some() {
            apply_core_overlay(cfg, snap, r);
        } else {
            let native =
                r.id.strip_prefix(&format!("ext.{}.", page.module))
                    .unwrap_or(&r.id);
            if let Some((_, v)) = backend_scalars.iter().find(|(k, _)| k == native) {
                apply_value(r, v, "backend state");
            }
            apply_override(cfg, r);
        }
    }
    rows
}

/// Extension rows appended under a core category: a header row per
/// page, then that page's rows.
pub fn category_rows(cat: Category) -> Vec<Row> {
    category_rows_with_snapshot(cat, &settings::Snapshot::default())
}

/// `category_rows` with the caller's real snapshot plumbed
/// into dispatched-row overlays (see
/// `module_rows_with_snapshot`). The GUI passes its probed
/// snapshot; headless callers without one keep the honest
/// bare-snapshot degradation via `category_rows`.
pub fn category_rows_with_snapshot(cat: Category, snap: &settings::Snapshot) -> Vec<Row> {
    category_rows_with(cat, &settings::load_config_file(), snap)
}

/// `category_rows_with_snapshot` with the persisted config
/// injected instead of loaded from disk, so callers that already
/// hold a config (and tests) get the same dispatched-row overlay
/// without touching the settings file.
pub fn category_rows_with(cat: Category, cfg: &Config, snap: &settings::Snapshot) -> Vec<Row> {
    let mut out = Vec::new();
    for page in pages_for_category(cat) {
        out.push(header(page));
        out.extend(module_rows_with_snapshot(page, cfg, snap));
    }
    out
}

fn native_rows(module: &str) -> Vec<Row> {
    match module {
        "accounts" => {
            let s = settings_accounts::AccountsSettings::default();
            let snap = settings_accounts::AccountsSnapshot::default();
            settings_accounts::rows(&s, &snap)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_accounts::AccountRowKind::Info(v) => RowKind::Info(v),
                        settings_accounts::AccountRowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_accounts::AccountRowKind::Action { enabled } => RowKind::Button {
                            label: if enabled {
                                "Open".into()
                            } else {
                                "Unavailable".into()
                            },
                            danger: false,
                        },
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "devices" => {
            let cfg = settings_devices::DevicesConfig::default();
            let snap = settings_devices::snapshot();
            let pairing = settings_devices::PairingList::default();
            settings_devices::Section::ALL
                .iter()
                .flat_map(|sec| settings_devices::rows(*sec, &cfg, &snap, &pairing))
                .map(|r| {
                    let kind = match r.kind {
                        settings_devices::RowKind::Info(v) => RowKind::Info(v),
                        settings_devices::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_devices::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_devices::RowKind::Action { button } => RowKind::Button {
                            label: button,
                            danger: false,
                        },
                    };
                    row(module, &r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "gaming" => {
            let s = settings_gaming::GamingSettings::default();
            settings_gaming::Section::ALL
                .iter()
                .flat_map(|sec| settings_gaming::rows(*sec, &s))
                .map(|r| {
                    let kind = match r.kind {
                        settings_gaming::RowKind::Info(v) => RowKind::Info(v),
                        settings_gaming::RowKind::Toggle { on } => {
                            RowKind::Toggle { on, locked: false }
                        }
                        settings_gaming::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_gaming::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "multitasking" => {
            let s = settings_multitasking::MultitaskingSettings::default();
            settings_multitasking::Section::ALL
                .iter()
                .flat_map(|sec| settings_multitasking::rows(*sec, &s))
                .map(|r| {
                    let kind = match r.kind {
                        settings_multitasking::RowKind::Info(v) => RowKind::Info(v),
                        settings_multitasking::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_multitasking::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_multitasking::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                    };
                    row(module, &r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "network" => {
            let s = settings_network::NetworkSettings::default();
            let snap = settings_network::snapshot();
            settings_network::Section::ALL
                .iter()
                .flat_map(|sec| settings_network::rows(*sec, &s, &snap))
                .map(|r| {
                    let kind = match r.kind {
                        settings_network::RowKind::Info(v) => RowKind::Info(v),
                        settings_network::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_network::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_network::RowKind::Action { button } => RowKind::Button {
                            label: button,
                            danger: false,
                        },
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "personalization" => {
            let s = settings_personalization::PersonalizationSettings::default();
            let env = settings_personalization::detect_environment();
            settings_personalization::rows(&s, &env)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_personalization::RowKind::Info(v) => RowKind::Info(v),
                        settings_personalization::RowKind::Toggle { on } => {
                            RowKind::Toggle { on, locked: false }
                        }
                        settings_personalization::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_personalization::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                        settings_personalization::RowKind::Swatch { detail, .. } => {
                            RowKind::Info(detail)
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "power" => {
            let s = settings_power::PowerSettings::default();
            let snap = settings_power::read_power_snapshot(None);
            settings_power::Section::ALL
                .iter()
                .flat_map(|sec| settings_power::rows(*sec, &s, &snap))
                .map(|r| {
                    let kind = match r.kind {
                        settings_power::RowKind::Info(v) => RowKind::Info(v),
                        settings_power::RowKind::Toggle { on } => {
                            RowKind::Toggle { on, locked: false }
                        }
                        settings_power::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_power::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                        // Session actions execute through the
                        // power backend on confirm (restart/
                        // shutdown still need the typed phrase).
                        settings_power::RowKind::SessionAction(a) => RowKind::Button {
                            label: a.label().to_string(),
                            danger: true,
                        },
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "privacy_security" => {
            let s = settings_privacy_security::PrivacySecuritySettings::default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            s.rows(now)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_privacy_security::RowKind::Info(v) => RowKind::Info(v),
                        settings_privacy_security::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_privacy_security::RowKind::Link { status, .. } => {
                            RowKind::Info(status)
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "sound" => {
            let s = settings_sound::SoundSettings::default();
            s.rows(&[], None)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_sound::RowKind::Info | settings_sound::RowKind::Link => {
                            RowKind::Info(r.value_label.clone())
                        }
                        settings_sound::RowKind::Toggle => RowKind::Toggle {
                            on: matches!(
                                r.value_label.to_ascii_lowercase().as_str(),
                                "on" | "true" | "yes"
                            ),
                            locked: false,
                        },
                        settings_sound::RowKind::Slider
                        | settings_sound::RowKind::BalanceSlider => {
                            let n: f32 = r.value_label.trim_end_matches('%').parse().unwrap_or(0.0);
                            RowKind::Stepper {
                                label: r.value_label.clone(),
                                frac: (n / 100.0).clamp(0.0, 1.0),
                            }
                        }
                        settings_sound::RowKind::Choice => match r.id.as_str() {
                            // Spatial/EQ apply through the DSP
                            // backend on confirm (backend_write_suffix).
                            "sound.spatial" => RowKind::Choice {
                                options: settings_sound::SpatialMode::ALL
                                    .iter()
                                    .map(|m| m.label().to_string())
                                    .collect(),
                                selected: settings_sound::SpatialMode::ALL
                                    .iter()
                                    .position(|m| m.label() == r.value_label)
                                    .unwrap_or(0),
                            },
                            "sound.equalizer" => RowKind::Choice {
                                options: [
                                    "Off",
                                    "Flat",
                                    "Bass boost",
                                    "Treble boost",
                                    "Vocal",
                                    "Loudness",
                                ]
                                .iter()
                                .map(|o| o.to_string())
                                .collect(),
                                selected: 0,
                            },
                            _ => RowKind::Info(r.value_label.clone()),
                        },
                        settings_sound::RowKind::Action => RowKind::Button {
                            label: if r.value_label.is_empty() {
                                "Run".into()
                            } else {
                                r.value_label.clone()
                            },
                            danger: false,
                        },
                    };
                    row(module, &r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "system_update" => {
            let s = settings_system_update::SystemUpdateSettings::default();
            let specs = settings_system_update::read_device_specs();
            settings_system_update::Section::ALL
                .iter()
                .flat_map(|sec| settings_system_update::rows(*sec, &s, &specs))
                .map(|r| {
                    let kind = match r.kind {
                        settings_system_update::RowKind::Info(v) => RowKind::Info(v),
                        settings_system_update::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_system_update::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_system_update::RowKind::Action { label } => RowKind::Button {
                            label,
                            danger: false,
                        },
                        settings_system_update::RowKind::Link { .. } => {
                            RowKind::Info("Open".into())
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "time_language" => {
            let s = settings_time_language::TimeLanguageSettings::default();
            settings_time_language::Section::ALL
                .iter()
                .flat_map(|sec| settings_time_language::rows(*sec, &s))
                .map(|r| {
                    let kind = match r.kind {
                        settings_time_language::RowKind::Info(v) => RowKind::Info(v),
                        settings_time_language::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_time_language::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_time_language::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        // Modules without a native rows(): render the serialized
        // model defaults (booleans become toggles, the rest info).
        "display" => text_rows(
            module,
            &settings_display::DisplaySettings::default().to_config_string(),
        ),
        "input" => text_rows(
            module,
            &settings_input::InputSettings::default().to_config_text(),
        ),
        "notifications" => text_rows(
            module,
            &settings_notifications::NotificationsSettings::default().to_config_text(),
        ),
        "search" => text_rows(
            module,
            &settings_search::SearchSettings::default().to_text(),
        ),
        "storage" => text_rows(
            module,
            &settings_storage::StorageSettings::defaults_for_home(&settings::home_dir()).to_text(),
        ),
        "accessibility" => accessibility_rows(module),
        "apps" => apps_rows(module),
        "control_applets" => settings_control_applets::icon_view()
            .into_iter()
            .map(|a| {
                // Mapped applets are activatable (deep-link or
                // sibling launch via settings_bundle); unmapped
                // ones stay honest Info rows with the reason.
                // Admin applets and Credential Manager ask for
                // confirmation before opening; the row says so
                // and renders danger-styled, matching the
                // launch plan's requires_confirmation flag.
                let needs_confirmation = a.admin || a.id == "credential-manager";
                let kind = match a.status {
                    settings_control_applets::Status::NotImplemented => {
                        RowKind::Info(a.status.label().to_string())
                    }
                    _ => RowKind::Button {
                        label: if needs_confirmation {
                            "Open\u{2026}".into()
                        } else {
                            "Open".into()
                        },
                        danger: needs_confirmation,
                    },
                };
                row(
                    module,
                    a.id,
                    a.name.to_string(),
                    format!(
                        "{} ({}) - {}{}",
                        a.description,
                        a.windows_ref,
                        a.status.label(),
                        if needs_confirmation {
                            "; administrator applet - asks for confirmation before opening"
                        } else {
                            ""
                        }
                    ),
                    kind,
                )
            })
            .collect(),
        "advanced" => native(module, settings_env::EnvSettings::default().rows()),
        "scheduler" => native(
            module,
            settings_scheduler::SchedulerSettings::default().rows(),
        ),
        "optimize" => native(
            module,
            settings_optimize::OptimizeSettings::default().rows(),
        ),
        "troubleshooting" => native(
            module,
            settings_troubleshoot::TroubleshootSettings::default().rows(),
        ),
        "storage_spaces" => native(
            module,
            settings_storage_spaces::StorageSpacesSettings::default().rows(),
        ),
        "policy" => native(module, settings_policy::PolicySettings::default().rows()),
        "config_editor" => native(
            module,
            settings_config_editor::ConfigEditorSettings::default().rows(),
        ),
        "color" => native(module, settings_color::ColorSettings::default().rows()),
        "fonts" => native(module, settings_fonts::FontsSettings::default().rows()),
        "charmap" => native(module, settings_charmap::CharmapSettings::default().rows()),
        "remote" => native(module, settings_remote::RemoteSettings::default().rows()),
        "power_plans" => native(module, settings_power_plans::PowerPlanSet::default().rows()),
        "phone_modem" => native(
            module,
            settings_phone_modem::PhoneModemSettings::default().rows(),
        ),
        // No probe data reaches the registry render, so the
        // rows say "not probed" instead of rendering a default
        // report's zero counts as if hardware were measured.
        "graphics_diag" => [
            ("graphics.adapters", "Display adapters"),
            ("graphics.sound_devices", "Sound devices"),
            ("graphics.input_devices", "Input devices"),
            ("graphics.total_vram_mb", "Total video memory"),
            ("graphics.problems", "Problems"),
            ("graphics.os_build", "OS build"),
            ("graphics.directx_equivalent", "DirectX equivalent"),
        ]
        .into_iter()
        .map(|(id, label)| {
            row(
                module,
                id,
                label.into(),
                "Not probed: no graphics inventory has been collected on this host".into(),
                RowKind::Info("not probed".into()),
            )
        })
        .collect(),
        "family" => native(module, settings_family::FamilySettings::default().rows()),
        "explorer_options" => native(
            module,
            settings_explorer_options::ExplorerSettings::default().rows(),
        ),
        "speech" => native(module, settings_speech::SpeechSettings::default().rows()),
        _ => Vec::new(),
    }
}

fn humanize(key: &str) -> String {
    let last = key.rsplit('.').next().unwrap_or(key);
    let mut out = String::new();
    for (i, word) in last.split('_').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(f) = chars.next() {
            out.extend(f.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

fn text_rows(module: &str, text: &str) -> Vec<Row> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            let value = value.trim().trim_matches('"').to_string();
            if key.is_empty() {
                return None;
            }
            let kind = match value.to_ascii_lowercase().as_str() {
                "true" | "on" | "yes" => RowKind::Toggle {
                    on: true,
                    locked: false,
                },
                "false" | "off" | "no" => RowKind::Toggle {
                    on: false,
                    locked: false,
                },
                _ => RowKind::Info(value),
            };
            Some(row(
                module,
                key,
                humanize(key),
                if is_host_module(module) {
                    "Applies to the host on confirm; partial/refused legs reported".into()
                } else {
                    "Stored preference (model default); asks first".into()
                },
                kind,
            ))
        })
        .collect()
}

fn accessibility_rows(module: &str) -> Vec<Row> {
    let s = settings_accessibility::AccessibilitySettings::default();
    let t = |id: &str, label: &str, on: bool| {
        row(
            module,
            id,
            label.into(),
            "Applies to the host on confirm; partial/refused legs reported".into(),
            RowKind::Toggle { on, locked: false },
        )
    };
    vec![
        t("vision.bold_text", "Bold text", s.vision.bold_text),
        t(
            "vision.reduce_motion",
            "Reduce motion",
            s.vision.reduce_motion,
        ),
        t(
            "vision.reduce_transparency",
            "Reduce transparency",
            s.vision.reduce_transparency,
        ),
        t("vision.magnifier", "Magnifier", s.vision.magnifier.enabled),
        t("vision.narrator", "Narrator", s.vision.narrator.enabled),
        t(
            "vision.color_filter",
            "Color filter",
            s.vision.color_filter.enabled,
        ),
        row(
            module,
            "vision.text_scale_pct",
            "Text scale".into(),
            "Core text size; applied to the host by Apply to host now".into(),
            RowKind::Info(format!("{}%", s.vision.text_scale_pct)),
        ),
        row(
            module,
            "vision.cursor_size_px",
            "Cursor size".into(),
            "Applied to the host by Apply to host now".into(),
            RowKind::Info(format!("{} px", s.vision.cursor_size_px)),
        ),
        t("hearing.captions", "Captions", s.hearing.captions.enabled),
        t(
            "hearing.live_captions",
            "Live captions",
            s.hearing.captions.live_captions,
        ),
        t("hearing.mono_audio", "Mono audio", s.hearing.mono_audio),
        t(
            "hearing.visual_alerts",
            "Visual alerts",
            s.hearing.visual_alerts,
        ),
        t(
            "mobility.sticky_keys",
            "Sticky keys",
            s.mobility.sticky_keys.enabled,
        ),
        t(
            "mobility.on_screen_keyboard",
            "On-screen keyboard",
            s.mobility.on_screen_keyboard,
        ),
    ]
}

fn apps_rows(module: &str) -> Vec<Row> {
    use crate::settings_bundle::{chrome, Chrome, Lang};
    let s = settings_apps::AppsSettings::default();
    let cfg = settings::load_config_file();
    let lang = Lang::from_id(cfg.get_string("time.language").unwrap_or("en-us"));
    // Uninstall picker: installed apps discovered from the
    // filesystem (Flatpak roots on Linux, WinGet Packages on
    // Windows; no spawn while rendering) through the same entry
    // point the confirmed executor re-checks. The choice is
    // stored as an override; the danger button below is the
    // confirmation gate and system packages stay protected.
    let os = settings_personalization::OsKind::current();
    let home = settings::home_dir();
    let discovered = settings_apps::discover_uninstallable_apps(
        os,
        &home,
        &settings_apps::local_app_data_dir(&home),
    );
    let uninstall_choice = if discovered.is_empty() {
        row(
            module,
            "uninstall.target",
            "Uninstall an app".into(),
            match os {
                settings_personalization::OsKind::Windows => {
                    "No winget packages found on this host; system packages are never uninstalled by Crabby"
                }
                settings_personalization::OsKind::MacOs => {
                    "Unavailable on macOS: bundle removal is not an operation Crabby fakes"
                }
                _ => {
                    "No Flatpak apps found on this host; system packages are never uninstalled by Crabby"
                }
            }
            .into(),
            RowKind::Info("None found".into()),
        )
    } else {
        row(
            module,
            "uninstall.target",
            "Uninstall an app".into(),
            match os {
                settings_personalization::OsKind::Windows => {
                    "Pick an installed winget package, then confirm below. Protected system packages refuse; user data is kept."
                }
                _ => {
                    "Pick an installed Flatpak app, then confirm below. User data is kept."
                }
            }
            .into(),
            RowKind::Choice {
                options: discovered.iter().map(|a| a.id.clone()).collect(),
                selected: 0,
            },
        )
    };
    vec![
        row(
            module,
            "agent.enabled",
            "Agent app actions".into(),
            "Stored preference; agent actions stay confirmation-gated".into(),
            RowKind::Toggle {
                on: s.agent.enabled,
                locked: false,
            },
        ),
        row(
            module,
            "defaults",
            "Default apps by type".into(),
            "Core Default Apps choices; applied to the host by the button above".into(),
            RowKind::Info("Core page".into()),
        ),
        row(
            module,
            "host.apply_startup",
            chrome(Chrome::ApplyStartupToHost, lang).to_string(),
            "Writes login startup entries to the host (Windows Run key; Linux autostart files and macOS Login Items refuse by name)".into(),
            RowKind::Button {
                label: "Apply".into(),
                danger: false,
            },
        ),
        row(
            module,
            "startup",
            "Startup apps".into(),
            "Login startup entries from the autostart snapshot".into(),
            RowKind::Info("Snapshot".into()),
        ),
        uninstall_choice,
        row(
            module,
            "uninstall.run",
            chrome(Chrome::UninstallSelectedApp, lang).to_string(),
            "Runs the package manager uninstall for the picked app (flatpak --user / winget). System apps are protected; app data is kept.".into(),
            RowKind::Button {
                label: "Uninstall".into(),
                danger: true,
            },
        ),
        row(
            module,
            "features",
            "Optional features".into(),
            "Optional feature toggles (model)".into(),
            RowKind::Info("Model".into()),
        ),
        row(
            module,
            "permissions",
            "App permissions".into(),
            "Per-app permission grants (model)".into(),
            RowKind::Info("Model".into()),
        ),
    ]
}

// ---------- search + deep-links ----------

#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub category: Category,
    pub row: Row,
    pub score: u32,
}

/// Ranked search over `(category, row)` pairs from every page.
/// Multi-token AND matching with accent/case folding, page
/// keywords/synonyms, and translated category labels, so
/// "energia bateria", "wifi dns" and "pantalla" all land.
/// Per token: label prefix > label substring > keyword/desc/id >
/// category. Header rows are excluded.
pub fn search(query: &str, all: &[(Category, Row)]) -> Vec<SearchHit> {
    use crate::settings_bundle::{category_label, fold, Lang};
    // Bounded: an agent-supplied query must not turn into an
    // unbounded per-row token loop.
    // Dedupe before the cap (proof19): 16 copies of one
    // token must not crowd out a distinct AND token, and
    // more than 16 distinct tokens is refused rather than
    // silently truncated into a broader search.
    let mut tokens: Vec<String> = Vec::new();
    for token in fold(query).split_whitespace().take(4096) {
        if !tokens.iter().any(|t| t == token) {
            tokens.push(token.to_string());
            if tokens.len() > 16 {
                return Vec::new();
            }
        }
    }
    if tokens.is_empty() {
        return Vec::new();
    }
    // Bounded scan: the row set is caller-supplied, so a
    // hostile or corrupt corpus must not turn one keystroke
    // into unbounded folding. The real registry is ~1k rows;
    // 16k is far above it. Per-field folding is likewise
    // capped (labels/descriptions past 512 chars cannot be
    // matched on their tail — an honest limit, not a silent
    // full-text claim).
    fn fold_capped(s: &str) -> String {
        fold(&s.chars().take(512).collect::<String>())
    }
    let mut hits: Vec<SearchHit> = all
        .iter()
        .take(16_384)
        .filter(|(_, r)| !r.id.ends_with(".__header"))
        .filter_map(|(cat, r)| {
            let label = fold_capped(&r.label);
            let desc = fold_capped(&r.desc);
            let id = fold_capped(&r.id);
            let keywords =
                r.id.strip_prefix("ext.")
                    .and_then(|rest| rest.split('.').next())
                    .and_then(page_for_module)
                    .map(|p| fold(p.keywords))
                    .unwrap_or_default();
            let cat_labels = Lang::ALL
                .iter()
                .map(|l| fold(category_label(*cat, *l)))
                .collect::<Vec<_>>()
                .join(" ");
            let mut total = 0u32;
            for tok in &tokens {
                let score = if label.starts_with(tok.as_str()) {
                    100
                } else if label.contains(tok.as_str()) {
                    60
                } else if keywords
                    .split_whitespace()
                    .any(|k| k.starts_with(tok.as_str()))
                {
                    45
                } else if desc.contains(tok.as_str()) || id.contains(tok.as_str()) {
                    30
                } else if cat_labels.contains(tok.as_str()) {
                    10
                } else {
                    return None;
                };
                total += score;
            }
            Some(SearchHit {
                category: *cat,
                row: r.clone(),
                score: total,
            })
        })
        .collect();
    // Deterministic even for duplicate labels/ids in a
    // caller-supplied corpus: score, label, category, id.
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.row.label.cmp(&b.row.label))
            .then(a.category.label().cmp(b.category.label()))
            .then(a.row.id.cmp(&b.row.id))
    });
    hits
}

/// Deep-link for a row: `settings://<category-slug>/<row-id>`,
/// the spelling agent search emits and
/// [`crate::settings_deeplink::parse_settings_deeplink`]
/// accepts. The slug is the canonical one from
/// [`crate::settings_deeplink::category_slug`] (the same table
/// `--open-settings` resolves), never re-derived from the
/// display label, so the two parsers cannot drift apart.
pub fn deep_link(cat: Category, row_id: &str) -> String {
    format!(
        "settings://{}/{row_id}",
        crate::settings_deeplink::category_slug(cat)
    )
}

/// Parse a settings deep link in any emitted spelling
/// (`settings://cat/row`, `crabby-settings://cat/row`,
/// ext-module slugs, core page ids, bare ext row ids, colon
/// row ids) via the one deeplink parser, returning the host
/// category and row id. A bare non-ext row id keeps the old
/// contract: category `None`, caller resolves it.
pub fn parse_deep_link(link: &str) -> Option<(Option<Category>, String)> {
    let text = link.trim();
    if text.is_empty() {
        return None;
    }
    match crate::settings_deeplink::parse_settings_deeplink(text) {
        Ok(parsed) => Some((
            Some(parsed.category),
            parsed.row.unwrap_or_else(|| parsed.slug.to_string()),
        )),
        Err(_) => {
            // Bare row id with no page head (`display.brightness`,
            // `startup.entry:foo.desktop`): not a deeplink page,
            // but a row the caller can resolve by search.
            // Hostile bare ids (`..`, `a..b`, `%2e%2e`,
            // `@evil`, over-long) are refused, never guessed:
            // a row id is only matched against the registry
            // by the caller, never used as a path.
            let valid_bare = !text.contains('/')
                && !text.contains("://")
                && text.chars().count() <= 128
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
                && !text.starts_with(['.', ':'])
                && !text.ends_with(['.', ':'])
                && !text.contains("..")
                && !text.contains("::");
            if valid_bare {
                Some((None, text.to_string()))
            } else {
                None
            }
        }
    }
}

/// Category owning an extension row id, if registered.
pub fn category_for_ext_id(id: &str) -> Option<Category> {
    let module = id.strip_prefix("ext.")?.split('.').next()?;
    page_for_module(module).map(|p| p.category)
}

// ---------- ext -> core backend dispatch (LEAP 3) ----------

/// Writable core row ids an extension row may duplicate. Kept in
/// sync with `settings::category_setting_ids` plus the writable
/// rows outside that reset list (`notifications.dnd`,
/// `sound.muted`, default-app dynamic choices); a test asserts
/// every id here is a real core row.
pub const WRITABLE_CORE_IDS: &[&str] = &[
    "display.brightness",
    "display.scale",
    "display.night_light",
    "display.resolution",
    "display.orientation",
    "sound.volume",
    "sound.muted",
    "sound.system_sounds",
    "notifications.dnd",
    "network.wifi",
    "network.airplane",
    "network.metered",
    "power.plan",
    "power.battery_saver",
    "power.screen_off",
    "power.sleep",
    "power.lid_action",
    "storage.sense",
    "storage.cleanup_schedule",
    "bluetooth.enabled",
    "bluetooth.discoverable",
    "bluetooth.auto_connect",
    "printers.default",
    "printers.duplex",
    "printers.color",
    "default_apps.browser",
    "default_apps.mail",
    "default_apps.files",
    "default_apps.terminal",
    "personalization.theme",
    "personalization.accent",
    "personalization.wallpaper",
    "personalization.density_preset",
    "personalization.ui_scale",
    "personalization.padding",
    "personalization.icon_scale",
    "personalization.radius",
    "personalization.taskbar_size",
    "personalization.sidebar_size",
    "personalization.taskbar_clock",
    "gaming.game_mode",
    "gaming.fps_overlay",
    "gaming.capture",
    "gaming.capture_quality",
    "accounts.auto_login",
    "accounts.lock_after",
    "accounts.require_password_on_wake",
    "time.timezone",
    "time.language",
    "time.keyboard_layout",
    "time.time_format",
    "time.date_format",
    "time.first_day",
    "update.channel",
    "update.auto",
    "privacy.location",
    "privacy.microphone",
    "privacy.camera",
    "privacy.activity_history",
    "privacy.nearby_discoverable",
    "privacy.agent_access",
    "accessibility.text_scale",
    "accessibility.high_contrast",
    "accessibility.reduce_motion",
    "accessibility.large_cursor",
    "accessibility.sticky_keys",
    "accessibility.screen_reader",
];

/// Extension rows whose native id names the same preference as a
/// core row under a different spelling. Only exact semantic
/// duplicates belong here; near-misses stay stored preferences.
const CORE_ALIASES: &[(&str, &str)] = &[
    ("ext.display.night_light.enabled", "display.night_light"),
    ("ext.storage.storage_sense.enabled", "storage.sense"),
    (
        "ext.accessibility.vision.reduce_motion",
        "accessibility.reduce_motion",
    ),
    (
        "ext.accessibility.mobility.sticky_keys",
        "accessibility.sticky_keys",
    ),
    (
        "ext.personalization.personalization.effects.reduce_motion",
        "accessibility.reduce_motion",
    ),
];

/// If this extension row duplicates a core setting, the core id
/// whose real backend (and persisted value) it shares. Such rows
/// are no longer stored-only: reads show the core value and
/// confirmed writes go through the core apply + backend effect,
/// exactly like the core row itself.
pub fn core_dispatch_target(ext_id: &str) -> Option<&'static str> {
    if let Some((_, core)) = CORE_ALIASES.iter().find(|(ext, _)| *ext == ext_id) {
        return Some(core);
    }
    let native = ext_id.strip_prefix("ext.")?.split_once('.')?.1;
    WRITABLE_CORE_IDS.iter().copied().find(|id| *id == native)
}

/// Current core value for a dispatched row, in the override value
/// spelling (`on`/`off`, option label, `NN%`), read from the
/// persisted core settings. `None` when the core row kind cannot
/// be represented (caller keeps the model default).
fn core_value(core_id: &str, cfg: &Config, snap: &settings::Snapshot) -> Option<String> {
    let core_settings = settings::Settings::from_config(cfg);
    for cat in Category::ALL {
        for row in settings::rows(cat, &core_settings, snap) {
            if row.id == core_id {
                return match row.kind {
                    RowKind::Toggle { on, .. } => Some(if on { "on".into() } else { "off".into() }),
                    RowKind::Choice { options, selected } => options.get(selected).cloned(),
                    RowKind::Stepper { label, .. } => Some(label),
                    _ => None,
                };
            }
        }
    }
    None
}

/// Overlay the live core value onto a dispatched extension row so
/// the panel never shows a stale model default for a setting the
/// core page already changed. Choice rows whose option spellings
/// differ from the core row's are left alone (no coercion).
fn apply_core_overlay(cfg: &Config, snap: &settings::Snapshot, r: &mut Row) {
    let Some(core_id) = core_dispatch_target(&r.id) else {
        return;
    };
    let Some(value) = core_value(core_id, cfg, snap) else {
        return;
    };
    let applied = match &mut r.kind {
        RowKind::Toggle { on, .. } => match value.as_str() {
            "on" => {
                *on = true;
                true
            }
            "off" => {
                *on = false;
                true
            }
            _ => false,
        },
        RowKind::Choice { options, selected } => {
            match options.iter().position(|o| o.eq_ignore_ascii_case(&value)) {
                Some(i) => {
                    *selected = i;
                    true
                }
                None => false,
            }
        }
        RowKind::Stepper { label, frac } => match parse_stepper_number(&value) {
            Some(n) if (0..=100).contains(&n) => {
                *label = format!("{n}%");
                *frac = n as f32 / 100.0;
                true
            }
            _ => false,
        },
        _ => false,
    };
    if applied && !r.desc.contains("core backend") {
        r.desc = format!("{} (shares the {core_id} core backend)", r.desc);
    }
}

/// Execute the shell effect of a dispatched core write with the
/// same honest suffixes the GUI core path and AgentApi use.
/// Caller has already confirmation-gated the write.
fn dispatch_effect_suffix(
    effect: settings::Effect,
    core_id: &str,
    s: &settings::Settings,
) -> String {
    use crate::settings_backends as backends;
    use crate::settings_backends_platform as pb;
    let platform = crate::settings_display::Platform::current();
    let caps = || pb::ToolCaps::probe(&backends::path_dirs());
    // Personalization/DND/display core rows apply through their
    // module executors (host theme/accent/wallpaper, notification
    // daemon DND, Win/mac display mode+scale) on top of the core
    // shell effect.
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(15),
    };
    match core_id {
        "personalization.theme" => {
            let theme = settings_personalization::ThemeMode::parse(&s.theme)
                .unwrap_or(settings_personalization::ThemeMode::Glass);
            return format!(
                " (backend: {})",
                settings_personalization::apply_theme_with(
                    &runner,
                    settings_personalization::OsKind::current(),
                    theme,
                )
                .message
            );
        }
        "personalization.accent" => {
            if let Some(accent) =
                settings_personalization::Accent::parse_config(&s.accent.to_ascii_lowercase())
            {
                return format!(
                    " (backend: {})",
                    settings_personalization::apply_accent_with(
                        &runner,
                        settings_personalization::OsKind::current(),
                        accent,
                    )
                    .message
                );
            }
        }
        "personalization.wallpaper" => {
            let mut wp = settings_personalization::WallpaperSettings::default();
            wp.source = settings_personalization::WallpaperSource::Builtin(s.wallpaper.clone());
            let env = settings_personalization::detect_environment();
            return format!(
                " (backend: {})",
                settings_personalization::apply_wallpaper_with(
                    &runner,
                    env.os,
                    env.desktop.as_deref(),
                    &wp,
                )
                .message
            );
        }
        "notifications.dnd" => {
            return format!(
                " (backend: {})",
                settings_notifications::set_do_not_disturb_with(
                    &runner,
                    platform,
                    s.do_not_disturb,
                )
                .message
            );
        }
        "display.resolution" | "display.orientation" | "display.scale"
            if platform != crate::settings_display::Platform::Linux =>
        {
            let resolution = settings_display::Resolution::parse(&s.display_resolution)
                .unwrap_or(settings_display::Resolution::new(1920, 1080));
            let mut monitor = settings_display::MonitorSettings::new(
                settings_display::MonitorId::new("primary"),
                settings_display::DisplayMode::new(
                    resolution,
                    settings_display::RefreshRate::from_hz(60),
                ),
            );
            monitor.primary = true;
            monitor.scale = settings_display::Scale::new(s.display_scale_pct);
            monitor.orientation = settings_display::Orientation::from_name(&s.display_orientation)
                .unwrap_or(settings_display::Orientation::Landscape);
            let outcome = if core_id == "display.scale" {
                settings_display::apply_display_scale_with(&runner, platform, monitor.scale)
            } else {
                settings_display::apply_display_mode_with(&runner, platform, &monitor)
            };
            return format!(" (backend: {})", outcome.message);
        }
        _ => {}
    }
    match effect {
        settings::Effect::None | settings::Effect::Theme => String::new(),
        settings::Effect::Volume => {
            let plan = pb::plan_volume_for(platform, &caps(), s.volume_pct, s.muted);
            settings::backend_plan_suffix(platform, core_id, &plan, true)
        }
        settings::Effect::Brightness => {
            if platform == crate::settings_display::Platform::Linux {
                backends::apply_brightness(
                    std::path::Path::new("/sys/class/backlight"),
                    s.brightness_pct,
                )
                .suffix()
            } else {
                let plan = pb::plan_brightness_for(platform, &caps(), s.brightness_pct);
                settings::backend_plan_suffix(platform, core_id, &plan, true)
            }
        }
        settings::Effect::PowerPlan => {
            if settings::apply_power_plan(&s.power_plan) {
                " (governor applied)".into()
            } else {
                " (stored; governor needs admin)".into()
            }
        }
        settings::Effect::DoNotDisturb => {
            " (backend: notification daemon DND applied above)".into()
        }
        settings::Effect::Wifi => settings::wifi_backend_suffix(s.wifi, true),
        settings::Effect::Bluetooth => {
            let plan = pb::plan_bluetooth_for(platform, &caps(), s.bluetooth_enabled);
            settings::backend_plan_suffix(platform, core_id, &plan, true)
        }
        settings::Effect::Airplane => {
            let plan = pb::plan_airplane_for(platform, &caps(), s.airplane_mode);
            settings::backend_plan_suffix(platform, core_id, &plan, true)
        }
        settings::Effect::DisplayMode => {
            let snap = settings::snapshot();
            if settings::apply_display_mode(&snap, s) {
                " (applied via xrandr)".into()
            } else {
                " (stored; xrandr unavailable)".into()
            }
        }
        settings::Effect::SystemPlan => {
            let snap = settings::snapshot();
            settings::system_plan_suffix(&snap, s, core_id, true)
        }
        settings::Effect::HostSurface => settings::core_host_suffix(s, core_id),
    }
}

/// Confirmed write to a dispatched extension row: translate the
/// interaction onto the core setting, persist it, run the core
/// backend effect, and report honestly. The ext override is not
/// written — the core value is the single source of truth.
fn apply_dispatched_write(
    row: &Row,
    core_id: &str,
    action: Action,
    choice_value: Option<&str>,
) -> Result<String, String> {
    let mut s = settings::Settings::load();
    let (effect, mut status) = match (&row.kind, action) {
        (RowKind::Toggle { on, locked }, Action::Toggle) => {
            if *locked {
                return Err(format!("{} is locked", row.label));
            }
            // Toggle only when the core value differs from the
            // desired state, so a stale ext row cannot flip the
            // core setting the wrong way.
            let cfg = settings::load_config_file();
            let current_on =
                core_value(core_id, &cfg, &settings::snapshot()).as_deref() == Some("on");
            if current_on == !on {
                (
                    settings::Effect::None,
                    format!("{} already {}", row.label, if *on { "off" } else { "on" }),
                )
            } else {
                settings::apply(&mut s, core_id, Action::Toggle)
            }
        }
        (RowKind::Choice { options, .. }, Action::Choice(j)) => {
            let value = match choice_value {
                Some(v) => {
                    if !options.iter().any(|o| o == v) {
                        return Err(format!("invalid choice {v:?} for {}", row.label));
                    }
                    v.to_string()
                }
                None => options
                    .get(j)
                    .cloned()
                    .ok_or_else(|| "invalid choice".to_string())?,
            };
            if settings::is_dynamic_choice(core_id) {
                let status = settings::apply_choice_value(&mut s, core_id, &value);
                if status.is_empty() || status.starts_with("Unknown") {
                    return Err(format!("{value} is not valid for {core_id}"));
                }
                let snap = settings::snapshot();
                let suffix = settings::dynamic_backend_status(&snap, &s, core_id, &value);
                s.save().map_err(|e| e.to_string())?;
                let _ = crate::settings_bundle::record_history(&row.id, &value);
                return Ok(format!("{status}{suffix} (via {core_id})"));
            }
            // Static choice: match the ext option spelling against
            // the core row's options; no match = honest refusal,
            // never a guessed index.
            let snap = settings::Snapshot::default();
            let core_options = Category::ALL
                .iter()
                .flat_map(|cat| settings::rows(*cat, &s, &snap))
                .find(|r| r.id == core_id)
                .and_then(|r| match r.kind {
                    RowKind::Choice { options, .. } => Some(options),
                    _ => None,
                })
                .ok_or_else(|| format!("{core_id} is not a choice setting"))?;
            let index = core_options
                .iter()
                .position(|o| {
                    o.eq_ignore_ascii_case(&value)
                        || o.replace(' ', "-").eq_ignore_ascii_case(&value)
                })
                .ok_or_else(|| {
                    format!(
                        "{value} has no equivalent in {core_id}: {}",
                        core_options.join(", ")
                    )
                })?;
            settings::apply(&mut s, core_id, Action::Choice(index))
        }
        (RowKind::Stepper { label, .. }, Action::Step(d)) => {
            let n: i64 = parse_stepper_number(label)
                .filter(|_| label.trim().ends_with('%'))
                .ok_or_else(|| format!("{} is not a percent stepper", row.label))?;
            let pct = (n + d as i64 * 5).clamp(0, 100) as u8;
            let effect = settings::set_stepper_value(&mut s, core_id, pct)
                .ok_or_else(|| format!("{core_id} is not a stepper setting"))?;
            (effect, format!("{}: {pct}%", row.label))
        }
        _ => return Err(format!("{} is read-only", row.label)),
    };
    status.push_str(&dispatch_effect_suffix(effect, core_id, &s));
    s.save().map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(&row.id, &status);
    Ok(format!("{status} (via {core_id})"))
}

// ---------- host-executor wiring (shell-next9) ----------
//
// The eight surfaces that gained host executors in shell-next8
// (input, accessibility, time & language, multitasking, privacy,
// search, storage, apps) are wired into this registry so every
// confirmed GUI write — and the explicit "Apply to host now"
// button at the top of each page — reconstructs the surface model
// from the persisted overrides (plus core Settings values where
// the core page owns the same preference) and runs the executor.
// The nine round-2 non-applet pages (accounts, devices, display,
// gaming, notifications, personalization, power, sound,
// system_update) joined them through
// `settings_applet_backends::non_applet_host_outcome`, which
// reconstructs each page model the same way and fails closed on
// corrupt overrides. The status line carries the executor's own
// Applied / Partial / Refused / Unavailable outcome with per-leg
// reasons; a stored override is never reported as applied when
// the host leg failed.

/// Modules whose confirmed writes apply to the host: the eight
/// round-1 surfaces plus the nine round-2 non-applet pages
/// (`settings_applet_backends::NON_APPLET_HOST_EXECUTOR_MODULES`).
pub const HOST_MODULES: &[&str] = &[
    "input",
    "accessibility",
    "time_language",
    "multitasking",
    "privacy_security",
    "search",
    "storage",
    "apps",
    "accounts",
    "devices",
    "display",
    "gaming",
    "notifications",
    "personalization",
    "power",
    "sound",
    "system_update",
];

pub fn is_host_module(module: &str) -> bool {
    HOST_MODULES.contains(&module)
}

/// Row id of the explicit apply button on a host page.
pub fn host_apply_row_id(module: &str) -> String {
    format!("ext.{module}.host.apply")
}

fn is_host_button_id(id: &str) -> bool {
    matches!(
        id,
        "ext.input.host.apply"
            | "ext.accessibility.host.apply"
            | "ext.time_language.host.apply"
            | "ext.multitasking.host.apply"
            | "ext.privacy_security.host.apply"
            | "ext.search.host.apply"
            | "ext.storage.host.apply"
            | "ext.storage.host.cleanup_now"
            | "ext.apps.host.apply_defaults"
            | "ext.apps.host.apply_startup"
            | "ext.apps.uninstall.run"
            | "ext.accounts.host.apply"
            | "ext.devices.host.apply"
            | "ext.display.host.apply"
            | "ext.gaming.host.apply"
            | "ext.notifications.host.apply"
            | "ext.personalization.host.apply"
            | "ext.power.host.apply"
            | "ext.sound.host.apply"
            | "ext.system_update.host.apply"
    )
}

/// Flatten string leaves under a dotted prefix. `Config::keys`
/// is top-level only and dotted writes nest, so override
/// collection must walk the table tree.
pub fn flatten_config_strings(cfg: &Config, prefix: &str) -> Vec<(String, String)> {
    fn walk(
        table: &std::collections::BTreeMap<String, ConfigValue>,
        path: &str,
        out: &mut Vec<(String, String)>,
    ) {
        for (k, v) in table {
            let child = if path.is_empty() {
                k.clone()
            } else {
                format!("{path}.{k}")
            };
            match v {
                ConfigValue::String(s) => out.push((child, s.clone())),
                ConfigValue::Table(t) => walk(t, &child, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    if let Some(table) = cfg.get(prefix).and_then(ConfigValue::as_table) {
        walk(table, prefix, &mut out);
    }
    out
}

/// Persisted overrides for one module as (native id, value).
fn module_overrides(cfg: &Config, module: &str) -> Vec<(String, String)> {
    let prefix = format!("ext.{module}.");
    flatten_config_strings(cfg, &format!("ext.{module}"))
        .into_iter()
        .filter_map(|(k, v)| {
            let native = k.strip_prefix(&prefix)?;
            // The apply buttons / uninstall picker are actions,
            // not model preferences.
            if native.starts_with("host.") || native == "uninstall.target" {
                return None;
            }
            Some((native.to_string(), v))
        })
        .collect()
}

/// Overlay `key=value` overrides onto a model's serialized
/// defaults (text-form modules: row ids are config keys).
fn text_overlay(default_text: &str, overrides: &[(String, String)]) -> String {
    let mut lines: Vec<String> = default_text.lines().map(|l| l.to_string()).collect();
    for (key, value) in overrides {
        // An override is one key=value line (proof19): a
        // newline/control in key or value would smuggle a
        // second setting past the confirmed row.
        if key.is_empty()
            || key
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '=')
            || value.chars().any(|c| c.is_control())
        {
            continue;
        }
        // Override spellings (on/off, NN%) translate against the
        // model line they replace: boolean lines take true/false,
        // numeric lines take the bare number. Anything else is
        // passed through for the module parser to judge.
        let value = match lines
            .iter()
            .find(|l| l.split_once('=').map(|(k, _)| k.trim()) == Some(key.as_str()))
            .and_then(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))
        {
            Some(default) if matches!(default.as_str(), "true" | "false") => match value.as_str() {
                "on" => "true".to_string(),
                "off" => "false".to_string(),
                _ => value.clone(),
            },
            Some(default) if default.parse::<i64>().is_ok() => {
                value.trim_end_matches('%').to_string()
            }
            // Choice overrides store the row's option label
            // ("Top left"); model text stores the slug
            // ("top_left" / "top-left"). Slugify against the
            // default line's own separator convention.
            Some(default)
                if !default.is_empty()
                    && default.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')
                    })
                    && !value.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')
                    }) =>
            {
                let sep = if default.contains('_') { '_' } else { '-' };
                value
                    .trim()
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { sep })
                    .collect::<String>()
                    .trim_matches(sep)
                    .to_string()
            }
            _ => value.clone(),
        };
        let new_line = format!("{key}={value}");
        match lines
            .iter_mut()
            .find(|l| l.split_once('=').map(|(k, _)| k.trim()) == Some(key.as_str()))
        {
            Some(slot) => *slot = new_line,
            None => lines.push(new_line),
        }
    }
    lines.join("\n")
}

fn override_bool(overrides: &[(String, String)], native: &str) -> Option<bool> {
    overrides
        .iter()
        .find(|(k, _)| k == native)
        .and_then(|(_, v)| match v.as_str() {
            "on" | "true" => Some(true),
            "off" | "false" => Some(false),
            _ => None,
        })
}

/// Replay stored overrides through a module's native `apply`
/// (toggle flips only when the stored value differs from the
/// model default; choices replay by option index; percent
/// steppers replay in native step sizes via `stepper_spec`).
fn replay_overrides<F>(rows: &[Row], overrides: &[(String, String)], mut apply: F)
where
    F: FnMut(&str, Action),
{
    for (native, value) in overrides {
        let Some(row) = rows.iter().find(|r| &r.id == native) else {
            continue;
        };
        match &row.kind {
            RowKind::Toggle { on, locked } => {
                if *locked {
                    continue;
                }
                let want = match value.as_str() {
                    "on" | "true" => Some(true),
                    "off" | "false" => Some(false),
                    _ => None,
                };
                if want == Some(!on) {
                    apply(native, Action::Toggle);
                }
            }
            RowKind::Choice { options, .. } => {
                if let Some(i) = options.iter().position(|o| o == value) {
                    apply(native, Action::Choice(i));
                }
            }
            RowKind::Stepper { label, .. } => {
                // Native step size from the spec table: replaying
                // a 600 ms hover delay in 5-unit steps (the old
                // percent assumption) landed nowhere near it, and
                // non-percent values never replayed at all.
                if let (Some(spec), Some(cur), Some(want)) = (
                    stepper_spec(native, label),
                    parse_stepper_number(label),
                    parse_stepper_number(value),
                ) {
                    let want = want.clamp(spec.min, spec.max);
                    let steps = ((want - cur) as f64 / spec.step as f64).round() as i32;
                    if steps != 0 {
                        apply(native, Action::Step(steps));
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn build_input(cfg: &Config) -> settings_input::InputSettings {
    let text = text_overlay(
        &settings_input::InputSettings::default().to_config_text(),
        &module_overrides(cfg, "input"),
    );
    settings_input::InputSettings::from_config_text(&text).0
}

pub fn build_accessibility(cfg: &Config) -> settings_accessibility::AccessibilitySettings {
    let overrides = module_overrides(cfg, "accessibility");
    let mut s = settings_accessibility::AccessibilitySettings::default();
    let set = |native: &str, slot: &mut bool| {
        if let Some(v) = override_bool(&overrides, native) {
            *slot = v;
        }
    };
    set("vision.bold_text", &mut s.vision.bold_text);
    set("vision.reduce_motion", &mut s.vision.reduce_motion);
    set(
        "vision.reduce_transparency",
        &mut s.vision.reduce_transparency,
    );
    set("vision.magnifier", &mut s.vision.magnifier.enabled);
    set("vision.narrator", &mut s.vision.narrator.enabled);
    set("vision.color_filter", &mut s.vision.color_filter.enabled);
    set("hearing.captions", &mut s.hearing.captions.enabled);
    set(
        "hearing.live_captions",
        &mut s.hearing.captions.live_captions,
    );
    set("hearing.mono_audio", &mut s.hearing.mono_audio);
    set("hearing.visual_alerts", &mut s.hearing.visual_alerts);
    set("mobility.sticky_keys", &mut s.mobility.sticky_keys.enabled);
    set(
        "mobility.on_screen_keyboard",
        &mut s.mobility.on_screen_keyboard,
    );
    // Core Accessibility page owns these preferences; when the
    // core keys exist they win over the advanced-page defaults.
    let core = settings::Settings::from_config(cfg);
    if cfg.get_int("accessibility.text_scale_pct").is_some()
        || cfg.get_int("appearance.text_scale_pct").is_some()
    {
        s.vision.text_scale_pct = core.text_scale_pct;
    }
    if cfg.get_bool("accessibility.high_contrast").is_some() {
        s.vision.contrast_mode = if core.high_contrast {
            settings_accessibility::ContrastMode::High
        } else {
            settings_accessibility::ContrastMode::Off
        };
    }
    if cfg.get_bool("accessibility.reduce_motion").is_some() {
        s.vision.reduce_motion = core.reduce_motion;
    }
    if cfg.get_bool("accessibility.large_cursor").is_some() && core.large_cursor {
        s.vision.cursor_size_px = s.vision.cursor_size_px.max(48);
    }
    if cfg.get_bool("accessibility.sticky_keys").is_some() {
        s.mobility.sticky_keys.enabled = core.sticky_keys;
    }
    if cfg.get_bool("accessibility.screen_reader").is_some() {
        s.vision.narrator.enabled = core.screen_reader;
    }
    s
}

fn build_time_language(cfg: &Config) -> settings_time_language::TimeLanguageSettings {
    let mut s = settings_time_language::TimeLanguageSettings::default();
    let rows: Vec<Row> = settings_time_language::Section::ALL
        .iter()
        .flat_map(|sec| settings_time_language::rows(*sec, &s))
        .map(|r| Row {
            id: r.id.to_string(),
            label: r.label,
            desc: r.desc,
            kind: match r.kind {
                settings_time_language::RowKind::Info(v) => RowKind::Info(v),
                settings_time_language::RowKind::Toggle { on, locked } => {
                    RowKind::Toggle { on, locked }
                }
                settings_time_language::RowKind::Choice { options, selected } => {
                    RowKind::Choice { options, selected }
                }
                settings_time_language::RowKind::Stepper { label, frac } => {
                    RowKind::Stepper { label, frac }
                }
            },
        })
        .collect();
    let mut audit = settings_time_language::AuditLog::new();
    replay_overrides(
        &rows,
        &module_overrides(cfg, "time_language"),
        |id, action| {
            let native = match action {
                Action::Toggle => settings_time_language::Action::Toggle,
                Action::Choice(i) => settings_time_language::Action::Choice(i),
                Action::Step(d) => settings_time_language::Action::Step(d),
                Action::Press => return,
            };
            settings_time_language::apply(
                &mut s,
                id,
                native,
                settings_time_language::Actor::User,
                true,
                0,
                &mut audit,
            );
        },
    );
    // Core Time & Language page owns zone/language/layout/format.
    let core = settings::Settings::from_config(cfg);
    if cfg
        .get_string("time.timezone")
        .is_some_and(|z| !z.is_empty())
    {
        s.time.timezone = core.timezone.clone();
    }
    if cfg.get_string("time.keyboard_layout").is_some() {
        s.keyboard.layouts = vec![core.keyboard_layout.clone()];
        s.keyboard.active_layout = 0;
    }
    if cfg.get_string("time.time_format").is_some() {
        s.time.hour_cycle = if core.time_format == "12h" {
            settings_time_language::HourCycle::H12
        } else {
            settings_time_language::HourCycle::H24
        };
    }
    if cfg.get_string("time.first_day").is_some() {
        s.time.first_weekday = if core.first_day == "sunday" {
            settings_time_language::Weekday::Sunday
        } else {
            settings_time_language::Weekday::Monday
        };
    }
    s
}

fn build_multitasking(cfg: &Config) -> settings_multitasking::MultitaskingSettings {
    let mut s = settings_multitasking::MultitaskingSettings::default();
    let rows: Vec<Row> = settings_multitasking::Section::ALL
        .iter()
        .flat_map(|sec| settings_multitasking::rows(*sec, &s))
        .map(|r| Row {
            id: r.id,
            label: r.label,
            desc: r.desc,
            kind: match r.kind {
                settings_multitasking::RowKind::Info(v) => RowKind::Info(v),
                settings_multitasking::RowKind::Toggle { on, locked } => {
                    RowKind::Toggle { on, locked }
                }
                settings_multitasking::RowKind::Choice { options, selected } => {
                    RowKind::Choice { options, selected }
                }
                settings_multitasking::RowKind::Stepper { label, frac } => {
                    RowKind::Stepper { label, frac }
                }
            },
        })
        .collect();
    replay_overrides(
        &rows,
        &module_overrides(cfg, "multitasking"),
        |id, action| {
            let native = match action {
                Action::Toggle => settings_multitasking::Action::Toggle,
                Action::Choice(i) => settings_multitasking::Action::Choice(i),
                Action::Step(d) => settings_multitasking::Action::Step(d),
                Action::Press => return,
            };
            settings_multitasking::apply(&mut s, id, native);
        },
    );
    s
}

fn build_privacy(cfg: &Config) -> settings_privacy_security::PrivacySecuritySettings {
    let mut s = settings_privacy_security::PrivacySecuritySettings::default();
    let rows: Vec<Row> = s
        .rows(0)
        .into_iter()
        .map(|r| Row {
            id: r.id.to_string(),
            label: r.label,
            desc: r.desc,
            kind: match r.kind {
                settings_privacy_security::RowKind::Info(v) => RowKind::Info(v),
                settings_privacy_security::RowKind::Toggle { on, locked } => {
                    RowKind::Toggle { on, locked }
                }
                settings_privacy_security::RowKind::Link { status, .. } => RowKind::Info(status),
            },
        })
        .collect();
    replay_overrides(
        &rows,
        &module_overrides(cfg, "privacy_security"),
        |id, action| {
            if action == Action::Toggle {
                s.apply_toggle(id);
            }
        },
    );
    // Core Privacy / Users pages own these preferences.
    let core = settings::Settings::from_config(cfg);
    if cfg.get_bool("privacy.camera").is_some() {
        s.camera = core.camera;
    }
    if cfg.get_bool("privacy.microphone").is_some() {
        s.microphone = core.microphone;
    }
    if cfg.get_bool("privacy.location").is_some() {
        s.location = core.location;
    }
    if cfg.get_bool("privacy.activity_history").is_some() {
        s.activity.enabled = core.activity_history;
    }
    if cfg.get_int("accounts.lock_after_min").is_some() {
        s.auto_lock_minutes = core.lock_after_min;
    }
    if cfg.get_bool("accounts.require_password_on_wake").is_some() {
        s.require_password_on_wake = core.require_password_on_wake;
    }
    s
}

/// Live Search settings (ext.search overrides over defaults),
/// for hosts that must honour history/private-mode policy.
pub fn search_settings(cfg: &Config) -> settings_search::SearchSettings {
    build_search(cfg)
}

fn build_search(cfg: &Config) -> settings_search::SearchSettings {
    let text = text_overlay(
        &settings_search::SearchSettings::default().to_text(),
        &module_overrides(cfg, "search"),
    );
    settings_search::SearchSettings::parse(&text)
}

fn build_storage(cfg: &Config) -> settings_storage::StorageSettings {
    let home = settings::home_dir();
    let text = text_overlay(
        &settings_storage::StorageSettings::defaults_for_home(&home).to_text(),
        &module_overrides(cfg, "storage"),
    );
    let mut s = settings_storage::StorageSettings::parse(&text, &home);
    // Core Storage page owns the sense toggle + cleanup cadence.
    let core = settings::Settings::from_config(cfg);
    if cfg.get_bool("storage.sense").is_some() {
        s.sense.enabled = core.storage_sense;
    }
    if cfg.get_string("storage.cleanup_schedule").is_some() {
        s.sense.empty_trash_after_days = match core.cleanup_schedule.as_str() {
            "weekly" => Some(7),
            "monthly" => Some(30),
            _ => None,
        };
        s.sense.delete_temp_after_days = s.sense.empty_trash_after_days;
    }
    s
}

/// Default-app assignments from the core Default Apps page
/// (browser/mail/files desktop ids + the MIME keys each role
/// owns). Terminal has no freedesktop default key and is not
/// claimed here.
fn build_default_apps(cfg: &Config) -> settings_apps::DefaultApps {
    let core = settings::Settings::from_config(cfg);
    let mut installed = settings_apps::InstalledApps::new();
    let mut defaults = settings_apps::DefaultApps::new();
    for (role, app_id) in [
        ("browser", &core.default_browser),
        ("mail", &core.default_mail),
        ("files", &core.default_files),
    ] {
        if app_id.is_empty() {
            continue;
        }
        let mimes = settings::default_app_mimes(role);
        if installed.get(app_id).is_none() {
            let mut app = settings_apps::InstalledApp::new(app_id, app_id, app_id);
            app.mime_types = mimes.iter().map(|m| m.to_string()).collect();
            if installed.add(app).is_err() {
                continue;
            }
        }
        for mime in mimes {
            let _ = defaults.set_for_mime(&installed, mime, app_id);
        }
    }
    defaults
}

/// Startup entries from the live autostart snapshot.
fn build_startup_apps() -> settings_apps::StartupApps {
    let snap = settings::snapshot();
    let mut startup = settings_apps::StartupApps::new();
    for entry in &snap.autostart {
        let id = entry.file.trim_end_matches(".desktop").to_string();
        let _ = startup.add(settings_apps::StartupEntry {
            id,
            name: entry.name.clone(),
            command: if entry.exec.is_empty() {
                entry.file.clone()
            } else {
                entry.exec.clone()
            },
            enabled: entry.enabled,
            delay_secs: 0,
            impact: settings_apps::StartupImpact::Low,
            source: settings_apps::StartupSource::XdgAutostart,
        });
    }
    startup
}

// Round-2 non-applet host surfaces reconstruct in
// `settings_applet_backends::non_applet_host_outcome`
// (fail-closed on corrupt overrides); the applet host
// surfaces (advanced / explorer_options / speech) reconstruct
// from their backend state in `applet_host_outcome` there.

/// Run one host surface's executor against the persisted state.
/// `None` for non-host modules. This is the single entry point
/// the GUI write path, the apply buttons, and the batch engine
/// share, so the three can never drift.
pub fn host_apply_outcome(
    module: &str,
    cfg: &Config,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Option<crate::settings_backends::HostOutcome> {
    Some(match module {
        "input" => settings_input::apply_input_with(runner, os, &build_input(cfg)),
        "accessibility" => {
            settings_accessibility::apply_accessibility_with(runner, os, &build_accessibility(cfg))
        }
        "time_language" => {
            settings_time_language::apply_time_language_with(runner, os, &build_time_language(cfg))
        }
        "multitasking" => {
            settings_multitasking::apply_multitasking_with(runner, os, &build_multitasking(cfg))
        }
        "privacy_security" => {
            settings_privacy_security::apply_privacy_with(runner, os, &build_privacy(cfg))
        }
        "search" => settings_search::apply_search_with(
            runner,
            os,
            &build_search(cfg),
            &settings::home_dir().to_string_lossy(),
        ),
        "storage" => settings_storage::apply_storage_with(runner, os, &build_storage(cfg)),
        "apps" => settings_apps::apply_default_apps_with(runner, os, &build_default_apps(cfg)),
        // Round-2 non-applet pages: reconstruction (with its
        // fail-closed corrupt-override refusal) lives in the
        // applet-backends dispatch; `None` there means the
        // module has no host executor at all.
        _ => return settings_applet_backends::non_applet_host_outcome(module, cfg, runner, os),
    })
}

/// Status suffix for a confirmed host-module write: the
/// executor's honest outcome, never a bare "stored".
fn host_write_suffix(module: &str) -> Option<String> {
    let cfg = settings::load_config_file();
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(20),
    };
    let outcome = host_apply_outcome(
        module,
        &cfg,
        &runner,
        crate::settings_personalization::OsKind::current(),
    )?;
    Some(format!(" (host: {})", outcome.message))
}

/// Host suffix for a row whose own backend leg already ran
/// (backend-write rows on host pages — gaming game mode, sound
/// mono/EQ/mic, power profiles): the confirmation promised the
/// whole page applies, so the page executor runs too and its
/// outcome rides after the row's own leg. Empty for non-host
/// modules and for apps, whose writes never apply defaults.
fn host_suffix_after_backend(row_id: &str) -> String {
    match applet_module_of(row_id) {
        Some(module) if module != "apps" && is_host_module(module) => {
            host_write_suffix(module).unwrap_or_default()
        }
        _ => String::new(),
    }
}

/// Execute a confirmed host button (apply / cleanup / uninstall).
fn apply_host_button(row: &Row) -> Option<Result<String, String>> {
    if !is_host_button_id(&row.id) {
        return None;
    }
    let cfg = settings::load_config_file();
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(60),
    };
    let os = crate::settings_personalization::OsKind::current();
    let message = match row.id.as_str() {
        "ext.storage.host.cleanup_now" => {
            // Destructive and confirmation-gated by the caller;
            // counts are measured, never estimated.
            let trash = settings::empty_trash();
            let thumbs = settings::clear_thumbnail_cache();
            match (trash, thumbs) {
                (Ok((t_items, t_bytes)), Ok((c_items, c_bytes))) => format!(
                    "Cleanup done: {} trash item(s) ({}) and {} thumbnail(s) ({}) deleted",
                    t_items,
                    settings::human_bytes(t_bytes),
                    c_items,
                    settings::human_bytes(c_bytes)
                ),
                (Err(e), _) => format!("Cleanup failed emptying trash: {e}"),
                (_, Err(e)) => format!("Cleanup failed clearing thumbnail cache: {e}"),
            }
        }
        "ext.apps.host.apply_defaults" => {
            settings_apps::apply_default_apps_with(&runner, os, &build_default_apps(&cfg)).message
        }
        "ext.apps.host.apply_startup" => {
            settings_apps::apply_startup_with(&runner, os, &build_startup_apps()).message
        }
        "ext.apps.uninstall.run" => {
            // The picker override names the target; the plan is
            // confirmed by the caller's confirmation dialog, and
            // the executor re-checks system-app protection.
            let target = cfg
                .get_string("ext.apps.uninstall.target")
                .unwrap_or_default()
                .to_string();
            if target.is_empty() {
                "Uninstall not run: pick an app in the uninstall list first".into()
            } else {
                let home = settings::home_dir();
                match settings_apps::discover_uninstallable_apps(
                    os,
                    &home,
                    &settings_apps::local_app_data_dir(&home),
                )
                .into_iter()
                .find(|a| a.id == target)
                {
                    Some(app) => {
                        let plan = settings_apps::UninstallPlan {
                            app_id: app.id.clone(),
                            app_name: app.name.clone(),
                            remove_data: false,
                            reclaim_bytes: 0,
                            kept_data_bytes: 0,
                            affected_defaults: Vec::new(),
                            startup_entry_ids: Vec::new(),
                            explicit_permissions: 0,
                            requires_admin: false,
                            warnings: Vec::new(),
                            state: settings_apps::PlanState::Confirmed,
                        };
                        settings_apps::execute_uninstall_with(&runner, os, &plan, &app).message
                    }
                    None => format!(
                        "Uninstall not run: {target} is not an installed app Crabby can uninstall on this host"
                    ),
                }
            }
        }
        _ => {
            let module = applet_module_of(&row.id)?;
            host_apply_outcome(module, &cfg, &runner, os)?.message
        }
    };
    let _ = crate::settings_bundle::record_history(&row.id, &message);
    Some(Ok(format!("{}: {}", row.label, message)))
}

/// The explicit apply button prepended to every host page, so a
/// surface is operable even where its rows are read-only info.
fn host_apply_row(module: &str, cfg: &Config) -> Row {
    use crate::settings_bundle::{chrome, Chrome, Lang};
    let lang = Lang::from_id(cfg.get_string("time.language").unwrap_or("en-us"));
    let (native, label, desc) = match module {
        "apps" => (
            "host.apply_defaults",
            chrome(Chrome::ApplyDefaultsToHost, lang).to_string(),
            "Writes the core Default Apps choices to the host (xdg-mime / duti; Windows UserChoice is hash-protected and refuses by name). Partial and refused legs are reported, never faked."
                .to_string(),
        ),
        "storage" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies cleanup policy and save locations to the host now. Legs with no honest stock command refuse by name; nothing is deleted by this button."
                .to_string(),
        ),
        "privacy_security" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies camera, microphone, location, activity and lock policy to the host now. Every leg is reported; refused legs stay stored only."
                .to_string(),
        ),
        "accounts" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies this page's sign-in-on-wake policy to the host now. Auto-login, PIN, sync and email legs have no unprivileged writer and refuse by name; no credentials are changed."
                .to_string(),
        ),
        "devices" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies Bluetooth, autoplay and default-printer preferences to the host now. Per-device actions keep their own buttons; legs with no stock command refuse by name."
                .to_string(),
        ),
        "display" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies fractional scaling, display sleep and lock-on-sleep to the host now. Monitor topology is not stored in overrides, so orientation/arrangement legs are absent; HDR/VRR legs refuse by name."
                .to_string(),
        ),
        "system_update" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies update and clipboard-history preferences to the host now; it does not check for, download or install updates. Channel, restart-scheduling and remote legs refuse by name."
                .to_string(),
        ),
        _ => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies this page's stored preferences to the host now (allowlisted unprivileged tools, GNOME read-back verified). Partial and refused legs are reported by name."
                .to_string(),
        ),
    };
    row(
        module,
        native,
        label,
        desc,
        RowKind::Button {
            label: "Apply".into(),
            danger: false,
        },
    )
}

// ---------- confirmation-gated writes ----------

/// Map a devices button row to its backend effect, resolving
/// the target device from the live snapshot. `None` for rows
/// that are not executable device actions.
fn device_effect_for(row: &Row) -> Option<settings_devices::Effect> {
    let native = row.id.strip_prefix("ext.devices.")?;
    let snap = settings_devices::snapshot();
    let first_id = |devices: &[settings_devices::Device]| {
        devices
            .first()
            .map(|d| d.id.clone())
            .unwrap_or_else(|| "default".into())
    };
    match native {
        "bluetooth.scan" => {
            Some(settings_devices::Effect::RequestBluetoothScan { timeout_secs: 10 })
        }
        "printers.add" => Some(settings_devices::Effect::CupsAddPrinter),
        "scanners.scan" => Some(settings_devices::Effect::SaneScan {
            id: first_id(&snap.scanners),
        }),
        "cameras.preview" => Some(settings_devices::Effect::CameraPreview {
            id: first_id(&snap.cameras),
        }),
        "pens.calibrate" => Some(settings_devices::Effect::PenCalibrate {
            id: first_id(&snap.pens),
        }),
        "usb.eject" => {
            let target = snap
                .usb_devices
                .iter()
                .find(|d| d.kind == settings_devices::DeviceKind::Storage)
                .or_else(|| snap.usb_devices.first())
                .map(|d| d.id.clone())
                .unwrap_or_else(|| "default".into());
            Some(settings_devices::Effect::EjectUsb { id: target })
        }
        _ => None,
    }
}

/// Execute a confirmed devices button through the backend
/// executor and report its honest outcome. Scan output lands
/// in ~/Pictures with a timestamped name (created on demand
/// only when a SANE device actually scans).
fn apply_device_button(row: &Row) -> Option<Result<String, String>> {
    let effect = device_effect_for(row)?;
    let timeout = match &effect {
        settings_devices::Effect::RequestBluetoothScan { timeout_secs } => {
            std::time::Duration::from_secs(u64::from(*timeout_secs) + 5)
        }
        settings_devices::Effect::SaneScan { .. } => std::time::Duration::from_secs(60),
        _ => std::time::Duration::from_secs(15),
    };
    let runner = crate::settings_backends::SystemRunner { timeout };
    let pictures = std::env::var_os("HOME")
        .map(|h| std::path::PathBuf::from(h).join("Pictures"))
        .unwrap_or_else(|| std::path::PathBuf::from("Pictures"));
    let scan_output = pictures.join(format!(
        "crabby-scan-{}.png",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    ));
    if matches!(effect, settings_devices::Effect::SaneScan { .. }) {
        let _ = std::fs::create_dir_all(&pictures);
    }
    let outcome = settings_devices::execute_effect(
        &effect,
        &runner,
        std::path::Path::new("/sys"),
        Some(&scan_output),
    );
    let _ = crate::settings_bundle::record_history(&row.id, &outcome.message);
    Some(Ok(format!("{}: {}", row.label, outcome.message)))
}

/// Button rows that execute a real backend on confirm instead of
/// storing "requested": power session actions, update check /
/// Crabby-settings reset, sound test/reset, account sign-in
/// configuration. Restart/shutdown refuse here (typed phrase
/// required, which a click-confirm cannot supply); system reset
/// refuses (no reinstall backend). Everything else returns None
/// and keeps the stored-preference path.
fn backend_button(row: &Row) -> Option<Result<String, String>> {
    let runner = |secs: u64| crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(secs),
    };
    let outcome: Option<String> = match row.id.as_str() {
        "ext.network.network.wifi.scan" => Some(
            match settings_network::scan_wifi_networks_with(&runner(15)) {
                Ok(nets) if nets.is_empty() => "no networks found".to_string(),
                Ok(nets) => {
                    let shown: Vec<String> = nets
                        .iter()
                        .take(8)
                        .map(|n| {
                            format!(
                                "{}{} ({}%, {})",
                                n.ssid,
                                if n.connected { " [connected]" } else { "" },
                                n.signal_percent()
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "?".into()),
                                n.security.as_str()
                            )
                        })
                        .collect();
                    format!("{} network(s): {}", nets.len(), shown.join(", "))
                }
                Err(outcome) => outcome.message,
            },
        ),
        "ext.network.network.vpn.connect" => Some({
            use crate::settings_network_backend as nb;
            let tools = nb::NetTools::probe_path();
            match nb::list_connections(&runner(15), tools) {
                Ok(conns) => {
                    let vpns: Vec<&nb::NmConnection> =
                        conns.iter().filter(|c| c.is_vpn()).collect();
                    if vpns.is_empty() {
                        "no VPN profiles in NetworkManager".to_string()
                    } else {
                        let shown: Vec<String> = vpns
                            .iter()
                            .map(|c| {
                                format!(
                                    "{}{}",
                                    c.name,
                                    if c.is_active() { " [active]" } else { "" }
                                )
                            })
                            .collect();
                        format!("VPN profiles: {}", shown.join(", "))
                    }
                }
                Err(e) => format!("VPN check unavailable: {e}"),
            }
        }),
        "ext.power.power.session.sleep" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::Sleep,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.hibernate" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::Hibernate,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.lock" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::Lock,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.logout" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::LogOut,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.restart" | "ext.power.power.session.shutdown" => Some(
            settings_power::execute_session_action_with(
                if row.id.ends_with("restart") {
                    settings_power::SessionAction::Restart
                } else {
                    settings_power::SessionAction::Shutdown
                },
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.system_update.update.check" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let os_release =
                std::fs::read_to_string("/etc/os-release").unwrap_or_default();
            let mut cfg = settings_system_update::UpdateConfig::default();
            Some(
                cfg.check_for_updates_with(now, &runner(60), &os_release)
                    .summary(),
            )
        }
        "ext.system_update.recovery.reset_settings" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let dir = settings::home_dir().join(".config/crabby");
            Some(
                settings_system_update::reset_crabby_settings(&dir, now)
                    .unwrap_or_else(|e| e),
            )
        }
        "ext.system_update.recovery.reset_system" => Some(
            "System reset not run: no reinstall backend exists; this stays a gated plan (backup, power, typed RESET) in Recovery".into(),
        ),
        "ext.sound.sound.test" => Some(
            settings_sound::play_test_sound_with(
                &runner(15),
                &settings_sound::default_sound_roots(),
            )
            .message,
        ),
        "ext.sound.sound.reset" => {
            Some(settings_sound::reset_sound_with(&runner(15)).message)
        }
        "ext.accounts.accounts.signin.password"
        | "ext.accounts.accounts.signin.pin"
        | "ext.accounts.accounts.signin.fingerprint"
        | "ext.accounts.accounts.signin.face" => {
            let method = match row.id.rsplit('.').next() {
                Some("password") => settings_accounts::SignInMethod::Password,
                Some("pin") => settings_accounts::SignInMethod::Pin,
                Some("fingerprint") => settings_accounts::SignInMethod::Fingerprint,
                _ => settings_accounts::SignInMethod::Face,
            };
            let username = std::env::var("USER").unwrap_or_default();
            Some(
                settings_accounts::configure_signin_with(
                    method,
                    &runner(120),
                    &crate::settings_backends::path_dirs(),
                    &username,
                )
                .message,
            )
        }
        "ext.accounts.accounts.family.add" => Some(
            "Add account not run: creating a system account needs admin (useradd); Crabby never escalates from Settings".into(),
        ),
        _ => None,
    };
    let message = outcome?;
    let _ = crate::settings_bundle::record_history(&row.id, &message);
    Some(Ok(format!("{}: {}", row.label, message)))
}

fn is_backend_button(id: &str) -> bool {
    matches!(
        id,
        "ext.network.network.wifi.scan"
            | "ext.network.network.vpn.connect"
            | "ext.power.power.session.sleep"
            | "ext.power.power.session.hibernate"
            | "ext.power.power.session.lock"
            | "ext.power.power.session.logout"
            | "ext.power.power.session.restart"
            | "ext.power.power.session.shutdown"
            | "ext.system_update.update.check"
            | "ext.system_update.recovery.reset_settings"
            | "ext.system_update.recovery.reset_system"
            | "ext.sound.sound.test"
            | "ext.sound.sound.reset"
            | "ext.accounts.accounts.signin.password"
            | "ext.accounts.accounts.signin.pin"
            | "ext.accounts.accounts.signin.fingerprint"
            | "ext.accounts.accounts.signin.face"
            | "ext.accounts.accounts.family.add"
    )
}

/// Stored writes that also apply through a real backend after
/// the override persists. Returns the honest suffix; a backend
/// failure never undoes the stored preference and says so.
fn backend_write_suffix(row: &Row, value: &str) -> Option<String> {
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(15),
    };
    let on = value == "on";
    let message = match row.id.as_str() {
        "ext.network.network.wifi_enabled" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetWifiEnabled(on),
                &runner,
            )
            .message
        }
        "ext.network.network.airplane_mode" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetAirplaneMode(on),
                &runner,
            )
            .message
        }
        "ext.network.network.ethernet_enabled" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetEthernetEnabled(on),
                &runner,
            )
            .message
        }
        "ext.network.network.wifi.auto_connect" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetWifiAutoConnect(on),
                &runner,
            )
            .message
        }
        "ext.network.network.wifi.mac_randomization" => {
            let mode = settings_network::MacRandomization::from_str(value)?;
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetMacRandomization(mode),
                &runner,
            )
            .message
        }
        "ext.network.network.proxy.mode" => {
            let mut proxy = settings_network::ProxySettings::default();
            proxy.mode = match value.to_ascii_lowercase().as_str() {
                "off" | "none" => settings_network::ProxyMode::Off,
                "manual" => settings_network::ProxyMode::Manual,
                "auto-pac" | "auto" | "pac" => settings_network::ProxyMode::AutoPac,
                _ => return None,
            };
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetProxy(proxy),
                &runner,
            )
            .message
        }
        "ext.network.network.dns.mode" => {
            let mut dns = settings_network::DnsSettings::default();
            dns.mode = match value.to_ascii_lowercase().as_str() {
                "auto" => settings_network::DnsMode::Auto,
                "manual" => settings_network::DnsMode::Manual,
                "doh" => settings_network::DnsMode::EncryptedHttps,
                "dot" => settings_network::DnsMode::EncryptedTls,
                _ => return None,
            };
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetDns(dns),
                &runner,
            )
            .message
        }
        "ext.network.network.firewall.enabled" | "ext.network.network.firewall.profile" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetFirewall(
                    settings_network::FirewallSettings::default(),
                ),
                &runner,
            )
            .message
        }
        "ext.network.network.ip.v4_mode" | "ext.network.network.ip.v6_mode" => {
            use crate::settings_network_backend as nb;
            let tools = nb::NetTools::probe_path();
            let mode = settings_network::IpMode::from_str(value)?;
            let snap = settings_network::snapshot();
            let conns = nb::list_connections(&runner, tools).unwrap_or_default();
            let default_iface = snap.default_gateway_v4.as_ref().map(|(i, _)| i.clone());
            match nb::pick_target_connection(&conns, default_iface.as_deref()) {
                Some(target) => {
                    match nb::plan_ip_mode(tools, &target.name, row.id.contains("v6"), mode) {
                        Ok(plan) => nb::execute_net_plan(&runner, &plan, true)
                            .suffix()
                            .trim()
                            .trim_start_matches('(')
                            .trim_end_matches(')')
                            .to_string(),
                        Err(reason) => format!("stored; {reason}"),
                    }
                }
                None => "stored; no active connection to apply IP assignment to".into(),
            }
        }
        "ext.network.network.metered_default" => {
            use crate::settings_network_backend as nb;
            let tools = nb::NetTools::probe_path();
            let snap = settings_network::snapshot();
            let conns = nb::list_connections(&runner, tools).unwrap_or_default();
            let default_iface = snap.default_gateway_v4.as_ref().map(|(i, _)| i.clone());
            match nb::pick_target_connection(&conns, default_iface.as_deref()) {
                Some(target) => match nb::plan_metered(tools, &target.name, on) {
                    Ok(plan) => nb::execute_net_plan(&runner, &plan, true)
                        .suffix()
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .to_string(),
                    Err(reason) => format!("stored; {reason}"),
                },
                None => "stored; no active connection to mark metered".into(),
            }
        }
        "ext.network.network.hotspot.enabled" => {
            use crate::settings_network_backend as nb;
            if on {
                "stored; secured hotspot needs a transient password, never stored".into()
            } else {
                let tools = nb::NetTools::probe_path();
                match nb::plan_hotspot(
                    tools,
                    &settings_network::HotspotSettings::default(),
                    None,
                    None,
                ) {
                    Ok(plan) => nb::execute_net_plan(&runner, &plan, true)
                        .suffix()
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .to_string(),
                    Err(reason) => format!("stored; {reason}"),
                }
            }
        }
        "ext.gaming.gaming.game_mode.enabled" => {
            let mut cfg = settings_gaming::GameModeSettings::default();
            cfg.enabled = on;
            settings_gaming::apply_game_mode_with(&cfg, &runner).message
        }
        "ext.sound.sound.mono_audio" => settings_sound::set_mono_audio_with(&runner, on).message,
        "ext.sound.sound.spatial" => {
            let mode = settings_sound::SpatialMode::ALL
                .iter()
                .copied()
                .find(|m| m.label().eq_ignore_ascii_case(value))
                .or_else(|| settings_sound::SpatialMode::from_name(value))?;
            settings_sound::set_spatial_with(&runner, mode, &settings_sound::default_hrir_roots())
                .message
        }
        "ext.sound.sound.virtual_surround" => {
            settings_sound::set_virtual_surround_with(
                &runner,
                on,
                &settings_sound::default_hrir_roots(),
            )
            .message
        }
        "ext.sound.sound.equalizer" => {
            let preset = match value.to_ascii_lowercase().as_str() {
                "off" => None,
                "flat" => Some("flat"),
                "bass boost" => Some("bass-boost"),
                "treble boost" => Some("treble-boost"),
                "vocal" => Some("vocal"),
                "loudness" => Some("loudness"),
                _ => return None,
            };
            let eq = preset
                .and_then(settings_sound::Equalizer::preset)
                .unwrap_or_default();
            settings_sound::set_equalizer_with(&runner, &eq, "Equalizer").message
        }
        "ext.sound.sound.bass_boost" => {
            let eq = if on {
                settings_sound::Equalizer::preset("bass-boost").unwrap_or_default()
            } else {
                settings_sound::Equalizer::flat()
            };
            settings_sound::set_equalizer_with(&runner, &eq, "Bass boost").message
        }
        "ext.sound.sound.loudness_equalization" => {
            let eq = if on {
                settings_sound::Equalizer::preset("loudness").unwrap_or_default()
            } else {
                settings_sound::Equalizer::flat()
            };
            settings_sound::set_equalizer_with(&runner, &eq, "Loudness equalization").message
        }
        "ext.sound.sound.noise_suppression"
        | "ext.sound.sound.echo_cancellation"
        | "ext.sound.sound.auto_gain_control" => {
            // One echo-cancel module serves all three toggles; the
            // stored overrides for the other two are honoured.
            let cfg = settings::load_config_file();
            let stored = |id: &str| {
                cfg.get_string(&format!("ext.sound.{id}"))
                    .map(|v| v == "on")
                    .unwrap_or(false)
            };
            let mut e = settings_sound::Enhancements::default();
            e.noise_suppression = stored("sound.noise_suppression");
            e.echo_cancellation = stored("sound.echo_cancellation");
            e.auto_gain_control = stored("sound.auto_gain_control");
            match row.id.as_str() {
                "ext.sound.sound.noise_suppression" => e.noise_suppression = on,
                "ext.sound.sound.echo_cancellation" => e.echo_cancellation = on,
                _ => e.auto_gain_control = on,
            }
            settings_sound::set_mic_enhancements_with(&runner, &e).message
        }
        "ext.power.power.profile.ac" | "ext.power.power.profile.battery" => {
            let profile = match value.to_ascii_lowercase().as_str() {
                "saver" | "power saver" | "power-saver" => settings_power::PowerProfile::Saver,
                "balanced" => settings_power::PowerProfile::Balanced,
                "performance" => settings_power::PowerProfile::Performance,
                _ => return None,
            };
            settings_power::apply_profile_with(profile, &runner).message
        }
        _ => return None,
    };
    Some(format!(" (backend: {message})"))
}

fn is_backend_write(id: &str) -> bool {
    matches!(
        id,
        "ext.network.network.wifi_enabled"
            | "ext.network.network.airplane_mode"
            | "ext.network.network.ethernet_enabled"
            | "ext.network.network.wifi.auto_connect"
            | "ext.network.network.wifi.mac_randomization"
            | "ext.network.network.proxy.mode"
            | "ext.network.network.dns.mode"
            | "ext.network.network.firewall.enabled"
            | "ext.network.network.firewall.profile"
            | "ext.network.network.ip.v4_mode"
            | "ext.network.network.ip.v6_mode"
            | "ext.network.network.metered_default"
            | "ext.network.network.hotspot.enabled"
            | "ext.gaming.gaming.game_mode.enabled"
            | "ext.sound.sound.mono_audio"
            | "ext.sound.sound.spatial"
            | "ext.sound.sound.virtual_surround"
            | "ext.sound.sound.equalizer"
            | "ext.sound.sound.bass_boost"
            | "ext.sound.sound.loudness_equalization"
            | "ext.sound.sound.noise_suppression"
            | "ext.sound.sound.echo_cancellation"
            | "ext.sound.sound.auto_gain_control"
            | "ext.power.power.profile.ac"
            | "ext.power.power.profile.battery"
    )
}

/// Every extension write confirms first: these are stored
/// preferences, and the dialog says exactly that.
pub fn confirmation_for(row: &Row, action: Action) -> Confirmation {
    let what = match action {
        Action::Toggle => "toggle",
        Action::Choice(_) => "change",
        Action::Step(_) => "adjust",
        Action::Press => "request",
    };
    let (body, confirm_label) = match core_dispatch_target(&row.id) {
        Some(core_id) => (
            format!(
                "This changes the shared {core_id} setting and applies it through the core backend, exactly like the core Settings row."
            ),
            "Apply",
        ),
        None if is_host_button_id(&row.id) => (
            if row.id == "ext.storage.host.cleanup_now" {
                "This permanently deletes the trash contents and thumbnail cache now. This cannot be undone.".to_string()
            } else if row.id == "ext.apps.uninstall.run" {
                "This uninstalls the picked app through its package manager (flatpak --user / winget). System apps are protected and app data is kept. If no app is picked, nothing runs.".to_string()
            } else {
"This applies this page to the host now (allowlisted unprivileged tools, GNOME read-back verified). Legs with no honest stock command refuse by name in the result; nothing is reported applied unless it ran.".to_string()
            },
            if matches!(&row.kind, RowKind::Button { danger: true, .. }) {
                "Confirm"
            } else {
                "Apply"
            },
        ),
        None if applet_module_of(&row.id).map(is_host_module).unwrap_or(false) => (
            format!(
                "This stores the preference locally ({}) and applies the whole page to the host now (allowlisted unprivileged tools, GNOME read-back verified). Partial and refused legs are reported by name; a backend failure does not undo the stored preference.",
                row.id
            ),
            "Apply",
        ),
        None if is_backend_button(&row.id) => (
            format!(
                "This runs the real backend for {} now (allowlisted unprivileged tools with read-back where the tool reports state; restart/shutdown still need their typed phrase, privileged actions refuse). Nothing is stored as a preference.",
                row.label
            ),
            "Run",
        ),
        None if is_backend_write(&row.id) => (
            format!(
                "This stores the preference locally ({}) and applies it through the real backend now (allowlisted unprivileged tools, read-back where available). A backend failure is reported and does not undo the stored preference.",
                row.id
            ),
            "Apply",
        ),
        None if device_effect_for(row).is_some() => (
            format!(
                "This runs the device backend for {} now (allowlisted unprivileged tool: bluetoothctl / CUPS / SANE / v4l2-ctl / libinput / udisksctl) and reports what it actually did. Nothing is stored as a preference.",
                row.label
            ),
            "Run",
        ),
        None if applet_module_of(&row.id)
            .map(settings_applet_backends::has_backend)
            .unwrap_or(false) =>
        {
            (
                format!(
                    "This stores the preference locally ({}) and applies it to the applet backend state file{}.",
                    row.id,
                    match applet_module_of(&row.id) {
                        Some("advanced") =>
                            ", syncing user-scope variables to environment.d for the next login",
                        Some("fonts") =>
                            ", syncing hidden families to a fontconfig reject conf",
                        Some("scheduler") =>
                            ", writing systemd user timer/service units (not enabled or run)",
                        _ => "",
                    }
                ),
                "Apply",
            )
        }
        None => (
            format!(
                "This stores the preference locally ({}). No system backend applies it yet, and nothing else changes.",
                row.id
            ),
            "Store",
        ),
    };
    Confirmation {
        title: format!("{} {}?", capitalize(what), row.label),
        body,
        confirm_label: confirm_label.into(),
        danger: matches!(&row.kind, RowKind::Button { danger: true, .. }),
    }
}

/// Module slug of an extension row id (`ext.<module>.<native>`).
fn applet_module_of(id: &str) -> Option<&str> {
    id.strip_prefix("ext.")?.split_once('.').map(|(m, _)| m)
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Persist a confirmed extension write as an override, merge-saved
/// so core/explorer keys in the shared file survive.
pub fn apply_write(
    row: &Row,
    action: Action,
    choice_value: Option<&str>,
) -> Result<String, String> {
    if let Some(core_id) = core_dispatch_target(&row.id) {
        return apply_dispatched_write(row, core_id, action, choice_value);
    }
    if action == Action::Press {
        if let Some(result) = apply_host_button(row) {
            return result;
        }
        if let Some(result) = apply_device_button(row) {
            return result;
        }
        if let Some(result) = backend_button(row) {
            return result;
        }
    }
    let value = match (&row.kind, action) {
        (RowKind::Toggle { on, locked }, Action::Toggle) => {
            if *locked {
                return Err(format!("{} is locked", row.label));
            }
            if *on {
                "off".into()
            } else {
                "on".into()
            }
        }
        (RowKind::Choice { options, .. }, Action::Choice(j)) => {
            // A caller-supplied value must be one of the row's own
            // options; arbitrary strings never persist.
            if let Some(v) = choice_value {
                if !options.iter().any(|o| o == v) {
                    return Err(format!("invalid choice {v:?} for {}", row.label));
                }
                v.to_string()
            } else {
                options
                    .get(j)
                    .cloned()
                    .ok_or_else(|| "invalid choice".to_string())?
            }
        }
        (RowKind::Stepper { label, .. }, Action::Step(d)) => {
            // Spec-driven step/range/unit: ms/px/min/days rows
            // write real values instead of refusing, and percent
            // rows outside 0..=100 clamp to their native range.
            stepper_write_value(&row.id, label, d)
                .ok_or_else(|| format!("{} is not a stepper", row.label))?
        }
        (RowKind::Button { .. }, Action::Press) => "requested".into(),
        _ => return Err(format!("{} is read-only", row.label)),
    };
    let old_value = settings::load_config_file()
        .get_string(&override_key(&row.id))
        .map(str::to_string);
    let mut owned = Config::new();
    owned.set(&override_key(&row.id), ConfigValue::String(value.clone()));
    settings::write_config_merged(&owned).map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(&row.id, &value);
    record_journal(
        &row.id,
        old_value.as_deref(),
        Some(&value),
        crate::settings_change_history::ChangeSource::User,
    );
    // Applet modules with a file backend: sync the module's
    // full override set into its backend state (and external
    // consumers where they exist). A sync failure never undoes
    // the stored override; it is reported honestly instead.
    if let Some(module) = applet_module_of(&row.id) {
        if settings_applet_backends::has_backend(module) {
            let cfg = settings::load_config_file();
            let prefix = format!("ext.{module}.");
            let overrides: Vec<(String, String)> =
                flatten_config_strings(&cfg, &format!("ext.{module}"))
                    .into_iter()
                    .filter_map(|(k, v)| {
                        k.strip_prefix(&prefix)
                            .map(|native| (native.to_string(), v))
                    })
                    .collect();
            let roots = settings_applet_backends::default_roots();
            return Ok(
                match settings_applet_backends::sync_module(&roots, module, &overrides) {
                    Ok(report) => {
                        let mut msg =
                            format!("{} stored as {value}; {}", row.label, report.suffix());
                        // Round-2 host executor (env / explorer
                        // options / speech): the confirmed write
                        // also applies the synced state to the
                        // host, outcome reported by name.
                        let runner = crate::settings_backends::SystemRunner {
                            timeout: std::time::Duration::from_secs(20),
                        };
                        if let Some(out) = settings_applet_backends::applet_host_outcome(
                            &roots,
                            module,
                            &runner,
                            crate::settings_personalization::OsKind::current(),
                        ) {
                            msg.push_str(&format!("; host: {}", out.message));
                        }
                        msg
                    }
                    Err(e) => format!("{} stored as {value} (backend sync failed: {e})", row.label),
                },
            );
        }
    }
    if row.id == "ext.devices.bluetooth.discoverable" {
        // Real backend: bluetoothctl discoverable on/off.
        let on = value == "on";
        let runner = crate::settings_backends::SystemRunner {
            timeout: std::time::Duration::from_secs(10),
        };
        use crate::settings_backends::CommandRunner as _;
        let argv: Vec<String> = vec![
            "bluetoothctl".into(),
            "discoverable".into(),
            if on { "on".into() } else { "off".into() },
        ];
        let suffix = match runner.run(&argv) {
            Ok(out) if out.success && !out.stdout.contains("Failed") => {
                " (applied via bluetoothctl)".to_string()
            }
            Ok(out) => format!(
                " (stored; bluetoothctl did not confirm: {})",
                out.stdout.trim().lines().last().unwrap_or("no output")
            ),
            Err(e) => format!(" (stored; bluetoothctl unavailable: {e})"),
        };
        let host = host_suffix_after_backend(&row.id);
        return Ok(format!("{} stored as {value}{suffix}{host}", row.label));
    }
    if let Some(suffix) = backend_write_suffix(row, &value) {
        let host = host_suffix_after_backend(&row.id);
        return Ok(format!("{} stored as {value}{suffix}{host}", row.label));
    }
    if let Some(module) = applet_module_of(&row.id) {
        if is_host_module(module) {
            // Apps writes (picker, agent toggle) do not themselves
            // change host defaults/startup; the Apply buttons do.
            if module == "apps" {
                return Ok(format!(
                    "{} stored as {value} (host defaults/startup change via the Apply buttons above)",
                    row.label
                ));
            }
            if let Some(suffix) = host_write_suffix(module) {
                return Ok(format!("{} stored as {value}{suffix}", row.label));
            }
        }
    }
    Ok(format!(
        "{} stored as {value} (no backend applies it yet)",
        row.label
    ))
}

/// Re-run a host page's executor after its overrides were
/// cleared, against the post-clear document. `Ok(note)` when
/// at least one leg applied (partial outcomes keep their
/// refused legs in the note); `Err` when no leg applied, so
/// callers report cleared-but-not-applied instead of claiming
/// the host reverted. `None` for modules with no page
/// executor to re-run (non-host pages, and apps).
fn cleared_host_resync(
    module: &str,
    cfg: &Config,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Option<Result<String, String>> {
    if module == "apps" || !is_host_module(module) {
        return None;
    }
    let out = host_apply_outcome(module, cfg, runner, os)?;
    Some(if out.any_applied() {
        Ok(format!("{module}: host: {}", out.message))
    } else {
        Err(format!(
            "{module}: host resync after clear did not apply: {}",
            out.message
        ))
    })
}

/// Clear one extension override, returning the row to its model
/// default. False when no override existed.
///
/// For applet-backend modules the backend state is resynced in
/// the same step (key reverted to its default line, external
/// consumers re-synced, round-2 host executor re-run where one
/// exists): without it the backend file and consumer files
/// keep serving the cleared value and the row overlay shows
/// it as current. For host-executor pages the page executor
/// re-runs against the post-clear document, so the host stops
/// serving the cleared value too (apps excepted: its picker /
/// agent-toggle overrides never applied host defaults). A
/// resync failure — including a host outcome where no leg
/// applied — is an error naming that the override itself was
/// cleared, never a silent success.
pub fn clear_override(row_id: &str) -> Result<bool, String> {
    if !is_ext_id(row_id) {
        return Err(format!("{row_id} is not an extension row"));
    }
    let mut cfg = settings::load_config_file_checked()?;
    let old_value = cfg.get_string(&override_key(row_id)).map(str::to_string);
    if !cfg.remove(&override_key(row_id)) {
        return Ok(false);
    }
    settings::write_config_document(&cfg).map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(row_id, "<reset to default>");
    record_journal(
        row_id,
        old_value.as_deref(),
        None,
        crate::settings_change_history::ChangeSource::Reset,
    );
    if let Some(module) = applet_module_of(row_id) {
        if settings_applet_backends::has_backend(module) {
            let native = row_id
                .strip_prefix(&format!("ext.{module}."))
                .unwrap_or(row_id)
                .to_string();
            let roots = settings_applet_backends::default_roots();
            settings_applet_backends::clear_module_keys(&roots, module, &[native]).map_err(
                |e| format!("{row_id} override cleared, but applet backend resync failed: {e}"),
            )?;
            let runner = crate::settings_backends::SystemRunner {
                timeout: std::time::Duration::from_secs(20),
            };
            let _ = settings_applet_backends::applet_host_outcome(
                &roots,
                module,
                &runner,
                crate::settings_personalization::OsKind::current(),
            );
        } else {
            let runner = crate::settings_backends::SystemRunner {
                timeout: std::time::Duration::from_secs(20),
            };
            if let Some(resync) = cleared_host_resync(
                module,
                &cfg,
                &runner,
                crate::settings_personalization::OsKind::current(),
            ) {
                resync.map_err(|e| format!("{row_id} override cleared, but {e}"))?;
            }
        }
    }
    Ok(true)
}

// ---------- change journal wiring (undo/redo) ----------
//
// `settings_change_history` was a tested model with no writer:
// confirmed extension writes recorded only the append-only
// bundle history, so nothing could be undone. Every confirmed
// stored-override write and clear now also journals its
// old -> new transition (sensitive values dropped by the
// journal itself), and undo/redo restore the stored override.
// Host-module pages re-apply through their executor after a
// restore and applet-backend pages resync their backend state
// (plus host executor where one exists); backend-write rows
// (network radios, sound
// enhancements, ...) restore the stored preference only and
// say so — the next confirmed write re-runs their backend.

fn journal_file() -> std::path::PathBuf {
    let mut p = settings::Settings::file_path();
    p.set_file_name("settings-journal.txt");
    p
}

/// Best-effort journal append: history must never block or
/// undo a settings write that already persisted.
fn record_journal(
    key: &str,
    old: Option<&str>,
    new: Option<&str>,
    source: crate::settings_change_history::ChangeSource,
) {
    let path = journal_file();
    let mut journal = crate::settings_change_history::SettingsJournal::load_from(&path);
    let at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if journal.record(key, old, new, source, at_unix).is_ok() {
        let _ = journal.save_to(&path);
    }
}

/// Pure restore step: set or remove one extension override in
/// `cfg`. Refuses non-extension keys, so a planted journal
/// cannot rewrite core settings through undo.
fn apply_journal_restore(cfg: &mut Config, key: &str, value: Option<&str>) -> Result<(), String> {
    if !is_ext_id(key) {
        return Err(format!("{key} is not an extension row; not restored"));
    }
    match value {
        Some(v) => cfg.set(&override_key(key), ConfigValue::String(v.to_string())),
        None => {
            cfg.remove(&override_key(key));
        }
    }
    Ok(())
}

fn journal_step(undo: bool) -> Result<String, String> {
    let path = journal_file();
    let mut journal = crate::settings_change_history::SettingsJournal::load_from(&path);
    let step = if undo { journal.undo() } else { journal.redo() };
    let Some((key, value)) = step else {
        return Err(if undo {
            "nothing to undo".into()
        } else {
            "nothing to redo".into()
        });
    };
    // Persist the cursor move first: if the config write then
    // fails, the opposite step can re-apply, and a planted
    // entry is not retried forever.
    journal
        .save_to(&path)
        .map_err(|e| format!("journal save failed: {e}"))?;
    let mut cfg = settings::load_config_file_checked()?;
    apply_journal_restore(&mut cfg, &key, value.as_deref())?;
    settings::write_config_document(&cfg).map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(
        &key,
        value.as_deref().unwrap_or("<reset to default>"),
    );
    let verb = if undo { "Undid" } else { "Redid" };
    let mut message = format!(
        "{verb} {key}: stored override {}",
        match &value {
            Some(v) => format!("restored to {v}"),
            None => "cleared to the model default".to_string(),
        }
    );
    if let Some(module) = applet_module_of(&key) {
        if settings_applet_backends::has_backend(module) {
            // Applet-backend pages (incl. the advanced /
            // explorer_options / speech host surfaces): the
            // backend state file must follow the restored
            // override, and its host executor re-runs, exactly
            // as on a confirmed write/clear. A resync failure
            // is reported in the message; the stored restore
            // already persisted and is not claimed applied.
            let roots = settings_applet_backends::default_roots();
            let native = key
                .strip_prefix(&format!("ext.{module}."))
                .unwrap_or(&key)
                .to_string();
            let synced = if value.is_some() {
                let prefix = format!("ext.{module}.");
                let overrides: Vec<(String, String)> =
                    flatten_config_strings(&cfg, &format!("ext.{module}"))
                        .into_iter()
                        .filter_map(|(k, v)| k.strip_prefix(&prefix).map(|n| (n.to_string(), v)))
                        .collect();
                settings_applet_backends::sync_module(&roots, module, &overrides)
                    .map(|report| report.suffix())
            } else {
                settings_applet_backends::clear_module_keys(&roots, module, &[native])
                    .map(|report| report.suffix())
            };
            match synced {
                Ok(suffix) => {
                    message.push_str(&format!("; {suffix}"));
                    let runner = crate::settings_backends::SystemRunner {
                        timeout: std::time::Duration::from_secs(20),
                    };
                    if let Some(out) = settings_applet_backends::applet_host_outcome(
                        &roots,
                        module,
                        &runner,
                        crate::settings_personalization::OsKind::current(),
                    ) {
                        message.push_str(&format!("; host: {}", out.message));
                    }
                }
                Err(e) => {
                    message.push_str(&format!(" (backend resync failed: {e})"));
                }
            }
            return Ok(message);
        }
        if is_host_module(module) && module != "apps" {
            if let Some(suffix) = host_write_suffix(module) {
                message.push_str(&suffix);
                return Ok(message);
            }
        }
    }
    if is_backend_write(&key) {
        message.push_str(" (stored only; its backend re-runs on the next confirmed write)");
    }
    Ok(message)
}

/// What the journal can do next, for GUI/Search/CLI affordances.
/// Labels name the next undoable/redoable entry (redacted entries
/// are skipped exactly as `undo`/`redo` skip them, and their
/// values were never stored, so a label cannot leak one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalStatus {
    pub can_undo: bool,
    pub can_redo: bool,
    pub undo_label: Option<String>,
    pub redo_label: Option<String>,
    /// Entries currently applied (before the cursor).
    pub applied: usize,
}

pub fn journal_status_from(
    journal: &crate::settings_change_history::SettingsJournal,
) -> JournalStatus {
    let undo_label = journal.peek_undo().map(|e| e.describe());
    let redo_label = journal.peek_redo().map(|e| match &e.new_value {
        Some(v) => format!("{} set to {v}", e.key),
        None => format!("{} cleared", e.key),
    });
    JournalStatus {
        can_undo: undo_label.is_some(),
        can_redo: redo_label.is_some(),
        undo_label,
        redo_label,
        applied: journal.len(),
    }
}

/// Live journal status from disk (bounded load; a missing or
/// planted-oversized journal reads as empty, never an error).
pub fn journal_status() -> JournalStatus {
    journal_status_from(&crate::settings_change_history::SettingsJournal::load_from(
        &journal_file(),
    ))
}

/// Undo the most recent journaled extension write/clear.
pub fn undo_last_ext_write() -> Result<String, String> {
    journal_step(true)
}

/// Redo the most recently undone extension write/clear.
pub fn redo_last_ext_write() -> Result<String, String> {
    journal_step(false)
}

/// Resync applet backends and host pages after a bulk clear
/// (reset-all): `cleared_ext_keys` are the
/// `ext.<module>.<native>` override keys that were removed.
/// Each affected applet-backend module has exactly those keys
/// reverted to defaults, its external consumers re-synced, and
/// its round-2 host executor re-run where one exists. Each
/// affected host-executor page (apps excepted, as in
/// [`clear_override`]) re-runs its page executor against the
/// post-clear document. Returns one honest note per affected
/// module, failures and cleared-but-not-applied host outcomes
/// included by name.
pub fn resync_cleared_applets(cleared_ext_keys: &[String]) -> Vec<String> {
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(20),
    };
    resync_cleared_with(
        cleared_ext_keys,
        &settings::load_config_file(),
        &settings_applet_backends::default_roots(),
        &runner,
        crate::settings_personalization::OsKind::current(),
    )
}

/// [`resync_cleared_applets`] with the post-clear document,
/// backend roots, runner and OS injected (tests stay off the
/// real config home and host tools).
fn resync_cleared_with(
    cleared_ext_keys: &[String],
    cfg: &Config,
    roots: &settings_applet_backends::BackendRoots,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Vec<String> {
    let mut by_module: Vec<(&str, Vec<String>)> = Vec::new();
    for key in cleared_ext_keys {
        let Some(rest) = key.strip_prefix("ext.") else {
            continue;
        };
        let Some((module, native)) = rest.split_once('.') else {
            continue;
        };
        if !settings_applet_backends::has_backend(module)
            && !(module != "apps" && is_host_module(module))
        {
            continue;
        }
        match by_module.iter_mut().find(|(m, _)| *m == module) {
            Some((_, keys)) => keys.push(native.to_string()),
            None => by_module.push((module, vec![native.to_string()])),
        }
    }
    let mut notes = Vec::new();
    for (module, keys) in by_module {
        if settings_applet_backends::has_backend(module) {
            match settings_applet_backends::clear_module_keys(roots, module, &keys) {
                Ok(report) => {
                    let mut note = format!("{module}: {}", report.suffix());
                    if let Some(out) =
                        settings_applet_backends::applet_host_outcome(roots, module, runner, os)
                    {
                        note.push_str(&format!("; host: {}", out.message));
                    }
                    notes.push(note);
                }
                Err(e) => notes.push(format!("{module}: backend resync failed: {e}")),
            }
        } else if let Some(resync) = cleared_host_resync(module, cfg, runner, os) {
            notes.push(match resync {
                Ok(note) => note,
                Err(e) => format!("{e}; cleared values are stored-only until the host applies"),
            });
        }
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_renders_rows() {
        assert_eq!(PAGES.len(), 36);
        for page in PAGES {
            let rows = module_rows_with(page, &Config::new());
            assert!(!rows.is_empty(), "{} renders no rows", page.module);
            assert!(
                rows.iter().all(|r| r.id.starts_with("ext.")),
                "{} row ids must be ext-prefixed",
                page.module
            );
        }
    }

    #[test]
    fn network_page_has_scan_and_vpn_backend_buttons() {
        let page = page_for_module("network").unwrap();
        let rows = module_rows_with(page, &Config::new());
        for (id, label) in [
            ("ext.network.network.wifi.scan", "Scan"),
            ("ext.network.network.vpn.connect", "Check"),
        ] {
            let row = rows.iter().find(|r| r.id == id).expect(id);
            assert!(
                matches!(&row.kind, RowKind::Button { label: l, .. } if l == label),
                "{id}: {:?}",
                row.kind
            );
            assert!(is_backend_button(id), "{id}");
        }
        for id in [
            "ext.network.network.ip.v4_mode",
            "ext.network.network.ip.v6_mode",
            "ext.network.network.metered_default",
            "ext.network.network.hotspot.enabled",
        ] {
            assert!(is_backend_write(id), "{id}");
        }
    }

    #[test]
    fn applet_pages_render_native_rows_not_text_dump() {
        // The 17 Control Panel applet model modules render via
        // native rows(): real labels/descriptions, never the
        // serialized-text fallback description.
        for module in [
            "advanced",
            "scheduler",
            "optimize",
            "troubleshooting",
            "storage_spaces",
            "policy",
            "config_editor",
            "color",
            "fonts",
            "charmap",
            "remote",
            "power_plans",
            "phone_modem",
            "graphics_diag",
            "family",
            "explorer_options",
            "speech",
        ] {
            let page = page_for_module(module).unwrap();
            let rows = module_rows_with(page, &Config::new());
            assert!(!rows.is_empty(), "{module} renders no rows");
            assert!(
                rows.iter().all(|r| !r.desc.contains("model default")),
                "{module} still renders the text dump"
            );
        }
    }

    #[test]
    fn category_rows_have_headers_and_unique_ids() {
        for cat in Category::ALL {
            let rows = category_rows(cat);
            let mut ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), rows.len(), "{} duplicate row ids", cat.label());
        }
        // Every category gets at least one extension page except
        // the ones already fully native; check the mapped ones.
        assert!(!category_rows(Category::Display).is_empty());
        assert!(!category_rows(Category::Accessibility).is_empty());
    }

    #[test]
    fn overrides_apply_to_toggles_and_choices() {
        let page = page_for_module("gaming").unwrap();
        let rows = module_rows_with(page, &Config::new());
        let toggle = rows
            .iter()
            .find(|r| matches!(r.kind, RowKind::Toggle { .. }))
            .unwrap()
            .clone();
        let mut cfg = Config::new();
        cfg.set(&override_key(&toggle.id), ConfigValue::String("on".into()));
        let rows = module_rows_with(page, &cfg);
        let after = rows.iter().find(|r| r.id == toggle.id).unwrap();
        assert!(matches!(after.kind, RowKind::Toggle { on: true, .. }));
        assert!(after.desc.contains("stored override"));
    }

    #[test]
    fn search_ranks_label_over_description() {
        let all: Vec<(Category, Row)> = Category::ALL
            .iter()
            .flat_map(|cat| category_rows(*cat).into_iter().map(move |r| (*cat, r)))
            .collect();
        let hits = search("magnifier", &all);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].category, Category::Accessibility);
        assert!(search("", &all).is_empty());
        assert!(search("zzz-no-such-setting", &all).is_empty());
    }

    #[test]
    fn deep_links_round_trip() {
        let link = deep_link(Category::Display, "display.brightness");
        assert_eq!(link, "settings://display/display.brightness");
        let (cat, id) = parse_deep_link(&link).unwrap();
        assert_eq!(cat, Some(Category::Display));
        assert_eq!(id, "display.brightness");
        let (cat, id) = parse_deep_link("input/pointer.speed").unwrap();
        assert_eq!(cat, Some(Category::Accessibility));
        assert_eq!(id, "ext.input.pointer.speed");
        assert_eq!(
            category_for_ext_id("ext.input.pointer.speed"),
            Some(Category::Accessibility)
        );
        assert!(parse_deep_link("").is_none());
        // Canonical slug table shared with --open-settings:
        // every category round-trips through both parsers.
        for cat in Category::ALL {
            let link = deep_link(cat, "probe.row");
            let (parsed_cat, id) = parse_deep_link(&link).unwrap();
            assert_eq!(parsed_cat, Some(cat), "{link}");
            assert_eq!(id, "probe.row");
            let cli = crate::settings_deeplink::parse_settings_deeplink(&link).unwrap();
            assert_eq!(cli.category, cat, "{link}");
            assert_eq!(cli.row.as_deref(), Some("probe.row"));
        }
        // Hostile links are rejected, never guessed into a row.
        for bad in [
            "settings://display/../../etc/passwd",
            "settings://display/a/b",
            "settings://display/display.brightness?x=1",
            "settings://display/display.brightness#frag",
            "settings://display/%2e%2e",
            "settings://display/.hidden",
            "settings://display/trail.",
            "settings://nope/display.brightness",
            "https://example.com/display",
            "display brightness",
            "settings://display\\brightness",
            "..",
            "a..b",
            "%2e%2e",
            "@evil",
            ":evil",
        ] {
            assert!(parse_deep_link(bad).is_none(), "{bad:?} must fail");
        }
        // Scheme case is URI-insensitive in both parsers.
        assert_eq!(
            parse_deep_link("SETTINGS://Display/display.brightness"),
            Some((Some(Category::Display), "display.brightness".into()))
        );
        assert!(parse_deep_link(&"x".repeat(300)).is_none());
        assert!(parse_deep_link(&format!("settings://display/{}", "a".repeat(129))).is_none());
    }

    #[test]
    fn journal_status_labels_skip_redacted_and_track_cursor() {
        use crate::settings_change_history::{ChangeSource, SettingsJournal};
        let mut j = SettingsJournal::new();
        assert_eq!(journal_status_from(&j), JournalStatus::default());
        j.record("ext.gaming.mode", None, Some("on"), ChangeSource::User, 1)
            .unwrap();
        j.record(
            "ext.accounts.password_hint",
            None,
            Some("hunter2"),
            ChangeSource::User,
            2,
        )
        .unwrap();
        let s = journal_status_from(&j);
        assert!(s.can_undo && !s.can_redo && s.applied == 2);
        assert_eq!(s.undo_label.as_deref(), Some("ext.gaming.mode set to on"));
        assert_eq!(j.undo().unwrap().0, "ext.gaming.mode");
        let s = journal_status_from(&j);
        assert!(!s.can_undo && s.can_redo);
        assert_eq!(s.redo_label.as_deref(), Some("ext.gaming.mode set to on"));
        assert!(!format!("{s:?}").contains("hunter2"));
    }

    #[test]
    fn journal_restore_undo_redo_and_planted_key_refusal() {
        use crate::settings_change_history::{ChangeSource, SettingsJournal};
        let mut cfg = Config::new();
        let mut journal = SettingsJournal::new();
        // Confirmed write, then clear, journaled like apply_write
        // and clear_override do.
        journal
            .record("ext.gaming.mode", None, Some("on"), ChangeSource::User, 10)
            .unwrap();
        apply_journal_restore(&mut cfg, "ext.gaming.mode", Some("on")).unwrap();
        journal
            .record("ext.gaming.mode", Some("on"), None, ChangeSource::Reset, 11)
            .unwrap();
        apply_journal_restore(&mut cfg, "ext.gaming.mode", None).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), None);
        // Undo the clear, then the write, then redo the write.
        let (key, value) = journal.undo().unwrap();
        apply_journal_restore(&mut cfg, &key, value.as_deref()).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), Some("on"));
        let (key, value) = journal.undo().unwrap();
        apply_journal_restore(&mut cfg, &key, value.as_deref()).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), None);
        let (key, value) = journal.redo().unwrap();
        apply_journal_restore(&mut cfg, &key, value.as_deref()).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), Some("on"));
        // A planted journal entry naming a core key is refused:
        // undo can only ever touch extension overrides.
        assert!(apply_journal_restore(&mut cfg, "personalization.theme", Some("dark")).is_err());
        assert_eq!(cfg.get_string("personalization.theme"), None);
    }

    #[test]
    fn text_rows_parse_defaults() {
        let rows = text_rows("input", "# comment\npointer.speed=50\npointer.accel=true\n");
        assert_eq!(rows.len(), 2);
        assert!(matches!(rows[0].kind, RowKind::Info(_)));
        assert!(matches!(rows[1].kind, RowKind::Toggle { on: true, .. }));
        assert_eq!(rows[0].id, "ext.input.pointer.speed");
    }
    #[test]
    fn search_multi_token_keywords_and_accents() {
        let all: Vec<(Category, Row)> = Category::ALL
            .iter()
            .flat_map(|cat| category_rows(*cat).into_iter().map(move |r| (*cat, r)))
            .collect();
        // Keyword synonym from the page registry ("hotspot" is a
        // network keyword, not necessarily a row label).
        assert!(!search("hotspot", &all).is_empty());
        // Multi-token AND: both tokens must match the same row.
        assert!(search("magnifier zzz-nope", &all).is_empty());
        // Accent-folded translated category label.
        assert!(!search("energia", &all).is_empty());
        assert!(!search("PANTALLA", &all).is_empty());
    }

    #[test]
    fn invalid_overrides_are_ignored_not_coerced() {
        let page = page_for_module("gaming").unwrap();
        let rows = module_rows_with(page, &Config::new());
        let toggle = rows
            .iter()
            .find(|r| matches!(r.kind, RowKind::Toggle { on: false, .. }))
            .unwrap()
            .clone();
        for bad in ["yes", "1", "TRUE", ""] {
            let mut cfg = Config::new();
            cfg.set(&override_key(&toggle.id), ConfigValue::String(bad.into()));
            let rows = module_rows_with(page, &cfg);
            let after = rows.iter().find(|r| r.id == toggle.id).unwrap();
            assert!(
                matches!(after.kind, RowKind::Toggle { on: false, .. }),
                "override {bad:?} must not flip the toggle"
            );
            assert!(!after.desc.contains("stored override"));
        }
    }

    #[test]
    fn apply_write_rejects_arbitrary_choice_values() {
        let row = Row {
            id: "ext.gaming.mode".into(),
            label: "Mode".into(),
            desc: String::new(),
            kind: RowKind::Choice {
                options: vec!["On".into(), "Off".into()],
                selected: 0,
            },
        };
        assert!(apply_write(&row, Action::Choice(0), Some("evil")).is_err());
        let stepper = Row {
            id: "ext.gaming.level".into(),
            label: "Level".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "High".into(),
                frac: 0.8,
            },
        };
        assert!(apply_write(&stepper, Action::Step(1), None).is_err());
    }

    #[test]
    fn dispatch_targets_are_real_writable_core_rows() {
        use crate::settings_display::{
            ConnectorKind, DisplayMode, MonitorId, MonitorInfo, RefreshRate, Resolution,
        };
        let s = settings::Settings::default();
        // `display.resolution` is only a writable Choice when a
        // monitor with enumerated modes exists; with no monitor it
        // is an honest Info stub (asserted below). Give the fixture
        // a real monitor so every dispatch target is checked in its
        // writable form, mirroring `display_bound_to_monitor_modes`.
        let mut snap = settings::Snapshot::default();
        snap.monitors = vec![MonitorInfo {
            id: MonitorId::new("HDMI-A-1"),
            connector: ConnectorKind::Hdmi,
            connected: true,
            display_name: Some("DELL U2723QE".into()),
            manufacturer: Some("DEL".into()),
            modes: vec![
                DisplayMode {
                    resolution: Resolution::new(3840, 2160),
                    refresh: RefreshRate::from_hz(60),
                    preferred: true,
                    interlaced: false,
                },
                DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
            ],
            diagonal_inches: None,
        }];
        // Same conditional-writability pattern: `printers.default`
        // is a Choice only with >1 printer, and `default_apps.*`
        // rows exist only for snapshot roles with candidates.
        snap.printers = vec!["OfficeJet".into(), "LaserJet".into()];
        snap.system_default_printer = Some("OfficeJet".into());
        snap.default_apps = [
            ("browser", "Web browser", "firefox.desktop"),
            ("mail", "Email", "thunderbird.desktop"),
            ("files", "File manager", "crabbyfiles.desktop"),
            ("terminal", "Terminal", "crabby-terminal.desktop"),
        ]
        .into_iter()
        .map(|(role, label, cand)| settings::DefaultAppRole {
            role,
            label,
            candidates: vec![cand.into()],
            ..Default::default()
        })
        .collect();
        let core_rows: Vec<Row> = Category::ALL
            .iter()
            .flat_map(|cat| settings::rows(*cat, &s, &snap))
            .collect();
        // Collect every violation so one run names them all.
        let mut bad: Vec<String> = Vec::new();
        for id in WRITABLE_CORE_IDS {
            match core_rows.iter().find(|r| r.id == *id) {
                None => bad.push(format!("{id} is not a core row")),
                Some(row) if matches!(row.kind, RowKind::Info(_) | RowKind::Button { .. }) => {
                    bad.push(format!("{id} must be writable, got {:?}", row.kind))
                }
                Some(_) => {}
            }
        }
        assert!(bad.is_empty(), "dispatch target violations: {bad:#?}");
        for (ext, core) in CORE_ALIASES {
            assert_eq!(core_dispatch_target(ext), Some(*core));
            assert!(WRITABLE_CORE_IDS.contains(core));
        }
        // Exact-duplicate ext ids dispatch; near-misses do not.
        assert_eq!(
            core_dispatch_target("ext.devices.bluetooth.enabled"),
            Some("bluetooth.enabled")
        );
        assert_eq!(
            core_dispatch_target("ext.personalization.personalization.accent"),
            Some("personalization.accent")
        );
        assert_eq!(core_dispatch_target("ext.gaming.mode"), None);
        assert_eq!(core_dispatch_target("ext.devices.bluetooth.scan"), None);
        assert_eq!(core_dispatch_target("display.brightness"), None);
        // Honest degradation: with no monitor/modes the resolution
        // row still exists but is an Info stub, never a fake
        // writable Choice with invented options. It stays in
        // WRITABLE_CORE_IDS so dispatch works when hardware appears.
        let bare: Vec<Row> = Category::ALL
            .iter()
            .flat_map(|cat| settings::rows(*cat, &s, &settings::Snapshot::default()))
            .collect();
        let res = bare.iter().find(|r| r.id == "display.resolution").unwrap();
        assert!(
            matches!(res.kind, RowKind::Info(_)),
            "no-monitor resolution must be Info, got {:?}",
            res.kind
        );
        let printer = bare.iter().find(|r| r.id == "printers.default").unwrap();
        assert!(
            matches!(printer.kind, RowKind::Info(_)),
            "no-printer default must be Info, got {:?}",
            printer.kind
        );
        assert!(
            !bare
                .iter()
                .any(|r| r.id.starts_with("default_apps.") && r.id != "default_apps.reset"),
            "no snapshot roles means no default-app rows, not fake ones"
        );
        // notifications.dnd is unconditional: a real core toggle
        // even on a bare snapshot.
        let dnd = bare.iter().find(|r| r.id == "notifications.dnd").unwrap();
        assert!(matches!(dnd.kind, RowKind::Toggle { .. }), "{:?}", dnd.kind);
    }

    #[test]
    fn dispatched_rows_show_core_value_not_model_default() {
        // A stored override must not shadow the core value, and
        // the confirmation copy must name the backend.
        let mut cfg = Config::new();
        cfg.set("bluetooth.enabled", ConfigValue::Bool(false));
        cfg.set(
            "ext.devices.bluetooth.enabled",
            ConfigValue::String("on".into()),
        );
        let page = page_for_module("devices").unwrap();
        let rows = module_rows_with(page, &cfg);
        if let Some(row) = rows
            .iter()
            .find(|r| r.id == "ext.devices.bluetooth.enabled")
        {
            assert!(
                matches!(row.kind, RowKind::Toggle { on: false, .. }),
                "core value (off) wins over override/model default: {:?}",
                row.kind
            );
            let conf = confirmation_for(row, Action::Toggle);
            assert!(conf.body.contains("bluetooth.enabled"), "{}", conf.body);
            assert_eq!(conf.confirm_label, "Apply");
        }
        // Non-dispatched rows on non-host pages keep the
        // stored-only honesty copy. (Gaming is a host page
        // now, so it no longer serves as the example.)
        let stored = Row {
            id: "ext.network.mode".into(),
            label: "Mode".into(),
            desc: String::new(),
            kind: RowKind::Toggle {
                on: false,
                locked: false,
            },
        };
        let conf = confirmation_for(&stored, Action::Toggle);
        assert!(conf.body.contains("No system backend"), "{}", conf.body);
        assert_eq!(conf.confirm_label, "Store");
    }
    #[test]
    fn leap6_core_overlay_uses_real_snapshot_for_conditional_rows() {
        use crate::settings_display::{
            ConnectorKind, DisplayMode, MonitorId, MonitorInfo, RefreshRate, Resolution,
        };
        // Stored core preference: 1920x1080.
        let mut cfg = Config::new();
        cfg.set(
            "display.resolution",
            ConfigValue::String("1920x1080".into()),
        );
        let ext_row = || Row {
            id: "ext.display.display.resolution".into(),
            label: "Resolution".into(),
            desc: String::new(),
            kind: RowKind::Choice {
                options: vec!["3840x2160".into(), "1920x1080".into()],
                selected: 0,
            },
        };
        assert_eq!(
            core_dispatch_target("ext.display.display.resolution"),
            Some("display.resolution")
        );
        // Bare snapshot: core row is an honest Info stub, so the
        // overlay leaves the extension row untouched.
        let mut row = ext_row();
        apply_core_overlay(&cfg, &settings::Snapshot::default(), &mut row);
        assert!(matches!(row.kind, RowKind::Choice { selected: 0, .. }));
        // Real snapshot with a monitor: the conditionally-writable
        // core row exists and its stored value wins.
        let mut snap = settings::Snapshot::default();
        snap.monitors = vec![MonitorInfo {
            id: MonitorId::new("HDMI-A-1"),
            connector: ConnectorKind::Hdmi,
            connected: true,
            display_name: None,
            manufacturer: None,
            modes: vec![
                DisplayMode {
                    resolution: Resolution::new(3840, 2160),
                    refresh: RefreshRate::from_hz(60),
                    preferred: true,
                    interlaced: false,
                },
                DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
            ],
            diagonal_inches: None,
        }];
        let mut row = ext_row();
        apply_core_overlay(&cfg, &snap, &mut row);
        assert!(
            matches!(row.kind, RowKind::Choice { selected: 1, .. }),
            "core value from real snapshot must overlay: {:?}",
            row.kind
        );
        assert!(row.desc.contains("core backend"), "{}", row.desc);
    }

    #[test]
    fn category_rows_with_injected_config_overlays_dispatched_rows() {
        // Public composition path (agent facade / search verb):
        // cfg injected, snapshot plumbed, dispatched ext row
        // shows the core value, not the stored override or the
        // model default.
        let mut cfg = Config::new();
        cfg.set("bluetooth.enabled", ConfigValue::Bool(false));
        cfg.set(
            "ext.devices.bluetooth.enabled",
            ConfigValue::String("on".into()),
        );
        let page = page_for_module("devices").unwrap();
        let rows = category_rows_with(page.category, &cfg, &settings::Snapshot::default());
        let row = rows
            .iter()
            .find(|r| r.id == "ext.devices.bluetooth.enabled")
            .expect("devices page renders the dispatched bluetooth row");
        assert!(
            matches!(row.kind, RowKind::Toggle { on: false, .. }),
            "core value (off) wins through category_rows_with: {:?}",
            row.kind
        );
        assert!(row.desc.contains("core backend"), "{}", row.desc);
    }

    #[test]
    fn host_pages_have_apply_button_and_confirmation() {
        for module in HOST_MODULES {
            let page = page_for_module(module).unwrap();
            let rows = module_rows_with(page, &Config::new());
            let apply = rows
                .iter()
                .find(|r| is_host_button_id(&r.id))
                .unwrap_or_else(|| panic!("{module} page has no host apply button"));
            assert!(
                matches!(apply.kind, RowKind::Button { .. }),
                "{module}: {:?}",
                apply.kind
            );
            let conf = confirmation_for(apply, Action::Press);
            assert!(
                conf.body.contains("host") || conf.body.contains("package manager"),
                "{module} confirmation: {}",
                conf.body
            );
        }
        // Destructive buttons are danger-gated.
        let storage = module_rows_with(page_for_module("storage").unwrap(), &Config::new());
        let cleanup = storage
            .iter()
            .find(|r| r.id == "ext.storage.host.cleanup_now")
            .expect("storage cleanup button");
        assert!(matches!(cleanup.kind, RowKind::Button { danger: true, .. }));
        assert!(confirmation_for(cleanup, Action::Press).danger);
        let apps = module_rows_with(page_for_module("apps").unwrap(), &Config::new());
        for id in [
            "ext.apps.host.apply_defaults",
            "ext.apps.host.apply_startup",
            "ext.apps.uninstall.target",
            "ext.apps.uninstall.run",
        ] {
            assert!(apps.iter().any(|r| r.id == id), "apps page missing {id}");
        }
        let uninstall = apps
            .iter()
            .find(|r| r.id == "ext.apps.uninstall.run")
            .unwrap();
        assert!(matches!(
            uninstall.kind,
            RowKind::Button { danger: true, .. }
        ));
    }

    #[test]
    fn host_write_confirmation_says_applies_to_host() {
        let page = page_for_module("privacy_security").unwrap();
        let rows = module_rows_with(page, &Config::new());
        // privacy.camera itself is core-dispatched; use a
        // non-dispatched host row for the host-write wording.
        let camera = rows
            .iter()
            .find(|r| r.id == "ext.privacy_security.diagnostics.local_reports")
            .expect("privacy diagnostics row");
        let conf = confirmation_for(camera, Action::Toggle);
        assert!(
            conf.body.contains("applies the whole page to the host"),
            "{}",
            conf.body
        );
        assert_eq!(conf.confirm_label, "Apply");
    }

    #[test]
    fn flatten_config_strings_walks_nested_overrides() {
        let mut cfg = Config::new();
        cfg.set("ext.input.pointer.accel", ConfigValue::String("off".into()));
        cfg.set(
            "ext.input.keyboard.repeat",
            ConfigValue::String("on".into()),
        );
        cfg.set("privacy.camera", ConfigValue::Bool(true));
        let flat = flatten_config_strings(&cfg, "ext.input");
        assert_eq!(flat.len(), 2, "{flat:?}");
        assert!(flat.contains(&("ext.input.pointer.accel".into(), "off".into())));
        let overrides = module_overrides(&cfg, "input");
        assert_eq!(overrides.len(), 2, "{overrides:?}");
    }

    #[test]
    fn host_apply_outcome_reconstructs_from_overrides() {
        use crate::settings_backends::{HostStatus, MockRunner};
        use crate::settings_personalization::OsKind;
        // Privacy: core camera on + ext activity on must reach
        // the executor (GNOME disable-camera=false read back).
        let mut cfg = Config::new();
        cfg.set("privacy.camera", ConfigValue::Bool(true));
        cfg.set(
            "ext.privacy_security.activity.enabled",
            ConfigValue::String("on".into()),
        );
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.privacy",
                    "disable-camera",
                    "false",
                ],
                crate::settings_backends::CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.privacy",
                    "disable-camera",
                ],
                crate::settings_backends::CommandOutput::ok("false\n"),
            );
        let out = host_apply_outcome("privacy_security", &cfg, &mock, OsKind::Linux).unwrap();
        assert!(
            out.message.contains("camera"),
            "camera leg named: {}",
            out.message
        );
        assert_ne!(out.status, HostStatus::Refused);
        // Unknown module: no executor, honestly None.
        assert!(host_apply_outcome("nope", &cfg, &mock, OsKind::Linux).is_none());
        // Every host module produces an outcome on an unknown OS
        // (refused by name, never a fake success).
        for module in HOST_MODULES {
            let out = host_apply_outcome(module, &Config::new(), &MockRunner::new(), OsKind::Other)
                .unwrap_or_else(|| panic!("{module} outcome"));
            assert!(
                matches!(out.status, HostStatus::Refused | HostStatus::Partial),
                "{module} on Other OS: {:?} {}",
                out.status,
                out.message
            );
            assert!(!out.applied(), "{module} must not claim applied");
        }
    }

    #[test]
    fn non_applet_host_modules_are_wired_into_registry() {
        // The nine round-2 pages are host modules here, not
        // just in the applet-backends dispatch: header text,
        // apply button and write confirmation all say the page
        // applies to the host.
        for module in settings_applet_backends::NON_APPLET_HOST_EXECUTOR_MODULES {
            assert!(is_host_module(module), "{module} must be a host module");
            let page = page_for_module(module).unwrap();
            assert!(
                header(page).desc.contains("apply to the host"),
                "{module} header: {}",
                header(page).desc
            );
            let rows = module_rows_with(page, &Config::new());
            let apply = rows
                .first()
                .unwrap_or_else(|| panic!("{module} renders no rows"));
            assert_eq!(apply.id, host_apply_row_id(module), "{module} apply row");
            assert!(is_host_button_id(&apply.id), "{module}");
            let conf = confirmation_for(apply, Action::Press);
            assert!(conf.body.contains("host"), "{module}: {}", conf.body);
            assert_eq!(conf.confirm_label, "Apply", "{module}");
            assert!(!conf.danger, "{module} apply must not be danger-gated");
            // A plain stored row (not core-dispatched, not a
            // row-backend write) confirms as a whole-page host
            // apply, matching what apply_write now runs.
            let plain = rows.iter().find(|r| {
                core_dispatch_target(&r.id).is_none()
                    && !is_backend_write(&r.id)
                    && !is_host_button_id(&r.id)
                    && matches!(
                        r.kind,
                        RowKind::Toggle { locked: false, .. }
                            | RowKind::Choice { .. }
                            | RowKind::Stepper { .. }
                    )
            });
            if let Some(row) = plain {
                let action = match row.kind {
                    RowKind::Toggle { .. } => Action::Toggle,
                    RowKind::Choice { .. } => Action::Choice(0),
                    _ => Action::Step(1),
                };
                let conf = confirmation_for(row, action);
                assert!(
                    conf.body.contains("applies the whole page to the host"),
                    "{module} {}: {}",
                    row.id,
                    conf.body
                );
            }
        }
        // No host module is left without an executor, and no
        // executor module is left unwired.
        assert_eq!(HOST_MODULES.len(), 17);
        for module in HOST_MODULES {
            assert!(page_for_module(module).is_some(), "{module} page");
        }
    }

    #[test]
    fn host_apply_outcome_dispatches_non_applet_pages_fail_closed() {
        use crate::settings_backends::{HostStatus, MockRunner};
        use crate::settings_personalization::OsKind;
        // Accounts reconstruction reaches the executor through
        // the registry entry point.
        let mut cfg = Config::new();
        cfg.set(
            "ext.accounts.accounts.signin.require_on_wake",
            ConfigValue::String("off".into()),
        );
        let mock = MockRunner::new();
        let out = host_apply_outcome("accounts", &cfg, &mock, OsKind::Linux).unwrap();
        assert!(
            mock.calls()
                .iter()
                .any(|argv| argv.join(" ").contains("lock-enabled false")),
            "accounts leg attempted: {:?} {}",
            mock.calls(),
            out.message
        );
        // Corrupt override: refused by name, no host command
        // runs — the fail-closed leg survives the wiring.
        let mut cfg = Config::new();
        cfg.set(
            "ext.gaming.gaming.game_mode.enabled",
            ConfigValue::String("banana".into()),
        );
        let mock = MockRunner::new();
        let out = host_apply_outcome("gaming", &cfg, &mock, OsKind::Linux).unwrap();
        assert_eq!(out.status, HostStatus::Refused, "{}", out.message);
        assert!(!out.any_applied());
        assert!(mock.calls().is_empty(), "{:?}", mock.calls());
        assert!(out.message.contains("banana"), "{}", out.message);
    }

    #[test]
    fn cleared_host_pages_resync_and_report_refusals() {
        use crate::settings_backends::{CommandOutput, MockRunner};
        use crate::settings_personalization::OsKind;
        // Partial success: accounts lock leg applies (stubbed
        // gsettings set + read-back), refused legs stay named.
        let mut cfg = Config::new();
        cfg.set("accounts.require_password_on_wake", ConfigValue::Bool(true));
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.screensaver",
                    "lock-enabled",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.screensaver",
                    "lock-enabled",
                ],
                CommandOutput::ok("true\n"),
            );
        let note = cleared_host_resync("accounts", &cfg, &mock, OsKind::Linux)
            .expect("accounts resyncs")
            .expect("one leg applied");
        assert!(note.contains("accounts: host:"), "{note}");
        // No leg applied (unknown OS): error, never a claimed
        // revert.
        let err = cleared_host_resync("sound", &Config::new(), &MockRunner::new(), OsKind::Other)
            .expect("sound resyncs")
            .expect_err("nothing applied on Other OS");
        assert!(err.contains("did not apply"), "{err}");
        // Apps and non-host pages have no page executor to
        // re-run after a clear.
        assert!(cleared_host_resync("apps", &cfg, &MockRunner::new(), OsKind::Linux).is_none());
        assert!(cleared_host_resync("network", &cfg, &MockRunner::new(), OsKind::Linux).is_none());
    }

    #[test]
    fn resync_cleared_includes_host_pages_once() {
        use crate::settings_backends::MockRunner;
        use crate::settings_personalization::OsKind;
        let roots = settings_applet_backends::BackendRoots {
            state_dir: std::env::temp_dir().join("crabby-registry-resync-test-state"),
            config_home: std::env::temp_dir().join("crabby-registry-resync-test-config"),
        };
        let cleared = vec![
            "ext.gaming.gaming.game_mode.enabled".to_string(),
            "ext.gaming.gaming.captures.enabled".to_string(),
            "ext.apps.agent.enabled".to_string(),
            "ext.network.network.wifi_enabled".to_string(),
            "personalization.theme".to_string(),
        ];
        // Gaming defaults on Linux attempt nothing (game mode
        // off refuses by name): one note, honestly
        // cleared-but-not-applied; apps/network/core keys plan
        // no resync.
        let notes = resync_cleared_with(
            &cleared,
            &Config::new(),
            &roots,
            &MockRunner::new(),
            OsKind::Linux,
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("gaming:"), "{notes:?}");
        assert!(notes[0].contains("did not apply"), "{notes:?}");
        assert!(notes[0].contains("stored-only"), "{notes:?}");
    }

    #[test]
    fn notifications_host_outcome_runs_banners_leg() {
        // Lane-5 leg proof, through main's non-applet dispatch:
        // banners off must reach the GNOME leg by name.
        use crate::settings_backends::{CommandOutput, MockRunner};
        use crate::settings_personalization::OsKind;
        let mut cfg = Config::new();
        cfg.set(
            "ext.notifications.global.banners_enabled",
            ConfigValue::String("off".into()),
        );
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                    "false",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                ],
                CommandOutput::ok("false\n"),
            );
        let out = host_apply_outcome("notifications", &cfg, &mock, OsKind::Linux).unwrap();
        assert!(
            mock.calls()
                .iter()
                .any(|c| c.join(" ").contains("show-banners false")),
            "banners leg ran: {:?}",
            mock.calls()
        );
        assert!(out.message.contains("banners"), "{}", out.message);
    }

    #[test]
    fn host_apply_button_labels_localize() {
        let mut cfg = Config::new();
        cfg.set("time.language", ConfigValue::String("es".into()));
        let page = page_for_module("input").unwrap();
        let rows = module_rows_with(page, &cfg);
        let apply = rows
            .iter()
            .find(|r| r.id == "ext.input.host.apply")
            .expect("input apply button");
        assert_eq!(apply.label, "Aplicar al sistema ahora");
    }
    #[test]
    fn chunk3_admin_applet_rows_are_danger_and_say_confirmation() {
        let page = page_for_module("control_applets").unwrap();
        let rows = module_rows_with(page, &Config::new());
        for id in [
            "ext.control_applets.services",
            "ext.control_applets.credential-manager",
            "ext.control_applets.device-manager",
        ] {
            let row = rows
                .iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("{id}"));
            match &row.kind {
                RowKind::Button { danger, .. } => assert!(*danger, "{id} must be danger"),
                other => panic!("{id}: {other:?}"),
            }
            assert!(row.desc.contains("confirmation"), "{id}: {}", row.desc);
        }
        let display = rows
            .iter()
            .find(|r| r.id == "ext.control_applets.display")
            .unwrap();
        match &display.kind {
            RowKind::Button { danger, .. } => assert!(!danger),
            other => panic!("display: {other:?}"),
        }
    }

    #[test]
    fn chunk3_graphics_diag_rows_not_probed_not_zero() {
        let page = page_for_module("graphics_diag").unwrap();
        let rows = module_rows_with(page, &Config::new());
        assert_eq!(rows.len(), 7);
        for row in &rows {
            match &row.kind {
                RowKind::Info(v) => assert_eq!(v, "not probed", "{}", row.id),
                other => panic!("{}: {other:?}", row.id),
            }
            assert!(row.desc.contains("Not probed"), "{}", row.id);
        }
    }

    #[test]
    fn chunk3_parse_deep_link_unified_spellings() {
        assert_eq!(
            parse_deep_link("settings://display/display.brightness"),
            Some((Some(Category::Display), "display.brightness".into()))
        );
        assert_eq!(
            parse_deep_link("crabby-settings://notifications"),
            Some((Some(Category::Sound), "ext.notifications.__header".into()))
        );
        assert_eq!(
            parse_deep_link("system.display"),
            Some((Some(Category::Display), "ext.display.__header".into()))
        );
        assert_eq!(
            parse_deep_link("settings://startup/startup.entry:foo.desktop"),
            Some((Some(Category::Startup), "startup.entry:foo.desktop".into()))
        );
        assert_eq!(
            parse_deep_link("display.brightness"),
            Some((None, "display.brightness".into()))
        );
        assert_eq!(parse_deep_link("https://example.com/display"), None);
        // deep_link slug is the canonical deeplink slug.
        assert_eq!(
            deep_link(Category::TimeLanguage, "time.language"),
            "settings://time-language/time.language"
        );
    }

    #[test]
    fn stepper_specs_cover_native_units_and_ranges() {
        // Non-percent native steppers write real values.
        assert_eq!(
            stepper_write_value("ext.multitasking.snap.hover_delay_ms", "500 ms", 1).as_deref(),
            Some("600 ms")
        );
        assert_eq!(
            stepper_write_value("ext.multitasking.snap.gap_px", "8 px", -1).as_deref(),
            Some("6 px")
        );
        assert_eq!(
            stepper_write_value("ext.time_language.keyboard.repeat_rate_per_sec", "30/s", 1)
                .as_deref(),
            Some("35/s")
        );
        // Percent ranges outside 0..=100 clamp natively, not to 100.
        assert_eq!(
            stepper_write_value("ext.time_language.speech.tts_rate_pct", "100%", 1).as_deref(),
            Some("110%")
        );
        assert_eq!(
            stepper_write_value("ext.time_language.speech.tts_rate_pct", "200%", 1).as_deref(),
            Some("200%")
        );
        assert_eq!(
            stepper_write_value("ext.multitasking.tiling.master_ratio_pct", "80%", 1).as_deref(),
            Some("80%")
        );
        // Unknown percent stepper keeps historic behaviour;
        // numberless label refuses.
        assert_eq!(
            stepper_write_value("ext.gaming.level", "50%", 1).as_deref(),
            Some("55%")
        );
        assert_eq!(stepper_write_value("ext.gaming.level", "High", 1), None);
        // Overlay shows stored non-percent values; out-of-range
        // stored values are ignored, never pegged.
        let mut r = Row {
            id: "ext.multitasking.snap.hover_delay_ms".into(),
            label: "Hover delay".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "500 ms".into(),
                frac: 0.25,
            },
        };
        apply_value(&mut r, "600 ms", "stored override");
        assert!(matches!(&r.kind, RowKind::Stepper { label, .. } if label == "600 ms"));
        apply_value(&mut r, "99999 ms", "stored override");
        assert!(
            matches!(&r.kind, RowKind::Stepper { label, .. } if label == "600 ms"),
            "out-of-range override must not peg the stepper"
        );
        // Replay uses native step size: 500 -> 800 ms is 3 steps
        // of 100, not 60 steps of 5.
        let rows = vec![Row {
            id: "snap.hover_delay_ms".into(),
            label: "Hover delay".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "500 ms".into(),
                frac: 0.25,
            },
        }];
        let mut steps = Vec::new();
        replay_overrides(
            &rows,
            &[("snap.hover_delay_ms".into(), "800 ms".into())],
            |id, action| steps.push((id.to_string(), action)),
        );
        assert_eq!(steps, vec![("snap.hover_delay_ms".into(), Action::Step(3))]);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_stepper_write_forged_label_does_not_overflow() {
        assert_eq!(
            stepper_write_value("ext.test.level", "9223372036854775807%", 1).as_deref(),
            Some("100%")
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_text_overlay_newline_cannot_smuggle_second_setting() {
        // One stored override with an embedded newline
        // appended a second key=value line, flipping a
        // different setting than the row that was confirmed.
        let mut cfg = Config::new();
        cfg.set(
            "ext.input.zzz",
            ConfigValue::String("1\nagent.enabled=true".into()),
        );
        assert!(
            !build_input(&cfg).agent.enabled,
            "newline override smuggled agent.enabled"
        );
        let overlaid = text_overlay(
            "agent.enabled=false\n",
            &[("zzz".into(), "1\nagent.enabled=true".into())],
        );
        assert!(
            !overlaid.contains("zzz=1\nagent.enabled=true"),
            "overlay kept injected line: {overlaid:?}"
        );
    }

    #[test]
    fn proof19_search_duplicate_tokens_do_not_crowd_out_real_token() {
        // 16 copies of one token filled the token cap and
        // the 17th (distinct, non-matching) token was
        // dropped, breaking multi-token AND.
        let all: Vec<(Category, Row)> = Category::ALL
            .iter()
            .flat_map(|cat| category_rows(*cat).into_iter().map(move |r| (*cat, r)))
            .collect();
        let query = format!("{}zzz-nope", "magnifier ".repeat(16));
        assert!(search(&query, &all).is_empty(), "AND token crowded out");
        let query = format!("{}magnifier", "magnifier ".repeat(16));
        assert!(!search(&query, &all).is_empty(), "dupes broke search");
    }
}
