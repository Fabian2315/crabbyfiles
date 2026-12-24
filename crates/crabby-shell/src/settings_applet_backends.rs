//! File backends for the Control Panel applet settings modules.
//!
//! The 17 applet modules (Advanced/env, Scheduler, Optimize,
//! Troubleshooting, Storage Spaces, Policy, Config Editor, Color,
//! Fonts, Character Map, Remote, Power Plans, Phone/Modem,
//! Graphics Diagnostic, Family, Explorer Options, Speech) shipped
//! as pure models: registry writes stored `ext.<module>.*`
//! overrides and honestly reported "(no backend applies it yet)".
//! This module is the backend half for the 16 modules with a
//! text form (Graphics Diagnostic is a report model with no
//! persisted state, so it stays report-only):
//!
//! * Each module gets a guarded backend state file
//!   (`<settings dir>/applets/<module>.txt`, atomic 0600 write,
//!   bounded regular-file read, symlinked parent/target refusal)
//!   holding the module's canonical model text merged with the
//!   confirmed overrides and re-validated through the module's
//!   own parser. Rows overlay backend state under overrides, so
//!   the panel shows what the backend actually holds.
//! * Where a real external consumer exists, the canonical state
//!   is also synced to it: env user scope ->
//!   `environment.d/50-crabby.conf` (systemd user session),
//!   hidden fonts -> a fontconfig reject conf, scheduler tasks
//!   -> systemd user timer/service units (written, never
//!   enabled or run from here; the enable argv is reported).
//!   Color assignments persist in the state file only — colord
//!   is not driven, and the sync report says so.
//! * Honesty: a write reports "applied" only for files actually
//!   written. Overrides whose key/value the model parser does
//!   not accept stay stored-only and are counted in the report,
//!   never silently claimed as applied.

use std::path::{Path, PathBuf};

use crate::settings;
use crate::{
    settings_accounts, settings_charmap, settings_color, settings_config_editor, settings_devices,
    settings_display, settings_env, settings_explorer_options, settings_family, settings_fonts,
    settings_gaming, settings_notifications, settings_optimize, settings_personalization,
    settings_phone_modem, settings_policy, settings_power, settings_power_plans, settings_remote,
    settings_scheduler, settings_sound, settings_speech, settings_storage_spaces,
    settings_system_update, settings_troubleshoot,
};

/// Applet modules with a backend state file. `graphics_diag`
/// is deliberately absent: it renders a diagnostic report and
/// has no persisted settings state to apply.
pub const APPLET_BACKEND_MODULES: &[&str] = &[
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
    "family",
    "explorer_options",
    "speech",
];

pub fn has_backend(module: &str) -> bool {
    APPLET_BACKEND_MODULES.contains(&module)
}

/// Whole-surface modules (shell-next17: sound, power,
/// notifications/focus, devices) that persist through the same
/// guarded state files as the applet modules but are NOT
/// registry-override modules: their ext rows keep their existing
/// dispatch, and only the shared surface (Settings card / CLI /
/// agent verbs) writes this state. `has_backend` therefore stays
/// applet-only so registry override sync never merges row keys
/// into these models.
pub const SURFACE_BACKEND_MODULES: &[&str] = &[
    "sound",
    "power",
    "notifications",
    "devices",
    // Shell-next18: update/recovery, apps/defaults,
    // display/graphics, accounts/sign-in.
    "update",
    "apps",
    "display",
    "accounts",
    // Shell-next19: personalization, network/internet,
    // time/language, privacy/security.
    "personalization",
    "network",
    "time_language",
    "privacy_security",
    // Shell-next20: gaming, accessibility, multitasking, input.
    "gaming",
    "accessibility",
    "multitasking",
    "input",
    // Shell-next21: storage model plus the six grouped-surface
    // extras files (fonts/colour/speech/remote/storage/
    // advanced). The grouped applet models themselves keep
    // their existing applet backend files above.
    "storage",
    "fonts_text",
    "colour_effects",
    "speech_typing",
    "remote_casting",
    "storage_maintenance",
    "advanced_system",
    // Shell-next22 non-Settings panels: widgets board,
    // clipboard history, emoji picker, snipping tool.
    "widgets_board",
    "clipboard_panel",
    "emoji_picker",
    "snip_tool",
    // Shell-next23 dedicated panels: task-view overview,
    // quick-settings tile edit, share sheet, lock greeter.
    "taskview_overview",
    "quickedit_tiles",
    "share_sheet",
    "lock_greeter",
    // Shell-next24 depth panels: print queue, flyout,
    // desktop context-menu/arrangement, OOBE first-run.
    "print_queue_depth",
    "flyout_depth",
    "desktop_menu_depth",
    "oobe_depth",
    // Shell-next25 depth panels: Start recommendations,
    // taskbar overflow, notification grouping, search providers.
    "start_recommendations_depth",
    "tray_overflow_depth",
    "notification_grouping_depth",
    "search_provider_depth",
    // Shell-next26 panels.
    "session_power_depth",
    "window_rules_depth",
    "input_method_depth",
    "shell_layout_backup",
    "kiosk_assigned_access",
    "shell_diagnostics_depth",
    "accessibility_shortcuts_depth",
    // Shell-next27 panels.
    "shell_extension_host",
    "host_leg_executor",
    "shell_state_repair",
    "shell_consistency_audit",
    "shell_perf_budget",
    "guest_session_depth",
];

pub fn has_surface_backend(module: &str) -> bool {
    SURFACE_BACKEND_MODULES.contains(&module)
}

fn has_state_backend(module: &str) -> bool {
    has_backend(module) || has_surface_backend(module)
}

/// Where backend files live. Injectable so tests never touch
/// the real config home.
#[derive(Clone, Debug)]
pub struct BackendRoots {
    /// `<settings file dir>/applets` — per-module state files.
    pub state_dir: PathBuf,
    /// XDG config home — external syncs (environment.d,
    /// fontconfig, systemd user units) live under here.
    pub config_home: PathBuf,
}

pub fn default_roots() -> BackendRoots {
    let settings_path = settings::Settings::file_path();
    let state_dir = settings_path
        .parent()
        .map(|p| p.join("applets"))
        .unwrap_or_else(|| PathBuf::from("applets"));
    // XDG spec: a relative XDG_CONFIG_HOME must be ignored, or
    // external syncs would land relative to the process cwd.
    let config_home = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| settings::home_dir().join(".config"));
    BackendRoots {
        state_dir,
        config_home,
    }
}

const MAX_STATE_BYTES: u64 = 1024 * 1024;

// ------------------------------------------------------------ guarded IO

/// Refuse when any existing component of `dir` is a symlink or
/// not a directory, so a planted link cannot redirect backend
/// writes out of the config tree. Missing components are fine
/// (created later, then re-checked by the caller path).
fn refuse_symlinked_components(dir: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        // A `..` component resolves through whatever precedes
        // it, so it can walk out of the intended tree even
        // when every named component is a plain directory.
        if comp == std::path::Component::ParentDir {
            return Err(format!(
                "{} contains a parent-directory component; refusing",
                dir.display()
            ));
        }
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(format!("{} is a symlink; refusing", cur.display()));
                }
                if !md.is_dir() {
                    return Err(format!("{} is not a directory; refusing", cur.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("could not stat {}: {e}", cur.display())),
        }
    }
    Ok(())
}

/// Bounded regular-file read: a fifo/device/symlink at the path
/// is refused, never opened-and-blocked-on or followed.
pub(crate) fn read_bounded_regular(path: &Path) -> Result<Option<String>, String> {
    use std::io::Read;
    // A symlinked parent component redirects the read just
    // as surely as a symlinked final component.
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            refuse_symlinked_components(parent)?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symlink; refusing to read it",
                    path.display()
                ));
            }
            if !md.is_file() {
                return Err(format!(
                    "{} is not a regular file; refusing",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("could not stat {}: {e}", path.display())),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW|O_NONBLOCK: even if the path was swapped
        // for a symlink or fifo after the stat, the open
        // refuses the link and cannot block. Values are
        // platform-specific (Linux vs macOS/BSD), mirroring
        // crabby-compat's open_no_follow.
        #[cfg(target_os = "linux")]
        const FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(target_os = "linux"))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK
        opts.custom_flags(FLAGS);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("could not open {}: {e}", path.display()))?;
    let md = f
        .metadata()
        .map_err(|e| format!("could not stat {}: {e}", path.display()))?;
    if !md.is_file() {
        return Err(format!(
            "{} is not a regular file; refusing",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    f.by_ref()
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_STATE_BYTES {
        return Err(format!(
            "{} exceeds {MAX_STATE_BYTES} bytes; refusing whole",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| format!("{} is not valid UTF-8; refusing", path.display()))
}

/// Atomic owner-only write: parent components must be plain
/// directories, an existing symlink target is refused, the temp
/// file is `create_new` 0600 beside the target, then renamed.
pub fn write_atomic_0600(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    refuse_symlinked_components(dir)?;
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    refuse_symlinked_components(dir)?;
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            return Err(format!(
                "{} is a symlink; refusing to write through it",
                path.display()
            ));
        }
        if !md.is_file() {
            return Err(format!(
                "{} is not a regular file; refusing",
                path.display()
            ));
        }
    }
    // Temp name carries pid + a process-wide counter + a
    // time nonce, and creation is create_new with retry on
    // collision: a colliding temp belongs to another writer
    // and is never deleted or truncated by us. Only a temp
    // we created is ever removed, and only on our failure.
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let tmp = temp_path(dir, path);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(format!("could not write {}: {e}", tmp.display())),
        };
        let write_result = (|| -> std::io::Result<()> {
            // Pin 0600 after open as well: mode() is masked
            // by umask on some paths and ignored entirely
            // where the platform does not honour it.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })();
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("could not write {}: {e}", tmp.display()));
        }
        drop(f);
        return match std::fs::rename(&tmp, path) {
            Ok(()) => {
                // Fsync the parent so the rename itself is
                // durable, not just the file contents.
                #[cfg(unix)]
                {
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                }
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(format!("could not rename onto {}: {e}", path.display()))
            }
        };
    }
    Err(format!(
        "could not create a temp file beside {}: {}",
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

fn temp_path(dir: &Path, path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.join(format!(
        ".{}.tmp-{}-{nonce}-{n}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ))
}

/// Guarded removal for stale generated files (scheduler units,
/// empty fontconfig conf): only a plain regular file is removed;
/// a symlink or anything else is left alone and reported.
pub(crate) fn remove_regular(path: &Path) -> Result<bool, String> {
    // Refuse through a symlinked parent: the file that
    // would be removed is the victim at the end of the
    // link, not a generated file of ours. A missing parent
    // is fine (nothing to remove).
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && parent.exists() {
            refuse_symlinked_components(parent)?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.is_file() && !md.file_type().is_symlink() => std::fs::remove_file(path)
            .map(|()| true)
            .map_err(|e| format!("could not remove {}: {e}", path.display())),
        Ok(_) => Err(format!(
            "{} is not a plain regular file; leaving it alone",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("could not stat {}: {e}", path.display())),
    }
}

// ------------------------------------------------------------ model text

fn default_text(module: &str) -> Option<String> {
    Some(match module {
        "advanced" => settings_env::EnvSettings::default().to_text(),
        "scheduler" => settings_scheduler::SchedulerSettings::default().to_text(),
        "optimize" => settings_optimize::OptimizeSettings::default().to_text(),
        "troubleshooting" => settings_troubleshoot::TroubleshootSettings::default().to_text(),
        "storage_spaces" => settings_storage_spaces::StorageSpacesSettings::default().to_text(),
        "policy" => settings_policy::PolicySettings::default().to_text(),
        "config_editor" => settings_config_editor::ConfigEditorSettings::default().to_text(),
        "color" => settings_color::ColorSettings::default().to_text(),
        "fonts" => settings_fonts::FontsSettings::default().to_text(),
        "charmap" => settings_charmap::CharmapSettings::default().to_text(),
        "remote" => settings_remote::RemoteSettings::default().to_text(),
        "power_plans" => settings_power_plans::PowerPlanSet::default().to_text(),
        "phone_modem" => settings_phone_modem::PhoneModemSettings::default().to_text(),
        "family" => settings_family::FamilySettings::default().to_text(),
        "explorer_options" => settings_explorer_options::ExplorerSettings::default().to_text(),
        "speech" => settings_speech::SpeechSettings::default().to_text(),
        "sound" => settings_sound::SoundSettings::default().to_config_text(),
        "power" => settings_power::PowerSettings::default().to_text(),
        "notifications" => {
            settings_notifications::NotificationsSettings::default().to_config_text()
        }
        "devices" => settings_devices::DevicesConfig::default().to_text(),
        "update" => crate::shell_surfaces::UpdateState::default().to_text(),
        "apps" => crate::shell_surfaces::AppsState::default().to_text(),
        "display" => crate::shell_surfaces::DisplayState::default().to_text(),
        "accounts" => crate::shell_surfaces::AccountsState::default().to_text(),
        "personalization" => crate::shell_surfaces::PersonalizationState::default().to_text(),
        "network" => crate::shell_surfaces::NetworkState::default().to_text(),
        "time_language" => crate::shell_surfaces::TimeLanguageState::default().to_text(),
        "privacy_security" => crate::shell_surfaces::PrivacyState::default().to_text(),
        "gaming" => crate::shell_surfaces::GamingState::default().to_text(),
        "accessibility" => crate::shell_surfaces::AccessibilityState::default().to_text(),
        "multitasking" => crate::shell_surfaces::MultitaskingState::default().to_text(),
        "input" => crate::shell_surfaces::InputState::default().to_text(),
        "storage" => {
            crate::settings_storage::StorageSettings::defaults_for_home(&settings::home_dir())
                .to_text()
        }
        "fonts_text" => crate::shell_surfaces::FontsTextState::default().to_text(),
        "colour_effects" => crate::shell_surfaces::ColourState::default().to_text(),
        "speech_typing" => crate::shell_surfaces::SpeechTypingState::default().to_text(),
        "remote_casting" => crate::shell_surfaces::RemoteCastingState::default().to_text(),
        "storage_maintenance" => {
            crate::shell_surfaces::StorageMaintenanceState::default().to_text()
        }
        "advanced_system" => crate::shell_surfaces::AdvancedSystemState::default().to_text(),
        "widgets_board" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Widgets)
                .to_text_for(crate::shell_panels::PanelKind::Widgets)
        }
        "clipboard_panel" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Clipboard)
                .to_text_for(crate::shell_panels::PanelKind::Clipboard)
        }
        "emoji_picker" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Emoji)
                .to_text_for(crate::shell_panels::PanelKind::Emoji)
        }
        "snip_tool" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Snip)
                .to_text_for(crate::shell_panels::PanelKind::Snip)
        }
        "taskview_overview" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::TaskView)
                .to_text_for(crate::shell_panels::PanelKind::TaskView)
        }
        "quickedit_tiles" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::QuickEdit)
                .to_text_for(crate::shell_panels::PanelKind::QuickEdit)
        }
        "share_sheet" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Share)
                .to_text_for(crate::shell_panels::PanelKind::Share)
        }
        "lock_greeter" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Greeter)
                .to_text_for(crate::shell_panels::PanelKind::Greeter)
        }
        "print_queue_depth" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::PrintQueue)
                .to_text_for(crate::shell_panels::PanelKind::PrintQueue)
        }
        "flyout_depth" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Flyout)
                .to_text_for(crate::shell_panels::PanelKind::Flyout)
        }
        "desktop_menu_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::DesktopMenu,
        )
        .to_text_for(crate::shell_panels::PanelKind::DesktopMenu),
        "oobe_depth" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Oobe)
                .to_text_for(crate::shell_panels::PanelKind::Oobe)
        }
        "start_recommendations_depth" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::StartRecs)
                .to_text_for(crate::shell_panels::PanelKind::StartRecs)
        }
        "tray_overflow_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::TrayOverflow,
        )
        .to_text_for(crate::shell_panels::PanelKind::TrayOverflow),
        "notification_grouping_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::NotifGroups,
        )
        .to_text_for(crate::shell_panels::PanelKind::NotifGroups),
        "search_provider_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::SearchProviders,
        )
        .to_text_for(crate::shell_panels::PanelKind::SearchProviders),
        "session_power_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::SessionPower,
        )
        .to_text_for(crate::shell_panels::PanelKind::SessionPower),
        "window_rules_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::WindowRules,
        )
        .to_text_for(crate::shell_panels::PanelKind::WindowRules),
        "input_method_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::InputMethod,
        )
        .to_text_for(crate::shell_panels::PanelKind::InputMethod),
        "shell_layout_backup" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::LayoutBackup,
        )
        .to_text_for(crate::shell_panels::PanelKind::LayoutBackup),
        "kiosk_assigned_access" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Kiosk)
                .to_text_for(crate::shell_panels::PanelKind::Kiosk)
        }
        "shell_diagnostics_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::Diagnostics,
        )
        .to_text_for(crate::shell_panels::PanelKind::Diagnostics),
        "accessibility_shortcuts_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::A11yShortcuts,
        )
        .to_text_for(crate::shell_panels::PanelKind::A11yShortcuts),
        "shell_extension_host" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::Extensions)
                .to_text_for(crate::shell_panels::PanelKind::Extensions)
        }
        "host_leg_executor" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::HostLegs)
                .to_text_for(crate::shell_panels::PanelKind::HostLegs)
        }
        "shell_state_repair" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::StateRepair,
        )
        .to_text_for(crate::shell_panels::PanelKind::StateRepair),
        "shell_consistency_audit" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::Consistency,
        )
        .to_text_for(crate::shell_panels::PanelKind::Consistency),
        "shell_perf_budget" => {
            crate::shell_panels::PanelState::default_for(crate::shell_panels::PanelKind::PerfBudget)
                .to_text_for(crate::shell_panels::PanelKind::PerfBudget)
        }
        "guest_session_depth" => crate::shell_panels::PanelState::default_for(
            crate::shell_panels::PanelKind::GuestSession,
        )
        .to_text_for(crate::shell_panels::PanelKind::GuestSession),
        _ => return None,
    })
}

/// Parse through the module's own parser and re-serialize:
/// the canonical text the backend persists. Returns the
/// canonical text plus how many input lines the parser dropped.
fn canonical_text(module: &str, text: &str) -> Result<(String, usize), String> {
    macro_rules! plain {
        ($t:ty) => {{
            // Counted parse: oversize is corrupt (Err), and
            // skipped/corrupt lines are reported, never
            // collapsed into clean defaults.
            let (s, skipped) = <$t>::from_text_counted(text)?;
            (s.to_text(), skipped)
        }};
    }
    macro_rules! counted {
        ($t:ty) => {{
            let (s, skipped) = <$t>::from_text(text).map_err(|e| format!("{e:?}"))?;
            (s.to_text(), skipped)
        }};
    }
    Ok(match module {
        "advanced" => plain!(settings_env::EnvSettings),
        "scheduler" => plain!(settings_scheduler::SchedulerSettings),
        "optimize" => plain!(settings_optimize::OptimizeSettings),
        "troubleshooting" => plain!(settings_troubleshoot::TroubleshootSettings),
        "storage_spaces" => plain!(settings_storage_spaces::StorageSpacesSettings),
        "policy" => plain!(settings_policy::PolicySettings),
        "config_editor" => plain!(settings_config_editor::ConfigEditorSettings),
        "color" => counted!(settings_color::ColorSettings),
        "fonts" => plain!(settings_fonts::FontsSettings),
        "charmap" => plain!(settings_charmap::CharmapSettings),
        "remote" => counted!(settings_remote::RemoteSettings),
        "power_plans" => counted!(settings_power_plans::PowerPlanSet),
        "phone_modem" => counted!(settings_phone_modem::PhoneModemSettings),
        "family" => counted!(settings_family::FamilySettings),
        "explorer_options" => counted!(settings_explorer_options::ExplorerSettings),
        "speech" => counted!(settings_speech::SpeechSettings),
        // Shell-next17 surfaces: strict parsers, validation
        // errors refuse (bounds never silently clamp on write).
        "sound" => {
            let s = settings_sound::SoundSettings::from_config_text(text)
                .map_err(|errs| format!("sound state refused: {errs:?}"))?;
            let errors = s.validate(&[]);
            if !errors.is_empty() {
                return Err(format!("sound state refused: {errors:?}"));
            }
            (s.to_config_text(), 0)
        }
        "power" => {
            // PowerSettings::parse is lenient (hand-edited files
            // fall back); the backend is strict: every line must
            // be a known key=value and validation errors refuse,
            // so corrupt state is never silently reset.
            let s = settings_power::PowerSettings::parse(text);
            let canonical = s.to_text();
            let known: std::collections::BTreeSet<&str> = canonical
                .lines()
                .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
                .collect();
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((key, _)) = line.split_once('=') else {
                    return Err(format!("power state refused: malformed line {line:?}"));
                };
                // Repeated wake_timer / app_policy rows are in
                // the canonical key set whenever they parse.
                let key = key.trim();
                if !known.contains(key) {
                    return Err(format!("power state refused: unknown key {key:?}"));
                }
            }
            if s.has_errors() {
                let errors: Vec<String> = s
                    .validate()
                    .into_iter()
                    .filter(|i| i.severity == settings_power::IssueSeverity::Error)
                    .map(|i| format!("{}: {}", i.field, i.message))
                    .collect();
                return Err(format!("power state refused: {}", errors.join("; ")));
            }
            (canonical, 0)
        }
        "notifications" => {
            let s = settings_notifications::NotificationsSettings::from_config_text(text)
                .map_err(|errs| format!("notifications state refused: {errs:?}"))?;
            let errors = s.validate();
            if !errors.is_empty() {
                return Err(format!("notifications state refused: {errors:?}"));
            }
            (s.to_config_text(), 0)
        }
        "devices" => {
            let s = settings_devices::DevicesConfig::parse_checked(text)
                .map_err(|errs| format!("devices state refused: {errs:?}"))?;
            let report = s.validate();
            if !report.is_valid() {
                return Err(format!("devices state refused: {:?}", report.errors));
            }
            (s.to_text(), 0)
        }
        // Shell-next18 surfaces: strict shared-state parsers;
        // bounds and credential-shaped keys refuse.
        "update" => (
            crate::shell_surfaces::UpdateState::parse_checked(text)?.to_text(),
            0,
        ),
        "apps" => (
            crate::shell_surfaces::AppsState::parse_checked(text)?.to_text(),
            0,
        ),
        "display" => (
            crate::shell_surfaces::DisplayState::parse_checked(text)?.to_text(),
            0,
        ),
        "accounts" => (
            crate::shell_surfaces::AccountsState::parse_checked(text)?.to_text(),
            0,
        ),
        // Shell-next19 surfaces: strict shared-state parsers;
        // bounds and credential-shaped keys refuse.
        "personalization" => (
            crate::shell_surfaces::PersonalizationState::parse_checked(text)?.to_text(),
            0,
        ),
        "network" => (
            crate::shell_surfaces::NetworkState::parse_checked(text)?.to_text(),
            0,
        ),
        "time_language" => (
            crate::shell_surfaces::TimeLanguageState::parse_checked(text)?.to_text(),
            0,
        ),
        "privacy_security" => (
            crate::shell_surfaces::PrivacyState::parse_checked(text)?.to_text(),
            0,
        ),
        // Shell-next20 surfaces: strict shared-state parsers;
        // bounds and credential-shaped keys refuse.
        "gaming" => (
            crate::shell_surfaces::GamingState::parse_checked(text)?.to_text(),
            0,
        ),
        "accessibility" => (
            crate::shell_surfaces::AccessibilityState::parse_checked(text)?.to_text(),
            0,
        ),
        "multitasking" => (
            crate::shell_surfaces::MultitaskingState::parse_checked(text)?.to_text(),
            0,
        ),
        "input" => (
            crate::shell_surfaces::InputState::parse_checked(text)?.to_text(),
            0,
        ),
        // Shell-next21: storage model (strict shared parser in
        // shell_surfaces) plus grouped-surface extras files.
        "storage" => (crate::shell_surfaces::storage_canon21(text)?, 0),
        "fonts_text" => (
            crate::shell_surfaces::FontsTextState::parse_checked(text)?.to_text(),
            0,
        ),
        "colour_effects" => (
            crate::shell_surfaces::ColourState::parse_checked(text)?.to_text(),
            0,
        ),
        "speech_typing" => (
            crate::shell_surfaces::SpeechTypingState::parse_checked(text)?.to_text(),
            0,
        ),
        "remote_casting" => (
            crate::shell_surfaces::RemoteCastingState::parse_checked(text)?.to_text(),
            0,
        ),
        "storage_maintenance" => (
            crate::shell_surfaces::StorageMaintenanceState::parse_checked(text)?.to_text(),
            0,
        ),
        "advanced_system" => (
            crate::shell_surfaces::AdvancedSystemState::parse_checked(text)?.to_text(),
            0,
        ),
        // Shell-next22 panels: strict shared-state parsers.
        "widgets_board" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Widgets,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Widgets),
            0,
        ),
        "clipboard_panel" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Clipboard,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Clipboard),
            0,
        ),
        "emoji_picker" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Emoji,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Emoji),
            0,
        ),
        "snip_tool" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Snip,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Snip),
            0,
        ),
        // Shell-next23 panels: strict shared-state parsers.
        "taskview_overview" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::TaskView,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::TaskView),
            0,
        ),
        "quickedit_tiles" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::QuickEdit,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::QuickEdit),
            0,
        ),
        "share_sheet" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Share,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Share),
            0,
        ),
        "lock_greeter" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Greeter,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Greeter),
            0,
        ),
        "print_queue_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::PrintQueue,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::PrintQueue),
            0,
        ),
        "flyout_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Flyout,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Flyout),
            0,
        ),
        "desktop_menu_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::DesktopMenu,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::DesktopMenu),
            0,
        ),
        "oobe_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Oobe,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Oobe),
            0,
        ),
        "start_recommendations_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::StartRecs,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::StartRecs),
            0,
        ),
        "tray_overflow_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::TrayOverflow,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::TrayOverflow),
            0,
        ),
        "notification_grouping_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::NotifGroups,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::NotifGroups),
            0,
        ),
        "search_provider_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::SearchProviders,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::SearchProviders),
            0,
        ),
        "session_power_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::SessionPower,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::SessionPower),
            0,
        ),
        "window_rules_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::WindowRules,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::WindowRules),
            0,
        ),
        "input_method_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::InputMethod,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::InputMethod),
            0,
        ),
        "shell_layout_backup" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::LayoutBackup,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::LayoutBackup),
            0,
        ),
        "kiosk_assigned_access" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Kiosk,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Kiosk),
            0,
        ),
        "shell_diagnostics_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Diagnostics,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Diagnostics),
            0,
        ),
        "accessibility_shortcuts_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::A11yShortcuts,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::A11yShortcuts),
            0,
        ),
        "shell_extension_host" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Extensions,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Extensions),
            0,
        ),
        "host_leg_executor" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::HostLegs,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::HostLegs),
            0,
        ),
        "shell_state_repair" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::StateRepair,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::StateRepair),
            0,
        ),
        "shell_consistency_audit" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::Consistency,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::Consistency),
            0,
        ),
        "shell_perf_budget" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::PerfBudget,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::PerfBudget),
            0,
        ),
        "guest_session_depth" => (
            crate::shell_panels::PanelState::parse_checked(
                crate::shell_panels::PanelKind::GuestSession,
                text,
            )?
            .to_text_for(crate::shell_panels::PanelKind::GuestSession),
            0,
        ),
        _ => return Err(format!("{module} has no applet backend")),
    })
}

pub fn state_file(roots: &BackendRoots, module: &str) -> PathBuf {
    roots.state_dir.join(format!("{module}.txt"))
}

/// Tri-state backend state load. The distinction matters:
/// *missing* means "never configured" (defaults are the
/// honest answer), while *corrupt* means a state file exists
/// but cannot be trusted (hostile symlink/fifo, oversize,
/// non-UTF-8, or a parser refusal). Collapsing corrupt into
/// missing is how a damaged `family.txt` became "no profile,
/// unrestricted" and a damaged `policy.txt` became
/// "unconfigured, agent access allowed" — gates must match
/// on this type and fail closed on `Corrupt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateLoad {
    Missing,
    Present {
        canonical: String,
        /// Lines the module parser dropped. Non-zero means
        /// the file was only partially understood; safety
        /// consumers must treat that as corrupt, and sync
        /// refuses to overwrite it (see `sync_module`).
        skipped: usize,
    },
    Corrupt(String),
}

/// Covers applet and whole-surface state backends alike
/// (`has_state_backend`); registry sync stays applet-only
/// via its own `has_backend` gate.
pub fn load_state(roots: &BackendRoots, module: &str) -> StateLoad {
    if !has_state_backend(module) {
        return StateLoad::Corrupt(format!("{module} has no applet backend"));
    }
    match read_bounded_regular(&state_file(roots, module)) {
        Ok(None) => StateLoad::Missing,
        Ok(Some(text)) => match canonical_text(module, &text) {
            Ok((canonical, skipped)) => StateLoad::Present { canonical, skipped },
            Err(reason) => StateLoad::Corrupt(reason),
        },
        Err(reason) => StateLoad::Corrupt(reason),
    }
}

/// Canonical backend state text when present and parseable.
/// Lossy convenience for display/overlay paths only: corrupt
/// and missing both read as `None`. Anything making a
/// safety decision must use [`load_state`] instead.
pub fn load_state_text(roots: &BackendRoots, module: &str) -> Option<String> {
    match load_state(roots, module) {
        StateLoad::Present { canonical, .. } => Some(canonical),
        StateLoad::Missing | StateLoad::Corrupt(_) => None,
    }
}

/// Persist a whole module state text through the same guarded
/// path as `sync_module`: canonicalize through the module
/// parser (corrupt input refuses, never overwrites), atomic
/// 0600 write, then external-consumer sync. Shared surfaces
/// (family/policy) that edit structured state use this instead
/// of key-merge overrides, which cannot remove entries.
pub fn write_state_text(
    roots: &BackendRoots,
    module: &str,
    text: &str,
) -> Result<SyncReport, String> {
    if !has_state_backend(module) {
        return Err(format!("{module} has no applet backend"));
    }
    let (canonical, skipped) = canonical_text(module, text)?;
    // Partially-dropped input refuses before writing
    // (proof18), matching sync_module/clear_module_keys:
    // dropped lines can be security-relevant and must not
    // overwrite good state under a clean success report.
    if skipped > 0 {
        return Err(format!(
            "{module} state text has {skipped} dropped line(s); refusing to overwrite"
        ));
    }
    let mut report = SyncReport {
        state_file: state_file(roots, module),
        merged: 1,
        unmerged: 0,
        skipped_lines: skipped,
        ..Default::default()
    };
    write_atomic_0600(&report.state_file, &format!("{canonical}\n"))?;
    match module {
        "advanced" => sync_env(roots, &canonical, &mut report)?,
        "fonts" => sync_fonts(roots, &canonical, &mut report)?,
        "scheduler" => sync_scheduler(roots, &canonical, &mut report)?,
        "color" => report
            .notes
            .push("color assignments persist in backend state; colord is not driven".into()),
        _ => crate::settings_applet_consumers::sync_consumers(
            roots,
            module,
            &canonical,
            &mut report,
        )?,
    }
    Ok(report)
}

/// Scalar `key=value` pairs from the canonical backend state,
/// for the registry row overlay.
pub fn state_scalars(roots: &BackendRoots, module: &str) -> Vec<(String, String)> {
    let Some(text) = load_state_text(roots, module) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

/// Explicit reset: remove a module's backend state file
/// (guarded: plain regular file, no symlinked parent) so
/// the next sync starts from defaults. This is the only
/// sanctioned way past a corrupt state file — sync itself
/// refuses to overwrite one.
pub fn reset_module_state(roots: &BackendRoots, module: &str) -> Result<bool, String> {
    if !has_backend(module) {
        return Err(format!("{module} has no applet backend"));
    }
    remove_regular(&state_file(roots, module))
}

// ------------------------------------------------------------ sync

#[derive(Clone, Debug, Default)]
pub struct SyncReport {
    pub state_file: PathBuf,
    /// External-consumer files actually written/removed.
    pub external: Vec<PathBuf>,
    pub notes: Vec<String>,
    /// Overrides merged into the canonical backend state.
    pub merged: usize,
    /// Overrides the model parser would not accept; they stay
    /// stored-only in the settings file.
    pub unmerged: usize,
    /// Lines the module parser dropped from the merged text.
    pub skipped_lines: usize,
}

impl SyncReport {
    /// Honest one-line suffix for the apply status.
    pub fn suffix(&self) -> String {
        let mut s = format!("backend state applied to {}", self.state_file.display());
        for p in &self.external {
            s.push_str(&format!("; synced {}", p.display()));
        }
        if self.unmerged > 0 {
            s.push_str(&format!(
                "; {} override(s) not accepted by the model stay stored-only",
                self.unmerged
            ));
        }
        for n in &self.notes {
            s.push_str(&format!("; {n}"));
        }
        s
    }
}

/// Merge confirmed overrides (native key -> stored value) into
/// the module's backend state, validate through the module
/// parser, persist atomically, and sync external consumers.
///
/// Integrity rules:
/// * Corrupt existing state (unreadable, oversize, hostile
///   symlink/fifo, parser refusal, or any skipped line) is
///   never overwritten: sync fails and the file is preserved
///   byte-for-byte. Recovery is the explicit
///   [`reset_module_state`], then sync from defaults.
/// * Override keys are deduped (last wins, duplicates noted).
/// * Keys/values carrying control characters are refused as
///   unmerged — CR/tab/etc. could forge extra state lines.
///   The one documented allowance is tab inside a *value*
///   (env/config values legitimately contain tabs and their
///   parsers escape them); keys allow no controls at all.
/// * `merged` counts only overrides whose value survives
///   canonicalization (see `override_survives`), not merely
///   keys that happen to exist in the canonical text.
pub fn sync_module(
    roots: &BackendRoots,
    module: &str,
    overrides: &[(String, String)],
) -> Result<SyncReport, String> {
    if !has_backend(module) {
        return Err(format!("{module} has no applet backend"));
    }
    let base = match load_state(roots, module) {
        StateLoad::Missing => {
            default_text(module).ok_or_else(|| format!("{module} has no applet backend"))?
        }
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => canonical,
        StateLoad::Present { skipped, .. } => {
            return Err(format!(
                "{module} backend state is partially corrupt ({skipped} line(s) the parser                  drops); refusing to overwrite it — reset the module state explicitly to recover"
            ));
        }
        StateLoad::Corrupt(reason) => {
            return Err(format!(
                "{module} backend state is corrupt ({reason}); refusing to overwrite it —                  reset the module state explicitly to recover"
            ));
        }
    };
    // Dedupe override keys, last occurrence wins.
    let mut deduped: Vec<(String, String)> = Vec::new();
    let mut duplicates = 0usize;
    for (key, value) in overrides {
        if let Some(slot) = deduped.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value.clone();
            duplicates += 1;
        } else {
            deduped.push((key.clone(), value.clone()));
        }
    }
    let base_lines: Vec<String> = base.lines().map(str::to_string).collect();
    let mut lines = base_lines.clone();
    // (key, translated value) for overrides actually applied
    // to the merged text; refused ones never enter it.
    let mut applied: Vec<(String, String)> = Vec::new();
    for (key, value) in &deduped {
        if key.is_empty()
            || key.contains('=')
            || key.chars().any(|c| c.is_control())
            || value.chars().any(|c| c.is_control() && c != '\t')
        {
            continue;
        }
        let pos = lines
            .iter()
            .position(|l| l.split_once('=').map(|(k, _)| k.trim()) == Some(key.as_str()));
        let existing = pos.map(|i| lines[i].clone());
        let translated = translate_override(key, value, existing.as_deref());
        match pos {
            Some(i) => lines[i] = format!("{key}={translated}"),
            None => lines.push(format!("{key}={translated}")),
        }
        applied.push((key.clone(), translated));
    }
    let (canonical, skipped) = canonical_text(module, &lines.join("\n"))?;
    // Probes canonicalize per override; bound that work
    // for pathological override sets (exact-match counting
    // still applies beyond the cap).
    let allow_probes = applied.len() <= 256;
    let merged = applied
        .iter()
        .filter(|(key, translated)| {
            override_survives(
                module,
                &base_lines,
                &canonical,
                key,
                translated,
                allow_probes,
            )
        })
        .count();
    let mut report = SyncReport {
        state_file: state_file(roots, module),
        merged,
        unmerged: deduped.len() - merged,
        skipped_lines: skipped,
        ..Default::default()
    };
    if duplicates > 0 {
        report
            .notes
            .push(format!("{duplicates} duplicate override key(s) ignored"));
    }
    write_atomic_0600(&report.state_file, &format!("{canonical}\n"))?;
    dispatch_external(roots, module, &canonical, &mut report)?;
    Ok(report)
}

/// Sync the external consumers for one module's canonical
/// state. Shared by [`sync_module`] and the reset/clear
/// resync ([`clear_module_keys`]) so a cleared value reaches
/// the same files a written value did.
fn dispatch_external(
    roots: &BackendRoots,
    module: &str,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    match module {
        "advanced" => sync_env(roots, canonical, report),
        "fonts" => sync_fonts(roots, canonical, report),
        "scheduler" => sync_scheduler(roots, canonical, report),
        "color" => {
            report
                .notes
                .push("color assignments persist in backend state; colord is not driven".into());
            Ok(())
        }
        _ => crate::settings_applet_consumers::sync_consumers(roots, module, canonical, report),
    }
}

/// Reset/clear resync: revert `keys` (native model keys whose
/// stored overrides were just cleared) to their model-default
/// lines in the backend state, persist, and re-sync external
/// consumers — so rows and consumer files stop serving the
/// cleared value instead of the stale merged one. Keys with
/// no default line (per-item lines such as env vars or
/// scheduler tasks) are dropped. All other backend state —
/// including model data that never came from an override —
/// is preserved.
///
/// Integrity matches [`sync_module`]: corrupt or partially
/// corrupt existing state is refused, never overwritten;
/// recovery is the explicit [`reset_module_state`]. A missing
/// state file resyncs from defaults (external consumers may
/// still hold stale files from an earlier state).
pub fn clear_module_keys(
    roots: &BackendRoots,
    module: &str,
    keys: &[String],
) -> Result<SyncReport, String> {
    if !has_backend(module) {
        return Err(format!("{module} has no applet backend"));
    }
    let default = default_text(module).ok_or_else(|| format!("{module} has no applet backend"))?;
    let base = match load_state(roots, module) {
        StateLoad::Missing => default.clone(),
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => canonical,
        StateLoad::Present { skipped, .. } => {
            return Err(format!(
                "{module} backend state is partially corrupt ({skipped} line(s) the parser \
                 drops); refusing to overwrite it — reset the module state explicitly to recover"
            ));
        }
        StateLoad::Corrupt(reason) => {
            return Err(format!(
                "{module} backend state is corrupt ({reason}); refusing to overwrite it — \
                 reset the module state explicitly to recover"
            ));
        }
    };
    let default_lines: Vec<&str> = default.lines().collect();
    let mut reverted = 0usize;
    let mut lines: Vec<String> = Vec::new();
    for line in base.lines() {
        let key = line.split_once('=').map(|(k, _)| k.trim());
        match key {
            Some(k) if keys.iter().any(|c| c == k) => {
                reverted += 1;
                if let Some(d) = default_lines
                    .iter()
                    .find(|l| l.split_once('=').map(|(dk, _)| dk.trim()) == Some(k))
                {
                    lines.push((*d).to_string());
                }
            }
            _ => lines.push(line.to_string()),
        }
    }
    let (canonical, skipped) = canonical_text(module, &lines.join("\n"))?;
    if skipped > 0 {
        return Err(format!(
            "{module} resync after clear dropped {skipped} line(s); state left unchanged"
        ));
    }
    let mut report = SyncReport {
        state_file: state_file(roots, module),
        ..Default::default()
    };
    write_atomic_0600(&report.state_file, &format!("{canonical}\n"))?;
    dispatch_external(roots, module, &canonical, &mut report)?;
    report.notes.push(format!(
        "resynced after clear: {reverted} backend line(s) reverted to defaults"
    ));
    Ok(report)
}

/// Applet modules whose round-2 host executor is wired to
/// confirmed writes and clear/reset resync. The other applet
/// modules have no host executor (state/consumer files only,
/// reported as such). The round-2 executors for the nine
/// non-applet pages are dispatched by
/// [`non_applet_host_outcome`] below, which reconstructs each
/// page model from its persisted overrides (plus core-owned
/// values where the core page owns the same preference).
pub const APPLET_HOST_EXECUTOR_MODULES: &[&str] = &["advanced", "explorer_options", "speech"];

/// Run a module's round-2 host executor against its current
/// clean backend state. `None` for modules without one.
/// Corrupt/partially corrupt state yields a refused outcome
/// naming the reason — the executor never runs on state the
/// parser only partly understood, and missing state means
/// model defaults (the honest post-reset value).
pub fn applet_host_outcome(
    roots: &BackendRoots,
    module: &str,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Option<crate::settings_backends::HostOutcome> {
    if !APPLET_HOST_EXECUTOR_MODULES.contains(&module) {
        return None;
    }
    let canonical = match load_state(roots, module) {
        StateLoad::Missing => match default_text(module) {
            Some(d) => d,
            None => return None,
        },
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => canonical,
        StateLoad::Present { skipped, .. } => {
            let mut a = crate::settings_backends::HostApply::new();
            a.leg_refused(
                "host executor",
                &format!(
                    "{module} backend state is partially corrupt ({skipped} dropped line(s)); \
                     not applying it to the host"
                ),
            );
            return Some(a.finish("Applet host"));
        }
        StateLoad::Corrupt(reason) => {
            let mut a = crate::settings_backends::HostApply::new();
            a.leg_refused(
                "host executor",
                &format!(
                    "{module} backend state is corrupt ({reason}); not applying it to the host"
                ),
            );
            return Some(a.finish("Applet host"));
        }
    };
    Some(match module {
        "advanced" => settings_env::apply_env_host_with(
            runner,
            os,
            &settings_env::EnvSettings::from_text(&canonical),
        ),
        "explorer_options" => {
            let (settings, _) = settings_explorer_options::ExplorerSettings::from_text(&canonical)
                .unwrap_or_default();
            settings_explorer_options::apply_explorer_options_host_with(
                runner,
                os,
                &settings.options,
            )
        }
        "speech" => {
            let (settings, _) =
                settings_speech::SpeechSettings::from_text(&canonical).unwrap_or_default();
            settings_speech::apply_speech_host_with(runner, os, &settings)
        }
        _ => return None,
    })
}

// ------------------------------------------------------------ non-applet round-2 host executors
//
// The nine non-applet pages below each already have a round-2
// host executor in their model module (`apply_*_host_with`:
// gsettings/reg/defaults/xrandr/bluetoothctl/wpctl/powercfg
// legs, refused legs named where no stock writer exists).
// What was owed is the reconstruction half: these pages have
// no applet backend state file, so the model is rebuilt from
// the persisted `ext.<module>.<native>` overrides in the
// shared config, exactly like the round-1 host surfaces in
// `settings_registry::host_apply_outcome` (input,
// accessibility, ...). This dispatch is the non-applet twin
// of [`applet_host_outcome`]; the registry call sites
// (confirmed write, clear/reset, apply button, batch engine)
// treat both the same.
//
// Reconstruction rules, per page:
// * Text-form pages (display, notifications): overrides are
//   overlaid onto the model's serialized defaults and parsed
//   through the model's own strict parser; a parser refusal
//   is a corrupt-state refusal, never defaults.
// * Pages with a native `rows()` + `apply()` (gaming, power,
//   system_update): stored overrides are replayed through
//   `apply` (toggle flip only when the stored value differs,
//   choice by option index/cycle delta, percent stepper in
//   5% steps), so every writable row is validated, not just
//   the fields the executor reads.
// * Pages without a row `apply()` (accounts, devices,
//   personalization, sound): executor-consumed fields are
//   mapped explicitly from their native row ids.
// * Core-owned preferences: where the ext row *is* the core
//   row (dispatched writes land in core keys, e.g.
//   `bluetooth.enabled`, `sound.system_sounds`,
//   `update.channel`), the core value wins. Where the core
//   page owns the same preference under a different row id
//   (e.g. core `accounts.require_password_on_wake` vs ext
//   `accounts.signin.require_on_wake`), an explicit ext
//   override wins and the core value only fills the gap when
//   no ext override exists — applying a page must not
//   silently revert a preference the user set on that page,
//   nor assert a model default over a core value they set.
// * Fail closed: a known writable row whose stored value
//   does not parse (toggle not on/off, choice not an option,
//   stepper not a percent, locked row turned on, non-string
//   or control-carrying override leaf, override set over
//   the bound) refuses the whole page outcome and runs no
//   host commands. Unknown override keys (info/button rows,
//   `host.*` apply buttons, dynamic device rows, keys from a
//   newer build) are ignored, matching the row overlay.
// * Honest limits: fields with no writable row and no core
//   key keep their model defaults, and the executor asserts
//   those defaults as part of applying the whole page (the
//   same semantics as the round-1 host surfaces; the
//   confirmation dialog says the whole page applies).
//   Concretely: display monitor topology/orientation is not
//   persisted in overrides (default model has no monitors),
//   so orientation/arrangement legs are absent and
//   fractional scaling asserts the model default; accounts
//   email/family, notifications per-app entries beyond
//   stored `app.*` overrides, power wake timers/app
//   policies, sound per-app volumes and system-update
//   remote allowed-users are likewise not reconstructable
//   from overrides and stay at their empty/default model
//   values, so their executor legs are absent or refused
//   by name rather than faked.

/// Non-applet pages whose round-2 host executor is wired
/// through [`non_applet_host_outcome`].
pub const NON_APPLET_HOST_EXECUTOR_MODULES: &[&str] = &[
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

pub fn has_non_applet_host_executor(module: &str) -> bool {
    NON_APPLET_HOST_EXECUTOR_MODULES.contains(&module)
}

/// Run a non-applet page's round-2 host executor against the
/// model reconstructed from the persisted config. `None` for
/// modules without one (applet modules use
/// [`applet_host_outcome`]). Corrupt overrides yield a
/// refused outcome naming the key; no host command runs.
pub fn non_applet_host_outcome(
    module: &str,
    cfg: &foundation::Config,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Option<crate::settings_backends::HostOutcome> {
    if !has_non_applet_host_executor(module) {
        return None;
    }
    let overrides = match StoredOverrides::collect(cfg, module) {
        Ok(o) => o,
        Err(reason) => return Some(refused_outcome(module, &reason)),
    };
    let built = match module {
        "accounts" => build_accounts(cfg, &overrides)
            .map(|s| settings_accounts::apply_accounts_host_with(runner, os, &s)),
        "devices" => build_devices(cfg, &overrides)
            .map(|s| settings_devices::apply_devices_host_with(runner, os, &s)),
        "display" => build_display(cfg, &overrides)
            .map(|s| settings_display::apply_display_extras_host_with(runner, os, &s)),
        "gaming" => build_gaming(cfg, &overrides)
            .map(|s| settings_gaming::apply_gaming_host_with(runner, os, &s)),
        "notifications" => build_notifications(&overrides)
            .map(|s| settings_notifications::apply_notifications_host_with(runner, os, &s)),
        "personalization" => build_personalization(cfg, &overrides).map(|s| {
            settings_personalization::apply_personalization_extras_host_with(runner, os, &s)
        }),
        "power" => build_power(cfg, &overrides)
            .map(|s| settings_power::apply_power_host_with(runner, os, &s)),
        "sound" => build_sound(cfg, &overrides)
            .map(|s| settings_sound::apply_sound_host_with(runner, os, &s)),
        "system_update" => build_system_update(cfg, &overrides)
            .map(|s| settings_system_update::apply_system_update_host_with(runner, os, &s)),
        _ => return None,
    };
    Some(match built {
        Ok(outcome) => outcome,
        Err(reason) => refused_outcome(module, &reason),
    })
}

fn refused_outcome(module: &str, reason: &str) -> crate::settings_backends::HostOutcome {
    let mut a = crate::settings_backends::HostApply::new();
    a.leg_refused("host executor", reason);
    a.finish(&format!("{module} host"))
}

fn corrupt(module: &str, key: &str, value: &str, what: &str) -> String {
    format!(
        "{module} override {key}={value:?} is not {what}; \
         refusing to apply the page to the host"
    )
}

/// Persisted `ext.<module>.*` overrides as (native id, stored
/// value), bounded and shape-checked. Overrides are stored
/// as strings by the registry write path; anything else in
/// the tree is hand-edited corruption and fails closed.
struct StoredOverrides(Vec<(String, String)>);

impl StoredOverrides {
    fn collect(cfg: &foundation::Config, module: &str) -> Result<Self, String> {
        const MAX_OVERRIDES: usize = 512;
        const MAX_VALUE_BYTES: usize = 1024;
        fn walk(
            module: &str,
            table: &std::collections::BTreeMap<String, foundation::ConfigValue>,
            prefix: &str,
            depth: usize,
            out: &mut Vec<(String, String)>,
        ) -> Result<(), String> {
            if depth > 8 {
                return Err(format!(
                    "{module} overrides nest too deeply at {prefix}; refusing"
                ));
            }
            for (k, v) in table {
                if k.is_empty() || k.len() > 128 || k.chars().any(|c| c.is_control()) {
                    return Err(format!(
                        "{module} override key {prefix}{k:?} is malformed; refusing"
                    ));
                }
                let native = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match v {
                    foundation::ConfigValue::String(s) => {
                        if out.len() >= MAX_OVERRIDES {
                            return Err(format!(
                                "{module} has over {MAX_OVERRIDES} overrides; refusing"
                            ));
                        }
                        if s.len() > MAX_VALUE_BYTES || s.chars().any(|c| c.is_control()) {
                            return Err(corrupt(
                                module,
                                &native,
                                s,
                                "a bounded control-free stored value",
                            ));
                        }
                        out.push((native, s.clone()));
                    }
                    foundation::ConfigValue::Table(t) => {
                        walk(module, t, &native, depth + 1, out)?;
                    }
                    _ => {
                        return Err(format!(
                            "{module} override {native} is not a stored string; \
                             refusing to apply the page to the host"
                        ));
                    }
                }
            }
            Ok(())
        }
        let mut out = Vec::new();
        if let Some(table) = cfg
            .get(&format!("ext.{module}"))
            .and_then(foundation::ConfigValue::as_table)
        {
            walk(module, table, "", 0, &mut out)?;
        } else if cfg.get(&format!("ext.{module}")).is_some() {
            return Err(format!(
                "{module} overrides are not a table; refusing to apply the page to the host"
            ));
        }
        Ok(Self(out))
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn bool(&self, module: &str, key: &str) -> Result<Option<bool>, String> {
        match self.get(key) {
            None => Ok(None),
            Some("on" | "true") => Ok(Some(true)),
            Some("off" | "false") => Ok(Some(false)),
            Some(v) => Err(corrupt(module, key, v, "an on/off toggle value")),
        }
    }

    fn set_bool(&self, module: &str, key: &str, slot: &mut bool) -> Result<(), String> {
        if let Some(v) = self.bool(module, key)? {
            *slot = v;
        }
        Ok(())
    }

    /// Percent-stepper stored value (`"NN%"`, 0..=100).
    fn pct(&self, module: &str, key: &str) -> Result<Option<u8>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v
                .strip_suffix('%')
                .and_then(|n| n.parse::<i64>().ok())
                .filter(|n| (0..=100).contains(n))
                .map(|n| Some(n as u8))
                .ok_or_else(|| corrupt(module, key, v, "a percent stepper value")),
        }
    }
}

/// Core-owned boolean, when the core key is actually present
/// (a present-but-wrong-typed core value reads as absent,
/// matching `settings::Settings::from_config`).
fn core_bool(cfg: &foundation::Config, key: &str) -> Option<bool> {
    cfg.get_bool(key)
}

// ------------------------------------------------------------ replay (rows + apply pages)

enum ReplayKind {
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    Stepper {
        label: String,
    },
    Other,
}

enum ReplayAction {
    Toggle,
    Choice { from: usize, to: usize },
    Step(i32),
}

/// Replay stored overrides through a page's native `apply`,
/// in row order, validating every writable row's stored
/// value. Info/button/link rows and unknown keys are
/// ignored (button presses store `"requested"`); a locked
/// toggle stored on, or any unparseable writable value, is
/// corrupt and refuses the page.
fn replay_overrides(
    module: &str,
    rows: Vec<(String, ReplayKind)>,
    overrides: &StoredOverrides,
    mut apply: impl FnMut(&str, ReplayAction),
) -> Result<(), String> {
    let mut seen: Vec<String> = Vec::new();
    for (id, kind) in rows {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id.clone());
        let Some(value) = overrides.get(&id) else {
            continue;
        };
        match kind {
            ReplayKind::Toggle { on, locked } => {
                let want = match value {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    v => return Err(corrupt(module, &id, v, "an on/off toggle value")),
                };
                if locked && want != on {
                    return Err(corrupt(
                        module,
                        &id,
                        value,
                        "a value the locked row can hold",
                    ));
                }
                if want != on {
                    apply(&id, ReplayAction::Toggle);
                }
            }
            ReplayKind::Choice { options, selected } => {
                let Some(to) = options.iter().position(|o| o == value) else {
                    return Err(corrupt(module, &id, value, "one of the row's options"));
                };
                if to != selected {
                    apply(&id, ReplayAction::Choice { from: selected, to });
                }
            }
            ReplayKind::Stepper { label } => {
                let parse_pct = |s: &str| {
                    s.strip_suffix('%')
                        .and_then(|n| n.trim().parse::<i64>().ok())
                        .filter(|n| (0..=100).contains(n))
                };
                let (Some(cur), Some(want)) = (parse_pct(&label), parse_pct(value)) else {
                    return Err(corrupt(
                        module,
                        &id,
                        value,
                        "a percent stepper value for a percent row",
                    ));
                };
                if want != cur {
                    // Registry steppers move in 5% steps from
                    // the row label; a stored value off that
                    // grid was not written by the registry.
                    if (want - cur) % 5 != 0 {
                        return Err(corrupt(
                            module,
                            &id,
                            value,
                            "a 5%-step value from the row default",
                        ));
                    }
                    apply(&id, ReplayAction::Step(((want - cur) / 5) as i32));
                }
            }
            ReplayKind::Other => {}
        }
    }
    Ok(())
}

/// Overlay overrides onto a text-form model's serialized
/// defaults. Only keys present in the default text are
/// overlaid (plus `extra_prefixes` dynamic records such as
/// display `monitor.*` / notifications `app.*`, appended so
/// the model's strict parser validates them); toggle
/// on/off spellings translate to the text form's
/// true/false. Unknown keys are ignored.
fn text_overlay_known(
    default_text: &str,
    overrides: &StoredOverrides,
    extra_prefixes: &[&str],
) -> String {
    let mut lines: Vec<String> = default_text.lines().map(str::to_string).collect();
    for (key, value) in &overrides.0 {
        let pos = lines
            .iter()
            .position(|l| l.split_once('=').map(|(k, _)| k.trim()) == Some(key.as_str()));
        match pos {
            Some(i) => {
                let existing = lines[i].clone();
                let translated = translate_override(key, value, Some(&existing));
                lines[i] = format!("{key}={translated}");
            }
            None if extra_prefixes.iter().any(|p| key.starts_with(p)) => {
                lines.push(format!("{key}={value}"));
            }
            None => {}
        }
    }
    lines.join("\n")
}

// ------------------------------------------------------------ per-page builders

fn build_accounts(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_accounts::AccountsSettings, String> {
    let m = "accounts";
    let mut s = settings_accounts::AccountsSettings::default();
    o.set_bool(
        m,
        "accounts.signin.require_on_wake",
        &mut s.sign_in.require_signin_on_wake,
    )?;
    o.set_bool(m, "accounts.signin.auto_login", &mut s.sign_in.auto_login)?;
    o.set_bool(m, "accounts.sync.theme", &mut s.sync.sync_theme)?;
    o.set_bool(m, "accounts.sync.wallpaper", &mut s.sync.sync_wallpaper)?;
    // Locked rows: sync has no service and Crabby holds no
    // credentials, so a stored "on" is corruption, not a
    // preference the executor should report as a refused leg
    // the user supposedly chose.
    for key in ["accounts.sync.enabled", "accounts.sync.passwords"] {
        if o.bool(m, key)? == Some(true) {
            return Err(corrupt(m, key, "on", "a value the locked row can hold"));
        }
    }
    // Validate (but do not reconstruct) the agent toggles:
    // the executor does not consume them, and agent access
    // is gated by its own page/policy, not this outcome.
    o.bool(m, "accounts.agent.enabled")?;
    o.bool(m, "accounts.agent.audit")?;
    if o.get("accounts.signin.require_on_wake").is_none() {
        if let Some(v) = core_bool(cfg, "accounts.require_password_on_wake") {
            s.sign_in.require_signin_on_wake = v;
        }
    }
    if o.get("accounts.signin.auto_login").is_none() {
        if let Some(v) = core_bool(cfg, "accounts.auto_login") {
            s.sign_in.auto_login = v;
        }
    }
    Ok(s)
}

fn build_devices(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_devices::DevicesConfig, String> {
    let m = "devices";
    let mut s = settings_devices::DevicesConfig::default();
    o.set_bool(m, "bluetooth.enabled", &mut s.bluetooth_enabled)?;
    o.set_bool(m, "bluetooth.discoverable", &mut s.bluetooth_discoverable)?;
    o.set_bool(m, "autoplay.enabled", &mut s.autoplay_enabled)?;
    o.set_bool(
        m,
        "cameras.privacy_indicator",
        &mut s.camera_privacy_indicator,
    )?;
    o.set_bool(
        m,
        "printers.let_system_manage",
        &mut s.let_system_manage_printer,
    )?;
    o.set_bool(m, "usb.notifications", &mut s.show_usb_notifications)?;
    o.set_bool(m, "pens.pressure", &mut s.pen_pressure_enabled)?;
    o.set_bool(m, "pens.left_handed", &mut s.pen_left_handed)?;
    for media in settings_devices::AutoplayMedia::ALL {
        let key = format!("autoplay.{}", media.id());
        if let Some(v) = o.get(&key) {
            let action = settings_devices::AutoplayAction::ALL
                .iter()
                .copied()
                .find(|a| a.label() == v)
                .ok_or_else(|| corrupt(m, &key, v, "one of the row's options"))?;
            s.set_autoplay(media, action);
        }
    }
    // Default-printer choice options are detected device
    // names, not CUPS queue ids; without a live snapshot the
    // stored name is the best identifier available and the
    // executor validates it as a host token (a name that is
    // not a queue fails/refuses by name, never silently).
    match o.get("defaults.printer") {
        Some("First available") | None => {
            if let Some(id) = cfg
                .get_string("printers.default")
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                s.default_printer_id = Some(id.to_string());
            }
        }
        Some(name) => s.default_printer_id = Some(name.to_string()),
    }
    // bluetooth.enabled/discoverable rows are dispatched to
    // the core Bluetooth backend: core values win.
    if let Some(v) = core_bool(cfg, "bluetooth.enabled") {
        s.bluetooth_enabled = v;
    }
    if let Some(v) = core_bool(cfg, "bluetooth.discoverable") {
        s.bluetooth_discoverable = v;
    }
    Ok(s)
}

fn build_display(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_display::DisplaySettings, String> {
    let text = text_overlay_known(
        &settings_display::DisplaySettings::default().to_config_string(),
        o,
        &["monitor."],
    );
    let mut s = settings_display::DisplaySettings::from_config_str(&text)
        .map_err(|e| format!("display overrides are corrupt ({e}); refusing"))?;
    if o.get("sleep_after_minutes").is_none() {
        if let Some(min) = cfg.get_int("power.screen_off_min") {
            if (0..=1440).contains(&min) {
                s.sleep_after_minutes = min as u16;
            }
        }
    }
    if o.get("lock_on_sleep").is_none() {
        if let Some(v) = core_bool(cfg, "accounts.require_password_on_wake") {
            s.lock_on_sleep = v;
        }
    }
    // night_light.enabled is dispatched to the core row.
    if let Some(v) = core_bool(cfg, "display.night_light") {
        s.night_light.enabled = v;
    }
    Ok(s)
}

fn build_gaming(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_gaming::GamingSettings, String> {
    let mut s = settings_gaming::GamingSettings::default();
    let rows = settings_gaming::Section::ALL
        .iter()
        .flat_map(|sec| settings_gaming::rows(*sec, &s))
        .map(|r| {
            let kind = match r.kind {
                settings_gaming::RowKind::Toggle { on } => ReplayKind::Toggle { on, locked: false },
                settings_gaming::RowKind::Choice { options, selected } => {
                    ReplayKind::Choice { options, selected }
                }
                settings_gaming::RowKind::Stepper { label, .. } => ReplayKind::Stepper { label },
                settings_gaming::RowKind::Info(_) => ReplayKind::Other,
            };
            (r.id.to_string(), kind)
        })
        .collect();
    replay_overrides("gaming", rows, o, |id, action| {
        let native = match action {
            ReplayAction::Toggle => settings_gaming::Action::Toggle,
            ReplayAction::Choice { to, .. } => settings_gaming::Action::Choice(to),
            ReplayAction::Step(d) => settings_gaming::Action::Step(d),
        };
        settings_gaming::apply(&mut s, id, native);
    })?;
    if o.get("gaming.game_mode.enabled").is_none() {
        if let Some(v) = core_bool(cfg, "gaming.game_mode") {
            s.game_mode.enabled = v;
        }
    }
    if o.get("gaming.captures.enabled").is_none() {
        if let Some(v) = core_bool(cfg, "gaming.capture") {
            s.captures.enabled = v;
        }
    }
    if o.get("gaming.overlay.enabled").is_none() {
        if let Some(v) = core_bool(cfg, "gaming.fps_overlay") {
            s.overlay.enabled = v;
        }
    }
    Ok(s)
}

fn build_notifications(
    o: &StoredOverrides,
) -> Result<settings_notifications::NotificationsSettings, String> {
    let text = text_overlay_known(
        &settings_notifications::NotificationsSettings::default().to_config_text(),
        o,
        &["app.", "focus.", "schedule."],
    );
    settings_notifications::NotificationsSettings::from_config_text(&text).map_err(|errors| {
        let detail = errors
            .iter()
            .take(4)
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        format!("notifications overrides are corrupt ({detail}); refusing")
    })
}

fn build_personalization(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_personalization::PersonalizationSettings, String> {
    let m = "personalization";
    let mut s = settings_personalization::PersonalizationSettings::default();
    o.set_bool(
        m,
        "personalization.effects.transparency",
        &mut s.effects.transparency,
    )?;
    o.set_bool(
        m,
        "personalization.effects.animations",
        &mut s.effects.animations,
    )?;
    o.set_bool(
        m,
        "personalization.effects.reduce_motion",
        &mut s.effects.reduce_motion,
    )?;
    o.set_bool(
        m,
        "personalization.taskbar.auto_hide",
        &mut s.taskbar.auto_hide,
    )?;
    o.set_bool(
        m,
        "personalization.lock_screen.show_notifications",
        &mut s.lock_screen.show_notifications,
    )?;
    if let Some(v) = o.get("personalization.taskbar.alignment") {
        s.taskbar.alignment = settings_personalization::TaskbarAlignment::parse(v)
            .ok_or_else(|| corrupt(m, "personalization.taskbar.alignment", v, "Left or Center"))?;
    }
    if let Some(v) = o.get("personalization.taskbar.position") {
        s.taskbar.position =
            settings_personalization::TaskbarPosition::parse(v).ok_or_else(|| {
                corrupt(
                    m,
                    "personalization.taskbar.position",
                    v,
                    "one of the row's options",
                )
            })?;
    }
    if let Some(v) = o.get("personalization.color_filter.kind") {
        s.color_filter.kind =
            settings_personalization::ColorFilterKind::parse(v).ok_or_else(|| {
                corrupt(
                    m,
                    "personalization.color_filter.kind",
                    v,
                    "one of the row's options",
                )
            })?;
    }
    // effects.reduce_motion is dispatched to the core
    // accessibility row; taskbar clock is core-owned.
    if let Some(v) = core_bool(cfg, "accessibility.reduce_motion") {
        s.effects.reduce_motion = v;
    }
    if let Some(v) = core_bool(cfg, "personalization.taskbar_clock") {
        s.taskbar.show_clock = v;
    }
    Ok(s)
}

fn build_power(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_power::PowerSettings, String> {
    let mut s = settings_power::PowerSettings::default();
    let snap = settings_power::PowerSnapshot::unavailable("host-executor reconstruction");
    let rows = settings_power::Section::ALL
        .iter()
        .flat_map(|sec| settings_power::rows(*sec, &s, &snap))
        .map(|r| {
            let kind = match r.kind {
                settings_power::RowKind::Toggle { on } => ReplayKind::Toggle { on, locked: false },
                settings_power::RowKind::Choice { options, selected } => {
                    ReplayKind::Choice { options, selected }
                }
                settings_power::RowKind::Stepper { label, .. } => ReplayKind::Stepper { label },
                settings_power::RowKind::Info(_) | settings_power::RowKind::SessionAction(_) => {
                    ReplayKind::Other
                }
            };
            (r.id.to_string(), kind)
        })
        .collect();
    replay_overrides("power", rows, o, |id, action| {
        let native = match action {
            ReplayAction::Toggle => settings_power::RowAction::Toggle,
            ReplayAction::Choice { from, to } => settings_power::RowAction::Cycle {
                dir: to as i32 - from as i32,
            },
            ReplayAction::Step(d) => settings_power::RowAction::Step { dir: d },
        };
        settings_power::apply(&mut s, id, native);
    })?;
    // Critical percents step by 1 in the model but by 5% in
    // the registry stepper, so replay alone lands short of
    // the stored percent the executor writes to GNOME; set
    // the stored value directly (already range-checked).
    if let Some(v) = o.pct("power", "power.critical.low")? {
        s.critical.low_pct = v;
    }
    if let Some(v) = o.pct("power", "power.critical.critical")? {
        s.critical.critical_pct = v;
    }
    // Core timeouts are session-wide single values; they
    // fill both sources (0 = never). Timeout rows on this
    // page are info-only, so there is no ext value to win.
    if let Some(min) = cfg.get_int("power.screen_off_min") {
        if (0..=1440).contains(&min) {
            let v = (min > 0).then_some(min as u32);
            s.timeouts.on_ac.screen_off_min = v;
            s.timeouts.on_battery.screen_off_min = v;
        }
    }
    if let Some(min) = cfg.get_int("power.sleep_min") {
        if (0..=1440).contains(&min) {
            let v = (min > 0).then_some(min as u32);
            s.timeouts.on_ac.sleep_min = v;
            s.timeouts.on_battery.sleep_min = v;
        }
    }
    if o.get("power.buttons.lid_ac").is_none() && o.get("power.buttons.lid_battery").is_none() {
        if let Some(action) = cfg
            .get_string("power.lid_action")
            .and_then(settings_power::ButtonAction::from_name)
        {
            s.buttons.lid_close_ac = action;
            s.buttons.lid_close_battery = action;
        }
    }
    if o.get("power.timeouts.require_sign_in_on_wake").is_none() {
        if let Some(v) = core_bool(cfg, "accounts.require_password_on_wake") {
            s.timeouts.require_sign_in_on_wake = v;
        }
    }
    Ok(s)
}

fn build_sound(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_sound::SoundSettings, String> {
    let m = "sound";
    let mut s = settings_sound::SoundSettings::default();
    o.set_bool(m, "sound.system_sounds", &mut s.system_sounds.enabled)?;
    o.set_bool(m, "sound.visual_alerts", &mut s.system_sounds.visual_alerts)?;
    o.set_bool(m, "sound.mono_audio", &mut s.system_sounds.mono_audio)?;
    o.set_bool(
        m,
        "sound.mic_enabled",
        &mut s.mic_privacy.microphone_enabled,
    )?;
    if let Some(v) = o.get("sound.mic_access_mode") {
        s.mic_privacy.access_mode = settings_sound::MicAccessMode::ALL
            .iter()
            .copied()
            .find(|mode| mode.label() == v)
            .ok_or_else(|| corrupt(m, "sound.mic_access_mode", v, "one of the row's options"))?;
    }
    if let Some(v) = o.pct(m, "sound.system_sounds_volume")? {
        s.system_sounds.volume = settings_sound::Volume::new(u16::from(v));
    }
    // sound.system_sounds is dispatched to the core row.
    if let Some(v) = core_bool(cfg, "sound.system_sounds") {
        s.system_sounds.enabled = v;
    }
    if o.get("sound.mic_enabled").is_none() {
        if let Some(v) = core_bool(cfg, "privacy.microphone") {
            s.mic_privacy.microphone_enabled = v;
        }
    }
    Ok(s)
}

fn build_system_update(
    cfg: &foundation::Config,
    o: &StoredOverrides,
) -> Result<settings_system_update::SystemUpdateSettings, String> {
    let m = "system_update";
    let mut s = settings_system_update::SystemUpdateSettings::default();
    let specs = settings_system_update::DeviceSpecs::default();
    let rows = settings_system_update::Section::ALL
        .iter()
        .flat_map(|sec| settings_system_update::rows(*sec, &s, &specs))
        .map(|r| {
            let kind = match r.kind {
                settings_system_update::RowKind::Toggle { on, locked } => {
                    ReplayKind::Toggle { on, locked }
                }
                settings_system_update::RowKind::Choice { options, selected } => {
                    ReplayKind::Choice { options, selected }
                }
                settings_system_update::RowKind::Info(_)
                | settings_system_update::RowKind::Action { .. }
                | settings_system_update::RowKind::Link { .. } => ReplayKind::Other,
            };
            (r.id.to_string(), kind)
        })
        .collect();
    replay_overrides(m, rows, o, |id, action| {
        // Choice rows advance one option per apply; cycle
        // the delta. Guards inside apply (remote needs
        // allowed users, download needs check) can block a
        // stored state — executor fields are set explicitly
        // below so a stored preference is never silently
        // dropped from the outcome.
        let cycles = match action {
            ReplayAction::Toggle => {
                settings_system_update::apply(
                    &mut s,
                    id,
                    settings_system_update::Action::Toggle,
                    0,
                );
                0
            }
            ReplayAction::Choice { from, to } => {
                let n = to as i32 - from as i32;
                if n < 0 {
                    // Wrap forward; option count is unknown
                    // here, so cycle until the row would
                    // show the target is not decidable —
                    // explicit field sets below cover the
                    // executor-consumed choices.
                    0
                } else {
                    n
                }
            }
            ReplayAction::Step(_) => 0,
        };
        for _ in 0..cycles {
            settings_system_update::apply(
                &mut s,
                id,
                settings_system_update::Action::CycleChoice,
                0,
            );
        }
    })?;
    o.set_bool(m, "update.auto_check", &mut s.update.auto_check)?;
    o.set_bool(m, "update.auto_download", &mut s.update.auto_download)?;
    o.set_bool(m, "update.allow_on_metered", &mut s.update.allow_on_metered)?;
    o.set_bool(m, "remote.enabled", &mut s.remote.enabled)?;
    o.set_bool(
        m,
        "clipboard.history_enabled",
        &mut s.clipboard.history_enabled,
    )?;
    if let Some(v) = o.get("update.channel") {
        s.update.channel = settings_system_update::UpdateChannel::ALL
            .iter()
            .copied()
            .find(|c| c.label() == v)
            .ok_or_else(|| corrupt(m, "update.channel", v, "one of the row's options"))?;
    }
    if let Some(v) = o.get("update.restart_policy") {
        s.update.restart_policy = settings_system_update::RestartPolicy::ALL
            .iter()
            .copied()
            .find(|p| p.label() == v)
            .ok_or_else(|| corrupt(m, "update.restart_policy", v, "one of the row's options"))?;
    }
    if let Some(v) = o.get("clipboard.sync") {
        s.clipboard.sync = settings_system_update::ClipboardSync::ALL
            .iter()
            .copied()
            .find(|c| c.label() == v)
            .ok_or_else(|| corrupt(m, "clipboard.sync", v, "one of the row's options"))?;
    }
    // update.channel is dispatched to the core row (core
    // spelling is the channel key); update.auto fills the
    // auto-check gap.
    if let Some(channel) = cfg
        .get_string("update.channel")
        .and_then(settings_system_update::UpdateChannel::from_key)
    {
        s.update.channel = channel;
    }
    if o.get("update.auto_check").is_none() {
        if let Some(v) = core_bool(cfg, "update.auto") {
            s.update.auto_check = v;
            if !v {
                s.update.auto_download = false;
            }
        }
    }
    Ok(s)
}

/// Translate a stored override value into model-text form:
/// toggle on/off -> true/false when the existing line is
/// boolean, and a percent-stepper value ("50%") -> the bare
/// number ("50") when the existing line is numeric or the
/// key is a `_pct` key. Anything else passes through and
/// the parser decides.
fn translate_override(key: &str, value: &str, existing_line: Option<&str>) -> String {
    let existing_value = existing_line.and_then(|l| l.split_once('=').map(|(_, v)| v));
    match (existing_value, value) {
        (Some("true" | "false"), "on") => return "true".to_string(),
        (Some("true" | "false"), "off") => return "false".to_string(),
        _ => {}
    }
    if let Some(bare) = value.strip_suffix('%') {
        let numeric_existing = existing_value.is_some_and(|v| v.trim().parse::<f64>().is_ok());
        if (numeric_existing || key.ends_with("_pct")) && bare.trim().parse::<f64>().is_ok() {
            return bare.trim().to_string();
        }
    }
    value.to_string()
}

fn canonical_value<'a>(canonical: &'a str, key: &str) -> Option<&'a str> {
    canonical
        .lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v)
}

/// Whether one applied override's value survived
/// canonicalization into `canonical`:
///
/// * exact key=value present in the canonical text, or
/// * a single-override probe (base + just this override)
///   canonicalizes with zero skipped lines, contains the
///   key, and yields the same canonical value as the full
///   merge — covering parser normalization/escaping/clamping
///   of an accepted value.
///
/// A garbage value the parser drops fails both: it is absent
/// or reverted in the full merge, and its probe either
/// skips the line or disagrees with the merged value. (The
/// old key-presence count claimed such overrides merged
/// whenever the key existed with a default value.)
fn override_survives(
    module: &str,
    base_lines: &[String],
    canonical: &str,
    key: &str,
    translated: &str,
    allow_probe: bool,
) -> bool {
    if canonical_value(canonical, key) == Some(translated) {
        return true;
    }
    if !allow_probe {
        return false;
    }
    let Some(merged_value) = canonical_value(canonical, key) else {
        return false;
    };
    let mut probe_lines: Vec<String> = base_lines.to_vec();
    match probe_lines
        .iter()
        .position(|l| l.split_once('=').map(|(k, _)| k.trim()) == Some(key))
    {
        Some(i) => probe_lines[i] = format!("{key}={translated}"),
        None => probe_lines.push(format!("{key}={translated}")),
    }
    match canonical_text(module, &probe_lines.join("\n")) {
        Ok((probe, 0)) => canonical_value(&probe, key) == Some(merged_value),
        _ => false,
    }
}

// ------------------------------------------------------------ external syncs

fn sync_env(roots: &BackendRoots, canonical: &str, report: &mut SyncReport) -> Result<(), String> {
    let settings = settings_env::EnvSettings::from_text(canonical);
    let mut out = String::from(
        "# Generated by CrabbyFiles Settings (Advanced / environment).\n\
         # User-scope variables for the systemd user session.\n",
    );
    let mut refused = 0usize;
    for v in &settings.set.user {
        // environment.d is line-based and systemd expands
        // it: any control character in name or value (tab
        // included here — the merge-time tab allowance does
        // not extend to this file) refuses the variable.
        if !settings_env::valid_name(&v.name)
            || v.name.chars().any(|c| c.is_control())
            || v.value.chars().any(|c| c.is_control())
        {
            refused += 1;
            continue;
        }
        // environment.d: quote when the value needs it; systemd
        // expands $VAR inside double quotes, so escape $ and ".
        if v.value.is_empty()
            || v.value
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '$' | '\\'))
        {
            let q = v
                .value
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('$', "$$");
            out.push_str(&format!("{}=\"{q}\"\n", v.name));
        } else {
            out.push_str(&format!("{}={}\n", v.name, v.value));
        }
    }
    let path = roots
        .config_home
        .join("environment.d")
        .join("50-crabby.conf");
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    if !settings.set.system.is_empty() {
        report.notes.push(format!(
            "{} system-scope variable(s) not written (needs admin); user scope synced",
            settings.set.system.len()
        ));
    }
    if refused > 0 {
        report.notes.push(format!(
            "{refused} variable(s) refused for environment.d (unsafe value)"
        ));
    }
    report
        .notes
        .push("takes effect at next login (systemd user session)".into());
    Ok(())
}

fn xml_escape(s: &str) -> String {
    // Covers both quote kinds and control characters
    // (invalid in XML 1.0 even as character references, so
    // they become U+FFFD rather than breaking the document
    // or smuggling markup through a font family name).
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

fn sync_fonts(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    let settings = settings_fonts::FontsSettings::from_text(canonical);
    let mut hidden: Vec<String> = settings
        .inventory
        .faces
        .iter()
        .filter(|f| !f.enabled)
        .map(|f| f.family.clone())
        .collect();
    hidden.sort();
    hidden.dedup();
    let path = roots
        .config_home
        .join("fontconfig")
        .join("conf.d")
        .join("50-crabby-hidden.conf");
    if hidden.is_empty() {
        if remove_regular(&path)? {
            report.external.push(path);
            report
                .notes
                .push("no hidden fonts; fontconfig hide conf removed".into());
        }
        return Ok(());
    }
    let mut out = String::from(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"fonts.dtd\">\n\
         <!-- Generated by CrabbyFiles Settings (Fonts): hidden families. -->\n<fontconfig>\n",
    );
    for family in &hidden {
        out.push_str(&format!(
            "  <selectfont><rejectfont><pattern><patelt name=\"family\"><string>{}</string></patelt></pattern></rejectfont></selectfont>\n",
            xml_escape(family)
        ));
    }
    out.push_str("</fontconfig>\n");
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    report.notes.push(format!(
        "{} hidden famil{} rejected via fontconfig",
        hidden.len(),
        if hidden.len() == 1 { "y" } else { "ies" }
    ));
    Ok(())
}

/// Quote one ExecStart token. systemd splits ExecStart on
/// whitespace, treats `;` as a command separator (oneshot
/// units may chain commands), expands `$VAR`/`${VAR}` and
/// `%` specifiers, and honours prefix characters
/// (`-`, `+`, `!`, `@`, `:`) on the program token. Any
/// token carrying whitespace, controls, or shell/systemd
/// metacharacters (`; & | < > ( ) $ \` " ' # ~ * ? [ ] { }
/// ! ^`) is double-quoted with `\\`, `"` escaped and `$`
/// doubled (literal dollar); `%` is always doubled.
/// `is_program` additionally quotes a leading prefix char.
fn systemd_quote(arg: &str, is_program: bool) -> String {
    let needs_quote = arg.is_empty()
        || arg.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    ';' | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '$'
                        | '`'
                        | '"'
                        | '\''
                        | '#'
                        | '~'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '!'
                        | '^'
                        | '\\'
                )
        })
        || (is_program && arg.starts_with(['-', '+', '!', '@', ':']));
    // Controls cannot appear in a unit file line at all;
    // validated tasks never carry them, and quoting alone
    // would not neutralise a raw newline.
    let cleaned: String = arg
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let arg = cleaned.replace('%', "%%").replace('$', "$$");
    if needs_quote {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        arg
    }
}

/// Unit `Description=` value: every control character (not
/// just newline) becomes a space, so a task name cannot
/// forge extra unit directives.
fn unit_description(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn on_calendar(trigger: settings_scheduler::Trigger) -> Option<String> {
    use settings_scheduler::Trigger;
    Some(match trigger {
        Trigger::Daily { hour, min } => format!("*-*-* {hour:02}:{min:02}:00"),
        Trigger::Weekly { days, hour, min } => {
            const NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
            let list: Vec<&str> = (0..7)
                .filter(|d| days & (1 << d) != 0)
                .map(|d| NAMES[d])
                .collect();
            if list.is_empty() {
                return None;
            }
            format!("{} *-*-* {hour:02}:{min:02}:00", list.join(","))
        }
        Trigger::Monthly { day, hour, min } => format!("*-*-{day:02} {hour:02}:{min:02}:00"),
        Trigger::Interval { .. } | Trigger::AtLogon | Trigger::AtBoot => return None,
    })
}

fn sync_scheduler(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    use settings_scheduler::{MissedPolicy, Trigger};
    let settings = settings_scheduler::SchedulerSettings::from_text(canonical);
    let unit_dir = roots.config_home.join("systemd").join("user");
    let mut desired: Vec<String> = Vec::new();
    if settings.scheduler.enabled {
        for task in settings.scheduler.tasks.iter().filter(|t| t.enabled) {
            if !settings_scheduler::valid_task_id(&task.id)
                || !settings_scheduler::valid_program(&task.program)
                || task.name.chars().any(|c| c.is_control())
                || task.args.iter().any(|a| a.chars().any(|c| c.is_control()))
            {
                report
                    .notes
                    .push(format!("task {} refused (invalid id/program)", task.id));
                continue;
            }
            let base = format!("crabby-task-{}", task.id);
            let exec = std::iter::once(systemd_quote(&task.program, true))
                .chain(task.args.iter().map(|a| systemd_quote(a, false)))
                .collect::<Vec<_>>()
                .join(" ");
            let service = format!(
                "# Generated by CrabbyFiles Settings (Task Scheduler).\n\
                 [Unit]\nDescription=CrabbyFiles task: {}\n\n\
                 [Service]\nType=oneshot\nExecStart={exec}\n",
                unit_description(&task.name)
            );
            let service_path = unit_dir.join(format!("{base}.service"));
            write_atomic_0600(&service_path, &service)?;
            report.external.push(service_path);
            desired.push(format!("{base}.service"));
            let timer_body = match task.trigger {
                Trigger::AtLogon => None,
                Trigger::AtBoot => Some("[Timer]\nOnBootSec=1min\n".to_string()),
                // minutes==0 is invalid (validate() refuses
                // it); never emit OnUnitActiveSec=0min.
                Trigger::Interval { minutes: 0, .. } => None,
                Trigger::Interval { minutes, .. } => Some(format!(
                    "[Timer]\nOnBootSec=1min\nOnUnitActiveSec={minutes}min\n"
                )),
                t => on_calendar(t).map(|cal| {
                    let persistent = if task.missed == MissedPolicy::RunOnce {
                        "Persistent=true\n"
                    } else {
                        ""
                    };
                    format!("[Timer]\nOnCalendar={cal}\n{persistent}")
                }),
            };
            match timer_body {
                Some(body) => {
                    let timer = format!(
                        "# Generated by CrabbyFiles Settings (Task Scheduler).\n\
                         [Unit]\nDescription=CrabbyFiles task timer: {}\n\n{body}\n\
                         [Install]\nWantedBy=timers.target\n",
                        unit_description(&task.name)
                    );
                    let timer_path = unit_dir.join(format!("{base}.timer"));
                    write_atomic_0600(&timer_path, &timer)?;
                    report.external.push(timer_path);
                    desired.push(format!("{base}.timer"));
                }
                None => {
                    // AtLogon: the service itself is wanted by the
                    // user session target.
                    let service = format!(
                        "# Generated by CrabbyFiles Settings (Task Scheduler).\n\
                         [Unit]\nDescription=CrabbyFiles task: {}\n\n\
                         [Service]\nType=oneshot\nExecStart={exec}\n\n\
                         [Install]\nWantedBy=default.target\n",
                        unit_description(&task.name)
                    );
                    let service_path = unit_dir.join(format!("{base}.service"));
                    write_atomic_0600(&service_path, &service)?;
                }
            }
        }
    }
    // Remove stale generated units (disabled/removed tasks, or
    // the scheduler master switch off). Only our own naming
    // pattern, only plain regular files.
    if let Ok(entries) = std::fs::read_dir(&unit_dir) {
        // Cap the scan: a hostile/huge unit dir must not
        // turn stale-unit cleanup into unbounded work.
        const MAX_UNIT_SCAN: usize = 1024;
        let mut names: Vec<String> = Vec::new();
        let mut truncated = false;
        for entry in entries.flatten() {
            if names.len() >= MAX_UNIT_SCAN {
                truncated = true;
                break;
            }
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        if truncated {
            report.notes.push(format!(
                "stale-unit scan capped at {MAX_UNIT_SCAN} entries; some stale units may remain"
            ));
        }
        names.sort();
        for name in names {
            let ours = name.starts_with("crabby-task-")
                && (name.ends_with(".timer") || name.ends_with(".service"));
            if ours && !desired.contains(&name) {
                let path = unit_dir.join(&name);
                match remove_regular(&path) {
                    Ok(true) => report.external.push(path),
                    Ok(false) => {}
                    Err(e) => report.notes.push(e),
                }
            }
        }
    }
    if !desired.is_empty() {
        report.notes.push(
            "units written, not enabled: run `systemctl --user daemon-reload` and \
             `systemctl --user enable --now <unit>` to activate"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletbe-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    #[test]
    fn every_backend_module_round_trips_default() {
        for module in APPLET_BACKEND_MODULES {
            let text = default_text(module).expect("default text");
            let (canonical, _) = canonical_text(module, &text).expect("canonical");
            let (again, _) = canonical_text(module, &canonical).expect("re-canonical");
            assert_eq!(canonical, again, "{module} canonical form must be stable");
        }
        assert!(!has_backend("graphics_diag"));
        assert!(!has_backend("display"));
        // Shell-next17 surface modules round-trip the same way
        // but stay out of the registry-override backend list.
        for module in SURFACE_BACKEND_MODULES {
            assert!(!has_backend(module), "{module} must not join registry sync");
            assert!(has_surface_backend(module));
            let text = default_text(module).expect("default text");
            let (canonical, _) = canonical_text(module, &text).expect("canonical");
            let (again, _) = canonical_text(module, &canonical).expect("re-canonical");
            assert_eq!(canonical, again, "{module} canonical form must be stable");
        }
        // Corrupt surface state refuses instead of resetting.
        assert!(canonical_text("sound", "master_volume_percent=999\n").is_err());
        assert!(canonical_text("power", "bogus.key=1\n").is_err());
        assert!(canonical_text("power", "not a line\n").is_err());
        assert!(canonical_text("notifications", "global.enabled=maybe\n").is_err());
        assert!(canonical_text("devices", "devices.bluetooth_scan_timeout_secs=9999\n").is_err());
        assert!(canonical_text("update", "update.check_interval_hours=999\n").is_err());
        assert!(canonical_text("apps", "slot.browser=ghost.app\n").is_err());
        assert!(canonical_text("display", "surface.text_size_pct=999\n").is_err());
        assert!(canonical_text("accounts", "signin.password=hunter2\n").is_err());
    }

    #[test]
    fn sync_persists_state_and_overlay_scalars() {
        let r = roots("state");
        let report =
            sync_module(&r, "fonts", &[("fonts.show_hidden".into(), "on".into())]).expect("sync");
        assert_eq!(report.merged, 1);
        assert_eq!(report.unmerged, 0);
        let scalars = state_scalars(&r, "fonts");
        assert!(scalars.contains(&("fonts.show_hidden".into(), "true".into())));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&report.state_file)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn unaccepted_override_stays_stored_only_and_is_counted() {
        let r = roots("unmerged");
        let report =
            sync_module(&r, "fonts", &[("fonts.nonexistent".into(), "on".into())]).expect("sync");
        assert_eq!(report.merged, 0);
        assert_eq!(report.unmerged, 1);
        assert!(report.suffix().contains("stored-only"));
    }

    #[test]
    fn env_sync_writes_environment_d_user_scope_only() {
        let r = roots("env");
        // Seed state with user + system vars through the model.
        let mut s = settings_env::EnvSettings::default();
        s.set
            .set(settings_env::Scope::User, "CRABBY_TEST", "hello world")
            .unwrap();
        s.set
            .set(settings_env::Scope::System, "CRABBY_SYS", "nope")
            .unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(state_file(&r, "advanced"), s.to_text()).unwrap();
        let report = sync_module(&r, "advanced", &[]).expect("sync");
        let conf = r.config_home.join("environment.d/50-crabby.conf");
        let text = std::fs::read_to_string(&conf).unwrap();
        assert!(text.contains("CRABBY_TEST=\"hello world\""), "{text}");
        assert!(!text.contains("CRABBY_SYS"), "{text}");
        assert!(report.notes.iter().any(|n| n.contains("system-scope")));
    }

    #[test]
    fn scheduler_sync_writes_units_and_removes_stale() {
        let r = roots("sched");
        let mut s = settings_scheduler::SchedulerSettings::default();
        s.scheduler
            .add(settings_scheduler::Task {
                id: "backup".into(),
                name: "Nightly backup".into(),
                program: "/usr/bin/crabby-backup".into(),
                args: vec!["--quiet".into()],
                trigger: settings_scheduler::Trigger::Daily { hour: 2, min: 30 },
                enabled: true,
                missed: settings_scheduler::MissedPolicy::RunOnce,
                last_run: None,
                last_result: None,
            })
            .unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(state_file(&r, "scheduler"), s.to_text()).unwrap();
        // Stale unit from a removed task + a foreign unit.
        let unit_dir = r.config_home.join("systemd/user");
        std::fs::create_dir_all(&unit_dir).unwrap();
        std::fs::write(unit_dir.join("crabby-task-gone.timer"), "stale").unwrap();
        std::fs::write(unit_dir.join("other.timer"), "foreign").unwrap();
        let report = sync_module(&r, "scheduler", &[]).expect("sync");
        let timer = std::fs::read_to_string(unit_dir.join("crabby-task-backup.timer")).unwrap();
        assert!(timer.contains("OnCalendar=*-*-* 02:30:00"), "{timer}");
        assert!(timer.contains("Persistent=true"), "{timer}");
        let service = std::fs::read_to_string(unit_dir.join("crabby-task-backup.service")).unwrap();
        assert!(
            service.contains("ExecStart=/usr/bin/crabby-backup --quiet"),
            "{service}"
        );
        assert!(!unit_dir.join("crabby-task-gone.timer").exists());
        assert!(unit_dir.join("other.timer").exists());
        assert!(report.notes.iter().any(|n| n.contains("not enabled")));
    }

    #[test]
    fn fonts_sync_writes_and_removes_hide_conf() {
        let r = roots("fonts");
        let mut s = settings_fonts::FontsSettings::default();
        s.inventory
            .install(settings_fonts::FontFace {
                family: "Comic <Sans>".into(),
                style: "Regular".into(),
                weight: 400,
                format: settings_fonts::FontFormat::TrueType,
                source: settings_fonts::FontSource::System,
                enabled: false,
            })
            .unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(state_file(&r, "fonts"), s.to_text()).unwrap();
        sync_module(&r, "fonts", &[]).expect("sync");
        let conf = r
            .config_home
            .join("fontconfig/conf.d/50-crabby-hidden.conf");
        let text = std::fs::read_to_string(&conf).unwrap();
        assert!(text.contains("Comic &lt;Sans&gt;"), "{text}");
        // Unhide: back to defaults -> conf removed.
        std::fs::write(
            state_file(&r, "fonts"),
            settings_fonts::FontsSettings::default().to_text(),
        )
        .unwrap();
        sync_module(&r, "fonts", &[]).expect("sync2");
        assert!(!conf.exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_state_parent_and_target_refused_victim_intact() {
        let r = roots("symlink");
        let victim = r.state_dir.parent().unwrap().join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::create_dir_all(r.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &r.state_dir).unwrap();
        let err = sync_module(&r, "fonts", &[]).expect_err("symlinked parent refused");
        assert!(err.contains("symlink"), "{err}");
        assert!(!victim.join("fonts.txt").exists());

        let r2 = roots("symlink2");
        std::fs::create_dir_all(&r2.state_dir).unwrap();
        let victim_file = r2.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim_file, "keep me").unwrap();
        std::os::unix::fs::symlink(&victim_file, state_file(&r2, "fonts")).unwrap();
        assert!(load_state_text(&r2, "fonts").is_none());
        let err = sync_module(&r2, "fonts", &[]).expect_err("symlinked target refused");
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read_to_string(&victim_file).unwrap(), "keep me");
    }

    #[cfg(unix)]
    #[test]
    fn fifo_state_file_refused_without_blocking() {
        let r = roots("fifo");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let path = state_file(&r, "fonts");
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        unsafe {
            assert_eq!(libc_mkfifo(c.as_ptr(), 0o600), 0);
        }
        assert!(load_state_text(&r, "fonts").is_none());
        assert!(sync_module(&r, "fonts", &[]).is_err());
    }

    #[test]
    fn parent_dir_component_in_root_refused() {
        let r = roots("parentdir");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let escaping = r.state_dir.join("..").join("applets");
        let err = refuse_symlinked_components(&escaping).expect_err(".. refused");
        assert!(err.contains("parent-directory"), "{err}");
        // The plain path itself is still accepted.
        refuse_symlinked_components(&r.state_dir).expect("plain dir ok");
    }

    #[cfg(unix)]
    extern "C" {
        #[link_name = "mkfifo"]
        fn libc_mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletbe-int-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    fn seed(r: &BackendRoots, module: &str, text: &str) {
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(state_file(r, module), text).unwrap();
    }

    #[test]
    fn tri_state_missing_present_corrupt() {
        let r = roots("tri");
        assert_eq!(load_state(&r, "family"), StateLoad::Missing);
        seed(&r, "family", "family.child=Kid:under-13:-:-:true:true::\n");
        match load_state(&r, "family") {
            StateLoad::Present { skipped, .. } => assert_eq!(skipped, 0),
            other => panic!("expected Present, got {other:?}"),
        }
        // Partially corrupt: present with skipped > 0.
        seed(&r, "family", "garbage line\n");
        match load_state(&r, "family") {
            StateLoad::Present { skipped, .. } => assert!(skipped >= 1),
            other => panic!("expected Present+skipped, got {other:?}"),
        }
        // Oversize plain-module state is Corrupt, not defaults.
        seed(
            &r,
            "optimize",
            &"x".repeat(settings_optimize::MAX_TEXT_BYTES + 1),
        );
        assert!(matches!(load_state(&r, "optimize"), StateLoad::Corrupt(_)));
        assert!(load_state_text(&r, "optimize").is_none());
    }

    #[test]
    fn sync_refuses_to_overwrite_corrupt_state_until_reset() {
        let r = roots("corrupt-sync");
        seed(&r, "fonts", "fonts.show_hidden=banana\n");
        let before = std::fs::read_to_string(state_file(&r, "fonts")).unwrap();
        let err = sync_module(&r, "fonts", &[]).expect_err("corrupt state preserved");
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert_eq!(
            std::fs::read_to_string(state_file(&r, "fonts")).unwrap(),
            before,
            "file preserved byte-for-byte"
        );
        // Explicit reset is the recovery path.
        assert!(reset_module_state(&r, "fonts").unwrap());
        sync_module(&r, "fonts", &[]).expect("sync after reset");
        // Oversize corrupt too.
        seed(&r, "policy", &"x".repeat(200_000));
        assert!(sync_module(&r, "policy", &[]).is_err());
    }

    #[test]
    fn merged_counting_only_surviving_values() {
        let r = roots("merged");
        // Garbage bool: key exists in canonical with the
        // default value, but the override did not survive.
        let report = sync_module(
            &r,
            "fonts",
            &[("fonts.show_hidden".into(), "banana".into())],
        )
        .unwrap();
        assert_eq!(report.merged, 0);
        assert_eq!(report.unmerged, 1);
        // Percent stepper translates to the bare number.
        let report = sync_module(
            &r,
            "optimize",
            &[("optimize.defrag_min_fragmentation_pct".into(), "50%".into())],
        )
        .unwrap();
        assert_eq!(report.merged, 1);
        assert!(state_scalars(&r, "optimize")
            .contains(&("optimize.defrag_min_fragmentation_pct".into(), "50".into())));
        // Normalized numeric (leading zero) survives via probe.
        let report = sync_module(
            &r,
            "optimize",
            &[("optimize.defrag_min_fragmentation_pct".into(), "050".into())],
        )
        .unwrap();
        assert_eq!(report.merged, 1);
        // Duplicate keys deduped, last wins, noted.
        let report = sync_module(
            &r,
            "fonts",
            &[
                ("fonts.show_hidden".into(), "off".into()),
                ("fonts.show_hidden".into(), "on".into()),
            ],
        )
        .unwrap();
        assert_eq!(report.merged, 1);
        assert_eq!(report.unmerged, 0);
        assert!(report.notes.iter().any(|n| n.contains("duplicate")));
        assert!(state_scalars(&r, "fonts").contains(&("fonts.show_hidden".into(), "true".into())));
    }

    #[test]
    fn control_chars_in_override_keys_values_refused_tab_value_allowed() {
        let r = roots("controls");
        let report = sync_module(
            &r,
            "advanced",
            &[
                ("user.BAD\r".into(), "on".into()),
                ("user.OK".into(), "a\rb".into()),
                ("user.OK".into(), "a\tb".into()),
            ],
        )
        .unwrap();
        // CR key is refused; the two OK values dedupe to
        // the tab one (documented value allowance), merging.
        assert_eq!(report.merged, 1);
        assert_eq!(report.unmerged, 1);
        let report = sync_module(
            &r,
            "fonts",
            &[("fonts.preview".into(), "a\nfonts.show_hidden=true".into())],
        )
        .unwrap();
        assert_eq!(report.merged, 0, "newline forgery refused");
    }

    #[test]
    fn systemd_quote_metachars_and_description_controls() {
        assert_eq!(systemd_quote("--quiet", false), "--quiet");
        assert_eq!(systemd_quote("a;b", false), "\"a;b\"");
        assert_eq!(systemd_quote("a&b|c", false), "\"a&b|c\"");
        assert_eq!(systemd_quote("$HOME/x", false), "\"$$HOME/x\"");
        assert_eq!(systemd_quote("a b", false), "\"a b\"");
        assert_eq!(systemd_quote("100%", false), "100%%");
        assert_eq!(systemd_quote("-evil", true), "\"-evil\"");
        assert_eq!(systemd_quote("-evil", false), "-evil");
        assert_eq!(systemd_quote("/usr/bin/ok", true), "/usr/bin/ok");
        assert_eq!(unit_description("a\nb\rc\td\u{7}e"), "a b c d e");
    }

    #[test]
    fn xml_escape_quotes_and_controls() {
        assert_eq!(
            xml_escape("A'B\"C<D>&E\u{1}F"),
            "A&apos;B&quot;C&lt;D&gt;&amp;E\u{fffd}F"
        );
    }

    #[test]
    fn env_sync_refuses_control_values() {
        let r = roots("envctl");
        let mut s = settings_env::EnvSettings::default();
        // Tab is allowed by the model but refused for
        // environment.d.
        s.set
            .set(settings_env::Scope::User, "TABBED", "a\tb")
            .unwrap();
        s.set.set(settings_env::Scope::User, "PLAIN", "ok").unwrap();
        seed(&r, "advanced", &s.to_text());
        let report = sync_module(&r, "advanced", &[]).unwrap();
        let conf =
            std::fs::read_to_string(r.config_home.join("environment.d/50-crabby.conf")).unwrap();
        assert!(conf.contains("PLAIN=ok"), "{conf}");
        assert!(!conf.contains("TABBED"), "{conf}");
        assert!(report.notes.iter().any(|n| n.contains("refused")));
    }

    #[test]
    fn temp_paths_unique() {
        let dir = Path::new("/tmp");
        let target = Path::new("/tmp/state.txt");
        assert_ne!(temp_path(dir, target), temp_path(dir, target));
    }

    #[cfg(unix)]
    #[test]
    fn remove_regular_refuses_symlinked_parent_victim_intact() {
        let r = roots("rmsymlink");
        let victim_dir = r.config_home.join("victim");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("crabby-task-x.timer"), "keep").unwrap();
        let unit_dir = r.config_home.join("systemd/user");
        std::fs::create_dir_all(unit_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &unit_dir).unwrap();
        let err = remove_regular(&unit_dir.join("crabby-task-x.timer"))
            .expect_err("symlinked parent refused");
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(
            std::fs::read_to_string(victim_dir.join("crabby-task-x.timer")).unwrap(),
            "keep"
        );
        // Scheduler sync through the symlinked unit dir also
        // leaves the victim alone (stale removal refused).
        let report = sync_module(&r, "scheduler", &[]).unwrap();
        assert!(victim_dir.join("crabby-task-x.timer").exists());
        assert!(report.notes.iter().any(|n| n.contains("symlink")));
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_collision_does_not_delete_other_temp() {
        // Pre-create a pile of plausible temp names is not
        // feasible; instead verify a foreign temp-like file
        // beside the target survives our write untouched and
        // the target lands 0600.
        let r = roots("tmpkeep");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let foreign = r.state_dir.join(".fonts.txt.tmp-999-1-0");
        std::fs::write(&foreign, "other writer").unwrap();
        sync_module(&r, "fonts", &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "other writer");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(state_file(&r, "fonts"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn clear_module_keys_reverts_state_and_external_consumers() {
        // Scalar key: cleared override returns to the model
        // default in backend state (row overlay source), other
        // state preserved.
        let r = roots("clearfonts");
        sync_module(
            &r,
            "fonts",
            &[
                ("fonts.show_hidden".into(), "on".into()),
                ("fonts.preview".into(), "Crabby".into()),
            ],
        )
        .expect("sync");
        assert!(state_scalars(&r, "fonts").contains(&("fonts.show_hidden".into(), "true".into())));
        clear_module_keys(&r, "fonts", &["fonts.show_hidden".into()]).expect("clear resync");
        let scalars = state_scalars(&r, "fonts");
        assert!(
            scalars.contains(&("fonts.show_hidden".into(), "false".into())),
            "{scalars:?}"
        );
        assert!(
            scalars
                .iter()
                .any(|(k, v)| k == "fonts.preview" && v.contains("Crabby")),
            "non-cleared state preserved: {scalars:?}"
        );
        // Per-item key with an external consumer: clearing the
        // env var drops its line and rewrites environment.d
        // without it.
        let r = roots("clearenv");
        sync_module(&r, "advanced", &[("user.CRABBY_DEMO".into(), "1".into())]).expect("sync env");
        let env_file = r.config_home.join("environment.d/50-crabby.conf");
        assert!(std::fs::read_to_string(&env_file)
            .unwrap()
            .contains("CRABBY_DEMO"));
        clear_module_keys(&r, "advanced", &["user.CRABBY_DEMO".into()]).expect("clear env");
        assert!(!std::fs::read_to_string(&env_file)
            .unwrap()
            .contains("CRABBY_DEMO"));
        assert!(!load_state_text(&r, "advanced")
            .unwrap()
            .contains("CRABBY_DEMO"));
        // Charmap copy buffer clear removes the clipboard seam.
        let r = roots("clearcharmap");
        let mut s = settings_charmap::CharmapSettings::default();
        s.pick('Ω').unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(state_file(&r, "charmap"), s.to_text()).unwrap();
        sync_module(&r, "charmap", &[]).expect("sync charmap");
        let seam = crate::settings_applet_consumers::clipboard_seam_file(&r);
        assert!(seam.exists());
        clear_module_keys(&r, "charmap", &["charmap.copy".into()]).expect("clear charmap");
        assert!(!seam.exists(), "seam removed after clear resync");
        // Missing state resyncs from defaults instead of
        // leaving external consumers stale.
        let r = roots("clearmissing");
        clear_module_keys(&r, "fonts", &["fonts.show_hidden".into()]).expect("clear missing");
        assert!(state_scalars(&r, "fonts").contains(&("fonts.show_hidden".into(), "false".into())));
    }

    #[test]
    fn clear_module_keys_refuses_corrupt_state() {
        let r = roots("clearcorrupt");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let corrupt = "charmap.block=No Such Block\ncharmap.favorites=U+D800\n";
        std::fs::write(state_file(&r, "charmap"), corrupt).unwrap();
        // Counted charmap parse: partially corrupt, sync and
        // clear-resync both refuse and preserve the file.
        match load_state(&r, "charmap") {
            StateLoad::Present { skipped, .. } => assert_eq!(skipped, 2),
            other => panic!("expected partially corrupt, got {other:?}"),
        }
        assert!(sync_module(&r, "charmap", &[]).is_err());
        let err = clear_module_keys(&r, "charmap", &["charmap.copy".into()])
            .expect_err("clear refuses corrupt");
        assert!(err.contains("partially corrupt"), "{err}");
        assert_eq!(
            std::fs::read_to_string(state_file(&r, "charmap")).unwrap(),
            corrupt
        );
        // Explicit reset is the recovery path, then resync works.
        assert!(reset_module_state(&r, "charmap").unwrap());
        clear_module_keys(&r, "charmap", &["charmap.copy".into()]).expect("resync after reset");
    }

    #[test]
    fn applet_host_executor_dispatch_with_fixtures() {
        use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};
        use crate::settings_personalization::OsKind;
        // Env: user var in backend state reaches systemctl.
        let r = roots("hostenv");
        sync_module(&r, "advanced", &[("user.CRABBY_DEMO".into(), "a b".into())])
            .expect("sync env");
        let mock = MockRunner::new().on(
            &["systemctl", "--user", "set-environment", "CRABBY_DEMO=a b"],
            CommandOutput::ok(""),
        );
        let out = applet_host_outcome(&r, "advanced", &mock, OsKind::Linux).expect("executor");
        assert_eq!(mock.calls().len(), 1);
        assert_ne!(out.status, HostStatus::Unavailable, "{}", out.message);
        // After clear resync the executor no longer sets it.
        clear_module_keys(&r, "advanced", &["user.CRABBY_DEMO".into()]).expect("clear");
        let mock = MockRunner::new();
        let out = applet_host_outcome(&r, "advanced", &mock, OsKind::Linux).expect("executor");
        assert!(mock.calls().is_empty(), "cleared var not re-applied");
        assert!(out.message.contains("no user variables"), "{}", out.message);
        // Speech: enabled state drives the GNOME screen-reader
        // leg (gsettings set + read-back get). Enabled requires
        // a calibrated active profile, so seed that fixture.
        let r = roots("hostspeech");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            state_file(&r, "speech"),
            "speech.enabled=true\nspeech.start_on_login=true\n\
             speech.active_profile=Sam\n\
             speech.profile=Sam:en-US:Headset Mic:calibrated:3:60\n",
        )
        .unwrap();
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.a11y.applications",
                    "screen-reader-enabled",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.a11y.applications",
                    "screen-reader-enabled",
                ],
                CommandOutput::ok("true\n"),
            );
        let out = applet_host_outcome(&r, "speech", &mock, OsKind::Linux).expect("executor");
        assert_eq!(mock.calls().len(), 2, "{}", out.message);
        // Explorer options: hidden-files legs run.
        let r = roots("hostexplorer");
        sync_module(
            &r,
            "explorer_options",
            &[("explorer.show_hidden_files".into(), "on".into())],
        )
        .expect("sync explorer");
        let mock = MockRunner::new();
        let _ =
            applet_host_outcome(&r, "explorer_options", &mock, OsKind::Linux).expect("executor");
        assert!(
            mock.calls()
                .iter()
                .any(|c| c.join(" ").contains("show-hidden-files true")),
            "{:?}",
            mock.calls()
        );
        // Modules without a host executor: None, never faked.
        assert!(applet_host_outcome(&r, "charmap", &MockRunner::new(), OsKind::Linux).is_none());
        assert!(applet_host_outcome(&r, "remote", &MockRunner::new(), OsKind::Linux).is_none());
        // Corrupt state: refused outcome, executor not run.
        let r = roots("hostcorrupt");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(state_file(&r, "speech"), "speech.enabled=banana\n").unwrap();
        let mock = MockRunner::new();
        let out = applet_host_outcome(&r, "speech", &mock, OsKind::Linux).expect("outcome");
        assert!(mock.calls().is_empty());
        assert!(out.message.contains("corrupt"), "{}", out.message);
    }

    #[test]
    fn non_applet_host_dispatch_all_nine_and_none_otherwise() {
        use crate::settings_backends::{HostStatus, MockRunner};
        use crate::settings_personalization::OsKind;
        let cfg = foundation::Config::new();
        for module in NON_APPLET_HOST_EXECUTOR_MODULES {
            let mock = MockRunner::new();
            let out = non_applet_host_outcome(module, &cfg, &mock, OsKind::Linux)
                .unwrap_or_else(|| panic!("{module} must have a host executor"));
            // Every page produces a real outcome on Linux
            // with defaults; none is a faked None or empty.
            // (Gaming with game mode off honestly attempts
            // nothing: every leg is refused by name.)
            assert!(out.total_legs > 0, "{module}: {}", out.message);
            if *module != "gaming" {
                assert!(!out.attempted.is_empty(), "{module}: {}", out.message);
                assert_ne!(out.status, HostStatus::Refused, "{module}: {}", out.message);
            }
            // Other OS: still an outcome (refused legs named),
            // never None for a wired module.
            let out = non_applet_host_outcome(module, &cfg, &MockRunner::new(), OsKind::Other)
                .expect("executor");
            assert_eq!(out.status, HostStatus::Refused, "{module}: {}", out.message);
        }
        // Applet modules and unknown modules: None here.
        for module in ["advanced", "speech", "charmap", "network", "nope"] {
            assert!(
                non_applet_host_outcome(module, &cfg, &MockRunner::new(), OsKind::Linux).is_none(),
                "{module}"
            );
        }
    }

    fn cfg_with(pairs: &[(&str, &str)]) -> foundation::Config {
        let mut cfg = foundation::Config::new();
        for (k, v) in pairs {
            cfg.set(k, foundation::ConfigValue::String((*v).to_string()));
        }
        cfg
    }

    fn attempted_contains(out: &crate::settings_backends::HostOutcome, needle: &str) -> bool {
        out.attempted
            .iter()
            .any(|argv| argv.join(" ").contains(needle))
    }

    #[test]
    fn non_applet_reconstruction_from_overrides_and_core() {
        use crate::settings_backends::MockRunner;
        use crate::settings_personalization::OsKind;
        let run = |module: &str, cfg: &foundation::Config| {
            non_applet_host_outcome(module, cfg, &MockRunner::new(), OsKind::Linux)
                .expect("executor")
        };
        // Accounts: ext toggle off reaches GNOME lock; core
        // fills the gap only when no ext override exists.
        let cfg = cfg_with(&[("ext.accounts.accounts.signin.require_on_wake", "off")]);
        assert!(attempted_contains(
            &run("accounts", &cfg),
            "org.gnome.desktop.screensaver lock-enabled false"
        ));
        let mut cfg = cfg_with(&[("ext.accounts.accounts.signin.require_on_wake", "on")]);
        cfg.set(
            "accounts.require_password_on_wake",
            foundation::ConfigValue::Bool(false),
        );
        assert!(attempted_contains(
            &run("accounts", &cfg),
            "lock-enabled true"
        ));
        let mut cfg = foundation::Config::new();
        cfg.set(
            "accounts.require_password_on_wake",
            foundation::ConfigValue::Bool(false),
        );
        assert!(attempted_contains(
            &run("accounts", &cfg),
            "lock-enabled false"
        ));
        // Devices: core Bluetooth off wins over ext on, and
        // discoverable-on then refuses by name instead of
        // running bluetoothctl discoverable.
        let mut cfg = cfg_with(&[
            ("ext.devices.bluetooth.enabled", "on"),
            ("ext.devices.bluetooth.discoverable", "on"),
            ("ext.devices.autoplay.removable_drive", "Open folder"),
        ]);
        cfg.set("bluetooth.enabled", foundation::ConfigValue::Bool(false));
        let out = run("devices", &cfg);
        assert!(
            attempted_contains(&out, "bluetoothctl power off"),
            "{}",
            out.message
        );
        assert!(
            !attempted_contains(&out, "discoverable on"),
            "{}",
            out.message
        );
        assert!(out.message.contains("discoverable"), "{}", out.message);
        assert!(
            attempted_contains(&out, "automount-open true"),
            "{}",
            out.message
        );
        // Display: ext lock off + core screen-off gap-fill.
        let mut cfg = cfg_with(&[("ext.display.lock_on_sleep", "off")]);
        cfg.set("power.screen_off_min", foundation::ConfigValue::Integer(5));
        let out = run("display", &cfg);
        assert!(
            attempted_contains(&out, "idle-delay uint32 300"),
            "{}",
            out.message
        );
        assert!(
            attempted_contains(&out, "lock-enabled false"),
            "{}",
            out.message
        );
        // Gaming: replayed toggles drive the side-effect legs.
        let cfg = cfg_with(&[
            ("ext.gaming.gaming.game_mode.enabled", "on"),
            ("ext.gaming.gaming.game_mode.suspend_notifications", "on"),
            ("ext.gaming.gaming.captures.enabled", "off"),
        ]);
        let out = run("gaming", &cfg);
        assert!(
            attempted_contains(&out, "show-banners false"),
            "{}",
            out.message
        );
        // Notifications: text-form overlay through the strict
        // parser; global off silences banners/sounds/lock.
        let cfg = cfg_with(&[("ext.notifications.global.enabled", "off")]);
        let out = run("notifications", &cfg);
        assert!(
            attempted_contains(&out, "show-banners false"),
            "{}",
            out.message
        );
        assert!(
            attempted_contains(&out, "event-sounds false"),
            "{}",
            out.message
        );
        // Personalization: ext animations off; core
        // reduce-motion (dispatched row) wins over ext off.
        let mut cfg = cfg_with(&[
            (
                "ext.personalization.personalization.effects.animations",
                "off",
            ),
            (
                "ext.personalization.personalization.effects.reduce_motion",
                "off",
            ),
        ]);
        cfg.set(
            "accessibility.reduce_motion",
            foundation::ConfigValue::Bool(true),
        );
        let out = run("personalization", &cfg);
        assert!(
            attempted_contains(&out, "enable-animations false"),
            "{}",
            out.message
        );
        // Power: choice replay (power button -> Lock) and
        // critical percent set from the stored stepper value.
        let cfg = cfg_with(&[
            ("ext.power.power.buttons.power", "Lock"),
            ("ext.power.power.critical.critical", "10%"),
            ("ext.power.power.saver.override", "Always on"),
        ]);
        let out = run("power", &cfg);
        assert!(
            attempted_contains(&out, "button-power blank"),
            "{}",
            out.message
        );
        assert!(
            attempted_contains(&out, "percentage-critical 10"),
            "{}",
            out.message
        );
        assert!(
            attempted_contains(&out, "powerprofilesctl set power-saver"),
            "{}",
            out.message
        );
        // Sound: mic off mutes the default source; visual
        // alerts on reaches the visual-bell leg.
        let cfg = cfg_with(&[
            ("ext.sound.sound.mic_enabled", "off"),
            ("ext.sound.sound.visual_alerts", "on"),
        ]);
        let out = run("sound", &cfg);
        assert!(
            attempted_contains(&out, "wpctl set-mute @DEFAULT_AUDIO_SOURCE@ 1"),
            "{}",
            out.message
        );
        assert!(
            attempted_contains(&out, "visual-bell true"),
            "{}",
            out.message
        );
        // System update: ext download off; core channel wins
        // and its refused leg is named.
        let mut cfg = cfg_with(&[("ext.system_update.update.auto_download", "off")]);
        cfg.set(
            "update.channel",
            foundation::ConfigValue::String("beta".into()),
        );
        let out = run("system_update", &cfg);
        assert!(
            attempted_contains(&out, "download-updates false"),
            "{}",
            out.message
        );
        assert!(out.message.contains("channel"), "{}", out.message);
    }

    #[test]
    fn non_applet_corrupt_overrides_refuse_without_running() {
        use crate::settings_backends::{HostStatus, MockRunner};
        use crate::settings_personalization::OsKind;
        let cases: &[(&str, &[(&str, &str)])] = &[
            // Toggle value the registry could never store.
            (
                "gaming",
                &[("ext.gaming.gaming.game_mode.enabled", "banana")],
            ),
            // Choice value that is not an option.
            ("power", &[("ext.power.power.buttons.power", "Explode")]),
            // Stepper off the 5% grid.
            ("power", &[("ext.power.power.critical.low", "13%")]),
            // Locked accounts sync row stored on.
            ("accounts", &[("ext.accounts.accounts.sync.enabled", "on")]),
            // Text-form strict parser refusal.
            (
                "notifications",
                &[("ext.notifications.global.enabled", "yes")],
            ),
            ("display", &[("ext.display.lock_on_sleep", "banana")]),
            // Explicit-map choice/toggle corruption.
            (
                "devices",
                &[("ext.devices.autoplay.phone", "Launch missiles")],
            ),
            (
                "personalization",
                &[(
                    "ext.personalization.personalization.taskbar.alignment",
                    "Diagonal",
                )],
            ),
            ("sound", &[("ext.sound.sound.mic_access_mode", "Everyone")]),
            (
                "system_update",
                &[("ext.system_update.update.channel", "Nightly")],
            ),
        ];
        for (module, pairs) in cases {
            let cfg = cfg_with(pairs);
            let mock = MockRunner::new();
            let out =
                non_applet_host_outcome(module, &cfg, &mock, OsKind::Linux).expect("executor");
            assert_eq!(out.status, HostStatus::Refused, "{module}: {}", out.message);
            assert!(
                mock.calls().is_empty(),
                "{module} ran commands on corrupt state"
            );
            assert!(out.attempted.is_empty(), "{module}: {}", out.message);
        }
        // Non-string override leaf (hand-edited config).
        let mut cfg = foundation::Config::new();
        cfg.set(
            "ext.gaming.gaming.game_mode.enabled",
            foundation::ConfigValue::Bool(true),
        );
        let mock = MockRunner::new();
        let out = non_applet_host_outcome("gaming", &cfg, &mock, OsKind::Linux).expect("executor");
        assert_eq!(out.status, HostStatus::Refused, "{}", out.message);
        assert!(mock.calls().is_empty());
        // Control character in a stored value.
        let cfg = cfg_with(&[("ext.sound.sound.mic_enabled", "off\non")]);
        let mock = MockRunner::new();
        let out = non_applet_host_outcome("sound", &cfg, &mock, OsKind::Linux).expect("executor");
        assert_eq!(out.status, HostStatus::Refused, "{}", out.message);
        assert!(mock.calls().is_empty());
        // Unknown/info/button overrides are ignored, not
        // corruption: the page still applies.
        let cfg = cfg_with(&[
            ("ext.gaming.host.apply", "requested"),
            ("ext.gaming.gaming.overlay.hotkey", "F9"),
            ("ext.gaming.future.row", "whatever"),
        ]);
        let out = non_applet_host_outcome("gaming", &cfg, &MockRunner::new(), OsKind::Linux)
            .expect("executor");
        // Gaming defaults refuse every leg by name (game
        // mode off); what matters is this is not the
        // corrupt-override refusal.
        assert!(
            !out.message.contains("refusing to apply"),
            "{}",
            out.message
        );
        assert!(out.total_legs > 1, "{}", out.message);
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_write_state_text_refuses_partially_dropped_input() {
        let base =
            std::env::temp_dir().join(format!("crabby-shell-proof18-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let roots = BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        };
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        let file = state_file(&roots, "remote");
        std::fs::write(&file, "sentinel\n").unwrap();
        let result = write_state_text(&roots, "remote", "garbage-line\n");
        assert!(
            result.is_err(),
            "partially dropped input applied: {result:?}"
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "sentinel\n");
        let _ = std::fs::remove_dir_all(&base);
    }
}
