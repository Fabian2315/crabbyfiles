//! Round-2 live consumers for the applet file backends.
//!
//! Round 1 (`settings_applet_backends`) persisted each applet
//! module's canonical state and synced the three modules with
//! an obvious external consumer (env, fonts, scheduler). This
//! module wires consumers for the rest where one can honestly
//! exist offline:
//!
//! * **Config Editor** materializes the non-protected tree to
//!   `<config home>/crabby/config-tree.txt` (the module's own
//!   export format) and `load_config_value` reads it back, so
//!   other Crabby components consume plain config values
//!   without depending on the editor model. Protected
//!   (`system.`/`security.`/`agent.permissions`) entries are
//!   never materialized — they belong to their own pages.
//! * **Power Plans** writes the active plan's effective
//!   timeouts to `<config home>/crabby/power-plan.txt`;
//!   `effective_timeouts_now` is the read side for an idle
//!   watcher. Lid/button/processor settings need a privileged
//!   helper and are reported not-applied, never faked.
//! * **Explorer Options** is consumed through
//!   `explorer_view_defaults`, which merges the option toggles
//!   with per-folder view memory for the shell's file views.
//! * **Character Map** syncs a non-empty copy buffer to a
//!   0600 clipboard seam file (`clipboard-copy.txt`) that a
//!   clipboard bridge can pick up; the system clipboard itself
//!   is not driven from here and the report says so. Clearing
//!   the buffer removes the seam file.
//! * **Policy** is consumed through `policy_gate` /
//!   `agent_access_allowed`: effective state (computer scope
//!   wins) read from backend state. Wiring the agent facade
//!   to consult it is owed (agent crate), and is not claimed.
//! * **Family** is consumed through `family_decision` /
//!   `family_launch_decision`: bedtime, remaining screen
//!   time, blocked-category, and allowed-apps checks for
//!   login/lock/launch, reading backend state. Empty
//!   allowed-apps list is documented *unrestricted*; a
//!   non-empty list is an exact-match allowlist. Corrupt
//!   family/policy state fails closed (blocked/denied),
//!   never "no profile"/"unconfigured".
//! * **Troubleshooting** runs real host probes on sync
//!   (settings dir writable, applet state parseable, network
//!   interfaces present, audio devices present, clock sane)
//!   and writes a bounded probe report beside the state file.
//!   Probes observe only; no fix is executed.
//!
//! Modules with no honest offline consumer (Remote,
//! Phone/Modem, Storage Spaces, Optimize, Color) stay
//! state-only; `sync_consumers` adds an explicit note for each
//! so the apply status never implies more than happened.
//! Speech/Explorer Options/Advanced(env) additionally run
//! their round-2 host executors on confirmed write and
//! clear/reset resync (see
//! `settings_applet_backends::applet_host_outcome`). The
//! nine non-applet pages with round-2 host executors
//! (accounts, devices, display, gaming, notifications,
//! personalization, power, sound, system_update) have no
//! backend state file to sync here; their models are
//! reconstructed from persisted overrides and dispatched by
//! `settings_applet_backends::non_applet_host_outcome`,
//! with corrupt overrides refusing the page before any host
//! command runs.

use std::path::{Path, PathBuf};

use crate::settings_applet_backends::{
    load_state, read_bounded_regular, remove_regular, write_atomic_0600, BackendRoots, StateLoad,
    SyncReport,
};

/// Canonical state only when present *and* fully understood
/// (zero skipped lines). Missing, corrupt, and partially
/// corrupt all read as `None` here; safety gates below match
/// on `load_state` directly so corrupt fails closed instead
/// of collapsing into "unconfigured".
fn clean_state_text(roots: &BackendRoots, module: &str) -> Option<String> {
    match load_state(roots, module) {
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => Some(canonical),
        _ => None,
    }
}
use crate::{
    settings_charmap, settings_config_editor, settings_explorer_options, settings_family,
    settings_policy, settings_power_plans,
};

fn crabby_dir(roots: &BackendRoots) -> PathBuf {
    roots.config_home.join("crabby")
}

// ------------------------------------------------------------ config editor

pub fn config_tree_file(roots: &BackendRoots) -> PathBuf {
    crabby_dir(roots).join("config-tree.txt")
}

fn sync_config_editor(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    let settings = settings_config_editor::ConfigEditorSettings::from_text(canonical);
    let mut tree = settings_config_editor::ConfigTree::default();
    let mut protected = 0usize;
    for (path, value) in &settings.tree.entries {
        if settings_config_editor::is_protected(path) {
            protected += 1;
            continue;
        }
        // Entries came through the model parser; set() re-checks
        // path/value rules so a hand-edited state file cannot
        // smuggle an invalid entry into the materialized file.
        if tree.set(path, value.clone()).is_err() {
            protected += 1;
        }
    }
    let path = config_tree_file(roots);
    let mut out = String::from(
        "# Generated by CrabbyFiles Settings (Config Editor).\n\
         # Plain config values other Crabby components may read.\n",
    );
    let export = tree.export();
    if !export.is_empty() {
        out.push_str(&export);
        out.push('\n');
    }
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    report.notes.push(format!(
        "{} config value(s) materialized for consumers",
        tree.entries.len()
    ));
    if protected > 0 {
        report.notes.push(format!(
            "{protected} protected/invalid entr{} not materialized",
            if protected == 1 { "y" } else { "ies" }
        ));
    }
    Ok(())
}

/// Read one materialized config value. Missing/corrupt file or
/// absent key reads as `None`; protected paths are never
/// served from here even if a planted file contains them.
pub fn load_config_value(
    roots: &BackendRoots,
    path: &str,
) -> Option<settings_config_editor::ConfigValue> {
    if settings_config_editor::is_protected(path) || !settings_config_editor::valid_path(path) {
        return None;
    }
    let text = read_bounded_regular(&config_tree_file(roots)).ok()??;
    let (tree, _) = settings_config_editor::ConfigTree::import(&text).ok()?;
    tree.get(path).cloned()
}

// ------------------------------------------------------------ power plans

pub fn power_plan_file(roots: &BackendRoots) -> PathBuf {
    crabby_dir(roots).join("power-plan.txt")
}

fn timeout_line(name: &str, mins: u32) -> String {
    format!("{name}={mins}\n")
}

fn sync_power_plans(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    let (set, _) =
        settings_power_plans::PowerPlanSet::from_text(canonical).map_err(|e| format!("{e:?}"))?;
    let Some(plan) = set.active() else {
        report
            .notes
            .push("no active power plan; nothing synced".into());
        return Ok(());
    };
    let ac = set
        .effective_timeouts(settings_power_plans::PowerSource::Ac)
        .unwrap_or(settings_power_plans::EffectiveTimeouts {
            display_mins: plan.display_timeout_ac_mins,
            sleep_mins: plan.sleep_timeout_ac_mins,
            hibernate_mins: plan.hibernate_timeout_ac_mins,
        });
    let dc = set
        .effective_timeouts(settings_power_plans::PowerSource::Battery)
        .unwrap_or(settings_power_plans::EffectiveTimeouts {
            display_mins: plan.display_timeout_dc_mins,
            sleep_mins: plan.sleep_timeout_dc_mins,
            hibernate_mins: plan.hibernate_timeout_dc_mins,
        });
    // Plan id/name are model-validated; strip anything that
    // could break the line format anyway.
    let clean = |s: &str| s.replace(['\n', '\r', '='], " ");
    let mut out = String::from(
        "# Generated by CrabbyFiles Settings (Power Plans).\n\
         # Timeouts in minutes; 0 means never. Read by the shell idle watcher.\n",
    );
    out.push_str(&format!("plan.id={}\n", clean(&plan.id)));
    out.push_str(&format!("plan.name={}\n", clean(&plan.name)));
    out.push_str(&timeout_line("ac.display_mins", ac.display_mins));
    out.push_str(&timeout_line("ac.sleep_mins", ac.sleep_mins));
    out.push_str(&timeout_line("ac.hibernate_mins", ac.hibernate_mins));
    out.push_str(&timeout_line("dc.display_mins", dc.display_mins));
    out.push_str(&timeout_line("dc.sleep_mins", dc.sleep_mins));
    out.push_str(&timeout_line("dc.hibernate_mins", dc.hibernate_mins));
    let path = power_plan_file(roots);
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    report.notes.push(
        "active plan timeouts synced for the idle watcher; lid/button/processor \
         settings need a privileged helper and are not applied"
            .into(),
    );
    Ok(())
}

/// Effective timeouts for the current power source, from the
/// synced plan file. Falls back to backend state, then to the
/// Balanced defaults, so an idle watcher always gets an answer.
pub fn effective_timeouts_now(
    roots: &BackendRoots,
    on_ac: bool,
) -> settings_power_plans::EffectiveTimeouts {
    let prefix = if on_ac { "ac" } else { "dc" };
    if let Ok(Some(text)) = read_bounded_regular(&power_plan_file(roots)) {
        // The synced file is machine-written with canonical
        // bounded decimals, each key once. Anything else —
        // duplicated key, sign/leading-zero/whitespace form, or
        // a value past the power-plan timeout bound — is not
        // adopted; fall through to backend state/defaults.
        let get = |key: &str| -> Option<u32> {
            let mut values = text
                .lines()
                .filter_map(|l| l.split_once('='))
                .filter(|(k, _)| *k == key)
                .map(|(_, v)| v);
            let v = values.next()?;
            if values.next().is_some() {
                return None;
            }
            if v.is_empty()
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse::<u32>()
                .ok()
                .filter(|mins| *mins <= settings_power_plans::MAX_TIMEOUT_MINS)
        };
        if let (Some(d), Some(s), Some(h)) = (
            get(&format!("{prefix}.display_mins")),
            get(&format!("{prefix}.sleep_mins")),
            get(&format!("{prefix}.hibernate_mins")),
        ) {
            return settings_power_plans::EffectiveTimeouts {
                display_mins: d,
                sleep_mins: s,
                hibernate_mins: h,
            };
        }
    }
    if let Some(text) = clean_state_text(roots, "power_plans") {
        if let Ok((set, _)) = settings_power_plans::PowerPlanSet::from_text(&text) {
            let source = if on_ac {
                settings_power_plans::PowerSource::Ac
            } else {
                settings_power_plans::PowerSource::Battery
            };
            if let Some(t) = set.effective_timeouts(source) {
                return t;
            }
        }
    }
    let plan = settings_power_plans::PowerPlan::default();
    if on_ac {
        settings_power_plans::EffectiveTimeouts {
            display_mins: plan.display_timeout_ac_mins,
            sleep_mins: plan.sleep_timeout_ac_mins,
            hibernate_mins: plan.hibernate_timeout_ac_mins,
        }
    } else {
        settings_power_plans::EffectiveTimeouts {
            display_mins: plan.display_timeout_dc_mins,
            sleep_mins: plan.sleep_timeout_dc_mins,
            hibernate_mins: plan.hibernate_timeout_dc_mins,
        }
    }
}

// ------------------------------------------------------------ explorer options

/// What a shell file view should use for one folder: option
/// toggles merged with remembered per-folder view memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerViewDefaults {
    pub show_hidden_files: bool,
    pub show_file_extensions: bool,
    pub hide_protected_system_files: bool,
    pub single_click_open: bool,
    pub show_nav_pane: bool,
    pub show_preview_pane: bool,
    pub show_details_pane: bool,
    pub search_include_subfolders: bool,
    pub search_system_files: bool,
    pub view_mode: settings_explorer_options::FolderViewMode,
    pub sort_key: settings_explorer_options::SortKey,
    pub ascending: bool,
    /// True when view_mode/sort came from folder memory rather
    /// than the global defaults.
    pub remembered: bool,
}

pub fn explorer_view_defaults(roots: &BackendRoots, folder: &str) -> ExplorerViewDefaults {
    let settings = clean_state_text(roots, "explorer_options")
        .and_then(|t| settings_explorer_options::ExplorerSettings::from_text(&t).ok())
        .map(|(s, _)| s)
        .unwrap_or_default();
    let o = &settings.options;
    let remembered = settings.folder_views.recall(folder);
    ExplorerViewDefaults {
        show_hidden_files: o.show_hidden_files,
        show_file_extensions: o.show_file_extensions,
        hide_protected_system_files: o.hide_protected_system_files,
        single_click_open: o.single_click_open,
        show_nav_pane: o.show_nav_pane,
        show_preview_pane: o.show_preview_pane,
        show_details_pane: o.show_details_pane,
        search_include_subfolders: o.search_include_subfolders,
        search_system_files: o.search_system_files,
        view_mode: remembered
            .map(|e| e.view_mode)
            .unwrap_or(settings_explorer_options::FolderViewMode::Details),
        sort_key: remembered
            .map(|e| e.sort_key)
            .unwrap_or(settings_explorer_options::SortKey::Name),
        ascending: remembered.map(|e| e.ascending).unwrap_or(true),
        remembered: remembered.is_some(),
    }
}

// ------------------------------------------------------------ charmap

pub fn clipboard_seam_file(roots: &BackendRoots) -> PathBuf {
    crabby_dir(roots).join("clipboard-copy.txt")
}

fn sync_charmap(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    // Counted parse: canonical text must be fully understood;
    // a partially corrupt buffer never reaches the seam.
    let (settings, skipped) = settings_charmap::CharmapSettings::from_text_counted(canonical)?;
    if skipped > 0 {
        return Err(format!(
            "charmap state is partially corrupt ({skipped} dropped line(s)/token(s)); \
             clipboard seam not written"
        ));
    }
    let path = clipboard_seam_file(roots);
    if settings.copy_buffer.is_empty() {
        if remove_regular(&path)? {
            report.external.push(path);
            report
                .notes
                .push("copy buffer cleared; clipboard seam removed".into());
        }
        return Ok(());
    }
    write_atomic_0600(&path, &settings.copy_buffer)?;
    report.external.push(path);
    report.notes.push(
        "copy buffer written to the clipboard seam file; the system clipboard \
         is not driven from Settings"
            .into(),
    );
    Ok(())
}

// ------------------------------------------------------------ policy

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyGate {
    /// Policy enabled; carries the choice/number value if any.
    Allowed(Option<String>),
    /// Policy explicitly disabled.
    Denied,
    /// Not configured in either scope, or unknown policy id.
    Unconfigured,
}

pub fn policy_gate(roots: &BackendRoots, id: &str) -> PolicyGate {
    if settings_policy::policy_def(id).is_none() {
        return PolicyGate::Unconfigured;
    }
    // Fail closed: a corrupt or partially-corrupt policy
    // file is Denied, never Unconfigured (which agent access
    // reads as allowed). Only a genuinely missing file is
    // unconfigured.
    let text = match load_state(roots, "policy") {
        StateLoad::Missing => return PolicyGate::Unconfigured,
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => canonical,
        StateLoad::Present { .. } | StateLoad::Corrupt(_) => return PolicyGate::Denied,
    };
    let settings = settings_policy::PolicySettings::from_text(&text);
    match settings.set.effective(id).0 {
        settings_policy::PolicyState::Enabled(v) => PolicyGate::Allowed(v),
        settings_policy::PolicyState::Disabled => PolicyGate::Denied,
        settings_policy::PolicyState::NotConfigured => PolicyGate::Unconfigured,
    }
}

/// `agent.access` gate: an explicit Disabled denies, and so
/// does corrupt policy state (fail closed); only a missing/
/// unconfigured policy keeps today's confirmation-gated
/// behaviour.
pub fn agent_access_allowed(roots: &BackendRoots) -> bool {
    policy_gate(roots, "agent.access") != PolicyGate::Denied
}

// ------------------------------------------------------------ family

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FamilyDecision {
    /// No such child profile; family controls do not apply.
    NoProfile,
    Allowed {
        remaining_mins: Option<u32>,
    },
    Bedtime,
    ScreenTimeExhausted,
    CategoryBlocked(String),
}

/// Full launch decision, including the cases the legacy
/// [`FamilyDecision`] enum cannot express. New consumers
/// should use this (via [`family_launch_decision`]) so a
/// corrupt state file and an app-allowlist refusal are
/// distinguishable from bedtime/screen-time blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FamilyLaunchDecision {
    NoProfile,
    Allowed {
        remaining_mins: Option<u32>,
    },
    Bedtime,
    ScreenTimeExhausted,
    CategoryBlocked(String),
    /// Non-empty allowed-apps list and `app` is not on it.
    AppNotAllowed(String),
    /// Family state exists but is corrupt/partially corrupt;
    /// fail closed with the reason.
    CorruptState(String),
}

fn family_decision_inner(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    used_mins: u32,
    category: Option<&str>,
    app: Option<&str>,
) -> FamilyLaunchDecision {
    // Fail closed: corrupt family state must never become
    // NoProfile/unrestricted. Only a missing file means no
    // family controls were ever configured.
    let text = match load_state(roots, "family") {
        StateLoad::Missing => return FamilyLaunchDecision::NoProfile,
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => canonical,
        StateLoad::Present { skipped, .. } => {
            return FamilyLaunchDecision::CorruptState(format!(
                "family state partially corrupt ({skipped} line(s) dropped by the parser)"
            ));
        }
        StateLoad::Corrupt(reason) => return FamilyLaunchDecision::CorruptState(reason),
    };
    let Ok((settings, 0)) = settings_family::FamilySettings::from_text(&text) else {
        return FamilyLaunchDecision::CorruptState("family state did not parse cleanly".into());
    };
    let Some(profile) = settings.child(child) else {
        return FamilyLaunchDecision::NoProfile;
    };
    if profile.is_within_bedtime(hour) {
        return FamilyLaunchDecision::Bedtime;
    }
    let remaining = profile.remaining_minutes(used_mins);
    if remaining == Some(0) {
        return FamilyLaunchDecision::ScreenTimeExhausted;
    }
    if let Some(cat) = category {
        if profile.is_category_blocked(cat) {
            return FamilyLaunchDecision::CategoryBlocked(cat.to_string());
        }
    }
    // Allowed-apps enforcement: a non-empty list is an
    // exact-match allowlist; empty is documented
    // unrestricted (see ChildProfile::is_app_allowed).
    if let Some(app) = app {
        if !profile.is_app_allowed(app) {
            return FamilyLaunchDecision::AppNotAllowed(app.to_string());
        }
    }
    FamilyLaunchDecision::Allowed {
        remaining_mins: remaining,
    }
}

/// Launch decision for one child launching `app` at `hour`
/// with backend-supplied `used_mins` today and an optional
/// app category. Bedtime wins over screen time; both win
/// over category and allowed-apps checks. Corrupt family
/// state fails closed as [`FamilyLaunchDecision::CorruptState`].
///
/// Wiring note: the current login/session consumers
/// (`family_usage::family_decision_now`, `family_gate`,
/// `family_session`) pass only a category, no app identity,
/// so allowed-apps enforcement reaches them only once they
/// thread the launched app through to this API.
pub fn family_launch_decision(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    used_mins: u32,
    category: Option<&str>,
    app: &str,
) -> FamilyLaunchDecision {
    family_decision_inner(roots, child, hour, used_mins, category, Some(app))
}

/// Login/lock decision for one child at `hour` (0..=23) with
/// backend-supplied `used_mins` today and an optional app
/// category being launched. Bedtime wins over screen time;
/// both win over category checks.
///
/// Fail-closed compatibility mapping: this legacy enum has
/// no corrupt-state variant (external consumers match it
/// exhaustively), so corrupt family state maps to
/// `Bedtime` — blocked, never `NoProfile`/unrestricted.
/// Use [`family_launch_decision`] for the explicit reason
/// and for allowed-apps enforcement.
pub fn family_decision(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    used_mins: u32,
    category: Option<&str>,
) -> FamilyDecision {
    match family_decision_inner(roots, child, hour, used_mins, category, None) {
        FamilyLaunchDecision::NoProfile => FamilyDecision::NoProfile,
        FamilyLaunchDecision::Allowed { remaining_mins } => {
            FamilyDecision::Allowed { remaining_mins }
        }
        FamilyLaunchDecision::Bedtime | FamilyLaunchDecision::CorruptState(_) => {
            FamilyDecision::Bedtime
        }
        FamilyLaunchDecision::ScreenTimeExhausted => FamilyDecision::ScreenTimeExhausted,
        FamilyLaunchDecision::CategoryBlocked(cat) => FamilyDecision::CategoryBlocked(cat),
        // Unreachable without an app argument; blocked if
        // that ever changes.
        FamilyLaunchDecision::AppNotAllowed(app) => FamilyDecision::CategoryBlocked(app),
    }
}

// ------------------------------------------------------------ troubleshoot probes

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeResult {
    pub id: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Injectable probe roots so tests use fixture trees.
#[derive(Clone, Debug)]
pub struct ProbeRoots {
    pub net_dir: PathBuf,
    pub asound_dir: PathBuf,
}

impl Default for ProbeRoots {
    fn default() -> Self {
        ProbeRoots {
            net_dir: PathBuf::from("/sys/class/net"),
            asound_dir: PathBuf::from("/proc/asound"),
        }
    }
}

fn dir_entries_bounded(dir: &Path, cap: usize) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if names.len() >= cap {
                break;
            }
            names.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    names
}

/// Observe-only host probes for the troubleshooting flows.
/// Every probe is bounded and read-only; a missing subsystem
/// reports not-ok with the reason, never an invented pass.
pub fn run_probes(roots: &BackendRoots, probe: &ProbeRoots) -> Vec<ProbeResult> {
    let mut out = Vec::new();
    // Settings state dir exists and is a plain directory.
    let state_ok = std::fs::symlink_metadata(&roots.state_dir)
        .map(|md| md.is_dir() && !md.file_type().is_symlink())
        .unwrap_or(false);
    out.push(ProbeResult {
        id: "settings-state-dir",
        ok: state_ok,
        detail: if state_ok {
            format!("{} is a plain directory", roots.state_dir.display())
        } else {
            format!(
                "{} missing or not a plain directory",
                roots.state_dir.display()
            )
        },
    });
    // Every applet state file present parses through its model.
    let mut bad: Vec<&str> = Vec::new();
    let mut present = 0usize;
    for module in crate::settings_applet_backends::APPLET_BACKEND_MODULES {
        match load_state(roots, module) {
            StateLoad::Missing => {}
            StateLoad::Present { skipped: 0, .. } => present += 1,
            // Corrupt or partially corrupt counts as present
            // and unparseable, never as absent.
            StateLoad::Present { .. } | StateLoad::Corrupt(_) => {
                present += 1;
                bad.push(module);
            }
        }
    }
    out.push(ProbeResult {
        id: "applet-state-parse",
        ok: bad.is_empty(),
        detail: if bad.is_empty() {
            format!("{present} applet state file(s) parse")
        } else {
            format!("unparseable applet state: {}", bad.join(", "))
        },
    });
    // Network interfaces (excluding loopback).
    let ifaces: Vec<String> = dir_entries_bounded(&probe.net_dir, 64)
        .into_iter()
        .filter(|n| n != "lo")
        .collect();
    out.push(ProbeResult {
        id: "network-interfaces",
        ok: !ifaces.is_empty(),
        detail: if ifaces.is_empty() {
            "no non-loopback network interface found".into()
        } else {
            format!("interfaces: {}", ifaces.join(", "))
        },
    });
    // Audio: ALSA card entries under /proc/asound.
    let cards: Vec<String> = dir_entries_bounded(&probe.asound_dir, 64)
        .into_iter()
        .filter(|n| n.starts_with("card"))
        .collect();
    out.push(ProbeResult {
        id: "audio-devices",
        ok: !cards.is_empty(),
        detail: if cards.is_empty() {
            "no ALSA sound card found".into()
        } else {
            format!("sound cards: {}", cards.join(", "))
        },
    });
    // Clock sanity: system time after 2020-01-01.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    out.push(ProbeResult {
        id: "clock-sane",
        ok: now > 1_577_836_800,
        detail: format!("unix time {now}"),
    });
    out
}

pub fn probe_report_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("troubleshoot-probes.txt")
}

fn sync_troubleshoot(roots: &BackendRoots, report: &mut SyncReport) -> Result<(), String> {
    let probes = run_probes(roots, &ProbeRoots::default());
    let mut out = String::from(
        "# Generated by CrabbyFiles Settings (Troubleshooting probes).\n\
         # Observe-only; no fix was executed.\n",
    );
    for p in &probes {
        out.push_str(&format!(
            "{}={} {}\n",
            p.id,
            if p.ok { "ok" } else { "problem" },
            p.detail.replace('\n', " ")
        ));
    }
    let path = probe_report_file(roots);
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    let problems = probes.iter().filter(|p| !p.ok).count();
    report.notes.push(format!(
        "{} host probe(s) run, {} problem(s) found; no fix executed",
        probes.len(),
        problems
    ));
    Ok(())
}

// ------------------------------------------------------------ dispatch

/// Round-2 consumer sync, called from `sync_module` after the
/// state file is persisted. Modules without an honest offline
/// consumer get an explicit state-only note.
pub fn sync_consumers(
    roots: &BackendRoots,
    module: &str,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    match module {
        "config_editor" => sync_config_editor(roots, canonical, report),
        "power_plans" => sync_power_plans(roots, canonical, report),
        "charmap" => sync_charmap(roots, canonical, report),
        "troubleshooting" => sync_troubleshoot(roots, report),
        "explorer_options" => {
            report.notes.push(
                "consumed by shell file views via explorer_view_defaults; host file-manager \
                 preferences applied by the round-2 executor on confirmed write/clear"
                    .into(),
            );
            Ok(())
        }
        "policy" => {
            report
                .notes
                .push("consumed via policy_gate; agent-facade wiring still owed".into());
            Ok(())
        }
        "family" => {
            report
                .notes
                .push("consumed via family_decision for login/lock; usage tracking owed".into());
            Ok(())
        }
        "remote" => {
            report
                .notes
                .push("remote host not enabled; state only (plan/session validation in settings_applet_probes; no host service driven)".into());
            Ok(())
        }
        "speech" => {
            report.notes.push(
                "no recognition engine (voice inventory/calibration plan in \
                 settings_applet_probes); platform screen-reader switch applied by the \
                 round-2 executor on confirmed write/clear"
                    .into(),
            );
            Ok(())
        }
        "phone_modem" => {
            report
                .notes
                .push("modem not enumerated or driven; state only (inventory parser/dial plan in settings_applet_probes)".into());
            Ok(())
        }
        "storage_spaces" => {
            report
                .notes
                .push("pool not created (needs privileged helper); state only (pool plan in settings_applet_plans)".into());
            Ok(())
        }
        "optimize" => {
            report
                .notes
                .push("trim/defrag not run (needs privileged helper); state only (eligibility plan in settings_applet_plans)".into());
            Ok(())
        }
        // Shell-next17 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "sound" => {
            report.notes.push(
                "sound prefs stored; PulseAudio/PipeWire host leg applies volume/mute/spatial, mic privacy enforcement is the portal/backend leg"
                    .into(),
            );
            Ok(())
        }
        "power" => {
            report.notes.push(
                "power prefs stored; profile/timeout/button host legs (power-profiles-daemon, logind) not driven from here, nothing sleeps or shuts down"
                    .into(),
            );
            Ok(())
        }
        "notifications" => {
            report.notes.push(
                "notification/focus prefs stored; delivery decision is the shared model, daemon enforcement leg still owed"
                    .into(),
            );
            Ok(())
        }
        "devices" => {
            report.notes.push(
                "device prefs stored; no pairing/connecting/printing/scanning is performed, inventory is sysfs read-only"
                    .into(),
            );
            Ok(())
        }
        // Shell-next18 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "update" => {
            report.notes.push(
                "update/recovery prefs stored; package-manager/update backend leg not driven from here, nothing is checked, installed, restarted or reset"
                    .into(),
            );
            Ok(())
        }
        "apps" => {
            report.notes.push(
                "apps/defaults records stored; default-apps registry/xdg-mime host leg not driven from here, nothing is installed or uninstalled"
                    .into(),
            );
            Ok(())
        }
        "display" => {
            report.notes.push(
                "display/graphics prefs stored; compositor/display host leg not driven from here, nothing is reconfigured"
                    .into(),
            );
            Ok(())
        }
        "accounts" => {
            report.notes.push(
                "accounts/sign-in prefs stored; accountsservice/logind host leg not driven from here, no account or credential is changed"
                    .into(),
            );
            Ok(())
        }
        // Shell-next19 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "personalization" => {
            report.notes.push(
                "personalization prefs stored; compositor/theming host leg not driven from here, nothing is repainted"
                    .into(),
            );
            Ok(())
        }
        "network" => {
            report.notes.push(
                "network prefs stored; NetworkManager/wpa_supplicant host leg not driven from here, nothing is connected or broadcast and no password is stored"
                    .into(),
            );
            Ok(())
        }
        "time_language" => {
            report.notes.push(
                "time/language prefs stored; timedate/locale/keyboard host legs not driven from here, the clock and layouts are unchanged"
                    .into(),
            );
            Ok(())
        }
        "privacy_security" => {
            report.notes.push(
                "privacy prefs stored; privacy-portal enforcement host leg not driven from here, no permission is enforced and no telemetry is collected"
                    .into(),
            );
            Ok(())
        }
        // Shell-next20 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "gaming" => {
            report.notes.push(
                "gaming prefs stored; game-mode/overlay/capture/controller host legs not driven from here, nothing is launched or recorded"
                    .into(),
            );
            Ok(())
        }
        "accessibility" => {
            report.notes.push(
                "accessibility prefs stored; magnifier/filter/narrator/caption host legs not driven from here, nothing is magnified, filtered or spoken"
                    .into(),
            );
            Ok(())
        }
        "multitasking" => {
            report.notes.push(
                "multitasking prefs stored; compositor snap/tiling/desktop host leg not driven from here, no window is moved"
                    .into(),
            );
            Ok(())
        }
        "input" => {
            report.notes.push(
                "input prefs stored; libinput/compositor input host leg not driven from here, no device is reconfigured"
                    .into(),
            );
            Ok(())
        }
        // Shell-next21 grouped surfaces: state only here; the
        // surface outcome names the owed host leg. Cleanup,
        // remote and casting never execute from settings.
        "storage" => {
            report.notes.push(
                "storage prefs stored; cleanup is preview only and nothing was deleted, trimmed or pooled"
                    .into(),
            );
            Ok(())
        }
        "fonts_text"
        | "colour_effects"
        | "speech_typing"
        | "remote_casting"
        | "storage_maintenance"
        | "advanced_system" => {
            report.notes.push(
                "grouped surface prefs stored; host legs not driven from here, nothing was installed, spoken, connected, cast or deleted"
                    .into(),
            );
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_applet_backends::sync_module;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletcons-{tag}-{}-{}",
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

    fn seed(roots: &BackendRoots, module: &str, text: &str) {
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(roots, module),
            text,
        )
        .unwrap();
    }

    #[test]
    fn config_editor_materializes_non_protected_and_reads_back() {
        let r = roots("config");
        let mut s = settings_config_editor::ConfigEditorSettings::default();
        s.tree
            .set(
                "shell.accent",
                settings_config_editor::ConfigValue::Str("teal".into()),
            )
            .unwrap();
        s.tree.seed(
            "system.hostname",
            settings_config_editor::ConfigValue::Str("secret-host".into()),
        );
        // Seeded protected values are not persisted
        // (proof18): export excludes them, so our own state
        // syncs clean and the protected value never leaks.
        assert!(!s.to_text().contains("secret-host"));
        seed(&r, "config_editor", &s.to_text());
        // A hand-planted protected entry in the state file
        // is still a line the parser drops: sync refuses to
        // overwrite partially-corrupt state.
        seed(
            &r,
            "config_editor",
            "config_editor.show_protected=true\nsystem.hostname=str:secret-host\n",
        );
        let err = sync_module(&r, "config_editor", &[]).expect_err("protected entry refuses");
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert!(!config_tree_file(&r).exists());
        // After explicit reset, clean state syncs and
        // materializes non-protected values only.
        crate::settings_applet_backends::reset_module_state(&r, "config_editor").unwrap();
        let mut clean = settings_config_editor::ConfigEditorSettings::default();
        clean
            .tree
            .set(
                "shell.accent",
                settings_config_editor::ConfigValue::Str("teal".into()),
            )
            .unwrap();
        seed(&r, "config_editor", &clean.to_text());
        let report = sync_module(&r, "config_editor", &[]).expect("sync");
        let text = std::fs::read_to_string(config_tree_file(&r)).unwrap();
        assert!(text.contains("shell.accent"), "{text}");
        assert!(!text.contains("secret-host"), "{text}");
        let _ = &report;
        assert_eq!(
            load_config_value(&r, "shell.accent"),
            Some(settings_config_editor::ConfigValue::Str("teal".into()))
        );
        assert_eq!(load_config_value(&r, "system.hostname"), None);
        assert_eq!(load_config_value(&r, "shell.missing"), None);
    }

    #[test]
    fn power_plans_sync_and_timeout_readback() {
        let r = roots("power");
        let mut set = settings_power_plans::PowerPlanSet::default();
        set.set_active("performance").unwrap();
        seed(&r, "power_plans", &set.to_text());
        let report = sync_module(&r, "power_plans", &[]).expect("sync");
        assert!(report.notes.iter().any(|n| n.contains("not applied")));
        let text = std::fs::read_to_string(power_plan_file(&r)).unwrap();
        assert!(text.contains("plan.id=performance"), "{text}");
        let ac = effective_timeouts_now(&r, true);
        let perf = settings_power_plans::PowerPlan::performance();
        assert_eq!(ac.display_mins, perf.display_timeout_ac_mins);
        // Corrupt plan file falls back to backend state.
        std::fs::write(power_plan_file(&r), "garbage\n").unwrap();
        assert_eq!(effective_timeouts_now(&r, true), ac);
        // No state at all falls back to Balanced defaults.
        let r2 = roots("power2");
        assert_eq!(
            effective_timeouts_now(&r2, false).sleep_mins,
            settings_power_plans::PowerPlan::default().sleep_timeout_dc_mins
        );
    }

    #[test]
    fn explorer_defaults_merge_toggles_and_folder_memory() {
        let r = roots("explorer");
        let mut s = settings_explorer_options::ExplorerSettings::default();
        s.options.show_hidden_files = true;
        s.folder_views
            .remember(
                "/home/user/Pictures",
                settings_explorer_options::FolderViewMode::Icons,
                settings_explorer_options::SortKey::DateModified,
                false,
            )
            .unwrap();
        seed(&r, "explorer_options", &s.to_text());
        let d = explorer_view_defaults(&r, "/home/user/Pictures");
        assert!(d.show_hidden_files);
        assert!(d.remembered);
        assert_eq!(
            d.view_mode,
            settings_explorer_options::FolderViewMode::Icons
        );
        assert!(!d.ascending);
        let other = explorer_view_defaults(&r, "/home/user");
        assert!(!other.remembered);
        assert!(other.show_hidden_files);
    }

    #[test]
    fn charmap_copy_seam_written_and_cleared() {
        let r = roots("charmap");
        let mut s = settings_charmap::CharmapSettings::default();
        s.pick('Ω').unwrap();
        seed(&r, "charmap", &s.to_text());
        let report = sync_module(&r, "charmap", &[]).expect("sync");
        assert_eq!(
            std::fs::read_to_string(clipboard_seam_file(&r)).unwrap(),
            "Ω"
        );
        assert!(report.notes.iter().any(|n| n.contains("system clipboard")));
        seed(
            &r,
            "charmap",
            &settings_charmap::CharmapSettings::default().to_text(),
        );
        sync_module(&r, "charmap", &[]).expect("sync2");
        assert!(!clipboard_seam_file(&r).exists());
    }

    #[test]
    fn policy_gate_computer_scope_wins_and_agent_gate() {
        let r = roots("policy");
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Unconfigured);
        assert!(agent_access_allowed(&r));
        let mut s = settings_policy::PolicySettings::default();
        s.set
            .set(
                settings_policy::PolicyScope::User,
                "agent.access",
                settings_policy::PolicyState::Enabled(None),
            )
            .unwrap();
        s.set
            .set(
                settings_policy::PolicyScope::Computer,
                "agent.access",
                settings_policy::PolicyState::Disabled,
            )
            .unwrap();
        seed(&r, "policy", &s.to_text());
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Denied);
        assert!(!agent_access_allowed(&r));
        assert_eq!(policy_gate(&r, "no.such.policy"), PolicyGate::Unconfigured);
    }

    #[test]
    fn family_decision_bedtime_screen_time_category() {
        let r = roots("family");
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::NoProfile
        );
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(settings_family::BedtimeWindow::new(20, 7).unwrap());
        kid.blocked_categories = vec!["games".into()];
        s.add_child(kid).unwrap();
        seed(&r, "family", &s.to_text());
        assert_eq!(
            family_decision(&r, "Kid", 21, 0, None),
            FamilyDecision::Bedtime
        );
        assert_eq!(
            family_decision(&r, "Kid", 12, 60, None),
            FamilyDecision::ScreenTimeExhausted
        );
        assert_eq!(
            family_decision(&r, "Kid", 12, 10, Some("games")),
            FamilyDecision::CategoryBlocked("games".into())
        );
        assert_eq!(
            family_decision(&r, "Kid", 12, 10, Some("school")),
            FamilyDecision::Allowed {
                remaining_mins: Some(50)
            }
        );
    }

    #[test]
    fn probes_observe_fixture_trees_and_report_written() {
        let r = roots("probes");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let base = r.state_dir.parent().unwrap().to_path_buf();
        let net = base.join("net");
        let asound = base.join("asound");
        std::fs::create_dir_all(net.join("lo")).unwrap();
        std::fs::create_dir_all(net.join("eth0")).unwrap();
        std::fs::create_dir_all(asound.join("card0")).unwrap();
        let probes = run_probes(
            &r,
            &ProbeRoots {
                net_dir: net,
                asound_dir: asound,
            },
        );
        assert!(probes.iter().all(|p| p.ok), "{probes:?}");
        // Empty fixture: network/audio report problems honestly.
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let probes = run_probes(
            &r,
            &ProbeRoots {
                net_dir: empty.clone(),
                asound_dir: empty,
            },
        );
        assert!(probes.iter().any(|p| p.id == "network-interfaces" && !p.ok));
        assert!(probes.iter().any(|p| p.id == "audio-devices" && !p.ok));
        // Sync writes the report beside the state file.
        let report = sync_module(&r, "troubleshooting", &[]).expect("sync");
        assert!(probe_report_file(&r).exists());
        assert!(report.notes.iter().any(|n| n.contains("no fix executed")));
    }

    #[test]
    fn state_only_modules_say_so() {
        let r = roots("stateonly");
        for module in ["remote", "phone_modem", "storage_spaces", "optimize"] {
            let report = sync_module(&r, module, &[]).expect("sync");
            assert!(
                report.notes.iter().any(|n| n.contains("state only")),
                "{module}: {:?}",
                report.notes
            );
            assert!(report.external.is_empty(), "{module}");
        }
        // Speech is no longer state-only: its note names the
        // round-2 host executor leg and the missing engine.
        let report = sync_module(&r, "speech", &[]).expect("sync speech");
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("no recognition engine") && n.contains("round-2 executor")),
            "{:?}",
            report.notes
        );
        assert!(report.external.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_consumer_target_refused_victim_intact() {
        let r = roots("symlink");
        std::fs::create_dir_all(crabby_dir(&r)).unwrap();
        let victim = r.config_home.join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        std::os::unix::fs::symlink(&victim, config_tree_file(&r)).unwrap();
        assert!(sync_module(&r, "config_editor", &[]).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;
    use crate::settings_applet_backends::sync_module;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletcons-int-{tag}-{}-{}",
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
        std::fs::write(crate::settings_applet_backends::state_file(r, module), text).unwrap();
    }

    #[test]
    fn corrupt_policy_fails_closed_missing_unconfigured() {
        let r = roots("polcorrupt");
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Unconfigured);
        assert!(agent_access_allowed(&r));
        seed(&r, "policy", "policy.computer.agent.access=banana\n");
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Denied);
        assert!(!agent_access_allowed(&r));
        // Oversize policy file also denies.
        seed(&r, "policy", &"x".repeat(200_000));
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Denied);
        assert!(!agent_access_allowed(&r));
    }

    #[test]
    fn corrupt_family_fails_closed_missing_no_profile() {
        let r = roots("famcorrupt");
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::NoProfile
        );
        seed(
            &r,
            "family",
            "family.child=Kid:under-13:60:20-7:true:true::games\ngarbage\n",
        );
        // Partially corrupt: blocked, never NoProfile.
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::Bedtime
        );
        assert!(matches!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Paint"),
            FamilyLaunchDecision::CorruptState(_)
        ));
        seed(&r, "family", &"x".repeat(300_000));
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::Bedtime
        );
    }

    #[test]
    fn allowed_apps_enforced_on_launch() {
        let r = roots("apps");
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        seed(&r, "family", &s.to_text());
        assert!(matches!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Paint"),
            FamilyLaunchDecision::Allowed { .. }
        ));
        assert_eq!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Browser"),
            FamilyLaunchDecision::AppNotAllowed("Browser".into())
        );
        // Empty list = unrestricted.
        let mut s2 = settings_family::FamilySettings::default();
        s2.add_child(
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Teen).unwrap(),
        )
        .unwrap();
        seed(&r, "family", &s2.to_text());
        assert!(matches!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Browser"),
            FamilyLaunchDecision::Allowed { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_seam_removal_refuses_symlinked_parent() {
        let r = roots("clip");
        let victim_dir = r.config_home.join("victim");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("clipboard-copy.txt"), "keep").unwrap();
        std::fs::create_dir_all(&r.config_home).unwrap();
        std::os::unix::fs::symlink(&victim_dir, crabby_dir(&r)).unwrap();
        // Empty copy buffer -> seam removal attempt must
        // refuse through the symlinked parent, victim intact.
        assert!(sync_module(&r, "charmap", &[]).is_err());
        assert_eq!(
            std::fs::read_to_string(victim_dir.join("clipboard-copy.txt")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fontconfig_removal_refuses_symlinked_parent() {
        let r = roots("fontlink");
        let victim_dir = r.config_home.join("victim");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("50-crabby-hidden.conf"), "keep").unwrap();
        let conf_d = r.config_home.join("fontconfig/conf.d");
        std::fs::create_dir_all(conf_d.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &conf_d).unwrap();
        // No hidden fonts -> removal attempt refuses.
        assert!(sync_module(&r, "fonts", &[]).is_err());
        assert_eq!(
            std::fs::read_to_string(victim_dir.join("50-crabby-hidden.conf")).unwrap(),
            "keep"
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletcons-proof15-{tag}-{}-{}",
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

    fn seed_synced(roots: &BackendRoots, text: &str) {
        let path = power_plan_file(roots);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn proof15_synced_power_timeout_garbage_not_adopted() {
        // The synced plan file is only ever written with bounded
        // canonical timeouts; absurd, duplicated, or non-canonical
        // values in it must not be adopted by the idle watcher.
        let r = roots("huge");
        seed_synced(
            &r,
            "ac.display_mins=15\nac.sleep_mins=4294967295\nac.hibernate_mins=0\n",
        );
        assert_ne!(
            effective_timeouts_now(&r, true).sleep_mins,
            4294967295,
            "absurd synced sleep timeout adopted"
        );
        let r = roots("duplicate");
        seed_synced(
            &r,
            "ac.display_mins=15\nac.sleep_mins=4294967295\nac.sleep_mins=30\n\
             ac.hibernate_mins=0\n",
        );
        assert_ne!(
            effective_timeouts_now(&r, true).sleep_mins,
            4294967295,
            "duplicated synced sleep timeout adopted"
        );
        let r = roots("noncanonical");
        seed_synced(
            &r,
            "ac.display_mins=11\nac.sleep_mins=+30\nac.hibernate_mins=12\n",
        );
        let got = effective_timeouts_now(&r, true);
        assert_ne!(
            (got.display_mins, got.sleep_mins, got.hibernate_mins),
            (11, 30, 12),
            "non-canonical synced timeouts adopted"
        );
    }
}
