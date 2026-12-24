//! Adapters for the shell, Settings, the seven system tools
//! (devmgr/diskmgr/eventviewer/services/firewall/security/
//! recovery) and the shell-adjacent apps (notifications, search,
//! quicksettings, launcher, widgets, wm).
//!
//! Security stance, same as [`crate::apps`]: the bus gate
//! (deny-by-default grants + host confirmation) is the deciding
//! layer, so facades are constructed with control allowed and
//! confirmation required, and the bus-resolved `confirmed` flag
//! is passed through. Capability restrictions the bus cannot
//! express stay off in the adapter and are described honestly in
//! the descriptor: shell sensitive-clipboard/screenshot, search
//! clipboard, launcher discovered-app launch, wm close, and
//! Settings writes while Privacy > Agent access is off.
//!
//! Agent arguments never carry authority: `actor`,
//! `permissions`, `confirmed` (or the transport's `_confirmed` /
//! `_dry_run`) inside `args` are rejected, not ignored. Actor and
//! confirmation are resolved by the host/transport only.
//!
//! Sealed facades stay sealed: firewall requests return a plan
//! and execute nothing, recovery execute/restore/reset/write are
//! not registered at all, diskmgr destructive kinds are refused
//! by the facade, and eventviewer system-log clearing always
//! refuses. Auth/login/lock live in [`crate::auth_status`]:
//! read-only status/catalog/policy only, with unlock, sign-in
//! and credential verbs registered `available: false` so they
//! can never be granted or confirmed into existence.
//!
//! State honesty: system tools read the live machine where their
//! facade does (device/service/disk/firewall/event/security/
//! recovery discovery). Shell-adjacent adapters hold in-process
//! state (empty/default unless the host constructs the adapter
//! with live state via `new`); mutations then affect that state
//! only, which each descriptor says.

use std::collections::BTreeSet;

use crate::bus::{
    arg_bool, arg_str, arg_u64, classify, opt_arr, opt_bool, opt_bool_opt, opt_f64, opt_i64,
    opt_str, opt_str_arr as strs_arg, opt_u64, schema, ActionDescriptor, BusError, CallOutcome,
    Registry, SemanticApp, UndoToken,
};
use crate::json::Json;

fn desc(
    app: &str,
    name: &str,
    description: &str,
    mutates: bool,
    requires_confirmation: bool,
    input_schema: Json,
) -> ActionDescriptor {
    // Descriptor copy matches enforcement: a host-confirmation-
    // only verb says client-asserted confirmation is not enough.
    let description = if is_host_confirmation_only(app, name) {
        format!(
            "{description} (host confirmation only; client-asserted confirmation is not accepted)"
        )
    } else {
        description.to_string()
    };
    ActionDescriptor {
        id: format!("{app}.{name}"),
        app: app.to_string(),
        name: name.to_string(),
        description,
        mutates,
        requires_confirmation,
        available: !is_unavailable(app, name),
        sensitive: is_sensitive(app, name),
        host_confirmation_only: is_host_confirmation_only(app, name),
        input_schema,
    }
}

/// Verbs that always refuse: listed, never grantable.
fn is_unavailable(app: &str, name: &str) -> bool {
    matches!((app, name), ("eventviewer", "clear_system_logs"))
}

/// Sensitive reads: excluded from `readonly`, audit-redacted.
/// Notification titles/bodies and window titles are personal
/// content (lock-screen notification reading is unavailable
/// and never grantable, so listing them cannot stay a
/// `readonly` capability), and `settings.list` returns values,
/// so it must not launder the sensitive `settings.get`.
fn is_sensitive(app: &str, name: &str) -> bool {
    matches!(
        (app, name),
        (
            "shell",
            "get_clipboard"
                | "list_clipboard"
                | "request_screenshot"
                | "list_notifications"
                // Unified search returns settings labels/links and
                // the installed-apps inventory: same disclosure
                // class as settings.search / search.query, never
                // a readonly freebie.
                | "search_overlay"
                // Leap-12 Start federation returns the same
                // apps/settings/commands inventory class as
                // search_overlay. (plan_start_history_forget
                // is steps/counts only, plain read.)
                | "start_search_federation"
                // Grant state + recent-access usage history:
                // sensitive even without paths/content.
                | "privacy_overview"
                | "list_app_permissions"
                | "recent_permission_access"
                // Layout names/descriptions/app inventory and
                // title matchers are user data.
                | "list_workspace_layouts"
                | "diff_workspace_layouts"
                | "export_workspace_layouts"
                // Settings bundle export carries values (sensitive
                // keys excluded by the exporter); import/profile
                // plans name keys and profiles. Same class as
                // settings.export / settings.plan_import.
                | "export_settings_bundle"
                | "plan_settings_import"
                | "plan_profile_migration"
                // Leap-13 session snapshot verbs name the
                // user's apps (crash-loop / restore waves),
                // same inventory class as workspace layouts.
                // Window titles are withheld at the bus.
                | "assess_session_health"
                | "plan_session_restore"
                // Leap-14 digest plan carries notification
                // ids/apps/truncated titles, like
                // list_notifications. (validate_digest_policy
                // is caller-supplied policy only, plain read.)
                | "plan_notification_digest"
                // Shell surfaces: Start/tray state is the app
                // inventory + routine class; notification groups
                // name apps/titles like list_notifications.
                | "start_state"
                | "tray_state"
                | "notification_groups"
                // Desktop file names, window titles and agenda
                // event titles are personal content/routine.
                | "desktop_state"
                | "window_state"
                | "tray_status"
                // Taskbar pins name apps + jump recents are
                // recent paths; digest state reveals routine.
                | "taskbar_pins"
                | "digest_state"
                // Saved-session counts/health reveal routine
                // (when the desktop was last used, crash loops).
                | "session_state"
                // Shell-next15: quick/idle reveal routine;
                // switcher tiles carry titles; audit entries
                // name actors/policies/values.
                | "quick_state"
                | "switcher_state"
                | "idle_state"
                | "policy_audit_state"
                // Shell-next16: child profiles/limits and
                // search privacy prefs are personal; policy
                // state and plan previews are plain reads
                // (catalog + caller-supplied facts only).
                | "family_state"
                | "search_prefs_state"
                // Shell-next17: mic grants/app mixer, battery
                // routine, focus profiles, device inventory are
                // personal/device data.
                | "sound_state"
                | "power_state"
                | "focus_state"
                | "devices_state"
                // Shell-next18: update history, app inventory,
                // display arrangement, account/sign-in state
                // are personal/device data.
                | "update_state"
                | "apps_state"
                | "display_state"
                | "accounts_state"
                // Shell-next19: personalization, network
                // inventory/known networks, time/language,
                // permission grants are personal/device data.
                | "personalization_state"
                | "network_state"
                | "time_language_state"
                | "privacy_state"
                // Shell-next20: gaming profiles/captures,
                // accessibility needs, window/desktop layout
                // and input devices are personal/device data.
                | "gaming_state"
                | "accessibility_state"
                | "multitasking_state"
                | "input_state"
                // Shell-next21: fonts/colour/speech/remote/
                // storage/advanced state carries profiles,
                // allowed users, save paths and routine.
                | "fonts_text_state"
                | "colour_state"
                | "speech_state"
                | "remote_state"
                | "storage_state"
                | "advanced_state"
                // Shell-next22: board layout, clipboard
                // metadata, picker recents and capture
                // metadata are personal data.
                | "widgets_state"
                | "clipboard_state"
                | "emoji_state"
                | "snip_state"
                | "taskview_state"
                | "quickedit_state"
                | "share_state"
                | "greeter_state"
                | "printqueue_state"
                | "flyout_state"
                | "desktopmenu_state"
                | "oobe_state"
                | "startrecs_state"
                | "trayoverflow_state"
                | "notifgroups_state"
                | "searchproviders_state"
                | "sessionpower_state"
                | "windowrules_state"
                | "inputmethod_state"
                | "layoutbackup_state"
                | "kiosk_state"
                | "shelldiag_state"
                | "a11yshortcuts_state"
                | "extensions_state"
                | "hostlegs_state"
                | "staterepair_state"
                | "consistency_state"
                | "perfbudget_state"
                | "guestsession_state"
                | "hostexec_state" | "hostlegs2_state" | "hostlegs3_state" | "hostlegs4_state" | "hostlegs5_state" | "hostlegs6_state" | "hostlegs7_state" | "hostlegs8_state" | "hostlegs9_state" | "hostlegs10_state"
        ) | (
            "notifications",
            // list/search carry titles/bodies; list_schedules
            // names/times reveal the user's routine;
            // list_redacted is metadata-only but still reveals
            // which apps notified and when.
            "list" | "search" | "list_schedules" | "list_redacted"
        )
            | ("wm", "list_windows")
            // search.query returns file names/paths and (when
            // the host opted in) the installed-apps inventory:
            // personal metadata, never a readonly freebie. The
            // verb is `query`; a stale `search` entry here left
            // it readable under the readonly grant.
            // Leap-13 index maintenance echoes caller root
            // labels (paths/names); assess_index_health is
            // counts/notes only and stays a plain read.
            | (
                "search",
                "query" | "facets" | "query_grouped" | "explain_query" | "federation_plan"
                    | "plan_index_maintenance"
                    // Leap-14 smart-folder evaluation returns
                    // matched paths/names, like query.
                    // (presets/validate are definitions only.)
                    | "evaluate_smart_folder"
            )
            | (
                "eventviewer",
                "load" | "query" | "export" | "describe" | "apply_view" | "list_views"
            )
            | (
                "settings",
                // plan_set/plan_reset return current values, so
                // they are the same disclosure class as get/list
                // and must not launder them through `readonly`.
                "get" | "audit" | "list" | "history" | "export" | "search" | "plan_import"
                    | "plan_set" | "plan_reset"
            )
            | ("security", "audit")
            | ("devmgr", "audit")
    )
}

/// Destructive system verbs: confirmation must come from the
/// host (token flow on transports; in-process prompt), never a
/// client-asserted confirmation.
fn is_host_confirmation_only(app: &str, name: &str) -> bool {
    matches!(
        (app, name),
        ("devmgr", "perform")
            | ("diskmgr", "execute")
            | ("services", "request_action")
            | (
                "firewall",
                "create_rule" | "delete_rule" | "set_enabled" | "set_rule_enabled"
            )
            | ("shell", "launch_app")
            // Lock-policy and window close/move are system
            // writes: host confirmation, never client-asserted.
            | (
                "shell",
                "lock_policy_apply" | "window_apply" | "idle_apply" | "policy_audit_apply"
                        | "family_apply" | "policy_apply" | "sound_apply" | "power_apply"
                        | "focus_apply" | "devices_apply" | "update_apply" | "apps_apply"
                        | "display_apply" | "accounts_apply" | "personalization_apply"
                        | "network_apply" | "time_language_apply" | "privacy_apply"
                        | "gaming_apply" | "accessibility_apply" | "multitasking_apply"
                        | "input_apply" | "fonts_text_apply" | "colour_apply"
                        | "speech_apply" | "remote_apply" | "storage_apply"
                        | "advanced_apply" | "widgets_apply" | "clipboard_apply"
                        | "emoji_apply" | "snip_apply"
                        | "taskview_apply" | "quickedit_apply"
                        | "share_apply" | "greeter_apply"
                        | "printqueue_apply" | "flyout_apply"
                        | "desktopmenu_apply" | "oobe_apply"
                        | "startrecs_apply" | "trayoverflow_apply"
                        | "notifgroups_apply" | "searchproviders_apply"
                        | "sessionpower_apply"
                        | "windowrules_apply"
                        | "inputmethod_apply"
                        | "layoutbackup_apply"
                        | "kiosk_apply"
                        | "shelldiag_apply"
                        | "a11yshortcuts_apply"
                        | "extensions_apply"
                        | "hostlegs_apply"
                        | "staterepair_apply"
                        | "consistency_apply"
                        | "perfbudget_apply"
                        | "guestsession_apply" | "hostexec_assess" | "hostlegs2_assess" | "hostlegs3_assess" | "hostlegs4_assess" | "hostlegs5_assess" | "hostlegs6_assess" | "hostlegs7_assess" | "hostlegs8_assess" | "hostlegs9_assess" | "hostlegs10_assess"
            )
            | ("launcher", "launch")
            | ("wm", "close")
            | ("settings", "import" | "set" | "reset")
            | (
                "shell",
                "apply_settings_import" | "rollback_settings_import" | "apply_profile_migration"
            )
    )
}

/// Reject authority-carrying keys in agent arguments.
fn guard_args(args: &Json) -> Result<(), BusError> {
    for key in [
        "actor",
        "permissions",
        "confirmed",
        "_confirmed",
        "_dry_run",
    ] {
        if args.get(key).is_some() {
            return Err(BusError::InvalidInput {
                reason: format!(
                    "argument {key:?} is not accepted: actor, permissions and \
                     confirmation are resolved by the host, never by the agent"
                ),
            });
        }
    }
    Ok(())
}

fn err(e: String) -> BusError {
    classify(e)
}

fn read(result: Json) -> Result<CallOutcome, BusError> {
    Ok(CallOutcome::read(result))
}

fn mutated(result: Json, note: &str) -> Result<CallOutcome, BusError> {
    Ok(CallOutcome::mutated(result, None, Some(note.to_string())))
}

/// Result of a confirmed `settings.import`: changed/refused
/// counts, the applet-backend resync outcomes, and the core
/// system batch report. A module whose resync refused
/// (`ok == false`) is named in `stored_but_not_applied`, and
/// every system batch step that did not fully apply
/// (stored-only, partial, verify/rollback failure, skipped)
/// is named in `system_not_applied` with its outcome label
/// in `system_batch_steps` — those imported values are in
/// the settings document but the system never took them, and
/// the result must not read as a fully applied import. A
/// batch that refused before running reports
/// `system_batch_refused` and names every planned step in
/// `system_not_applied`. Notes come from
/// `resync_imported_applets`, whose plan excludes sensitive
/// keys and URL-credential values, and batch labels carry
/// step ids/reasons only, so no secret value can ride along
/// here.
fn settings_import_result(
    changed: usize,
    refused: usize,
    resync: &[crabby_shell::settings_bundle::ImportResyncOutcome],
    system_plan: &[crabby_shell::settings_bundle::ImportSystemStep],
    system: &Result<crabby_shell::settings_apply_engine::BatchReport, String>,
) -> Json {
    let stored_but_not_applied: Vec<Json> = resync
        .iter()
        .filter(|o| !o.ok)
        .map(|o| Json::s(&o.module))
        .collect();
    let (system_steps, system_summary, system_refused, system_not_applied) = match system {
        Ok(report) => (
            report
                .steps
                .iter()
                .map(|s| {
                    Json::obj(vec![
                        ("id", Json::s(s.id)),
                        ("outcome", Json::s(s.outcome.label())),
                    ])
                })
                .collect::<Vec<Json>>(),
            Json::s(report.summary()),
            Json::Null,
            report
                .steps
                .iter()
                .filter(|s| !s.outcome.applied())
                .map(|s| Json::s(s.id))
                .collect::<Vec<Json>>(),
        ),
        Err(reason) => (
            Vec::new(),
            Json::Null,
            Json::s(reason),
            system_plan.iter().map(|s| Json::s(s.id)).collect(),
        ),
    };
    Json::obj(vec![
        ("changed", Json::Num(changed as f64)),
        ("refused", Json::Num(refused as f64)),
        (
            "applet_resync",
            Json::Arr(
                resync
                    .iter()
                    .map(|o| {
                        Json::obj(vec![
                            ("module", Json::s(&o.module)),
                            ("ok", Json::Bool(o.ok)),
                            ("note", Json::s(&o.note)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "applet_resync_failed",
            Json::Num(stored_but_not_applied.len() as f64),
        ),
        ("stored_but_not_applied", Json::Arr(stored_but_not_applied)),
        ("system_batch_steps", Json::Arr(system_steps)),
        ("system_batch_summary", system_summary),
        ("system_batch_refused", system_refused),
        ("system_not_applied", Json::Arr(system_not_applied)),
    ])
}

/// Mutation with a real bus undo token.
fn undoable(result: Json, description: String, payload: Json) -> Result<CallOutcome, BusError> {
    Ok(CallOutcome::mutated(
        result,
        Some(UndoToken {
            description,
            payload,
        }),
        None,
    ))
}

fn no_undo(app: &str) -> Result<Json, BusError> {
    Err(BusError::Failed {
        reason: format!("{app} mutations have no agent undo; see the action's undo note"),
    })
}

fn unknown(app: &str, action: &str) -> BusError {
    BusError::UnknownAction {
        id: format!("{app}.{action}"),
    }
}

/// Descriptor from a facade `actions()` entry: name/description/
/// confirmation come from the facade so the registry cannot
/// drift; `mutates` and the argument schema are added here, and
/// a host-gated action says so in its description.
fn facade_desc(
    app: &str,
    name: &str,
    description: &str,
    allowed: bool,
    reason: &str,
    requires_confirmation: bool,
    mutates: bool,
    input_schema: Json,
) -> ActionDescriptor {
    // Catalog `allowed` is permission state in this host
    // configuration, not intrinsic availability (see desc()).
    let description = if allowed {
        description.to_string()
    } else {
        format!("{description} [host-gated in this configuration: {reason}]")
    };
    desc(
        app,
        name,
        &description,
        mutates,
        requires_confirmation,
        input_schema,
    )
}

fn strings(items: &[String]) -> Json {
    Json::Arr(items.iter().map(Json::s).collect())
}

/// Leap-13 saved-session snapshot from bus args: caller/host
/// supplied (the adapter holds no live session snapshot, so
/// none supplied = an empty snapshot saved now, never an
/// invented desktop).
fn saved_session_arg(args: &Json, now: i64) -> Result<crabby_shell::SavedSession, BusError> {
    use crabby_shell::workspace_layouts::{LayoutWindowState, RelativeGeo};
    let mut session = crabby_shell::SavedSession::new(
        opt_i64(args, "saved_at")?.unwrap_or(now),
        opt_bool(args, "clean_shutdown", true)?,
    );
    session.active_workspace = opt_u64(args, "active_workspace")?.unwrap_or(0) as usize;
    session.mru_apps = strs_arg(args, "mru_apps")?;
    if let Some(rows) = opt_arr(args, "windows")? {
        for row in rows {
            let app_id = opt_str(row, "app_id")?.ok_or_else(|| BusError::InvalidInput {
                reason: "each windows row needs a string app_id".into(),
            })?;
            let geometry = RelativeGeo::new(
                opt_u64(row, "x_milli")?.unwrap_or(0) as u32,
                opt_u64(row, "y_milli")?.unwrap_or(0) as u32,
                opt_u64(row, "w_milli")?.unwrap_or(1000) as u32,
                opt_u64(row, "h_milli")?.unwrap_or(1000) as u32,
            );
            let mut window = crabby_shell::SavedWindow::new(
                app_id,
                opt_u64(row, "workspace")?.unwrap_or(0) as usize,
                geometry,
            );
            window.title = opt_str(row, "title")?.unwrap_or("").to_string();
            window.monitor_name = opt_str(row, "monitor_name")?.unwrap_or("").to_string();
            if let Some(n) = opt_u64(row, "scale_milli")? {
                window.scale_milli = n as u32;
            }
            window.state = match opt_str(row, "state")?.unwrap_or("normal") {
                "normal" => LayoutWindowState::Normal,
                "minimized" => LayoutWindowState::Minimized,
                "maximized" => LayoutWindowState::Maximized,
                "fullscreen" => LayoutWindowState::Fullscreen,
                other => {
                    return Err(BusError::InvalidInput {
                        reason: format!(
                            "unknown window state {other:?} \
                             (normal|minimized|maximized|fullscreen)"
                        ),
                    })
                }
            };
            window.sticky = opt_bool(row, "sticky", false)?;
            if let Some(n) = opt_u64(row, "focus_rank")? {
                window.focus_rank = n.min(u64::from(u32::MAX)) as u32;
            }
            window.depends_on = strs_arg(row, "depends_on")?;
            window.crash_count = opt_u64(row, "crash_count")?.unwrap_or(0) as u32;
            window.last_crash_at = opt_i64(row, "last_crash_at")?;
            session.windows.push(window);
        }
    }
    Ok(session)
}

fn session_policy_arg(args: &Json) -> Result<crabby_shell::SessionRestorePolicy, BusError> {
    let mut policy = crabby_shell::SessionRestorePolicy::default();
    if let Some(n) = opt_i64(args, "max_age_secs")? {
        policy.max_age_secs = n;
    }
    if let Some(n) = opt_u64(args, "stagger_ms")? {
        policy.stagger_ms = n.min(u64::from(u32::MAX)) as u32;
    }
    if let Some(n) = opt_u64(args, "max_parallel_launches")? {
        policy.max_parallel_launches = n as usize;
    }
    if let Some(n) = opt_u64(args, "crash_loop_threshold")? {
        policy.crash_loop_threshold = n.min(u64::from(u32::MAX)) as u32;
    }
    if let Some(n) = opt_i64(args, "crash_loop_window_secs")? {
        policy.crash_loop_window_secs = n;
    }
    if let Some(v) = opt_bool_opt(args, "restore_minimized")? {
        policy.restore_minimized = v;
    }
    if let Some(v) = opt_bool_opt(args, "restore_focus")? {
        policy.restore_focus = v;
    }
    Ok(policy)
}

/// One planned session step as JSON; window titles withheld.
fn session_step_json(step: &crabby_shell::SessionStep) -> Json {
    use crabby_shell::SessionStep;
    match step {
        SessionStep::Launch {
            app_id,
            workspace,
            monitor_index,
            target,
            state,
            sticky,
            monitor_fallback,
            scale_changed,
            ..
        }
        | SessionStep::PlaceExisting {
            app_id,
            workspace,
            monitor_index,
            target,
            state,
            sticky,
            monitor_fallback,
            scale_changed,
            ..
        } => Json::obj(vec![
            (
                "kind",
                Json::s(match step {
                    SessionStep::Launch { .. } => "launch",
                    _ => "place_existing",
                }),
            ),
            ("app_id", Json::s(app_id)),
            ("workspace", Json::Num(*workspace as f64)),
            ("monitor_index", Json::Num(*monitor_index as f64)),
            (
                "target",
                Json::obj(vec![
                    ("x", Json::Num(target.x as f64)),
                    ("y", Json::Num(target.y as f64)),
                    ("w", Json::Num(target.w as f64)),
                    ("h", Json::Num(target.h as f64)),
                ]),
            ),
            ("state", Json::s(state.label())),
            ("sticky", Json::Bool(*sticky)),
            ("monitor_fallback", Json::Bool(*monitor_fallback)),
            ("scale_changed", Json::Bool(*scale_changed)),
        ]),
        SessionStep::Skip { app_id, reason } => Json::obj(vec![
            ("kind", Json::s("skip")),
            ("app_id", Json::s(app_id)),
            ("reason", Json::s(reason)),
        ]),
    }
}

/// Leap-13 index root statistics from bus args (caller/host
/// supplied; the facade walks no filesystem).
fn index_roots_arg(args: &Json) -> Result<Vec<crabby_search::RootState>, BusError> {
    let mut roots = Vec::new();
    if let Some(rows) = opt_arr(args, "roots")? {
        for row in rows {
            let label = opt_str(row, "label")?.ok_or_else(|| BusError::InvalidInput {
                reason: "each roots row needs a string label".into(),
            })?;
            let kind = match opt_str(row, "kind")?.unwrap_or("documents") {
                "documents" => crabby_search::RootKind::Documents,
                "apps" => crabby_search::RootKind::Apps,
                "catalog" => crabby_search::RootKind::Catalog,
                "removable" => crabby_search::RootKind::Removable,
                "other" => crabby_search::RootKind::Other,
                other => {
                    return Err(BusError::InvalidInput {
                        reason: format!(
                            "unknown root kind {other:?} \
                             (documents|apps|catalog|removable|other)"
                        ),
                    })
                }
            };
            let mut root = crabby_search::RootState::new(label, kind);
            root.indexed_files = opt_u64(row, "indexed_files")?.unwrap_or(0);
            root.changed_files = opt_u64(row, "changed_files")?.unwrap_or(0);
            root.error_files = opt_u64(row, "error_files")?.unwrap_or(0);
            root.excluded_indexed_files = opt_u64(row, "excluded_indexed_files")?.unwrap_or(0);
            root.last_indexed_at = opt_i64(row, "last_indexed_at")?;
            if let Some(n) = opt_u64(row, "schema_version")? {
                root.schema_version = n.min(u64::from(u32::MAX)) as u32;
            }
            root.recent_query_hits = opt_u64(row, "recent_query_hits")?.unwrap_or(0);
            root.available = opt_bool(row, "available", true)?;
            roots.push(root);
        }
    }
    Ok(roots)
}

fn index_policy_arg(args: &Json) -> Result<crabby_search::MaintenancePolicy, BusError> {
    let mut policy = crabby_search::MaintenancePolicy::default();
    if let Some(n) = opt_i64(args, "stale_after_secs")? {
        policy.stale_after_secs = n;
    }
    if let Some(n) = opt_u64(args, "current_schema_version")? {
        policy.current_schema_version = n.min(u64::from(u32::MAX)) as u32;
    }
    if let Some(n) = opt_u64(args, "rebuild_error_permille")? {
        policy.rebuild_error_permille = n.min(u64::from(u32::MAX)) as u32;
    }
    if let Some(n) = opt_u64(args, "rebuild_churn_permille")? {
        policy.rebuild_churn_permille = n.min(u64::from(u32::MAX)) as u32;
    }
    if let Some(n) = opt_u64(args, "max_files_per_run")? {
        policy.max_files_per_run = n;
    }
    if let Some(n) = opt_u64(args, "max_estimated_ms_per_run")? {
        policy.max_estimated_ms_per_run = n;
    }
    if let Some(n) = opt_u64(args, "estimated_files_per_sec")? {
        policy.estimated_files_per_sec = n;
    }
    if let Some(v) = opt_bool_opt(args, "defer_on_battery")? {
        policy.defer_on_battery = v;
    }
    if let Some(v) = opt_bool_opt(args, "defer_rebuild_when_active")? {
        policy.defer_rebuild_when_active = v;
    }
    if let Some(n) = opt_u64(args, "min_free_disk_permille_of_index")? {
        policy.min_free_disk_permille_of_index = n.min(u64::from(u32::MAX)) as u32;
    }
    policy.exclusion_patterns = strs_arg(args, "exclusion_patterns")?;
    Ok(policy)
}

/// Leap-14 digest policy/clock from bus args: defaults are the
/// facade policy (weekday 08:00 + daily 18:00) and a clock read
/// as UTC from `now` unless the host supplies local weekday /
/// minute_of_day (no timezone database at the bus).
fn digest_args(
    args: &Json,
    now: i64,
) -> Result<(crabby_shell::DigestPolicy, crabby_shell::DigestClock), BusError> {
    let mut policy = crabby_shell::DigestPolicy::default();
    if let Some(v) = opt_bool_opt(args, "enabled")? {
        policy.enabled = v;
    }
    if let Some(rows) = opt_arr(args, "schedules")? {
        policy.schedules = rows
            .iter()
            .map(|row| {
                let mut schedule = crabby_shell::DigestSchedule::new(
                    opt_str(row, "id")?.unwrap_or(""),
                    0,
                    0,
                    opt_u64(row, "weekday_mask")?.unwrap_or(0b0111_1111) as u8,
                );
                schedule.minute_of_day =
                    opt_u64(row, "minute_of_day")?.unwrap_or(0).min(65_535) as u16;
                schedule.enabled = opt_bool(row, "enabled", true)?;
                Ok(schedule)
            })
            .collect::<Result<Vec<_>, BusError>>()?;
    }
    if let Some(rows) = opt_arr(args, "app_rules")? {
        let mut rules = Vec::new();
        for row in rows {
            let app = opt_str(row, "app")?.ok_or_else(|| BusError::InvalidInput {
                reason: "each app_rules row needs a string app".into(),
            })?;
            let mode_id = opt_str(row, "mode")?.unwrap_or("digest");
            let mode = crabby_shell::AppDigestMode::from_id(mode_id).ok_or_else(|| {
                BusError::InvalidInput {
                    reason: format!(
                        "unknown app digest mode {mode_id:?} (immediate|digest|exclude)"
                    ),
                }
            })?;
            rules.push(crabby_shell::AppDigestRule {
                app: app.to_string(),
                mode,
            });
        }
        policy.app_rules = rules;
    }
    if let Some(v) = opt_bool_opt(args, "critical_bypass")? {
        policy.critical_bypass = v;
    }
    if let Some(v) = opt_bool_opt(args, "include_read")? {
        policy.include_read = v;
    }
    if let Some(n) = opt_u64(args, "max_items")? {
        policy.max_items = n as usize;
    }
    if let Some(n) = opt_u64(args, "max_per_app")? {
        policy.max_per_app = n as usize;
    }
    if let Some(n) = opt_u64(args, "due_window_mins")? {
        policy.due_window_mins = n.min(u64::from(u32::MAX)) as u32;
    }
    // Default clock: `now` read as UTC (1970-01-01 was a
    // Thursday, index 3 with Monday = 0).
    let days = now.div_euclid(86_400);
    let weekday_index = (days + 3).rem_euclid(7) as usize;
    let weekday = match opt_str(args, "weekday")? {
        Some(name) => match name {
            "monday" => crabby_shell::settings_notifications::Weekday::Monday,
            "tuesday" => crabby_shell::settings_notifications::Weekday::Tuesday,
            "wednesday" => crabby_shell::settings_notifications::Weekday::Wednesday,
            "thursday" => crabby_shell::settings_notifications::Weekday::Thursday,
            "friday" => crabby_shell::settings_notifications::Weekday::Friday,
            "saturday" => crabby_shell::settings_notifications::Weekday::Saturday,
            "sunday" => crabby_shell::settings_notifications::Weekday::Sunday,
            other => {
                return Err(BusError::InvalidInput {
                    reason: format!("unknown weekday {other:?} (monday..sunday)"),
                })
            }
        },
        None => crabby_shell::settings_notifications::Weekday::ALL[weekday_index],
    };
    let clock = crabby_shell::DigestClock {
        now_unix: opt_i64(args, "now_unix")?.unwrap_or(now),
        weekday,
        minute_of_day: opt_u64(args, "minute_of_day")?
            .map(|n| n.min(65_535) as u16)
            .unwrap_or_else(|| (now.rem_euclid(86_400) / 60) as u16),
    };
    Ok((policy, clock))
}

/// Leap-14 smart-folder definition from bus args: structured
/// criteria rows {kind, value|values|number|flag}; unknown
/// kinds are refused, never dropped.
fn smart_folder_arg(args: &Json) -> Result<crabby_search::SmartFolder, BusError> {
    use crabby_search::{Criterion, FileKind, MatchMode, SmartSort};
    let mut criteria = Vec::new();
    if let Some(rows) = opt_arr(args, "criteria")? {
        for row in rows {
            let kind = opt_str(row, "kind")?.ok_or_else(|| BusError::InvalidInput {
                reason: "each criteria row needs a string kind".into(),
            })?;
            let text = || -> Result<String, BusError> {
                opt_str(row, "value")?
                    .map(str::to_string)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: format!("criterion {kind:?} needs a string value"),
                    })
            };
            let number = || -> Result<u64, BusError> {
                opt_u64(row, "number")?.ok_or_else(|| BusError::InvalidInput {
                    reason: format!("criterion {kind:?} needs an integer number"),
                })
            };
            criteria.push(match kind {
                "name-contains" => Criterion::NameContains(text()?),
                "name-starts-with" => Criterion::NameStartsWith(text()?),
                "path-contains" => Criterion::PathContains(text()?),
                "path-under" => Criterion::PathUnder(text()?),
                "tag" => Criterion::Tag(text()?),
                "content-contains" => Criterion::ContentContains(text()?),
                "extension-in" => Criterion::ExtensionIn(strs_arg(row, "values")?),
                "kind-in" => {
                    let mut kinds = Vec::new();
                    for id in strs_arg(row, "values")? {
                        kinds.push(FileKind::from_id(&id).ok_or_else(|| {
                            BusError::InvalidInput {
                                reason: format!("unknown file kind {id:?}"),
                            }
                        })?);
                    }
                    Criterion::KindIn(kinds)
                }
                "size-at-least" => Criterion::SizeAtLeast(number()?),
                "size-at-most" => Criterion::SizeAtMost(number()?),
                "modified-within-days" => {
                    Criterion::ModifiedWithinDays(number()?.min(u64::from(u32::MAX)) as u32)
                }
                "created-within-days" => {
                    Criterion::CreatedWithinDays(number()?.min(u64::from(u32::MAX)) as u32)
                }
                "modified-before" => {
                    Criterion::ModifiedBefore(opt_i64(row, "number")?.ok_or_else(|| {
                        BusError::InvalidInput {
                            reason: "criterion \"modified-before\" needs an integer number".into(),
                        }
                    })?)
                }
                "hidden" => Criterion::Hidden(opt_bool(row, "flag", true)?),
                other => {
                    return Err(BusError::InvalidInput {
                        reason: format!("unknown smart-folder criterion kind {other:?}"),
                    })
                }
            });
        }
    }
    let mut folder =
        crabby_search::SmartFolder::new(opt_str(args, "name")?.unwrap_or(""), criteria);
    folder.description = opt_str(args, "description")?.unwrap_or("").to_string();
    if let Some(mode) = opt_str(args, "match_mode")? {
        folder.match_mode = MatchMode::from_id(mode).ok_or_else(|| BusError::InvalidInput {
            reason: format!("unknown match_mode {mode:?} (all|any)"),
        })?;
    }
    if let Some(sort) = opt_str(args, "sort")? {
        folder.sort = SmartSort::from_id(sort).ok_or_else(|| BusError::InvalidInput {
            reason: format!(
                "unknown sort {sort:?} (modified-desc|created-desc|size-desc|name-asc)"
            ),
        })?;
    }
    if let Some(n) = opt_u64(args, "limit")? {
        folder.limit = n as usize;
    }
    Ok(folder)
}

/// Leap-14 caller-supplied file entries for smart-folder
/// evaluation; the facade walks no filesystem.
fn smart_entries_arg(args: &Json) -> Result<Vec<crabby_search::FileEntry>, BusError> {
    let mut entries = Vec::new();
    if let Some(rows) = opt_arr(args, "entries")? {
        for row in rows {
            let path = opt_str(row, "path")?.ok_or_else(|| BusError::InvalidInput {
                reason: "each entries row needs a string path".into(),
            })?;
            let mut entry = crabby_search::FileEntry::new(
                path,
                opt_u64(row, "size_bytes")?.unwrap_or(0),
                opt_i64(row, "modified_unix")?.unwrap_or(0),
            );
            if let Some(name) = opt_str(row, "name")? {
                entry.name = name.to_string();
            }
            if let Some(kind) = opt_str(row, "kind")? {
                entry.kind = crabby_search::FileKind::from_id(kind).ok_or_else(|| {
                    BusError::InvalidInput {
                        reason: format!("unknown file kind {kind:?}"),
                    }
                })?;
            }
            entry.created_unix = opt_i64(row, "created_unix")?;
            entry.tags = strs_arg(row, "tags")?;
            if let Some(hidden) = opt_bool_opt(row, "hidden")? {
                entry.hidden = hidden;
            }
            entry.content_excerpt = opt_str(row, "content_excerpt")?.map(str::to_string);
            entries.push(entry);
        }
    }
    Ok(entries)
}

// ---------------------------------------------------------------- shell

fn layout_view_json(v: &crabby_shell::agent::LayoutView) -> Json {
    Json::obj(vec![
        ("id", Json::Num(v.id as f64)),
        ("name", Json::s(&v.name)),
        ("description", Json::s(&v.description)),
        ("placements", Json::Num(v.placements as f64)),
        (
            "hotkey",
            v.hotkey.as_ref().map(Json::s).unwrap_or(Json::Null),
        ),
        ("restore_count", Json::Num(v.restore_count as f64)),
        ("active", Json::Bool(v.active)),
    ])
}

fn placement_json(pl: &crabby_shell::workspace_layouts::Placement) -> Json {
    Json::obj(vec![
        ("app_id", Json::s(&pl.app_id)),
        (
            "title_contains",
            pl.title_contains
                .as_ref()
                .map(Json::s)
                .unwrap_or(Json::Null),
        ),
        ("workspace", Json::Num(pl.workspace as f64)),
        ("geometry", Json::s(pl.geometry.label())),
        ("state", Json::s(pl.state.label())),
        ("sticky", Json::Bool(pl.sticky)),
        ("always_on_top", Json::Bool(pl.always_on_top)),
        ("z_order", Json::Num(pl.z_order as f64)),
        ("launch_if_missing", Json::Bool(pl.launch_if_missing)),
        ("focus_after_restore", Json::Bool(pl.focus_after_restore)),
    ])
}

fn placement_arg(row: &Json) -> Result<crabby_shell::workspace_layouts::Placement, BusError> {
    use crabby_shell::workspace_layouts::{
        LayoutWindowState, MonitorRef, Placement, PlacementGeometry, RelativeGeo,
    };
    let app_id = opt_str(row, "app_id")?.ok_or_else(|| BusError::InvalidInput {
        reason: "each placement needs a string app_id".into(),
    })?;
    let workspace = opt_u64(row, "workspace")?.unwrap_or(0) as usize;
    let geometry = match opt_str(row, "snap")? {
        Some(zone_name) => {
            let zone = crabby_wm::model::SnapZone::ALL
                .into_iter()
                .find(|z| {
                    z.label().eq_ignore_ascii_case(zone_name)
                        || format!("{z:?}").eq_ignore_ascii_case(zone_name)
                })
                .ok_or_else(|| BusError::InvalidInput {
                    reason: format!("unknown snap zone {zone_name:?}"),
                })?;
            PlacementGeometry::Snap(zone)
        }
        None => PlacementGeometry::Relative(RelativeGeo::new(
            opt_u64(row, "x_milli")?.unwrap_or(0) as u32,
            opt_u64(row, "y_milli")?.unwrap_or(0) as u32,
            opt_u64(row, "w_milli")?.unwrap_or(1000) as u32,
            opt_u64(row, "h_milli")?.unwrap_or(1000) as u32,
        )),
    };
    let mut pl = Placement::new(app_id, workspace, geometry);
    pl.title_contains = opt_str(row, "title_contains")?.map(str::to_string);
    if let Some(monitor) = opt_str(row, "monitor")? {
        pl.monitor = if monitor.eq_ignore_ascii_case("primary") {
            MonitorRef::Primary
        } else if let Some(idx) = monitor.strip_prefix("index:") {
            MonitorRef::Index(idx.parse().map_err(|_| BusError::InvalidInput {
                reason: format!("invalid monitor {monitor:?}"),
            })?)
        } else if let Some(name) = monitor.strip_prefix("name:") {
            MonitorRef::Named(name.to_string())
        } else {
            return Err(BusError::InvalidInput {
                reason: format!("monitor must be primary, index:N or name:NAME, got {monitor:?}"),
            });
        };
    }
    if let Some(state) = opt_str(row, "state")? {
        pl.state = match state.to_ascii_lowercase().as_str() {
            "normal" => LayoutWindowState::Normal,
            "minimized" => LayoutWindowState::Minimized,
            "maximized" => LayoutWindowState::Maximized,
            "fullscreen" => LayoutWindowState::Fullscreen,
            _ => {
                return Err(BusError::InvalidInput {
                    reason: format!("unknown window state {state:?}"),
                })
            }
        };
    }
    pl.sticky = opt_bool(row, "sticky", false)?;
    pl.always_on_top = opt_bool(row, "always_on_top", false)?;
    pl.z_order = opt_i64(row, "z_order")?.unwrap_or(0) as i32;
    pl.launch_if_missing = opt_bool(row, "launch_if_missing", true)?;
    pl.focus_after_restore = opt_bool(row, "focus_after_restore", false)?;
    Ok(pl)
}

fn geo_arg(row: &Json, key: &str) -> Result<crabby_wm::model::Geo, BusError> {
    // Absent/`null` geometry keeps the default rect; a present
    // non-object or wrong-typed field is refused, not defaulted.
    let empty = Json::obj(vec![]);
    let g = match row.get(key) {
        None | Some(Json::Null) => &empty,
        Some(v @ Json::Obj(_)) => v,
        Some(_) => {
            return Err(BusError::InvalidInput {
                reason: format!("argument {key:?} must be an object with x/y/w/h integers"),
            })
        }
    };
    Ok(crabby_wm::model::Geo::new(
        opt_i64(g, "x")?.unwrap_or(0) as i32,
        opt_i64(g, "y")?.unwrap_or(0) as i32,
        opt_i64(g, "w")?.unwrap_or(1920) as i32,
        opt_i64(g, "h")?.unwrap_or(1080) as i32,
    ))
}

/// Leap-11 migration plan as JSON: keys/pages/kinds/reasons and
/// counts only, never old/new values (the bundle text itself is
/// the export verb's job, behind its sensitive grant). Also
/// names the follow-through a confirmed apply would run —
/// applet resync/clear modules and core system-batch steps,
/// module/step ids only, like `settings.plan_import` — or
/// `resync_enabled: false` when the host disabled it and an
/// apply would store only.
fn migration_plan_json(
    plan: &crabby_shell::settings_migration::MigrationPlan,
    follow: &crabby_shell::agent::SettingsImportFollowThroughPlan,
) -> Json {
    use crabby_shell::settings_migration::ActionKind;
    Json::obj(vec![
        ("summary", Json::s(plan.summary())),
        ("blocked", Json::Bool(plan.blocked)),
        (
            "requires_confirmation",
            Json::Bool(plan.requires_confirmation),
        ),
        ("sets", Json::Num(plan.sets() as f64)),
        ("deletes", Json::Num(plan.deletes() as f64)),
        ("skips", Json::Num(plan.skips() as f64)),
        ("unchanged", Json::Num(plan.unchanged as f64)),
        (
            "actions",
            Json::Arr(
                plan.actions
                    .iter()
                    .map(|a| {
                        Json::obj(vec![
                            ("key", Json::s(&a.key)),
                            ("page", Json::s(a.page.id())),
                            (
                                "kind",
                                Json::s(match a.kind {
                                    ActionKind::Set => "set",
                                    ActionKind::Delete => "delete",
                                    ActionKind::Skip => "skip",
                                }),
                            ),
                            ("reason", Json::s(&a.reason)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "conflicts",
            Json::Arr(
                plan.conflicts
                    .iter()
                    .map(|c| {
                        Json::obj(vec![
                            ("key", Json::s(&c.key)),
                            ("page", Json::s(c.page.id())),
                            ("type_change", Json::Bool(c.type_change)),
                            ("resolution", Json::s(&c.resolution)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "refused",
            Json::Arr(
                plan.refused
                    .iter()
                    .map(|r| {
                        Json::obj(vec![
                            ("subject", Json::s(&r.subject)),
                            ("reason", Json::s(&r.reason)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("warnings", strings(&plan.warnings)),
        (
            "per_page",
            Json::Arr(
                plan.per_page
                    .iter()
                    .map(|(page, summary)| {
                        Json::obj(vec![
                            ("page", Json::s(page.id())),
                            ("set", Json::Num(summary.set as f64)),
                            ("delete", Json::Num(summary.delete as f64)),
                            ("skip", Json::Num(summary.skip as f64)),
                            ("unchanged", Json::Num(summary.unchanged as f64)),
                            ("conflicts", Json::Num(summary.conflicts as f64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("resync_enabled", Json::Bool(follow.resync_enabled)),
        (
            "applet_resync_modules",
            Json::Arr(follow.applet_resync_modules.iter().map(Json::s).collect()),
        ),
        (
            "applet_clear_modules",
            Json::Arr(follow.applet_clear_modules.iter().map(Json::s).collect()),
        ),
        (
            "system_batch_plan",
            Json::Arr(
                follow
                    .system_batch_plan
                    .iter()
                    .map(|step| {
                        Json::obj(vec![
                            ("id", Json::s(step.id)),
                            ("gated", Json::Bool(step.gated)),
                            (
                                "unplannable",
                                step.unplannable
                                    .as_deref()
                                    .map(Json::s)
                                    .unwrap_or(Json::Null),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "note",
            Json::s(if follow.resync_enabled {
                "dry-run plan; nothing changed, values not returned; a confirmed                  apply persists the document first, then runs the named applet                  resync/clear and system-batch steps"
            } else {
                "dry-run plan; nothing changed, values not returned; resync is                  disabled by the host, so a confirmed apply would store only                  and values would apply on restart"
            }),
        ),
    ])
}

fn profile_plan_json(plan: &crabby_shell::settings_migration::ProfileMigrationPlan) -> Json {
    use crabby_shell::settings_migration::ProfileActionKind;
    Json::obj(vec![
        ("summary", Json::s(plan.summary())),
        (
            "actions",
            Json::Arr(
                plan.actions
                    .iter()
                    .map(|a| {
                        Json::obj(vec![
                            ("incoming_name", Json::s(&a.incoming_name)),
                            ("final_name", Json::s(&a.final_name)),
                            (
                                "kind",
                                Json::s(match a.kind {
                                    ProfileActionKind::Create => "create",
                                    ProfileActionKind::Replace => "replace",
                                    ProfileActionKind::Merge => "merge",
                                    ProfileActionKind::RenameCreate => "rename_create",
                                    ProfileActionKind::Skip => "skip",
                                }),
                            ),
                            ("keys", Json::Num(a.keys as f64)),
                            ("reason", Json::s(&a.reason)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "refused",
            Json::Arr(
                plan.refused
                    .iter()
                    .map(|r| {
                        Json::obj(vec![
                            ("subject", Json::s(&r.subject)),
                            ("reason", Json::s(&r.reason)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("note", Json::s("dry-run plan; nothing changed")),
    ])
}

/// Bounded profiles load: missing file is an empty store, but
/// oversized/non-UTF-8 is an error the caller surfaces as
/// unavailable instead of silently treating profiles as empty
/// (a following profile migration would then overwrite them).
fn load_profiles_bounded() -> Result<crabby_shell::settings_profiles::ProfileStore, String> {
    use std::io::Read;
    const MAX_PROFILES_BYTES: u64 = 2 * 1024 * 1024;
    let path = crabby_shell::settings_profiles::profiles_path(&crabby_shell::data_dir());
    let mut f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(crabby_shell::settings_profiles::ProfileStore::new())
        }
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let mut buf = Vec::new();
    f.by_ref()
        .take(MAX_PROFILES_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_PROFILES_BYTES {
        return Err(format!(
            "{} exceeds {MAX_PROFILES_BYTES} bytes; refusing settings-bundle verbs",
            path.display()
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        format!(
            "{} is not valid UTF-8; refusing to overwrite it",
            path.display()
        )
    })?;
    Ok(crabby_shell::settings_profiles::ProfileStore::deserialize(
        &text,
    ))
}

/// Atomic owner-only text write (temp file + rename), for the
/// profiles store the shell GUI also writes.
fn write_text_atomic(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
    let write_tmp = |tmp: &std::path::Path| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Where the shell settings-bundle verbs get their document.
/// `Live` reloads the checked settings file + profiles before
/// every bundle verb and persists mutations back; `InProcess`
/// is host-supplied state via [`ShellApp::new`] (mutations stay
/// in-process, which the descriptor says); `Unavailable` lists
/// the bundle verbs as not available instead of running them
/// against an empty document nobody chose.
enum BundleMode {
    InProcess,
    Live,
    Unavailable(String),
}

/// Live desktop entry metas for desktop_apply: suite icons are
/// shell-owned; file entries come from the real desktop folder
/// scan (host-side, agent arguments never supply names).
fn desktop_metas() -> Vec<crabby_shell::desktop_icon_layout::IconMeta> {
    use crabby_shell::desktop::{scan_desktop, SortMode};
    // Same metas the GUI resolves: suite icons first, then the
    // real desktop folder (shared shell_surfaces constructor).
    let files = scan_desktop(&crabby_shell::desktop::desktop_dir(), SortMode::Name)
        .into_iter()
        .map(|e| crabby_shell::desktop_icon_layout::IconMeta {
            kind_rank: if e.is_dir() { 0 } else { 1 },
            modified_unix: e.modified,
            size_bytes: e.size,
            name: e.name,
        })
        .collect();
    crabby_shell::shell_surfaces::desktop_metas(files)
}

/// Desktop grid for the bus: derived from the stored display
/// resolution + UI/icon scale through the same geometry the
/// GUI uses, instead of a fixed 12x8. No stored resolution
/// falls back to the WM model's primary-display size
/// (1920x1080), named in the verb outcome by the caller.
fn desktop_grid() -> (u16, u16) {
    let settings = crabby_shell::settings::Settings::load();
    let (w, h) = settings
        .display_resolution
        .split_once('x')
        .and_then(|(w, h)| Some((w.trim().parse::<f32>().ok()?, h.trim().parse::<f32>().ok()?)))
        .filter(|(w, h)| (320.0..=16384.0).contains(w) && (240.0..=16384.0).contains(h))
        .unwrap_or((1920.0, 1080.0));
    let scale = (f32::from(settings.ui_scale_pct.max(1)) / 100.0
        * f32::from(settings.icon_scale_pct.max(1))
        / 100.0)
        .clamp(0.75, 1.35);
    crabby_shell::shell_surfaces::desktop_grid(w, h, 56.0, scale)
}

/// Today's agenda events from the real Calendar store
/// (occurrences expanded by the calendar model, wall times
/// converted with the local offset). Missing/corrupt store =
/// no events, honestly empty rather than invented.
fn calendar_agenda_events(
    now: i64,
    tz_offset_secs: i64,
) -> Vec<crabby_shell::system_tray_model::AgendaEvent> {
    let path = crabby_calendar::default_store_path();
    let Ok(store) = crabby_calendar::load_store(&path) else {
        return Vec::new();
    };
    let local = now + tz_offset_secs;
    let day_start_local = local.div_euclid(86_400) * 86_400;
    let range_start = crabby_calendar::DateTime::from_epoch_seconds_utc(day_start_local - 86_400);
    let range_end = crabby_calendar::DateTime::from_epoch_seconds_utc(day_start_local + 2 * 86_400);
    store
        .occurrences_between(range_start, range_end)
        .into_iter()
        .take(512)
        .map(|o| crabby_shell::system_tray_model::AgendaEvent {
            id: format!("{}:{}", o.event_id, o.start.epoch_seconds_as_utc()),
            title: o.title,
            start_unix: o.start.epoch_seconds_as_utc() - tz_offset_secs,
            end_unix: o.end.epoch_seconds_as_utc() - tz_offset_secs,
            all_day: o.all_day,
            calendar: store
                .calendar(&o.calendar_id)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| o.calendar_id.clone()),
        })
        .collect()
}

pub struct ShellApp {
    api: crabby_shell::agent::AgentApi,
    undo_notifications: Vec<(u64, Vec<crabby_shell::Notification>)>,
    next_undo_key: u64,
    bundle_mode: BundleMode,
}

impl ShellApp {
    pub fn new(mut api: crabby_shell::agent::AgentApi) -> ShellApp {
        // In-process state is never persisted, so an import
        // must not resync real applet backends/host surfaces
        // for a document nobody saved; the facade summary
        // reports stored-only instead. `live` re-enables it.
        api.settings_import_resync = false;
        ShellApp {
            api,
            undo_notifications: Vec::new(),
            next_undo_key: 1,
            bundle_mode: BundleMode::InProcess,
        }
    }

    fn empty_api() -> crabby_shell::agent::AgentApi {
        crabby_shell::agent::AgentApi::new(
            crabby_shell::NotificationCenter::default(),
            crabby_shell::ClipboardHistory::new(200),
            Vec::new(),
            crabby_shell::agent::AgentPermissions {
                can_read: true,
                can_read_sensitive: false,
                can_control: true,
                can_screenshot: false,
                require_confirmation: true,
            },
        )
    }

    /// Live shell adapter: persisted surface stores under the
    /// shell data dir (same files the GUI reads/writes), real
    /// notifications and discovered apps -- agent surface writes
    /// land in live state, not adapter-local copies. Settings-
    /// bundle verbs load the checked settings document and the
    /// named profiles from disk (reloaded before every bundle
    /// verb, persisted on mutation). A corrupt/oversized
    /// settings or profiles file makes the bundle verbs
    /// unavailable with the reason in the descriptor, never an
    /// empty-document fake.
    pub fn live() -> ShellApp {
        let mut api = crabby_shell::agent::AgentApi::new(
            crabby_shell::NotificationCenter::load_from(&crabby_shell::notifications_path(), 50),
            crabby_shell::ClipboardHistory::new(200),
            crabby_shell::discover_apps(),
            crabby_shell::agent::AgentPermissions {
                can_read: true,
                can_read_sensitive: false,
                can_control: true,
                can_screenshot: false,
                require_confirmation: true,
            },
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        api.attach_surfaces(&crabby_shell::data_dir(), now);
        let mut app = ShellApp::new(api);
        app.bundle_mode = BundleMode::Live;
        // Live imports persist, so they also resync applet
        // backends/host surfaces like `settings.import`.
        app.api.settings_import_resync = true;
        if let Err(e) = app.refresh_bundle_live() {
            app.bundle_mode = BundleMode::Unavailable(e.to_string());
        }
        app
    }

    /// Reload settings config + profiles from disk (checked /
    /// bounded). No-op for host-supplied in-process state;
    /// unavailable mode refuses honestly.
    fn refresh_bundle_live(&mut self) -> Result<(), BusError> {
        match &self.bundle_mode {
            BundleMode::InProcess => Ok(()),
            BundleMode::Unavailable(reason) => Err(BusError::Unavailable {
                id: "shell.settings_bundle".into(),
                reason: reason.clone(),
            }),
            BundleMode::Live => {
                self.api.settings_config =
                    crabby_shell::settings::load_config_file_checked().map_err(err)?;
                self.api.settings_profiles = load_profiles_bounded().map_err(err)?;
                Ok(())
            }
        }
    }

    /// Persist a bundle mutation in live mode (profiles for
    /// profile migration), atomically. Settings import and
    /// rollback persist through the facade's persisting entry
    /// points instead, so the document is saved before any
    /// applet/host resync runs. In-process mode keeps the
    /// mutation in memory, as its descriptor says.
    fn persist_bundle_profiles(&self) -> Result<(), BusError> {
        if !matches!(self.bundle_mode, BundleMode::Live) {
            return Ok(());
        }
        let path = crabby_shell::settings_profiles::profiles_path(&crabby_shell::data_dir());
        write_text_atomic(&path, &self.api.settings_profiles.serialize())
            .map_err(|e| err(format!("save settings profiles: {e}")))?;
        Ok(())
    }

    fn stash_notifications(&mut self, items: Vec<crabby_shell::Notification>) -> u64 {
        let key = self.next_undo_key;
        self.next_undo_key += 1;
        self.undo_notifications.push((key, items));
        if self.undo_notifications.len() > 64 {
            self.undo_notifications.remove(0);
        }
        key
    }

    /// Empty in-process shell state; sensitive clipboard reads
    /// and screenshots stay off (separate permissions the bus
    /// cannot express). Settings-bundle verbs are unavailable
    /// here: there is no settings document behind them, and
    /// running them against an empty one would fake success.
    /// Live registration uses [`ShellApp::live`].
    pub fn empty() -> ShellApp {
        let mut app = ShellApp::new(Self::empty_api());
        app.bundle_mode = BundleMode::Unavailable(
            "no live settings state in this shell adapter; \
             settings-bundle verbs need the live registration"
                .into(),
        );
        app
    }
}

impl SemanticApp for ShellApp {
    fn app_id(&self) -> &'static str {
        "shell"
    }

    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let mut out: Vec<ActionDescriptor> = self
            .api
            .actions()
            .iter()
            .map(|a| {
                let (mutates, input) = match a.name {
                    "list_notifications" | "list_apps" => (false, schema(&[])),
                    "list_clipboard" => (false, schema(&[("query", "string", false)])),
                    "get_clipboard" => (false, schema(&[("index", "integer", true)])),
                    "evaluate" => (false, schema(&[("expr", "string", true)])),
                    "search_overlay" => (
                        false,
                        schema(&[("query", "string", true), ("filter", "string", false)]),
                    ),
                    "push_notification" => (
                        true,
                        schema(&[
                            ("title", "string", true),
                            ("body", "string", false),
                            ("urgency", "string", false),
                        ]),
                    ),
                    "dismiss_notification" => (true, schema(&[("id", "integer", true)])),
                    "activate_notification_action" => (
                        true,
                        schema(&[("id", "integer", true), ("action_id", "string", true)]),
                    ),
                    "clear_clipboard" | "request_screenshot" => (true, schema(&[])),
                    "launch_app" => (true, schema(&[("name", "string", true)])),
                    // Leap-9 privacy: reads do not mutate;
                    // revoke/set-default are tightening-only
                    // control (confirmation from the facade).
                    "privacy_overview" | "list_app_permissions" => (false, schema(&[])),
                    "recent_permission_access" => (
                        false,
                        schema(&[("kind", "string", false), ("limit", "integer", false)]),
                    ),
                    "revoke_app_permission" => (
                        true,
                        schema(&[("app_id", "string", true), ("kind", "string", true)]),
                    ),
                    "set_default_permission_policy" => (
                        true,
                        schema(&[("kind", "string", true), ("policy", "string", true)]),
                    ),
                    // Leap-10 workspace layouts.
                    "list_workspace_layouts" | "export_workspace_layouts" => (false, schema(&[])),
                    "diff_workspace_layouts" => (
                        false,
                        schema(&[("a_name", "string", true), ("b_name", "string", true)]),
                    ),
                    "save_workspace_layout" => (
                        true,
                        schema(&[
                            ("name", "string", true),
                            ("description", "string", false),
                            ("placements", "array", false),
                        ]),
                    ),
                    "rename_workspace_layout" => (
                        true,
                        schema(&[("name", "string", true), ("new_name", "string", true)]),
                    ),
                    "duplicate_workspace_layout" => (
                        true,
                        schema(&[("name", "string", true), ("new_name", "string", false)]),
                    ),
                    "delete_workspace_layout" => (true, schema(&[("name", "string", true)])),
                    "set_workspace_layout_hotkey" => (
                        true,
                        schema(&[("name", "string", true), ("hotkey", "string", false)]),
                    ),
                    "import_workspace_layouts" => (true, schema(&[("text", "string", true)])),
                    "plan_workspace_layout_restore" => (
                        true,
                        schema(&[
                            ("name", "string", true),
                            ("current_windows", "array", false),
                            ("monitors", "array", false),
                            ("installed_apps", "array", false),
                            ("missing", "string", false),
                            ("resolve_overlaps", "boolean", false),
                            ("snap_gap", "integer", false),
                            ("workspace_count", "integer", false),
                        ]),
                    ),
                    // Leap-11 settings bundle migration: export/
                    // plans are reads (sensitive, see
                    // is_sensitive); apply/rollback are control +
                    // confirmation from the facade.
                    "export_settings_bundle" => (
                        false,
                        schema(&[
                            ("pages", "array", false),
                            ("include_profiles", "boolean", false),
                        ]),
                    ),
                    "plan_settings_import" => (
                        false,
                        schema(&[
                            ("text", "string", true),
                            ("policy", "string", false),
                            ("allow_deletions", "boolean", false),
                        ]),
                    ),
                    "plan_profile_migration" => (
                        false,
                        schema(&[("text", "string", true), ("policy", "string", false)]),
                    ),
                    "apply_settings_import" => (
                        true,
                        schema(&[
                            ("text", "string", true),
                            ("policy", "string", true),
                            ("allow_deletions", "boolean", false),
                        ]),
                    ),
                    "rollback_settings_import" => (true, schema(&[])),
                    "apply_profile_migration" => (
                        true,
                        schema(&[("text", "string", true), ("policy", "string", true)]),
                    ),
                    // Leap-12 Start/search federation planners:
                    // read-only (federation sensitive like
                    // search_overlay; forget plan steps only).
                    "start_search_federation" => (
                        false,
                        schema(&[
                            ("query", "string", true),
                            ("limit", "integer", false),
                            ("private_mode", "boolean", false),
                        ]),
                    ),
                    "plan_start_history_forget" => (
                        false,
                        schema(&[("scope", "string", true), ("value", "string", false)]),
                    ),
                    // Leap-13 session snapshot planners over a
                    // caller/host-supplied snapshot (none = empty
                    // snapshot saved now): health is a read; the
                    // restore plan is control+confirmation in
                    // the facade (host executes the waves), so
                    // mutates=true here even though the facade
                    // itself launches/moves nothing.
                    "assess_session_health" => (
                        false,
                        schema(&[
                            ("saved_at", "integer", false),
                            ("clean_shutdown", "boolean", false),
                            ("active_workspace", "integer", false),
                            ("windows", "array", false),
                            ("mru_apps", "array", false),
                            ("max_age_secs", "integer", false),
                            ("stagger_ms", "integer", false),
                            ("max_parallel_launches", "integer", false),
                            ("crash_loop_threshold", "integer", false),
                            ("crash_loop_window_secs", "integer", false),
                            ("restore_minimized", "boolean", false),
                            ("restore_focus", "boolean", false),
                        ]),
                    ),
                    "plan_session_restore" => (
                        true,
                        schema(&[
                            ("saved_at", "integer", false),
                            ("clean_shutdown", "boolean", false),
                            ("active_workspace", "integer", false),
                            ("windows", "array", false),
                            ("mru_apps", "array", false),
                            ("max_age_secs", "integer", false),
                            ("stagger_ms", "integer", false),
                            ("max_parallel_launches", "integer", false),
                            ("crash_loop_threshold", "integer", false),
                            ("crash_loop_window_secs", "integer", false),
                            ("restore_minimized", "boolean", false),
                            ("restore_focus", "boolean", false),
                            ("monitors", "array", false),
                            ("workspace_count", "integer", false),
                            ("installed_apps", "array", false),
                            ("running_apps", "array", false),
                        ]),
                    ),
                    // Leap-14 notification digest planners:
                    // read-only (plan sensitive: titles/apps;
                    // validate is caller policy only). Clock
                    // defaults to now read as UTC.
                    "plan_notification_digest" | "validate_digest_policy" => (
                        false,
                        schema(&[
                            ("enabled", "boolean", false),
                            ("schedules", "array", false),
                            ("app_rules", "array", false),
                            ("critical_bypass", "boolean", false),
                            ("include_read", "boolean", false),
                            ("max_items", "integer", false),
                            ("max_per_app", "integer", false),
                            ("due_window_mins", "integer", false),
                            ("now_unix", "integer", false),
                            ("weekday", "string", false),
                            ("minute_of_day", "integer", false),
                        ]),
                    ),
                    // Shell surfaces (shell-next10).
                    "start_state" | "tray_state" | "taskbar_progress" => (false, schema(&[])),
                    "start_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("app_id", "string", false),
                            ("label", "string", false),
                            ("target", "string", false),
                        ]),
                    ),
                    "tray_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("id", "string", false),
                            ("visibility", "string", false),
                            ("name", "string", false),
                            ("days_mask", "integer", false),
                            ("start_minute", "integer", false),
                            ("end_minute", "integer", false),
                            ("enabled", "boolean", false),
                            ("on", "boolean", false),
                            ("app_id", "string", false),
                            ("label", "string", false),
                        ]),
                    ),
                    "snooze_notification" => (
                        true,
                        schema(&[("id", "integer", true), ("preset", "string", false)]),
                    ),
                    "notification_groups" => (false, schema(&[("query", "string", false)])),
                    "report_taskbar_progress" => (
                        true,
                        schema(&[
                            ("window_id", "integer", true),
                            ("app_id", "string", true),
                            ("state", "string", true),
                            ("percent", "integer", false),
                            ("caption", "string", false),
                        ]),
                    ),
                    // Shell-next11 surfaces.
                    "desktop_state" | "lock_policy_state" | "window_state" | "tray_status" => {
                        (false, schema(&[]))
                    }
                    "taskbar_pins" | "digest_state" | "session_state" | "quick_state"
                    | "switcher_state" | "idle_state" => (false, schema(&[])),
                    "policy_audit_state" => (
                        false,
                        schema(&[
                            ("verdict", "string", false),
                            ("policy", "string", false),
                            ("actor_filter", "string", false),
                            ("limit", "integer", false),
                        ]),
                    ),
                    "quick_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("value", "string", false),
                            ("percent", "integer", false),
                            ("index", "integer", false),
                        ]),
                    ),
                    "switcher_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("value", "string", false),
                            ("on", "boolean", false),
                            ("number", "integer", false),
                        ]),
                    ),
                    "idle_apply" => (
                        true,
                        schema(&[("op", "string", true), ("secs", "integer", false)]),
                    ),
                    "policy_audit_apply" => (
                        true,
                        schema(&[("op", "string", true), ("keep", "integer", false)]),
                    ),
                    // Shell-next16 surfaces.
                    "family_state" | "policy_state" | "search_prefs_state" => (false, schema(&[])),
                    "family_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("name", "string", false),
                            ("value", "string", false),
                            ("number", "integer", false),
                            ("on", "boolean", false),
                        ]),
                    ),
                    "policy_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("scope", "string", false),
                            ("id", "string", false),
                            ("value", "string", false),
                        ]),
                    ),
                    "search_prefs_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("key", "string", false),
                            ("on", "boolean", false),
                            ("number", "integer", false),
                        ]),
                    ),
                    "plans_preview" => (
                        false,
                        schema(&[
                            ("op", "string", true),
                            ("value", "string", false),
                            ("extra", "string", false),
                            ("number", "integer", false),
                            ("number2", "integer", false),
                            ("on", "boolean", false),
                        ]),
                    ),
                    // Shell-next17 surfaces.
                    "sound_state"
                    | "power_state"
                    | "focus_state"
                    | "devices_state"
                    | "update_state"
                    | "apps_state"
                    | "display_state"
                    | "accounts_state"
                    | "personalization_state"
                    | "network_state"
                    | "time_language_state"
                    | "privacy_state"
                    | "gaming_state"
                    | "accessibility_state"
                    | "multitasking_state"
                    | "input_state"
                    | "fonts_text_state"
                    | "colour_state"
                    | "speech_state"
                    | "remote_state"
                    | "storage_state"
                    | "advanced_state"
                    | "widgets_state"
                    | "clipboard_state"
                    | "emoji_state"
                    | "snip_state"
                    | "taskview_state"
                    | "quickedit_state"
                    | "share_state"
                    | "greeter_state"
                    | "printqueue_state"
                    | "flyout_state"
                    | "desktopmenu_state"
                    | "oobe_state"
                    | "startrecs_state"
                    | "trayoverflow_state"
                    | "notifgroups_state"
                    | "searchproviders_state"
                    | "sessionpower_state"
                    | "windowrules_state"
                    | "inputmethod_state"
                    | "layoutbackup_state"
                    | "kiosk_state"
                    | "shelldiag_state"
                    | "a11yshortcuts_state"
                    | "extensions_state"
                    | "hostlegs_state"
                    | "staterepair_state"
                    | "consistency_state"
                    | "perfbudget_state"
                    | "guestsession_state"
                    | "hostexec_state"
                    | "hostlegs2_state"
                    | "hostlegs3_state"
                    | "hostlegs4_state"
                    | "hostlegs5_state"
                    | "hostlegs6_state"
                    | "hostlegs7_state"
                    | "hostlegs8_state"
                    | "hostlegs9_state"
                    | "hostlegs10_state" => (false, schema(&[])),
                    "hostexec_assess" | "hostlegs2_assess" | "hostlegs3_assess"
                    | "hostlegs4_assess" | "hostlegs5_assess" | "hostlegs6_assess"
                    | "hostlegs7_assess" | "hostlegs8_assess" | "hostlegs9_assess"
                    | "hostlegs10_assess" => (true, schema(&[("op", "string", true)])),
                    "sound_apply"
                    | "power_apply"
                    | "focus_apply"
                    | "devices_apply"
                    | "update_apply"
                    | "apps_apply"
                    | "display_apply"
                    | "accounts_apply"
                    | "personalization_apply"
                    | "network_apply"
                    | "time_language_apply"
                    | "privacy_apply"
                    | "gaming_apply"
                    | "accessibility_apply"
                    | "multitasking_apply"
                    | "input_apply"
                    | "fonts_text_apply"
                    | "colour_apply"
                    | "speech_apply"
                    | "remote_apply"
                    | "storage_apply"
                    | "advanced_apply"
                    | "widgets_apply"
                    | "clipboard_apply"
                    | "emoji_apply"
                    | "snip_apply"
                    | "taskview_apply"
                    | "quickedit_apply"
                    | "share_apply"
                    | "greeter_apply"
                    | "printqueue_apply"
                    | "flyout_apply"
                    | "desktopmenu_apply"
                    | "oobe_apply"
                    | "startrecs_apply"
                    | "trayoverflow_apply"
                    | "notifgroups_apply"
                    | "searchproviders_apply"
                    | "sessionpower_apply"
                    | "windowrules_apply"
                    | "inputmethod_apply"
                    | "layoutbackup_apply"
                    | "kiosk_apply"
                    | "shelldiag_apply"
                    | "a11yshortcuts_apply"
                    | "extensions_apply"
                    | "hostlegs_apply"
                    | "staterepair_apply"
                    | "consistency_apply"
                    | "perfbudget_apply"
                    | "guestsession_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("name", "string", false),
                            ("value", "string", false),
                            ("number", "integer", false),
                            ("on", "boolean", false),
                        ]),
                    ),
                    "layout_restore_apply" => (true, schema(&[("name", "string", true)])),
                    "session_apply" => (
                        true,
                        schema(&[("op", "string", true), ("on", "boolean", false)]),
                    ),
                    "taskbar_pin_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("app_id", "string", false),
                            ("label", "string", false),
                            ("delta", "integer", false),
                        ]),
                    ),
                    "digest_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("on", "boolean", false),
                            ("id", "string", false),
                            ("minute_of_day", "integer", false),
                            ("weekday_mask", "integer", false),
                            ("enabled", "boolean", false),
                            ("app", "string", false),
                            ("mode", "string", false),
                        ]),
                    ),
                    "desktop_apply" => (
                        true,
                        schema(&[("op", "string", true), ("value", "string", false)]),
                    ),
                    "lock_policy_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("value", "string", false),
                            ("on", "boolean", false),
                        ]),
                    ),
                    "window_apply" => (
                        true,
                        schema(&[
                            ("op", "string", true),
                            ("id", "integer", false),
                            ("workspace", "integer", false),
                        ]),
                    ),
                    _ => (true, schema(&[])),
                };
                facade_desc(
                    "shell",
                    a.name,
                    a.description,
                    a.allowed,
                    &a.reason,
                    a.requires_confirmation,
                    mutates,
                    input,
                )
            })
            .collect();
        // Settings-bundle honesty per adapter mode: live loads
        // and persists the real document/profiles, in-process
        // is host-supplied state only, unavailable is listed
        // but never grantable.
        for d in out.iter_mut() {
            if matches!(
                d.name.as_str(),
                "export_settings_bundle"
                    | "plan_settings_import"
                    | "plan_profile_migration"
                    | "apply_settings_import"
                    | "rollback_settings_import"
                    | "apply_profile_migration"
            ) {
                match &self.bundle_mode {
                    BundleMode::Live => d.description.push_str(
                        " (live settings document and profiles, reloaded before each verb; mutations persist and imports resync applet backends/host surfaces)",
                    ),
                    BundleMode::InProcess => d.description.push_str(
                        " (host-supplied in-process settings state only; mutations are not persisted and imports do not resync applet backends/host surfaces)",
                    ),
                    BundleMode::Unavailable(reason) => {
                        d.available = false;
                        d.description
                            .push_str(&format!(" [unavailable: {reason}]"));
                    }
                }
            }
        }
        out.push(desc(
            "shell",
            "clear_notifications",
            "Clear all shell notifications (adapter-local state until the host attaches live shell state)",
            true,
            true,
            schema(&[]),
        ));
        out
    }

    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list_notifications" => {
                let items = self.api.list_notifications().map_err(err)?;
                read(Json::obj(vec![(
                    "notifications",
                    Json::Arr(
                        items
                            .iter()
                            .map(|n| {
                                Json::obj(vec![
                                    ("id", Json::Num(n.id as f64)),
                                    ("app", Json::s(&n.app)),
                                    ("title", Json::s(&n.title)),
                                    ("body", Json::s(&n.body)),
                                    ("urgency", Json::s(n.urgency)),
                                    ("read", Json::Bool(n.read)),
                                    (
                                        "actions",
                                        Json::Arr(
                                            n.actions.iter().map(|a| Json::s(&a.id)).collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "push_notification" => {
                let urgency = match opt_str(args, "urgency")?.unwrap_or("normal") {
                    "low" => crabby_shell::Urgency::Low,
                    "normal" => crabby_shell::Urgency::Normal,
                    "critical" => crabby_shell::Urgency::Critical,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("urgency must be low|normal|critical, got {other:?}"),
                        })
                    }
                };
                let id = self
                    .api
                    .push_notification(
                        arg_str(args, "title")?,
                        opt_str(args, "body")?.unwrap_or(""),
                        urgency,
                        Vec::new(),
                        now,
                    )
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("id", Json::Num(id as f64))]),
                    format!("Dismiss notification {id}"),
                    Json::obj(vec![
                        ("op", Json::s("dismiss_notification")),
                        ("id", Json::Num(id as f64)),
                    ]),
                )
            }
            "dismiss_notification" => {
                let id = arg_u64(args, "id")?;
                let snapshot = self
                    .api
                    .notifications
                    .items()
                    .iter()
                    .find(|n| n.id == id)
                    .cloned()
                    .map(|n| vec![n]);
                self.api
                    .dismiss_notification(id, confirmed, now)
                    .map_err(err)?;
                match snapshot {
                    Some(items) => {
                        let key = self.stash_notifications(items);
                        undoable(
                            Json::obj(vec![("dismissed", Json::Bool(true))]),
                            format!("Restore dismissed notification {id}"),
                            Json::obj(vec![
                                ("op", Json::s("restore_notifications")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    None => mutated(
                        Json::obj(vec![("dismissed", Json::Bool(true))]),
                        "notification was not found to snapshot",
                    ),
                }
            }
            "clear_notifications" => {
                let snapshot = self.api.notifications.items().to_vec();
                let n = self.api.clear_notifications(confirmed, now).map_err(err)?;
                let key = self.stash_notifications(snapshot);
                undoable(
                    Json::obj(vec![("cleared", Json::Num(n as f64))]),
                    format!("Restore {n} cleared notification(s)"),
                    Json::obj(vec![
                        ("op", Json::s("restore_notifications")),
                        ("key", Json::Num(key as f64)),
                    ]),
                )
            }
            "activate_notification_action" => {
                let label = self
                    .api
                    .activate_notification_action(
                        arg_u64(args, "id")?,
                        arg_str(args, "action_id")?,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![("activated", Json::s(label))]),
                    "host dispatches the action id; effect cannot be undone here",
                )
            }
            "list_clipboard" => {
                let items = self
                    .api
                    .list_clipboard(opt_str(args, "query")?.unwrap_or(""))
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "entries",
                    Json::Arr(
                        items
                            .iter()
                            .map(|c| {
                                Json::obj(vec![
                                    ("index", Json::Num(c.index as f64)),
                                    ("preview", Json::s(&c.preview)),
                                    ("sensitive", Json::Bool(c.sensitive)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "get_clipboard" => {
                let text = self
                    .api
                    .get_clipboard(arg_u64(args, "index")? as usize, now)
                    .map_err(err)?;
                read(Json::obj(vec![("text", Json::s(text))]))
            }
            "clear_clipboard" => {
                let n = self.api.clear_clipboard(confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![("cleared", Json::Num(n as f64))]),
                    "no undo: cleared clipboard entries (possibly sensitive) are not retained",
                )
            }
            "list_apps" => {
                let apps = self.api.list_apps().map_err(err)?;
                read(Json::obj(vec![(
                    "apps",
                    Json::Arr(
                        apps.iter()
                            .map(|a| {
                                Json::obj(vec![
                                    ("name", Json::s(&a.name)),
                                    ("comment", Json::s(&a.comment)),
                                    ("categories", Json::s(&a.categories)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "launch_app" => {
                // Returns argv for the host to spawn; the adapter
                // itself spawns nothing, and argv is not returned
                // to the agent (it can carry private paths).
                let argv = self
                    .api
                    .launch_app(arg_str(args, "name")?, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("launch_planned", Json::Bool(true)),
                        ("argv_len", Json::Num(argv.len() as f64)),
                    ]),
                    "host spawns the planned argv; nothing spawned by the adapter",
                )
            }
            "evaluate" => {
                let value = self
                    .api
                    .evaluate(arg_str(args, "expr")?, now)
                    .map_err(err)?;
                read(Json::obj(vec![("value", Json::Num(value))]))
            }
            "search_overlay" => {
                use crabby_shell::search_overlay_model::SearchFilter;
                let filter = match opt_str(args, "filter")? {
                    None => SearchFilter::All,
                    Some(id) => {
                        SearchFilter::from_id(id).ok_or_else(|| BusError::InvalidInput {
                            reason: format!(
                            "unknown filter {id:?}: use all, apps, settings, actions or recents"
                        ),
                        })?
                    }
                };
                let groups = self
                    .api
                    .search_overlay(arg_str(args, "query")?, filter, now)
                    .map_err(err)?;
                read(Json::obj(vec![
                    (
                        "best",
                        crabby_shell::search_overlay_model::best_match(&groups)
                            .map(|r| Json::s(&r.id))
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "groups",
                        Json::Arr(
                            groups
                                .iter()
                                .map(|g| {
                                    Json::obj(vec![
                                        ("kind", Json::s(g.kind.id())),
                                        ("total", Json::Num(g.total as f64)),
                                        (
                                            "results",
                                            Json::Arr(
                                                g.results
                                                    .iter()
                                                    .map(|r| {
                                                        Json::obj(vec![
                                                            ("id", Json::s(&r.id)),
                                                            ("title", Json::s(&r.title)),
                                                            ("subtitle", Json::s(&r.subtitle)),
                                                            ("score", Json::Num(r.score as f64)),
                                                        ])
                                                    })
                                                    .collect(),
                                            ),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]))
            }
            "start_search_federation" => {
                let v = self
                    .api
                    .start_search_federation(
                        arg_str(args, "query")?,
                        opt_u64(args, "limit")?.unwrap_or(20) as usize,
                        opt_bool(args, "private_mode", false)?,
                        now,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("query", Json::s(&v.query)),
                    ("query_truncated", Json::Bool(v.query_truncated)),
                    ("query_stripped", Json::Num(v.query_stripped as f64)),
                    (
                        "results",
                        Json::Arr(
                            v.results
                                .iter()
                                .map(|r| {
                                    Json::obj(vec![
                                        ("source", Json::s(&r.source)),
                                        ("id", Json::s(&r.id)),
                                        ("title", Json::s(&r.title)),
                                        ("subtitle", Json::s(&r.subtitle)),
                                        ("score", Json::Num(f64::from(r.score))),
                                        ("tier", Json::s(&r.tier)),
                                        ("pinned", Json::Bool(r.pinned)),
                                        ("merged_sources", strings(&r.merged_sources)),
                                        (
                                            "accessibility_label",
                                            Json::s(&r.accessibility_label),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "duplicates_removed",
                        Json::Num(v.duplicates_removed as f64),
                    ),
                    (
                        "suppressed_private",
                        Json::Num(v.suppressed_private as f64),
                    ),
                    (
                        "suppressed_by_policy",
                        Json::Num(v.suppressed_by_policy as f64),
                    ),
                    ("record_query", Json::Bool(v.record_query)),
                    ("record_selection", Json::Bool(v.record_selection)),
                    (
                        "note",
                        Json::s(
                            "read-only federation plan over builtin corpus + installed apps; no recents, files, values, or exec strings, nothing launched or recorded by this call",
                        ),
                    ),
                ]))
            }
            "plan_start_history_forget" => {
                let v = self
                    .api
                    .plan_start_history_forget(
                        arg_str(args, "scope")?,
                        opt_str(args, "value")?.unwrap_or(""),
                    )
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("steps", strings(&v.steps)),
                    (
                        "requires_confirmation",
                        Json::Bool(v.requires_confirmation),
                    ),
                    ("local_only", Json::Bool(v.local_only)),
                    ("reason", Json::s(&v.reason)),
                    (
                        "note",
                        Json::s(
                            "read-only forget plan; steps only, deletes nothing, no history contents exposed",
                        ),
                    ),
                ]))
            }
            "assess_session_health" => {
                let session = saved_session_arg(args, now)?;
                let policy = session_policy_arg(args)?;
                let health = self
                    .api
                    .assess_session_health(&session, &policy, now)
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("score", Json::Num(health.score as f64)),
                    ("age_secs", Json::Num(health.age_secs as f64)),
                    ("stale", Json::Bool(health.stale)),
                    ("future_dated", Json::Bool(health.future_dated)),
                    ("crash_loop_apps", strings(&health.crash_loop_apps)),
                    (
                        "duplicate_windows",
                        Json::Num(health.duplicate_windows as f64),
                    ),
                    ("notes", strings(&health.notes)),
                    (
                        "note",
                        Json::s(
                            "read-only session-health assessment over the caller-supplied snapshot (none supplied = empty snapshot saved now); counts and app ids only, no window titles",
                        ),
                    ),
                ]))
            }
            "plan_session_restore" => {
                let session = saved_session_arg(args, now)?;
                let policy = session_policy_arg(args)?;
                let mut monitors = Vec::new();
                if let Some(rows) = opt_arr(args, "monitors")? {
                    for row in rows {
                        monitors.push(crabby_shell::MonitorInfo::new(
                            opt_str(row, "name")?.unwrap_or(""),
                            crabby_wm::model::Geo::new(
                                opt_i64(row, "x")?.unwrap_or(0) as i32,
                                opt_i64(row, "y")?.unwrap_or(0) as i32,
                                opt_u64(row, "w")?.unwrap_or(1920) as i32,
                                opt_u64(row, "h")?.unwrap_or(1080) as i32,
                            ),
                            opt_bool(row, "primary", monitors.is_empty())?,
                            opt_u64(row, "scale_milli")?.unwrap_or(1000) as u32,
                        ));
                    }
                }
                if monitors.is_empty() {
                    // No topology supplied: one primary monitor
                    // with a nominal work area, named as such in
                    // the note; never a guessed real layout.
                    monitors.push(crabby_shell::MonitorInfo::new(
                        "",
                        crabby_wm::model::Geo::new(0, 0, 1920, 1080),
                        true,
                        1000,
                    ));
                }
                let env = crabby_shell::RestoreEnvironment {
                    monitors,
                    workspace_count: opt_u64(args, "workspace_count")?.unwrap_or(1) as usize,
                    installed_apps: strs_arg(args, "installed_apps")?.into_iter().collect(),
                    running_apps: strs_arg(args, "running_apps")?.into_iter().collect(),
                    now,
                };
                let plan = self
                    .api
                    .plan_session_restore(&session, &env, &policy, confirmed, now)
                    .map_err(err)?;
                // Control+confirmation plan: the facade
                // launches/moves nothing, the host executes.
                mutated(
                    Json::obj(vec![
                        ("summary", Json::s(plan.summary())),
                        ("verdict", Json::s(plan.verdict.label())),
                        ("launches", Json::Num(plan.launches() as f64)),
                        ("placements", Json::Num(plan.placements() as f64)),
                        (
                            "total_stagger_ms",
                            Json::Num(plan.total_stagger_ms() as f64),
                        ),
                        (
                            "waves",
                            Json::Arr(
                                plan.waves
                                    .iter()
                                    .map(|wave| {
                                        Json::obj(vec![
                                            ("delay_ms", Json::Num(wave.delay_ms as f64)),
                                            (
                                                "steps",
                                                Json::Arr(
                                                    wave.steps
                                                        .iter()
                                                        .map(session_step_json)
                                                        .collect(),
                                                ),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                        (
                            "skips",
                            Json::Arr(plan.skips.iter().map(session_step_json).collect()),
                        ),
                        ("warnings", strings(&plan.warnings)),
                        (
                            "active_workspace",
                            Json::Num(plan.active_workspace as f64),
                        ),
                        (
                            "focus_app",
                            plan.focus_app.as_ref().map(Json::s).unwrap_or(Json::Null),
                        ),
                        ("mru_apps", strings(&plan.mru_apps)),
                        ("session_age_secs", Json::Num(plan.session_age_secs as f64)),
                        ("clean_shutdown", Json::Bool(plan.clean_shutdown)),
                        (
                            "note",
                            Json::s(
                                "session-restore plan only over the caller-supplied snapshot/environment (none supplied = empty snapshot, one nominal primary monitor, no installed apps assumed); the facade launches and moves nothing, the host executes the waves, window titles withheld",
                            ),
                        ),
                    ]),
                    "plan only; host has not executed the restore waves, nothing launched or moved",
                )
            }
            "plan_notification_digest" => {
                let (policy, clock) = digest_args(args, now)?;
                let plan = self
                    .api
                    .plan_notification_digest(&policy, &clock)
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("summary", Json::s(plan.summary())),
                    ("valid", Json::Bool(plan.valid)),
                    ("errors", strings(&plan.errors)),
                    ("due_now", Json::Bool(plan.due_now)),
                    (
                        "due_schedule",
                        plan.due_schedule
                            .as_ref()
                            .map(Json::s)
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "next_release_in_secs",
                        plan.next_release_in_secs
                            .map(|n| Json::Num(n as f64))
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "sections",
                        Json::Arr(
                            plan.sections
                                .iter()
                                .map(|section| {
                                    Json::obj(vec![
                                        ("app", Json::s(&section.app)),
                                        ("summary", Json::s(section.summary())),
                                        ("overflow", Json::Num(section.overflow as f64)),
                                        (
                                            "items",
                                            Json::Arr(
                                                section
                                                    .items
                                                    .iter()
                                                    .map(|item| {
                                                        Json::obj(vec![
                                                            (
                                                                "id",
                                                                Json::Num(item.id as f64),
                                                            ),
                                                            ("app", Json::s(&item.app)),
                                                            (
                                                                "title",
                                                                Json::s(&item.title),
                                                            ),
                                                            (
                                                                "urgency",
                                                                Json::s(match item.urgency {
                                                                    crabby_shell::Urgency::Low => {
                                                                        "low"
                                                                    }
                                                                    crabby_shell::Urgency::Normal => {
                                                                        "normal"
                                                                    }
                                                                    crabby_shell::Urgency::Critical => {
                                                                        "critical"
                                                                    }
                                                                }),
                                                            ),
                                                            (
                                                                "created_unix",
                                                                Json::Num(
                                                                    item.created_unix as f64,
                                                                ),
                                                            ),
                                                            (
                                                                "repeats",
                                                                Json::Num(
                                                                    item.repeats as f64,
                                                                ),
                                                            ),
                                                        ])
                                                    })
                                                    .collect(),
                                            ),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "deliver_now",
                        Json::Arr(
                            plan.deliver_now
                                .iter()
                                .map(|id| Json::Num(*id as f64))
                                .collect(),
                        ),
                    ),
                    (
                        "held",
                        Json::Arr(
                            plan.held
                                .iter()
                                .map(|h| {
                                    Json::obj(vec![
                                        ("id", Json::Num(h.id as f64)),
                                        ("app", Json::s(&h.app)),
                                        (
                                            "release_in_secs",
                                            h.release_in_secs
                                                .map(|n| Json::Num(n as f64))
                                                .unwrap_or(Json::Null),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "excluded",
                        Json::Arr(
                            plan.excluded
                                .iter()
                                .map(|(reason, count)| {
                                    Json::obj(vec![
                                        ("reason", Json::s(reason.id())),
                                        ("count", Json::Num(*count as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("truncated_input", Json::Num(plan.truncated_input as f64)),
                    ("critical_held", Json::Num(plan.critical_held as f64)),
                    (
                        "note",
                        Json::s(
                            "read-only notification digest plan over the center (clock defaults to now read as UTC unless weekday/minute_of_day supplied); ids/apps/truncated titles only, bodies never included, nothing marked read or presented - the host presents a due digest and arms the timer",
                        ),
                    ),
                ]))
            }
            "validate_digest_policy" => {
                let (policy, clock) = digest_args(args, now)?;
                let errors = self
                    .api
                    .validate_digest_policy(&policy, &clock)
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("valid", Json::Bool(errors.is_empty())),
                    ("errors", strings(&errors)),
                    (
                        "note",
                        Json::s(
                            "read-only digest policy/clock validation; all problems at once, nothing changed",
                        ),
                    ),
                ]))
            }
            "privacy_overview" => {
                let kinds = self.api.privacy_overview(now).map_err(err)?;
                read(Json::obj(vec![(
                    "kinds",
                    Json::Arr(
                        kinds
                            .iter()
                            .map(|k| {
                                Json::obj(vec![
                                    ("kind", Json::s(k.kind.key())),
                                    ("global_on", Json::Bool(k.global_on)),
                                    ("default_policy", Json::s(k.default_policy.key())),
                                    ("allowed_apps", Json::Num(k.allowed_apps as f64)),
                                    ("denied_apps", Json::Num(k.denied_apps as f64)),
                                    ("ask_apps", Json::Num(k.ask_apps as f64)),
                                    ("temp_grants", Json::Num(k.temp_grants as f64)),
                                    ("pending_prompts", Json::Num(k.pending_prompts as f64)),
                                    (
                                        "last_access_unix",
                                        k.last_access_unix
                                            .map(|n| Json::Num(n as f64))
                                            .unwrap_or(Json::Null),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "list_app_permissions" => {
                let grants = self.api.list_app_permissions().map_err(err)?;
                read(Json::obj(vec![(
                    "grants",
                    Json::Arr(
                        grants
                            .iter()
                            .map(|g| {
                                Json::obj(vec![
                                    ("app_id", Json::s(&g.app_id)),
                                    ("kind", Json::s(g.kind)),
                                    ("decision", Json::s(g.decision)),
                                    ("scope", g.scope.map(Json::s).unwrap_or(Json::Null)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "recent_permission_access" => {
                let limit = match opt_u64(args, "limit")? {
                    Some(n) => n as usize,
                    None => 50,
                };
                let entries = self
                    .api
                    .recent_permission_access(opt_str(args, "kind")?, limit, now)
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "entries",
                    Json::Arr(
                        entries
                            .iter()
                            .map(|e| {
                                Json::obj(vec![
                                    ("at_unix", Json::Num(e.at_unix as f64)),
                                    ("app_id", Json::s(&e.app_id)),
                                    ("kind", Json::s(e.kind)),
                                    ("outcome", Json::s(e.outcome)),
                                    ("area", e.area.as_ref().map(Json::s).unwrap_or(Json::Null)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "revoke_app_permission" => {
                let removed = self
                    .api
                    .revoke_app_permission(
                        arg_str(args, "app_id")?,
                        arg_str(args, "kind")?,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![("revoked", Json::Bool(removed))]),
                    "re-grant in Settings > Privacy & security to undo (granting is user-only)",
                )
            }
            "set_default_permission_policy" => {
                self.api
                    .set_default_permission_policy(
                        arg_str(args, "kind")?,
                        arg_str(args, "policy")?,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("kind", Json::s(arg_str(args, "kind")?)),
                        ("policy", Json::s(arg_str(args, "policy")?)),
                    ]),
                    "change it back in Settings > Privacy & security (ask/deny only; allow is user-only)",
                )
            }
            "list_workspace_layouts" => {
                let items: Vec<Json> = self
                    .api
                    .list_workspace_layouts()
                    .map_err(err)?
                    .iter()
                    .map(layout_view_json)
                    .collect();
                read(Json::obj(vec![("layouts", Json::Arr(items))]))
            }
            "export_workspace_layouts" => {
                let text = self.api.export_workspace_layouts().map_err(err)?;
                read(Json::obj(vec![("text", Json::s(text))]))
            }
            "diff_workspace_layouts" => {
                let diff = self
                    .api
                    .diff_workspace_layouts(arg_str(args, "a_name")?, arg_str(args, "b_name")?)
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("summary", Json::s(diff.summary())),
                    ("identical", Json::Bool(diff.is_empty())),
                    (
                        "added",
                        Json::Arr(diff.added.iter().map(placement_json).collect()),
                    ),
                    (
                        "removed",
                        Json::Arr(diff.removed.iter().map(placement_json).collect()),
                    ),
                    (
                        "changed",
                        Json::Arr(
                            diff.changed
                                .iter()
                                .map(|c| {
                                    Json::obj(vec![
                                        ("app_id", Json::s(&c.app_id)),
                                        (
                                            "changes",
                                            Json::Arr(c.changes.iter().map(Json::s).collect()),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("unchanged", Json::Num(diff.unchanged as f64)),
                ]))
            }
            "save_workspace_layout" => {
                let name = arg_str(args, "name")?.to_string();
                let placements = match args.get("placements") {
                    None => Vec::new(),
                    Some(Json::Arr(rows)) => rows
                        .iter()
                        .map(placement_arg)
                        .collect::<Result<Vec<_>, _>>()?,
                    Some(_) => {
                        return Err(BusError::InvalidInput {
                            reason: "placements must be an array".into(),
                        })
                    }
                };
                let id = self
                    .api
                    .save_workspace_layout(
                        &name,
                        opt_str(args, "description")?.unwrap_or(""),
                        placements,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("id", Json::Num(id as f64)), ("name", Json::s(&name))]),
                    format!("Delete workspace layout {name}"),
                    Json::obj(vec![
                        ("op", Json::s("delete_workspace_layout")),
                        ("name", Json::s(name)),
                    ]),
                )
            }
            "rename_workspace_layout" => {
                let name = arg_str(args, "name")?.to_string();
                let new_name = arg_str(args, "new_name")?.to_string();
                self.api
                    .rename_workspace_layout(&name, &new_name, confirmed, now)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("name", Json::s(&new_name))]),
                    format!("Rename workspace layout back to {name}"),
                    Json::obj(vec![
                        ("op", Json::s("rename_workspace_layout")),
                        ("name", Json::s(new_name)),
                        ("new_name", Json::s(name)),
                    ]),
                )
            }
            "duplicate_workspace_layout" => {
                let id = self
                    .api
                    .duplicate_workspace_layout(
                        arg_str(args, "name")?,
                        opt_str(args, "new_name")?,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                let copy_name = self
                    .api
                    .list_workspace_layouts()
                    .ok()
                    .and_then(|items| items.into_iter().find(|v| v.id == id).map(|v| v.name));
                match copy_name {
                    Some(copy_name) => undoable(
                        Json::obj(vec![
                            ("id", Json::Num(id as f64)),
                            ("name", Json::s(&copy_name)),
                        ]),
                        format!("Delete duplicated workspace layout {copy_name}"),
                        Json::obj(vec![
                            ("op", Json::s("delete_workspace_layout")),
                            ("name", Json::s(copy_name)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("id", Json::Num(id as f64))]),
                        "delete the copy to undo",
                    ),
                }
            }
            "delete_workspace_layout" => {
                let name = arg_str(args, "name")?.to_string();
                self.api
                    .delete_workspace_layout(&name, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![("deleted", Json::s(name))]),
                    "recreate or re-import the layout to undo",
                )
            }
            "set_workspace_layout_hotkey" => {
                let name = arg_str(args, "name")?.to_string();
                let prior =
                    self.api.list_workspace_layouts().ok().and_then(|items| {
                        items.into_iter().find(|v| v.name == name).map(|v| v.hotkey)
                    });
                self.api
                    .set_workspace_layout_hotkey(&name, opt_str(args, "hotkey")?, confirmed, now)
                    .map_err(err)?;
                match prior {
                    Some(prior) => undoable(
                        Json::obj(vec![
                            ("name", Json::s(&name)),
                            (
                                "hotkey",
                                opt_str(args, "hotkey")?.map(Json::s).unwrap_or(Json::Null),
                            ),
                        ]),
                        format!("Restore previous hotkey for layout {name}"),
                        Json::obj(vec![
                            ("op", Json::s("set_workspace_layout_hotkey")),
                            ("name", Json::s(name)),
                            ("hotkey", prior.as_ref().map(Json::s).unwrap_or(Json::Null)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("name", Json::s(name))]),
                        "set the hotkey back to undo",
                    ),
                }
            }
            "import_workspace_layouts" => {
                let summary = self
                    .api
                    .import_workspace_layouts(arg_str(args, "text")?, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![("summary", Json::s(summary))]),
                    "delete imported layouts to undo",
                )
            }
            "plan_workspace_layout_restore" => {
                use crabby_shell::workspace_layouts::{
                    CurrentWindow, LayoutWindowState, MissingAppPolicy, MonitorProfile,
                    RestoreOptions,
                };
                let mut current: Vec<CurrentWindow> = Vec::new();
                if let Some(rows) = opt_arr(args, "current_windows")? {
                    for row in rows {
                        current.push(CurrentWindow {
                            id: opt_u64(row, "id")?.unwrap_or(0),
                            app_id: opt_str(row, "app_id")?.unwrap_or("").to_string(),
                            title: opt_str(row, "title")?.unwrap_or("").to_string(),
                            workspace: opt_u64(row, "workspace")?.unwrap_or(0) as usize,
                            monitor_index: opt_u64(row, "monitor_index")?.unwrap_or(0) as usize,
                            rect: geo_arg(row, "rect")?,
                            state: LayoutWindowState::Normal,
                            sticky: opt_bool(row, "sticky", false)?,
                            always_on_top: opt_bool(row, "always_on_top", false)?,
                        });
                    }
                }
                let mut monitors: Vec<MonitorProfile> = Vec::new();
                if let Some(rows) = opt_arr(args, "monitors")? {
                    for row in rows {
                        monitors.push(MonitorProfile::new(
                            opt_str(row, "name")?.unwrap_or("primary"),
                            geo_arg(row, "work_area")?,
                            opt_bool(row, "primary", monitors.is_empty())?,
                        ));
                    }
                }
                if monitors.is_empty() {
                    monitors.push(MonitorProfile::new(
                        "primary",
                        crabby_wm::model::Geo::new(0, 0, 1920, 1080),
                        true,
                    ));
                }
                let installed: BTreeSet<String> =
                    strs_arg(args, "installed_apps")?.into_iter().collect();
                let mut options = RestoreOptions::default();
                if let Some(missing) = opt_str(args, "missing")? {
                    options.missing = match missing {
                        "launch_if_installed" => MissingAppPolicy::LaunchIfInstalled,
                        "skip" => MissingAppPolicy::Skip,
                        "report_only" => MissingAppPolicy::ReportOnly,
                        _ => {
                            return Err(BusError::InvalidInput {
                                reason: format!("unknown missing policy {missing:?}"),
                            })
                        }
                    };
                }
                options.resolve_overlaps = opt_bool(args, "resolve_overlaps", true)?;
                if let Some(gap) = opt_i64(args, "snap_gap")? {
                    options.snap_gap = gap as i32;
                }
                if let Some(count) = opt_u64(args, "workspace_count")? {
                    options.workspace_count = count as usize;
                }
                let plan = self
                    .api
                    .plan_workspace_layout_restore(
                        arg_str(args, "name")?,
                        &current,
                        &monitors,
                        &installed,
                        options,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("layout_id", Json::Num(plan.layout_id as f64)),
                        ("layout_name", Json::s(&plan.layout_name)),
                        ("summary", Json::s(plan.summary())),
                        ("moves", Json::Num(plan.moves() as f64)),
                        ("launches", Json::Num(plan.launches() as f64)),
                        ("skips", Json::Num(plan.skips() as f64)),
                        (
                            "steps",
                            Json::Arr(
                                plan.steps
                                    .iter()
                                    .map(|st| {
                                        Json::obj(vec![
                                            ("app_id", Json::s(st.app_id())),
                                            ("label", Json::s(st.label())),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                        (
                            "warnings",
                            Json::Arr(plan.warnings.iter().map(Json::s).collect()),
                        ),
                    ]),
                    "plan only in the facade; the host executes steps, nothing moved or launched yet",
                )
            }
            "export_settings_bundle" => {
                self.refresh_bundle_live()?;
                let pages: Vec<String> = strs_arg(args, "pages")?;
                let page_refs: Vec<&str> = pages.iter().map(String::as_str).collect();
                let text = self
                    .api
                    .export_settings_bundle(
                        &page_refs,
                        opt_bool(args, "include_profiles", false)?,
                        now,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("text", Json::s(text)),
                    (
                        "note",
                        Json::s("sensitive keys are excluded and never returned"),
                    ),
                ]))
            }
            "plan_settings_import" => {
                self.refresh_bundle_live()?;
                let plan = self
                    .api
                    .plan_settings_import(
                        arg_str(args, "text")?,
                        opt_str(args, "policy")?.unwrap_or("prefer-incoming"),
                        opt_bool(args, "allow_deletions", false)?,
                    )
                    .map_err(err)?;
                let follow = self.api.plan_settings_import_follow_through(&plan);
                read(migration_plan_json(&plan, &follow))
            }
            "plan_profile_migration" => {
                self.refresh_bundle_live()?;
                let plan = self
                    .api
                    .plan_profile_migration(
                        arg_str(args, "text")?,
                        opt_str(args, "policy")?.unwrap_or("skip-existing"),
                    )
                    .map_err(err)?;
                read(profile_plan_json(&plan))
            }
            "apply_settings_import" => {
                self.refresh_bundle_live()?;
                // Persist inside the facade call, BEFORE any
                // applet/host resync: persisting afterwards
                // left a failed save applied-but-unstored with
                // no undo token issued.
                let live = matches!(self.bundle_mode, BundleMode::Live);
                let summary = self
                    .api
                    .apply_settings_import_persisting(
                        arg_str(args, "text")?,
                        arg_str(args, "policy")?,
                        opt_bool(args, "allow_deletions", false)?,
                        confirmed,
                        now,
                        &mut |config| {
                            if live {
                                crabby_shell::settings::write_config_document(config)
                                    .map_err(|e| format!("save settings: {e}"))
                            } else {
                                Ok(())
                            }
                        },
                    )
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("summary", Json::s(summary))]),
                    "Roll back the settings import".into(),
                    Json::obj(vec![("op", Json::s("rollback_settings_import"))]),
                )
            }
            "rollback_settings_import" => {
                self.refresh_bundle_live()?;
                // Persist-first, as apply: a failed save keeps
                // the snapshot for retry instead of stranding
                // restored-but-unstored values.
                let live = matches!(self.bundle_mode, BundleMode::Live);
                let summary = self
                    .api
                    .rollback_settings_import_persisting(confirmed, now, &mut |config| {
                        if live {
                            crabby_shell::settings::write_config_document(config)
                                .map_err(|e| format!("save settings: {e}"))
                        } else {
                            Ok(())
                        }
                    })
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![("summary", Json::s(summary))]),
                    "import again to redo",
                )
            }
            "apply_profile_migration" => {
                self.refresh_bundle_live()?;
                let summary = self
                    .api
                    .apply_profile_migration(
                        arg_str(args, "text")?,
                        arg_str(args, "policy")?,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                self.persist_bundle_profiles()?;
                mutated(
                    Json::obj(vec![("summary", Json::s(summary))]),
                    "delete imported profiles to undo",
                )
            }
            "request_screenshot" => {
                let grant = self.api.request_screenshot(confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![(
                        "screenshot_dir",
                        Json::s(grant.dir.to_string_lossy()),
                    )]),
                    "single-use host capture grant; no image returned to the agent",
                )
            }
            // Shell surfaces (shell-next10): same shared entry
            // points as the GUI; writes confirmation-gated in
            // the facade (progress reporting control-only).
            "start_state" => {
                let view = self.api.start_state(now).map_err(err)?;
                read(Json::obj(vec![
                    ("layout", Json::s(view.layout)),
                    (
                        "cells",
                        Json::Arr(view.cells.into_iter().map(Json::s).collect()),
                    ),
                    (
                        "recommended",
                        Json::Arr(view.recommended.into_iter().map(Json::s).collect()),
                    ),
                ]))
            }
            "start_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_start_action(
                    arg_str(args, "op")?,
                    opt_str(args, "app_id")?.unwrap_or(""),
                    opt_str(args, "label")?.unwrap_or(""),
                    opt_str(args, "target")?.unwrap_or(""),
                    now,
                )
                .map_err(err)?;
                let out = self.api.start_apply(action, confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "Start state can be changed again from Start or shell.start_apply",
                )
            }
            "tray_state" => {
                let view = self
                    .api
                    .tray_state(now, crabby_shell::shell_surfaces::local_tz_offset_secs(now))
                    .map_err(err)?;
                read(Json::obj(vec![
                    (
                        "taskbar",
                        Json::Arr(view.taskbar.into_iter().map(Json::s).collect()),
                    ),
                    (
                        "overflow",
                        Json::Arr(view.overflow.into_iter().map(Json::s).collect()),
                    ),
                    (
                        "hidden",
                        Json::Arr(view.hidden.into_iter().map(Json::s).collect()),
                    ),
                    ("attention", Json::Num(view.attention as f64)),
                    ("dnd_active", Json::Bool(view.dnd_active)),
                    (
                        "dnd_rules",
                        Json::Arr(view.dnd_rules.into_iter().map(Json::s).collect()),
                    ),
                ]))
            }
            "tray_apply" => {
                use crabby_shell::shell_surfaces::TraySurfaceAction;
                use crabby_shell::system_tray_model::TrayVisibility;
                let action = match arg_str(args, "op")? {
                    "set_visibility" => TraySurfaceAction::SetVisibility {
                        id: opt_str(args, "id")?.unwrap_or("").into(),
                        visibility: TrayVisibility::parse(
                            opt_str(args, "visibility")?.unwrap_or(""),
                        )
                        .ok_or_else(|| BusError::InvalidInput {
                            reason: "visibility must be show, overflow, or hide".into(),
                        })?,
                    },
                    "add_dnd_rule" => TraySurfaceAction::AddDndRule {
                        name: opt_str(args, "name")?.unwrap_or("").into(),
                        days_mask: opt_u64(args, "days_mask")?.unwrap_or(0x7f) as u8,
                        start_minute: opt_u64(args, "start_minute")?.unwrap_or(0) as u16,
                        end_minute: opt_u64(args, "end_minute")?.unwrap_or(0) as u16,
                    },
                    "remove_dnd_rule" => TraySurfaceAction::RemoveDndRule {
                        name: opt_str(args, "name")?.unwrap_or("").into(),
                    },
                    "set_dnd_rule_enabled" => TraySurfaceAction::SetDndRuleEnabled {
                        name: opt_str(args, "name")?.unwrap_or("").into(),
                        enabled: opt_bool(args, "enabled", true)?,
                    },
                    "set_manual_dnd" => TraySurfaceAction::SetManualDnd {
                        on: opt_bool(args, "on", false)?,
                    },
                    "register_icon" => TraySurfaceAction::RegisterIcon {
                        id: opt_str(args, "id")?.unwrap_or("").into(),
                        app_id: opt_str(args, "app_id")?.unwrap_or("").into(),
                        label: opt_str(args, "label")?.unwrap_or("").into(),
                    },
                    "unregister_icon" => TraySurfaceAction::UnregisterIcon {
                        id: opt_str(args, "id")?.unwrap_or("").into(),
                    },
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown tray action {other:?}"),
                        })
                    }
                };
                let out = self.api.tray_apply(action, confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "tray/DND state can be changed again from the tray or shell.tray_apply",
                )
            }
            "snooze_notification" => {
                use crabby_shell::notification_center_model::SnoozePreset;
                let preset = match opt_str(args, "preset")? {
                    None | Some("unsnooze") => None,
                    Some("15m") => Some(SnoozePreset::FifteenMinutes),
                    Some("1h") => Some(SnoozePreset::OneHour),
                    Some("3h") => Some(SnoozePreset::ThreeHours),
                    Some("tomorrow") => Some(SnoozePreset::TomorrowMorning),
                    Some(other) => {
                        return Err(BusError::InvalidInput {
                            reason: format!(
                                "preset must be 15m, 1h, 3h, tomorrow, or unsnooze, not {other:?}"
                            ),
                        })
                    }
                };
                let out = self
                    .api
                    .snooze_notification(
                        arg_u64(args, "id")?,
                        preset,
                        confirmed,
                        now,
                        crabby_shell::shell_surfaces::local_tz_offset_secs(now),
                    )
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "unsnooze restores the notification to the center",
                )
            }
            "notification_groups" => {
                let groups = self
                    .api
                    .notification_groups(opt_str(args, "query")?.unwrap_or(""), now)
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "groups",
                    Json::Arr(groups.into_iter().map(Json::s).collect()),
                )]))
            }
            "taskbar_progress" => {
                let apps = self.api.taskbar_progress().map_err(err)?;
                read(Json::obj(vec![(
                    "apps",
                    Json::Arr(apps.into_iter().map(Json::s).collect()),
                )]))
            }
            "report_taskbar_progress" => {
                use crabby_shell::taskbar_progress_model::ProgressState;
                let state = match arg_str(args, "state")? {
                    "none" => ProgressState::None,
                    "indeterminate" => ProgressState::Indeterminate,
                    "normal" => ProgressState::Normal,
                    "paused" => ProgressState::Paused,
                    "error" => ProgressState::Error,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown progress state {other:?}"),
                        })
                    }
                };
                let percent = opt_u64(args, "percent")?.unwrap_or(0).min(100);
                let out = self
                    .api
                    .report_taskbar_progress(
                        arg_u64(args, "window_id")?,
                        arg_str(args, "app_id")?,
                        state,
                        percent as f32 / 100.0,
                        opt_str(args, "caption")?.map(str::to_string),
                        now,
                    )
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "report state none or let it expire to clear",
                )
            }
            // Shell-next11 surfaces (desktop/lock/windows/tray
            // status): same shared entry points as the GUI.
            "desktop_state" => {
                let rows = self.api.desktop_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "desktop_apply" => {
                // Host scans the real desktop folder; the agent
                // supplies only the op, never the entry set.
                let metas = desktop_metas();
                let (cols, rows) = desktop_grid();
                let action = crabby_shell::agent::AgentApi::parse_desktop_action(
                    arg_str(args, "op")?,
                    opt_str(args, "value")?.unwrap_or(""),
                    metas,
                    cols,
                    rows,
                )
                .map_err(err)?;
                let out = self
                    .api
                    .desktop_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "desktop layout can be changed again from the desktop or shell.desktop_apply",
                )
            }
            "lock_policy_state" => {
                let rows = self.api.lock_policy_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "lock_policy_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_lock_action(
                    arg_str(args, "op")?,
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_bool(args, "on", false)?,
                )
                .map_err(err)?;
                let out = self
                    .api
                    .lock_policy_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "lock policy can be changed by the user in Settings; weakening is refused here",
                )
            }
            "window_state" => {
                let rows = self.api.window_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "window_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_window_action(
                    arg_str(args, "op")?,
                    opt_u64(args, "id")?.unwrap_or(0),
                    opt_u64(args, "workspace")?.map(|w| w as usize),
                )
                .map_err(err)?;
                let out = self.api.window_apply(action, confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "window state can be changed again from the shell or shell.window_apply; close is model-only without a compositor channel",
                )
            }
            "tray_status" => {
                let settings = crabby_shell::settings::Settings::load();
                let battery = crabby_shell::desktop::read_battery();
                let tz = crabby_shell::shell_surfaces::local_tz_offset_secs(now);
                let inputs = crabby_shell::shell_surfaces::StatusInputs {
                    wifi: Some(settings.wifi),
                    volume_pct: settings.volume_pct,
                    muted: settings.muted,
                    battery_pct: battery.as_ref().map(|(pct, _)| *pct),
                    charging: battery
                        .as_ref()
                        .map(|(_, st)| st.to_lowercase().contains("charg"))
                        .unwrap_or(false),
                    bluetooth: Some(settings.bluetooth_enabled),
                    dnd_active: self.api.tray.dnd_active(now, tz, settings.do_not_disturb),
                };
                let events = calendar_agenda_events(now, tz);
                let rows = self
                    .api
                    .tray_status(&inputs, &events, now, tz)
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "taskbar_pins" => {
                let rows = self.api.taskbar_pins().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "taskbar_pin_apply" => {
                use crabby_shell::shell_surfaces::TaskbarPinAction;
                let app_id = opt_str(args, "app_id")?.unwrap_or("").to_string();
                let action = match arg_str(args, "op")? {
                    "pin" => TaskbarPinAction::Pin {
                        app_id,
                        label: opt_str(args, "label")?.unwrap_or("").into(),
                    },
                    "unpin" => TaskbarPinAction::Unpin { app_id },
                    "move" => TaskbarPinAction::Move {
                        app_id,
                        delta: opt_u64(args, "delta")?.unwrap_or(1) as i32,
                    },
                    "move_left" => TaskbarPinAction::Move { app_id, delta: -1 },
                    "move_right" => TaskbarPinAction::Move { app_id, delta: 1 },
                    "clear_recent" => TaskbarPinAction::ClearRecent { app_id },
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown taskbar pin action {other:?}"),
                        })
                    }
                };
                let out = self
                    .api
                    .taskbar_pin_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "taskbar pins can be changed again from the taskbar or shell.taskbar_pin_apply",
                )
            }
            "digest_state" => {
                let tz = crabby_shell::shell_surfaces::local_tz_offset_secs(now);
                let rows = self.api.digest_state(now, tz).map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "digest_apply" => {
                use crabby_shell::notification_digest::AppDigestMode;
                use crabby_shell::shell_surfaces::DigestAction;
                let action = match arg_str(args, "op")? {
                    "set_enabled" => DigestAction::SetEnabled {
                        on: opt_bool(args, "on", false)?,
                    },
                    "set_schedule" => DigestAction::SetSchedule {
                        id: opt_str(args, "id")?.unwrap_or("").into(),
                        minute_of_day: opt_u64(args, "minute_of_day")?.unwrap_or(0) as u16,
                        weekday_mask: opt_u64(args, "weekday_mask")?.unwrap_or(0x7f) as u8,
                        enabled: opt_bool(args, "enabled", true)?,
                    },
                    "set_app_rule" => DigestAction::SetAppRule {
                        app: opt_str(args, "app")?.unwrap_or("").into(),
                        mode: match opt_str(args, "mode")? {
                            None | Some("clear") => None,
                            Some(m) => Some(AppDigestMode::from_id(m).ok_or_else(|| {
                                BusError::InvalidInput {
                                    reason: format!(
                                        "mode must be immediate, digest, exclude, or clear, not {m:?}"
                                    ),
                                }
                            })?),
                        },
                    },
                    "set_critical_bypass" => DigestAction::SetCriticalBypass {
                        on: opt_bool(args, "on", true)?,
                    },
                    "release_now" => DigestAction::ReleaseNow,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown digest action {other:?}"),
                        })
                    }
                };
                let tz = crabby_shell::shell_surfaces::local_tz_offset_secs(now);
                let out = self
                    .api
                    .digest_apply(action, confirmed, now, tz)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "digest policy can be changed again from Notifications or shell.digest_apply",
                )
            }

            "layout_restore_apply" => {
                let out = self
                    .api
                    .layout_restore_apply(arg_str(args, "name")?, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "restore another layout or move windows back; missing-app launches are a host leg",
                )
            }
            "session_state" => {
                let rows = self.api.session_state(now).map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "session_apply" => {
                use crabby_shell::shell_surfaces::SessionAction;
                let action = match arg_str(args, "op")? {
                    "capture" => SessionAction::CaptureNow {
                        now,
                        clean_shutdown: true,
                    },
                    "clear" => SessionAction::Clear,
                    "set_restore_minimized" => SessionAction::SetRestoreMinimized {
                        on: opt_bool(args, "on", true)?,
                    },
                    "set_restore_focus" => SessionAction::SetRestoreFocus {
                        on: opt_bool(args, "on", true)?,
                    },
                    "restore_placements" => SessionAction::RestorePlacements { now },
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown session action {other:?}"),
                        })
                    }
                };
                let out = self
                    .api
                    .session_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "session snapshot can be cleared or recaptured from Settings or shell.session_apply",
                )
            }
            "quick_state" => {
                let rows = self.api.quick_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "quick_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_quick_action(
                    arg_str(args, "op")?,
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "percent")?.unwrap_or(0).min(100) as u8,
                    opt_u64(args, "index")?.unwrap_or(0) as usize,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.quick_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "quick tiles/settings can be changed again from Quick Settings or shell.quick_apply; host backend leg is Partial")
            }
            "switcher_state" => {
                let rows = self.api.switcher_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "switcher_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_switcher_action(
                    arg_str(args, "op")?,
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_bool(args, "on", false)?,
                    opt_u64(args, "number")?.unwrap_or(0),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .switcher_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "switcher prefs can be changed again from the strip or shell.switcher_apply",
                )
            }
            "idle_state" => {
                let rows = self.api.idle_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "idle_apply" => {
                use crabby_shell::shell_surfaces::IdleAction2;
                let action = match arg_str(args, "op")? {
                    "set_lock_idle" => IdleAction2::SetLockIdle {
                        secs: opt_u64(args, "secs")?.unwrap_or(0) as i64,
                    },
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown idle action {other:?}"),
                        })
                    }
                };
                let out = self.api.idle_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "idle lock timeout is tighten-only for agents; the user may weaken it in Settings")
            }
            "policy_audit_state" => {
                let verdict = match opt_str(args, "verdict")? {
                    None => None,
                    Some(v) => Some(
                        crabby_shell::policy_audit::AuditVerdict::from_id(v).ok_or_else(|| {
                            BusError::InvalidInput {
                                reason: format!(
                                    "verdict must be allowed, denied, or unconfigured, not {v:?}"
                                ),
                            }
                        })?,
                    ),
                };
                let rows = self
                    .api
                    .policy_audit_state(
                        verdict,
                        opt_str(args, "policy")?,
                        opt_str(args, "actor_filter")?,
                        opt_u64(args, "limit")?.unwrap_or(50) as usize,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "policy_audit_apply" => {
                use crabby_shell::shell_surfaces::PolicyAuditAction;
                let action = match arg_str(args, "op")? {
                    "prune" => PolicyAuditAction::Prune {
                        keep: opt_u64(args, "keep")?.unwrap_or(0) as usize,
                    },
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown policy audit action {other:?}"),
                        })
                    }
                };
                let out = self
                    .api
                    .policy_audit_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "pruned audit decisions cannot be restored",
                )
            }

            "family_state" => {
                let rows = self.api.family_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "family_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_family_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.family_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "family limits are tighten-only for agents; the confirmed user may loosen in Settings")
            }
            "policy_state" => {
                let rows = self.api.policy_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "policy_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_policy_action(
                    arg_str(args, "op")?,
                    opt_str(args, "scope")?.unwrap_or("user"),
                    opt_str(args, "id")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.policy_apply(action, confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "policy is tighten-only for agents; the confirmed user may loosen in Settings",
                )
            }
            "search_prefs_state" => {
                let rows = self.api.search_prefs_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "search_prefs_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_search_action(
                    arg_str(args, "op")?,
                    opt_str(args, "key")?.unwrap_or(""),
                    opt_bool(args, "on", false)?,
                    opt_u64(args, "number")?.unwrap_or(0),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .search_prefs_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "search prefs are tighten-only for agents; the confirmed user may loosen in Settings")
            }
            "plans_preview" => {
                let request = crabby_shell::agent::AgentApi::parse_plan_request(
                    arg_str(args, "op")?,
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_str(args, "extra")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_u64(args, "number2")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let rows = self.api.plans_preview(request).map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "sound_state" => {
                let rows = self.api.sound_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "sound_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_sound_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.sound_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "mic access/grants are tighten-only for agents; the confirmed user may loosen in Settings; nothing was played or captured")
            }
            "power_state" => {
                let rows = self.api.power_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "power_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_power_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.power_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "power loosening is user-only in Settings; nothing slept, hibernated or shut down")
            }
            "focus_state" => {
                let rows = self.api.focus_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "focus_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_focus_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                    now,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.focus_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "notification exposure loosening is user-only in Settings; no notification content was read")
            }
            "devices_state" => {
                let rows = self.api.devices_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "devices_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_devices_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .devices_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "discoverable/autoplay loosening is user-only in Settings; nothing paired, connected, printed or scanned")
            }
            "update_state" => {
                let rows = self.api.update_state(now).map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "update_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_update_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                    now,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.update_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "pause shortening and restart scheduling are user-only in Settings; nothing was checked, installed, restarted or reset")
            }
            "apps_state" => {
                let rows = self.api.apps_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "apps_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_apps_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.apps_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "granting defaults or aliases is user-only in Settings; nothing was installed or uninstalled")
            }
            "display_state" => {
                let rows = self.api.display_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "display_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_display_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .display_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "display loosening is user-only in Settings; nothing was reconfigured, compositor leg owed")
            }
            "accounts_state" => {
                let rows = self.api.accounts_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "accounts_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_accounts_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .accounts_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "weakening sign-in is user-only in Settings; no credential or unlock action exists")
            }
            "personalization_state" => {
                let rows = self.api.personalization_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "personalization_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_personalization_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .personalization_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "lock/Start exposure loosening is user-only in Settings; nothing was repainted, compositor leg owed")
            }
            "network_state" => {
                let rows = self.api.network_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "network_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_network_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .network_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling radios, hotspot or proxy and connecting are user-only in Settings; no password action exists")
            }
            "time_language_state" => {
                let rows = self.api.time_language_state(now).map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "time_language_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_time_language_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .time_language_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "weakening clock sync or enabling dictation/tracking is user-only in Settings; the clock was not set")
            }
            "privacy_state" => {
                let rows = self.api.privacy_state(now).map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "privacy_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_privacy_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                    now,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .privacy_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "granting or loosening permissions is user-only in Settings; nothing was enforced live")
            }
            "gaming_state" => {
                let rows = self.api.gaming_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "gaming_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_gaming_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.gaming_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling overlay, capture or recording and launching games are user-only in Settings; nothing was launched or recorded")
            }
            "accessibility_state" => {
                let rows = self.api.accessibility_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "accessibility_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_accessibility_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .accessibility_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "disabling or weakening accessibility features is user-only in Settings; nothing was magnified, filtered or spoken")
            }
            "multitasking_state" => {
                let rows = self.api.multitasking_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "multitasking_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_multitasking_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .multitasking_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling timeline or cross-device resume is user-only in Settings; no window was moved")
            }
            "input_state" => {
                let rows = self.api.input_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "input_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_input_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0),
                    opt_bool(args, "on", false)?,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.input_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling devices and remapping shortcuts is user-only in Settings; no device was reconfigured")
            }
            "fonts_text_state" => {
                let rows = self.api.fonts_text_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "fonts_text_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_group21_action(
                    "fonts-text",
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .fonts_text_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "installing or removing fonts is user-only in Settings; nothing was installed",
                )
            }
            "colour_state" => {
                let rows = self.api.colour_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "colour_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_group21_action(
                    "colour",
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.colour_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling transparency or animation is user-only in Settings; nothing was repainted")
            }
            "speech_state" => {
                let rows = self.api.speech_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "speech_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_group21_action(
                    "speech",
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.speech_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling speech, dictation or voice typing is user-only in Settings; recordings are never retained")
            }
            "remote_state" => {
                let rows = self.api.remote_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "remote_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_group21_action(
                    "remote",
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.remote_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling remote, casting or phone link is user-only in Settings; nothing connected or cast and no credential or PIN exists")
            }
            "storage_state" => {
                let rows = self.api.storage_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "storage_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_group21_action(
                    "storage",
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .storage_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling cleanup or shortening retention is user-only in Settings; cleanup never executes from settings")
            }
            "advanced_state" => {
                let rows = self.api.advanced_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "advanced_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_group21_action(
                    "advanced",
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .advanced_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "developer mode, discovery, clipboard sync, env/config values and tasks are user-only in Settings; nothing ran")
            }
            "widgets_state" => {
                let rows = self.api.widgets_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "widgets_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .widgets_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling news/location and adding widgets is user-only in the shell panel; nothing was fetched")
            }
            "clipboard_state" => {
                let rows = self.api.clipboard_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "clipboard_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .clipboard_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling clipboard history/sync is user-only in the shell panel; contents were never read or pasted")
            }
            "emoji_state" => {
                let rows = self.api.emoji_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "emoji_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.emoji_apply(action, confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "nothing was typed, pasted or fetched; GIFs are local seeded entries",
                )
            }
            "snip_state" => {
                let rows = self.api.snip_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "snip_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.snip_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling recording audio is user-only in the shell panel; nothing was captured, saved or shared")
            }
            "taskview_state" => {
                let rows = self.api.taskview_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "taskview_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .taskview_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling timeline/wallpaper exposure and adding desktops is user-only in the shell panel; no window was switched")
            }
            "quickedit_state" => {
                let rows = self.api.quickedit_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "quickedit_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .quickedit_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "turning tiles on and entering edit mode is user-only in the shell panel; no radio or slider changed live")
            }
            "share_state" => {
                let rows = self.api.share_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "share_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.share_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling nearby/discoverability/targets is user-only in the shell panel; nothing was discovered or sent")
            }
            "greeter_state" => {
                let rows = self.api.greeter_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "greeter_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .greeter_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "exposing lock content and enabling sign-in options is user-only in the shell panel; no credential was handled and nobody was unlocked")
            }

            "printqueue_state" => {
                let rows = self.api.printqueue_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "printqueue_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .printqueue_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling printer sharing and resuming/printing/cancelling jobs is user-only in the shell panel; nothing was printed")
            }
            "flyout_state" => {
                let rows = self.api.flyout_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "flyout_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.flyout_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling discoverability/VPN/spatial audio and raising volume beyond its cap is user-only in the shell panel; no radio or audio changed live")
            }
            "desktopmenu_state" => {
                let rows = self.api.desktopmenu_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "desktopmenu_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .desktopmenu_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "exposing system locations and hidden files is user-only in the shell panel; no icon moved and no file was created")
            }
            "oobe_state" => {
                let rows = self.api.oobe_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "oobe_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.oobe_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "settling or skipping first-run steps is user-only in the shell panel and the privacy step is never agent-skippable; no credential was handled")
            }
            "startrecs_state" => {
                let rows = self.api.startrecs_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "startrecs_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .startrecs_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling recommendations/history/websites is user-only in the shell panel; nothing was launched or opened")
            }
            "trayoverflow_state" => {
                let rows = self.api.trayoverflow_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "trayoverflow_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .trayoverflow_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "always-showing sensitive tray indicators is user-only in the shell panel; jump-list paths are never returned")
            }
            "notifgroups_state" => {
                let rows = self.api.notifgroups_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "notifgroups_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .notifgroups_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling notification breakthrough/previews/history is user-only in the shell panel; contents are never returned")
            }
            "searchproviders_state" => {
                let rows = self.api.searchproviders_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "searchproviders_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .searchproviders_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling the web provider, query logging or history is user-only in the shell panel; no query was run or logged")
            }
            "sessionpower_state" => {
                let rows = self.api.sessionpower_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "sessionpower_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .sessionpower_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "dropping confirmations, showing sensitive restore entries or enabling restore is user-only; no sign-out, switch, lock or power action ran")
            }
            "windowrules_state" => {
                let rows = self.api.windowrules_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "windowrules_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .windowrules_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "enabling rules or always-on-top is user-only; no window changed live",
                )
            }
            "inputmethod_state" => {
                let rows = self.api.inputmethod_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "inputmethod_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .inputmethod_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling methods, per-app memory or prediction is user-only; typed content is never logged")
            }
            "layoutbackup_state" => {
                let rows = self.api.layoutbackup_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "layoutbackup_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .layoutbackup_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "choosing replace, verifying snapshots or exposing layout contents is user-only; nothing was exported or imported")
            }
            "kiosk_state" => {
                let rows = self.api.kiosk_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "kiosk_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self.api.kiosk_apply(action, confirmed, now).map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling or disabling kiosk, weakening lockdown or allowing apps is user/admin-only; kiosk was not enforced live")
            }
            "shelldiag_state" => {
                let rows = self.api.shelldiag_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "shelldiag_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .shelldiag_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling counters, unredacting exports or faking health is user-only; counters are estimates")
            }
            "a11yshortcuts_state" => {
                let rows = self.api.a11yshortcuts_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "a11yshortcuts_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .a11yshortcuts_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "enabling or rebinding shortcuts is user-only; no shortcut changed live",
                )
            }
            "extensions_state" => {
                let rows = self.api.extensions_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "extensions_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .extensions_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling the host or extensions, granting capabilities or changing trust is user-only; no third-party code ran")
            }
            "hostlegs_state" => {
                let rows = self.api.hostlegs_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .hostlegs_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "faking leg health, weakening fallbacks or executing probes is user/host-leg only; no probe ran")
            }
            "staterepair_state" => {
                let rows = self.api.staterepair_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "staterepair_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .staterepair_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "choosing quarantine, migration or reset is user-only; no file was repaired, renamed or deleted")
            }
            "consistency_state" => {
                let rows = self.api.consistency_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "consistency_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .consistency_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("status", Json::s(out.status.as_str())),
                        ("message", Json::s(out.message)),
                    ]),
                    "faking findings or auto-fixing is not possible here; the audit is report-only",
                )
            }
            "perfbudget_state" => {
                let rows = self.api.perfbudget_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "perfbudget_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .perfbudget_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "faking estimates or status is user-only; figures are labelled estimates, no telemetry")
            }
            "guestsession_state" => {
                let rows = self.api.guestsession_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "guestsession_apply" => {
                let action = crabby_shell::agent::AgentApi::parse_panel_action(
                    arg_str(args, "op")?,
                    opt_str(args, "name")?.unwrap_or(""),
                    opt_str(args, "value")?.unwrap_or(""),
                    opt_u64(args, "number")?.unwrap_or(0) as i64,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                let out = self
                    .api
                    .guestsession_apply(action, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![("status", Json::s(out.status.as_str())), ("message", Json::s(out.message))]), "enabling guest sessions or weakening isolation is user-only; no session was started or switched")
            }
            "hostexec_state" => {
                let rows = self.api.hostexec_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostexec_assess" => {
                let rows = self
                    .api
                    .hostexec_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: probes, repairs, resets, layout applies, guest wipes and capability grants are host-confirmed execution only; nothing ran")
            }
            "hostlegs2_state" => {
                let rows = self.api.hostlegs2_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs2_assess" => {
                let rows = self
                    .api
                    .hostlegs2_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: session/CUPS/indexer/IME/compositor/kiosk/sandbox execution is host-confirmed only; nothing ran")
            }
            "hostlegs3_state" => {
                let rows = self.api.hostlegs3_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs3_assess" => {
                let rows = self
                    .api
                    .hostlegs3_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-deep/D-Bus/IPP/extension-runtime/compositor-deep/session-deep/accessibility-deep execution is host-confirmed only; nothing ran")
            }
            "hostlegs4_state" => {
                let rows = self.api.hostlegs4_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs4_assess" => {
                let rows = self
                    .api
                    .hostlegs4_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-watch/D-Bus-props/Wayland-proto/WASM-deep/IPP-hardened/session-inhibit/accessibility-tree execution is host-confirmed only; nothing ran")
            }
            "hostlegs5_state" => {
                let rows = self.api.hostlegs5_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs5_assess" => {
                let rows = self
                    .api
                    .hostlegs5_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-inotify/D-Bus-signals/Wayland-xdg/WASM-interp/IPP-localhost/session-lockseat/accessibility-events/kiosk-gate execution is host-confirmed only; nothing ran")
            }
            "hostlegs6_state" => {
                let rows = self.api.hostlegs6_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs6_assess" => {
                let rows = self
                    .api
                    .hostlegs6_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-recursive/D-Bus-live/Wayland-live/WASM-control/IPP-attrs/session-logind/accessibility-registry/kiosk-IME execution is host-confirmed only; nothing ran")
            }
            "hostlegs7_state" => {
                let rows = self.api.hostlegs7_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs7_assess" => {
                let rows = self
                    .api
                    .hostlegs7_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-persist/D-Bus-introspect/Wayland-surface/WASM-bulk/IPP-jobs/logind-inhibit/accessibility-component/kiosk-policy execution is host-confirmed only; nothing ran")
            }
            "hostlegs8_state" => {
                let rows = self.api.hostlegs8_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs8_assess" => {
                let rows = self
                    .api
                    .hostlegs8_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-query/D-Bus-signal/Wayland-DnD/WASM-SIMD/IPP-template/logind-session/accessibility-hyperlink/kiosk-multi execution is host-confirmed only; nothing ran")
            }
            "hostlegs9_state" => {
                let rows = self.api.hostlegs9_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs9_assess" => {
                let rows = self
                    .api
                    .hostlegs9_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-scale/D-Bus-fd/Wayland-output/WASM-vector/IPP-progress/logind-users/accessibility-action/kiosk-watchdog execution is host-confirmed only; nothing ran")
            }
            "hostlegs10_state" => {
                let rows = self.api.hostlegs10_state().map_err(err)?;
                read(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]))
            }
            "hostlegs10_assess" => {
                let rows = self
                    .api
                    .hostlegs10_assess(arg_str(args, "op")?, confirmed, now)
                    .map_err(err)?;
                mutated(Json::obj(vec![(
                    "rows",
                    Json::Arr(rows.into_iter().map(Json::s).collect()),
                )]), "assess only: indexer-rank/D-Bus-variant/Wayland-input/WASM-global/IPP-finish/logind-schedule/accessibility-collection/kiosk-allowlist execution is host-confirmed only; nothing ran")
            }
            other => Err(unknown("shell", other)),
        }
    }

    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("dismiss_notification") => {
                let id = arg_u64(&token.payload, "id")?;
                self.api.dismiss_notification(id, true, now).map_err(err)?;
                Ok(Json::obj(vec![("dismissed", Json::Num(id as f64))]))
            }
            Some("restore_notifications") => {
                let key = arg_u64(&token.payload, "key")?;
                let pos = self
                    .undo_notifications
                    .iter()
                    .position(|(k, _)| *k == key)
                    .ok_or_else(|| BusError::Failed {
                        reason: "notification snapshot expired (too many later mutations)".into(),
                    })?;
                let (_, items) = self.undo_notifications.remove(pos);
                let restored = self.api.notifications.restore_items(items);
                Ok(Json::obj(vec![("restored", Json::Num(restored as f64))]))
            }
            Some("delete_workspace_layout") => {
                let name = arg_str(&token.payload, "name")?.to_string();
                self.api
                    .delete_workspace_layout(&name, true, now)
                    .map_err(err)?;
                Ok(Json::obj(vec![("deleted", Json::s(name))]))
            }
            Some("rename_workspace_layout") => {
                let name = arg_str(&token.payload, "name")?.to_string();
                let new_name = arg_str(&token.payload, "new_name")?.to_string();
                self.api
                    .rename_workspace_layout(&name, &new_name, true, now)
                    .map_err(err)?;
                Ok(Json::obj(vec![("name", Json::s(new_name))]))
            }
            Some("rollback_settings_import") => {
                self.refresh_bundle_live()?;
                let live = matches!(self.bundle_mode, BundleMode::Live);
                let summary = self
                    .api
                    .rollback_settings_import_persisting(true, now, &mut |config| {
                        if live {
                            crabby_shell::settings::write_config_document(config)
                                .map_err(|e| format!("save settings: {e}"))
                        } else {
                            Ok(())
                        }
                    })
                    .map_err(err)?;
                Ok(Json::obj(vec![("summary", Json::s(summary))]))
            }
            Some("set_workspace_layout_hotkey") => {
                let name = arg_str(&token.payload, "name")?.to_string();
                self.api
                    .set_workspace_layout_hotkey(
                        &name,
                        opt_str(&token.payload, "hotkey")?,
                        true,
                        now,
                    )
                    .map_err(err)?;
                Ok(Json::obj(vec![("name", Json::s(name))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown shell undo token".into(),
            }),
        }
    }
}

// ------------------------------------------------------------- settings

pub struct SettingsApp {
    api: crabby_shell::settings::AgentApi,
    persist: bool,
    /// Core config as of the last load/persist in persisting
    /// mode. Persist writes only keys that changed against
    /// this baseline, merged onto the current on-disk
    /// document, so GUI/import changes to other core keys
    /// between agent calls are never clobbered by a stale
    /// in-memory model.
    persist_baseline: Option<foundation::Config>,
    /// Server-side undo stash for sensitive settings: the
    /// previous value never rides in the undo token
    /// description/payload the agent can read.
    undo_settings: Vec<(u64, String, String)>,
    next_undo_key: u64,
    /// Settings change journal (previously model-only):
    /// every set/reset/import/undo through this adapter is
    /// recorded with sensitive values withheld, persisted
    /// atomically beside the shell stores in live mode, and
    /// drives settings.history/undo_change/redo_change.
    journal: crabby_shell::settings_change_history::SettingsJournal,
    journal_path: Option<std::path::PathBuf>,
}

impl SettingsApp {
    pub fn new(mut api: crabby_shell::settings::AgentApi) -> SettingsApp {
        // The bus host does not apply system writes (rfkill,
        // mimeapps, autostart) or persist on the agent's behalf;
        // sets land in the adapter's settings model only, and
        // extension rows refuse rather than writing the
        // settings file behind the adapter's back. The one
        // exception is a host-confirmed `settings.import`,
        // which writes the merged document and then resyncs
        // applet backends + runs the core system batch exactly
        // like the CLI import, reporting non-applied steps.
        api.apply_system_writes = false;
        api.persist_ext_writes = false;
        SettingsApp {
            api,
            persist: false,
            persist_baseline: None,
            undo_settings: Vec::new(),
            next_undo_key: 1,
            journal: crabby_shell::settings_change_history::SettingsJournal::new(),
            journal_path: None,
        }
    }

    /// Live stored settings + system snapshot, persisted back
    /// to the shared settings file after every mutation/undo.
    /// Only dirty core keys are merge-saved onto the current
    /// on-disk document (GUI/import changes survive), and
    /// stored extension rows may persist their override.
    /// System/backend writes (rfkill/mimeapps/autostart and
    /// backend-write ext rows) stay off and refuse for
    /// set/reset — the host persists the model, the shell
    /// applies it. A host-confirmed `settings.import` is the
    /// exception: it resyncs applet backends and runs the
    /// core system batch like the CLI import. Writes still
    /// refuse until the user enables Privacy > Agent access
    /// (and no Disabled agent.access policy).
    pub fn live_persisting() -> SettingsApp {
        let mut app = SettingsApp::live();
        app.persist = true;
        app.api.persist_ext_writes = true;
        app.persist_baseline = Some(app.api.settings.to_config());
        let path = crabby_shell::settings_change_history::journal_path(&crabby_shell::data_dir());
        app.journal = crabby_shell::settings_change_history::SettingsJournal::load_from(&path);
        app.journal_path = Some(path);
        app
    }

    fn read_gate(&self, what: &str) -> Result<(), BusError> {
        if self.api.permissions.can_read {
            Ok(())
        } else {
            Err(err(format!("permission denied: agent may not read {what}")))
        }
    }

    fn stash_undo_setting(&mut self, id: &str, previous: &str) -> u64 {
        let key = self.next_undo_key;
        self.next_undo_key += 1;
        self.undo_settings
            .push((key, id.to_string(), previous.to_string()));
        if self.undo_settings.len() > 64 {
            self.undo_settings.remove(0);
        }
        key
    }

    fn record_journal(
        &mut self,
        key: &str,
        old: Option<&str>,
        new: Option<&str>,
        source: crabby_shell::settings_change_history::ChangeSource,
        now: i64,
    ) {
        // No-op/invalid records are refused by the journal;
        // a journal failure never undoes the settings write,
        // it is surfaced by history simply not growing.
        if self.journal.record(key, old, new, source, now).is_ok() {
            if let Some(path) = &self.journal_path {
                let _ = self.journal.save_to(path);
            }
        }
    }

    fn record_journal_marker(
        &mut self,
        key: &str,
        source: crabby_shell::settings_change_history::ChangeSource,
        now: i64,
    ) {
        if self.journal.record_marker(key, source, now).is_ok() {
            if let Some(path) = &self.journal_path {
                let _ = self.journal.save_to(path);
            }
        }
    }

    /// Live stored settings + system snapshot. Writes still
    /// refuse until the user enables Privacy > Agent access.
    pub fn live() -> SettingsApp {
        SettingsApp::new(crabby_shell::settings::AgentApi::new(
            crabby_shell::settings::Settings::load(),
            crabby_shell::settings::snapshot(),
            crabby_shell::settings::AgentPermissions {
                can_read: true,
                can_write: true,
                require_confirmation: true,
            },
        ))
    }
}

/// Keys whose value differs between `baseline` and `current`
/// (added/changed leaves; the core settings config always
/// carries the same key set, so there are no deletions to
/// propagate). This is the only part of the in-memory model a
/// persist may overlay onto disk.
fn dirty_config(baseline: &foundation::Config, current: &foundation::Config) -> foundation::Config {
    let mut dirty = foundation::Config::new();
    for (key, value) in current.flatten() {
        if baseline.get(&key) != Some(&value) {
            dirty.set(&key, value);
        }
    }
    dirty
}

fn setting_json(d: &crabby_shell::settings::SettingDescriptor) -> Json {
    Json::obj(vec![
        ("id", Json::s(&d.id)),
        ("category", Json::s(d.category)),
        ("label", Json::s(&d.label)),
        ("description", Json::s(&d.description)),
        ("kind", Json::s(d.kind)),
        ("value", Json::s(&d.value)),
        ("options", strings(&d.options)),
        ("writable", Json::Bool(d.writable)),
        ("requires_confirmation", Json::Bool(d.requires_confirmation)),
        ("sensitive", Json::Bool(d.sensitive)),
    ])
}

impl SemanticApp for SettingsApp {
    fn app_id(&self) -> &'static str {
        "settings"
    }

    fn descriptors(&self) -> Vec<ActionDescriptor> {
        // Copy matches this adapter's actual persistence:
        // non-persisting sets land in the model only and ext
        // rows refuse; live-persisting merge-saves dirty core
        // keys and stored ext overrides, while backend-write
        // ext rows refuse (system writes stay off here).
        let set_desc = if self.persist {
            "Set one setting (core or ext.* extension row; stored ext rows persist as stored preferences, backend-write ext rows refuse because system writes are off in this adapter); refuses while Privacy > Agent access is off or agent.access policy is disabled; sensitive and extension keys always need host confirmation"
        } else {
            "Set one core setting in the adapter model only (not persisted; extension rows refuse in this non-persisting adapter and never write the settings file); refuses while Privacy > Agent access is off or agent.access policy is disabled; sensitive keys always need host confirmation"
        };
        let reset_desc = if self.persist {
            "Reset one setting, a category, or all; stored ext overrides clear, backend-write ext rows refuse because system writes are off in this adapter; sensitive/category/all resets need host confirmation"
        } else {
            "Reset one core setting, a category, or all in the adapter model only (not persisted; extension override clear refuses in this non-persisting adapter); sensitive/category/all resets need host confirmation"
        };
        vec![
            desc("settings", "list", "List core settings (16 categories, 59 core pages) with sensitive classification; extension rows are reachable via settings.search/get; secret values are never returned", false, false, schema(&[("category", "string", false)])),
            desc("settings", "get", "Get one setting by id (core or ext.<module>.<native> extension row); unknown id is an explicit error", false, false, schema(&[("id", "string", true)])),
            desc("settings", "plan_set", "Plan a set without mutating (returns the current value); sensitive keys are flagged", false, false, schema(&[("id", "string", true), ("value", "string", true)])),
            desc("settings", "set", set_desc, true, true, schema(&[("id", "string", true), ("value", "string", true)])),
            desc("settings", "plan_reset", "Plan a reset (id, category:Name, or all) without mutating (returns the current value)", false, false, schema(&[("target", "string", false)])),
            desc("settings", "reset", reset_desc, true, true, schema(&[("target", "string", false)])),
            desc("settings", "audit", "Recent settings agent audit entries, including denials", false, false, schema(&[])),
            desc("settings", "search", "Ranked multi-token search over core + extension settings (keywords, accent-folded); returns deep-links", false, false, schema(&[("query", "string", true)])),
            desc("settings", "history", "Recent local settings changes (sensitive values redacted at write time)", false, false, schema(&[("limit", "integer", false)])),
            desc("settings", "export", "Export the settings document as text; sensitive values are redacted, never returned", false, false, schema(&[])),
            desc("settings", "plan_import", "Preview a settings import (changed/unchanged/refused keys, applet backends that would resync, core system batch steps that would run) without writing", false, false, schema(&[("text", "string", true)])),
            desc("settings", "import", "Apply a validated settings import as a merge, resync touched applet backends, and run the core system batch for core/host-surface keys (refused resyncs and non-applied system steps reported as stored-but-not-applied); sensitive keys refused; refuses while Privacy > Agent access is off or agent.access policy is disabled; host confirmation required", true, true, schema(&[("text", "string", true)])),
            desc("settings", "undo_change", "Undo the latest journaled settings change through the validated set path; sensitive (redacted) changes are skipped and reported, never guessed", true, true, schema(&[])),
            desc("settings", "redo_change", "Redo the latest undone journaled settings change through the validated set path", true, true, schema(&[])),
        ]
    }

    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        guard_args(args)?;
        match action {
            "set" => self
                .api
                .plan_set(arg_str(args, "id")?, arg_str(args, "value")?)
                .map_err(err),
            "reset" => self.api.plan_reset(opt_str(args, "target")?).map_err(err),
            "import" => {
                let current = crabby_shell::settings::load_config_file_checked().map_err(err)?;
                let preview =
                    crabby_shell::settings_bundle::import_preview(&current, arg_str(args, "text")?)
                        .map_err(err)?;
                // Name the follow-through the confirmation
                // authorizes: applet backends that would
                // resync and core system batch steps that
                // would run (ids only; nothing is written or
                // executed while planning).
                let (merged, _) =
                    crabby_shell::settings_bundle::import_apply(&current, arg_str(args, "text")?)
                        .map_err(err)?;
                let resync_modules: Vec<String> =
                    crabby_shell::settings_bundle::import_applet_resync_plan(
                        &merged,
                        &preview.changed,
                    )
                    .iter()
                    .map(|p| p.module.clone())
                    .collect();
                let snap = crabby_shell::settings::snapshot();
                let system_steps: Vec<String> =
                    crabby_shell::settings_bundle::import_system_batch_plan(
                        &snap,
                        &current,
                        &merged,
                        &preview.changed,
                    )
                    .iter()
                    .map(|s| match &s.unplannable {
                        Some(reason) => format!("{} (stored only: {reason})", s.id),
                        None => s.id.to_string(),
                    })
                    .collect();
                Ok(format!(
                    "import {} changed, {} unchanged, {} refused; applet resync: {}; \
                     system batch: {}",
                    preview.changed.len(),
                    preview.unchanged,
                    preview.refused.len(),
                    if resync_modules.is_empty() {
                        "none".to_string()
                    } else {
                        resync_modules.join(", ")
                    },
                    if system_steps.is_empty() {
                        "none".to_string()
                    } else {
                        system_steps.join(", ")
                    }
                ))
            }
            other => Ok(format!("settings.{other}")),
        }
    }

    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list" => {
                let items = self.api.list(opt_str(args, "category")?).map_err(err)?;
                read(Json::obj(vec![
                    (
                        "categories",
                        strings(
                            &self
                                .api
                                .categories()
                                .iter()
                                .map(|c| c.to_string())
                                .collect::<Vec<_>>(),
                        ),
                    ),
                    (
                        "settings",
                        Json::Arr(items.iter().map(setting_json).collect()),
                    ),
                ]))
            }
            "get" => {
                let d = self.api.get(arg_str(args, "id")?).map_err(err)?;
                read(setting_json(&d))
            }
            "plan_set" => {
                let plan = self
                    .api
                    .plan_set(arg_str(args, "id")?, arg_str(args, "value")?)
                    .map_err(err)?;
                read(Json::obj(vec![("plan", Json::s(plan))]))
            }
            "set" => {
                let id = arg_str(args, "id")?.to_string();
                let previous = self.api.get(&id).map(|d| d.value).unwrap_or_default();
                let value = arg_str(args, "value")?.to_string();
                let (effect, status) = self.api.set(&id, &value, confirmed).map_err(err)?;
                self.record_journal(
                    &id,
                    Some(&previous),
                    Some(&value),
                    crabby_shell::settings_change_history::ChangeSource::Agent,
                    now,
                );
                let result = Json::obj(vec![
                    ("status", Json::s(status)),
                    ("effect", Json::s(format!("{effect:?}"))),
                ]);
                // Undo-token redaction: a sensitive previous
                // value is stashed server-side (payload carries
                // only the stash key); a secret previous value
                // is never retained at all, so no undo token.
                if crabby_shell::settings::is_secret_id(&id) {
                    return mutated(result, "no undo: secret previous value is not retained");
                }
                if crabby_shell::settings::is_sensitive(&id) {
                    let key = self.stash_undo_setting(&id, &previous);
                    let undo = UndoToken {
                        description: format!("restore {id} to its previous value (redacted)"),
                        payload: Json::obj(vec![
                            ("id", Json::s(&id)),
                            ("key", Json::Num(key as f64)),
                        ]),
                    };
                    return Ok(CallOutcome::mutated(result, Some(undo), None));
                }
                let undo = UndoToken {
                    description: format!("restore {id} to {previous:?}"),
                    payload: Json::obj(vec![("id", Json::s(&id)), ("previous", Json::s(previous))]),
                };
                Ok(CallOutcome::mutated(result, Some(undo), None))
            }
            "plan_reset" => {
                let plan = self.api.plan_reset(opt_str(args, "target")?).map_err(err)?;
                read(Json::obj(vec![("plan", Json::s(plan))]))
            }
            "reset" => {
                let target = opt_str(args, "target")?.unwrap_or("all").to_string();
                let status = self
                    .api
                    .reset(opt_str(args, "target")?, confirmed)
                    .map_err(err)?;
                self.record_journal_marker(
                    "settings.reset",
                    crabby_shell::settings_change_history::ChangeSource::Reset,
                    now,
                );
                let _ = &target;
                mutated(
                    Json::obj(vec![("status", Json::s(status))]),
                    "no undo for reset",
                )
            }
            "search" => {
                self.read_gate("settings search")?;
                let query = arg_str(args, "query")?;
                let snapshot = crabby_shell::settings::snapshot();
                let mut all = Vec::new();
                for cat in crabby_shell::settings::Category::ALL {
                    for row in crabby_shell::settings::rows(cat, &self.api.settings, &snapshot) {
                        all.push((cat, row));
                    }
                    // Same probed snapshot as the core rows above:
                    // dispatched ext rows overlay their live core
                    // value only when the snapshot sees the
                    // hardware (resolution/printers/default apps).
                    for row in
                        crabby_shell::settings_registry::category_rows_with_snapshot(cat, &snapshot)
                    {
                        all.push((cat, row));
                    }
                }
                let hits = crabby_shell::settings_registry::search(query, &all);
                read(Json::obj(vec![(
                    "hits",
                    Json::Arr(
                        hits.iter()
                            .take(50)
                            .map(|h| {
                                Json::obj(vec![
                                    (
                                        "link",
                                        Json::s(crabby_shell::settings_registry::deep_link(
                                            h.category, &h.row.id,
                                        )),
                                    ),
                                    ("label", Json::s(&h.row.label)),
                                    ("score", Json::Num(h.score as f64)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "history" => {
                self.read_gate("settings history")?;
                let limit = opt_u64(args, "limit")?.unwrap_or(20).min(200) as usize;
                let journal: Vec<Json> = self
                    .journal
                    .entries()
                    .iter()
                    .rev()
                    .take(limit)
                    .map(|e| {
                        Json::obj(vec![
                            ("seq", Json::Num(e.seq as f64)),
                            ("unix_secs", Json::Num(e.at_unix as f64)),
                            ("id", Json::s(&e.key)),
                            ("change", Json::s(e.describe())),
                            ("source", Json::s(e.source.as_str())),
                            ("redacted", Json::Bool(e.redacted)),
                        ])
                    })
                    .collect();
                read(Json::obj(vec![
                    ("journal", Json::Arr(journal)),
                    ("can_undo", Json::Bool(self.journal.can_undo_change())),
                    ("can_redo", Json::Bool(self.journal.can_redo_change())),
                    (
                        "entries",
                        Json::Arr(
                            crabby_shell::settings_bundle::recent_history(limit)
                                .iter()
                                .map(|e| {
                                    Json::obj(vec![
                                        ("unix_secs", Json::Num(e.unix_secs as f64)),
                                        ("id", Json::s(&e.id)),
                                        ("value", Json::s(&e.value)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]))
            }
            "export" => {
                self.read_gate("settings export")?;
                let current = crabby_shell::settings::load_config_file_checked().map_err(err)?;
                read(Json::obj(vec![(
                    "text",
                    Json::s(crabby_shell::settings_bundle::export_text(&current)),
                )]))
            }
            "plan_import" => {
                self.read_gate("settings import plan")?;
                let current = crabby_shell::settings::load_config_file_checked().map_err(err)?;
                let preview =
                    crabby_shell::settings_bundle::import_preview(&current, arg_str(args, "text")?)
                        .map_err(err)?;
                // Name the applet backends a confirmed import
                // would resync (module names only; the merge is
                // pure and nothing is written here).
                let (merged, _) =
                    crabby_shell::settings_bundle::import_apply(&current, arg_str(args, "text")?)
                        .map_err(err)?;
                let resync_modules: Vec<Json> =
                    crabby_shell::settings_bundle::import_applet_resync_plan(
                        &merged,
                        &preview.changed,
                    )
                    .iter()
                    .map(|p| Json::s(&p.module))
                    .collect();
                // Name the core system batch steps a confirmed
                // import would run (core backend-plan rows and
                // host surfaces; unplannable rows carry the
                // stored-only reason). Planning executes
                // nothing.
                let snap = crabby_shell::settings::snapshot();
                let system_plan: Vec<Json> =
                    crabby_shell::settings_bundle::import_system_batch_plan(
                        &snap,
                        &current,
                        &merged,
                        &preview.changed,
                    )
                    .iter()
                    .map(|s| {
                        Json::obj(vec![
                            ("id", Json::s(s.id)),
                            ("gated", Json::Bool(s.gated)),
                            (
                                "unplannable",
                                s.unplannable.as_deref().map(Json::s).unwrap_or(Json::Null),
                            ),
                        ])
                    })
                    .collect();
                read(Json::obj(vec![
                    (
                        "changed",
                        Json::Arr(preview.changed.iter().map(Json::s).collect()),
                    ),
                    ("unchanged", Json::Num(preview.unchanged as f64)),
                    (
                        "refused",
                        Json::Arr(preview.refused.iter().map(Json::s).collect()),
                    ),
                    ("applet_resync_modules", Json::Arr(resync_modules)),
                    ("system_batch_plan", Json::Arr(system_plan)),
                ]))
            }
            "import" => {
                if !confirmed {
                    return Err(err("settings.import requires host confirmation".to_string()));
                }
                let current = crabby_shell::settings::load_config_file_checked().map_err(err)?;
                // Same write gate as set/reset, against the
                // on-disk document being merged (authoritative
                // for Privacy > Agent access) plus the
                // agent.access policy.
                self.api
                    .check_agent_write(current.get_bool("privacy.agent_access").unwrap_or(false))
                    .map_err(err)?;
                let (merged, preview) =
                    crabby_shell::settings_bundle::import_apply(&current, arg_str(args, "text")?)
                        .map_err(err)?;
                // Name the core system batch steps up front so
                // a batch that refuses before running can
                // still report exactly which steps stayed
                // stored-but-not-applied.
                let snap = crabby_shell::settings::snapshot();
                let system_plan = crabby_shell::settings_bundle::import_system_batch_plan(
                    &snap,
                    &current,
                    &merged,
                    &preview.changed,
                );
                crabby_shell::settings::write_config_document(&merged)
                    .map_err(|e| err(format!("save settings: {e}")))?;
                // Resync applet backends the import touched, or
                // their state/consumer files keep serving
                // pre-import values. A refused resync does not
                // undo the stored import; it is reported in the
                // result as stored-but-not-applied. The write
                // gate above (agent access + policy) already
                // authorized this mutation, and the resync plan
                // excludes sensitive keys/values.
                let resync = crabby_shell::settings_bundle::resync_imported_applets(
                    &merged,
                    &preview.changed,
                );
                // Core system batch, mirroring the CLI import:
                // core backend-plan rows and host surfaces
                // (incl. non-applet host pages like gaming,
                // which have no applet backend to resync) run
                // best-effort behind the same confirmation +
                // write gate. Non-applied steps are reported
                // by id in the result, never as success; the
                // apply journal records the run like the CLI.
                let system = crabby_shell::settings_bundle::run_import_system_batch(
                    &current,
                    &merged,
                    &preview.changed,
                );
                if let Ok(report) = &system {
                    if !report.steps.is_empty() {
                        let _ = crabby_shell::settings_apply_engine::ApplyJournal::record_and_save(
                            &crabby_shell::settings_apply_engine::journal_path(
                                &crabby_shell::data_dir(),
                            ),
                            report,
                            now,
                        );
                    }
                }
                // Reload the model from the merged document so
                // a following persist() cannot clobber the
                // just-imported core keys with stale in-memory
                // values. The persist baseline stays at the
                // pre-import state, so persist's dirty diff is
                // exactly the imported core changes (idempotent
                // merge onto the already-written document).
                self.api.settings = crabby_shell::settings::Settings::from_config(&merged);
                let _ = crabby_shell::settings_bundle::record_history(
                    "settings.import",
                    &format!("{} keys (agent)", preview.changed.len()),
                );
                self.record_journal_marker(
                    "settings.import",
                    crabby_shell::settings_change_history::ChangeSource::Import,
                    now,
                );
                mutated(
                    settings_import_result(
                        preview.changed.len(),
                        preview.refused.len(),
                        &resync,
                        &system_plan,
                        &system,
                    ),
                    "no undo for import; re-import the previous export",
                )
            }
            "undo_change" | "redo_change" => {
                if !confirmed {
                    return Err(err(format!("settings.{action} requires host confirmation")));
                }
                // Shared journal step (GUI buttons + CLI run
                // the same code): redacted/bulk entries skipped
                // and counted, re-validated through the set
                // path, cursor restored exactly on refusal.
                let mut effect = crabby_shell::settings::Effect::None;
                let result = crabby_shell::settings_change_history::apply_journal_step(
                    &mut self.journal,
                    action == "undo_change",
                    |id, value| {
                        self.api.set(id, value, true).map(|(e, status)| {
                            effect = e;
                            status
                        })
                    },
                );
                match result {
                    Ok(crabby_shell::settings_change_history::JournalStep::Applied {
                        id,
                        status,
                        skipped_redacted,
                        ..
                    }) => {
                        if let Some(path) = &self.journal_path {
                            let _ = self.journal.save_to(path);
                        }
                        mutated(
                            Json::obj(vec![
                                ("id", Json::s(&id)),
                                ("status", Json::s(status)),
                                ("effect", Json::s(format!("{effect:?}"))),
                                ("skipped_redacted", Json::Num(skipped_redacted as f64)),
                                ("can_undo", Json::Bool(self.journal.can_undo_change())),
                                ("can_redo", Json::Bool(self.journal.can_redo_change())),
                            ]),
                            "redo_change reapplies it",
                        )
                    }
                    Ok(crabby_shell::settings_change_history::JournalStep::Nothing {
                        skipped_redacted,
                    }) => Ok(mutated(
                        Json::obj(vec![
                            ("status", Json::s("nothing to undo or redo (redacted changes are skipped, never guessed)")),
                            ("skipped_redacted", Json::Num(skipped_redacted as f64)),
                            ("can_undo", Json::Bool(self.journal.can_undo_change())),
                            ("can_redo", Json::Bool(self.journal.can_redo_change())),
                        ]),
                        "journal unchanged",
                    )?),
                    Err(e) => Err(err(e)),
                }
            }
            "audit" => {
                self.read_gate("settings audit")?;
                read(Json::obj(vec![(
                    "entries",
                    Json::Arr(
                        self.api
                            .audit()
                            .iter()
                            .map(|a| {
                                Json::obj(vec![
                                    ("action", Json::s(&a.action)),
                                    ("id", Json::s(&a.id)),
                                    ("detail", Json::s(&a.detail)),
                                    ("ok", Json::Bool(a.ok)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            other => Err(unknown("settings", other)),
        }
    }

    fn persist(&mut self) -> Result<(), String> {
        if !self.persist {
            return Ok(());
        }
        // Dirty-key merge-save: only core keys changed since
        // the baseline are overlaid onto the current on-disk
        // document, so GUI/import changes to other keys made
        // between agent calls survive. Then reload the model
        // from the merged document so later reads/gates see
        // those external changes instead of a stale copy.
        let current = self.api.settings.to_config();
        let dirty = match &self.persist_baseline {
            Some(baseline) => dirty_config(baseline, &current),
            None => current.clone(),
        };
        let mut disk = crabby_shell::settings::load_config_file_checked()
            .map_err(|e| format!("save settings: {e}"))?;
        if !dirty.flatten().is_empty() {
            crabby_shell::settings::write_config_merged(&dirty)
                .map_err(|e| format!("save settings: {e}"))?;
            disk.merge(&dirty);
        }
        self.api.settings = crabby_shell::settings::Settings::from_config(&disk);
        self.persist_baseline = Some(self.api.settings.to_config());
        Ok(())
    }
    fn undo(&mut self, token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        // Sensitive undo: previous value comes from the
        // server-side stash, never from the token payload.
        if let Some(key) = opt_u64(&token.payload, "key")? {
            let pos = self
                .undo_settings
                .iter()
                .position(|(k, _, _)| *k == key)
                .ok_or_else(|| BusError::Failed {
                    reason: "settings undo snapshot expired (too many later mutations)".into(),
                })?;
            let (_, id, previous) = self.undo_settings.remove(pos);
            let (_, status) = self.api.set(&id, &previous, true).map_err(err)?;
            return Ok(Json::obj(vec![("status", Json::s(status))]));
        }
        let id = opt_str(&token.payload, "id")?.unwrap_or("");
        let previous = opt_str(&token.payload, "previous")?.unwrap_or("");
        // Bus undo already re-confirmed when the original needed
        // it, so the restore may pass confirmed=true.
        let (_, status) = self.api.set(id, previous, true).map_err(err)?;
        Ok(Json::obj(vec![("status", Json::s(status))]))
    }
}

// -------------------------------------------------------- notifications

pub struct NotificationsApp {
    api: crabby_notifications::agent::AgentApi,
    undo_notifications: Vec<(u64, Vec<crabby_notifications::model::Notification>)>,
    next_undo_key: u64,
}

impl NotificationsApp {
    pub fn new(api: crabby_notifications::agent::AgentApi) -> NotificationsApp {
        NotificationsApp {
            api,
            undo_notifications: Vec::new(),
            next_undo_key: 1,
        }
    }

    fn stash_notifications(
        &mut self,
        items: Vec<crabby_notifications::model::Notification>,
    ) -> u64 {
        let key = self.next_undo_key;
        self.next_undo_key += 1;
        self.undo_notifications.push((key, items));
        if self.undo_notifications.len() > 64 {
            self.undo_notifications.remove(0);
        }
        key
    }
    pub fn empty() -> NotificationsApp {
        NotificationsApp::new(crabby_notifications::agent::AgentApi::new(
            crabby_notifications::model::Center::default(),
            crabby_notifications::agent::AgentPermissions {
                can_read: true,
                can_dismiss: true,
                can_snooze: true,
                can_invoke_actions: true,
                can_manage_focus: true,
                can_manage_permissions: true,
                can_post: true,
                require_confirmation: true,
            },
        ))
    }
}

fn notification_json(n: &crabby_notifications::model::Notification) -> Json {
    Json::obj(vec![
        ("id", Json::Num(n.id as f64)),
        ("app_id", Json::s(&n.app_id)),
        ("app_name", Json::s(&n.app_name)),
        ("title", Json::s(&n.title)),
        (
            "body",
            Json::s(n.body.chars().take(200).collect::<String>()),
        ),
        ("urgency", Json::s(format!("{:?}", n.urgency))),
        ("read", Json::Bool(n.read)),
        (
            "actions",
            Json::Arr(n.actions.iter().map(|a| Json::s(&a.id)).collect()),
        ),
    ])
}

fn focus_schedule_json(s: &crabby_notifications::schedule::FocusSchedule) -> Json {
    Json::obj(vec![
        ("name", Json::s(&s.name)),
        ("mode", Json::s(s.mode.tag())),
        ("days", Json::Num(f64::from(s.days))),
        ("start_min", Json::Num(f64::from(s.start_min))),
        ("end_min", Json::Num(f64::from(s.end_min))),
        ("enabled", Json::Bool(s.enabled)),
        ("label", Json::s(s.label())),
    ])
}

impl SemanticApp for NotificationsApp {
    fn app_id(&self) -> &'static str {
        "notifications"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let mut out: Vec<ActionDescriptor> = self
            .api
            .actions()
            .iter()
            // Any facade verb without an explicit schema row
            // below is not advertised: the catalog counts
            // only dispatchable verbs.
            .filter_map(|a| {
                let (mutates, input) = match a.name {
                    "list" | "list_redacted" | "summary" | "history" | "health"
                    | "list_schedules" => (false, schema(&[])),
                    "post" => (
                        true,
                        schema(&[
                            ("title", "string", true),
                            ("body", "string", false),
                            ("urgency", "string", false),
                            ("group", "string", false),
                        ]),
                    ),
                    "dismiss" => (true, schema(&[("id", "integer", true)])),
                    "snooze" => (
                        true,
                        schema(&[("id", "integer", true), ("minutes", "integer", true)]),
                    ),
                    "invoke_action" => (
                        true,
                        schema(&[("id", "integer", true), ("action_id", "string", true)]),
                    ),
                    "clear_all" => (true, schema(&[("include_critical", "boolean", false)])),
                    "set_focus" => (true, schema(&[("mode", "string", true)])),
                    "upsert_schedule" => (
                        true,
                        schema(&[
                            ("name", "string", true),
                            ("mode", "string", true),
                            ("days", "integer", true),
                            ("start_min", "integer", true),
                            ("end_min", "integer", true),
                            ("enabled", "boolean", false),
                        ]),
                    ),
                    "remove_schedule" => (true, schema(&[("name", "string", true)])),
                    "set_app_permission" => (
                        true,
                        schema(&[
                            ("app_id", "string", true),
                            ("app_name", "string", false),
                            ("field", "string", true),
                            ("value", "boolean", true),
                        ]),
                    ),
                    _ => return None,
                };
                Some(facade_desc(
                    "notifications",
                    a.name,
                    a.description,
                    a.allowed,
                    &a.reason,
                    a.requires_confirmation,
                    mutates,
                    input,
                ))
            })
            .collect();
        out.push(desc(
            "notifications",
            "search",
            "Search live notifications (adapter-local state until the host attaches the live center)",
            false,
            false,
            schema(&[("query", "string", true)]),
        ));
        out
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list" => {
                let items: Vec<Json> = self
                    .api
                    .list(now)
                    .map_err(err)?
                    .iter()
                    .map(notification_json)
                    .collect();
                read(Json::obj(vec![("notifications", Json::Arr(items))]))
            }
            "list_redacted" => {
                // Metadata only: ids/apps/urgency/state, never
                // titles or bodies (facade enforces can_read).
                let items: Vec<Json> = self
                    .api
                    .list_redacted(now)
                    .map_err(err)?
                    .iter()
                    .map(|n| {
                        Json::obj(vec![
                            ("id", Json::Num(n.id as f64)),
                            ("app_id", Json::s(&n.app_id)),
                            ("urgency", Json::s(format!("{:?}", n.urgency))),
                            ("read", Json::Bool(n.read)),
                            ("snoozed", Json::Bool(n.snoozed)),
                            ("created_unix", Json::Num(n.created_unix as f64)),
                            ("action_count", Json::Num(n.action_count as f64)),
                            ("has_body", Json::Bool(n.has_body)),
                        ])
                    })
                    .collect();
                read(Json::obj(vec![("notifications", Json::Arr(items))]))
            }
            "search" => {
                let items: Vec<Json> = self
                    .api
                    .search(arg_str(args, "query")?, now)
                    .map_err(err)?
                    .iter()
                    .map(|n| notification_json(n))
                    .collect();
                read(Json::obj(vec![("notifications", Json::Arr(items))]))
            }
            "summary" => {
                let s = self.api.summary(now).map_err(err)?;
                read(Json::obj(vec![
                    ("live", Json::Num(s.live as f64)),
                    ("unread", Json::Num(s.unread as f64)),
                    ("snoozed", Json::Num(s.snoozed as f64)),
                    ("critical", Json::Num(s.critical as f64)),
                    ("history", Json::Num(s.history as f64)),
                    ("focus", Json::s(s.focus.label())),
                ]))
            }
            "health" => {
                let line = self.api.health(now).map_err(err)?;
                read(Json::obj(vec![("health", Json::s(line))]))
            }
            "post" => {
                // Attribution is forced inside the facade; any
                // caller-supplied app identity is ignored.
                let mut new = crabby_notifications::model::NewNotification::new(
                    "crabby-agent",
                    "Crabby Agent",
                    arg_str(args, "title")?,
                    opt_str(args, "body")?.unwrap_or(""),
                );
                if let Some(u) = opt_str(args, "urgency")? {
                    new.urgency =
                        crabby_notifications::model::Urgency::parse(u).ok_or_else(|| {
                            BusError::InvalidInput {
                                reason: format!("unknown urgency {u:?} (low|normal|critical)"),
                            }
                        })?;
                }
                if let Some(g) = opt_str(args, "group")? {
                    new = new.group(g);
                }
                let outcome = self.api.post(new, confirmed, now).map_err(err)?;
                mutated(
                    Json::obj(vec![
                        (
                            "id",
                            outcome
                                .id
                                .map(|v| Json::Num(v as f64))
                                .unwrap_or(Json::Null),
                        ),
                        ("delivery", Json::s(outcome.delivery.label())),
                        ("replaced", Json::Bool(outcome.replaced)),
                    ]),
                    "dismiss the posted id to undo",
                )
            }
            "history" => {
                let n = self.api.history(now).map_err(err)?.len();
                read(Json::obj(vec![("history_count", Json::Num(n as f64))]))
            }
            "dismiss" => {
                let id = arg_u64(args, "id")?;
                let snapshot = self.api.center.get(id).cloned().map(|n| vec![n]);
                let ok = self.api.dismiss(id, now).map_err(err)?;
                match (ok, snapshot) {
                    (true, Some(items)) => {
                        let key = self.stash_notifications(items);
                        undoable(
                            Json::obj(vec![("dismissed", Json::Bool(true))]),
                            format!("Restore dismissed notification {id}"),
                            Json::obj(vec![
                                ("op", Json::s("restore_notifications")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    _ => mutated(
                        Json::obj(vec![("dismissed", Json::Bool(ok))]),
                        "closed item is in history",
                    ),
                }
            }
            "snooze" => {
                let id = arg_u64(args, "id")?;
                let previous = self.api.center.get(id).map(|n| n.snoozed_until_unix);
                let until = self
                    .api
                    .snooze(id, opt_u64(args, "minutes")?.unwrap_or(15) as i64, now)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("snoozed_until_unix", Json::Num(until as f64))]),
                    format!("Unsnooze notification {id}"),
                    Json::obj(vec![
                        ("op", Json::s("restore_snooze")),
                        ("id", Json::Num(id as f64)),
                        (
                            "snoozed_until_unix",
                            previous
                                .flatten()
                                .map(|v| Json::Num(v as f64))
                                .unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "invoke_action" => {
                let label = self
                    .api
                    .invoke_action(
                        arg_u64(args, "id")?,
                        arg_str(args, "action_id")?,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![("invoked", Json::s(label))]),
                    "app-side effect cannot be undone here",
                )
            }
            "clear_all" => {
                let snapshot = self.api.center.items().to_vec();
                let n = self
                    .api
                    .clear_all(opt_bool(args, "include_critical", false)?, confirmed, now)
                    .map_err(err)?;
                // Only the items actually cleared come back:
                // critical items kept by clear_all are already
                // live and restore_items skips live ids.
                let key = self.stash_notifications(snapshot);
                undoable(
                    Json::obj(vec![("cleared", Json::Num(n as f64))]),
                    format!("Restore {n} cleared notification(s)"),
                    Json::obj(vec![
                        ("op", Json::s("restore_notifications")),
                        ("key", Json::Num(key as f64)),
                    ]),
                )
            }
            "set_focus" => {
                let mode = match arg_str(args, "mode")? {
                    "off" => crabby_notifications::model::FocusMode::Off,
                    "do_not_disturb" | "dnd" => {
                        crabby_notifications::model::FocusMode::DoNotDisturb
                    }
                    "focus" => crabby_notifications::model::FocusMode::Focus,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown focus mode {other:?} (off|dnd|focus)"),
                        })
                    }
                };
                let previous = self.api.center.focus;
                self.api.set_focus(mode, now).map_err(err)?;
                undoable(
                    Json::obj(vec![("focus", Json::s(mode.label()))]),
                    format!("Restore focus mode {}", previous.label()),
                    Json::obj(vec![
                        ("op", Json::s("set_focus")),
                        ("mode", Json::s(previous.tag())),
                    ]),
                )
            }
            "list_schedules" => {
                let items: Vec<Json> = self
                    .api
                    .list_schedules(now)
                    .map_err(err)?
                    .iter()
                    .map(focus_schedule_json)
                    .collect();
                read(Json::obj(vec![("schedules", Json::Arr(items))]))
            }
            "upsert_schedule" => {
                let mode = match arg_str(args, "mode")? {
                    "do_not_disturb" | "dnd" => {
                        crabby_notifications::model::FocusMode::DoNotDisturb
                    }
                    "focus" => crabby_notifications::model::FocusMode::Focus,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!(
                                "unknown schedule mode {other:?} (dnd|focus; off is not a schedule)"
                            ),
                        })
                    }
                };
                let bounded = |key: &str, max: u64| -> Result<u64, BusError> {
                    let value = arg_u64(args, key)?;
                    if value > max {
                        return Err(BusError::InvalidInput {
                            reason: format!("argument {key:?} out of range (0..={max})"),
                        });
                    }
                    Ok(value)
                };
                let mut schedule = crabby_notifications::schedule::FocusSchedule::new(
                    arg_str(args, "name")?,
                    mode,
                    bounded("days", 0x7F)? as u8,
                    bounded("start_min", 1439)? as u16,
                    bounded("end_min", 1439)? as u16,
                )
                .map_err(|reason| BusError::InvalidInput { reason })?;
                schedule.enabled = opt_bool(args, "enabled", true)?;
                let previous = self
                    .api
                    .center
                    .schedules
                    .schedules()
                    .iter()
                    .find(|s| s.name.eq_ignore_ascii_case(&schedule.name))
                    .cloned();
                let result = focus_schedule_json(&schedule);
                let name = schedule.name.clone();
                self.api.upsert_schedule(schedule, now).map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        result,
                        format!("Restore focus schedule {}", previous.name),
                        Json::obj(vec![
                            ("op", Json::s("upsert_schedule")),
                            ("schedule", focus_schedule_json(&previous)),
                        ]),
                    ),
                    None => undoable(
                        result,
                        format!("Remove focus schedule {name}"),
                        Json::obj(vec![
                            ("op", Json::s("remove_schedule")),
                            ("name", Json::s(name)),
                        ]),
                    ),
                }
            }
            "remove_schedule" => {
                let name = arg_str(args, "name")?.to_string();
                let previous = self
                    .api
                    .center
                    .schedules
                    .schedules()
                    .iter()
                    .find(|s| s.name.eq_ignore_ascii_case(&name))
                    .cloned();
                let removed = self.api.remove_schedule(&name, now).map_err(err)?;
                match (removed, previous) {
                    (true, Some(previous)) => undoable(
                        Json::obj(vec![("removed", Json::Bool(true))]),
                        format!("Restore focus schedule {}", previous.name),
                        Json::obj(vec![
                            ("op", Json::s("upsert_schedule")),
                            ("schedule", focus_schedule_json(&previous)),
                        ]),
                    ),
                    _ => mutated(
                        Json::obj(vec![("removed", Json::Bool(removed))]),
                        "no schedule was removed; nothing to undo",
                    ),
                }
            }
            "set_app_permission" => {
                let app_id = arg_str(args, "app_id")?.to_string();
                let field = arg_str(args, "field")?.to_string();
                let previous = self
                    .api
                    .center
                    .permission(&app_id)
                    .map(|p| match field.as_str() {
                        "allowed" => p.allowed,
                        "banners" => p.banners,
                        "allow_in_focus" => p.allow_in_focus,
                        "keep_history" => p.keep_history,
                        _ => true,
                    });
                self.api
                    .set_app_permission(
                        &app_id,
                        opt_str(args, "app_name")?.unwrap_or(""),
                        &field,
                        opt_bool(args, "value", false)?,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("updated", Json::Bool(true))]),
                        format!("Restore {app_id} permission {field}={previous}"),
                        Json::obj(vec![
                            ("op", Json::s("set_app_permission")),
                            ("app_id", Json::s(app_id)),
                            ("field", Json::s(field)),
                            ("value", Json::Bool(previous)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("updated", Json::Bool(true))]),
                        "new app permission entry; no previous value to restore",
                    ),
                }
            }
            other => Err(unknown("notifications", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("restore_notifications") => {
                let key = arg_u64(&token.payload, "key")?;
                let pos = self
                    .undo_notifications
                    .iter()
                    .position(|(k, _)| *k == key)
                    .ok_or_else(|| BusError::Failed {
                        reason: "notification snapshot expired (too many later mutations)".into(),
                    })?;
                let (_, items) = self.undo_notifications.remove(pos);
                let restored = self.api.center.restore_items(items);
                Ok(Json::obj(vec![("restored", Json::Num(restored as f64))]))
            }
            Some("restore_snooze") => {
                let id = arg_u64(&token.payload, "id")?;
                let until = opt_i64(&token.payload, "snoozed_until_unix")?;
                // Center has no unsnooze verb; restore the field
                // directly on the live item.
                let item = self
                    .api
                    .center
                    .items()
                    .iter()
                    .position(|n| n.id == id)
                    .ok_or_else(|| BusError::Failed {
                        reason: format!("notification {id} is no longer live"),
                    })?;
                let _ = item;
                // items() is a slice; use the center's snooze
                // state via a fresh snapshot restore instead:
                let snapshot = self.api.center.get(id).cloned().unwrap();
                let mut restored = snapshot;
                restored.snoozed_until_unix = until;
                self.api.center.dismiss(id, now);
                self.api.center.restore_items(vec![restored]);
                Ok(Json::obj(vec![("id", Json::Num(id as f64))]))
            }
            Some("set_focus") => {
                let mode = opt_str(&token.payload, "mode")?
                    .and_then(crabby_notifications::model::FocusMode::parse)
                    .unwrap_or(crabby_notifications::model::FocusMode::Off);
                self.api.set_focus(mode, now).map_err(err)?;
                Ok(Json::obj(vec![("focus", Json::s(mode.label()))]))
            }
            Some("upsert_schedule") => {
                let row = token.payload.get("schedule").cloned().unwrap_or(Json::Null);
                let mode = opt_str(&row, "mode")?
                    .and_then(crabby_notifications::model::FocusMode::parse)
                    .ok_or_else(|| BusError::Failed {
                        reason: "schedule undo token has no valid mode".into(),
                    })?;
                let mut schedule = crabby_notifications::schedule::FocusSchedule::new(
                    arg_str(&row, "name")?,
                    mode,
                    u8::try_from(arg_u64(&row, "days")?).map_err(|_| BusError::Failed {
                        reason: "schedule undo token days out of range".into(),
                    })?,
                    u16::try_from(arg_u64(&row, "start_min")?).map_err(|_| BusError::Failed {
                        reason: "schedule undo token start_min out of range".into(),
                    })?,
                    u16::try_from(arg_u64(&row, "end_min")?).map_err(|_| BusError::Failed {
                        reason: "schedule undo token end_min out of range".into(),
                    })?,
                )
                .map_err(|reason| BusError::Failed { reason })?;
                schedule.enabled = opt_bool(&row, "enabled", true)?;
                let result = focus_schedule_json(&schedule);
                self.api.upsert_schedule(schedule, now).map_err(err)?;
                Ok(result)
            }
            Some("remove_schedule") => {
                let name = arg_str(&token.payload, "name")?;
                let removed = self.api.remove_schedule(name, now).map_err(err)?;
                Ok(Json::obj(vec![("removed", Json::Bool(removed))]))
            }
            Some("set_app_permission") => {
                // A corrupt token must not default to granting
                // the permission back.
                let app_id = arg_str(&token.payload, "app_id")?;
                let field = arg_str(&token.payload, "field")?;
                let value = arg_bool(&token.payload, "value")?;
                self.api
                    .set_app_permission(app_id, "", field, value, true, now)
                    .map_err(err)?;
                Ok(Json::obj(vec![("updated", Json::Bool(true))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown notifications undo token".into(),
            }),
        }
    }
}

// --------------------------------------------------------------- search

pub struct SearchApp {
    api: crabby_search::agent::AgentApi,
    /// Execution ids whose undo is still on the facade stack,
    /// newest last. A bus token may only revert the newest one;
    /// older tokens refuse rather than reverting a later action.
    undoable_executions: Vec<String>,
}

impl SearchApp {
    pub fn new(api: crabby_search::agent::AgentApi) -> SearchApp {
        SearchApp {
            api,
            undoable_executions: Vec::new(),
        }
    }
    /// Host-scoped live search (Leap 4): suite catalog,
    /// settings, actions and calculator always; files **only**
    /// from host-granted roots with `Deny` carve-outs excluded
    /// and credential-named/symlink entries skipped by the
    /// scan; OS installed-apps inventory only when the host
    /// explicitly opted in (`allow_installed_apps`), since it
    /// discloses the machine's software list; clipboard never
    /// (no bus grant surface for it — honestly not wired).
    /// With no granted roots the files provider is not wired
    /// and query cannot see any file name: deny by default.
    pub fn host_scoped(
        read_roots: &[std::path::PathBuf],
        deny_roots: &[std::path::PathBuf],
        allow_installed_apps: bool,
        now_unix: i64,
    ) -> SearchApp {
        use crabby_search::model::{Engine, Provider, SourceStatus};
        use crabby_search::providers::{
            ActionsProvider, AppsProvider, CalculatorProvider, ClipboardProvider, FilesProvider,
            SettingsProvider,
        };
        let files: Box<dyn Provider> = if read_roots.is_empty() {
            Box::new(FilesProvider {
                entries: Vec::new(),
                status: SourceStatus::NotWired,
                root_label: "no host-granted file roots".into(),
                now_unix,
            })
        } else {
            Box::new(FilesProvider::scan_scoped(
                read_roots, deny_roots, 3, 4000, now_unix,
            ))
        };
        let mut providers: Vec<Box<dyn Provider>> = vec![Box::new(AppsProvider)];
        if allow_installed_apps {
            providers.push(Box::new(
                crabby_search::installed_apps::InstalledAppsProvider::system(),
            ));
        }
        providers.push(files);
        providers.push(Box::new(SettingsProvider));
        providers.push(Box::new(ActionsProvider));
        providers.push(Box::new(CalculatorProvider));
        providers.push(Box::new(ClipboardProvider::not_wired()));
        SearchApp::new(crabby_search::agent::AgentApi::new(
            Engine::new(providers),
            crabby_search::agent::AgentPermissions {
                can_query: true,
                can_execute: true,
                can_read_clipboard: false,
                can_read_sensitive: false,
                require_confirmation: true,
            },
        ))
    }

    /// No providers attached: query honestly returns nothing.
    /// Kept for hermetic tests; hosts use `host_scoped`.
    /// Clipboard results stay withheld (separate permission).
    pub fn empty() -> SearchApp {
        SearchApp::new(crabby_search::agent::AgentApi::new(
            crabby_search::model::Engine::new(Vec::new()),
            crabby_search::agent::AgentPermissions {
                can_query: true,
                can_execute: true,
                can_read_clipboard: false,
                can_read_sensitive: false,
                require_confirmation: true,
            },
        ))
    }
}

/// One masked result view as JSON (same fields as
/// `search.query`, plus the ranking score grouping needs).
fn search_result_json(r: &crabby_search::ResultView) -> Json {
    Json::obj(vec![
        ("id", Json::s(&r.id)),
        ("title", Json::s(&r.title)),
        ("subtitle", Json::s(&r.subtitle)),
        ("category", Json::s(&r.category)),
        ("provider", Json::s(&r.provider)),
        ("status", Json::s(&r.status)),
        ("score", Json::Num(r.score as f64)),
        ("verb", Json::s(&r.verb)),
        ("wired", Json::Bool(r.wired)),
        ("destructive", Json::Bool(r.destructive)),
    ])
}

/// Facet counts over fetched result views: every category in
/// `Category::ALL` order, zeros included (the explain model's
/// `facet_counts` over the same masked views `query` returned,
/// so facets can never count a result the caller may not see).
fn search_facets_json(results: &[crabby_search::ResultView]) -> Json {
    Json::Arr(
        crabby_search::model::Category::ALL
            .iter()
            .map(|cat| {
                let count = results
                    .iter()
                    .filter(|r| r.category == cat.singular())
                    .count();
                Json::obj(vec![
                    ("category", Json::s(cat.singular())),
                    ("label", Json::s(cat.label())),
                    ("count", Json::Num(count as f64)),
                ])
            })
            .collect(),
    )
}

fn search_explanation_json(text: &str) -> Json {
    let e = crabby_search::explain_query(text);
    Json::obj(vec![
        (
            "scope",
            e.scope.map(|c| Json::s(c.singular())).unwrap_or(Json::Null),
        ),
        (
            "scope_label",
            e.scope.map(|c| Json::s(c.label())).unwrap_or(Json::Null),
        ),
        ("text", Json::s(&e.text)),
        ("terms", strings(&e.terms)),
        ("phrases", strings(&e.phrases)),
        ("exclusions", strings(&e.exclusions)),
        (
            "operators",
            Json::Arr(
                e.operators
                    .iter()
                    .map(|(k, v)| Json::obj(vec![("key", Json::s(k)), ("value", Json::s(v))]))
                    .collect(),
            ),
        ),
        ("is_browse", Json::Bool(e.is_browse)),
        ("summary", Json::s(e.summary())),
    ])
}

impl SemanticApp for SearchApp {
    fn app_id(&self) -> &'static str {
        "search"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        let mut out: Vec<ActionDescriptor> = self
            .api
            .actions()
            .iter()
            .map(|a| {
                let (mutates, input) = match a.name {
                    "query" => (
                        false,
                        schema(&[("text", "string", true), ("limit", "integer", false)]),
                    ),
                    "execute" => (true, schema(&[("id", "string", true)])),
                    // explain_query runs the masked search for
                    // counts and may suggest title words:
                    // sensitive like facets (is_sensitive).
                    "explain_query" => (false, schema(&[("text", "string", true)])),
                    // Leap-12 federation planners: read-only
                    // (federation sensitive like query; forget
                    // plan steps/counts only).
                    "federation_plan" => (
                        false,
                        schema(&[
                            ("text", "string", true),
                            ("limit", "integer", false),
                            ("private_mode", "boolean", false),
                        ]),
                    ),
                    "plan_history_forget" => (
                        false,
                        schema(&[("scope", "string", true), ("value", "string", false)]),
                    ),
                    // Leap-13 index maintenance/health planners
                    // over caller-supplied root statistics:
                    // read-only (maintenance sensitive: root
                    // labels echoed; health counts only).
                    "plan_index_maintenance" => (
                        false,
                        schema(&[
                            ("roots", "array", false),
                            ("stale_after_secs", "integer", false),
                            ("current_schema_version", "integer", false),
                            ("rebuild_error_permille", "integer", false),
                            ("rebuild_churn_permille", "integer", false),
                            ("max_files_per_run", "integer", false),
                            ("max_estimated_ms_per_run", "integer", false),
                            ("estimated_files_per_sec", "integer", false),
                            ("defer_on_battery", "boolean", false),
                            ("defer_rebuild_when_active", "boolean", false),
                            ("min_free_disk_permille_of_index", "integer", false),
                            ("exclusion_patterns", "array", false),
                            ("on_battery", "boolean", false),
                            ("user_active", "boolean", false),
                            ("disk_free_bytes", "integer", false),
                            ("index_bytes", "integer", false),
                        ]),
                    ),
                    "assess_index_health" => (
                        false,
                        schema(&[
                            ("roots", "array", false),
                            ("stale_after_secs", "integer", false),
                            ("current_schema_version", "integer", false),
                            ("rebuild_error_permille", "integer", false),
                            ("rebuild_churn_permille", "integer", false),
                            ("max_files_per_run", "integer", false),
                            ("max_estimated_ms_per_run", "integer", false),
                            ("estimated_files_per_sec", "integer", false),
                            ("defer_on_battery", "boolean", false),
                            ("defer_rebuild_when_active", "boolean", false),
                            ("min_free_disk_permille_of_index", "integer", false),
                            ("exclusion_patterns", "array", false),
                        ]),
                    ),
                    // Leap-14 smart-folder verbs: read-only
                    // (evaluate sensitive: matched paths/names;
                    // presets/validate definitions only).
                    "evaluate_smart_folder" => (
                        false,
                        schema(&[
                            ("name", "string", false),
                            ("description", "string", false),
                            ("match_mode", "string", false),
                            ("criteria", "array", false),
                            ("sort", "string", false),
                            ("limit", "integer", false),
                            ("entries", "array", false),
                        ]),
                    ),
                    "list_smart_folder_presets" => (false, schema(&[])),
                    "validate_smart_folder" => (
                        false,
                        schema(&[
                            ("name", "string", false),
                            ("description", "string", false),
                            ("match_mode", "string", false),
                            ("criteria", "array", false),
                            ("sort", "string", false),
                            ("limit", "integer", false),
                        ]),
                    ),
                    _ => (true, schema(&[])),
                };
                facade_desc(
                    "search",
                    a.name,
                    a.description,
                    a.allowed,
                    &a.reason,
                    a.requires_confirmation,
                    mutates,
                    input,
                )
            })
            .collect();
        // Leap-3 explain/facets/grouping/pagination/suggestions
        // (crabby_search::explain) wired as agent verbs.
        // `explain` only echoes how the caller's own text parses
        // (no result data), so it is a plain read; `facets` and
        // `query_grouped` run the same masked, quota-charged
        // query as `search.query` and are sensitive like it.
        out.push(desc(
            "search",
            "explain",
            "Explain how a query will be interpreted (scope, terms, phrases, exclusions, key:value operators) without running it; echoes only the caller's own text",
            false,
            false,
            schema(&[("text", "string", true)]),
        ));
        out.push(desc(
            "search",
            "facets",
            "Run a query (same masking/host scope as search.query) and return per-category facet counts, zeros included, over the fetched ranked set",
            false,
            false,
            schema(&[("text", "string", true), ("limit", "integer", false)]),
        ));
        out.push(desc(
            "search",
            "query_grouped",
            "Run a query (same masking/host scope as search.query) grouped into category sections with facet counts, a bounded page of the flat ranked list, and typo suggestions drawn from catalog titles when nothing matched",
            false,
            false,
            schema(&[
                ("text", "string", true),
                ("limit", "integer", false),
                ("offset", "integer", false),
                ("page_size", "integer", false),
            ]),
        ));
        out.push(desc(
            "search",
            "providers",
            "List search providers with honest source status (files scoped to host-granted roots; installed-apps inventory only on host opt-in; clipboard not wired)",
            false,
            false,
            schema(&[]),
        ));
        out
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "query" => {
                let results = self
                    .api
                    .query(
                        arg_str(args, "text")?,
                        opt_u64(args, "limit")?.unwrap_or(20) as usize,
                        now,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "results",
                    Json::Arr(
                        results
                            .iter()
                            .map(|r| {
                                Json::obj(vec![
                                    ("id", Json::s(&r.id)),
                                    ("title", Json::s(&r.title)),
                                    ("subtitle", Json::s(&r.subtitle)),
                                    ("category", Json::s(&r.category)),
                                    ("provider", Json::s(&r.provider)),
                                    ("status", Json::s(&r.status)),
                                    ("verb", Json::s(&r.verb)),
                                    ("wired", Json::Bool(r.wired)),
                                    ("destructive", Json::Bool(r.destructive)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "providers" => read(Json::obj(vec![(
                "providers",
                Json::Arr(
                    self.api
                        .providers()
                        .iter()
                        .map(|(label, status, note)| {
                            Json::obj(vec![
                                ("label", Json::s(label)),
                                ("status", Json::s(status)),
                                ("note", Json::s(note)),
                            ])
                        })
                        .collect(),
                ),
            )])),
            "explain" => {
                let text = arg_str(args, "text")?;
                if text.chars().count() > crabby_search::agent::MAX_QUERY_CHARS {
                    return Err(BusError::InvalidInput {
                        reason: format!(
                            "query exceeds {} characters",
                            crabby_search::agent::MAX_QUERY_CHARS
                        ),
                    });
                }
                read(Json::obj(vec![(
                    "explanation",
                    search_explanation_json(text),
                )]))
            }
            "explain_query" => {
                let v = self
                    .api
                    .explain_query(arg_str(args, "text")?, now)
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("summary", Json::s(&v.summary)),
                    (
                        "scope",
                        v.scope.as_deref().map(Json::s).unwrap_or(Json::Null),
                    ),
                    ("terms", strings(&v.terms)),
                    ("phrases", strings(&v.phrases)),
                    ("exclusions", strings(&v.exclusions)),
                    (
                        "operators",
                        Json::Arr(
                            v.operators
                                .iter()
                                .map(|(k, val)| {
                                    Json::obj(vec![
                                        ("key", Json::s(k)),
                                        ("value", Json::s(val)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("is_browse", Json::Bool(v.is_browse)),
                    (
                        "conversion",
                        v.conversion.as_deref().map(Json::s).unwrap_or(Json::Null),
                    ),
                    ("result_count", Json::Num(v.result_count as f64)),
                    ("results_capped", Json::Bool(v.results_capped)),
                    (
                        "facets",
                        Json::Arr(
                            v.facets
                                .iter()
                                .map(|(label, n)| {
                                    Json::obj(vec![
                                        ("category", Json::s(label)),
                                        ("count", Json::Num(*n as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "groups",
                        Json::Arr(
                            v.groups
                                .iter()
                                .map(|(label, n, top)| {
                                    Json::obj(vec![
                                        ("category", Json::s(label)),
                                        ("count", Json::Num(*n as f64)),
                                        (
                                            "top_score",
                                            top.map(|t| Json::Num(f64::from(t)))
                                                .unwrap_or(Json::Null),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "diagnostics",
                        Json::Arr(
                            v.diagnostics
                                .iter()
                                .map(|d| {
                                    Json::obj(vec![
                                        ("kind", Json::s(&d.kind)),
                                        ("severity", Json::s(&d.severity)),
                                        ("token", Json::s(&d.token)),
                                        ("message", Json::s(&d.message)),
                                        (
                                            "fix",
                                            d.fix.as_deref().map(Json::s).unwrap_or(Json::Null),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "relaxations",
                        Json::Arr(
                            v.relaxations
                                .iter()
                                .map(|r| {
                                    Json::obj(vec![
                                        ("label", Json::s(&r.label)),
                                        ("query", Json::s(&r.query)),
                                        ("changed", strings(&r.changed)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "suggestions",
                        Json::Arr(
                            v.suggestions
                                .iter()
                                .map(|sug| {
                                    Json::obj(vec![
                                        ("query", Json::s(&sug.query)),
                                        ("mistyped", Json::s(&sug.mistyped)),
                                        ("correction", Json::s(&sug.correction)),
                                        ("distance", Json::Num(sug.distance as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("recovery_summary", Json::s(&v.recovery_summary)),
                    (
                        "note",
                        Json::s(
                            "read-only explanation over visible results; clipboard counts as 0 without its permission and sensitive titles are never suggestion sources without theirs; relaxations/suggestions only on zero visible results, nothing executed",
                        ),
                    ),
                ]))
            }
            "facets" => {
                let text = arg_str(args, "text")?.to_string();
                let limit = opt_u64(args, "limit")?.unwrap_or(100) as usize;
                let results = self.api.query(&text, limit, now).map_err(err)?;
                read(Json::obj(vec![
                    ("explanation", search_explanation_json(&text)),
                    ("facets", search_facets_json(&results)),
                    ("total", Json::Num(results.len() as f64)),
                    // The facade caps a query at MAX_QUERY_LIMIT;
                    // a full page may hide more matches, say so.
                    (
                        "truncated",
                        Json::Bool(
                            results.len() >= limit.clamp(1, crabby_search::agent::MAX_QUERY_LIMIT),
                        ),
                    ),
                ]))
            }
            "query_grouped" => {
                let text = arg_str(args, "text")?.to_string();
                let limit = opt_u64(args, "limit")?.unwrap_or(100) as usize;
                let offset = opt_u64(args, "offset")?.unwrap_or(0) as usize;
                let page_size = opt_u64(args, "page_size")?.unwrap_or(20) as usize;
                let results = self.api.query(&text, limit, now).map_err(err)?;
                // Group by category, sections ordered by their
                // best score (explain::group_results semantics
                // over the masked views), rank kept inside.
                let mut groups: Vec<(&str, Vec<&crabby_search::ResultView>)> = Vec::new();
                for r in &results {
                    match groups.iter_mut().find(|(cat, _)| *cat == r.category) {
                        Some((_, items)) => items.push(r),
                        None => groups.push((r.category.as_str(), vec![r])),
                    }
                }
                groups.sort_by(|a, b| {
                    let top = |items: &[&crabby_search::ResultView]| {
                        items.first().map(|r| r.score).unwrap_or(i32::MIN)
                    };
                    top(&b.1).cmp(&top(&a.1))
                });
                let groups_json = Json::Arr(
                    groups
                        .iter()
                        .map(|(cat, items)| {
                            Json::obj(vec![
                                ("category", Json::s(*cat)),
                                ("count", Json::Num(items.len() as f64)),
                                (
                                    "results",
                                    Json::Arr(
                                        items.iter().map(|r| search_result_json(r)).collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                );
                // Bounded page of the flat ranked list
                // (explain::page_results bounds: size clamped
                // 1..=200, offset past end = empty + true total).
                let total = results.len();
                let size = page_size.clamp(1, crabby_search::explain::MAX_PAGE_SIZE);
                let start = offset.min(total);
                let end = start.saturating_add(size).min(total);
                // Typo suggestions only when nothing matched,
                // drawn from titles a browse query already
                // discloses to this caller (masked titles
                // excluded); never invented words.
                let suggestions = if results.is_empty() {
                    let browse = self
                        .api
                        .query("", crabby_search::agent::MAX_QUERY_LIMIT, now)
                        .map_err(err)?;
                    let titles: Vec<&str> = browse
                        .iter()
                        .map(|r| r.title.as_str())
                        .filter(|t| *t != "Sensitive entry (hidden)")
                        .collect();
                    crabby_search::suggest_corrections(&text, &titles)
                        .iter()
                        .map(|sug| {
                            Json::obj(vec![
                                ("query", Json::s(&sug.query)),
                                ("mistyped", Json::s(&sug.mistyped)),
                                ("correction", Json::s(&sug.correction)),
                                ("distance", Json::Num(sug.distance as f64)),
                            ])
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                read(Json::obj(vec![
                    ("explanation", search_explanation_json(&text)),
                    ("groups", groups_json),
                    ("facets", search_facets_json(&results)),
                    ("total", Json::Num(total as f64)),
                    (
                        "truncated",
                        Json::Bool(total >= limit.clamp(1, crabby_search::agent::MAX_QUERY_LIMIT)),
                    ),
                    (
                        "page",
                        Json::obj(vec![
                            (
                                "results",
                                Json::Arr(
                                    results[start..end].iter().map(search_result_json).collect(),
                                ),
                            ),
                            ("offset", Json::Num(start as f64)),
                            ("page_size", Json::Num(size as f64)),
                            (
                                "next_offset",
                                if end < total {
                                    Json::Num(end as f64)
                                } else {
                                    Json::Null
                                },
                            ),
                        ]),
                    ),
                    ("suggestions", Json::Arr(suggestions)),
                ]))
            }
            "federation_plan" => {
                let v = self
                    .api
                    .federation_plan(
                        arg_str(args, "text")?,
                        opt_u64(args, "limit")?.unwrap_or(20) as usize,
                        opt_bool(args, "private_mode", false)?,
                        now,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("query", Json::s(&v.query)),
                    ("query_truncated", Json::Bool(v.query_truncated)),
                    ("query_stripped", Json::Num(v.query_stripped as f64)),
                    (
                        "results",
                        Json::Arr(
                            v.results
                                .iter()
                                .map(|r| {
                                    Json::obj(vec![
                                        ("source", Json::s(&r.source)),
                                        ("id", Json::s(&r.id)),
                                        ("title", Json::s(&r.title)),
                                        ("subtitle", Json::s(&r.subtitle)),
                                        ("score", Json::Num(f64::from(r.score))),
                                        ("tier", Json::s(&r.tier)),
                                        ("pinned", Json::Bool(r.pinned)),
                                        ("merged_sources", strings(&r.merged_sources)),
                                        (
                                            "accessibility_label",
                                            Json::s(&r.accessibility_label),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "duplicates_removed",
                        Json::Num(v.duplicates_removed as f64),
                    ),
                    (
                        "suppressed_private",
                        Json::Num(v.suppressed_private as f64),
                    ),
                    (
                        "suppressed_by_policy",
                        Json::Num(v.suppressed_by_policy as f64),
                    ),
                    ("record_query", Json::Bool(v.record_query)),
                    ("record_selection", Json::Bool(v.record_selection)),
                    (
                        "note",
                        Json::s(
                            "read-only federation plan; clipboard/private items excluded by count only, history titles never exposed, nothing executed or recorded by this call",
                        ),
                    ),
                ]))
            }
            "plan_history_forget" => {
                let v = self
                    .api
                    .plan_history_forget(
                        arg_str(args, "scope")?,
                        opt_str(args, "value")?.unwrap_or(""),
                        now,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("steps", strings(&v.steps)),
                    (
                        "requires_confirmation",
                        Json::Bool(v.requires_confirmation),
                    ),
                    ("local_only", Json::Bool(v.local_only)),
                    ("history_entries", Json::Num(v.history_entries as f64)),
                    ("reason", Json::s(&v.reason)),
                    (
                        "note",
                        Json::s(
                            "read-only forget plan; steps and entry count only, deletes nothing, no history contents exposed",
                        ),
                    ),
                ]))
            }
            "plan_index_maintenance" => {
                let roots = index_roots_arg(args)?;
                let policy = index_policy_arg(args)?;
                let conditions = crabby_search::MaintenanceConditions {
                    now,
                    on_battery: opt_bool(args, "on_battery", false)?,
                    user_active: opt_bool(args, "user_active", false)?,
                    disk_free_bytes: opt_u64(args, "disk_free_bytes")?.unwrap_or(u64::MAX),
                    index_bytes: opt_u64(args, "index_bytes")?.unwrap_or(0),
                };
                let v = self
                    .api
                    .plan_index_maintenance(&roots, &conditions, &policy, now)
                    .map_err(err)?;
                read(Json::obj(vec![
                    (
                        "roots",
                        Json::Arr(
                            v.roots
                                .iter()
                                .map(|r| {
                                    Json::obj(vec![
                                        ("label", Json::s(&r.label)),
                                        ("kind", Json::s(&r.kind)),
                                        ("action", Json::s(&r.action)),
                                        ("priority", Json::Num(r.priority as f64)),
                                        (
                                            "estimated_files",
                                            Json::Num(r.estimated_files as f64),
                                        ),
                                        (
                                            "estimated_ms",
                                            Json::Num(r.estimated_ms as f64),
                                        ),
                                        ("reason", Json::s(&r.reason)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("health_score", Json::Num(v.health_score as f64)),
                    ("health_grade", Json::s(&v.health_grade)),
                    ("health_notes", strings(&v.health_notes)),
                    ("warnings", strings(&v.warnings)),
                    ("planned_files", Json::Num(v.planned_files as f64)),
                    (
                        "planned_estimated_ms",
                        Json::Num(v.planned_estimated_ms as f64),
                    ),
                    (
                        "next_run_at",
                        v.next_run_at
                            .map(|n| Json::Num(n as f64))
                            .unwrap_or(Json::Null),
                    ),
                    (
                        "note",
                        Json::s(
                            "read-only index-maintenance plan over caller-supplied root statistics (none supplied = no roots); walks no filesystem, opens no index, deletes nothing - a planned privacy purge is a host step, not an executed one",
                        ),
                    ),
                ]))
            }
            "assess_index_health" => {
                let roots = index_roots_arg(args)?;
                let policy = index_policy_arg(args)?;
                let (score, grade, notes) = self
                    .api
                    .assess_index_health(&roots, &policy, now)
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("score", Json::Num(score as f64)),
                    ("grade", Json::s(&grade)),
                    ("notes", strings(&notes)),
                    (
                        "note",
                        Json::s(
                            "read-only index health over caller-supplied root statistics (none supplied = no roots); counts and notes only",
                        ),
                    ),
                ]))
            }
            "evaluate_smart_folder" => {
                let folder = smart_folder_arg(args)?;
                let entries = smart_entries_arg(args)?;
                let v = self
                    .api
                    .evaluate_smart_folder(&folder, &entries, now)
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("summary", Json::s(&v.summary)),
                    ("valid", Json::Bool(v.valid)),
                    ("errors", strings(&v.errors)),
                    (
                        "matches",
                        Json::Arr(
                            v.matches
                                .iter()
                                .map(|m| {
                                    Json::obj(vec![
                                        ("path", Json::s(&m.path)),
                                        ("name", Json::s(&m.name)),
                                        ("kind", Json::s(&m.kind)),
                                        ("size_bytes", Json::Num(m.size_bytes as f64)),
                                        (
                                            "modified_unix",
                                            Json::Num(m.modified_unix as f64),
                                        ),
                                        ("matched", strings(&m.matched)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("matched_total", Json::Num(v.matched_total as f64)),
                    ("scanned", Json::Num(v.scanned as f64)),
                    ("truncated_entries", Json::Num(v.truncated_entries as f64)),
                    ("invalid_entries", Json::Num(v.invalid_entries as f64)),
                    (
                        "counts_by_kind",
                        Json::Arr(
                            v.counts_by_kind
                                .iter()
                                .map(|(kind, count)| {
                                    Json::obj(vec![
                                        ("kind", Json::s(kind)),
                                        ("count", Json::Num(*count as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("total_size_bytes", Json::Num(v.total_size_bytes as f64)),
                    (
                        "note",
                        Json::s(
                            "read-only smart-folder evaluation over caller-supplied entries (none supplied = nothing scanned); walks no filesystem, opens no index, creates nothing, invalid definitions fail closed",
                        ),
                    ),
                ]))
            }
            "list_smart_folder_presets" => {
                let presets = self.api.list_smart_folder_presets(now).map_err(err)?;
                read(Json::obj(vec![
                    (
                        "presets",
                        Json::Arr(
                            presets
                                .iter()
                                .map(|(name, description, criteria)| {
                                    Json::obj(vec![
                                        ("name", Json::s(name)),
                                        ("description", Json::s(description)),
                                        ("criteria", strings(criteria)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "note",
                        Json::s(
                            "read-only built-in smart-folder presets; definitions only, evaluating one still needs caller-supplied entries",
                        ),
                    ),
                ]))
            }
            "validate_smart_folder" => {
                let folder = smart_folder_arg(args)?;
                let errors = self.api.validate_smart_folder(&folder, now).map_err(err)?;
                read(Json::obj(vec![
                    ("valid", Json::Bool(errors.is_empty())),
                    ("errors", strings(&errors)),
                    (
                        "note",
                        Json::s(
                            "read-only smart-folder validation; all problems at once, nothing changed",
                        ),
                    ),
                ]))
            }
            "execute" => {
                let exec = self
                    .api
                    .execute(arg_str(args, "id")?, confirmed, now)
                    .map_err(err)?;
                if exec.undoable {
                    self.undoable_executions.push(exec.id.clone());
                }
                let undo = exec.undoable.then(|| UndoToken {
                    description: format!("undo search execution {}", exec.id),
                    payload: Json::obj(vec![("id", Json::s(&exec.id))]),
                });
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("id", Json::s(&exec.id)),
                        ("wired", Json::Bool(exec.wired)),
                        ("message", Json::s(&exec.message)),
                        (
                            "copy_text",
                            exec.copy_text.as_deref().map(Json::s).unwrap_or(Json::Null),
                        ),
                        (
                            "theme",
                            exec.theme.as_deref().map(Json::s).unwrap_or(Json::Null),
                        ),
                    ]),
                    undo,
                    None,
                ))
            }
            "undo" => {
                let message = self.api.undo(now).map_err(err)?;
                self.undoable_executions.pop();
                mutated(Json::obj(vec![("message", Json::s(message))]), "no redo")
            }
            other => Err(unknown("search", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        let id = opt_str(&token.payload, "id")?.unwrap_or("");
        if self.undoable_executions.last().map(String::as_str) != Some(id) {
            return Err(BusError::Failed {
                reason: format!(
                    "search execution {id} is no longer the newest undoable action; refusing to revert a different action"
                ),
            });
        }
        let message = self.api.undo(now).map_err(err)?;
        self.undoable_executions.pop();
        Ok(Json::obj(vec![("message", Json::s(message))]))
    }
}

// -------------------------------------------------------- quicksettings

pub struct QuickSettingsApp {
    api: crabby_quicksettings::agent::AgentApi,
}

impl QuickSettingsApp {
    pub fn new(api: crabby_quicksettings::agent::AgentApi) -> QuickSettingsApp {
        QuickSettingsApp { api }
    }
    pub fn empty() -> QuickSettingsApp {
        QuickSettingsApp::new(crabby_quicksettings::agent::AgentApi::new(
            crabby_quicksettings::model::QuickState::default(),
            crabby_quicksettings::tray::TrayRegistry::new(),
            crabby_quicksettings::agent::AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        ))
    }
}

impl SemanticApp for QuickSettingsApp {
    fn app_id(&self) -> &'static str {
        "quicksettings"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        self.api
            .actions()
            .iter()
            .map(|a| {
                let (mutates, input) = match a.name {
                    "get_state" | "tray_list" => (false, schema(&[])),
                    "plan_change" => (
                        false,
                        schema(&[
                            ("kind", "string", true),
                            ("id", "string", false),
                            ("value", "integer", false),
                            ("on", "boolean", false),
                        ]),
                    ),
                    "set_toggle" => (
                        true,
                        schema(&[("id", "string", true), ("on", "boolean", true)]),
                    ),
                    "set_slider" => (
                        true,
                        schema(&[("id", "string", true), ("value", "integer", true)]),
                    ),
                    "set_muted" => (true, schema(&[("muted", "boolean", true)])),
                    "set_power_profile" => (true, schema(&[("id", "string", true)])),
                    // Quick Settings depth verbs (Remy 8006f73c).
                    "tray_overflow" => (false, schema(&[("capacity", "integer", false)])),
                    "set_tray_pinned" => (
                        true,
                        schema(&[
                            ("service", "string", true),
                            ("path", "string", true),
                            ("pinned", "boolean", true),
                        ]),
                    ),
                    "schedule_status" => (false, schema(&[("minute_of_day", "integer", true)])),
                    "accessibility_tree" => (false, schema(&[])),
                    _ => (true, schema(&[])),
                };
                facade_desc(
                    "quicksettings",
                    a.name,
                    a.description,
                    a.allowed,
                    &a.reason,
                    a.requires_confirmation,
                    mutates,
                    input,
                )
            })
            .collect()
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        use crabby_quicksettings::model::{Change, Slider, Toggle};
        match action {
            "get_state" => {
                let s = self.api.get_state().map_err(err)?;
                read(Json::obj(vec![
                    ("wifi", Json::Bool(s.wifi)),
                    ("bluetooth", Json::Bool(s.bluetooth)),
                    ("airplane", Json::Bool(s.airplane)),
                    ("dnd", Json::Bool(s.dnd)),
                    ("night_light", Json::Bool(s.night_light)),
                    ("dark_mode", Json::Bool(s.dark_mode)),
                    ("brightness", s.brightness.map(|v| Json::Num(v as f64)).unwrap_or(Json::Null)),
                    ("volume", s.volume.map(|v| Json::Num(v as f64)).unwrap_or(Json::Null)),
                    ("muted", Json::Bool(s.muted)),
                    ("power_profile", Json::s(s.power_profile)),
                    (
                        "battery_percent",
                        s.battery_percent
                            .map(|v| Json::Num(v as f64))
                            .unwrap_or(Json::Null),
                    ),
                    ("tray_items", Json::Num(s.tray_items as f64)),
                    ("tray_attention", Json::Num(s.tray_attention as f64)),
                ]))
            }
            "plan_change" => {
                let change = match arg_str(args, "kind")? {
                    "toggle" => Change::Toggle(
                        Toggle::from_id(arg_str(args, "id")?).ok_or_else(|| {
                            BusError::InvalidInput {
                                reason: "unknown toggle id".into(),
                            }
                        })?,
                        opt_bool(args, "on", false)?,
                    ),
                    "slider" => Change::Slider(
                        Slider::from_id(arg_str(args, "id")?).ok_or_else(|| {
                            BusError::InvalidInput {
                                reason: "unknown slider id".into(),
                            }
                        })?,
                        opt_u64(args, "value")?.unwrap_or(0).min(100) as u8,
                    ),
                    "muted" => Change::Muted(opt_bool(args, "on", false)?),
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown change kind {other:?} (toggle|slider|muted)"),
                        })
                    }
                };
                let plan = self.api.plan_change(change).map_err(err)?;
                read(match plan {
                    Some(p) => Json::obj(vec![
                        ("title", Json::s(&p.title)),
                        ("summary", Json::s(&p.summary)),
                        ("steps", strings(&p.steps)),
                        ("command", Json::s(&p.command)),
                    ]),
                    None => Json::obj(vec![("plan", Json::Null), ("noop", Json::Bool(true))]),
                })
            }
            "set_toggle" => {
                let id = arg_str(args, "id")?.to_string();
                let previous = match id.as_str() {
                    "wifi" => self.api.state.wifi,
                    "bluetooth" => self.api.state.bluetooth,
                    "airplane" => self.api.state.airplane,
                    "dnd" => self.api.state.dnd,
                    // Toggle::id spells these with hyphens; the
                    // state JSON keys use underscores. Accept
                    // both so the captured previous value (and
                    // therefore the undo token) is exact.
                    "night-light" | "night_light" => self.api.state.night_light,
                    "dark-mode" | "dark_mode" => self.api.state.dark_mode,
                    _ => false,
                };
                let message = self
                    .api
                    .set_toggle(now, &id, arg_bool(args, "on")?, confirmed)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("message", Json::s(message))]),
                    format!("Restore toggle {id}={previous}"),
                    Json::obj(vec![
                        ("op", Json::s("set_toggle")),
                        ("id", Json::s(id)),
                        ("on", Json::Bool(previous)),
                    ]),
                )
            }
            "set_slider" => {
                let id = arg_str(args, "id")?.to_string();
                let previous = match id.as_str() {
                    "brightness" => self.api.state.brightness,
                    "volume" => self.api.state.volume,
                    _ => 0,
                };
                let message = self
                    .api
                    .set_slider(
                        now,
                        &id,
                        i32::try_from(arg_u64(args, "value")?).map_err(|_| {
                            BusError::InvalidInput {
                                reason: "value out of range".into(),
                            }
                        })?,
                        confirmed,
                    )
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("message", Json::s(message))]),
                    format!("Restore slider {id}={previous}"),
                    Json::obj(vec![
                        ("op", Json::s("set_slider")),
                        ("id", Json::s(id)),
                        ("value", Json::Num(previous as f64)),
                    ]),
                )
            }
            "set_muted" => {
                let previous = self.api.state.muted;
                let message = self
                    .api
                    .set_muted(now, arg_bool(args, "muted")?, confirmed)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("message", Json::s(message))]),
                    format!("Restore muted={previous}"),
                    Json::obj(vec![
                        ("op", Json::s("set_muted")),
                        ("muted", Json::Bool(previous)),
                    ]),
                )
            }
            "set_power_profile" => {
                let previous = self.api.state.power_profile.id().to_string();
                let message = self
                    .api
                    .set_power_profile(now, arg_str(args, "id")?, confirmed)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("message", Json::s(message))]),
                    format!("Restore power profile {previous}"),
                    Json::obj(vec![
                        ("op", Json::s("set_power_profile")),
                        ("id", Json::s(previous)),
                    ]),
                )
            }
            "tray_list" => {
                let items = self.api.tray_list().map_err(err)?;
                read(Json::obj(vec![(
                    "items",
                    Json::Arr(
                        items
                            .iter()
                            .map(|t| {
                                Json::obj(vec![
                                    ("app_id", Json::s(&t.app_id)),
                                    ("title", Json::s(&t.title)),
                                    ("icon_name", Json::s(&t.icon_name)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "tray_overflow" => {
                let capacity = opt_u64(args, "capacity")?.unwrap_or(4) as usize;
                let (visible, overflow) = self.api.tray_overflow(capacity).map_err(err)?;
                let item = |t: &crabby_quicksettings::tray::TrayItem| {
                    Json::obj(vec![
                        ("service", Json::s(&t.service)),
                        ("path", Json::s(&t.path)),
                        ("app_id", Json::s(&t.app_id)),
                        ("title", Json::s(&t.title)),
                        ("icon_name", Json::s(&t.icon_name)),
                    ])
                };
                read(Json::obj(vec![
                    ("visible", Json::Arr(visible.iter().map(item).collect())),
                    ("overflow", Json::Arr(overflow.iter().map(item).collect())),
                ]))
            }
            "set_tray_pinned" => {
                let service = arg_str(args, "service")?.to_string();
                let path = arg_str(args, "path")?.to_string();
                let pinned = arg_bool(args, "pinned")?;
                let message = self
                    .api
                    .set_tray_pinned(now, &service, &path, pinned)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("message", Json::s(message))]),
                    format!("Restore tray pin {service}{path}={}", !pinned),
                    Json::obj(vec![
                        ("op", Json::s("set_tray_pinned")),
                        ("service", Json::s(service)),
                        ("path", Json::s(path)),
                        ("pinned", Json::Bool(!pinned)),
                    ]),
                )
            }
            "schedule_status" => {
                let minute = u32::try_from(arg_u64(args, "minute_of_day")?)
                    .ok()
                    .filter(|m| *m < 1440)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: "minute_of_day must be in 0..1440".into(),
                    })?;
                let status = self.api.schedule_status(minute).map_err(err)?;
                let opt = |v: Option<bool>| v.map(Json::Bool).unwrap_or(Json::Null);
                read(Json::obj(vec![
                    ("night_light", opt(status.night_light)),
                    ("dnd", opt(status.dnd)),
                    (
                        "next_change_in_min",
                        status
                            .next_change_in_min
                            .map(|v| Json::Num(v as f64))
                            .unwrap_or(Json::Null),
                    ),
                ]))
            }
            "accessibility_tree" => {
                let nodes = self.api.accessibility_tree().map_err(err)?;
                read(Json::obj(vec![(
                    "nodes",
                    Json::Arr(
                        nodes
                            .iter()
                            .map(|n| {
                                Json::obj(vec![
                                    ("id", Json::s(&n.id)),
                                    ("role", Json::s(format!("{:?}", n.role))),
                                    ("label", Json::s(&n.label)),
                                    ("value", Json::s(&n.value)),
                                    ("detail", Json::s(&n.detail)),
                                    ("enabled", Json::Bool(n.enabled)),
                                    ("focusable", Json::Bool(n.focusable)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "undo" => {
                let message = self.api.undo(now).map_err(err)?;
                mutated(Json::obj(vec![("message", Json::s(message))]), "no redo")
            }
            other => Err(unknown("quicksettings", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        // Restore the exact captured previous value, never the
        // facade's undo-last (which could revert a later change).
        let message = match opt_str(&token.payload, "op")? {
            Some("set_toggle") => self.api.set_toggle(
                now,
                opt_str(&token.payload, "id")?.unwrap_or(""),
                opt_bool_opt(&token.payload, "on")?.unwrap_or(false),
                true,
            ),
            Some("set_slider") => self.api.set_slider(
                now,
                opt_str(&token.payload, "id")?.unwrap_or(""),
                opt_f64(&token.payload, "value")?.unwrap_or(0.0) as i32,
                true,
            ),
            Some("set_muted") => self.api.set_muted(
                now,
                opt_bool_opt(&token.payload, "muted")?.unwrap_or(false),
                true,
            ),
            Some("set_tray_pinned") => self.api.set_tray_pinned(
                now,
                opt_str(&token.payload, "service")?.unwrap_or(""),
                opt_str(&token.payload, "path")?.unwrap_or(""),
                opt_bool_opt(&token.payload, "pinned")?.unwrap_or(false),
            ),
            Some("set_power_profile") => {
                self.api
                    .set_power_profile(now, opt_str(&token.payload, "id")?.unwrap_or(""), true)
            }
            _ => {
                return Err(BusError::Failed {
                    reason: "unknown quicksettings undo token".into(),
                })
            }
        }
        .map_err(err)?;
        Ok(Json::obj(vec![("message", Json::s(message))]))
    }
}

// ------------------------------------------------------------- launcher

pub struct LauncherApp {
    api: crabby_launcher::agent::AgentApi,
}

impl LauncherApp {
    pub fn new(api: crabby_launcher::agent::AgentApi) -> LauncherApp {
        LauncherApp { api }
    }
    /// Suite catalog registry. Launch returns a plan only and
    /// spawns nothing; discovered (non-suite) apps cannot launch.
    pub fn suite() -> LauncherApp {
        LauncherApp::new(crabby_launcher::agent::AgentApi::new(
            crabby_launcher::registry::Registry::with_suite(),
            crabby_launcher::agent::AgentPermissions {
                can_read: true,
                can_launch: true,
                can_launch_discovered: false,
                can_pin: true,
                require_confirmation: true,
            },
        ))
    }
}

fn launcher_entry_json(e: &crabby_launcher::registry::AppEntry) -> Json {
    // No argv: it can carry private paths/arguments.
    Json::obj(vec![
        ("id", Json::s(&e.id)),
        ("name", Json::s(&e.name)),
        ("description", Json::s(&e.description)),
        ("category", Json::s(e.category.label())),
    ])
}

impl SemanticApp for LauncherApp {
    fn app_id(&self) -> &'static str {
        "launcher"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        self.api
            .actions()
            .iter()
            .map(|a| {
                let (mutates, input) = match a.name {
                    "list_apps" => (false, schema(&[("category", "string", false)])),
                    "search" => (
                        false,
                        schema(&[("query", "string", true), ("category", "string", false)]),
                    ),
                    "pinned_recent_frequent" => (false, schema(&[("limit", "integer", false)])),
                    "launch" => (true, schema(&[("app_id", "string", true)])),
                    "set_pinned" => (
                        true,
                        schema(&[("app_id", "string", true), ("pinned", "boolean", true)]),
                    ),
                    _ => (true, schema(&[])),
                };
                facade_desc(
                    "launcher",
                    a.name,
                    a.description,
                    a.allowed,
                    &a.reason,
                    a.requires_confirmation,
                    mutates,
                    input,
                )
            })
            .collect()
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        let category = match opt_str(args, "category")? {
            Some(name) => Some(
                crabby_launcher::registry::Category::from_label(name).ok_or_else(|| {
                    BusError::InvalidInput {
                        reason: format!("unknown category {name:?}"),
                    }
                })?,
            ),
            None => None,
        };
        match action {
            "list_apps" => {
                let apps: Vec<Json> = self
                    .api
                    .list_apps(category)
                    .map_err(err)?
                    .iter()
                    .map(|e| launcher_entry_json(e))
                    .collect();
                read(Json::obj(vec![("apps", Json::Arr(apps))]))
            }
            "search" => {
                let apps: Vec<Json> = self
                    .api
                    .search(arg_str(args, "query")?, category)
                    .map_err(err)?
                    .iter()
                    .map(|e| launcher_entry_json(e))
                    .collect();
                read(Json::obj(vec![("apps", Json::Arr(apps))]))
            }
            "pinned_recent_frequent" => {
                let limit = opt_u64(args, "limit")?.unwrap_or(10) as usize;
                let section = |items: Vec<&crabby_launcher::registry::AppEntry>| {
                    Json::Arr(items.iter().map(|e| launcher_entry_json(e)).collect())
                };
                read(Json::obj(vec![
                    ("pinned", section(self.api.pinned().map_err(err)?)),
                    ("recent", section(self.api.recent(limit).map_err(err)?)),
                    ("frequent", section(self.api.frequent(limit).map_err(err)?)),
                ]))
            }
            "launch" => {
                let plan = self
                    .api
                    .launch(arg_str(args, "app_id")?, &[], confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![
                        ("app_id", Json::s(&plan.app_id)),
                        ("app_name", Json::s(&plan.app_name)),
                        ("launch_planned", Json::Bool(true)),
                        ("needs_terminal", Json::Bool(plan.needs_terminal)),
                    ]),
                    "plan only; the host spawns, the adapter spawns nothing",
                )
            }
            "set_pinned" => {
                let app_id = arg_str(args, "app_id")?.to_string();
                let previous = self.api.registry.is_pinned(&app_id);
                self.api
                    .set_pinned(&app_id, arg_bool(args, "pinned")?, confirmed, now)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("updated", Json::Bool(true))]),
                    format!("Restore pinned={previous} for {app_id}"),
                    Json::obj(vec![
                        ("op", Json::s("set_pinned")),
                        ("app_id", Json::s(app_id)),
                        ("pinned", Json::Bool(previous)),
                    ]),
                )
            }
            other => Err(unknown("launcher", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("set_pinned") => {
                let app_id = opt_str(&token.payload, "app_id")?.unwrap_or("");
                let pinned = opt_bool_opt(&token.payload, "pinned")?.unwrap_or(false);
                self.api
                    .set_pinned(app_id, pinned, true, now)
                    .map_err(err)?;
                Ok(Json::obj(vec![("pinned", Json::Bool(pinned))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown launcher undo token".into(),
            }),
        }
    }
}

// -------------------------------------------------------------- widgets

pub struct WidgetsApp {
    api: crabby_widgets::agent::AgentApi,
    undo_widgets: Vec<(u64, usize, crabby_widgets::model::WidgetInstance)>,
    next_undo_key: u64,
}

impl WidgetsApp {
    pub fn new(api: crabby_widgets::agent::AgentApi) -> WidgetsApp {
        WidgetsApp {
            api,
            undo_widgets: Vec::new(),
            next_undo_key: 1,
        }
    }

    fn stash_widget(&mut self, index: usize, widget: crabby_widgets::model::WidgetInstance) -> u64 {
        let key = self.next_undo_key;
        self.next_undo_key += 1;
        self.undo_widgets.push((key, index, widget));
        if self.undo_widgets.len() > 64 {
            self.undo_widgets.remove(0);
        }
        key
    }
    pub fn empty() -> WidgetsApp {
        WidgetsApp::new(crabby_widgets::agent::AgentApi::new(
            crabby_widgets::model::Board::new(),
            crabby_widgets::agent::AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        ))
    }
}

fn layout_report_json(report: &crabby_widgets::shell::LayoutReport) -> Json {
    Json::obj(vec![
        ("columns", Json::Num(report.columns as f64)),
        ("rows", Json::Num(report.rows as f64)),
        ("widget_count", Json::Num(report.widget_count as f64)),
        ("occupied_cells", Json::Num(report.occupied_cells as f64)),
        ("total_cells", Json::Num(report.total_cells as f64)),
        (
            "holes",
            Json::Arr(
                report
                    .holes
                    .iter()
                    .map(|(col, row)| {
                        Json::obj(vec![
                            ("col", Json::Num(*col as f64)),
                            ("row", Json::Num(*row as f64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("overflow_rows", Json::Num(report.overflow_rows as f64)),
    ])
}

fn widget_json(w: &crabby_widgets::model::WidgetInstance) -> Json {
    Json::obj(vec![
        ("id", Json::Num(w.id as f64)),
        ("kind", Json::s(w.kind.id())),
        ("size", Json::s(w.size.id())),
        ("title", Json::s(w.display_title())),
        ("data_source", Json::s(w.kind.data_source())),
    ])
}

impl SemanticApp for WidgetsApp {
    fn app_id(&self) -> &'static str {
        "widgets"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        self.api
            .actions()
            .iter()
            .map(|a| {
                let (mutates, input) = match a.name {
                    "list_widgets" | "list_catalog" => (false, schema(&[])),
                    "get_widget" | "remove_widget" => (
                        a.name == "remove_widget",
                        schema(&[("id", "integer", true)]),
                    ),
                    "add_widget" => (true, schema(&[("kind", "string", true)])),
                    "move_widget" => (
                        true,
                        schema(&[("id", "integer", true), ("index", "integer", true)]),
                    ),
                    "resize_widget" => (
                        true,
                        schema(&[("id", "integer", true), ("size", "string", true)]),
                    ),
                    "configure_widget" => (
                        true,
                        schema(&[
                            ("id", "integer", true),
                            ("title", "string", false),
                            ("location", "string", false),
                            ("note", "string", false),
                            ("hour12", "boolean", false),
                            ("show_seconds", "boolean", false),
                            ("units_celsius", "boolean", false),
                        ]),
                    ),
                    // Remy #446 widgets depth: summary/layout/
                    // accessibility are reads; duplicate/todo
                    // edits are control + confirmation.
                    "board_summary" | "get_layout" | "get_accessibility" => (false, schema(&[])),
                    "duplicate_widget" | "clear_done_todos" => {
                        (true, schema(&[("id", "integer", true)]))
                    }
                    "add_todo" => (
                        true,
                        schema(&[("id", "integer", true), ("text", "string", true)]),
                    ),
                    "toggle_todo" => (
                        true,
                        schema(&[("id", "integer", true), ("index", "integer", true)]),
                    ),
                    _ => (true, schema(&[])),
                };
                facade_desc(
                    "widgets",
                    a.name,
                    a.description,
                    a.allowed,
                    &a.reason,
                    a.requires_confirmation,
                    mutates,
                    input,
                )
            })
            .collect()
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list_widgets" => {
                let items: Vec<Json> = self
                    .api
                    .list_widgets(now)
                    .map_err(err)?
                    .iter()
                    .map(widget_json)
                    .collect();
                read(Json::obj(vec![("widgets", Json::Arr(items))]))
            }
            "get_widget" => {
                let w = self
                    .api
                    .get_widget(arg_u64(args, "id")?, now)
                    .map_err(err)?;
                read(widget_json(&w))
            }
            "list_catalog" => {
                let items = self.api.list_catalog(now).map_err(err)?;
                read(Json::obj(vec![(
                    "catalog",
                    Json::Arr(
                        items
                            .iter()
                            .map(|(kind, title, source)| {
                                Json::obj(vec![
                                    ("kind", Json::s(kind.id())),
                                    ("title", Json::s(*title)),
                                    ("data_source", Json::s(*source)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "add_widget" => {
                let kind = crabby_widgets::model::WidgetKind::from_id(arg_str(args, "kind")?)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: "unknown widget kind".into(),
                    })?;
                let id = self.api.add_widget(kind, confirmed, now).map_err(err)?;
                undoable(
                    Json::obj(vec![("id", Json::Num(id as f64))]),
                    format!("Remove widget {id}"),
                    Json::obj(vec![
                        ("op", Json::s("remove_widget")),
                        ("id", Json::Num(id as f64)),
                    ]),
                )
            }
            "remove_widget" => {
                let id = arg_u64(args, "id")?;
                let snapshot = self
                    .api
                    .board
                    .widgets
                    .iter()
                    .position(|w| w.id == id)
                    .map(|i| (i, self.api.board.widgets[i].clone()));
                self.api.remove_widget(id, confirmed, now).map_err(err)?;
                match snapshot {
                    Some((index, widget)) => {
                        let key = self.stash_widget(index, widget);
                        undoable(
                            Json::obj(vec![("removed", Json::Bool(true))]),
                            format!("Restore widget {id}"),
                            Json::obj(vec![
                                ("op", Json::s("restore_widget")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    None => mutated(
                        Json::obj(vec![("removed", Json::Bool(true))]),
                        "widget was not found to snapshot",
                    ),
                }
            }
            "move_widget" => {
                let id = arg_u64(args, "id")?;
                let previous = self
                    .api
                    .board
                    .widgets
                    .iter()
                    .position(|w| w.id == id)
                    .unwrap_or(0);
                let index = self
                    .api
                    .move_widget(
                        id,
                        opt_u64(args, "index")?.unwrap_or(0) as usize,
                        confirmed,
                        now,
                    )
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("index", Json::Num(index as f64))]),
                    format!("Move widget {id} back to index {previous}"),
                    Json::obj(vec![
                        ("op", Json::s("move_widget")),
                        ("id", Json::Num(id as f64)),
                        ("index", Json::Num(previous as f64)),
                    ]),
                )
            }
            "resize_widget" => {
                let size = crabby_widgets::model::WidgetSize::from_id(arg_str(args, "size")?)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: "unknown widget size (small|medium|large|wide)".into(),
                    })?;
                let id = arg_u64(args, "id")?;
                let previous = self
                    .api
                    .board
                    .widgets
                    .iter()
                    .find(|w| w.id == id)
                    .map(|w| w.size.id().to_string());
                self.api
                    .resize_widget(id, size, confirmed, now)
                    .map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("resized", Json::Bool(true))]),
                        format!("Resize widget {id} back to {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("resize_widget")),
                            ("id", Json::Num(id as f64)),
                            ("size", Json::s(previous)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("resized", Json::Bool(true))]),
                        "widget was not found to snapshot",
                    ),
                }
            }
            "configure_widget" => {
                let patch = crabby_widgets::agent::ConfigPatch {
                    title: opt_str(args, "title")?.map(str::to_string),
                    hour12: opt_bool_opt(args, "hour12")?,
                    show_seconds: opt_bool_opt(args, "show_seconds")?,
                    location: opt_str(args, "location")?.map(str::to_string),
                    units_celsius: opt_bool_opt(args, "units_celsius")?,
                    note: opt_str(args, "note")?.map(str::to_string),
                    todos: None,
                };
                let id = arg_u64(args, "id")?;
                let snapshot = self
                    .api
                    .board
                    .widgets
                    .iter()
                    .position(|w| w.id == id)
                    .map(|i| (i, self.api.board.widgets[i].clone()));
                self.api
                    .configure_widget(id, patch, confirmed, now)
                    .map_err(err)?;
                match snapshot {
                    Some((index, widget)) => {
                        let key = self.stash_widget(index, widget);
                        undoable(
                            Json::obj(vec![("configured", Json::Bool(true))]),
                            format!("Restore widget {id} configuration"),
                            Json::obj(vec![
                                ("op", Json::s("restore_widget_config")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    None => mutated(
                        Json::obj(vec![("configured", Json::Bool(true))]),
                        "widget was not found to snapshot",
                    ),
                }
            }
            "board_summary" => {
                let (health, layout) = self.api.board_summary(now).map_err(err)?;
                read(Json::obj(vec![
                    ("widget_count", Json::Num(health.widget_count as f64)),
                    ("capacity", Json::Num(health.capacity as f64)),
                    ("is_full", Json::Bool(health.is_full)),
                    (
                        "providerless_ids",
                        Json::Arr(
                            health
                                .providerless_ids
                                .iter()
                                .map(|id| Json::Num(*id as f64))
                                .collect(),
                        ),
                    ),
                    (
                        "empty_notes_ids",
                        Json::Arr(
                            health
                                .empty_notes_ids
                                .iter()
                                .map(|id| Json::Num(*id as f64))
                                .collect(),
                        ),
                    ),
                    ("duplicate_titles", strings(&health.duplicate_titles)),
                    (
                        "kinds_present",
                        Json::Arr(
                            health
                                .kinds_present
                                .iter()
                                .map(|k| Json::s(k.id()))
                                .collect(),
                        ),
                    ),
                    (
                        "kinds_missing",
                        Json::Arr(
                            health
                                .kinds_missing
                                .iter()
                                .map(|k| Json::s(k.id()))
                                .collect(),
                        ),
                    ),
                    ("todo_done", Json::Num(health.todo_progress.0 as f64)),
                    ("todo_total", Json::Num(health.todo_progress.1 as f64)),
                    ("layout", layout_report_json(&layout)),
                ]))
            }
            "get_layout" => {
                let (placements, focus_order) = self.api.get_layout(now).map_err(err)?;
                read(Json::obj(vec![
                    (
                        "placements",
                        Json::Arr(
                            placements
                                .iter()
                                .map(|pl| {
                                    Json::obj(vec![
                                        ("id", Json::Num(pl.id as f64)),
                                        ("col", Json::Num(pl.col as f64)),
                                        ("row", Json::Num(pl.row as f64)),
                                        ("col_span", Json::Num(pl.col_span as f64)),
                                        ("row_span", Json::Num(pl.row_span as f64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "focus_order",
                        Json::Arr(focus_order.iter().map(|id| Json::Num(*id as f64)).collect()),
                    ),
                ]))
            }
            "get_accessibility" => {
                let nodes = self.api.get_accessibility(now).map_err(err)?;
                read(Json::obj(vec![(
                    "nodes",
                    Json::Arr(
                        nodes
                            .iter()
                            .map(|n| {
                                Json::obj(vec![
                                    ("id", Json::Num(n.id as f64)),
                                    ("role", Json::s(n.role)),
                                    ("label", Json::s(&n.label)),
                                    ("description", Json::s(&n.description)),
                                    ("position", Json::Num(n.position as f64)),
                                    ("set_size", Json::Num(n.set_size as f64)),
                                    ("grid_col", Json::Num(n.grid_col as f64)),
                                    ("grid_row", Json::Num(n.grid_row as f64)),
                                    ("col_span", Json::Num(n.col_span as f64)),
                                    ("row_span", Json::Num(n.row_span as f64)),
                                    ("size_label", Json::s(n.size_label)),
                                    ("data_source", Json::s(n.data_source)),
                                    ("refresh_label", Json::s(&n.refresh_label)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "duplicate_widget" => {
                let id = arg_u64(args, "id")?;
                let new_id = self.api.duplicate_widget(id, confirmed, now).map_err(err)?;
                undoable(
                    Json::obj(vec![("id", Json::Num(new_id as f64))]),
                    format!("Remove duplicated widget {new_id}"),
                    Json::obj(vec![
                        ("op", Json::s("remove_widget")),
                        ("id", Json::Num(new_id as f64)),
                    ]),
                )
            }
            "add_todo" => {
                let id = arg_u64(args, "id")?;
                let snapshot = self
                    .api
                    .board
                    .widgets
                    .iter()
                    .position(|w| w.id == id)
                    .map(|i| (i, self.api.board.widgets[i].clone()));
                let index = self
                    .api
                    .add_todo(id, arg_str(args, "text")?, confirmed, now)
                    .map_err(err)?;
                match snapshot {
                    Some((pos, widget)) => {
                        let key = self.stash_widget(pos, widget);
                        undoable(
                            Json::obj(vec![("index", Json::Num(index as f64))]),
                            format!("Remove the added to-do from widget {id}"),
                            Json::obj(vec![
                                ("op", Json::s("restore_widget_config")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    None => mutated(
                        Json::obj(vec![("index", Json::Num(index as f64))]),
                        "widget was not found to snapshot",
                    ),
                }
            }
            "toggle_todo" => {
                let id = arg_u64(args, "id")?;
                let index = opt_u64(args, "index")?.unwrap_or(0) as usize;
                let done = self
                    .api
                    .toggle_todo(id, index, confirmed, now)
                    .map_err(err)?;
                undoable(
                    Json::obj(vec![("done", Json::Bool(done))]),
                    format!("Toggle to-do {index} on widget {id} back"),
                    Json::obj(vec![
                        ("op", Json::s("toggle_todo")),
                        ("id", Json::Num(id as f64)),
                        ("index", Json::Num(index as f64)),
                    ]),
                )
            }
            "clear_done_todos" => {
                let id = arg_u64(args, "id")?;
                let snapshot = self
                    .api
                    .board
                    .widgets
                    .iter()
                    .position(|w| w.id == id)
                    .map(|i| (i, self.api.board.widgets[i].clone()));
                let removed = self.api.clear_done_todos(id, confirmed, now).map_err(err)?;
                match snapshot {
                    Some((pos, widget)) if removed > 0 => {
                        let key = self.stash_widget(pos, widget);
                        undoable(
                            Json::obj(vec![("removed", Json::Num(removed as f64))]),
                            format!("Restore cleared to-dos on widget {id}"),
                            Json::obj(vec![
                                ("op", Json::s("restore_widget_config")),
                                ("key", Json::Num(key as f64)),
                            ]),
                        )
                    }
                    _ => mutated(
                        Json::obj(vec![("removed", Json::Num(removed as f64))]),
                        "nothing cleared",
                    ),
                }
            }
            other => Err(unknown("widgets", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("remove_widget") => {
                let id = arg_u64(&token.payload, "id")?;
                self.api.remove_widget(id, true, now).map_err(err)?;
                Ok(Json::obj(vec![("removed", Json::Num(id as f64))]))
            }
            Some("move_widget") => {
                let id = arg_u64(&token.payload, "id")?;
                let index = arg_u64(&token.payload, "index")? as usize;
                self.api.move_widget(id, index, true, now).map_err(err)?;
                Ok(Json::obj(vec![("index", Json::Num(index as f64))]))
            }
            Some("resize_widget") => {
                let id = arg_u64(&token.payload, "id")?;
                let size = opt_str(&token.payload, "size")?
                    .and_then(crabby_widgets::model::WidgetSize::from_id)
                    .ok_or_else(|| BusError::Failed {
                        reason: "unknown widget size in undo token".into(),
                    })?;
                self.api.resize_widget(id, size, true, now).map_err(err)?;
                Ok(Json::obj(vec![("resized", Json::Bool(true))]))
            }
            Some("restore_widget") | Some("restore_widget_config") => {
                let restore_config_only =
                    opt_str(&token.payload, "op")? == Some("restore_widget_config");
                let key = arg_u64(&token.payload, "key")?;
                let pos = self
                    .undo_widgets
                    .iter()
                    .position(|(k, _, _)| *k == key)
                    .ok_or_else(|| BusError::Failed {
                        reason: "widget snapshot expired (too many later mutations)".into(),
                    })?;
                let (_, index, widget) = self.undo_widgets.remove(pos);
                if restore_config_only {
                    let live = self
                        .api
                        .board
                        .widgets
                        .iter_mut()
                        .find(|w| w.id == widget.id)
                        .ok_or_else(|| BusError::Failed {
                            reason: format!("widget {} no longer exists", widget.id),
                        })?;
                    live.config = widget.config;
                } else {
                    if self.api.board.widgets.iter().any(|w| w.id == widget.id) {
                        return Err(BusError::Failed {
                            reason: format!("widget {} already exists", widget.id),
                        });
                    }
                    let at = index.min(self.api.board.widgets.len());
                    self.api.board.next_id = self.api.board.next_id.max(widget.id + 1);
                    self.api.board.widgets.insert(at, widget);
                }
                Ok(Json::obj(vec![("restored", Json::Bool(true))]))
            }
            Some("toggle_todo") => {
                let id = arg_u64(&token.payload, "id")?;
                let index = opt_u64(&token.payload, "index")?.unwrap_or(0) as usize;
                let done = self.api.toggle_todo(id, index, true, now).map_err(err)?;
                Ok(Json::obj(vec![("done", Json::Bool(done))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown widgets undo token".into(),
            }),
        }
    }
}

// ------------------------------------------------------------------- wm

pub struct WmApp {
    api: crabby_wm::agent::AgentApi,
    /// Shared persisted shell session (same window-session file
    /// `shell.window_*` and the GUI use). `None` only for the
    /// hermetic empty adapter; live registration always
    /// attaches it, reloading before each call and committing
    /// after each mutation so wm.* and shell.window_* observe
    /// one model, never two diverging copies.
    surface: Option<crabby_shell::shell_surfaces::WindowSurface>,
}

impl WmApp {
    pub fn new(api: crabby_wm::agent::AgentApi) -> WmApp {
        WmApp { api, surface: None }
    }
    fn permissions() -> crabby_wm::agent::AgentPermissions {
        crabby_wm::agent::AgentPermissions {
            can_read: true,
            can_control: true,
            // Close stays off: no compositor channel, so a
            // model-only close must not masquerade as closing
            // the real window (shell.window_apply reports it
            // Partial instead).
            can_close: false,
        }
    }
    /// Adapter over a shared WindowSurface (live host / tests).
    pub fn from_surface(surface: crabby_shell::shell_surfaces::WindowSurface) -> WmApp {
        let wm = surface.manager().wm().clone();
        WmApp {
            api: crabby_wm::agent::AgentApi::new(wm, Self::permissions()),
            surface: Some(surface),
        }
    }
    /// Live host wiring: the persisted shell window session
    /// under the shell data dir.
    pub fn live() -> WmApp {
        WmApp::from_surface(crabby_shell::shell_surfaces::WindowSurface::load(
            &crabby_shell::data_dir(),
        ))
    }
    /// Model WM (one workspace/monitor, no windows), hermetic
    /// for tests/catalog counting only.
    pub fn empty() -> WmApp {
        WmApp::new(crabby_wm::agent::AgentApi::new(
            crabby_wm::model::Wm::new(),
            Self::permissions(),
        ))
    }
    fn sync_in(&mut self) {
        if let Some(surface) = &mut self.surface {
            surface.reload();
            self.api.wm = surface.manager().wm().clone();
        }
    }
    fn sync_out(&mut self) -> Result<(), BusError> {
        if let Some(surface) = &mut self.surface {
            let out = surface.commit_wm(self.api.wm.clone());
            if out.status == crabby_shell::shell_surfaces::SurfaceStatus::Refused {
                return Err(BusError::Failed {
                    reason: out.message,
                });
            }
        }
        Ok(())
    }
}

impl SemanticApp for WmApp {
    fn app_id(&self) -> &'static str {
        "wm"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        self.api
            .actions()
            .iter()
            .map(|a| {
                let (mutates, input) = match a.name {
                    "list_windows" | "list_workspaces" | "list_monitors" => (false, schema(&[])),
                    "focus" | "close" => (true, schema(&[("id", "integer", true)])),
                    "switch_workspace" => (
                        true,
                        schema(&[("monitor", "integer", true), ("workspace", "integer", true)]),
                    ),
                    "move_to_workspace" => (
                        true,
                        schema(&[("id", "integer", true), ("workspace", "integer", true)]),
                    ),
                    "move_to_monitor" => (
                        true,
                        schema(&[("id", "integer", true), ("monitor", "integer", true)]),
                    ),
                    "tile" => (
                        true,
                        schema(&[("workspace", "integer", true), ("layout", "string", true)]),
                    ),
                    "snap" => (
                        true,
                        schema(&[("id", "integer", true), ("zone", "string", true)]),
                    ),
                    "set_state" => (
                        true,
                        schema(&[("id", "integer", true), ("state", "string", true)]),
                    ),
                    _ => (true, schema(&[])),
                };
                // Control verbs mutate; require host confirmation
                // at the bus even where the facade does not.
                facade_desc(
                    "wm",
                    a.name,
                    a.description,
                    a.allowed,
                    &a.reason,
                    a.requires_confirmation || mutates,
                    mutates,
                    input,
                )
            })
            .collect()
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        self.sync_in();
        let outcome = self.call_inner(action, args, confirmed, now)?;
        if !matches!(action, "list_windows" | "list_workspaces" | "list_monitors") {
            self.sync_out()?;
        }
        Ok(outcome)
    }
    fn undo(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        self.sync_in();
        let out = self.undo_inner(token, now)?;
        self.sync_out()?;
        Ok(out)
    }
}

impl WmApp {
    fn call_inner(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list_windows" => {
                let items = self.api.list_windows().map_err(err)?;
                read(Json::obj(vec![(
                    "windows",
                    Json::Arr(
                        items
                            .iter()
                            .map(|w| {
                                Json::obj(vec![
                                    ("id", Json::Num(w.id as f64)),
                                    ("title", Json::s(&w.title)),
                                    ("app", Json::s(&w.app)),
                                    ("workspace", Json::Num(w.workspace as f64)),
                                    ("monitor", Json::Num(w.monitor as f64)),
                                    ("state", Json::s(&w.state)),
                                    ("focused", Json::Bool(w.focused)),
                                    ("visible", Json::Bool(w.visible)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "list_workspaces" => {
                let items = self.api.list_workspaces().map_err(err)?;
                read(Json::obj(vec![(
                    "workspaces",
                    Json::Arr(
                        items
                            .iter()
                            .map(|w| {
                                Json::obj(vec![
                                    ("id", Json::Num(w.id as f64)),
                                    ("name", Json::s(&w.name)),
                                    ("layout", Json::s(&w.layout)),
                                    ("window_count", Json::Num(w.window_count as f64)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "list_monitors" => {
                let items = self.api.list_monitors().map_err(err)?;
                read(Json::obj(vec![(
                    "monitors",
                    Json::Arr(
                        items
                            .iter()
                            .map(|m| {
                                Json::obj(vec![
                                    ("id", Json::Num(m.id as f64)),
                                    ("name", Json::s(&m.name)),
                                    ("primary", Json::Bool(m.primary)),
                                    ("workspace", Json::Num(m.workspace as f64)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "focus" => {
                let previous = self.api.wm.focused;
                self.api.focus(arg_u64(args, "id")?, now).map_err(err)?;
                undoable(
                    Json::obj(vec![("focused", Json::Bool(true))]),
                    "Restore previous focus".into(),
                    Json::obj(vec![
                        ("op", Json::s("focus")),
                        (
                            "id",
                            previous.map(|i| Json::Num(i as f64)).unwrap_or(Json::Null),
                        ),
                    ]),
                )
            }
            "switch_workspace" => {
                let monitor = arg_u64(args, "monitor")?;
                let previous = self
                    .api
                    .wm
                    .monitors
                    .iter()
                    .find(|m| m.id == monitor)
                    .map(|m| m.workspace);
                self.api
                    .switch_workspace(monitor, arg_u64(args, "workspace")?, now)
                    .map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("switched", Json::Bool(true))]),
                        format!("Switch monitor {monitor} back to workspace {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("switch_workspace")),
                            ("monitor", Json::Num(monitor as f64)),
                            ("workspace", Json::Num(previous as f64)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("switched", Json::Bool(true))]),
                        "monitor was not found to snapshot",
                    ),
                }
            }
            "move_to_workspace" => {
                let id = arg_u64(args, "id")?;
                let previous = self
                    .api
                    .wm
                    .windows
                    .iter()
                    .find(|w| w.id == id)
                    .map(|w| w.workspace);
                self.api
                    .move_to_workspace(id, arg_u64(args, "workspace")?, now)
                    .map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("moved", Json::Bool(true))]),
                        format!("Move window {id} back to workspace {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("move_to_workspace")),
                            ("id", Json::Num(id as f64)),
                            ("workspace", Json::Num(previous as f64)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("moved", Json::Bool(true))]),
                        "window was not found to snapshot",
                    ),
                }
            }
            "move_to_monitor" => {
                let id = arg_u64(args, "id")?;
                let previous = self
                    .api
                    .wm
                    .windows
                    .iter()
                    .find(|w| w.id == id)
                    .map(|w| w.monitor);
                self.api
                    .move_to_monitor(id, arg_u64(args, "monitor")?, now)
                    .map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("moved", Json::Bool(true))]),
                        format!("Move window {id} back to monitor {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("move_to_monitor")),
                            ("id", Json::Num(id as f64)),
                            ("monitor", Json::Num(previous as f64)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("moved", Json::Bool(true))]),
                        "window was not found to snapshot",
                    ),
                }
            }
            "tile" => {
                let layout = crabby_wm::model::LayoutKind::from_label(arg_str(args, "layout")?)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: "unknown layout (BSP|grid|master-stack|floating)".into(),
                    })?;
                let workspace = arg_u64(args, "workspace")?;
                let previous = self
                    .api
                    .wm
                    .workspaces
                    .iter()
                    .find(|w| w.id == workspace)
                    .map(|w| w.layout.label().to_string());
                self.api.tile(workspace, layout, now).map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("tiled", Json::Bool(true))]),
                        format!("Restore workspace {workspace} layout {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("tile")),
                            ("workspace", Json::Num(workspace as f64)),
                            ("layout", Json::s(previous)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("tiled", Json::Bool(true))]),
                        "workspace was not found to snapshot",
                    ),
                }
            }
            "snap" => {
                let zone_name = arg_str(args, "zone")?;
                let zone = crabby_wm::model::SnapZone::ALL
                    .into_iter()
                    .find(|z| {
                        z.label().eq_ignore_ascii_case(zone_name)
                            || format!("{z:?}").eq_ignore_ascii_case(zone_name)
                    })
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: format!("unknown snap zone {zone_name:?}"),
                    })?;
                let id = arg_u64(args, "id")?;
                let previous = self
                    .api
                    .wm
                    .windows
                    .iter()
                    .find(|w| w.id == id)
                    .map(|w| (w.rect, w.restore_rect, w.state, w.prev_state));
                self.api.snap(id, zone, now).map_err(err)?;
                match previous {
                    Some((rect, restore_rect, state, prev_state)) => undoable(
                        Json::obj(vec![("snapped", Json::Bool(true))]),
                        format!("Restore window {id} placement before snap"),
                        Json::obj(vec![
                            ("op", Json::s("restore_placement")),
                            ("id", Json::Num(id as f64)),
                            ("x", Json::Num(rect.x as f64)),
                            ("y", Json::Num(rect.y as f64)),
                            ("w", Json::Num(rect.w as f64)),
                            ("h", Json::Num(rect.h as f64)),
                            ("rx", Json::Num(restore_rect.x as f64)),
                            ("ry", Json::Num(restore_rect.y as f64)),
                            ("rw", Json::Num(restore_rect.w as f64)),
                            ("rh", Json::Num(restore_rect.h as f64)),
                            ("state", Json::s(state.label())),
                            ("prev_state", Json::s(prev_state.label())),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("snapped", Json::Bool(true))]),
                        "window was not found to snapshot",
                    ),
                }
            }
            "set_state" => {
                let state = match arg_str(args, "state")?.to_ascii_lowercase().as_str() {
                    "normal" | "restore" => crabby_wm::model::WindowState::Normal,
                    "minimized" | "minimize" => crabby_wm::model::WindowState::Minimized,
                    "maximized" | "maximize" => crabby_wm::model::WindowState::Maximized,
                    "fullscreen" => crabby_wm::model::WindowState::Fullscreen,
                    other => {
                        return Err(BusError::InvalidInput {
                            reason: format!("unknown window state {other:?}"),
                        })
                    }
                };
                let id = arg_u64(args, "id")?;
                let previous = self
                    .api
                    .wm
                    .windows
                    .iter()
                    .find(|w| w.id == id)
                    .map(|w| w.state.label().to_string());
                self.api.set_state(id, state, now).map_err(err)?;
                match previous {
                    Some(previous) => undoable(
                        Json::obj(vec![("state", Json::s(state.label()))]),
                        format!("Restore window {id} state {previous}"),
                        Json::obj(vec![
                            ("op", Json::s("set_state")),
                            ("id", Json::Num(id as f64)),
                            ("state", Json::s(previous)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("state", Json::s(state.label()))]),
                        "window was not found to snapshot",
                    ),
                }
            }
            "close" => {
                self.api
                    .close(arg_u64(args, "id")?, confirmed, now)
                    .map_err(err)?;
                mutated(
                    Json::obj(vec![("closed", Json::Bool(true))]),
                    "no undo; no kill verb exists",
                )
            }
            other => Err(unknown("wm", other)),
        }
    }
    fn undo_inner(&mut self, token: &UndoToken, now: i64) -> Result<Json, BusError> {
        let num = |key: &str| arg_u64(&token.payload, key);
        match opt_str(&token.payload, "op")? {
            Some("focus") => {
                match opt_u64(&token.payload, "id")? {
                    Some(id) => {
                        self.api.focus(id, now).map_err(err)?;
                    }
                    None => {
                        self.api.wm.focused = None;
                    }
                }
                Ok(Json::obj(vec![("focused", Json::Bool(true))]))
            }
            Some("switch_workspace") => {
                self.api
                    .switch_workspace(num("monitor")?, num("workspace")?, now)
                    .map_err(err)?;
                Ok(Json::obj(vec![("switched", Json::Bool(true))]))
            }
            Some("move_to_workspace") => {
                self.api
                    .move_to_workspace(num("id")?, num("workspace")?, now)
                    .map_err(err)?;
                Ok(Json::obj(vec![("moved", Json::Bool(true))]))
            }
            Some("move_to_monitor") => {
                self.api
                    .move_to_monitor(num("id")?, num("monitor")?, now)
                    .map_err(err)?;
                Ok(Json::obj(vec![("moved", Json::Bool(true))]))
            }
            Some("tile") => {
                let layout = opt_str(&token.payload, "layout")?
                    .and_then(crabby_wm::model::LayoutKind::from_label)
                    .ok_or_else(|| BusError::Failed {
                        reason: "unknown layout in undo token".into(),
                    })?;
                self.api.tile(num("workspace")?, layout, now).map_err(err)?;
                Ok(Json::obj(vec![("tiled", Json::Bool(true))]))
            }
            Some("set_state") => {
                let state = match opt_str(&token.payload, "state")?
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "minimized" => crabby_wm::model::WindowState::Minimized,
                    "maximized" => crabby_wm::model::WindowState::Maximized,
                    "fullscreen" => crabby_wm::model::WindowState::Fullscreen,
                    _ => crabby_wm::model::WindowState::Normal,
                };
                self.api.set_state(num("id")?, state, now).map_err(err)?;
                Ok(Json::obj(vec![("state", Json::s(state.label()))]))
            }
            Some("restore_placement") => {
                let id = num("id")?;
                let i32_arg =
                    |key: &str| token.payload.get(key).and_then(Json::as_f64).unwrap_or(0.0) as i32;
                let parse_state = |key: &str| match token
                    .payload
                    .get(key)
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "minimized" => crabby_wm::model::WindowState::Minimized,
                    "maximized" => crabby_wm::model::WindowState::Maximized,
                    "fullscreen" => crabby_wm::model::WindowState::Fullscreen,
                    _ => crabby_wm::model::WindowState::Normal,
                };
                let window = self
                    .api
                    .wm
                    .windows
                    .iter_mut()
                    .find(|w| w.id == id)
                    .ok_or_else(|| BusError::Failed {
                        reason: format!("window {id} no longer exists"),
                    })?;
                window.rect = crabby_wm::model::Geo {
                    x: i32_arg("x"),
                    y: i32_arg("y"),
                    w: i32_arg("w"),
                    h: i32_arg("h"),
                };
                window.restore_rect = crabby_wm::model::Geo {
                    x: i32_arg("rx"),
                    y: i32_arg("ry"),
                    w: i32_arg("rw"),
                    h: i32_arg("rh"),
                };
                window.state = parse_state("state");
                window.prev_state = parse_state("prev_state");
                Ok(Json::obj(vec![("restored", Json::Bool(true))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown wm undo token".into(),
            }),
        }
    }
}

// -------------------------------------------------------------- devmgr

pub struct DevmgrApp {
    manager: crabby_devmgr::DeviceManager,
    actor: String,
    /// Undoable (action, device) pairs, newest last; a bus token
    /// may only revert the newest.
    undoable_actions: Vec<(String, String)>,
}

impl DevmgrApp {
    pub fn new(manager: crabby_devmgr::DeviceManager, actor: &str) -> DevmgrApp {
        DevmgrApp {
            manager,
            actor: actor.to_string(),
            undoable_actions: Vec::new(),
        }
    }
    pub fn system(actor: &str) -> DevmgrApp {
        DevmgrApp::new(crabby_devmgr::DeviceManager::system(), actor)
    }
}

fn device_json(d: &crabby_devmgr::Device) -> Json {
    // No sysfs_path: control paths are not agent data.
    Json::obj(vec![
        ("id", Json::s(&d.id)),
        ("name", Json::s(&d.name)),
        ("category", Json::s(d.category.label())),
        ("status", Json::s(d.status.label())),
        ("bus", Json::s(&d.bus)),
        ("location", Json::s(&d.location)),
        (
            "driver",
            d.driver.as_deref().map(Json::s).unwrap_or(Json::Null),
        ),
    ])
}

fn devmgr_action(name: &str) -> Result<crabby_devmgr::Action, BusError> {
    use crabby_devmgr::Action;
    Ok(match name {
        "enable" => Action::Enable,
        "disable" => Action::Disable,
        "uninstall" => Action::Uninstall,
        "update_driver" => Action::UpdateDriver,
        "rescan" => Action::Rescan,
        other => {
            return Err(BusError::InvalidInput {
                reason: format!("unknown device action {other:?}"),
            })
        }
    })
}

impl SemanticApp for DevmgrApp {
    fn app_id(&self) -> &'static str {
        "devmgr"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc("devmgr", "list", "List enumerated devices (live enumeration)", false, false, schema(&[("query", "string", false)])),
            desc("devmgr", "get", "Get one device by id", false, false, schema(&[("id", "string", true)])),
            desc("devmgr", "perform", "Enable/disable/uninstall/update_driver/rescan; operator/admin permission is granted by the bus grant plus host confirmation, update_driver is not implemented in the facade", true, true, schema(&[("action", "string", true), ("id", "string", false)])),
            desc("devmgr", "audit", "Device action audit log, including denials", false, false, schema(&[])),
            desc("devmgr", "health", "Health summary: totals by severity and devices needing attention", false, false, schema(&[])),
            desc("devmgr", "categories", "Device counts per category", false, false, schema(&[])),
            desc("devmgr", "diagnose", "Evidence-backed diagnosis for one device", false, false, schema(&[("id", "string", true)])),
            desc("devmgr", "export", "Inventory export as csv or text (point-in-time snapshot)", false, false, schema(&[("format", "string", false)])),
            desc("devmgr", "accessibility_tree", "Semantic accessibility tree (roles/labels/selection)", false, false, schema(&[])),
        ]
    }
    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        guard_args(args)?;
        if action == "perform" {
            let act = devmgr_action(arg_str(args, "action")?)?;
            return Ok(format!(
                "{} {} (needs {} permission)",
                act.label(),
                opt_str(args, "id")?.unwrap_or("(global)"),
                act.required_permission().label()
            ));
        }
        Ok(format!("devmgr.{action}"))
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list" => {
                let query = opt_str(args, "query")?.unwrap_or("");
                let devices: Vec<Json> = self
                    .manager
                    .search(query)
                    .iter()
                    .map(|d| device_json(d))
                    .collect();
                read(Json::obj(vec![("devices", Json::Arr(devices))]))
            }
            "get" => {
                let id = arg_str(args, "id")?;
                let device = self
                    .manager
                    .get_device(id)
                    .ok_or_else(|| BusError::NotFound {
                        reason: format!("no device with id {id:?}"),
                    })?;
                read(device_json(device))
            }
            "perform" => {
                let act = devmgr_action(arg_str(args, "action")?)?;
                // Bus grant + host confirmation is the operator/
                // admin authorization; without confirmation the
                // facade sees read-only and refuses.
                let permission = if confirmed {
                    act.required_permission()
                } else {
                    crabby_devmgr::Permission::ReadOnly
                };
                let outcome = self
                    .manager
                    .perform_action(
                        &self.actor.clone(),
                        permission,
                        opt_str(args, "id")?,
                        act,
                        confirmed,
                    )
                    .map_err(|e| err(e.to_string()))?;
                if outcome.undoable {
                    self.undoable_actions.push((
                        arg_str(args, "action")?.to_string(),
                        opt_str(args, "id")?.unwrap_or("").to_string(),
                    ));
                }
                let undo = if outcome.undoable {
                    Some(UndoToken {
                        description: format!("undo {}", act.label()),
                        payload: Json::obj(vec![
                            ("action", Json::s(arg_str(args, "action")?)),
                            ("id", Json::s(opt_str(args, "id")?.unwrap_or(""))),
                        ]),
                    })
                } else {
                    None
                };
                Ok(CallOutcome::mutated(
                    Json::obj(vec![
                        ("message", Json::s(&outcome.message)),
                        ("undoable", Json::Bool(outcome.undoable)),
                    ]),
                    undo,
                    None,
                ))
            }
            "audit" => read(Json::obj(vec![(
                "entries",
                Json::Arr(
                    self.manager
                        .audit_log()
                        .iter()
                        .map(|a| {
                            Json::obj(vec![
                                ("seq", Json::Num(a.seq as f64)),
                                ("actor", Json::s(&a.actor)),
                                ("action", Json::s(a.action.label())),
                                (
                                    "device_id",
                                    a.device_id.as_deref().map(Json::s).unwrap_or(Json::Null),
                                ),
                                (
                                    "result",
                                    Json::s(match &a.result {
                                        Ok(m) => m.clone(),
                                        Err(m) => m.clone(),
                                    }),
                                ),
                                ("ok", Json::Bool(a.result.is_ok())),
                            ])
                        })
                        .collect(),
                ),
            )])),
            "health" => {
                let h = crabby_devmgr::health_summary(self.manager.devices());
                read(Json::obj(vec![
                    ("total", Json::Num(h.total as f64)),
                    ("ok", Json::Num(h.ok as f64)),
                    ("info", Json::Num(h.info as f64)),
                    ("warning", Json::Num(h.warning as f64)),
                    ("problem", Json::Num(h.problem as f64)),
                    (
                        "attention",
                        Json::Arr(h.attention_ids.iter().map(|id| Json::s(id)).collect()),
                    ),
                ]))
            }
            "categories" => read(Json::obj(vec![(
                "categories",
                Json::Arr(
                    self.manager
                        .category_counts()
                        .iter()
                        .map(|(c, n)| {
                            Json::obj(vec![
                                ("category", Json::s(c.short_label())),
                                ("count", Json::Num(*n as f64)),
                            ])
                        })
                        .collect(),
                ),
            )])),
            "diagnose" => {
                let id = arg_str(args, "id")?;
                let d = self
                    .manager
                    .get_device(id)
                    .ok_or_else(|| BusError::NotFound {
                        reason: format!("no device with id {id:?}"),
                    })?;
                let diag = crabby_devmgr::diagnose(d);
                read(Json::obj(vec![
                    ("severity", Json::s(diag.severity.label())),
                    ("headline", Json::s(&diag.headline)),
                    ("detail", Json::s(&diag.detail)),
                    (
                        "evidence",
                        Json::Arr(diag.evidence.iter().map(|e| Json::s(e)).collect()),
                    ),
                    (
                        "next_steps",
                        Json::Arr(diag.next_steps.iter().map(|e| Json::s(e)).collect()),
                    ),
                ]))
            }
            "export" => {
                let fmt = opt_str(args, "format")?.unwrap_or("csv");
                let body = match fmt {
                    "csv" => crabby_devmgr::export_csv(self.manager.devices()),
                    "text" => crabby_devmgr::export_text(self.manager.devices()),
                    other => {
                        return Err(err(format!("unknown export format {other:?} (csv|text)")))
                    }
                };
                read(Json::obj(vec![
                    ("format", Json::s(fmt)),
                    ("body", Json::s(&body)),
                ]))
            }
            "accessibility_tree" => read(Json::obj(vec![(
                "nodes",
                Json::Arr(
                    crabby_devmgr::accessibility_tree(
                        self.manager.devices(),
                        None,
                        None,
                        crabby_devmgr::Locale::En,
                    )
                    .iter()
                    .map(|n| {
                        Json::obj(vec![
                            ("role", Json::s(n.role)),
                            ("label", Json::s(&n.label)),
                            ("selected", Json::Bool(n.selected)),
                            ("level", Json::Num(n.level as f64)),
                        ])
                    })
                    .collect(),
                ),
            )])),
            other => Err(unknown("devmgr", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        let want = (
            opt_str(&token.payload, "action")?.unwrap_or("").to_string(),
            opt_str(&token.payload, "id")?.unwrap_or("").to_string(),
        );
        if self.undoable_actions.last() != Some(&want) {
            return Err(BusError::Failed {
                reason: format!(
                    "device action {} on {:?} is no longer the newest undoable action; refusing to revert a different action",
                    want.0, want.1
                ),
            });
        }
        let outcome = self
            .manager
            .undo_last(&self.actor.clone(), crabby_devmgr::Permission::Admin)
            .map_err(|e| err(e.to_string()))?;
        self.undoable_actions.pop();
        Ok(Json::obj(vec![("message", Json::s(&outcome.message))]))
    }
}

// ------------------------------------------------------------- diskmgr

pub struct DiskmgrApp {
    manager: crabby_diskmgr::DiskManager,
    actor: String,
}

impl DiskmgrApp {
    pub fn new(manager: crabby_diskmgr::DiskManager, actor: &str) -> DiskmgrApp {
        DiskmgrApp {
            manager,
            actor: actor.to_string(),
        }
    }
    pub fn live(actor: &str) -> DiskmgrApp {
        DiskmgrApp::new(crabby_diskmgr::DiskManager::new(), actor)
    }
}

fn diskmgr_kind(name: &str) -> Result<crabby_diskmgr::ActionKind, BusError> {
    use crabby_diskmgr::ActionKind;
    Ok(match name {
        "refresh" => ActionKind::Refresh,
        "mount" => ActionKind::Mount,
        "unmount" => ActionKind::Unmount,
        "check_filesystem" => ActionKind::CheckFilesystem,
        "change_label" => ActionKind::ChangeLabel,
        "format" => ActionKind::Format,
        "create_partition" => ActionKind::CreatePartition,
        "delete_partition" => ActionKind::DeletePartition,
        "resize_partition" => ActionKind::ResizePartition,
        other => {
            return Err(BusError::InvalidInput {
                reason: format!("unknown disk action {other:?}"),
            })
        }
    })
}

impl SemanticApp for DiskmgrApp {
    fn app_id(&self) -> &'static str {
        "diskmgr"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc("diskmgr", "health", "Disk/partition/volume counts and attention summary", false, false, schema(&[])),
            desc("diskmgr", "fstab", "Parsed /etc/fstab entries (read-only model)", false, false, schema(&[])),
            desc("diskmgr", "list", "List disks and volumes from the live snapshot", false, false, schema(&[])),
            desc("diskmgr", "actions_for", "Actions for a disk/partition/mount id with permission and risk", false, false, schema(&[("id", "string", true)])),
            desc("diskmgr", "plan", "Plan a disk action without executing; destructive kinds are disabled in the facade", false, false, schema(&[("kind", "string", true), ("id", "string", true)])),
            desc("diskmgr", "execute", "Execute mount/unmount/refresh; destructive kinds always refuse (disabled, typed confirmation is never taken from agent args)", true, true, schema(&[("kind", "string", true), ("id", "string", true)])),
        ]
    }
    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        guard_args(args)?;
        if action == "execute" || action == "plan" {
            let kind = diskmgr_kind(arg_str(args, "kind")?)?;
            let mut req =
                crabby_diskmgr::ActionRequest::new(kind, arg_str(args, "id")?, &self.actor);
            req.confirmed = true;
            req.dry_run = true;
            return self
                .manager
                .plan(&req)
                .map(|p| p.summary)
                .map_err(|e| err(e.to_string()));
        }
        Ok(format!("diskmgr.{action}"))
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "health" => read(Json::obj(vec![(
                "summary",
                Json::s(self.manager.health_summary()),
            )])),
            "fstab" => read(Json::obj(vec![(
                "entries",
                Json::Arr(
                    crabby_diskmgr::read_fstab()
                        .iter()
                        .map(|e| {
                            Json::obj(vec![
                                ("spec", Json::s(&e.spec)),
                                ("mount_point", Json::s(&e.mount_point)),
                                ("fs_type", Json::s(&e.fs_type)),
                            ])
                        })
                        .collect(),
                ),
            )])),
            "list" => read(Json::obj(vec![
                (
                    "disks",
                    Json::Arr(
                        self.manager
                            .list_disks()
                            .iter()
                            .map(|d| {
                                Json::obj(vec![
                                    ("name", Json::s(&d.name)),
                                    ("size_bytes", Json::Num(d.size_bytes as f64)),
                                    ("removable", Json::Bool(d.removable)),
                                    ("read_only", Json::Bool(d.read_only)),
                                    (
                                        "partitions",
                                        Json::Arr(
                                            d.partitions.iter().map(|p| Json::s(&p.name)).collect(),
                                        ),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "volumes",
                    Json::Arr(
                        self.manager
                            .list_volumes()
                            .iter()
                            .map(|v| {
                                Json::obj(vec![
                                    ("source", Json::s(&v.source)),
                                    ("mount_point", Json::s(&v.mount_point)),
                                    ("filesystem", Json::s(&v.filesystem)),
                                    ("read_only", Json::Bool(v.read_only)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ])),
            "actions_for" => {
                let actions = self
                    .manager
                    .actions_for(arg_str(args, "id")?)
                    .map_err(|e| err(e.to_string()))?;
                read(Json::obj(vec![(
                    "actions",
                    Json::Arr(
                        actions
                            .iter()
                            .map(|a| {
                                Json::obj(vec![
                                    ("kind", Json::s(a.kind.id())),
                                    ("target_id", Json::s(&a.target_id)),
                                    ("risk", Json::s(a.risk.label())),
                                    ("permission", Json::s(a.permission.label())),
                                    (
                                        "requires_typed_confirmation",
                                        Json::Bool(a.requires_typed_confirmation),
                                    ),
                                    ("explanation", Json::s(&a.explanation)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "plan" => {
                let summary = self.plan("plan", args)?;
                read(Json::obj(vec![("plan", Json::s(summary))]))
            }
            "execute" => {
                let kind = diskmgr_kind(arg_str(args, "kind")?)?;
                let mut req =
                    crabby_diskmgr::ActionRequest::new(kind, arg_str(args, "id")?, &self.actor);
                req.confirmed = confirmed;
                // typed_confirmation stays None: it is never taken
                // from agent arguments, so destructive kinds keep
                // refusing exactly as the facade intends.
                let message = self.manager.execute(&req).map_err(|e| err(e.to_string()))?;
                match kind {
                    crabby_diskmgr::ActionKind::Mount | crabby_diskmgr::ActionKind::Unmount => {
                        let inverse = if kind == crabby_diskmgr::ActionKind::Mount {
                            "unmount"
                        } else {
                            "mount"
                        };
                        undoable(
                            Json::obj(vec![("message", Json::s(message))]),
                            format!("{} {}", inverse, arg_str(args, "id")?),
                            Json::obj(vec![
                                ("op", Json::s("execute")),
                                ("kind", Json::s(inverse)),
                                ("id", Json::s(arg_str(args, "id")?)),
                            ]),
                        )
                    }
                    _ => mutated(
                        Json::obj(vec![("message", Json::s(message))]),
                        "refresh has nothing to undo",
                    ),
                }
            }
            other => Err(unknown("diskmgr", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("execute") => {
                let kind = diskmgr_kind(opt_str(&token.payload, "kind")?.unwrap_or(""))?;
                let id = opt_str(&token.payload, "id")?.unwrap_or("");
                let mut req = crabby_diskmgr::ActionRequest::new(kind, id, &self.actor);
                req.confirmed = true;
                let message = self.manager.execute(&req).map_err(|e| err(e.to_string()))?;
                Ok(Json::obj(vec![("message", Json::s(message))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown diskmgr undo token".into(),
            }),
        }
    }
}

// ---------------------------------------------------------- eventviewer

pub struct EventViewerApp {
    api: crabby_eventviewer::AgentApi,
    /// (source_id, limit) currently loaded, for undo tokens.
    loaded: Option<(String, usize)>,
}

impl EventViewerApp {
    pub fn new(api: crabby_eventviewer::AgentApi) -> EventViewerApp {
        EventViewerApp { api, loaded: None }
    }
    pub fn live() -> EventViewerApp {
        use crabby_eventviewer::Permission;
        EventViewerApp::new(crabby_eventviewer::AgentApi::new(vec![
            Permission::ReadLogs,
            Permission::ExportLogs,
            Permission::ClearView,
            // Grantable in name only: the facade always refuses.
            Permission::ClearSystemLogs,
        ]))
    }
}

impl SemanticApp for EventViewerApp {
    fn app_id(&self) -> &'static str {
        "eventviewer"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc(
                "eventviewer",
                "list_sources",
                "List discovered log sources with availability",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "eventviewer",
                "load",
                "Load one source into the view",
                true,
                true,
                schema(&[("source_id", "string", true), ("limit", "integer", false)]),
            ),
            desc(
                "eventviewer",
                "query",
                "Query loaded events",
                false,
                false,
                schema(&[("query", "string", false), ("limit", "integer", false)]),
            ),
            desc(
                "eventviewer",
                "export",
                "Export loaded events as text/csv/json",
                false,
                false,
                schema(&[("format", "string", false), ("query", "string", false)]),
            ),
            desc(
                "eventviewer",
                "list_views",
                "List saved views (named filter presets)",
                false,
                false,
                schema(&[]),
            ),
            desc(
                "eventviewer",
                "save_view",
                "Save current query as a named view (viewer state only)",
                true,
                true,
                schema(&[
                    ("name", "string", true),
                    ("query", "string", false),
                    ("source_id", "string", false),
                ]),
            ),
            desc(
                "eventviewer",
                "apply_view",
                "Apply a saved view, loading its source",
                true,
                true,
                schema(&[("name", "string", true), ("limit", "integer", false)]),
            ),
            desc(
                "eventviewer",
                "describe",
                "Accessibility description of the loaded view",
                false,
                false,
                schema(&[("query", "string", false)]),
            ),
            desc(
                "eventviewer",
                "clear_view",
                "Clear the in-memory view (never system logs)",
                true,
                true,
                schema(&[]),
            ),
            desc(
                "eventviewer",
                "clear_system_logs",
                "Clear system logs [unavailable: always refused by the facade gate]",
                true,
                true,
                schema(&[("source_id", "string", true)]),
            ),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        let filter = crabby_eventviewer::Filter {
            query: opt_str(args, "query")?.unwrap_or("").to_string(),
            ..Default::default()
        };
        match action {
            "list_sources" => {
                let sources = self.api.list_sources().map_err(err)?;
                read(Json::obj(vec![(
                    "sources",
                    Json::Arr(
                        sources
                            .iter()
                            .map(|s| {
                                Json::obj(vec![
                                    ("id", Json::s(&s.id)),
                                    ("label", Json::s(&s.label)),
                                    ("available", Json::Bool(s.available)),
                                    ("note", Json::s(&s.note)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "load" => {
                let source_id = arg_str(args, "source_id")?.to_string();
                let limit = opt_u64(args, "limit")?.unwrap_or(1000) as usize;
                let previous = self.loaded.clone();
                let n = self.api.load(&source_id, limit).map_err(err)?;
                self.loaded = Some((source_id, limit));
                undoable(
                    Json::obj(vec![("loaded", Json::Num(n as f64))]),
                    "Restore previous event view".into(),
                    Json::obj(vec![
                        ("op", Json::s("restore_view")),
                        (
                            "source_id",
                            previous
                                .as_ref()
                                .map(|(id, _)| Json::s(id))
                                .unwrap_or(Json::Null),
                        ),
                        (
                            "limit",
                            Json::Num(previous.map(|(_, l)| l).unwrap_or(1000) as f64),
                        ),
                    ]),
                )
            }
            "query" => {
                let events = self
                    .api
                    .query(&filter, opt_u64(args, "limit")?.unwrap_or(100) as usize)
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "events",
                    Json::Arr(
                        events
                            .iter()
                            .map(|e| {
                                Json::obj(vec![
                                    ("id", Json::Num(e.id as f64)),
                                    ("time", Json::s(&e.time)),
                                    ("level", Json::s(e.level.label())),
                                    ("source", Json::s(&e.source)),
                                    ("provider", Json::s(&e.provider)),
                                    (
                                        "message",
                                        Json::s(e.message.chars().take(500).collect::<String>()),
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "export" => {
                let format = crabby_eventviewer::ExportFormat::parse(
                    opt_str(args, "format")?.unwrap_or("text"),
                )
                .ok_or_else(|| BusError::InvalidInput {
                    reason: "unknown export format (text|csv|json)".into(),
                })?;
                let text = self.api.export(format, &filter).map_err(err)?;
                read(Json::obj(vec![("export", Json::s(text))]))
            }
            "list_views" => {
                let views = self.api.list_views().map_err(err)?;
                read(Json::obj(vec![(
                    "views",
                    Json::Arr(views.iter().map(|v| Json::s(v)).collect()),
                )]))
            }
            "save_view" => {
                let view = crabby_eventviewer::SavedView::new(
                    arg_str(args, "name")?,
                    opt_str(args, "source_id")?.map(|s| s.to_string()),
                    filter.clone(),
                    crabby_eventviewer::EventSort::Newest,
                )
                .map_err(err)?;
                self.api.save_view(view).map_err(err)?;
                mutated(
                    Json::obj(vec![("saved", Json::Bool(true))]),
                    "saved view can be overwritten or deleted",
                )
            }
            "apply_view" => {
                let (applied, sort) = self
                    .api
                    .apply_view(
                        arg_str(args, "name")?,
                        opt_u64(args, "limit")?.unwrap_or(1000) as usize,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![
                    ("query", Json::s(applied.query)),
                    ("sort", Json::s(sort.label())),
                ]))
            }
            "describe" => {
                let current = self
                    .loaded
                    .as_ref()
                    .map(|(id, _)| id.clone())
                    .unwrap_or_default();
                let nodes = self.api.describe(&filter, &current).map_err(err)?;
                read(Json::obj(vec![(
                    "nodes",
                    Json::Arr(nodes.iter().map(|n| Json::s(n)).collect()),
                )]))
            }
            "clear_view" => {
                let previous = self.loaded.clone();
                let n = self.api.clear_view(confirmed).map_err(err)?;
                self.loaded = None;
                match previous {
                    Some((source_id, limit)) => undoable(
                        Json::obj(vec![("cleared", Json::Num(n as f64))]),
                        format!("Reload {source_id} into the view"),
                        Json::obj(vec![
                            ("op", Json::s("restore_view")),
                            ("source_id", Json::s(source_id)),
                            ("limit", Json::Num(limit as f64)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("cleared", Json::Num(n as f64))]),
                        "view was empty; nothing to reload",
                    ),
                }
            }
            "clear_system_logs" => {
                self.api
                    .clear_system_logs(arg_str(args, "source_id")?, confirmed)
                    .map_err(err)?;
                mutated(Json::obj(vec![("cleared", Json::Bool(true))]), "no undo")
            }
            other => Err(unknown("eventviewer", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("restore_view") => match opt_str(&token.payload, "source_id")? {
                Some(source_id) => {
                    let limit = opt_f64(&token.payload, "limit")?.unwrap_or(1000.0) as usize;
                    let n = self.api.load(source_id, limit).map_err(err)?;
                    self.loaded = Some((source_id.to_string(), limit));
                    Ok(Json::obj(vec![("loaded", Json::Num(n as f64))]))
                }
                None => {
                    let n = self.api.clear_view(true).map_err(err)?;
                    self.loaded = None;
                    Ok(Json::obj(vec![("cleared", Json::Num(n as f64))]))
                }
            },
            _ => Err(BusError::Failed {
                reason: "unknown eventviewer undo token".into(),
            }),
        }
    }
}

// ------------------------------------------------------------- services

pub struct ServicesApp {
    api: crabby_services::AgentApi,
}

impl ServicesApp {
    pub fn new(api: crabby_services::AgentApi) -> ServicesApp {
        ServicesApp { api }
    }
    pub fn live() -> ServicesApp {
        ServicesApp::new(crabby_services::AgentApi::from_discovery(
            crabby_services::discover(),
            crabby_services::AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        ))
    }
}

fn service_json(s: &crabby_services::Service) -> Json {
    Json::obj(vec![
        ("id", Json::s(&s.id)),
        ("name", Json::s(&s.name)),
        ("description", Json::s(&s.description)),
        ("state", Json::s(s.state.label())),
        ("startup", Json::s(s.startup.label())),
        (
            "main_pid",
            s.main_pid
                .map(|p| Json::Num(p as f64))
                .unwrap_or(Json::Null),
        ),
    ])
}

impl SemanticApp for ServicesApp {
    fn app_id(&self) -> &'static str {
        "services"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc("services", "list", "List discovered services", false, false, schema(&[("query", "string", false)])),
            desc("services", "get", "Get one service by id or name", false, false, schema(&[("id", "string", true)])),
            desc("services", "actions_for", "Per-action availability, command preview and undo note for a service", false, false, schema(&[("id", "string", true)])),
            desc("services", "health", "Service health summary: counts, unknown/masked, verdict", false, false, schema(&[])),
            desc("services", "dependencies", "Requires/Wants/After/Before/Conflicts for one service", false, false, schema(&[("id", "string", true)])),
            desc("services", "export", "Export discovered services as CSV", false, false, schema(&[])),
            desc("services", "request_action", "Start/stop/restart/enable/disable a service (system services usually need privilege; the facade reports it)", true, true, schema(&[("id", "string", true), ("action", "string", true)])),
        ]
    }
    fn plan(&mut self, action: &str, args: &Json) -> Result<String, BusError> {
        guard_args(args)?;
        if action == "request_action" {
            let id = arg_str(args, "id")?;
            let verb = arg_str(args, "action")?;
            let descriptors = self.api.actions_for(id).map_err(err)?;
            if let Some(d) = descriptors.iter().find(|d| d.action.verb() == verb) {
                return Ok(format!(
                    "{} {}: {} ({})",
                    verb,
                    id,
                    d.command,
                    if d.allowed { "allowed" } else { &d.reason }
                ));
            }
            return Err(BusError::InvalidInput {
                reason: format!("unknown service action {verb:?}"),
            });
        }
        Ok(format!("services.{action}"))
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list" => {
                let services = self
                    .api
                    .list(
                        opt_str(args, "query")?.unwrap_or(""),
                        crabby_services::StateFilter::All,
                    )
                    .map_err(err)?;
                read(Json::obj(vec![(
                    "services",
                    Json::Arr(services.iter().map(service_json).collect()),
                )]))
            }
            "get" => {
                let service = self.api.get(arg_str(args, "id")?).map_err(err)?;
                read(service_json(&service))
            }
            "actions_for" => {
                let actions = self.api.actions_for(arg_str(args, "id")?).map_err(err)?;
                read(Json::obj(vec![(
                    "actions",
                    Json::Arr(
                        actions
                            .iter()
                            .map(|a| {
                                Json::obj(vec![
                                    ("action", Json::s(a.action.verb())),
                                    ("allowed", Json::Bool(a.allowed)),
                                    ("reason", Json::s(&a.reason)),
                                    ("requires_confirmation", Json::Bool(a.requires_confirmation)),
                                    ("requires_privilege", Json::Bool(a.requires_privilege)),
                                    ("command", Json::s(&a.command)),
                                    ("undo_note", Json::s(&a.undo_note)),
                                ])
                            })
                            .collect(),
                    ),
                )]))
            }
            "health" => {
                let h = self.api.health().map_err(err)?;
                read(Json::obj(vec![
                    ("total", Json::Num(h.counts.total as f64)),
                    ("running", Json::Num(h.counts.running as f64)),
                    ("stopped", Json::Num(h.counts.stopped as f64)),
                    ("failed", Json::Num(h.counts.failed as f64)),
                    ("unknown", Json::Num(h.unknown as f64)),
                    ("masked", Json::Num(h.masked as f64)),
                    ("verdict", Json::s(h.verdict)),
                ]))
            }
            "dependencies" => {
                let id = arg_str(args, "id")?;
                let svc = self.api.get(id).map_err(err)?;
                let det = crabby_services::service_detail(svc.backend, &svc.id).map_err(err)?;
                let arr = |v: &[String]| Json::Arr(v.iter().map(|x| Json::s(x)).collect());
                read(Json::obj(vec![
                    ("id", Json::s(det.id)),
                    ("requires", arr(&det.requires)),
                    ("wants", arr(&det.wants)),
                    ("after", arr(&det.after)),
                    ("before", arr(&det.before)),
                    ("conflicts", arr(&det.conflicts)),
                ]))
            }
            "export" => read(Json::obj(vec![(
                "csv",
                Json::s(self.api.export_csv().map_err(err)?),
            )])),
            "request_action" => {
                let verb = arg_str(args, "action")?;
                let act = crabby_services::Action::ALL
                    .into_iter()
                    .find(|a| a.verb() == verb)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: format!("unknown service action {verb:?}"),
                    })?;
                let id = arg_str(args, "id")?.to_string();
                let message = self.api.request_action(&id, act, confirmed).map_err(err)?;
                let inverse = match verb {
                    "start" => Some("stop"),
                    "stop" => Some("start"),
                    "enable" => Some("disable"),
                    "disable" => Some("enable"),
                    _ => None,
                };
                match inverse {
                    Some(inverse) => undoable(
                        Json::obj(vec![("message", Json::s(message))]),
                        format!("{inverse} service {id}"),
                        Json::obj(vec![
                            ("op", Json::s("request_action")),
                            ("id", Json::s(id)),
                            ("action", Json::s(inverse)),
                        ]),
                    ),
                    None => mutated(
                        Json::obj(vec![("message", Json::s(message))]),
                        "restart replaces the process; no exact inverse",
                    ),
                }
            }
            other => Err(unknown("services", other)),
        }
    }
    fn undo(&mut self, token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        match opt_str(&token.payload, "op")? {
            Some("request_action") => {
                let id = opt_str(&token.payload, "id")?.unwrap_or("");
                let verb = opt_str(&token.payload, "action")?.unwrap_or("");
                let act = crabby_services::Action::ALL
                    .into_iter()
                    .find(|a| a.verb() == verb)
                    .ok_or_else(|| BusError::Failed {
                        reason: format!("unknown service action {verb:?} in undo token"),
                    })?;
                let message = self.api.request_action(id, act, true).map_err(err)?;
                Ok(Json::obj(vec![("message", Json::s(message))]))
            }
            _ => Err(BusError::Failed {
                reason: "unknown services undo token".into(),
            }),
        }
    }
}

// ------------------------------------------------------------- firewall

pub struct FirewallApp {
    session: crabby_firewall::AgentSession,
    snapshot: crabby_firewall::Snapshot,
}

impl FirewallApp {
    pub fn new(
        session: crabby_firewall::AgentSession,
        snapshot: crabby_firewall::Snapshot,
    ) -> FirewallApp {
        FirewallApp { session, snapshot }
    }
    /// Live snapshot; requests are plan-only and execute nothing.
    pub fn live(actor: &str) -> FirewallApp {
        use crabby_firewall::Permission;
        FirewallApp::new(
            crabby_firewall::AgentSession::new(
                actor,
                [
                    Permission::Read,
                    Permission::CreateRule,
                    Permission::DeleteRule,
                    Permission::ToggleFirewall,
                ],
            ),
            crabby_firewall::detect_snapshot(),
        )
    }
}

fn planned_json(plan: &crabby_firewall::PlannedCommand) -> Json {
    Json::obj(vec![
        ("planned_not_executed", Json::Bool(true)),
        ("summary", Json::s(plan.summary())),
        ("command", Json::s(plan.display())),
        ("requires_privilege", Json::Bool(plan.requires_privilege())),
        ("destructive", Json::Bool(plan.destructive())),
        ("warnings", strings(plan.warnings())),
    ])
}

impl SemanticApp for FirewallApp {
    fn app_id(&self) -> &'static str {
        "firewall"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        self.session
            .actions()
            .iter()
            .map(|a| {
                let name = a.id.strip_prefix("firewall.").unwrap_or(a.id);
                let (mutates, input) = match name {
                    "list_rules" => (false, schema(&[("query", "string", false)])),
                    "get_rule" => (false, schema(&[("id", "string", true)])),
                    "status" => (false, schema(&[])),
                    // action/direction/protocol are explicit:
                    // absent must never default to an allow
                    // rule. Port range is in the schema so the
                    // bus refuses it before confirmation, not
                    // clamped onto a different port.
                    "create_rule" => (
                        true,
                        Json::obj(vec![
                            ("type", Json::s("object")),
                            (
                                "properties",
                                Json::obj(vec![
                                    ("name", Json::obj(vec![("type", Json::s("string"))])),
                                    ("action", Json::obj(vec![("type", Json::s("string"))])),
                                    ("direction", Json::obj(vec![("type", Json::s("string"))])),
                                    ("protocol", Json::obj(vec![("type", Json::s("string"))])),
                                    (
                                        "port",
                                        Json::obj(vec![
                                            ("type", Json::s("integer")),
                                            ("minimum", Json::Num(1.0)),
                                            ("maximum", Json::Num(65535.0)),
                                        ]),
                                    ),
                                ]),
                            ),
                            (
                                "required",
                                Json::Arr(vec![
                                    Json::s("name"),
                                    Json::s("action"),
                                    Json::s("direction"),
                                    Json::s("protocol"),
                                    Json::s("port"),
                                ]),
                            ),
                        ]),
                    ),
                    "delete_rule" => (true, schema(&[("id", "string", true)])),
                    "set_enabled" => (true, schema(&[("enabled", "boolean", true)])),
                    "health" | "analyze" | "export_rules" => (false, schema(&[])),
                    "set_rule_enabled" => (
                        true,
                        schema(&[("id", "string", true), ("enabled", "boolean", true)]),
                    ),
                    _ => (true, schema(&[])),
                };
                let description = if mutates {
                    format!(
                        "{} (plan only: returns the sealed plan, executes nothing)",
                        a.label
                    )
                } else {
                    a.label.to_string()
                };
                desc(
                    "firewall",
                    name,
                    &description,
                    mutates,
                    a.needs_confirmation,
                    input,
                )
            })
            .collect()
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "list_rules" => {
                let rules: Vec<Json> = self
                    .session
                    .list_rules(&self.snapshot, opt_str(args, "query")?.unwrap_or(""))
                    .map_err(err)?
                    .iter()
                    .map(|r| {
                        Json::obj(vec![
                            ("id", Json::s(&r.id)),
                            ("name", Json::s(&r.name)),
                            ("enabled", Json::Bool(r.enabled)),
                            ("action", Json::s(r.action.label())),
                            ("direction", Json::s(r.direction.label())),
                            ("protocol", Json::s(r.protocol.label())),
                        ])
                    })
                    .collect();
                read(Json::obj(vec![("rules", Json::Arr(rules))]))
            }
            "get_rule" => {
                let id = arg_str(args, "id")?.to_string();
                let rule = self
                    .session
                    .get_rule(&self.snapshot, &id)
                    .map_err(err)?
                    .ok_or_else(|| BusError::NotFound {
                        reason: format!("no rule with id {id:?}"),
                    })?;
                read(Json::obj(vec![
                    ("id", Json::s(&rule.id)),
                    ("name", Json::s(&rule.name)),
                    ("enabled", Json::Bool(rule.enabled)),
                    ("action", Json::s(rule.action.label())),
                    ("direction", Json::s(rule.direction.label())),
                    ("protocol", Json::s(rule.protocol.label())),
                ]))
            }
            "status" => {
                let status = self.session.status(&self.snapshot).map_err(err)?.clone();
                read(Json::obj(vec![
                    ("backend", Json::s(status.backend.label())),
                    ("available", Json::Bool(status.available)),
                    (
                        "enabled",
                        status.enabled.map(Json::Bool).unwrap_or(Json::Null),
                    ),
                    ("detail", Json::s(&status.detail)),
                    ("privileged", Json::Bool(status.privileged)),
                ]))
            }
            "create_rule" => {
                let port = u16::try_from(arg_u64(args, "port")?)
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| BusError::InvalidInput {
                        reason: "port must be in 1..=65535".into(),
                    })?;
                let rule = crabby_firewall::Rule::new_port(
                    arg_str(args, "name")?,
                    // Unknown/wrong-typed action must never
                    // become an allow rule.
                    match arg_str(args, "action")? {
                        "allow" => crabby_firewall::Action::Allow,
                        "block" => crabby_firewall::Action::Block,
                        other => {
                            return Err(BusError::InvalidInput {
                                reason: format!(
                                    "firewall action must be allow|block, got {other:?}"
                                ),
                            })
                        }
                    },
                    match arg_str(args, "direction")? {
                        "inbound" => crabby_firewall::Direction::Inbound,
                        "outbound" => crabby_firewall::Direction::Outbound,
                        other => {
                            return Err(BusError::InvalidInput {
                                reason: format!(
                                    "firewall direction must be inbound|outbound, got {other:?}"
                                ),
                            })
                        }
                    },
                    match arg_str(args, "protocol")? {
                        "tcp" => crabby_firewall::Protocol::Tcp,
                        "udp" => crabby_firewall::Protocol::Udp,
                        other => {
                            return Err(BusError::InvalidInput {
                                reason: format!("firewall protocol must be tcp|udp, got {other:?}"),
                            })
                        }
                    },
                    (port, port),
                    crabby_firewall::Profile::All,
                    self.snapshot.status.backend,
                );
                let plan = self
                    .session
                    .request_create(&self.snapshot, &rule, confirmed)
                    .map_err(err)?;
                mutated(
                    planned_json(&plan),
                    "plan only; nothing executed, nothing to undo",
                )
            }
            "delete_rule" => {
                let plan = self
                    .session
                    .request_delete(&self.snapshot, arg_str(args, "id")?, confirmed)
                    .map_err(err)?;
                mutated(
                    planned_json(&plan),
                    "plan only; nothing executed, nothing to undo",
                )
            }
            "set_enabled" => {
                let plan = self
                    .session
                    .request_set_enabled(&self.snapshot, arg_bool(args, "enabled")?, confirmed)
                    .map_err(err)?;
                mutated(
                    planned_json(&plan),
                    "plan only; nothing executed, nothing to undo",
                )
            }
            "health" => {
                let text = self.session.health(&self.snapshot).map_err(err)?;
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            "analyze" => {
                let warnings = self.session.analyze(&self.snapshot).map_err(err)?;
                read(Json::obj(vec![("warnings", strings(&warnings))]))
            }
            "export_rules" => {
                let text = self.session.export_rules(&self.snapshot).map_err(err)?;
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            "set_rule_enabled" => {
                let plan = self
                    .session
                    .request_set_rule_enabled(
                        &self.snapshot,
                        arg_str(args, "id")?,
                        arg_bool(args, "enabled")?,
                        confirmed,
                    )
                    .map_err(err)?;
                mutated(
                    planned_json(&plan),
                    "plan only; nothing executed, nothing to undo",
                )
            }
            other => Err(unknown("firewall", other)),
        }
    }
    fn undo(&mut self, _token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        no_undo("firewall")
    }
}

// ------------------------------------------------------------- security

pub struct SecurityApp {
    policy: crabby_security::AgentPolicy,
    agent_api_enabled: bool,
    report: crabby_security::ProtectionReport,
    engine: crabby_security::ScanEngine,
    audit: crabby_security::AuditLog,
    actor: String,
}

impl SecurityApp {
    pub fn new(
        policy: crabby_security::AgentPolicy,
        agent_api_enabled: bool,
        report: crabby_security::ProtectionReport,
        engine: crabby_security::ScanEngine,
        actor: &str,
    ) -> SecurityApp {
        SecurityApp {
            policy,
            agent_api_enabled,
            report,
            engine,
            audit: crabby_security::AuditLog::new(),
            actor: actor.to_string(),
        }
    }
    /// Deny-by-default policy, agent API disabled: catalog and
    /// decisions are readable, status/checks refuse until the
    /// user grants scopes in the security center. Write scopes
    /// in the catalog have no dispatch and are not registered
    /// as callable mutations.
    pub fn live(actor: &str) -> SecurityApp {
        let policy = crabby_security::AgentPolicy::new();
        let engine = crabby_security::detect_scan_engine();
        let report = crabby_security::probe_all(&policy, &engine);
        SecurityApp::new(policy, false, report, engine, actor)
    }

    fn authorize(&mut self, action_id: &str) -> Result<(), BusError> {
        let decision = self.policy.authorize(
            action_id,
            self.agent_api_enabled,
            &self.actor.clone(),
            "-",
            &mut self.audit,
        );
        match decision {
            crabby_security::Decision::Allow => Ok(()),
            crabby_security::Decision::NeedsConfirmation(reason) => {
                Err(BusError::NeedsConfirmation { plan: Some(reason) })
            }
            crabby_security::Decision::Deny(reason) => Err(BusError::PermissionDenied { reason }),
        }
    }
}

impl SemanticApp for SecurityApp {
    fn app_id(&self) -> &'static str {
        "security"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![
            desc("security", "actions", "Security action catalog with live scope decisions (write scopes have no agent dispatch)", false, false, schema(&[])),
            desc("security", "evaluate", "Evaluate one scope decision without executing anything", false, false, schema(&[("scope", "string", true)])),
            desc("security", "status", "Protection status; refuses until the read-status scope is granted and the agent API is enabled", false, false, schema(&[])),
            desc("security", "checks", "Security checks; refuses until the list-checks scope is granted and the agent API is enabled", false, false, schema(&[])),
            desc("security", "health", "One-line protection health; healthy only when nothing is unverified or flagged; refuses until the read-status scope is granted and the agent API is enabled", false, false, schema(&[])),
            desc("security", "recommendations", "Prioritized recommendations from checks; refuses until the list-checks scope is granted and the agent API is enabled", false, false, schema(&[])),
            desc("security", "audit", "Hash-chained security audit tail for decisions made through this adapter", false, false, schema(&[("limit", "integer", false)])),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        _confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "actions" => {
                let text = crabby_security::api_list_actions(&self.policy, self.agent_api_enabled);
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            "evaluate" => {
                let scope_id = arg_str(args, "scope")?;
                let scope = crabby_security::AgentScope::from_id(scope_id).ok_or_else(|| {
                    BusError::InvalidInput {
                        reason: format!("unknown security scope {scope_id:?}"),
                    }
                })?;
                let decision = self.policy.evaluate(scope, self.agent_api_enabled);
                read(Json::obj(vec![
                    ("scope", Json::s(scope.id())),
                    ("decision", Json::s(decision.label())),
                    ("reason", Json::s(decision.reason())),
                    ("delegable", Json::Bool(scope.delegable())),
                ]))
            }
            "status" => {
                self.authorize("security.status")?;
                let text = crabby_security::api_status(&self.report, &self.policy, &self.engine);
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            "checks" => {
                self.authorize("security.checks.list")?;
                let text = crabby_security::api_list_checks(&self.report);
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            "health" => {
                self.authorize("security.health")?;
                let text = crabby_security::api_health(&self.report);
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            "recommendations" => {
                self.authorize("security.recommendations.list")?;
                let text = crabby_security::api_recommendations(&self.report);
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            "audit" => {
                let text = crabby_security::api_audit_tail(
                    &self.audit,
                    opt_u64(args, "limit")?.unwrap_or(20) as usize,
                );
                read(Json::parse(&text).map_err(|e| BusError::Failed { reason: e })?)
            }
            other => Err(unknown("security", other)),
        }
    }
    fn undo(&mut self, _token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        no_undo("security")
    }
}

// ------------------------------------------------------------- recovery

pub struct RecoveryApp {
    state: crabby_recovery::RecoveryState,
    audit: crabby_recovery::AuditLog,
}

impl RecoveryApp {
    pub fn new(state: crabby_recovery::RecoveryState) -> RecoveryApp {
        RecoveryApp {
            state,
            audit: crabby_recovery::AuditLog::new(),
        }
    }
    pub fn live() -> RecoveryApp {
        RecoveryApp::new(crabby_recovery::scan_system())
    }

    fn dispatch(&mut self, action: &str, target: &str, label: &str) -> Result<Json, BusError> {
        let permissions: BTreeSet<crabby_recovery::Permission> = [
            crabby_recovery::Permission::Read,
            crabby_recovery::Permission::Plan,
        ]
        .into_iter()
        .collect();
        let mut req = crabby_recovery::AgentRequest::new(action);
        req.target = target.to_string();
        req.label = label.to_string();
        // admin_acknowledged / typed_phrase are never taken from
        // agent args, so plan gates report honestly.
        let response = crabby_recovery::agent_dispatch(
            &self.state,
            crabby_recovery::Actor::Agent,
            &permissions,
            &req,
            &mut self.audit,
        );
        if response.ok || response.code == "planned_not_executed" {
            Ok(Json::obj(vec![
                ("ok", Json::Bool(response.ok)),
                ("code", Json::s(&response.code)),
                ("message", Json::s(&response.message)),
                ("sample_data", Json::Bool(self.state.sample_data)),
                (
                    "data",
                    Json::parse(&response.data.to_string()).unwrap_or(Json::Null),
                ),
            ]))
        } else {
            Err(classify(format!("{}: {}", response.code, response.message)))
        }
    }
}

impl SemanticApp for RecoveryApp {
    fn app_id(&self) -> &'static str {
        "recovery"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        // Execute/restore/reset/write-drive are deliberately not
        // registered: the facade disables them unconditionally.
        vec![
            desc("recovery", "summary", "Recovery summary from the live scan", false, false, schema(&[])),
            desc("recovery", "list", "Providers, restore points, boot and reset options", false, false, schema(&[])),
            desc("recovery", "get", "Get one recovery object by id (provider:/boot:/reset:/backup:/point)", false, false, schema(&[("id", "string", true)])),
            desc("recovery", "plan_create", "Plan restore-point creation (plan only; execution is disabled, admin ack/typed phrase never taken from agent args)", true, true, schema(&[("provider_id", "string", true), ("label", "string", false)])),
            desc("recovery", "health", "Readiness score, reasons and evidence-based recommendations", false, false, schema(&[])),
            desc("recovery", "export", "Inventory export as CSV (providers, points, backups)", false, false, schema(&[])),
            desc("recovery", "plan_retention", "Plan restore-point retention thinning (plan only; pruning disabled)", true, true, schema(&[("keep_last", "number", false)])),
            desc("recovery", "plan_drive", "Plan a recovery drive (plan only; writing is disabled)", true, true, schema(&[("label", "string", false)])),
        ]
    }
    fn call(
        &mut self,
        action: &str,
        args: &Json,
        _confirmed: bool,
        _now: i64,
    ) -> Result<CallOutcome, BusError> {
        guard_args(args)?;
        match action {
            "summary" => read(self.dispatch("recovery.summary", "", "")?),
            "list" => read(self.dispatch("recovery.list", "", "")?),
            "get" => read(self.dispatch("recovery.get", arg_str(args, "id")?, "")?),
            "health" => read(self.dispatch("recovery.health", "", "")?),
            "export" => read(self.dispatch("recovery.export", "", "")?),
            "plan_retention" => {
                let keep = opt_i64(args, "keep_last")?
                    .map(|n| n.to_string())
                    .unwrap_or_default();
                let result = self.dispatch("recovery.plan_retention", "", &keep)?;
                mutated(result, "plan only; nothing pruned, nothing to undo")
            }
            "plan_create" => {
                let result = self.dispatch(
                    "recovery.plan_create",
                    arg_str(args, "provider_id")?,
                    opt_str(args, "label")?.unwrap_or(""),
                )?;
                mutated(result, "plan only; nothing executed, nothing to undo")
            }
            "plan_drive" => {
                let result = self.dispatch(
                    "recovery.plan_drive",
                    "",
                    opt_str(args, "label")?.unwrap_or(""),
                )?;
                mutated(result, "plan only; nothing executed, nothing to undo")
            }
            other => Err(unknown("recovery", other)),
        }
    }
    fn undo(&mut self, _token: &UndoToken, _now: i64) -> Result<Json, BusError> {
        no_undo("recovery")
    }
}

// ---------------------------------------------------------- registration

/// Register shell, settings, the seven system tools and the
/// shell-adjacent apps. Grants are *not* added here: the
/// registry stays deny-by-default until the host grants.
/// Live variant: settings load from and persist to the real
/// shared settings file, and the shell settings-bundle verbs
/// load/persist the checked document + profiles; everything
/// else matches [`register_shell_suite`].
pub fn register_shell_suite_live(registry: &mut Registry, actor: &str, search: &SearchScope) {
    registry.register(Box::new(ShellApp::live()));
    registry.register(Box::new(SettingsApp::live_persisting()));
    registry.register(Box::new(DevmgrApp::system(actor)));
    registry.register(Box::new(DiskmgrApp::live(actor)));
    registry.register(Box::new(EventViewerApp::live()));
    registry.register(Box::new(ServicesApp::live()));
    registry.register(Box::new(FirewallApp::live(actor)));
    registry.register(Box::new(SecurityApp::live(actor)));
    registry.register(Box::new(RecoveryApp::live()));
    registry.register(Box::new(NotificationsApp::empty()));
    registry.register(Box::new(SearchApp::host_scoped(
        &search.read_roots,
        &search.deny_roots,
        search.allow_installed_apps,
        search.now_unix,
    )));
    registry.register(Box::new(QuickSettingsApp::empty()));
    registry.register(Box::new(LauncherApp::suite()));
    registry.register(Box::new(WidgetsApp::empty()));
    registry.register(Box::new(WmApp::live()));
}

/// Host scope for the search adapter: file roots the host
/// granted (read or read-write), `Deny` carve-outs inside
/// them, and the installed-apps inventory opt-in. Derived
/// from the host's file policy by the register callers; agent
/// arguments can never widen it.
#[derive(Clone, Debug, Default)]
pub struct SearchScope {
    pub read_roots: Vec<std::path::PathBuf>,
    pub deny_roots: Vec<std::path::PathBuf>,
    pub allow_installed_apps: bool,
    pub now_unix: i64,
}

impl SearchScope {
    pub fn from_policy(
        policy: &crabby_core::AgentPolicy,
        allow_installed_apps: bool,
        now_unix: i64,
    ) -> SearchScope {
        let mut scope = SearchScope {
            allow_installed_apps,
            now_unix,
            ..Default::default()
        };
        for root in &policy.roots {
            if root.access == crabby_core::Access::Deny {
                scope.deny_roots.push(root.path.clone());
            } else {
                scope.read_roots.push(root.path.clone());
            }
        }
        scope
    }
}

pub fn register_shell_suite(registry: &mut Registry, actor: &str, search: &SearchScope) {
    registry.register(Box::new(ShellApp::empty()));
    registry.register(Box::new(SettingsApp::live()));
    registry.register(Box::new(DevmgrApp::system(actor)));
    registry.register(Box::new(DiskmgrApp::live(actor)));
    registry.register(Box::new(EventViewerApp::live()));
    registry.register(Box::new(ServicesApp::live()));
    registry.register(Box::new(FirewallApp::live(actor)));
    registry.register(Box::new(SecurityApp::live(actor)));
    registry.register(Box::new(RecoveryApp::live()));
    registry.register(Box::new(NotificationsApp::empty()));
    registry.register(Box::new(SearchApp::host_scoped(
        &search.read_roots,
        &search.deny_roots,
        search.allow_installed_apps,
        search.now_unix,
    )));
    registry.register(Box::new(QuickSettingsApp::empty()));
    registry.register(Box::new(LauncherApp::suite()));
    registry.register(Box::new(WidgetsApp::empty()));
    registry.register(Box::new(WmApp::empty()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::CallOptions;

    fn registry_with(grant: &str) -> Registry {
        let mut registry = Registry::new();
        // Hermetic adapters: no live discovery in unit tests.
        registry.register(Box::new(ShellApp::empty()));
        let mut settings = crabby_shell::settings::Settings::default();
        settings.agent_access = true;
        registry.register(Box::new(SettingsApp::new(
            crabby_shell::settings::AgentApi::new(
                settings,
                crabby_shell::settings::Snapshot::default(),
                crabby_shell::settings::AgentPermissions {
                    can_read: true,
                    can_write: true,
                    require_confirmation: true,
                },
            ),
        )));
        registry.register(Box::new(NotificationsApp::empty()));
        registry.register(Box::new(SearchApp::empty()));
        registry.register(Box::new(QuickSettingsApp::empty()));
        registry.register(Box::new(LauncherApp::suite()));
        registry.register(Box::new(WidgetsApp::empty()));
        registry.register(Box::new(WmApp::empty()));
        registry.register(Box::new(RecoveryApp::new(crabby_recovery::sample_state(
            1_700_000_000,
        ))));
        registry.grant(grant);
        registry
    }

    #[test]
    fn registry_dispatch_smoke_and_deny_by_default() {
        // Deny by default: nothing granted, reads refuse.
        let mut denied = registry_with("");
        let err = denied
            .call(
                "agent",
                "settings.list",
                &Json::obj(vec![]),
                CallOptions::default(),
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "permission_denied");

        let mut registry = registry_with("readonly");
        // Sensitive metadata reads are NOT readonly (notification
        // bodies, setting values): explicit grant required.
        for action in [
            "shell.list_notifications",
            "settings.list",
            "notifications.list",
            "wm.list_windows",
            // File names/paths + installed-apps inventory are
            // sensitive metadata, not readonly (Leap 4 fix).
            "search.query",
        ] {
            let err = registry
                .call(
                    "agent",
                    action,
                    &Json::obj(vec![]),
                    CallOptions::default(),
                    1,
                )
                .unwrap_err();
            assert_eq!(err.code(), "permission_denied", "{action}");
        }
        for (action, args) in [
            ("notifications.summary", Json::obj(vec![])),
            ("search.providers", Json::obj(vec![])),
            ("quicksettings.get_state", Json::obj(vec![])),
            ("launcher.list_apps", Json::obj(vec![])),
            ("widgets.list_catalog", Json::obj(vec![])),
            ("wm.list_workspaces", Json::obj(vec![])),
            ("recovery.summary", Json::obj(vec![])),
        ] {
            let result = registry
                .call("agent", action, &args, CallOptions::default(), 1)
                .unwrap_or_else(|e| panic!("{action}: {e}"));
            assert!(matches!(result, Json::Obj(_)), "{action}");
        }
        // Mutations are not covered by the readonly grant.
        let err = registry
            .call(
                "agent",
                "widgets.add_widget",
                &Json::obj(vec![("kind", Json::s("clock"))]),
                CallOptions::default(),
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "permission_denied");
        assert!(registry
            .audit_log()
            .iter()
            .any(|a| a.action_id == "widgets.add_widget"));
    }

    #[test]
    fn search_host_scoped_to_granted_roots_only() {
        let base = std::env::temp_dir().join(format!(
            "crabby-agent-search-scope-test-{}",
            std::process::id()
        ));
        let root = base.join("granted");
        let vault = root.join("vault");
        let outside = base.join("outside");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("quarterly-report.txt"), "x").unwrap();
        std::fs::write(vault.join("vault-secret-plan.txt"), "x").unwrap();
        std::fs::write(outside.join("outside-report.txt"), "x").unwrap();
        std::fs::write(root.join("credentials.json"), "{}").unwrap();

        let mut registry = Registry::new();
        registry.register(Box::new(SearchApp::host_scoped(
            std::slice::from_ref(&root),
            std::slice::from_ref(&vault),
            false,
            1_797_372_330,
        )));
        registry.grant("search.query");
        registry.grant("search.providers");
        let query = |registry: &mut Registry, text: &str| {
            registry
                .call(
                    "agent",
                    "search.query",
                    &Json::obj(vec![("text", Json::s(text)), ("limit", Json::Num(20.0))]),
                    CallOptions::default(),
                    1_797_372_330,
                )
                .unwrap()
                .to_string_compact()
        };
        let hits = query(&mut registry, "report");
        assert!(hits.contains("quarterly-report.txt"), "{hits}");
        assert!(!hits.contains("outside-report.txt"), "{hits}");
        let vault_hits = query(&mut registry, "vault-secret-plan");
        assert!(
            !vault_hits.contains("vault-secret-plan.txt"),
            "{vault_hits}"
        );
        let cred_hits = query(&mut registry, "credentials");
        assert!(!cred_hits.contains("credentials.json"), "{cred_hits}");
        // Installed-apps inventory is opt-in: absent by default.
        let providers = registry
            .call(
                "agent",
                "search.providers",
                &Json::obj(vec![]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap()
            .to_string_compact();
        assert!(!providers.contains("Installed apps"), "{providers}");
        assert!(providers.contains("Files"), "{providers}");

        // No granted roots: no file names at all, catalog still answers.
        let mut unscoped = Registry::new();
        unscoped.register(Box::new(SearchApp::host_scoped(
            &[],
            &[],
            false,
            1_797_372_330,
        )));
        unscoped.grant("search.query");
        let hits = query(&mut unscoped, "report");
        assert!(!hits.contains("quarterly-report.txt"), "{hits}");
        let hits = query(&mut unscoped, "terminal");
        assert!(hits.contains("Crabby Terminal"), "{hits}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn settings_sensitive_gate_through_registry() {
        let mut registry = registry_with("settings.*");
        // Plan is readable and flags the sensitive key.
        let plan = registry
            .call(
                "agent",
                "settings.plan_set",
                &Json::obj(vec![
                    ("id", Json::s("privacy.camera")),
                    ("value", Json::s("on")),
                ]),
                CallOptions::default(),
                1,
            )
            .unwrap();
        assert!(plan.to_string_compact().contains("sensitive"));
        // Granted but unconfirmed: host confirmation still gates.
        let err = registry
            .call(
                "agent",
                "settings.set",
                &Json::obj(vec![
                    ("id", Json::s("privacy.camera")),
                    ("value", Json::s("on")),
                ]),
                CallOptions::default(),
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "needs_confirmation");
        // Agent-supplied authority in args is rejected outright.
        for key in ["actor", "permissions", "confirmed"] {
            let err = registry
                .call(
                    "agent",
                    "settings.set",
                    &Json::obj(vec![
                        ("id", Json::s("privacy.camera")),
                        ("value", Json::s("on")),
                        (key, Json::Bool(true)),
                    ]),
                    CallOptions::default(),
                    1,
                )
                .unwrap_err();
            assert_eq!(err.code(), "invalid_input", "{key}");
        }
        // Unknown id is explicit.
        let err = registry
            .call(
                "agent",
                "settings.get",
                &Json::obj(vec![("id", Json::s("no.such.id"))]),
                CallOptions::default(),
                1,
            )
            .unwrap_err();
        assert!(err.to_string().contains("no such setting"), "{err}");
        // settings.set is host-confirmation-only: even trusted
        // client-asserted confirmation does not suffice.
        registry.set_trust_client_confirmation(true);
        let err = registry
            .call(
                "agent",
                "settings.set",
                &Json::obj(vec![
                    ("id", Json::s("privacy.camera")),
                    ("value", Json::s("on")),
                ]),
                CallOptions {
                    dry_run: false,
                    confirmed: true,
                },
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "needs_confirmation");
        // Host prompt approval lands.
        registry.set_prompt(Box::new(|_| true));
        registry
            .call(
                "agent",
                "settings.set",
                &Json::obj(vec![
                    ("id", Json::s("privacy.camera")),
                    ("value", Json::s("on")),
                ]),
                CallOptions {
                    dry_run: false,
                    confirmed: true,
                },
                1,
            )
            .unwrap();
        let got = registry
            .call(
                "agent",
                "settings.get",
                &Json::obj(vec![("id", Json::s("privacy.camera"))]),
                CallOptions::default(),
                1,
            )
            .unwrap();
        assert!(got.to_string_compact().contains("\"sensitive\":true"));
        assert!(got.to_string_compact().contains("\"value\":\"on\""));
    }

    #[test]
    fn wm_and_shell_window_share_one_persisted_model() {
        use crabby_shell::shell_surfaces::{WindowAction, WindowSurface};
        let dir = std::env::temp_dir().join(format!("crabby-wm-shared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Seed through the shell surface (GUI launch path).
        let mut seed = WindowSurface::load(&dir);
        seed.apply(
            WindowAction::AddWindow {
                id: 11,
                title: "Files".into(),
                app: "crabbyfiles".into(),
                workspace: Some(0),
            },
            false,
        );
        drop(seed);
        let mut registry = Registry::new();
        registry.register(Box::new(WmApp::from_surface(WindowSurface::load(&dir))));
        registry.grant("wm.*");
        registry.set_trust_client_confirmation(true);
        let listed = registry
            .call(
                "agent",
                "wm.list_windows",
                &Json::obj(vec![]),
                CallOptions::default(),
                1,
            )
            .unwrap()
            .to_string_compact();
        assert!(listed.contains("Files"), "{listed}");
        // wm.* mutation commits back to the shared session.
        registry
            .call(
                "agent",
                "wm.set_state",
                &Json::obj(vec![
                    ("id", Json::Num(11.0)),
                    ("state", Json::s("minimized")),
                ]),
                CallOptions {
                    dry_run: false,
                    confirmed: true,
                },
                2,
            )
            .unwrap();
        let surface = WindowSurface::load(&dir);
        assert!(surface.get(11).unwrap().minimized);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_journal_undo_redo_through_registry() {
        let mut registry = registry_with("settings.*");
        registry.set_trust_client_confirmation(true);
        // settings.set is host-confirmation-only: client-asserted
        // confirmation alone is refused (see
        // settings_sensitive_gate_through_registry), so the
        // journal flow needs the host prompt approval.
        registry.set_prompt(Box::new(|_| true));
        let confirmed = CallOptions {
            dry_run: false,
            confirmed: true,
        };
        let before = registry
            .call(
                "agent",
                "settings.get",
                &Json::obj(vec![("id", Json::s("display.night_light"))]),
                CallOptions::default(),
                1,
            )
            .unwrap()
            .to_string_compact();
        let target = if before.contains("\"value\":\"on\"") {
            "off"
        } else {
            "on"
        };
        registry
            .call(
                "agent",
                "settings.set",
                &Json::obj(vec![
                    ("id", Json::s("display.night_light")),
                    ("value", Json::s(target)),
                ]),
                confirmed,
                2,
            )
            .unwrap();
        let history = registry
            .call(
                "agent",
                "settings.history",
                &Json::obj(vec![]),
                CallOptions::default(),
                3,
            )
            .unwrap()
            .to_string_compact();
        assert!(history.contains("display.night_light"), "{history}");
        assert!(history.contains("\"can_undo\":true"), "{history}");
        registry
            .call(
                "agent",
                "settings.undo_change",
                &Json::obj(vec![]),
                confirmed,
                4,
            )
            .unwrap();
        let after_undo = registry
            .call(
                "agent",
                "settings.get",
                &Json::obj(vec![("id", Json::s("display.night_light"))]),
                CallOptions::default(),
                5,
            )
            .unwrap()
            .to_string_compact();
        assert_eq!(
            after_undo.contains("\"value\":\"on\""),
            before.contains("\"value\":\"on\"")
        );
        registry
            .call(
                "agent",
                "settings.redo_change",
                &Json::obj(vec![]),
                confirmed,
                6,
            )
            .unwrap();
        let after_redo = registry
            .call(
                "agent",
                "settings.get",
                &Json::obj(vec![("id", Json::s("display.night_light"))]),
                CallOptions::default(),
                7,
            )
            .unwrap()
            .to_string_compact();
        assert!(
            after_redo.contains(&format!("\"value\":\"{target}\"")),
            "{after_redo}"
        );
    }

    #[test]
    fn shell_subset_has_no_lock_or_login_verb() {
        // Auth/login/lock adapters live in crate::auth_status
        // (read-only status; control verbs unavailable there).
        // This shell subset must not grow its own copies.
        let registry = registry_with("*");
        let ids: Vec<String> = registry
            .descriptors()
            .iter()
            .map(|(d, _, _)| d.id.clone())
            .collect();
        for id in &ids {
            let lower = id.to_ascii_lowercase();
            assert!(
                !lower.starts_with("lock.") && !lower.starts_with("login."),
                "lock/login must not be registered by shell_apps: {id}"
            );
            for verb in ["unlock", "login", "submit_credential", "switch_user"] {
                assert!(
                    !lower.contains(verb),
                    "forbidden verb {verb} in registered action {id}"
                );
            }
            // Recovery execute/restore/reset/write stay unregistered.
            for verb in [
                "recovery.execute",
                "recovery.restore",
                "recovery.reset",
                "recovery.write",
            ] {
                assert!(
                    !lower.starts_with(verb),
                    "sealed recovery verb registered: {id}"
                );
            }
        }
    }

    #[test]
    fn schemas_carry_no_authority_keys() {
        let registry = registry_with("*");
        for (desc, _, _) in registry.descriptors() {
            let schema = desc.input_schema.to_string_compact();
            for key in ["\"actor\"", "\"permissions\"", "\"confirmed\""] {
                assert!(
                    !schema.contains(key),
                    "{} schema must not carry {key}",
                    desc.id
                );
            }
        }
    }

    #[test]
    fn notifications_schedules_and_list_redacted_dispatch() {
        // Catalog gate: every advertised notifications verb
        // dispatches with a real schema, including the
        // metadata-only list_redacted read.
        let mut registry = registry_with("*");
        registry.set_trust_client_confirmation(true);
        let confirmed = CallOptions {
            dry_run: false,
            confirmed: true,
        };
        let descriptors = registry.descriptors();
        let ids: Vec<&str> = descriptors.iter().map(|(d, _, _)| d.id.as_str()).collect();
        assert!(ids.contains(&"notifications.list_redacted"));
        let redacted = descriptors
            .iter()
            .find(|(d, _, _)| d.id == "notifications.list_redacted")
            .map(|(d, _, _)| d)
            .unwrap();
        assert!(!redacted.mutates && redacted.sensitive);
        let redacted_out = registry
            .call(
                "agent",
                "notifications.list_redacted",
                &Json::obj(vec![]),
                CallOptions::default(),
                1,
            )
            .unwrap();
        let redacted_text = redacted_out.to_string_compact();
        assert!(redacted_text.contains("\"notifications\""));
        assert!(!redacted_text.contains("\"title\""));
        assert!(!redacted_text.contains("\"body\""));
        for verb in [
            "notifications.list_schedules",
            "notifications.upsert_schedule",
            "notifications.remove_schedule",
        ] {
            assert!(ids.contains(&verb), "missing {verb}");
        }
        let list = descriptors
            .iter()
            .find(|(d, _, _)| d.id == "notifications.list_schedules")
            .map(|(d, _, _)| d)
            .unwrap();
        assert!(!list.mutates && list.sensitive);
        let upsert = descriptors
            .iter()
            .find(|(d, _, _)| d.id == "notifications.upsert_schedule")
            .map(|(d, _, _)| d)
            .unwrap();
        assert!(upsert.mutates);
        assert!(upsert
            .input_schema
            .to_string_compact()
            .contains("\"start_min\""));
        registry
            .call(
                "agent",
                "notifications.upsert_schedule",
                &Json::obj(vec![
                    ("name", Json::s("Work")),
                    ("mode", Json::s("focus")),
                    ("days", Json::Num(31.0)),
                    ("start_min", Json::Num(540.0)),
                    ("end_min", Json::Num(1020.0)),
                ]),
                confirmed,
                1,
            )
            .unwrap();
        let listed = registry
            .call(
                "agent",
                "notifications.list_schedules",
                &Json::obj(vec![]),
                CallOptions::default(),
                1,
            )
            .unwrap();
        assert!(listed.to_string_compact().contains("\"name\":\"Work\""));
        // Invalid mode / out-of-range minutes are typed errors,
        // never a silent schedule.
        for args in [
            Json::obj(vec![
                ("name", Json::s("Bad")),
                ("mode", Json::s("off")),
                ("days", Json::Num(31.0)),
                ("start_min", Json::Num(540.0)),
                ("end_min", Json::Num(1020.0)),
            ]),
            Json::obj(vec![
                ("name", Json::s("Bad")),
                ("mode", Json::s("dnd")),
                ("days", Json::Num(31.0)),
                ("start_min", Json::Num(1440.0)),
                ("end_min", Json::Num(1020.0)),
            ]),
        ] {
            let err = registry
                .call(
                    "agent",
                    "notifications.upsert_schedule",
                    &args,
                    confirmed,
                    1,
                )
                .unwrap_err();
            assert_eq!(err.code(), "invalid_input");
        }
        let removed = registry
            .call(
                "agent",
                "notifications.remove_schedule",
                &Json::obj(vec![("name", Json::s("work"))]),
                confirmed,
                1,
            )
            .unwrap();
        assert!(removed.to_string_compact().contains("\"removed\":true"));
    }

    #[test]
    fn denied_and_unavailable_paths_are_honest() {
        let mut registry = registry_with("*");
        registry.set_trust_client_confirmation(true);
        let confirmed = CallOptions {
            dry_run: false,
            confirmed: true,
        };
        // Screenshot permission is off in the adapter.
        let err = registry
            .call(
                "agent",
                "shell.request_screenshot",
                &Json::obj(vec![]),
                confirmed,
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "permission_denied");
        // Wm close is host-confirmation-only: trusted client
        // confirmation does not approve it (and the adapter
        // permission is off besides).
        let err = registry
            .call(
                "agent",
                "wm.close",
                &Json::obj(vec![("id", Json::Num(1.0))]),
                confirmed,
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "needs_confirmation");
        // Unknown action is typed, not a panic.
        let err = registry
            .call(
                "agent",
                "settings.explode",
                &Json::obj(vec![]),
                confirmed,
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "unknown_action");
        // Widget mutation round-trip through the bus.
        let added = registry
            .call(
                "agent",
                "widgets.add_widget",
                &Json::obj(vec![("kind", Json::s("clock"))]),
                confirmed,
                1,
            )
            .unwrap();
        assert!(added.to_string_compact().contains("\"id\":1"));
    }

    #[test]
    fn search_overlay_is_sensitive_and_grouped() {
        // Settings labels/links + installed-apps inventory:
        // readonly must refuse, explicit grant returns groups.
        let mut registry = registry_with("readonly");
        let err = registry
            .call(
                "agent",
                "shell.search_overlay",
                &Json::obj(vec![("query", Json::s("brightness"))]),
                CallOptions::default(),
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "permission_denied");

        let mut registry = registry_with("*");
        let result = registry
            .call(
                "agent",
                "shell.search_overlay",
                &Json::obj(vec![("query", Json::s("brightness"))]),
                CallOptions::default(),
                1,
            )
            .unwrap()
            .to_string_compact();
        assert!(result.contains("\"kind\":\"settings\""), "{result}");
        assert!(result.contains("settings://"), "{result}");
        // No setting values, recents, or exec strings leak.
        assert!(!result.contains("\"kind\":\"recents\""), "{result}");
        // Unknown filter is typed input error, not a panic.
        let err = registry
            .call(
                "agent",
                "shell.search_overlay",
                &Json::obj(vec![
                    ("query", Json::s("brightness")),
                    ("filter", Json::s("nope")),
                ]),
                CallOptions::default(),
                1,
            )
            .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
    }

    #[test]
    fn search_explain_facets_grouped_wiring() {
        let mut registry = Registry::new();
        registry.register(Box::new(SearchApp::host_scoped(
            &[],
            &[],
            false,
            1_797_372_330,
        )));
        // explain echoes only caller text: readonly covers it.
        // facets/query_grouped disclose results like query:
        // sensitive, readonly must refuse.
        registry.grant("readonly");
        let explained = registry
            .call(
                "agent",
                "search.explain",
                &Json::obj(vec![("text", Json::s("file:report -draft ext:pdf"))]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap()
            .to_string_compact();
        assert!(explained.contains("\"scope\":\"File\""), "{explained}");
        assert!(explained.contains("draft"), "{explained}");
        assert!(explained.contains("\"key\":\"ext\""), "{explained}");
        for action in [
            "search.facets",
            "search.query_grouped",
            "search.explain_query",
        ] {
            let err = registry
                .call(
                    "agent",
                    action,
                    &Json::obj(vec![("text", Json::s("terminal"))]),
                    CallOptions::default(),
                    1_797_372_330,
                )
                .unwrap_err();
            assert_eq!(err.code(), "permission_denied", "{action}");
        }
        registry.grant("search.facets");
        registry.grant("search.query_grouped");
        registry.grant("search.explain_query");
        let facets = registry
            .call(
                "agent",
                "search.facets",
                &Json::obj(vec![("text", Json::s("terminal"))]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap()
            .to_string_compact();
        // All six categories present, zeros included.
        for cat in [
            "App",
            "File",
            "Setting",
            "Action",
            "Calculator",
            "Clipboard",
        ] {
            assert!(
                facets.contains(&format!("\"category\":\"{cat}\"")),
                "{facets}"
            );
        }
        let grouped = registry
            .call(
                "agent",
                "search.query_grouped",
                &Json::obj(vec![
                    ("text", Json::s("terminal")),
                    ("page_size", Json::Num(1.0)),
                ]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap()
            .to_string_compact();
        assert!(grouped.contains("Crabby Terminal"), "{grouped}");
        assert!(grouped.contains("\"groups\""), "{grouped}");
        assert!(grouped.contains("\"next_offset\""), "{grouped}");
        // Typo with no matches (file scope, no granted roots)
        // suggests corrections from catalog titles.
        let typo = registry
            .call(
                "agent",
                "search.query_grouped",
                &Json::obj(vec![("text", Json::s("file:terminl"))]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap()
            .to_string_compact();
        assert!(typo.contains("\"correction\":\"Terminal\""), "{typo}");
        // explain_query: diagnostics + relaxations for a
        // broken operator, counts for a matching query.
        let broken = registry
            .call(
                "agent",
                "search.explain_query",
                &Json::obj(vec![("text", Json::s("report exts:pdf"))]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap()
            .to_string_compact();
        assert!(broken.contains("misspelled operator"), "{broken}");
        assert!(broken.contains("report ext:pdf"), "{broken}");
        assert!(broken.contains("\"relaxations\""), "{broken}");
        let ok = registry
            .call(
                "agent",
                "search.explain_query",
                &Json::obj(vec![("text", Json::s("terminal"))]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap()
            .to_string_compact();
        assert!(ok.contains("\"result_count\""), "{ok}");
        assert!(!ok.contains("misspelled operator"), "{ok}");
        // Over-long explain text refuses instead of echoing.
        let long = "x".repeat(crabby_search::agent::MAX_QUERY_CHARS + 1);
        let err = registry
            .call(
                "agent",
                "search.explain",
                &Json::obj(vec![("text", Json::s(long))]),
                CallOptions::default(),
                1_797_372_330,
            )
            .unwrap_err();
        assert_eq!(err.code(), "invalid_input");
    }

    fn settings_app(can_read: bool) -> SettingsApp {
        let mut settings = crabby_shell::settings::Settings::default();
        settings.agent_access = true;
        SettingsApp::new(crabby_shell::settings::AgentApi::new(
            settings,
            crabby_shell::settings::Snapshot::default(),
            crabby_shell::settings::AgentPermissions {
                can_read,
                can_write: true,
                require_confirmation: true,
            },
        ))
    }

    #[test]
    fn settings_gates_classification_and_read_refusals() {
        // plan_set/plan_reset are sensitive reads; set/reset/
        // import and shell bundle mutations are
        // host-confirmation-only, and copy says so.
        for name in ["plan_set", "plan_reset"] {
            assert!(is_sensitive("settings", name), "{name}");
        }
        for (app, name) in [
            ("settings", "set"),
            ("settings", "reset"),
            ("settings", "import"),
            ("shell", "apply_settings_import"),
            ("shell", "rollback_settings_import"),
            ("shell", "apply_profile_migration"),
        ] {
            assert!(is_host_confirmation_only(app, name), "{app}.{name}");
        }
        let app = settings_app(true);
        let set = app
            .descriptors()
            .into_iter()
            .find(|d| d.name == "set")
            .unwrap();
        assert!(set.host_confirmation_only);
        assert!(
            set.description.contains("host confirmation only"),
            "{}",
            set.description
        );
        assert!(
            set.description.contains("non-persisting"),
            "{}",
            set.description
        );

        // can_read=false refuses search/history/export/audit/
        // plan_import before touching disk state.
        let mut app = settings_app(false);
        for (action, args) in [
            ("search", Json::obj(vec![("query", Json::s("theme"))])),
            ("history", Json::obj(vec![])),
            ("export", Json::obj(vec![])),
            ("audit", Json::obj(vec![])),
            (
                "plan_import",
                Json::obj(vec![(
                    "text",
                    Json::s("personalization.theme = \"dark\"\n"),
                )]),
            ),
        ] {
            let err = app.call(action, &args, false, 1).err().unwrap();
            assert_eq!(err.code(), "permission_denied", "{action}: {err}");
        }
    }

    #[test]
    fn migration_plan_json_names_follow_through() {
        // Regression: shell.plan_settings_import named only
        // document actions, never the applet resync/clear
        // modules or system-batch steps a confirmed apply
        // would run. The JSON must name them (ids only), and
        // say resync_enabled:false for a stored-only host.
        let plan = crabby_shell::settings_migration::MigrationPlan {
            actions: Vec::new(),
            conflicts: Vec::new(),
            refused: Vec::new(),
            warnings: Vec::new(),
            unchanged: 0,
            per_page: Default::default(),
            blocked: false,
            requires_confirmation: true,
        };
        let follow = crabby_shell::agent::SettingsImportFollowThroughPlan {
            resync_enabled: true,
            applet_resync_modules: vec!["fonts".into()],
            applet_clear_modules: vec!["advanced".into()],
            system_batch_plan: vec![crabby_shell::settings_bundle::ImportSystemStep {
                id: "host.gaming",
                gated: true,
                unplannable: None,
            }],
        };
        let text = migration_plan_json(&plan, &follow).to_string_compact();
        assert!(text.contains("\"resync_enabled\":true"), "{text}");
        assert!(
            text.contains("\"applet_resync_modules\":[\"fonts\"]"),
            "{text}"
        );
        assert!(
            text.contains("\"applet_clear_modules\":[\"advanced\"]"),
            "{text}"
        );
        assert!(text.contains("\"id\":\"host.gaming\""), "{text}");
        assert!(text.contains("\"gated\":true"), "{text}");

        let follow = crabby_shell::agent::SettingsImportFollowThroughPlan::default();
        let text = migration_plan_json(&plan, &follow).to_string_compact();
        assert!(text.contains("\"resync_enabled\":false"), "{text}");
        assert!(text.contains("store only"), "{text}");
    }

    #[test]
    fn settings_import_result_surfaces_stored_but_not_applied() {
        use crabby_shell::settings_bundle::ImportResyncOutcome;
        let resync = vec![
            ImportResyncOutcome {
                module: "fonts".into(),
                ok: true,
                note: "fonts: backend state applied".into(),
            },
            ImportResyncOutcome {
                module: "speech".into(),
                ok: false,
                note: "speech: backend resync failed: corrupt state; imported values are \
                       stored in settings but not applied to the applet backend"
                    .into(),
            },
        ];
        // Core system batch: an applied step, a stored-only
        // host surface, and a partial — only the applied one
        // may read as applied.
        use crabby_shell::settings_apply_engine::{BatchReport, StepOutcome, StepReport};
        use crabby_shell::settings_bundle::ImportSystemStep;
        let plan = vec![
            ImportSystemStep {
                id: "power.sleep",
                gated: false,
                unplannable: None,
            },
            ImportSystemStep {
                id: "host.gaming",
                gated: true,
                unplannable: None,
            },
            ImportSystemStep {
                id: "host.sound",
                gated: true,
                unplannable: None,
            },
        ];
        let report = BatchReport {
            dry_run: false,
            steps: vec![
                StepReport {
                    id: "power.sleep",
                    label: "Sleep".into(),
                    outcome: StepOutcome::Applied {
                        via: "gsettings",
                        verified: true,
                    },
                },
                StepReport {
                    id: "host.gaming",
                    label: "gaming host surface".into(),
                    outcome: StepOutcome::StoredOnly {
                        reason: "corrupt override".into(),
                    },
                },
                StepReport {
                    id: "host.sound",
                    label: "sound host surface".into(),
                    outcome: StepOutcome::Partial {
                        detail: "mono applied, EQ refused".into(),
                    },
                },
            ],
        };
        let text = settings_import_result(3, 1, &resync, &plan, &Ok(report)).to_string_compact();
        assert!(text.contains("\"changed\":3"), "{text}");
        assert!(text.contains("\"refused\":1"), "{text}");
        assert!(text.contains("\"applet_resync_failed\":1"), "{text}");
        assert!(
            text.contains("\"stored_but_not_applied\":[\"speech\"]"),
            "{text}"
        );
        assert!(text.contains("\"module\":\"fonts\""), "{text}");
        assert!(text.contains("\"ok\":false"), "{text}");
        assert!(text.contains("not applied to the applet backend"), "{text}");
        assert!(
            text.contains("\"system_not_applied\":[\"host.gaming\",\"host.sound\"]"),
            "{text}"
        );
        assert!(text.contains("stored only (corrupt override)"), "{text}");
        assert!(text.contains("partially applied"), "{text}");
        assert!(text.contains("\"system_batch_refused\":null"), "{text}");
        // Batch refused before running: every planned step is
        // named not-applied, no step outcomes fabricated.
        let text = settings_import_result(
            3,
            0,
            &[],
            &plan,
            &Err("batch has 200 steps (max 128)".to_string()),
        )
        .to_string_compact();
        assert!(text.contains("\"system_batch_steps\":[]"), "{text}");
        assert!(
            text.contains(
                "\"system_not_applied\":[\"power.sleep\",\"host.gaming\",\"host.sound\"]"
            ),
            "{text}"
        );
        assert!(
            text.contains("system batch refused") || text.contains("max 128"),
            "{text}"
        );
        // No resync/batch needed: empty lists, zero failures —
        // never a fabricated module or step.
        let empty = BatchReport::default();
        let text = settings_import_result(1, 0, &[], &[], &Ok(empty)).to_string_compact();
        assert!(text.contains("\"applet_resync\":[]"), "{text}");
        assert!(text.contains("\"applet_resync_failed\":0"), "{text}");
        assert!(text.contains("\"stored_but_not_applied\":[]"), "{text}");
        assert!(text.contains("\"system_batch_steps\":[]"), "{text}");
        assert!(text.contains("\"system_not_applied\":[]"), "{text}");
        // Descriptor copy matches the resync + batch behavior.
        let app = settings_app(true);
        let import = app
            .descriptors()
            .into_iter()
            .find(|d| d.name == "import")
            .unwrap();
        assert!(
            import.description.contains("stored-but-not-applied"),
            "{}",
            import.description
        );
        assert!(
            import.description.contains("core system batch"),
            "{}",
            import.description
        );
        assert!(import.description.contains("sensitive keys refused"));
        let plan_import = app
            .descriptors()
            .into_iter()
            .find(|d| d.name == "plan_import")
            .unwrap();
        assert!(
            plan_import.description.contains("core system batch"),
            "{}",
            plan_import.description
        );
    }

    #[test]
    fn settings_sensitive_undo_token_redacted_and_restores() {
        let mut app = settings_app(true);
        let outcome = app
            .call(
                "set",
                &Json::obj(vec![
                    ("id", Json::s("privacy.camera")),
                    ("value", Json::s("on")),
                ]),
                true,
                1,
            )
            .unwrap();
        let token = outcome.undo.unwrap();
        assert!(
            token.description.contains("redacted"),
            "{}",
            token.description
        );
        assert!(!token.description.contains("off"), "{}", token.description);
        assert!(token.payload.get("previous").is_none());
        assert!(token.payload.get("key").is_some());
        // Undo still restores via the server-side stash.
        app.undo(&token, 2).unwrap();
        assert!(!app.api.settings.camera);
    }

    #[test]
    fn dirty_persist_preserves_gui_and_import_changes() {
        // Baseline at adapter load; GUI then changes volume on
        // disk, agent changes theme in memory. Dirty diff is
        // theme only, so merging onto the GUI document keeps
        // the GUI volume instead of clobbering it with the
        // stale in-memory value.
        let mut baseline_settings = crabby_shell::settings::Settings::default();
        baseline_settings.agent_access = true;
        let baseline = baseline_settings.to_config();
        let mut current_settings = baseline_settings.clone();
        current_settings.theme = "dark".into();
        let dirty = dirty_config(&baseline, &current_settings.to_config());
        let dirty_keys: Vec<String> = dirty.flatten().into_iter().map(|(k, _)| k).collect();
        assert_eq!(dirty_keys, ["personalization.theme"]);
        let mut gui_doc = baseline.clone();
        gui_doc.set("sound.volume_pct", foundation::ConfigValue::Integer(80));
        gui_doc.set(
            "ext.gaming.game.mode",
            foundation::ConfigValue::String("on".into()),
        );
        gui_doc.merge(&dirty);
        assert_eq!(gui_doc.get_int("sound.volume_pct"), Some(80));
        assert_eq!(gui_doc.get_string("personalization.theme"), Some("dark"));
        assert_eq!(gui_doc.get_string("ext.gaming.game.mode"), Some("on"));
    }

    #[test]
    fn shell_empty_bundle_verbs_unavailable_not_empty_document() {
        let mut app = ShellApp::empty();
        for name in [
            "export_settings_bundle",
            "plan_settings_import",
            "apply_settings_import",
            "rollback_settings_import",
            "apply_profile_migration",
        ] {
            let d = app
                .descriptors()
                .into_iter()
                .find(|d| d.name == name)
                .unwrap();
            assert!(!d.available, "{name}");
            assert!(
                d.description.contains("unavailable"),
                "{name}: {}",
                d.description
            );
        }
        let err = app
            .call("export_settings_bundle", &Json::obj(vec![]), false, 1)
            .err()
            .unwrap();
        assert_eq!(err.code(), "not_available");
    }

    #[test]
    fn firewall_wrong_typed_options_fail_closed_not_allow() {
        // Regression: action:123 (or a typo like "blok") used to
        // plan an ALLOW rule; enabled:"yes" used to mean false.
        use crabby_firewall::Permission;
        let mut app = FirewallApp::new(
            crabby_firewall::AgentSession::new(
                "agent",
                [
                    Permission::Read,
                    Permission::CreateRule,
                    Permission::DeleteRule,
                    Permission::ToggleFirewall,
                ],
            ),
            crabby_firewall::Snapshot::default(),
        );
        for (action, args) in [
            (
                "create_rule",
                Json::obj(vec![
                    ("name", Json::s("x")),
                    ("port", Json::Num(22.0)),
                    ("action", Json::Num(123.0)),
                ]),
            ),
            (
                "create_rule",
                Json::obj(vec![
                    ("name", Json::s("x")),
                    ("port", Json::Num(22.0)),
                    ("action", Json::s("blok")),
                ]),
            ),
            (
                "create_rule",
                Json::obj(vec![
                    ("name", Json::s("x")),
                    ("port", Json::Num(22.0)),
                    ("action", Json::s("block")),
                    ("direction", Json::Bool(true)),
                ]),
            ),
            ("set_enabled", Json::obj(vec![("enabled", Json::s("yes"))])),
            (
                "set_rule_enabled",
                Json::obj(vec![("id", Json::s("r1")), ("enabled", Json::Num(1.0))]),
            ),
        ] {
            let err = app.call(action, &args, true, 1).err().unwrap();
            assert_eq!(err.code(), "invalid_input", "{action} {args:?}");
        }
    }

    #[test]
    fn search_wrong_typed_private_mode_fail_closed() {
        // private_mode:"yes" used to run with private mode off.
        let mut app = SearchApp::empty();
        for (action, args) in [
            (
                "federation_plan",
                Json::obj(vec![
                    ("text", Json::s("x")),
                    ("private_mode", Json::s("yes")),
                ]),
            ),
            (
                "plan_history_forget",
                Json::obj(vec![("scope", Json::Num(1.0))]),
            ),
        ] {
            let err = app.call(action, &args, false, 1).err().unwrap();
            assert_eq!(err.code(), "invalid_input", "{action}");
        }
    }
}
