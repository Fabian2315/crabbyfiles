//! Integration tests: grants/denial, confirmation, dry-run,
//! undo ids, MCP dispatch, and authenticated IPC.

use std::path::PathBuf;

use crabby_agent::bus::CallOptions;
use crabby_agent::{ipc, mcp, Host, HostOptions, Json, Registry, SessionId};

fn temp_workspace(name: &str) -> PathBuf {
    let base =
        std::env::temp_dir().join(format!("crabby-agent-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("workspace/docs")).unwrap();
    std::fs::write(base.join("workspace/docs/report.txt"), b"quarterly").unwrap();
    std::fs::write(base.join("outside.txt"), b"secret").unwrap();
    base
}

fn registry(base: &PathBuf, grants: &[&str]) -> Registry {
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        allow_trash: true,
        grants: grants.iter().map(|g| g.to_string()).collect(),
        trust_client_confirmation: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    opts.build_registry().unwrap()
}

fn host(base: &PathBuf, grants: &[&str]) -> (Host, SessionId) {
    // Same options as `registry` (including the deprecated
    // trust flag): the host gate must ignore caller-asserted
    // confirmation regardless.
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        allow_trash: true,
        grants: grants.iter().map(|g| g.to_string()).collect(),
        trust_client_confirmation: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    let mut host = opts.build_host().unwrap();
    let session = opts.open_session(&mut host).unwrap();
    (host, session)
}

fn args(pairs: Vec<(&str, Json)>) -> Json {
    Json::obj(pairs)
}

#[test]
fn deny_by_default_and_grant_scoping() {
    let base = temp_workspace("deny");
    let root = base.join("workspace");
    let mut reg = registry(&base, &[]); // no grants at all
    let err = reg
        .call(
            "test",
            "files.list",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    // Denial is audited.
    assert_eq!(reg.audit_log().len(), 1);
    assert_eq!(reg.audit_log()[0].outcome.label(), "denied");

    // Readonly grant: reads pass, mutations still denied.
    let mut reg = registry(&base, &["readonly"]);
    assert!(reg
        .call(
            "test",
            "calculator.evaluate",
            &args(vec![("expression", Json::s("2+2"))]),
            CallOptions::default(),
            100,
        )
        .is_ok());
    let err = reg
        .call(
            "test",
            "clock.add_alarm",
            &args(vec![
                ("label", Json::s("Gym")),
                ("hour", Json::Num(7.0)),
                ("minute", Json::Num(0.0)),
            ]),
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn confirmation_dry_run_undo_and_escape_denial() {
    let base = temp_workspace("flow");
    let root = base.join("workspace");
    let src = root.join("docs/report.txt");
    let dest = root.join("docs/copy.txt");
    let copy_args = args(vec![
        ("src", Json::s(src.to_string_lossy())),
        ("dest", Json::s(dest.to_string_lossy())),
    ]);
    let mut reg = registry(&base, &["readonly", "files.copy"]);

    // Dry-run plans without touching disk.
    let plan = reg
        .call(
            "test",
            "files.copy",
            &copy_args,
            CallOptions {
                dry_run: true,
                ..Default::default()
            },
            100,
        )
        .unwrap();
    assert!(plan.get("plan").unwrap().as_str().unwrap().contains("Copy"));
    assert!(!dest.exists());

    // Unconfirmed mutation is refused with the plan attached.
    let err = reg
        .call(
            "test",
            "files.copy",
            &copy_args,
            CallOptions::default(),
            101,
        )
        .unwrap_err();
    assert_eq!(err.code(), "needs_confirmation");
    assert!(!dest.exists());

    // Confirmed copy succeeds and returns an undo id.
    let result = reg
        .call(
            "test",
            "files.copy",
            &copy_args,
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            102,
        )
        .unwrap();
    assert!(dest.exists());
    let undo_id = result.get("undo_id").unwrap().as_str().unwrap().to_string();

    // Undo trashes the copy; a second undo of the same id conflicts.
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(&undo_id))]),
        CallOptions {
            confirmed: true,
            ..Default::default()
        },
        103,
    )
    .unwrap();
    assert!(!dest.exists());
    let err = reg
        .call(
            "test",
            "bus.undo",
            &args(vec![("undo_id", Json::s(&undo_id))]),
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            104,
        )
        .unwrap_err();
    assert_eq!(err.code(), "conflict");

    // Escaping the granted root is denied by the core policy.
    let err = reg
        .call(
            "test",
            "files.read_text",
            &args(vec![(
                "path",
                Json::s(root.join("../outside.txt").to_string_lossy()),
            )]),
            CallOptions::default(),
            105,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    // Every attempt audited, in order.
    let outcomes: Vec<&str> = reg.audit_log().iter().map(|e| e.outcome.label()).collect();
    assert_eq!(
        outcomes,
        vec![
            "dry_run",
            "denied",
            "completed",
            "completed",
            "failed",
            "denied"
        ]
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn client_confirmation_not_trusted_by_default() {
    let base = temp_workspace("trust");
    let mut reg = registry(&base, &["clock.*"]);
    reg.set_trust_client_confirmation(false);
    // confirmed:true from the client alone must not approve.
    let err = reg
        .call(
            "test",
            "clock.add_alarm",
            &args(vec![
                ("label", Json::s("Gym")),
                ("hour", Json::Num(7.0)),
                ("minute", Json::Num(0.0)),
            ]),
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "needs_confirmation");

    // Server-side prompt approval does.
    reg.set_prompt(Box::new(|p| {
        matches!(p.action_id.as_str(), "clock.add_alarm" | "bus.undo")
    }));
    let ok = reg
        .call(
            "test",
            "clock.add_alarm",
            &args(vec![
                ("label", Json::s("Gym")),
                ("hour", Json::Num(7.0)),
                ("minute", Json::Num(0.0)),
            ]),
            CallOptions::default(),
            101,
        )
        .unwrap();
    let undo_id = ok.get("undo_id").unwrap().as_str().unwrap().to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(undo_id))]),
        CallOptions::default(),
        102,
    )
    .unwrap();
    let alarms = reg
        .call(
            "test",
            "clock.list_alarms",
            &args(vec![]),
            CallOptions::default(),
            103,
        )
        .unwrap();
    assert_eq!(alarms.get("alarms").unwrap().as_arr().unwrap().len(), 0);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn suite_actions_and_registry_listing() {
    let base = temp_workspace("suite");
    let mut reg = registry(&base, &["readonly", "clipboard.add", "paint.clear"]);
    let actions = reg
        .call(
            "test",
            "bus.actions",
            &args(vec![]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    let list = actions.get("actions").unwrap().as_arr().unwrap();
    // bus.actions is granted-actions-only discovery: the full
    // 1293-action catalog stays host-side (registry.descriptors;
    // +4 Viewer Leap-2 verbs health/search_images/read_metadata/
    // analyze_image (read_color_profile was already counted,
    // now bus-reachable), +4 PDF Leap-2 verbs properties/list_links/follow_link/
    // goto_label (add_highlight was already counted as an extra),
    // 319 + 4 Text Editor whole-app verbs replace_all_regex/
    // sort_lines/trim_trailing_whitespace/document_stats,
    // +2 PDF list_attachments/extract_attachment, +1 Archive
    // health, +1 Image Viewer read_color_profile, +8 Mail
    // accounts/export/import/unsubscribe/invite/RSVP verbs,
    // +3 Media queue/next/previous,
    // +3 Recovery health/export/plan_retention, +4 Event Viewer
    // list_views/save_view/apply_view/describe, +1 files.health,
    // +1 paint.health), and
    // ungranted/sensitive/unavailable verbs are not disclosed
    // to this caller.
    // +11 Office Leap-1 verbs, +7 Calculator Leap-1 verbs,
    // +4 Backup Leap-1 verbs health/compare/gc_plan/retention_plan;
    // recount 2026-12-17 chief 22:11 EST: stale 414/422/435 pins
    // measured 439, +1 browser.retry_download and +3 Clock Leap-2
    // reads upcoming_alarms/city_transitions/focus_plan wired
    // here = 451, +4 Notes Leap-3 reminder verbs
    // list_reminders/set_reminder/clear_reminder/set_reminder_done
    // = 482; +16 Leap-6 facade verbs wired Leap-7 (browser 4,
    // mail 2, calendar 1, backup 8, store 1) = 500,
    // +4 Leap-7 facade verbs (browser.suggestions,
    // mail.run_vacation_trigger, calendar.task_dependencies,
    // store.host_conditions) = 504, +1 Leap-8 shell.search_overlay = 505,
    // +13 Leap-8 facade verbs (files checksum x2,
    // mail.sender_authentication, browser tab groups x10) = 518,
    // +18 Leap-9 facade verbs (files duplicates_find, browser
    // site permissions x5 incl. unavailable set_default_permission,
    // calendar scheduling x5, backup diff/dry-run x2, shell
    // privacy x5) = 536, +38 text/clock Leap-4 + Leap-10 +
    // quicksettings depth = 574, +27 Leap-11 +7 widgets #446
    // +4 login/lock #457 = 612, +15 Leap-12 planners and
    // +4 wm depth verbs auto-counted since = 631,
    // +14 Leap-13 planners (shell/search x4 auto-counted
    // since the 631 pin, dispatch now wired) = 645,
    // +18 Leap-14/Paint verbs (p1 x9 + shell/search x5
    // auto-counted since the 645 pin, dispatch now wired;
    // files/office/paint x4 new) = 739, +22 integrator
    // landing 2026-12-19 = 761, +11 Explorer reads union
    // = 1292 MEASURED 2026-12-19 five-branch union, +1
    // search.explain_query 2026-12-22 = 1293), and
    // ungranted/sensitive/unavailable verbs are not disclosed
    // to this caller.
    assert_eq!(reg.descriptors().len(), 1295);
    assert!(list.len() < 1295);
    assert!(list
        .iter()
        .all(|a| a.get("allowed").and_then(Json::as_bool) == Some(true)));
    let ids: Vec<&str> = list
        .iter()
        .filter_map(|a| a.get("id").and_then(Json::as_str))
        .collect();
    // Granted: readonly reads + the two explicit mutations +
    // bus.actions itself + bus.undo (a granted mutation exists).
    assert!(ids.contains(&"files.list"));
    assert!(ids.contains(&"clipboard.add"));
    assert!(ids.contains(&"bus.actions"));
    assert!(ids.contains(&"bus.undo"));
    assert!(ids.contains(&"bus.session"));
    // Not disclosed: ungranted mutation, sensitive status reads
    // (readonly excludes them), unavailable control verbs, and
    // bus.audit (sensitive, no explicit grant).
    assert!(!ids.contains(&"files.trash"));
    assert!(!ids.contains(&"auth.status"));
    assert!(!ids.contains(&"bus.audit"));
    assert!(list
        .iter()
        .all(|a| a.get("available").and_then(Json::as_bool) == Some(true)));
    // Host-side catalog (1293): auth/login/lock control verbs
    // are unavailable honest stubs; status verbs are sensitive
    // and excluded from `readonly`.
    for (desc, allowed, _) in reg.descriptors() {
        if desc.id.starts_with("auth.")
            || desc.id.starts_with("login.")
            || desc.id.starts_with("lock.")
        {
            let verb = desc.id.rsplit('.').next().unwrap_or("");
            if matches!(
                verb,
                "status" | "actions" | "policy" | "accessibility_tree" | "diagnostics"
            ) {
                assert!(desc.available, "{}", desc.id);
            } else {
                assert!(!desc.available && !allowed, "{}", desc.id);
            }
            if matches!(verb, "status" | "accessibility_tree" | "diagnostics") {
                assert!(desc.sensitive && !allowed, "{}", desc.id);
            }
        }
    }

    // Clipboard add (no confirmation needed) + undo.
    let added = reg
        .call(
            "test",
            "clipboard.add",
            &args(vec![("text", Json::s("hello bus"))]),
            CallOptions::default(),
            101,
        )
        .unwrap();
    let undo_id = added.get("undo_id").unwrap().as_str().unwrap().to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(undo_id))]),
        CallOptions {
            confirmed: true,
            ..Default::default()
        },
        102,
    )
    .unwrap();

    // Paint export denied: no export root beyond workspace root
    // is granted, and outside paths are refused. (Export root
    // defaults to the rw root here, so use an outside path.)
    let err = reg
        .call(
            "test",
            "paint.export",
            &args(vec![(
                "path",
                Json::s(base.join("evil.png").to_string_lossy()),
            )]),
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            103,
        )
        .unwrap_err();
    // paint.export itself is not granted under readonly+add+clear.
    assert_eq!(err.code(), "permission_denied");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn mcp_dispatch() {
    let base = temp_workspace("mcp");
    let (mut host, session) = host(&base, &["readonly"]);
    let init = Json::parse(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
    )
    .unwrap();
    let reply = mcp::handle_message(&mut host, &session, &init, 100).unwrap();
    assert_eq!(
        reply
            .get("result")
            .unwrap()
            .get("protocolVersion")
            .unwrap()
            .as_str(),
        Some("2025-03-26")
    );
    // Notification: no reply.
    let note = Json::parse(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
    assert!(mcp::handle_message(&mut host, &session, &note, 100).is_none());

    let list = Json::parse(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
    let reply = mcp::handle_message(&mut host, &session, &list, 100).unwrap();
    let tools = reply
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_arr()
        .unwrap();
    assert!(tools
        .iter()
        .any(|t| t.get("name").and_then(Json::as_str) == Some("files__list")));

    // Granted read works; ungranted mutation is an isError result.
    let call = Json::parse(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"calculator__evaluate","arguments":{"expression":"6*7"}}}"#,
    )
    .unwrap();
    let reply = mcp::handle_message(&mut host, &session, &call, 100).unwrap();
    let result = reply.get("result").unwrap();
    assert_eq!(result.get("isError").and_then(Json::as_bool), Some(false));
    assert_eq!(
        result
            .get("structuredContent")
            .unwrap()
            .get("value")
            .and_then(Json::as_f64),
        Some(42.0)
    );

    let denied = Json::parse(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"files__trash","arguments":{"path":"/tmp/x","_confirmed":true}}}"#,
    )
    .unwrap();
    let reply = mcp::handle_message(&mut host, &session, &denied, 100).unwrap();
    let result = reply.get("result").unwrap();
    assert_eq!(result.get("isError").and_then(Json::as_bool), Some(true));
    assert_eq!(
        result
            .get("structuredContent")
            .unwrap()
            .get("code")
            .and_then(Json::as_str),
        Some("permission_denied")
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn ipc_requires_token() {
    let base = temp_workspace("ipc");
    let (mut host, session) = host(&base, &["readonly"]);
    let bad = ipc::request_json(
        "wrong-token",
        "calculator.evaluate",
        args(vec![("expression", Json::s("1+1"))]),
        false,
        None,
    );
    let reply = ipc::handle_request(&mut host, &session, "right-token", &bad, 100);
    assert_eq!(reply.get("ok").and_then(Json::as_bool), Some(false));
    assert_eq!(
        reply
            .get("error")
            .unwrap()
            .get("code")
            .and_then(Json::as_str),
        Some("unauthenticated")
    );
    // Refusal audited.
    assert_eq!(
        host.registry().audit_log().last().unwrap().outcome.label(),
        "denied"
    );

    let good = ipc::request_json(
        "right-token",
        "calculator.evaluate",
        args(vec![("expression", Json::s("1+1"))]),
        false,
        None,
    );
    let reply = ipc::handle_request(&mut host, &session, "right-token", &good, 101);
    assert_eq!(reply.get("ok").and_then(Json::as_bool), Some(true));
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn ipc_socket_round_trip_and_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let base = temp_workspace("sock");
    let dir = base.join("run");
    let server = ipc::IpcServer::bind(&dir).unwrap();
    let mode = std::fs::metadata(server.socket_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let token_mode = std::fs::metadata(server.token_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(token_mode, 0o600);

    let (mut host, session) = host(&base, &["readonly"]);
    let socket = server.socket_path().to_path_buf();
    let token = server.token().to_string();
    let client = std::thread::spawn(move || {
        let req = ipc::request_json(
            &token,
            "calculator.evaluate",
            args(vec![("expression", Json::s("3*3"))]),
            false,
            None,
        );
        ipc::client_call(&socket, &req).unwrap()
    });
    server.serve(&mut host, &session, Some(1), &|| 100).unwrap();
    let reply = client.join().unwrap();
    assert_eq!(reply.get("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(
        reply
            .get("result")
            .unwrap()
            .get("value")
            .and_then(Json::as_f64),
        Some(9.0)
    );
    drop(server);
    assert!(!dir.join("crabby-agent.sock").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn ipc_named_pipe_round_trip() {
    // Windows counterpart of the Unix socket round trip:
    // bind derives the pipe name from the dir, the client
    // finds it via endpoint_path, token auth + host gate
    // apply identically. Runs in CI's Windows job.
    let base = temp_workspace("pipe");
    let dir = base.join("run");
    let server = ipc::IpcServer::bind(&dir).unwrap();
    assert!(
        server
            .socket_path()
            .to_string_lossy()
            .starts_with(r"\\.\pipe\crabby-agent-"),
        "{}",
        server.socket_path().display()
    );
    assert_eq!(ipc::endpoint_path(&dir), server.socket_path());
    // A second bind on the same dir must fail (first-instance
    // creation), not adopt the live pipe.
    assert!(ipc::IpcServer::bind(&dir).is_err());

    let (mut host, session) = host(&base, &["readonly"]);
    let pipe = server.socket_path().to_path_buf();
    let token = server.token().to_string();
    let client = std::thread::spawn(move || {
        let req = ipc::request_json(
            &token,
            "calculator.evaluate",
            args(vec![("expression", Json::s("3*3"))]),
            false,
            None,
        );
        ipc::client_call(&pipe, &req).unwrap()
    });
    server.serve(&mut host, &session, Some(1), &|| 100).unwrap();
    let reply = client.join().unwrap();
    assert_eq!(reply.get("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(
        reply
            .get("result")
            .unwrap()
            .get("value")
            .and_then(Json::as_f64),
        Some(9.0)
    );
    drop(server);
    assert!(!dir.join("crabby-agent.token").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn persistent_audit_survives_registry_rebuild_and_detects_truncation() {
    let base = temp_workspace("audit-persist");
    let audit_file = base.join("audit.jsonl");
    let root = base.join("workspace");
    {
        let mut reg = registry(&base, &["readonly"]);
        reg.set_audit_file(&audit_file).unwrap();
        reg.call(
            "test",
            "files.list",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
        // Denied (not granted) attempts persist too.
        let _ = reg.call(
            "test",
            "files.trash",
            &args(vec![(
                "path",
                Json::s(root.join("docs/report.txt").to_string_lossy()),
            )]),
            CallOptions::default(),
            101,
        );
        assert_eq!(reg.audit_head().unwrap().seq, 2);
        assert!(reg.audit_log().iter().all(|e| e.hash.is_some()));
        assert!(reg.audit_sink_error().is_none());
    }
    {
        // Rebuilt registry: sequence continues from the verified
        // tail instead of resetting to 1. bus.audit needs its
        // explicit sensitive grant (readonly never covers it).
        let mut reg = registry(&base, &["readonly", "bus.audit"]);
        reg.set_audit_file(&audit_file).unwrap();
        reg.call(
            "test",
            "files.list",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions::default(),
            102,
        )
        .unwrap();
        assert_eq!(reg.audit_log().last().unwrap().seq, 3);
        // bus.audit exposes the chain hash.
        let reply = reg
            .call(
                "test",
                "bus.audit",
                &args(vec![]),
                CallOptions::default(),
                103,
            )
            .unwrap();
        let entries = reply.get("entries").unwrap();
        let Json::Arr(entries) = entries else {
            panic!("entries not an array: {entries:?}");
        };
        assert!(entries[0].get("hash").and_then(Json::as_str).is_some());
    }
    // Truncate the tail: the anchor refuses the next open.
    let text = std::fs::read_to_string(&audit_file).unwrap();
    let first = text.lines().next().unwrap().to_string();
    std::fs::write(&audit_file, format!("{first}\n")).unwrap();
    let mut reg = registry(&base, &["readonly"]);
    let err = reg.set_audit_file(&audit_file).unwrap_err();
    assert!(err.to_string().contains("truncated"), "err: {err}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn files_health_reports_counts_without_root_paths() {
    let base = temp_workspace("files-health");
    let mut reg = registry(&base, &["readonly"]);
    let reply = reg
        .call(
            "test",
            "files.health",
            &args(vec![]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(
        reply.get("roots_total").and_then(Json::as_u64),
        Some(1),
        "reply: {reply:?}"
    );
    assert_eq!(
        reply.get("roots_read_write").and_then(Json::as_u64),
        Some(1)
    );
    assert_eq!(reply.get("allow_trash"), Some(&Json::Bool(true)));
    assert_eq!(reply.get("audit_sink_healthy"), Some(&Json::Bool(true)));
    // No granted root path (or any absolute path) leaks.
    let text = format!("{reply:?}");
    assert!(
        !text.contains(&base.to_string_lossy().into_owned()),
        "health leaked a root path: {text}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn files_index_status_and_saved_searches_are_bus_reachable() {
    let base = temp_workspace("files-index-status");
    // The registry grants base/workspace only; fixtures must
    // live inside it (the owed next8 run exposed this).
    let root = base.join("workspace");
    std::fs::write(root.join("report.pdf"), b"%PDF").unwrap();
    let (index, _) = crabby_core::index::FileIndex::build(std::slice::from_ref(&root));
    let index_file = root.join("index.bin");
    index.save(&index_file).unwrap();
    let mut store = crabby_core::library::LibraryStore::new();
    store.upsert_collection(crabby_core::library::Collection::new(
        "Reports",
        "ext:pdf",
        vec![root.clone()],
    ));
    let library_file = root.join("library.toml");
    store.save(&library_file).unwrap();
    let mut reg = registry(&base, &["readonly"]);
    let reply = reg
        .call(
            "test",
            "files.index_status",
            &args(vec![("path", Json::s(index_file.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(reply.get("root_count").and_then(Json::as_u64), Some(1));
    assert!(reply.get("entries").and_then(Json::as_u64).unwrap() >= 2);
    let reply = reg
        .call(
            "test",
            "files.saved_searches",
            &args(vec![("path", Json::s(library_file.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    let collections = reply.get("collections").unwrap().as_arr().unwrap();
    assert_eq!(collections.len(), 1);
    assert_eq!(
        collections[0].get("name").and_then(Json::as_str),
        Some("Reports")
    );
    assert_eq!(
        collections[0].get("root_count").and_then(Json::as_u64),
        Some(1)
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn files_properties_preview_trash_status_drop_plan_are_bus_reachable() {
    let base = temp_workspace("files-depth");
    let root = base.join("workspace");
    let note = root.join("note.txt");
    std::fs::write(&note, "hello preview\nsecond line\n").unwrap();
    let dest = root.join("dest");
    std::fs::create_dir(&dest).unwrap();
    // Trash root with one healthy item (payload + info).
    let trash_root = root.join("Trash");
    let trash = crabby_core::Trash::at(&trash_root);
    let victim = root.join("victim.txt");
    std::fs::write(&victim, "bye").unwrap();
    trash.trash(&victim).unwrap();
    let mut reg = registry(&base, &["readonly"]);
    let reply = reg
        .call(
            "test",
            "files.properties",
            &args(vec![("path", Json::s(note.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(reply.get("name").and_then(Json::as_str), Some("note.txt"));
    assert_eq!(reply.get("is_dir"), Some(&Json::Bool(false)));
    let reply = reg
        .call(
            "test",
            "files.preview",
            &args(vec![
                ("path", Json::s(note.to_string_lossy())),
                ("max_lines", Json::Num(1.0)),
            ]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(reply.get("handler").and_then(Json::as_str), Some("text"));
    let lines = reply.get("lines").unwrap().as_arr().unwrap();
    assert_eq!(lines.len(), 1);
    let reply = reg
        .call(
            "test",
            "files.trash_status",
            &args(vec![("path", Json::s(trash_root.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(reply.get("items").and_then(Json::as_u64), Some(1));
    assert_eq!(reply.get("healthy_items").and_then(Json::as_u64), Some(1));
    // Counts only: the original victim name/path never appears.
    assert!(!format!("{reply:?}").contains("victim"));
    let reply = reg
        .call(
            "test",
            "files.drop_plan",
            &args(vec![
                ("sources", Json::Arr(vec![Json::s(note.to_string_lossy())])),
                ("dest", Json::s(dest.to_string_lossy())),
                ("effect", Json::s("copy")),
            ]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(reply.get("legal"), Some(&Json::Bool(true)));
    assert_eq!(reply.get("accepted").unwrap().as_arr().unwrap().len(), 1);
    // Same-folder move is rejected with a reason, not legal.
    let reply = reg
        .call(
            "test",
            "files.drop_plan",
            &args(vec![
                ("sources", Json::Arr(vec![Json::s(note.to_string_lossy())])),
                ("dest", Json::s(root.to_string_lossy())),
                ("effect", Json::s("move")),
            ]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(reply.get("legal"), Some(&Json::Bool(false)));
    assert_eq!(reply.get("rejected").unwrap().as_arr().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn clock_leap2_reads_are_bus_reachable() {
    // Clock Leap-2 reads wired into the catalog (chief
    // recount 2026-12-17): plain readonly, no confirmation.
    let base = temp_workspace("clock-leap2");
    let mut reg = registry(&base, &["readonly"]);
    for id in [
        "clock.upcoming_alarms",
        "clock.city_transitions",
        "clock.focus_plan",
    ] {
        let (desc, allowed, _) = reg
            .descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(desc.available && !desc.mutates && !desc.sensitive, "{id}");
        assert!(!desc.requires_confirmation, "{id}");
        assert!(allowed, "{id}");
    }
    let upcoming = reg
        .call(
            "test",
            "clock.upcoming_alarms",
            &args(vec![("count", Json::Num(4.0))]),
            CallOptions::default(),
            1_700_000_200,
        )
        .unwrap();
    assert!(upcoming.get("occurrences").and_then(Json::as_arr).is_some());
    let transitions = reg
        .call(
            "test",
            "clock.city_transitions",
            &args(vec![
                ("name", Json::s("New York")),
                ("count", Json::Num(2.0)),
            ]),
            CallOptions::default(),
            1_700_000_200,
        )
        .unwrap();
    assert_eq!(
        transitions.get("name").and_then(Json::as_str),
        Some("New York")
    );
    assert!(transitions
        .get("transitions")
        .and_then(Json::as_arr)
        .is_some_and(|t| !t.is_empty()));
    // Unknown city is a typed refusal, not an empty fake list.
    let err = reg
        .call(
            "test",
            "clock.city_transitions",
            &args(vec![("name", Json::s("Atlantis"))]),
            CallOptions::default(),
            1_700_000_200,
        )
        .unwrap_err();
    assert_eq!(err.code(), "invalid_input");
    let plan = reg
        .call(
            "test",
            "clock.focus_plan",
            &args(vec![("count", Json::Num(3.0))]),
            CallOptions::default(),
            1_700_000_200,
        )
        .unwrap();
    assert!(plan.get("plan").and_then(Json::as_arr).is_some());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn files_checksum_create_verify_dispatch_and_gates() {
    // Leap-8 files.checksum_create (bounded write,
    // confirmation) + files.checksum_verify (read-only).
    let base = temp_workspace("checksum");
    let root = base.join("workspace");
    // Catalog classes.
    let mut reg = registry(&base, &["readonly"]);
    for (id, mutates, confirmation) in [
        ("files.checksum_create", true, true),
        ("files.checksum_verify", false, false),
    ] {
        let (desc, _, _) = reg
            .descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(desc.available && !desc.sensitive, "{id}");
        assert_eq!(desc.mutates, mutates, "{id}");
        assert_eq!(desc.requires_confirmation, confirmation, "{id}");
    }
    // Readonly: create denied; verify of a folder with no
    // manifest is a typed not_found, not a panic.
    let err = reg
        .call(
            "test",
            "files.checksum_create",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    let err = reg
        .call(
            "test",
            "files.checksum_verify",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "not_found", "{err}");

    // Granted + confirmed: create writes SHA256SUMS covering
    // the workspace tree, verify reports clean, undo trashes
    // the manifest.
    let mut reg = registry(&base, &["*"]);
    let created = reg
        .call(
            "test",
            "files.checksum_create",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            100,
        )
        .unwrap();
    assert_eq!(created.get("entries").and_then(Json::as_u64), Some(1));
    assert!(root.join("SHA256SUMS").exists());
    // Second create conflicts (never overwrites).
    let err = reg
        .call(
            "test",
            "files.checksum_create",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions {
                confirmed: true,
                ..Default::default()
            },
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "conflict", "{err}");
    let verified = reg
        .call(
            "test",
            "files.checksum_verify",
            &args(vec![("path", Json::s(root.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(verified.get("clean"), Some(&Json::Bool(true)));
    assert_eq!(verified.get("ok").and_then(Json::as_u64), Some(1));
    assert_eq!(verified.get("failed").and_then(Json::as_u64), Some(0));
    let undo_id = created
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("checksum create undo id")
        .to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(undo_id))]),
        CallOptions {
            confirmed: true,
            ..Default::default()
        },
        100,
    )
    .unwrap();
    assert!(!root.join("SHA256SUMS").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn files_cleanup_plan_dispatch_excludes_sensitive_and_trashes_nothing() {
    let base = temp_workspace("cleanup-plan");
    let root = base.join("workspace");
    std::fs::write(root.join("keep.tmp"), vec![b'x'; 10]).unwrap();
    std::fs::write(root.join(".env"), vec![b'x'; 999]).unwrap();
    std::fs::create_dir_all(root.join("empty-dir")).unwrap();
    // Readonly grant suffices: the plan is a pure read.
    let mut reg = registry(&base, &["readonly"]);
    let plan = reg
        .call(
            "test",
            "files.cleanup_plan",
            &args(vec![
                ("path", Json::s(root.to_string_lossy())),
                ("include_hidden", Json::Bool(true)),
            ]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(
        plan.get("reclaimable_bytes").and_then(Json::as_u64),
        Some(10)
    );
    assert_eq!(plan.get("excluded_entries").and_then(Json::as_u64), Some(1));
    let candidates = plan.get("candidates").and_then(Json::as_arr).unwrap();
    assert!(candidates.iter().all(|c| !c
        .get("path")
        .and_then(Json::as_str)
        .unwrap_or("")
        .contains(".env")));
    assert!(candidates
        .iter()
        .any(|c| c.get("category").and_then(Json::as_str) == Some("temporary")));
    // Nothing was trashed or removed by planning.
    assert!(root.join("keep.tmp").exists());
    assert!(root.join(".env").exists());
    assert!(root.join("empty-dir").exists());
    // Outside the grant refuses.
    let err = reg
        .call(
            "test",
            "files.cleanup_plan",
            &args(vec![("path", Json::s(base.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied", "{err}");
    let _ = std::fs::remove_dir_all(&base);
}
