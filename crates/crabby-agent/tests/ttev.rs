//! Integration tests: high-risk facades (terminal, task
//! manager, text editor, image viewer) in the unified
//! registry + MCP listing. Deny-by-default, sensitive reads
//! excluded from readonly, unavailable verbs never grantable,
//! destructive verbs host-confirmation-only, redacted audit.

use std::path::PathBuf;

use crabby_agent::bus::CallOptions;
use crabby_agent::{mcp, Host, HostOptions, Json, Registry};

fn temp_workspace(name: &str) -> PathBuf {
    let base =
        std::env::temp_dir().join(format!("crabby-agent-ttev-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("workspace")).unwrap();
    std::fs::write(base.join("workspace/note.txt"), b"secret body text").unwrap();
    std::fs::write(base.join("outside.txt"), b"outside").unwrap();
    base
}

fn registry(base: &PathBuf, grants: &[&str]) -> Registry {
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        grants: grants.iter().map(|g| g.to_string()).collect(),
        // Even with client confirmation trusted, destructive
        // verbs must stay host-confirmation-only.
        trust_client_confirmation: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    opts.build_registry().unwrap()
}

fn args(pairs: Vec<(&str, Json)>) -> Json {
    Json::obj(pairs)
}
fn confirmed() -> CallOptions {
    CallOptions {
        confirmed: true,
        ..Default::default()
    }
}

#[test]
fn registry_lists_all_four_apps_with_honest_availability() {
    let base = temp_workspace("list");
    let mut reg = registry(&base, &["*"]);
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
    // Full catalog is 1293 host-side (+1 search.explain_query 2026-12-22) MEASURED 2026-12-19 five-branch union (761 measured
    // 2026-12-19 + 11 Explorer reads; integrator recount);
    // bus.actions under `*`
    // lists every granted (available) action and hides the
    // unavailable honest stubs.
    assert_eq!(reg.descriptors().len(), 1295);
    assert!(list.len() < 1295);
    assert!(list
        .iter()
        .all(|a| a.get("allowed").and_then(Json::as_bool) == Some(true)));
    assert!(!list
        .iter()
        .any(|a| a.get("id").and_then(Json::as_str) == Some("terminal.send_input")));
    let find = |id: &str| {
        list.iter()
            .find(|a| a.get("id").and_then(Json::as_str) == Some(id))
            .unwrap_or_else(|| panic!("missing {id}"))
    };
    for id in [
        "terminal.run_argv",
        "task_manager.kill_process",
        "task_manager.suspend_process",
        "text_editor.save",
        "text_editor.rename_file",
        "image_viewer.rename_image",
        "image_viewer.read_exif",
        "task_manager.set_priority",
        "task_manager.usage_history",
        "task_manager.history_series",
        "image_viewer.edit_image",
        "image_viewer.copy_to_clipboard",
    ] {
        assert_eq!(
            find(id).get("available").and_then(Json::as_bool),
            Some(true),
            "{id}"
        );
    }
    // Unavailable verbs are never allowed, even by `*`: they
    // stay in the host-side catalog marked unavailable, are
    // absent from the agent-facing listing, and calling one
    // returns not_available.
    for id in [
        "terminal.execute_shell_string",
        "terminal.send_input",
        "task_manager.kill_by_name",
        "task_manager.start_process",
        "text_editor.delete_file",
        "text_editor.run_document",
        "image_viewer.delete_image",
        "image_viewer.read_pixels",
    ] {
        assert!(
            !list
                .iter()
                .any(|a| a.get("id").and_then(Json::as_str) == Some(id)),
            "{id} must not be disclosed in bus.actions"
        );
        let (desc, allowed, _) = reg
            .descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing host-side {id}"));
        assert!(!desc.available, "{id}");
        assert!(!allowed, "{id}");
        let err = reg
            .call("test", id, &args(vec![]), confirmed(), 101)
            .unwrap_err();
        assert_eq!(err.code(), "not_available", "{id}");
    }
    // Destructive verbs are host-confirmation-only; sensitive
    // reads are flagged.
    for id in [
        "terminal.run_argv",
        "terminal.open_tab",
        "terminal.close_tab",
        "task_manager.kill_process",
        "task_manager.suspend_process",
        "text_editor.save",
        "text_editor.rename_file",
        "image_viewer.rename_image",
        "task_manager.set_priority",
        "image_viewer.edit_image",
        "image_viewer.copy_to_clipboard",
        "text_editor.save_as",
        "text_editor.open_path",
        "image_viewer.open_gallery",
    ] {
        assert_eq!(
            find(id)
                .get("host_confirmation_only")
                .and_then(Json::as_bool),
            Some(true),
            "{id}"
        );
        assert_eq!(
            find(id)
                .get("requires_confirmation")
                .and_then(Json::as_bool),
            Some(true),
            "{id}"
        );
    }
    for id in [
        "terminal.read_output",
        "terminal.read_scrollback",
        "task_manager.read_cmdline",
        "text_editor.read_document",
        "text_editor.search",
        "image_viewer.read_exif",
    ] {
        assert_eq!(
            find(id).get("sensitive").and_then(Json::as_bool),
            Some(true),
            "{id}"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn readonly_excludes_sensitive_and_mutations() {
    let base = temp_workspace("readonly");
    let mut reg = registry(&base, &["readonly"]);
    // Metadata reads pass.
    for id in [
        "terminal.list_tabs",
        "task_manager.system_summary",
        "text_editor.list_tabs",
        "image_viewer.view_state",
    ] {
        assert!(
            reg.call("test", id, &args(vec![]), CallOptions::default(), 100)
                .is_ok(),
            "{id}"
        );
    }
    // Sensitive reads and mutations do not.
    for (id, a) in [
        (
            "terminal.read_output",
            args(vec![("index", Json::Num(0.0))]),
        ),
        (
            "task_manager.read_cmdline",
            args(vec![("pid", Json::Num(1.0))]),
        ),
        (
            "text_editor.read_document",
            args(vec![("tab", Json::Num(0.0))]),
        ),
        ("image_viewer.read_exif", args(vec![])),
        ("text_editor.new_tab", args(vec![])),
        (
            "task_manager.kill_process",
            args(vec![
                ("pid", Json::Num(1.0)),
                ("expected_name", Json::s("init")),
            ]),
        ),
    ] {
        let err = reg.call("test", id, &a, confirmed(), 101).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn sensitive_read_needs_host_capability_not_just_grant() {
    let base = temp_workspace("caps");
    // Explicit grant, but host capability flags are off.
    let mut reg = registry(
        &base,
        &["text_editor.read_document", "image_viewer.read_exif"],
    );
    let err = reg
        .call(
            "test",
            "text_editor.read_document",
            &args(vec![("tab", Json::Num(0.0))]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    let err = reg
        .call(
            "test",
            "image_viewer.read_exif",
            &args(vec![]),
            CallOptions::default(),
            101,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn destructive_needs_host_prompt_not_client_confirmation() {
    let base = temp_workspace("hostonly");
    let mut reg = registry(&base, &["terminal.*", "task_manager.*", "text_editor.*"]);
    // Client-asserted confirmation (trusted for ordinary
    // mutations) must not approve run_argv or kill.
    let err = reg
        .call(
            "test",
            "terminal.run_argv",
            &args(vec![
                ("program", Json::s("echo")),
                ("args", Json::Arr(vec![Json::s("hunter2-secret")])),
            ]),
            confirmed(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "needs_confirmation");
    // Plan is redacted: no argv values.
    let plan = err.to_json();
    let plan = plan.get("plan").and_then(Json::as_str).unwrap_or("");
    assert!(plan.contains("echo"), "{plan}");
    assert!(!plan.contains("hunter2-secret"), "{plan}");

    let err = reg
        .call(
            "test",
            "task_manager.kill_process",
            &args(vec![
                ("pid", Json::Num(1.0)),
                ("expected_name", Json::s("init")),
            ]),
            confirmed(),
            101,
        )
        .unwrap_err();
    assert_eq!(err.code(), "needs_confirmation");

    // Dry-run plan for editor insert carries counts, not text.
    let plan = reg
        .call(
            "test",
            "text_editor.insert_text",
            &args(vec![
                ("tab", Json::Num(0.0)),
                ("text", Json::s("hunter2-secret")),
            ]),
            CallOptions {
                dry_run: true,
                ..Default::default()
            },
            102,
        )
        .unwrap();
    let plan = plan.get("plan").and_then(Json::as_str).unwrap();
    assert!(!plan.contains("hunter2-secret"), "{plan}");

    // Audit detail never carries argv/text contents.
    for entry in reg.audit_log() {
        assert!(!entry.detail.contains("hunter2-secret"), "{}", entry.detail);
    }

    // Host prompt approval is the path that works: editor
    // open inside the root, then body read still needs the
    // host body capability (off here) so it stays denied.
    reg.set_prompt(Box::new(|_| true));
    let note = base.join("workspace/note.txt");
    let err = reg
        .call(
            "test",
            "text_editor.open_path",
            &args(vec![("path", Json::s(note.to_string_lossy()))]),
            CallOptions::default(),
            103,
        )
        .unwrap_err();
    // Facade needs control + body grant; body capability off.
    assert_eq!(err.code(), "permission_denied");
    // Outside the root is denied by confinement regardless.
    let outside = base.join("outside.txt");
    let err = reg
        .call(
            "test",
            "text_editor.open_path",
            &args(vec![("path", Json::s(outside.to_string_lossy()))]),
            CallOptions::default(),
            104,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn editor_flow_with_host_capabilities_and_prompt() {
    let base = temp_workspace("editor");
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        grants: vec!["text_editor.*".into()],
        allow_editor_body: true,
        allow_editor_save: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    let mut reg = opts.build_registry().unwrap();
    reg.set_prompt(Box::new(|_| true));
    let note = base.join("workspace/note.txt");
    let opened = reg
        .call(
            "test",
            "text_editor.open_path",
            &args(vec![("path", Json::s(note.to_string_lossy()))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    let tab = opened.get("index").unwrap().as_f64().unwrap();
    let body = reg
        .call(
            "test",
            "text_editor.read_document",
            &args(vec![("tab", Json::Num(tab))]),
            CallOptions::default(),
            101,
        )
        .unwrap();
    assert_eq!(
        body.get("text").and_then(Json::as_str),
        Some("secret body text")
    );
    // Save-as outside the write root is confined out.
    let err = reg
        .call(
            "test",
            "text_editor.save_as",
            &args(vec![
                ("tab", Json::Num(tab)),
                ("path", Json::s(base.join("evil.txt").to_string_lossy())),
            ]),
            CallOptions::default(),
            102,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    assert!(!base.join("evil.txt").exists());
    // Audit carries no body text.
    for entry in reg.audit_log() {
        assert!(!entry.detail.contains("secret body"), "{}", entry.detail);
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn editor_save_recreates_deleted_file_but_stays_root_confined() {
    let base = temp_workspace("editor-save-deleted");
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        // outside.txt is readable (openable) but not writable.
        read_only_roots: vec![base.clone()],
        grants: vec!["text_editor.*".into()],
        allow_editor_body: true,
        allow_editor_save: true,
        // No trash_dir: base itself is a granted root, and
        // the trash must live outside granted roots.
        actor: "test".into(),
        ..Default::default()
    };
    let mut reg = opts.build_registry().unwrap();
    reg.set_prompt(Box::new(|_| true));
    let open = |reg: &mut Registry, path: &PathBuf, now: i64| {
        reg.call(
            "test",
            "text_editor.open_path",
            &args(vec![("path", Json::s(path.to_string_lossy()))]),
            CallOptions::default(),
            now,
        )
        .unwrap()
        .get("index")
        .unwrap()
        .as_f64()
        .unwrap()
    };

    // Deleted since opening: in-place save recreates it
    // (parent directory is inside the write root).
    let note = base.join("workspace/note.txt");
    let tab = open(&mut reg, &note, 100);
    std::fs::remove_file(&note).unwrap();
    reg.call(
        "test",
        "text_editor.save",
        &args(vec![("tab", Json::Num(tab))]),
        CallOptions::default(),
        101,
    )
    .unwrap();
    assert_eq!(std::fs::read(&note).unwrap(), b"secret body text");

    // Same deletion outside the write roots: the parent
    // fallback is still root-checked, so save is denied
    // and the file is not recreated.
    let outside = base.join("outside.txt");
    let tab = open(&mut reg, &outside, 102);
    std::fs::remove_file(&outside).unwrap();
    let err = reg
        .call(
            "test",
            "text_editor.save",
            &args(vec![("tab", Json::Num(tab))]),
            CallOptions::default(),
            103,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    assert!(!outside.exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn agent_args_cannot_carry_authority() {
    let base = temp_workspace("authority");
    let mut reg = registry(&base, &["*"]);
    for key in ["actor", "permissions", "confirmed", "_confirmed"] {
        let err = reg
            .call(
                "test",
                "terminal.list_tabs",
                &args(vec![(key, Json::Bool(true))]),
                CallOptions::default(),
                100,
            )
            .unwrap_err();
        assert_eq!(err.code(), "invalid_input", "{key}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn mcp_listing_matches_registry_and_hides_client_confirmation_for_destructive() {
    let base = temp_workspace("mcp");
    // Wide grants so destructive tools are listed; the
    // granted-only listing is covered separately.
    let reg = registry(&base, &["*"]);
    let mut host = Host::new(reg);
    let session = host.open_session("mcp", vec!["*".to_string()]).unwrap();
    let list = Json::parse(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
    let reply = mcp::handle_message(&mut host, &session, &list, 100).unwrap();
    let tools = reply
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_arr()
        .unwrap();
    // Granted tools only: unavailable stubs are not listed,
    // even under `*`.
    assert_eq!(host.registry().descriptors().len(), 1295);
    assert!(tools.len() < 1295);
    assert!(!tools
        .iter()
        .any(|t| t.get("name").and_then(Json::as_str) == Some("terminal__send_input")));
    let find = |name: &str| {
        tools
            .iter()
            .find(|t| t.get("name").and_then(Json::as_str) == Some(name))
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };
    for name in [
        "terminal__run_argv",
        "task_manager__kill_process",
        "text_editor__save",
        "image_viewer__read_exif",
    ] {
        find(name);
    }
    // No tool schema advertises _confirmed (host tokens only);
    // destructive tools advertise the token + dry-run.
    let run = find("terminal__run_argv");
    let props = run.get("inputSchema").unwrap().get("properties").unwrap();
    assert!(props.get("_confirmed").is_none());
    assert!(props.get("_dry_run").is_some());
    assert!(props.get("_confirmation_token").is_some());
    assert!(props.get("actor").is_none() && props.get("permissions").is_none());
    assert_eq!(
        run.get("x-crabby-host-confirmation-only")
            .and_then(Json::as_bool),
        Some(true)
    );
    // Unavailable stubs are not listed at all (asserted
    // above); host-side they remain marked unavailable and
    // unallowed even under `*`.
    let (desc, allowed, _) = host
        .registry()
        .descriptors()
        .into_iter()
        .find(|(d, _, _)| d.id == "terminal.send_input")
        .expect("host-side descriptor");
    assert!(!desc.available && !allowed);
    // MCP call with _confirmed cannot approve a destructive
    // verb (and it is ungranted under readonly anyway).
    let call = Json::parse(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"task_manager__kill_process","arguments":{"pid":1,"expected_name":"init","_confirmed":true}}}"#,
    )
    .unwrap();
    let reply = mcp::handle_message(&mut host, &session, &call, 101).unwrap();
    let result = reply.get("result").unwrap();
    assert_eq!(result.get("isError").and_then(Json::as_bool), Some(true));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn newly_wired_verbs_flow_with_confirmation_and_undo() {
    let base = temp_workspace("wired");
    // Editor file with messy whitespace + a gallery image, both
    // inside the granted write root.
    std::fs::write(base.join("workspace/messy.txt"), "alpha  \n\n\n\nbeta\t\n").unwrap();
    std::fs::write(base.join("workspace/pic.jpg"), b"jpeg-bytes").unwrap();
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        grants: vec![
            "text_editor.*".into(),
            "image_viewer.*".into(),
            "terminal.*".into(),
            "task_manager.*".into(),
            "bus.undo".into(),
        ],
        allow_editor_body: true,
        allow_editor_save: true,
        trust_client_confirmation: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    let mut reg = opts.build_registry().unwrap();
    // Host prompt approves host-confirmation-only verbs.
    reg.set_prompt(Box::new(|_| true));

    // Scrollback is sensitive and capability-gated: explicit
    // grant alone (allow_terminal_output off) is not enough.
    let err = reg
        .call(
            "test",
            "terminal.read_scrollback",
            &args(vec![("index", Json::Num(0.0))]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    // Suspend is host-confirmation-only: client confirmation
    // (trusted here) must not approve it; the host prompt
    // denying is what stops the call.
    reg.set_prompt(Box::new(|_| false));
    let err = reg
        .call(
            "test",
            "task_manager.suspend_process",
            &args(vec![
                ("pid", Json::Num(1.0)),
                ("expected_name", Json::s("init")),
            ]),
            confirmed(),
            101,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    reg.set_prompt(Box::new(|_| true));

    // Editor: open, format (undoable), rename (undoable).
    let opened = reg
        .call(
            "test",
            "text_editor.open_path",
            &args(vec![(
                "path",
                Json::s(base.join("workspace/messy.txt").to_string_lossy()),
            )]),
            CallOptions::default(),
            102,
        )
        .unwrap();
    let tab = opened.get("index").unwrap().as_f64().unwrap();
    let formatted = reg
        .call(
            "test",
            "text_editor.format_document",
            &args(vec![("tab", Json::Num(tab))]),
            confirmed(),
            103,
        )
        .unwrap();
    assert_eq!(formatted.get("changed").and_then(Json::as_bool), Some(true));
    let body = reg
        .call(
            "test",
            "text_editor.read_document",
            &args(vec![("tab", Json::Num(tab))]),
            CallOptions::default(),
            104,
        )
        .unwrap();
    assert_eq!(
        body.get("text").and_then(Json::as_str),
        Some("alpha\n\nbeta\n")
    );
    let undo_id = formatted
        .get("undo_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(&undo_id))]),
        confirmed(),
        105,
    )
    .unwrap();
    let body = reg
        .call(
            "test",
            "text_editor.read_document",
            &args(vec![("tab", Json::Num(tab))]),
            CallOptions::default(),
            106,
        )
        .unwrap();
    assert_eq!(
        body.get("text").and_then(Json::as_str),
        Some("alpha  \n\n\n\nbeta\t\n")
    );

    // Save first: rename refuses a dirty tab.
    reg.call(
        "test",
        "text_editor.save",
        &args(vec![("tab", Json::Num(tab))]),
        CallOptions::default(),
        107,
    )
    .unwrap();
    // Rename refuses path escapes, then succeeds and undoes.
    let err = reg
        .call(
            "test",
            "text_editor.rename_file",
            &args(vec![
                ("tab", Json::Num(tab)),
                ("new_name", Json::s("../evil.txt")),
            ]),
            CallOptions::default(),
            107,
        )
        .unwrap_err();
    assert_eq!(err.code(), "invalid_input");
    let renamed = reg
        .call(
            "test",
            "text_editor.rename_file",
            &args(vec![
                ("tab", Json::Num(tab)),
                ("new_name", Json::s("tidy.txt")),
            ]),
            CallOptions::default(),
            108,
        )
        .unwrap();
    assert!(base.join("workspace/tidy.txt").exists());
    assert!(!base.join("workspace/messy.txt").exists());
    let undo_id = renamed
        .get("undo_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(&undo_id))]),
        confirmed(),
        109,
    )
    .unwrap();
    assert!(base.join("workspace/messy.txt").exists());

    // Viewer: open gallery on the workspace, rename, undo.
    reg.call(
        "test",
        "image_viewer.open_gallery",
        &args(vec![(
            "path",
            Json::s(base.join("workspace").to_string_lossy()),
        )]),
        CallOptions::default(),
        110,
    )
    .unwrap();
    let images = reg
        .call(
            "test",
            "image_viewer.list_images",
            &args(vec![]),
            CallOptions::default(),
            111,
        )
        .unwrap();
    let index = images
        .get("images")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .find(|i| i.get("name").and_then(Json::as_str) == Some("pic.jpg"))
        .and_then(|i| i.get("index").and_then(Json::as_f64))
        .unwrap();
    let renamed = reg
        .call(
            "test",
            "image_viewer.rename_image",
            &args(vec![
                ("index", Json::Num(index)),
                ("new_name", Json::s("photo.jpg")),
            ]),
            CallOptions::default(),
            112,
        )
        .unwrap();
    assert!(base.join("workspace/photo.jpg").exists());
    let undo_id = renamed
        .get("undo_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(&undo_id))]),
        confirmed(),
        113,
    )
    .unwrap();
    assert!(base.join("workspace/pic.jpg").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn edit_copy_and_priority_flow_with_confirmation_and_undo() {
    let base = temp_workspace("facades2");
    std::fs::write(base.join("workspace/pic.jpg"), b"jpeg-bytes").unwrap();
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        grants: vec![
            "image_viewer.*".into(),
            "clipboard.*".into(),
            "task_manager.*".into(),
            "bus.undo".into(),
        ],
        allow_task_kill: true,
        trust_client_confirmation: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    let mut reg = opts.build_registry().unwrap();
    reg.set_prompt(Box::new(|_| true));
    reg.call(
        "test",
        "image_viewer.open_gallery",
        &args(vec![(
            "path",
            Json::s(base.join("workspace").to_string_lossy()),
        )]),
        CallOptions::default(),
        200,
    )
    .unwrap();
    let images = reg
        .call(
            "test",
            "image_viewer.list_images",
            &args(vec![]),
            CallOptions::default(),
            201,
        )
        .unwrap();
    let index = images
        .get("images")
        .unwrap()
        .as_arr()
        .unwrap()
        .iter()
        .find(|i| i.get("name").and_then(Json::as_str) == Some("pic.jpg"))
        .and_then(|i| i.get("index").and_then(Json::as_f64))
        .unwrap();
    let sidecar = base.join("workspace/pic.jpg.crabbyedit");

    // Edit: sidecar written, original untouched, undo removes it.
    let edited = reg
        .call(
            "test",
            "image_viewer.edit_image",
            &args(vec![
                ("index", Json::Num(index)),
                ("brightness", Json::Num(0.25)),
                ("quarter_turns", Json::Num(1.0)),
            ]),
            CallOptions::default(),
            202,
        )
        .unwrap();
    assert!(sidecar.exists());
    assert_eq!(
        std::fs::read(base.join("workspace/pic.jpg")).unwrap(),
        b"jpeg-bytes"
    );
    assert_eq!(edited.get("brightness").and_then(Json::as_f64), Some(0.25));
    // Patch semantics: a second edit keeps brightness.
    reg.call(
        "test",
        "image_viewer.edit_image",
        &args(vec![
            ("index", Json::Num(index)),
            ("contrast", Json::Num(0.5)),
        ]),
        CallOptions::default(),
        203,
    )
    .unwrap();
    let text = std::fs::read_to_string(&sidecar).unwrap();
    assert!(text.contains("brightness 0.25\n"), "{text}");
    assert!(text.contains("contrast 0.5\n"), "{text}");
    // Undo of the first edit now refuses: sidecar moved on.
    let first_undo = edited.get("undo_id").unwrap().as_str().unwrap().to_string();
    let err = reg
        .call(
            "test",
            "bus.undo",
            &args(vec![("undo_id", Json::s(&first_undo))]),
            confirmed(),
            204,
        )
        .unwrap_err();
    assert_eq!(err.code(), "failed");
    // Reset removes the sidecar.
    let reset = reg
        .call(
            "test",
            "image_viewer.edit_image",
            &args(vec![
                ("index", Json::Num(index)),
                ("reset", Json::Bool(true)),
            ]),
            CallOptions::default(),
            205,
        )
        .unwrap();
    assert_eq!(reset.get("identity").and_then(Json::as_bool), Some(true));
    assert!(!sidecar.exists());

    // Copy: path lands in the shared clipboard history, undo
    // deletes exactly that entry.
    let copied = reg
        .call(
            "test",
            "image_viewer.copy_to_clipboard",
            &args(vec![("index", Json::Num(index))]),
            CallOptions::default(),
            206,
        )
        .unwrap();
    let entries = reg
        .call(
            "test",
            "clipboard.list",
            &args(vec![]),
            CallOptions::default(),
            207,
        )
        .unwrap();
    let list = entries.get("entries").unwrap().as_arr().unwrap();
    assert_eq!(list.len(), 1);
    // Path entries are masked in list views by design; the id
    // and kind prove the copy landed in the shared history.
    assert_eq!(list[0].get("kind").and_then(Json::as_str), Some("Path"));
    assert_eq!(
        list[0].get("id").and_then(Json::as_f64),
        copied.get("clipboard_id").and_then(Json::as_f64)
    );
    let undo_id = copied.get("undo_id").unwrap().as_str().unwrap().to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(&undo_id))]),
        confirmed(),
        208,
    )
    .unwrap();
    let entries = reg
        .call(
            "test",
            "clipboard.list",
            &args(vec![]),
            CallOptions::default(),
            209,
        )
        .unwrap();
    assert!(entries.get("entries").unwrap().as_arr().unwrap().is_empty());

    // Priority: host prompt denial stops it before the facade;
    // wrong name and pid 1 refuse; a real child process renices.
    reg.set_prompt(Box::new(|_| false));
    let err = reg
        .call(
            "test",
            "task_manager.set_priority",
            &args(vec![
                ("pid", Json::Num(1.0)),
                ("expected_name", Json::s("init")),
                ("nice", Json::Num(5.0)),
            ]),
            confirmed(),
            210,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    reg.set_prompt(Box::new(|_| true));
    let err = reg
        .call(
            "test",
            "task_manager.set_priority",
            &args(vec![
                ("pid", Json::Num(1.0)),
                ("expected_name", Json::s("init")),
                ("nice", Json::Num(5.0)),
            ]),
            CallOptions::default(),
            211,
        )
        .unwrap_err();
    assert_ne!(err.code(), "not_available");
    #[cfg(target_os = "linux")]
    {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        // Refresh so the snapshot contains the child.
        reg.call(
            "test",
            "task_manager.refresh",
            &args(vec![]),
            confirmed(),
            212,
        )
        .unwrap();
        let changed = reg
            .call(
                "test",
                "task_manager.set_priority",
                &args(vec![
                    ("pid", Json::Num(pid as f64)),
                    ("expected_name", Json::s("sleep")),
                    ("nice", Json::Num(5.0)),
                ]),
                CallOptions::default(),
                213,
            )
            .unwrap();
        assert_eq!(changed.get("nice").and_then(Json::as_f64), Some(5.0));
        assert_eq!(
            changed.get("previous_nice").and_then(Json::as_f64),
            Some(0.0)
        );
        assert!(changed.get("undo_id").is_some());
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn editor_whole_app_verbs_are_dispatched_with_gates() {
    // replace_all_regex / sort_lines / trim_trailing_whitespace /
    // document_stats were catalogued by the editor facade but had
    // no adapter spec or dispatch arm, so they surfaced as
    // unavailable stubs (UnknownAction on direct call).
    let base = temp_workspace("editor-verbs");
    std::fs::write(base.join("workspace/words.txt"), "zebra9  \napple1\n").unwrap();
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        grants: vec!["text_editor.*".into(), "bus.undo".into()],
        allow_editor_body: true,
        trust_client_confirmation: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    let mut reg = opts.build_registry().unwrap();
    reg.set_prompt(Box::new(|_| true));
    // Catalog: available, honest classification, totals unchanged.
    assert_eq!(reg.descriptors().len(), 1295);
    for (id, mutates, sensitive) in [
        ("text_editor.replace_all_regex", true, false),
        ("text_editor.sort_lines", true, false),
        ("text_editor.trim_trailing_whitespace", true, false),
        ("text_editor.document_stats", false, true),
    ] {
        let (desc, allowed, _) = reg
            .descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(desc.available, "{id}");
        assert!(allowed, "{id}");
        assert_eq!(desc.mutates, mutates, "{id}");
        assert_eq!(desc.sensitive, sensitive, "{id}");
        assert!(!desc.host_confirmation_only, "{id}");
        assert_eq!(desc.requires_confirmation, mutates, "{id}");
    }
    let opened = reg
        .call(
            "test",
            "text_editor.open_path",
            &args(vec![(
                "path",
                Json::s(base.join("workspace/words.txt").to_string_lossy()),
            )]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    let tab = opened.get("index").unwrap().as_f64().unwrap();
    // Stats: counts only.
    let stats = reg
        .call(
            "test",
            "text_editor.document_stats",
            &args(vec![("tab", Json::Num(tab))]),
            CallOptions::default(),
            101,
        )
        .unwrap();
    assert_eq!(stats.get("lines").and_then(Json::as_f64), Some(3.0));
    assert_eq!(stats.get("words").and_then(Json::as_f64), Some(2.0));
    // Regex replace-all dispatches and undoes.
    let replaced = reg
        .call(
            "test",
            "text_editor.replace_all_regex",
            &args(vec![
                ("tab", Json::Num(tab)),
                ("pattern", Json::s(r"([a-z]+)(\d)")),
                ("replacement", Json::s("$2$1")),
            ]),
            confirmed(),
            102,
        )
        .unwrap();
    assert_eq!(replaced.get("replaced").and_then(Json::as_f64), Some(2.0));
    let undo_id = replaced
        .get("undo_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    reg.call(
        "test",
        "bus.undo",
        &args(vec![("undo_id", Json::s(&undo_id))]),
        confirmed(),
        103,
    )
    .unwrap();
    // Identical replacement: count reported, no undo token (an
    // undo token here would revert a prior, unrelated edit).
    let same = reg
        .call(
            "test",
            "text_editor.replace_all_regex",
            &args(vec![
                ("tab", Json::Num(tab)),
                ("pattern", Json::s("zebra")),
                ("replacement", Json::s("zebra")),
            ]),
            confirmed(),
            104,
        )
        .unwrap();
    assert_eq!(same.get("replaced").and_then(Json::as_f64), Some(1.0));
    assert!(matches!(same.get("undo_id"), Some(Json::Null)));
    let same = reg
        .call(
            "test",
            "text_editor.replace_all",
            &args(vec![
                ("tab", Json::Num(tab)),
                ("query", Json::s("zebra")),
                ("replacement", Json::s("zebra")),
            ]),
            confirmed(),
            105,
        )
        .unwrap();
    assert!(matches!(same.get("undo_id"), Some(Json::Null)));
    // Trim, then sort; sorting again is a no-op with no token.
    let trimmed = reg
        .call(
            "test",
            "text_editor.trim_trailing_whitespace",
            &args(vec![("tab", Json::Num(tab))]),
            confirmed(),
            106,
        )
        .unwrap();
    assert_eq!(
        trimmed.get("lines_changed").and_then(Json::as_f64),
        Some(1.0)
    );
    let sorted = reg
        .call(
            "test",
            "text_editor.sort_lines",
            &args(vec![("tab", Json::Num(tab))]),
            confirmed(),
            107,
        )
        .unwrap();
    assert_eq!(sorted.get("changed").and_then(Json::as_bool), Some(true));
    let body = reg
        .call(
            "test",
            "text_editor.read_document",
            &args(vec![("tab", Json::Num(tab))]),
            CallOptions::default(),
            108,
        )
        .unwrap();
    assert_eq!(
        body.get("text").and_then(Json::as_str),
        Some("apple1\nzebra9\n")
    );
    let sorted = reg
        .call(
            "test",
            "text_editor.sort_lines",
            &args(vec![("tab", Json::Num(tab))]),
            confirmed(),
            109,
        )
        .unwrap();
    assert_eq!(sorted.get("changed").and_then(Json::as_bool), Some(false));
    assert!(matches!(sorted.get("undo_id"), Some(Json::Null)));
    // Audit carries no pattern or body text.
    for entry in reg.audit_log() {
        assert!(!entry.detail.contains("zebra"), "{}", entry.detail);
        assert!(!entry.detail.contains("[a-z]"), "{}", entry.detail);
    }
    // Without the body capability, stats and regex replace
    // refuse at the facade gate even with a wildcard grant.
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        grants: vec!["text_editor.*".into()],
        trust_client_confirmation: true,
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    let mut reg = opts.build_registry().unwrap();
    reg.set_prompt(Box::new(|_| true));
    // Tab 0 is the initial untitled tab; the body gate is
    // checked before tab contents matter.
    for (id, a) in [
        (
            "text_editor.document_stats",
            args(vec![("tab", Json::Num(0.0))]),
        ),
        (
            "text_editor.replace_all_regex",
            args(vec![
                ("tab", Json::Num(0.0)),
                ("pattern", Json::s("zebra")),
                ("replacement", Json::s("x")),
            ]),
        ),
    ] {
        let err = reg.call("test", id, &a, confirmed(), 201).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    // Readonly grant excludes the sensitive stats read and the
    // mutations.
    let mut reg = registry(&base, &["readonly"]);
    for (id, a) in [
        (
            "text_editor.document_stats",
            args(vec![("tab", Json::Num(0.0))]),
        ),
        (
            "text_editor.sort_lines",
            args(vec![("tab", Json::Num(0.0))]),
        ),
    ] {
        let err = reg.call("test", id, &a, confirmed(), 300).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn text_editor_health_readonly_counts_without_paths() {
    let base = temp_workspace("editor-health");
    let mut reg = registry(&base, &["readonly"]);
    let out = reg
        .call(
            "test",
            "text_editor.health",
            &args(vec![]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(out.get("tabs_total").and_then(Json::as_u64), Some(1));
    assert_eq!(
        out.get("can_read_body").and_then(Json::as_bool),
        Some(false)
    );
    assert_eq!(out.get("write_roots").and_then(Json::as_u64), Some(1));
    let rendered = format!("{out:?}");
    assert!(
        !rendered.contains(&base.to_string_lossy().to_string()),
        "health must not leak paths: {rendered}"
    );
    assert!(!rendered.contains("note.txt"), "{rendered}");
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn viewer_leap2_verbs_are_bus_reachable() {
    // Register only the TTEV adapters: the full-suite registry
    // currently panics on the pre-existing browser.health verb
    // table gap, which must not mask viewer wiring.
    let base = temp_workspace("viewer-leap2");
    std::fs::write(base.join("workspace/coast.png"), b"not a real png").unwrap();
    let caps = crabby_agent::ttev::SuiteCapabilities {
        viewer_read_exif: true,
        read_roots: vec![base.join("workspace")],
        write_roots: vec![base.join("workspace")],
        ..Default::default()
    };
    let mut reg = Registry::new();
    crabby_agent::ttev::register_ttev(&mut reg, &caps);
    reg.grant("*");
    let descriptors = reg.descriptors();
    for id in [
        "image_viewer.health",
        "image_viewer.search_images",
        "image_viewer.read_color_profile",
        "image_viewer.read_metadata",
        "image_viewer.analyze_image",
    ] {
        let (desc, _, _) = descriptors
            .iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(desc.available, "{id} must be bus-reachable");
    }
    let sensitive = |id: &str| {
        descriptors
            .iter()
            .find(|(d, _, _)| d.id == id)
            .map(|(d, _, _)| d.sensitive)
            .unwrap()
    };
    assert!(sensitive("image_viewer.read_metadata"));
    assert!(sensitive("image_viewer.analyze_image"));
    assert!(!sensitive("image_viewer.health"));
    // Health/search work on the empty session gallery.
    let health = reg
        .call(
            "test",
            "image_viewer.health",
            &args(vec![]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    assert_eq!(health.get("total").and_then(Json::as_u64), Some(0));
    assert_eq!(health.get("consistent").and_then(Json::as_bool), Some(true));
    let found = reg
        .call(
            "test",
            "image_viewer.search_images",
            &args(vec![("query", Json::s("coast"))]),
            CallOptions::default(),
            101,
        )
        .unwrap();
    assert_eq!(
        found.get("images").and_then(Json::as_arr).map(|a| a.len()),
        Some(0)
    );
}

#[test]
fn swoop_ttev_verbs_available_and_gated() {
    let base = temp_workspace("swoop");
    let mut reg = registry(&base, &["*"]);
    // All four were counted unavailable before the fold-in;
    // now they are available, with honest classification:
    // inspector sensitive, the three writers host-only.
    for (id, sensitive, host_only) in [
        ("task_manager.process_inspector", true, false),
        ("task_manager.set_efficiency_mode", false, true),
        ("task_manager.set_affinity", false, true),
        ("image_viewer.strip_metadata_copy", false, true),
    ] {
        let (desc, allowed, _) = reg
            .descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"));
        assert!(desc.available, "{id}");
        assert!(allowed, "{id}");
        assert_eq!(desc.sensitive, sensitive, "{id}");
        assert_eq!(desc.host_confirmation_only, host_only, "{id}");
    }
    // Inspector dispatch reaches the facade (unknown pid is a
    // facade error, not unknown-action / not-available).
    let err = reg
        .call(
            "test",
            "task_manager.process_inspector",
            &args(vec![("pid", Json::Num(4_000_000.0))]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_ne!(err.code(), "unknown_action", "{err}");
    assert_ne!(err.code(), "not_available", "{err}");
    // Efficiency/affinity are host-confirmation-only: client
    // confirmation never approves them in-process.
    for (id, call_args) in [
        (
            "task_manager.set_efficiency_mode",
            args(vec![
                ("pid", Json::Num(1.0)),
                ("expected_name", Json::s("init")),
                ("enable", Json::Bool(true)),
            ]),
        ),
        (
            "task_manager.set_affinity",
            args(vec![
                ("pid", Json::Num(1.0)),
                ("expected_name", Json::s("init")),
                ("cpus", Json::Arr(vec![Json::Num(0.0)])),
            ]),
        ),
        ("image_viewer.strip_metadata_copy", args(vec![])),
    ] {
        let err = reg
            .call("test", id, &call_args, confirmed(), 100)
            .unwrap_err();
        assert_ne!(err.code(), "unknown_action", "{id}: {err}");
        assert_ne!(err.code(), "not_available", "{id}: {err}");
    }
    let _ = std::fs::remove_dir_all(&base);
}
