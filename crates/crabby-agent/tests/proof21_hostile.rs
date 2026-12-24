//! Proof round 21 seeded hostile/false-ready regressions.
use crabby_agent::bus::*;
use crabby_agent::host::*;
use crabby_agent::json::Json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[test]
fn json_numbers_are_strict_and_exact() {
    for bad in [
        "01",
        "-01",
        "1.",
        "1.e3",
        "1e-999",
        "-1e-999",
        "9007199254740993",
        "-9007199254740993",
        "1e999",
        "--1",
        "1e+",
        ".5",
        "+1",
    ] {
        assert!(Json::parse(bad).is_err(), "{bad} must be refused");
    }
    assert_eq!(Json::parse("9007199254740992").unwrap().as_i64(), None);
    assert!(Json::parse("0").is_ok() && Json::parse("-0.5e2").is_ok());
    // Node-count amplification: 300k tiny nodes in <1MiB.
    let many = format!("[{}]", "0,".repeat(300_000) + "0");
    assert!(Json::parse(&many).is_err(), "node cap");
}

#[test]
fn json_serializer_handles_deep_constructed_value() {
    let mut v = Json::Num(1.0);
    for _ in 0..20_000 {
        v = Json::Arr(vec![v]);
    }
    let s = v.to_string_compact();
    assert!(s.len() > 40_000);
    drop(v); // Drop is iterative now (proof24), as is the serializer.
}

struct App {
    calls: Arc<AtomicUsize>,
    desc: ActionDescriptor,
}
impl SemanticApp for App {
    fn app_id(&self) -> &'static str {
        Box::leak(self.desc.app.clone().into_boxed_str())
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![self.desc.clone()]
    }
    fn call(&mut self, _a: &str, _args: &Json, _c: bool, _n: i64) -> Result<CallOutcome, BusError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(CallOutcome::read(Json::obj(vec![("ok", Json::Bool(true))])))
    }
    fn undo(&mut self, _t: &UndoToken, _n: i64) -> Result<Json, BusError> {
        Ok(Json::obj(vec![]))
    }
}
fn desc(id: &str, app: &str, name: &str) -> ActionDescriptor {
    ActionDescriptor {
        id: id.into(),
        app: app.into(),
        name: name.into(),
        description: "d".into(),
        mutates: true,
        requires_confirmation: false,
        available: true,
        sensitive: false,
        host_confirmation_only: false,
        input_schema: crabby_agent::bus::schema(&[]),
    }
}

#[test]
fn host_only_without_confirmation_never_executes_ungated() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut d = desc("clock.kill", "clock", "kill");
    d.host_confirmation_only = true; // requires_confirmation=false: incoherent
    let mut reg = Registry::new();
    reg.register(Box::new(App {
        calls: calls.clone(),
        desc: d,
    }));
    reg.grant("*");
    let mut host = Host::new(reg);
    let s = host.open_session("agent", vec!["*".into()]).unwrap();
    let out = host
        .request(&s, "clock.kill", &Json::obj(vec![]), false, 100)
        .unwrap();
    assert!(
        matches!(out, RequestOutcome::Confirmation(_)),
        "must gate, got {out:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn malformed_descriptor_is_not_grantable_by_app_wildcard() {
    let calls = Arc::new(AtomicUsize::new(0));
    // id prefix disagrees with app: files.* must not cover evil.copy.
    let d = desc("evil.copy", "files", "copy");
    let mut reg = Registry::new();
    reg.register(Box::new(App {
        calls: calls.clone(),
        desc: d,
    }));
    reg.grant("files.*");
    assert!(reg
        .call(
            "agent",
            "evil.copy",
            &Json::obj(vec![]),
            CallOptions::default(),
            100
        )
        .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(
        !reg.descriptors()
            .iter()
            .find(|(d, _, _)| d.id == "evil.copy")
            .unwrap()
            .1
    );
}

#[test]
fn schema_unknown_type_pattern_and_required_fail_closed() {
    let mut d = desc("clock.x", "clock", "x");
    d.mutates = false;
    d.input_schema =
        Json::parse(r#"{"type":"object","properties":{"a":{"type":"strin"}},"required":[]}"#)
            .unwrap();
    assert!(validate_against_schema(&d, &Json::parse(r#"{"a":1}"#).unwrap()).is_err());
    d.input_schema = Json::parse(
        r#"{"type":"object","properties":{"a":{"type":"string","pattern":"^a+$"}},"required":[]}"#,
    )
    .unwrap();
    assert!(
        validate_against_schema(&d, &Json::parse(r#"{"a":"bbb"}"#).unwrap()).is_err(),
        "unknown pattern must not pass"
    );
    d.input_schema = Json::parse(r#"{"type":"object","properties":{},"required":[42]}"#).unwrap();
    assert!(validate_against_schema(&d, &Json::obj(vec![])).is_err());
    assert!(opt_f64(&Json::obj(vec![("x", Json::Num(f64::NAN))]), "x").is_err());
    assert!(arg_f64(&Json::obj(vec![("x", Json::Num(f64::INFINITY))]), "x").is_err());
}

#[test]
fn zero_grant_introspection_does_not_disclose_catalog_shape() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut reg = Registry::new();
    reg.register(Box::new(App {
        calls: calls.clone(),
        desc: desc("clock.secret_verb", "clock", "secret_verb"),
    }));
    reg.grant("*");
    let mut host = Host::new(reg);
    let s = host.open_session("agent", vec![]).unwrap();
    let out = host
        .request(&s, "bus.session", &Json::obj(vec![]), false, 100)
        .unwrap();
    let RequestOutcome::Completed(v) = out else {
        panic!("{out:?}")
    };
    let text = v.to_string_compact();
    assert!(!text.contains("clock"), "app names leaked: {text}");
    assert_eq!(
        v.get("counts")
            .and_then(|c| c.get("total"))
            .and_then(Json::as_f64),
        Some(0.0),
        "{text}"
    );
}

#[test]
fn actor_labels_reject_padding_and_invisible_format() {
    let mut host = Host::new(Registry::new());
    for actor in [
        " agent",
        "agent ",
        "agent\u{fe0f}",
        "agent\u{e0041}",
        "agent\u{180b}",
        "a\u{00a0}b",
    ] {
        assert!(host.open_session(actor, vec![]).is_err(), "{actor:?}");
    }
}

#[test]
fn mcp_envelope_strictness() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut reg = Registry::new();
    reg.register(Box::new(App {
        calls,
        desc: desc("clock.x", "clock", "x"),
    }));
    reg.grant("*");
    let mut host = Host::new(reg);
    let s = host.open_session("agent", vec!["*".into()]).unwrap();
    for frame in [
        r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":9007199254740992,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":42}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":[]}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"abc"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]}"#,
    ] {
        let msg = Json::parse(frame).unwrap();
        let reply = crabby_agent::mcp::handle_message(&mut host, &s, &msg, 100).unwrap();
        assert!(
            reply.get("error").is_some(),
            "{frame} -> {}",
            reply.to_string_compact()
        );
    }
    // Malformed tool name must be invalid_input, not unknown-action dispatch.
    let msg=Json::parse(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"clock___x","arguments":{}}}"#).unwrap();
    let reply = crabby_agent::mcp::handle_message(&mut host, &s, &msg, 100).unwrap();
    assert!(
        reply.to_string_compact().contains("invalid_input"),
        "{}",
        reply.to_string_compact()
    );
}

#[test]
fn audit_search_like_detail_is_redacted() {
    let mut d = desc("notes.search_notes", "notes", "search_notes");
    d.mutates = false;
    struct SearchApp(ActionDescriptor);
    impl SemanticApp for SearchApp {
        fn app_id(&self) -> &'static str {
            "notes"
        }
        fn descriptors(&self) -> Vec<ActionDescriptor> {
            vec![self.0.clone()]
        }
        fn plan(&mut self, _a: &str, _args: &Json) -> Result<String, BusError> {
            Ok("search for hunter2secret".into())
        }
        fn call(
            &mut self,
            _a: &str,
            _args: &Json,
            _c: bool,
            _n: i64,
        ) -> Result<CallOutcome, BusError> {
            Ok(CallOutcome::read(Json::obj(vec![])))
        }
        fn undo(&mut self, _t: &UndoToken, _n: i64) -> Result<Json, BusError> {
            Ok(Json::obj(vec![]))
        }
    }
    let mut reg = Registry::new();
    reg.register(Box::new(SearchApp(d)));
    reg.grant("*");
    let _ = reg
        .plan("agent", "notes.search_notes", &Json::obj(vec![]), 100)
        .unwrap();
    assert!(
        reg.audit_log()
            .iter()
            .all(|e| !e.detail.contains("hunter2secret")),
        "{:?}",
        reg.audit_log()
    );
}

#[test]
fn export_summary_and_action_are_redacted_and_csv_formula_guarded() {
    let entry = AuditEntry {
        seq: 1,
        unix_time: 1,
        actor: "password=hunter2".into(),
        action_id: "=cmd".into(),
        outcome: AuditOutcome::Completed,
        detail: "ok".into(),
        undo_id: None,
        hash: None,
    };
    let out = crabby_agent::audit_export::export_entries(
        &[entry.clone()],
        &crabby_agent::AuditFilter::default(),
        crabby_agent::ExportFormat::Json,
        &crabby_agent::ExportOptions::default(),
        2,
    );
    assert!(!out.contains("hunter2"), "{out}");
    let csv = crabby_agent::audit_export::export_entries(
        &[AuditEntry {
            detail: "  =2+2".into(),
            ..entry
        }],
        &crabby_agent::AuditFilter::default(),
        crabby_agent::ExportFormat::Csv,
        &crabby_agent::ExportOptions::default(),
        2,
    );
    assert!(
        csv.contains("'  =2+2") || csv.contains("\"'  =2+2\""),
        "{csv}"
    );
}

#[test]
fn host_options_reject_false_ready_values() {
    for args in [
        vec!["--confirmation-ttl", "0"],
        vec!["--confirmation-ttl", "99999"],
        vec!["--actor", ""],
        vec!["--actor", " agent"],
        vec!["--allow", "bogus pattern"],
        vec!["--audit-file", "/tmp/x", "--no-audit-file"],
        vec!["--store-channel", ""],
        vec![
            "--store-key-hex",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
        vec!["--live-dir", ""],
        vec!["--root-ro", "--allow-all"],
    ] {
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        assert!(
            crabby_agent::HostOptions::parse(&owned).is_err(),
            "{args:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn ipc_token_file_permissions_and_serve_zero() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("crabby-proof21-ipc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("crabby-agent.token"),
        format!("{}\n", "a".repeat(64)),
    )
    .unwrap();
    std::fs::set_permissions(
        dir.join("crabby-agent.token"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(
        crabby_agent::ipc::read_token(&dir).is_err(),
        "world-readable token must refuse"
    );
    std::fs::set_permissions(
        dir.join("crabby-agent.token"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(crabby_agent::ipc::read_token(&dir).unwrap(), "a".repeat(64));
    // serve(Some(0)) must handle zero requests and return immediately.
    let server = crabby_agent::ipc::IpcServer::bind(&dir).unwrap();
    let mut host = Host::new(Registry::new());
    let s = host.open_session("agent", vec![]).unwrap();
    server.serve(&mut host, &s, Some(0), &|| 100).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
