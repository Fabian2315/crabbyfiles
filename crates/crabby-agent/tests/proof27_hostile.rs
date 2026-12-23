//! Proof round 27 seeded hostile/false-ready regressions.
use crabby_agent::bus::*;
use crabby_agent::host::*;
use crabby_agent::json::Json;
use crabby_agent::HostOptions;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct App {
    desc: ActionDescriptor,
    calls: Arc<AtomicUsize>,
}
impl SemanticApp for App {
    fn app_id(&self) -> &'static str {
        // Registry keys apps by descriptor app in these tests;
        // the descriptor carries the real app segment.
        "clock"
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
        mutates: false,
        requires_confirmation: false,
        available: true,
        sensitive: false,
        host_confirmation_only: false,
        input_schema: crabby_agent::bus::schema(&[]),
    }
}

fn host_with(d: ActionDescriptor) -> (Host, SessionId, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut reg = Registry::new();
    reg.register(Box::new(App {
        desc: d,
        calls: calls.clone(),
    }));
    reg.grant("*");
    let mut host = Host::new(reg);
    let session = host.open_session("agent", vec!["*".into()]).unwrap();
    (host, session, calls)
}

fn mcp(host: &mut Host, session: &SessionId, frame: &str) -> Json {
    let msg = Json::parse(frame).unwrap();
    crabby_agent::mcp::handle_message(host, session, &msg, 100).unwrap()
}

#[test]
fn mcp_listed_tool_with_trailing_underscore_verb_is_callable() {
    // Grant grammar allows `_` anywhere in a segment, so
    // clock.add_ is well-formed, grantable and listed as
    // clock__add_ -- but the tools/call grammar rejected
    // trailing underscores, making the listed tool uncallable.
    let (mut host, session, calls) = host_with(desc("clock.add_", "clock", "add_"));
    let list = mcp(
        &mut host,
        &session,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    );
    assert!(list.to_string_compact().contains("clock__add_"), "{list:?}");
    let reply = mcp(
        &mut host,
        &session,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"clock__add_","arguments":{}}}"#,
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "{reply:?}");
    assert!(
        !reply.to_string_compact().contains("invalid_input"),
        "{reply:?}"
    );
}

#[test]
fn mcp_unrepresentable_tool_name_is_not_listed_false_ready() {
    // clock_.add encodes to clock___add, which decodes to
    // clock._add: the encoding cannot name this action, so
    // listing it promises a tool no call can reach (and a call
    // to that name would dispatch a different action).
    let (mut host, session, _calls) = host_with(desc("clock_.add", "clock_", "add"));
    let list = mcp(
        &mut host,
        &session,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    );
    assert!(
        !list.to_string_compact().contains("clock___add"),
        "{list:?}"
    );
}

#[test]
fn ipc_malformed_action_id_is_invalid_input_not_unknown_action() {
    // IPC grammar accepted clock..add / .clock.add / clock.
    // and forwarded them to the host as unknown actions
    // (quota-charged, audited as a real attempt). Action ids
    // are exactly app.name in the grant grammar; anything else
    // is a malformed envelope, refused before dispatch.
    let (mut host, session, calls) = host_with(desc("clock.add", "clock", "add"));
    for action in [
        "clock..add",
        ".clock.add",
        "clock.",
        "clock.add.extra",
        "clock",
    ] {
        let req = crabby_agent::ipc::request_json("right", action, Json::obj(vec![]), false, None);
        let reply = crabby_agent::ipc::handle_request(&mut host, &session, "right", &req, 100);
        assert!(
            reply.to_string_compact().contains("invalid_input"),
            "{action} -> {reply:?}"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let req = crabby_agent::ipc::request_json("right", "clock.add", Json::obj(vec![]), false, None);
    let reply = crabby_agent::ipc::handle_request(&mut host, &session, "right", &req, 101);
    assert!(
        reply.to_string_compact().contains("\"ok\":true"),
        "{reply:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn invisible_format_chars_are_escaped_and_rejected_consistently() {
    // The invisible-format lists in host prompt escaping,
    // host actor validation, CLI --actor parsing and the
    // types validator had drifted apart: U+034F/U+115F/U+2800/
    // U+3164/U+FFA0/U+FFFC reached the approval prompt raw,
    // and --actor accepted U+1BCA0/U+2800 labels that
    // open_session then rejected (or worse, accepted).
    let mut host = Host::new(Registry::new());
    for actor in [
        "agent\u{115f}",
        "agent\u{2800}",
        "agent\u{3164}",
        "agent\u{ffa0}",
    ] {
        assert!(host.open_session(actor, vec![]).is_err(), "{actor:?}");
    }
    for actor in ["agent\u{1bca0}", "agent\u{2800}", "agent\u{115f}"] {
        let args = vec!["--actor".to_string(), actor.to_string()];
        assert!(HostOptions::parse(&args).is_err(), "{actor:?}");
    }
    // Capture a real ApprovalRequest, then forge its plan.
    let mut d = desc("clock.add", "clock", "add");
    d.mutates = true;
    d.requires_confirmation = true;
    let (mut host, session, _calls) = host_with(d);
    let captured: Arc<std::sync::Mutex<Option<ApprovalRequest>>> =
        Arc::new(std::sync::Mutex::new(None));
    let sink = captured.clone();
    host.set_approver(Box::new(move |req| {
        *sink.lock().unwrap() = Some(req.clone());
        ApprovalDecision::Defer
    }));
    let _ = host
        .request(&session, "clock.add", &Json::obj(vec![]), false, 100)
        .unwrap();
    let mut req = captured.lock().unwrap().take().unwrap();
    req.plan = "wipe\u{34f}\u{115f}\u{2800}\u{3164}\u{ffa0}\u{fffc}now".into();
    let prompt = approval_prompt_text(&req);
    for c in [
        '\u{34f}', '\u{115f}', '\u{2800}', '\u{3164}', '\u{ffa0}', '\u{fffc}',
    ] {
        assert!(!prompt.contains(c), "{c:?} raw in {prompt:?}");
    }
}

#[test]
fn live_store_path_aliases_refuse_startup() {
    // Two live stores at one path (env overrides pointing
    // clock and notes at the same file, or a `./` alias of it)
    // would load as two fresh stores and then persist over
    // each other in different formats. Refuse before anything
    // is registered or loaded.
    let dir = std::env::temp_dir().join(format!("crabby-proof27-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for alias in [
        dir.join("clock-alarms.txt"),
        dir.join("./clock-alarms.txt"),
        dir.join("sub/../clock-alarms.txt"),
    ] {
        let mut paths = crabby_agent::live::LivePaths::under(&dir);
        paths.notes = alias;
        let options = crabby_agent::apps::SuiteHostOptions {
            actor: "agent".into(),
            policy: Default::default(),
            trash_dir: dir.join("trash"),
            export_root: None,
            ttev: Default::default(),
            p1: crabby_agent::apps_p1::P1Options::new(),
            auth_status: None,
            allow_search_installed_apps: false,
            now_unix: 100,
        };
        let mut registry = Registry::new();
        let result = crabby_agent::live::register_live_suite(&mut registry, options, &paths);
        assert!(result.is_err(), "alias accepted: {:?}", paths.notes);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
