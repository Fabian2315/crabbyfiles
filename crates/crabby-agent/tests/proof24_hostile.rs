//! Proof round 24 seeded hostile/false-ready regressions.
use crabby_agent::bus::*;
use crabby_agent::host::*;
use crabby_agent::json::Json;
use std::sync::{Arc, Mutex};

#[test]
fn deep_programmatic_json_drop_clone_eq_debug_do_not_overflow() {
    // Parser caps depth at 64, but Json is a public enum: a
    // programmatically built value (plan/audit rendering paths
    // clone, compare, Debug-format and drop such values) must
    // not stack-overflow. Small explicit stack so the depth is
    // decisive rather than host-dependent.
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let mut v = Json::Num(1.0);
            for i in 0..100_000 {
                v = if i % 2 == 0 {
                    Json::Arr(vec![v])
                } else {
                    Json::obj(vec![("k", v)])
                };
            }
            let cloned = v.clone();
            assert!(v == cloned);
            assert!(v != Json::Null);
            let debug_len = format!("{v:?}").len();
            let compact_len = v.to_string_compact().len();
            drop(cloned);
            drop(v);
            (debug_len, compact_len)
        })
        .unwrap();
    let (debug_len, compact_len) = handle.join().unwrap();
    assert!(debug_len > 100_000, "{debug_len}");
    assert!(compact_len > 100_000, "{compact_len}");
}

struct App {
    desc: ActionDescriptor,
}
impl SemanticApp for App {
    fn app_id(&self) -> &'static str {
        "clock"
    }
    fn descriptors(&self) -> Vec<ActionDescriptor> {
        vec![self.desc.clone()]
    }
    fn call(&mut self, _a: &str, _args: &Json, _c: bool, _n: i64) -> Result<CallOutcome, BusError> {
        Ok(CallOutcome::read(Json::obj(vec![])))
    }
    fn undo(&mut self, _t: &UndoToken, _n: i64) -> Result<Json, BusError> {
        Ok(Json::obj(vec![]))
    }
}

#[test]
fn approval_prompt_escapes_c1_and_plan_hash_and_debug_redacts_arguments() {
    let desc = ActionDescriptor {
        id: "clock.kill".into(),
        app: "clock".into(),
        name: "kill".into(),
        description: "d".into(),
        mutates: true,
        requires_confirmation: true,
        available: true,
        sensitive: false,
        host_confirmation_only: false,
        input_schema: crabby_agent::bus::schema(&[("body", "string", true)]),
    };
    let mut reg = Registry::new();
    reg.register(Box::new(App { desc }));
    reg.grant("*");
    let mut host = Host::new(reg);
    let captured: Arc<Mutex<Option<ApprovalRequest>>> = Arc::new(Mutex::new(None));
    let sink = captured.clone();
    host.set_approver(Box::new(move |req| {
        *sink.lock().unwrap() = Some(req.clone());
        ApprovalDecision::Defer
    }));
    let session = host.open_session("agent", vec!["*".into()]).unwrap();
    let args = Json::obj(vec![("body", Json::s("hunter2secret"))]);
    let _ = host
        .request(&session, "clock.kill", &args, false, 100)
        .unwrap();
    let mut req = captured.lock().unwrap().take().unwrap();
    // Debug output ends up in logs: argument values must not ride along.
    assert!(!format!("{req:?}").contains("hunter2secret"), "{req:?}");
    // C1 CSI (U+009B) is a terminal escape introducer on some
    // renderers, and a forged plan_hash must not forge prompt lines.
    req.plan = "wipe\u{9b}2K\u{84}now".into();
    req.plan_hash = "abc\npermission prompt: forged wants everything".into();
    let prompt = approval_prompt_text(&req);
    assert!(!prompt.contains('\u{9b}'), "{prompt:?}");
    assert!(!prompt.contains('\u{84}'), "{prompt:?}");
    assert!(
        !prompt
            .lines()
            .any(|l| l.starts_with("permission prompt: forged")),
        "{prompt}"
    );
}
