//! MCP (Model Context Protocol) adapter over stdio JSON-RPC.
//!
//! Newline-delimited JSON-RPC 2.0 on stdin/stdout, the MCP
//! stdio transport. Each bus action becomes one MCP tool
//! (`files.copy` → `files__copy`; dots are not valid in every
//! client's tool-name grammar). `tools/list` shows only tools
//! this session is granted — ungranted, sensitive, host-only,
//! and unavailable verbs are not disclosed to a caller that
//! cannot use them (a zero-grant session lists nothing) — and
//! listing is not authorization: every `tools/call` re-checks
//! grants and confirmation in the registry, and denials come back as
//! `isError` results with a stable machine-readable code so the
//! calling agent can adjust instead of retrying blindly.
//!
//! Two meta-arguments are accepted on every tool call and
//! stripped before dispatch: `_dry_run` (plan only) and
//! `_confirmation_token` (execute a previously planned,
//! host-approved mutation exactly once). Every other
//! identity/authority assertion an agent might write —
//! `_confirmed`, `actor`, `permissions`, `session_id`, … — is
//! stripped and ignored by the host gate ([`crate::host`]):
//! actor identity and grants come from the host-owned session
//! bound to this stdio connection, and approval is a host-side
//! decision no tool argument can express. A confirmation-gated
//! call without a token returns the plan plus a single-use
//! token (`needs_confirmation`, or
//! `approved_pending_execution` when the host approver already
//! approved); re-calling with `_confirmation_token` executes
//! that exact plan once.
//!
//! Nothing here opens a socket. Stdout is protocol-only; all
//! diagnostics go to stderr.

use std::io::{BufRead, Write};

use crate::host::{Host, SessionId};
use crate::json::{
    frame_trim, is_canonical_confirmation_token, is_display_forgery, read_frame_line,
    sanitized_reflection, Json,
};

pub const SUPPORTED_PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
pub const DEFAULT_PROTOCOL: &str = "2025-03-26";

pub fn tool_name(action_id: &str) -> String {
    action_id.replace('.', "__")
}
pub fn action_id(tool: &str) -> String {
    tool.replace("__", ".")
}

/// Tool-name grammar: `segment(__segment)+` where each segment
/// is the grant-grammar segment (`[a-z0-9_]`, 1-64 chars).
/// Underscores may lead/trail a segment (`clock.add_` is a
/// well-formed action and must be callable as `clock__add_`),
/// but `___` is malformed: it is the ambiguous boundary where
/// an app trailing underscore and a verb leading underscore
/// encode identically, so neither action is nameable here.
fn tool_name_well_formed(name: &str) -> bool {
    let segment = |seg: &str| {
        !seg.is_empty()
            && seg.len() <= 64
            && seg
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    name.len() <= 160 && !name.contains("___") && {
        let mut parts = name.split("__");
        match (parts.next(), parts.next()) {
            (Some(first), Some(second)) => segment(first) && segment(second) && parts.all(segment),
            _ => false,
        }
    }
}

/// Can this action id be named by a tool name that decodes
/// back to exactly it? `clock_.add` encodes to `clock___add`,
/// which decodes to `clock._add`: listing it would promise a
/// tool no call can reach, and calling that name would
/// dispatch a different action. Such actions stay reachable
/// over IPC (exact action ids) but are not listed here.
fn tool_name_representable(action: &str) -> bool {
    let name = tool_name(action);
    tool_name_well_formed(&name) && action_id(&name) == action
}

/// Handle one JSON-RPC message; `None` for notifications.
/// `session` is the host-owned session bound to this
/// transport; it, not anything in the message, determines
/// actor identity and grants.
pub fn handle_message(
    host: &mut Host,
    session: &SessionId,
    msg: &Json,
    now_unix: i64,
) -> Option<Json> {
    if !matches!(msg, Json::Obj(_)) {
        // Batch arrays / scalars are not MCP requests; answer
        // with an envelope error instead of silently dropping.
        return Some(Json::obj(vec![
            ("jsonrpc", Json::s("2.0")),
            ("id", Json::Null),
            (
                "error",
                Json::obj(vec![
                    ("code", Json::Num(-32600.0)),
                    ("message", Json::s("invalid JSON-RPC request envelope")),
                ]),
            ),
        ]));
    }
    let id = msg.get("id").cloned();
    if id.is_none() {
        // Notification (initialized, cancelled, …): no reply,
        // and never executed as a request.
        return None;
    }
    let id = id.unwrap();
    // Strict envelope, fail closed: a frame that is not a
    // well-formed JSON-RPC 2.0 request must not reach dispatch
    // by defaulting (missing/wrong jsonrpc, non-string method,
    // or an object/array id echoed back as if valid).
    // Numeric ids must be exact integers: a fractional or
    // >2^53 id cannot round-trip and must not be echoed as if
    // it named the request. String ids are length-bounded.
    let id_ok = match &id {
        Json::Null => true,
        Json::Str(s) => s.len() <= 256 && !s.chars().any(is_display_forgery),
        Json::Num(_) => id.as_i64().is_some(),
        _ => false,
    };
    let method = msg.get("method").and_then(Json::as_str);
    // Exact envelope shape: a response-shaped frame carrying
    // result/error (or any authority-flavoured extra member)
    // alongside method/params is not a request and must not
    // reach dispatch.
    let envelope_shape_ok = match msg {
        Json::Obj(map) => map
            .keys()
            .all(|k| matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params")),
        _ => false,
    };
    if !envelope_shape_ok
        || !id_ok
        || msg.get("jsonrpc").and_then(Json::as_str) != Some("2.0")
        || method.is_none_or(|m| m.is_empty() || m.len() > 128 || m.chars().any(is_display_forgery))
    {
        return Some(Json::obj(vec![
            ("jsonrpc", Json::s("2.0")),
            ("id", if id_ok { id } else { Json::Null }),
            (
                "error",
                Json::obj(vec![
                    ("code", Json::Num(-32600.0)),
                    ("message", Json::s("invalid JSON-RPC request envelope")),
                ]),
            ),
        ]));
    }
    let method = method.unwrap();
    let params = msg.get("params").cloned().unwrap_or(Json::Null);
    let result = match method {
        "initialize" => {
            if !matches!(params, Json::Obj(_))
                || params
                    .get("protocolVersion")
                    .is_some_and(|v| v.as_str().is_none())
                || params
                    .get("capabilities")
                    .is_some_and(|v| !matches!(v, Json::Obj(_)))
                || params.get("clientInfo").is_some_and(|v| {
                    !matches!(v, Json::Obj(_))
                        || ["name", "version"].iter().any(|key| {
                            v.get(key).is_some_and(|field| {
                                field.as_str().is_none_or(|s| {
                                    s.is_empty()
                                        || s.len() > 128
                                        || s.chars().any(is_display_forgery)
                                })
                            })
                        })
                })
            {
                return Some(Json::obj(vec![
                    ("jsonrpc", Json::s("2.0")),
                    ("id", id),
                    (
                        "error",
                        Json::obj(vec![
                            ("code", Json::Num(-32602.0)),
                            ("message", Json::s("invalid initialize params")),
                        ]),
                    ),
                ]));
            }
            let requested = params
                .get("protocolVersion")
                .and_then(Json::as_str)
                .unwrap_or(DEFAULT_PROTOCOL);
            let version = if SUPPORTED_PROTOCOLS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL
            };
            Ok(Json::obj(vec![
                ("protocolVersion", Json::s(version)),
                (
                    "capabilities",
                    Json::obj(vec![(
                        "tools",
                        Json::obj(vec![("listChanged", Json::Bool(false))]),
                    )]),
                ),
                (
                    "serverInfo",
                    Json::obj(vec![
                        ("name", Json::s("crabby-agent")),
                        ("version", Json::s(env!("CARGO_PKG_VERSION"))),
                    ]),
                ),
                (
                    "instructions",
                    Json::s(
                        "Crabby suite semantic actions. Call bus__session to introspect this session's effective grants and allowed actions. Deny-by-default: ungranted tools \
                         return permission_denied. Pass _dry_run:true to plan a mutation. \
                         A confirmation-gated mutation returns a plan and a single-use \
                         confirmation_token; it executes only after host approval, by \
                         re-calling the same tool with the same arguments plus \
                         _confirmation_token before it expires. There is no argument \
                         that asserts approval, identity, or permissions. Host-confirmation-only tools (terminal execute, kill, editor \
                         save/open, viewer open) additionally need their host \
                         capability flag; client _confirmed never approves them. \
                         Mutations return an undo_id usable with bus__undo (itself confirmation-\
                         gated the same way).",
                    ),
                ),
            ]))
        }
        "ping" => {
            if matches!(params, Json::Null | Json::Obj(_)) {
                Ok(Json::obj(vec![]))
            } else {
                Err((-32602, "invalid ping params".to_string()))
            }
        }
        "tools/list" => {
            // Pagination is not implemented and no cursor is
            // ever issued: accepting and ignoring one would
            // silently return the first (only) page again.
            if !matches!(params, Json::Null | Json::Obj(_)) || params.get("cursor").is_some() {
                Err((
                    -32602,
                    "invalid tools/list params (cursor pagination not supported)".to_string(),
                ))
            } else {
                Ok(tools_list(host, session))
            }
        }
        "tools/call" => Ok(tools_call(host, session, &params, now_unix)),
        // Do not reflect an unbounded hostile method string.
        other => Err((
            -32601,
            format!("method not found: {}", sanitized_reflection(other, 64)),
        )),
    };
    Some(match result {
        Ok(result) => Json::obj(vec![
            ("jsonrpc", Json::s("2.0")),
            ("id", id),
            ("result", result),
        ]),
        Err((code, message)) => Json::obj(vec![
            ("jsonrpc", Json::s("2.0")),
            ("id", id),
            (
                "error",
                Json::obj(vec![
                    ("code", Json::Num(code as f64)),
                    ("message", Json::s(message)),
                ]),
            ),
        ]),
    })
}

fn tools_list(host: &Host, session: &SessionId) -> Json {
    let tools: Vec<Json> = host
        .descriptors(session)
        .iter()
        .filter(|(desc, allowed, _)| *allowed && tool_name_representable(&desc.id))
        .map(|(desc, allowed, reason)| {
            let mut schema = desc.input_schema.clone();
            if let Json::Obj(map) = &mut schema {
                if let Some(Json::Obj(props)) = map.get_mut("properties") {
                    props.insert(
                        "_dry_run".into(),
                        Json::obj(vec![
                            ("type", Json::s("boolean")),
                            ("description", Json::s("Plan only; do not execute")),
                        ]),
                    );
                    props.insert(
                        "_confirmation_token".into(),
                        Json::obj(vec![
                            ("type", Json::s("string")),
                            (
                                "description",
                                Json::s(
                                    "Single-use token from a prior planned call;                                      executes that exact host-approved plan once",
                                ),
                            ),
                        ]),
                    );
                }
            }
            Json::obj(vec![
                ("name", Json::s(tool_name(&desc.id))),
                (
                    "description",
                    Json::s(format!("{} [{reason}]", desc.description)),
                ),
                ("inputSchema", schema),
                (
                    "annotations",
                    Json::obj(vec![
                        ("readOnlyHint", Json::Bool(!desc.mutates)),
                        (
                            "destructiveHint",
                            Json::Bool(desc.mutates && desc.effective_requires_confirmation()),
                        ),
                        ("idempotentHint", Json::Bool(false)),
                        ("openWorldHint", Json::Bool(false)),
                    ]),
                ),
                // Non-standard but harmless extras for Crabby-aware
                // clients; strict MCP clients ignore them.
                ("x-crabby-action", Json::s(&desc.id)),
                ("x-crabby-allowed", Json::Bool(*allowed)),
                ("x-crabby-available", Json::Bool(desc.available)),
                ("x-crabby-sensitive", Json::Bool(desc.sensitive)),
                (
                    "x-crabby-host-confirmation-only",
                    Json::Bool(desc.host_confirmation_only),
                ),
            ])
        })
        .collect();
    Json::obj(vec![("tools", Json::Arr(tools))])
}

fn tools_call(host: &mut Host, session: &SessionId, params: &Json, now_unix: i64) -> Json {
    // Strict types, fail closed -- mirroring the IPC envelope.
    // Type-confused fields must never silently default into
    // execution: `_dry_run: "true"` used to mean "not a dry
    // run" and execute, a non-string `_confirmation_token` was
    // ignored and re-planned, `_dry_run: true` together with a
    // token executed the mutation, and non-object arguments
    // were passed through to verbs that ignore missing fields.
    let invalid = |host: &mut Host, action: &str, message: &str| {
        let actor = host
            .session_actor(session)
            .unwrap_or("mcp-client")
            .to_string();
        host.registry_mut().record_external_denial(
            &actor,
            action,
            format!("invalid MCP tools/call refused: {message}"),
            now_unix,
        );
        let structured = Json::obj(vec![
            ("code", Json::s("invalid_input")),
            ("message", Json::s(message)),
        ]);
        Json::obj(vec![
            (
                "content",
                Json::Arr(vec![Json::obj(vec![
                    ("type", Json::s("text")),
                    ("text", Json::s(structured.to_string_compact())),
                ])]),
            ),
            ("structuredContent", structured),
            ("isError", Json::Bool(true)),
        ])
    };
    if !matches!(params, Json::Obj(_)) {
        return invalid(host, "<none>", "params must be a JSON object");
    }
    let Some(name) = params.get("name").and_then(Json::as_str) else {
        return invalid(host, "<none>", "tool name must be a string");
    };
    // Tool-name grammar mirrors the grant grammar (see
    // tool_name_well_formed): a name outside it is malformed
    // input, not an unknown action to dispatch.
    let name_ok = tool_name_well_formed(name);
    if !name_ok {
        return invalid(host, "<none>", "tool name is malformed");
    }
    let name = name.to_string();
    let action = action_id(&name);
    let mut arguments = match params.get("arguments") {
        None => Json::obj(vec![]),
        Some(args @ Json::Obj(_)) => args.clone(),
        Some(_) => return invalid(host, &action, "arguments must be a JSON object"),
    };
    // Only the two meta-arguments are read here. Reserved
    // identity/approval keys are stripped inside the host gate
    // before planning or hashing, so they cannot influence
    // dispatch even if a future transport forgets to.
    let mut dry_run = false;
    let mut confirmation_token: Option<String> = None;
    if let Json::Obj(map) = &mut arguments {
        match map.remove("_dry_run") {
            None => {}
            Some(value) => match value.as_bool() {
                Some(flag) => dry_run = flag,
                None => return invalid(host, &action, "_dry_run must be a boolean"),
            },
        }
        match map.remove("_confirmation_token") {
            None => {}
            Some(value) => match value.as_str() {
                Some(token) if is_canonical_confirmation_token(token) => {
                    confirmation_token = Some(token.to_string())
                }
                _ => {
                    return invalid(
                        host,
                        &action,
                        "_confirmation_token must be a non-empty string",
                    )
                }
            },
        }
    }
    if dry_run && confirmation_token.is_some() {
        return invalid(
            host,
            &action,
            "_dry_run and _confirmation_token are mutually exclusive",
        );
    }
    let outcome = match &confirmation_token {
        Some(token) => host
            .execute(session, token, &action, &arguments, now_unix)
            .map(|result| (false, result)),
        None => host
            .request(session, &action, &arguments, dry_run, now_unix)
            .map(|outcome| outcome.to_json()),
    };
    let (structured, is_error) = match outcome {
        Ok((is_error, structured)) => (structured, is_error),
        Err(e) => (e.to_json(), true),
    };
    Json::obj(vec![
        (
            "content",
            Json::Arr(vec![Json::obj(vec![
                ("type", Json::s("text")),
                ("text", Json::s(structured.to_string_compact())),
            ])]),
        ),
        ("structuredContent", structured),
        ("isError", Json::Bool(is_error)),
    ])
}

/// Serve MCP on the given streams until EOF. One request per
/// line; oversized or malformed lines get a JSON-RPC parse
/// error and the session continues.
pub fn serve_stdio<R: BufRead, W: Write>(
    host: &mut Host,
    session: &SessionId,
    mut input: R,
    mut output: W,
    now: &dyn Fn() -> i64,
) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        // Bounded frame read: an oversized/endless line is
        // refused by the parser cap without being buffered
        // whole first (see json::read_frame_line).
        if !read_frame_line(&mut input, &mut line)? {
            return Ok(());
        }
        let trimmed = frame_trim(&line);
        if trimmed.is_empty() {
            continue;
        }
        let response = match Json::parse(trimmed) {
            Ok(msg) => handle_message(host, session, &msg, now()),
            Err(e) => Some(Json::obj(vec![
                ("jsonrpc", Json::s("2.0")),
                ("id", Json::Null),
                (
                    "error",
                    Json::obj(vec![
                        ("code", Json::Num(-32700.0)),
                        ("message", Json::s(format!("parse error: {e}"))),
                    ]),
                ),
            ])),
        };
        if let Some(response) = response {
            writeln!(output, "{}", response.to_string_compact())?;
            output.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingApp(Arc<AtomicUsize>);
    impl crate::bus::SemanticApp for CountingApp {
        fn app_id(&self) -> &'static str {
            "clock"
        }
        fn descriptors(&self) -> Vec<crate::bus::ActionDescriptor> {
            vec![crate::bus::ActionDescriptor {
                id: "clock.add_alarm".into(),
                app: "clock".into(),
                name: "add_alarm".into(),
                description: "add".into(),
                mutates: true,
                requires_confirmation: false,
                available: true,
                sensitive: false,
                host_confirmation_only: false,
                input_schema: Json::obj(vec![]),
            }]
        }
        fn call(
            &mut self,
            _a: &str,
            _args: &Json,
            _c: bool,
            _n: i64,
        ) -> Result<crate::bus::CallOutcome, crate::bus::BusError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(crate::bus::CallOutcome::read(Json::obj(vec![(
                "added",
                Json::Bool(true),
            )])))
        }
        fn undo(
            &mut self,
            _t: &crate::bus::UndoToken,
            _n: i64,
        ) -> Result<Json, crate::bus::BusError> {
            Ok(Json::obj(vec![]))
        }
    }

    fn host() -> (Host, SessionId, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut registry = crate::bus::Registry::new();
        registry.register(Box::new(CountingApp(calls.clone())));
        registry.grant("clock.*");
        let mut host = Host::new(registry);
        let session = host.open_session("agent", vec!["clock.*".into()]).unwrap();
        (host, session, calls)
    }

    fn call_msg(arguments: &str) -> Json {
        Json::parse(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"clock__add_alarm","arguments":{arguments}}}}}"#
        )).unwrap()
    }

    fn is_error(reply: &Json) -> bool {
        reply
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(Json::as_bool)
            == Some(true)
            || reply.get("error").is_some()
    }

    #[test]
    fn wrong_typed_meta_arguments_fail_closed_without_executing() {
        let (mut host, session, calls) = host();
        for args in [
            r#"{"_dry_run":"true"}"#,
            r#"{"_dry_run":1}"#,
            r#"{"_confirmation_token":42}"#,
            r#"{"_confirmation_token":""}"#,
            r#"{"_dry_run":true,"_confirmation_token":"ct_x"}"#,
            r#"[]"#,
            r#""junk""#,
            r#"42"#,
        ] {
            let reply = handle_message(&mut host, &session, &call_msg(args), 100).unwrap();
            assert!(is_error(&reply), "{args}: {reply:?}");
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "no malformed call may execute"
        );
        // Well-typed dry run still plans only; plain call still executes.
        let reply =
            handle_message(&mut host, &session, &call_msg(r#"{"_dry_run":true}"#), 101).unwrap();
        assert!(!is_error(&reply), "{reply:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let reply = handle_message(&mut host, &session, &call_msg(r#"{}"#), 102).unwrap();
        assert!(!is_error(&reply), "{reply:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn malformed_envelope_and_params_do_not_execute() {
        let (mut host, session, calls) = host();
        for frame in [
            // No / wrong jsonrpc version, non-string method.
            r#"{"id":1,"method":"tools/call","params":{"name":"clock__add_alarm","arguments":{}}}"#,
            r#"{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"clock__add_alarm","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":42,"params":{}}"#,
            // params / name type confusion.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":42,"arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}"#,
            // id must be string/number/null, not an object echo.
            r#"{"jsonrpc":"2.0","id":{"x":1},"method":"tools/call","params":{"name":"clock__add_alarm","arguments":{}}}"#,
        ] {
            let msg = Json::parse(frame).unwrap();
            let reply = handle_message(&mut host, &session, &msg, 100).unwrap();
            assert!(is_error(&reply), "{frame}: {reply:?}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn proof69_forgery_id_method_clientinfo_and_token_refused() {
        let (mut host, session, calls) = host();
        for frame in [
            "{\"jsonrpc\":\"2.0\",\"id\":\"x\\u202ey\",\"method\":\"ping\"}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"a\\u200bb\",\"version\":\"1\"}}}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":42}}}",
        ] {
            let msg = Json::parse(frame).unwrap();
            let reply = handle_message(&mut host, &session, &msg, 100).unwrap();
            assert!(is_error(&reply), "{frame}: {reply:?}");
            assert!(!reply.to_string_compact().contains('\u{202e}'));
        }
        // Unknown method with format chars is not reflected raw.
        let msg = Json::parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\\u202ey\"}").unwrap();
        let reply = handle_message(&mut host, &session, &msg, 100).unwrap();
        assert!(is_error(&reply));
        assert!(!reply.to_string_compact().contains('\u{202e}'), "{reply:?}");
        // Non-canonical confirmation token: invalid, no execution.
        let reply = handle_message(
            &mut host,
            &session,
            &call_msg(r#"{"_confirmation_token":"ct_x"}"#),
            100,
        )
        .unwrap();
        assert!(is_error(&reply), "{reply:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn serve_stdio_survives_invalid_utf8_frame() {
        let (mut host, session, _calls) = host();
        let mut input: Vec<u8> = vec![0xff, 0xfe, b'\n'];
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let mut output: Vec<u8> = Vec::new();
        serve_stdio(
            &mut host,
            &session,
            std::io::Cursor::new(input),
            &mut output,
            &|| 100,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("-32700"), "{text}");
        assert!(text.contains("\"id\":7"), "{text}");
    }

    #[test]
    fn proof88_response_shaped_envelope_does_not_execute() {
        let (mut host, session, calls) = host();
        for frame in [
            // A response-shaped frame (result/error member) that
            // also carries method+params is not a request.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"clock__add_alarm","arguments":{}},"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"clock__add_alarm","arguments":{}},"error":{"code":0}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"clock__add_alarm","arguments":{}},"actor":"admin"}"#,
        ] {
            let msg = Json::parse(frame).unwrap();
            let reply = handle_message(&mut host, &session, &msg, 100).unwrap();
            assert!(is_error(&reply), "{frame}: {reply:?}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod proof169_tests {
    use super::*;

    #[test]
    fn proof169_non_json_whitespace_padding_is_parse_error_not_trim_repair() {
        let mut registry = crate::bus::Registry::new();
        registry.grant("*");
        let mut host = Host::new(registry);
        let session = host.open_session("agent", vec!["*".into()]).unwrap();
        // NBSP / ideographic-space padding is not JSON
        // whitespace: the frame must be refused, not
        // Unicode-trimmed into an executed request.
        let mut input: Vec<u8> = Vec::new();
        input.extend_from_slice(
            "\u{a0}{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\u{a0}\n".as_bytes(),
        );
        input.extend_from_slice(
            "\u{3000}{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n".as_bytes(),
        );
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let mut output: Vec<u8> = Vec::new();
        serve_stdio(
            &mut host,
            &session,
            std::io::Cursor::new(input),
            &mut output,
            &|| 100,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.matches("-32700").count(), 2, "{text}");
        assert!(text.contains("\"id\":7"), "{text}");
        assert!(!text.contains("\"id\":1"), "{text}");
        assert!(!text.contains("\"id\":2"), "{text}");
    }
}
