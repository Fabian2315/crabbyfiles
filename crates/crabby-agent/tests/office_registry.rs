//! Office adapter on the agent bus: deny-by-default, sensitive
//! content reads (explicit grant, never `readonly`),
//! confirmation-gated writes over in-process models, and
//! honest unknown-action errors.

use crabby_agent::bus::CallOptions;
use crabby_agent::{HostOptions, Json, Registry};

fn registry(grants: &[&str]) -> Registry {
    let opts = HostOptions {
        grants: grants.iter().map(|g| g.to_string()).collect(),
        actor: "test".into(),
        // Registry-level confirmed path, as in bus.rs/host.rs
        // helpers; host-token approval is covered by host.rs.
        trust_client_confirmation: true,
        ..Default::default()
    };
    opts.build_registry().unwrap()
}

fn args(pairs: Vec<(&str, Json)>) -> Json {
    Json::obj(pairs)
}

#[test]
fn office_verbs_registered_and_deny_by_default() {
    let mut reg = registry(&[]);
    let office: Vec<_> = reg
        .descriptors()
        .into_iter()
        .filter(|(d, _, _)| d.app == "office")
        .collect();
    assert_eq!(office.len(), 104); // Leap-35 office depth verbs included
    assert_eq!(
        office.iter().filter(|(d, _, _)| d.mutates).count(),
        48,
        "48 write verbs (Leap-35 depth included), all confirmation-gated"
    );
    assert!(office
        .iter()
        .filter(|(d, _, _)| d.mutates)
        .all(|(d, _, _)| d.requires_confirmation));
    assert_eq!(
        office.iter().filter(|(d, _, _)| d.sensitive).count(),
        88,
        "88 content verbs are sensitive, excluded from readonly"
    );

    let err = reg
        .call(
            "test",
            "office.writer_summary",
            &args(vec![]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
}

#[test]
fn office_content_reads_are_sensitive_writes_need_grant_and_confirmation() {
    // Document content (titles/headings/cells/notes) is
    // sensitive like text_editor.read_document: `readonly`
    // cannot read it, an explicit grant can.
    let mut reg = registry(&["readonly"]);
    let err = reg
        .call(
            "test",
            "office.writer_summary",
            &args(vec![]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");
    let err = reg
        .call(
            "test",
            "office.slides_notes",
            &args(vec![("slide", Json::Num(0.0))]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    let mut reg = registry(&["office.writer_summary"]);
    let out = reg
        .call(
            "test",
            "office.writer_summary",
            &args(vec![]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    // Registry::call returns the outcome result Json directly
    // (the {"result": ...} wrapper exists only at MCP/host layer).
    let summary = out
        .get("summary")
        .and_then(Json::as_str)
        .unwrap_or_default();
    assert!(summary.contains("words"), "{summary}");

    // Readonly cannot write even when confirmed.
    let mut reg = registry(&["readonly"]);
    let err = reg
        .call(
            "test",
            "office.sheets_set_cell",
            &args(vec![
                ("sheet", Json::Num(0.0)),
                ("addr", Json::s("A1")),
                ("input", Json::s("42")),
            ]),
            CallOptions {
                dry_run: false,
                confirmed: true,
            },
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    // Explicit grant without confirmation is still refused.
    let mut reg = registry(&["office.sheets_set_cell", "office.sheets_get_cell"]);
    let err = reg
        .call(
            "test",
            "office.sheets_set_cell",
            &args(vec![
                ("sheet", Json::Num(0.0)),
                ("addr", Json::s("A1")),
                ("input", Json::s("42")),
            ]),
            CallOptions::default(),
            100,
        )
        .unwrap_err();
    assert_eq!(err.code(), "needs_confirmation", "grant passed: {err:?}");

    // Grant + confirmation writes, and the read sees it.
    reg.call(
        "test",
        "office.sheets_set_cell",
        &args(vec![
            ("sheet", Json::Num(0.0)),
            ("addr", Json::s("A1")),
            ("input", Json::s("42")),
        ]),
        CallOptions {
            dry_run: false,
            confirmed: true,
        },
        100,
    )
    .unwrap();
    let out = reg
        .call(
            "test",
            "office.sheets_get_cell",
            &args(vec![("sheet", Json::Num(0.0)), ("addr", Json::s("A1"))]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    // Registry::call returns the outcome result Json directly
    // (the {"result": ...} wrapper exists only at MCP/host layer).
    let summary = out
        .get("summary")
        .and_then(Json::as_str)
        .unwrap_or_default();
    assert!(summary.contains("42"), "{summary}");
}

#[test]
fn office_pivot_read_and_materialise_plan_confirm() {
    let mut reg = registry(&["office.*"]);
    let confirmed = CallOptions {
        dry_run: false,
        confirmed: true,
    };
    // Seed a tiny table in sheet 0 away from the demo block.
    for (addr, input) in [
        ("A20", "Region"),
        ("B20", "Sales"),
        ("A21", "East"),
        ("B21", "100"),
        ("A22", "West"),
        ("B22", "50"),
        ("A23", "East"),
        ("B23", "25"),
    ] {
        reg.call(
            "test",
            "office.sheets_set_cell",
            &args(vec![
                ("sheet", Json::Num(0.0)),
                ("addr", Json::s(addr)),
                ("input", Json::s(input)),
            ]),
            confirmed,
            100,
        )
        .unwrap();
    }
    let pivot_args = |confirm: bool| {
        args(vec![
            ("sheet", Json::Num(0.0)),
            ("range", Json::s("A20:B23")),
            ("spec", Json::s("rows:Region values:sum:Sales")),
            ("target_sheet", Json::Num(0.0)),
            ("target_addr", Json::s("D20")),
            ("confirm", Json::Bool(confirm)),
        ])
    };
    // Read-only pivot summary + CSV.
    let out = reg
        .call(
            "test",
            "office.sheets_pivot",
            &args(vec![
                ("sheet", Json::Num(0.0)),
                ("range", Json::s("A20:B23")),
                ("spec", Json::s("rows:Region values:sum:Sales")),
            ]),
            CallOptions::default(),
            100,
        )
        .unwrap();
    let summary = out.get("summary").and_then(Json::as_str).unwrap_or("");
    assert!(summary.contains("pivot read-only"), "{summary}");
    assert!(summary.contains("East"), "{summary}");
    // Materialise plan writes nothing; confirm writes values.
    let out = reg
        .call(
            "test",
            "office.sheets_pivot_materialise",
            &pivot_args(false),
            confirmed,
            100,
        )
        .unwrap();
    let summary = out.get("summary").and_then(Json::as_str).unwrap_or("");
    assert!(summary.contains("plan only"), "{summary}");
    let out = reg
        .call(
            "test",
            "office.sheets_pivot_materialise",
            &pivot_args(true),
            confirmed,
            100,
        )
        .unwrap();
    let summary = out.get("summary").and_then(Json::as_str).unwrap_or("");
    assert!(summary.contains("materialised"), "{summary}");
    // Second confirm refuses whole: target now holds content.
    assert!(reg
        .call(
            "test",
            "office.sheets_pivot_materialise",
            &pivot_args(true),
            confirmed,
            100,
        )
        .is_err());
}
