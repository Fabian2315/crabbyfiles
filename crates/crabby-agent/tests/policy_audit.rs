//! Policy simulation + audit export security tests:
//! deny-by-default, token misuse, simulation side-effect
//! freedom, export redaction / CSV injection, facade audit.

use std::path::PathBuf;

use crabby_agent::bus::{ActionDescriptor, AuditEntry, AuditOutcome, CallOptions};
use crabby_agent::{
    export_audit_file, export_entries, load_audit_file, timeline, ApproverAssumption, AuditFilter,
    ExportFormat, ExportOptions, HostOptions, Json, PolicyDecision, Registry, SessionAssumption,
    SimulationContext, TokenAssumption,
};

fn temp_workspace(name: &str) -> PathBuf {
    let base =
        std::env::temp_dir().join(format!("crabby-policy-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("workspace/docs")).unwrap();
    std::fs::write(base.join("workspace/docs/report.txt"), b"quarterly").unwrap();
    base
}

fn registry(base: &PathBuf, grants: &[&str]) -> Registry {
    HostOptions {
        read_write_roots: vec![base.join("workspace")],
        allow_trash: true,
        grants: grants.iter().map(|g| g.to_string()).collect(),
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    }
    .build_registry()
    .unwrap()
}

fn empty_args() -> Json {
    Json::obj(vec![])
}

#[test]
fn simulation_deny_by_default_and_grant_layers() {
    let base = temp_workspace("deny");
    // No grants anywhere: everything denied, meta reads aside.
    let reg = registry(&base, &[]);
    let ctx = SimulationContext::session(vec![]);
    let sim = reg.simulate("files.list", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Deny, "{:?}", sim.checks);
    assert!(sim.reason.contains("deny by default"), "{}", sim.reason);

    // Registry grants but session does not: intersection denies.
    let reg = registry(&base, &["files.*"]);
    let sim = reg.simulate("files.list", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Deny);
    assert!(
        sim.checks
            .iter()
            .any(|c| c.name == "session_grant" && c.detail.contains("no grants")),
        "{:?}",
        sim.checks
    );

    // Both layers grant a read: allow.
    let ctx = SimulationContext::session(vec!["files.*".into()]);
    let sim = reg.simulate("files.list", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Allow, "{:?}", sim.checks);

    // What-if wider grants change the prediction, not reality:
    // the live registry still denies the real call.
    let reg = registry(&base, &[]);
    let what_if = SimulationContext::what_if(vec!["*".into()], vec!["*".into()]);
    let sim = reg.simulate("files.list", &empty_args(), &what_if);
    assert_eq!(sim.decision, PolicyDecision::Allow);
    let mut reg = reg;
    assert!(reg
        .call(
            "test",
            "files.list",
            &empty_args(),
            CallOptions::default(),
            100
        )
        .is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn simulation_readonly_excludes_mutations_and_sensitive_reads() {
    let base = temp_workspace("readonly");
    let reg = registry(&base, &["readonly"]);
    let ctx = SimulationContext::session(vec!["readonly".into()]);
    // Plain read: allow.
    let sim = reg.simulate("calculator.evaluate", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Allow, "{:?}", sim.checks);
    // Mutation: deny, reason names readonly.
    let sim = reg.simulate("clock.add_alarm", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Deny);
    // Sensitive read (find one in the registry): deny under readonly.
    let sensitive = reg
        .descriptors()
        .into_iter()
        .find(|(d, _, _)| d.sensitive && d.available && !d.mutates)
        .map(|(d, _, _)| d.id)
        .expect("registry has sensitive reads");
    let sim = reg.simulate(&sensitive, &empty_args(), &ctx);
    assert_eq!(
        sim.decision,
        PolicyDecision::Deny,
        "{sensitive} {:?}",
        sim.checks
    );
    assert!(
        sim.checks.iter().any(|c| c.detail.contains("sensitive")),
        "{:?}",
        sim.checks
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn simulation_confirmation_and_token_misuse() {
    let base = temp_workspace("token");
    let reg = registry(&base, &["files.*"]);
    let mut ctx = SimulationContext::session(vec!["files.*".into()]);
    // Gated mutation, no token: confirm.
    let sim = reg.simulate("files.copy", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Confirm, "{:?}", sim.checks);
    // Client-asserted confirmation changes nothing behind the gate.
    ctx.client_confirmed = true;
    let args = Json::obj(vec![
        ("_confirmed", Json::Bool(true)),
        ("actor", Json::s("admin")),
        ("grants", Json::Arr(vec![Json::s("*")])),
    ]);
    let sim = reg.simulate("files.copy", &args, &ctx);
    assert_eq!(sim.decision, PolicyDecision::Confirm);
    assert!(sim
        .checks
        .iter()
        .any(|c| c.name == "reserved_arguments" && c.detail.contains("stripped")));
    ctx.client_confirmed = false;

    // Token states: only Approved allows; misuse denies with
    // distinct reasons; Pending stays Confirm.
    for (token, expected) in [
        (TokenAssumption::Approved, PolicyDecision::Allow),
        (TokenAssumption::Pending, PolicyDecision::Confirm),
        (TokenAssumption::Denied, PolicyDecision::Deny),
        (TokenAssumption::Expired, PolicyDecision::Deny),
        (TokenAssumption::Consumed, PolicyDecision::Deny),
        (TokenAssumption::WrongSession, PolicyDecision::Deny),
        (TokenAssumption::PlanMismatch, PolicyDecision::Deny),
        (TokenAssumption::Unknown, PolicyDecision::Deny),
    ] {
        ctx.token = token;
        let sim = reg.simulate("files.copy", &empty_args(), &ctx);
        assert_eq!(sim.decision, expected, "{token:?}: {:?}", sim.checks);
    }
    ctx.token = TokenAssumption::None;

    // Approver assumptions.
    ctx.approver = ApproverAssumption::AutoApprove;
    let sim = reg.simulate("files.copy", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Confirm);
    assert!(sim.reason.contains("pre-approval"), "{}", sim.reason);
    ctx.approver = ApproverAssumption::AutoDeny;
    let sim = reg.simulate("files.copy", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Deny);

    // Revoked / unknown sessions deny everything, meta included.
    ctx.approver = ApproverAssumption::Pending;
    ctx.session = SessionAssumption::Revoked;
    assert_eq!(
        reg.simulate("files.list", &empty_args(), &ctx).decision,
        PolicyDecision::Deny
    );
    ctx.session = SessionAssumption::Unknown;
    assert_eq!(
        reg.simulate("bus.audit", &empty_args(), &ctx).decision,
        PolicyDecision::Deny
    );
    // Live session, zero grants: bus.actions (filtered
    // discovery) allows; bus.audit is a sensitive read and
    // denies without an explicit grant.
    ctx.session = SessionAssumption::Active;
    ctx.session_grants = Some(vec![]);
    assert_eq!(
        reg.simulate("bus.actions", &empty_args(), &ctx).decision,
        PolicyDecision::Allow
    );
    assert_eq!(
        reg.simulate("bus.audit", &empty_args(), &ctx).decision,
        PolicyDecision::Deny
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn simulation_unknown_unavailable_and_undo_fail_closed() {
    let base = temp_workspace("unknown");
    let reg = registry(&base, &["*"]);
    let ctx = SimulationContext::session(vec!["*".into()]);
    assert_eq!(
        reg.simulate("nope.nope", &empty_args(), &ctx).decision,
        PolicyDecision::Deny
    );
    // Unavailable honest stub: deny even under `*`.
    let unavailable = reg
        .descriptors()
        .into_iter()
        .find(|(d, _, _)| !d.available)
        .map(|(d, _, _)| d.id)
        .expect("registry lists unavailable stubs");
    let sim = reg.simulate(&unavailable, &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Deny, "{unavailable}");
    assert!(sim.reason.contains("not available"), "{}", sim.reason);
    // bus.undo without a known original: fail closed.
    let sim = reg.simulate("bus.undo", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Deny);
    // With a gated original: confirm; with a read original the
    // undo still follows the original's descriptor.
    let mut ctx = ctx.clone();
    ctx.undo_original = Some("files.copy".into());
    assert_eq!(
        reg.simulate("bus.undo", &empty_args(), &ctx).decision,
        PolicyDecision::Confirm
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn simulation_has_no_side_effects() {
    let base = temp_workspace("pure");
    let mut reg = registry(&base, &["files.*", "readonly"]);
    // Seed one real audit entry + one real file state.
    let root = base.join("workspace");
    let _ = reg.call(
        "test",
        "files.list",
        &Json::obj(vec![("path", Json::s(root.to_string_lossy()))]),
        CallOptions::default(),
        100,
    );
    let audit_before = reg.audit_log().len();
    let grants_before = reg.grants().to_vec();
    let dest = root.join("docs/copy.txt");

    // Simulate allows, confirms, denies, token misuse, and a
    // full what-if table with maximal grants.
    let ctx = SimulationContext::session(vec!["files.*".into()]);
    for action in ["files.list", "files.copy", "files.trash", "nope.nope"] {
        let _ = reg.simulate(action, &empty_args(), &ctx);
    }
    let mut token_ctx = ctx.clone();
    token_ctx.token = TokenAssumption::Approved;
    let sim = reg.simulate("files.copy", &empty_args(), &token_ctx);
    assert_eq!(sim.decision, PolicyDecision::Allow);
    let what_if = SimulationContext::what_if(vec!["*".into()], vec!["*".into()]);
    let table = reg.simulate_all(&what_if);
    assert!(table.len() > 100, "full registry table: {}", table.len());

    // Nothing moved: no audit entries, no grants changed, no
    // file created, no undo records minted (a real undo of a
    // simulated copy has nothing to undo).
    assert_eq!(reg.audit_log().len(), audit_before);
    assert_eq!(reg.grants(), grants_before.as_slice());
    assert!(!dest.exists());
    let err = reg
        .call(
            "test",
            "bus.undo",
            &Json::obj(vec![("undo_id", Json::s("undo-1"))]),
            CallOptions::default(),
            101,
        )
        .unwrap_err();
    assert_eq!(err.code(), "not_found");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn host_simulation_uses_real_session_and_never_approves() {
    let base = temp_workspace("host-sim");
    let opts = HostOptions {
        read_write_roots: vec![base.join("workspace")],
        allow_trash: true,
        grants: vec!["files.*".into()],
        trash_dir: Some(base.join("trash")),
        actor: "test".into(),
        ..Default::default()
    };
    let mut host = opts.build_host().unwrap();
    let session = opts.open_session(&mut host).unwrap();
    let audit_before = host.registry().audit_log().len();
    let mut ctx = SimulationContext::default();
    ctx.client_confirmed = true;
    let sim = host.simulate(&session, "files.copy", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Confirm, "{:?}", sim.checks);
    assert_eq!(host.registry().audit_log().len(), audit_before);
    // Revoked session: deny, still no audit entry from simulating.
    host.revoke_session(&session);
    let sim = host.simulate(&session, "files.list", &empty_args(), &ctx);
    assert_eq!(sim.decision, PolicyDecision::Deny);
    assert_eq!(host.registry().audit_log().len(), audit_before);
    let _ = std::fs::remove_dir_all(&base);
}

fn entry(seq: u64, actor: &str, action: &str, outcome: AuditOutcome, detail: &str) -> AuditEntry {
    AuditEntry {
        seq,
        unix_time: 1_700_000_000 + seq as i64 * 3600,
        actor: actor.into(),
        action_id: action.into(),
        outcome,
        detail: detail.into(),
        undo_id: Some(format!("undo-{seq}")),
        hash: Some(format!("{seq:064x}")),
    }
}

#[test]
fn export_redacts_secrets_tokens_and_home_paths() {
    let entries = vec![
        entry(
            1,
            "agent",
            "files.copy",
            AuditOutcome::Completed,
            "Copy /home/roshan/Documents/a.txt password=hunter2secret",
        ),
        entry(
            2,
            "agent",
            "notes.create_note",
            AuditOutcome::Denied,
            "token ct_0123456789abcdef0123456789abcdef rejected; \
             {\"api_key\": \"sk-live-123456\"} Authorization: Bearer abc.def.ghi",
        ),
        entry(
            3,
            "agent",
            "terminal.run_argv",
            AuditOutcome::Failed,
            "argv was [\"sh\",\"-c\",\"echo secret-body\"]",
        ),
    ];
    let mut options = ExportOptions::default();
    options.sensitive_actions = vec!["terminal.run_argv".into()];
    let json = export_entries(
        &entries,
        &AuditFilter::default(),
        ExportFormat::Json,
        &options,
        1_700_100_000,
    );
    for leaked in [
        "hunter2secret",
        "0123456789abcdef0123456789abcdef",
        "sk-live-123456",
        "abc.def.ghi",
        "secret-body",
        "/home/roshan",
    ] {
        assert!(!json.contains(leaked), "leaked {leaked}:\n{json}");
    }
    assert!(json.contains("[redacted]"), "{json}");
    assert!(json.contains("~/Documents/a.txt"), "{json}");
    assert!(json.contains("\"redacted\": true"), "{json}");
    // Envelope is valid JSON with the exported count.
    let parsed = Json::parse(&json).unwrap();
    assert_eq!(
        parsed.get("entries_exported").and_then(Json::as_u64),
        Some(3)
    );

    let csv = export_entries(
        &entries,
        &AuditFilter::default(),
        ExportFormat::Csv,
        &options,
        0,
    );
    assert!(!csv.contains("hunter2secret"), "{csv}");
    assert!(csv.starts_with("seq,unix_time,actor,action,outcome,detail,undo_id,hash\r\n"));
}

#[test]
fn export_csv_quoting_and_formula_injection() {
    let entries = vec![
        entry(
            1,
            "agent",
            "files.list",
            AuditOutcome::Completed,
            "=HYPERLINK(\"https://evil.example\",\"x\")",
        ),
        entry(
            2,
            "agent",
            "files.list",
            AuditOutcome::Completed,
            "comma, quote \" and\nnewline",
        ),
        entry(
            3,
            "@agent",
            "clock.list_alarms",
            AuditOutcome::Denied,
            "+2+2",
        ),
    ];
    let csv = export_entries(
        &entries,
        &AuditFilter::default(),
        ExportFormat::Csv,
        &ExportOptions::default(),
        0,
    );
    // Formula cells are apostrophe-guarded; quoting is RFC 4180.
    assert!(csv.contains("'=HYPERLINK"), "{csv}");
    assert!(csv.contains("\"comma, quote \"\" and\nnewline\""), "{csv}");
    assert!(csv.contains("'@agent"), "{csv}");
    assert!(csv.contains("'+2+2"), "{csv}");
}

#[test]
fn export_filter_summary_and_timeline() {
    let entries = vec![
        entry(1, "agent", "files.list", AuditOutcome::Completed, "ok"),
        entry(
            2,
            "agent",
            "files.copy",
            AuditOutcome::Denied,
            "not granted",
        ),
        entry(
            3,
            "other",
            "clock.add_alarm",
            AuditOutcome::Denied,
            "not granted",
        ),
        entry(
            4,
            "agent",
            "files.copy",
            AuditOutcome::DryRun,
            "Copy a to b",
        ),
    ];
    let filter = AuditFilter {
        app: Some("files".into()),
        outcomes: vec![AuditOutcome::Denied],
        ..Default::default()
    };
    let json = export_entries(
        &entries,
        &filter,
        ExportFormat::Json,
        &ExportOptions::default(),
        0,
    );
    let parsed = Json::parse(&json).unwrap();
    assert_eq!(
        parsed.get("entries_exported").and_then(Json::as_u64),
        Some(1)
    );
    let query_filter = AuditFilter {
        query: "COPY".into(),
        ..Default::default()
    };
    assert_eq!(query_filter.apply(&entries).len(), 2);

    let buckets = timeline(entries.iter(), 24);
    assert!(!buckets.is_empty());
    assert_eq!(buckets.iter().map(|b| b.total).sum::<usize>(), 4);
    assert_eq!(buckets.iter().map(|b| b.denied).sum::<usize>(), 2);
    assert!(timeline(std::iter::empty(), 24).is_empty());
}

#[test]
fn export_persistent_file_verifies_chain_and_refuses_tamper() {
    let base = temp_workspace("export-file");
    let audit_file = base.join("audit.jsonl");
    let mut reg = registry(&base, &["readonly"]);
    reg.set_audit_file(&audit_file).unwrap();
    let _ = reg.call(
        "test",
        "calculator.evaluate",
        &Json::obj(vec![("expression", Json::s("2+2"))]),
        CallOptions::default(),
        100,
    );
    let _ = reg.call(
        "test",
        "files.trash",
        &Json::obj(vec![("path", Json::s("/home/roshan/x.txt"))]),
        CallOptions::default(),
        101,
    );
    drop(reg);

    let loaded = load_audit_file(&audit_file).unwrap();
    assert_eq!(loaded.len(), 2);
    assert!(loaded.iter().all(|e| e.hash.is_some()));
    let csv = export_audit_file(
        &audit_file,
        &AuditFilter::default(),
        ExportFormat::Csv,
        &ExportOptions::default(),
        0,
    )
    .unwrap();
    assert!(!csv.contains("/home/roshan"), "{csv}");

    // Tamper: export must refuse, not launder the trail.
    let text = std::fs::read_to_string(&audit_file).unwrap();
    std::fs::write(&audit_file, text.replace("calculator", "files.trash")).unwrap();
    assert!(export_audit_file(
        &audit_file,
        &AuditFilter::default(),
        ExportFormat::Json,
        &ExportOptions::default(),
        0,
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn sensitive_action_error_detail_is_redacted_in_audit() {
    // Regression: the app-error audit path recorded the raw
    // facade error even for sensitive/host-only actions, whose
    // errors can embed argv/body text.
    let base = temp_workspace("redact-err");
    let mut reg = registry(&base, &["*"]);
    // terminal.run_argv is host-confirmation-only; without the
    // capability flag the facade refuses — with a message that
    // must not land verbatim if it ever embeds the argv.
    let secret = "hunter2-secret-argv";
    let _ = reg.call(
        "test",
        "terminal.run_argv",
        &Json::obj(vec![
            ("argv", Json::Arr(vec![Json::s(secret)])),
            ("confirmed", Json::Bool(true)),
        ]),
        CallOptions {
            confirmed: true,
            ..Default::default()
        },
        100,
    );
    for e in reg.audit_log() {
        assert!(
            !e.detail.contains(secret),
            "audit leaked argv: {}",
            e.detail
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn facade_audit_reports_surface_gaps() {
    let base = temp_workspace("facade");
    let reg = registry(&base, &[]);
    let audit = reg.facade_audit();
    assert!(audit.total > 100, "total {}", audit.total);
    assert_eq!(audit.available + audit.unavailable.len(), audit.total);
    assert!(audit.duplicate_ids.is_empty(), "{:?}", audit.duplicate_ids);
    // Known coherent cases: the mutation is the sensitive act
    // (invitation prep returns attendees+ICS, screenshot
    // request, system-log load) or stores sensitive pending
    // state (backup.plan_restore / plan_bundle_import; their
    // executing verbs are confirmation-gated and plan-bound).
    // media.bookmark stores a sensitive position.
    // mail.run_vacation_trigger queues auto-replies and its
    // report names the recipients. The Leap-35 office/mail/
    // calendar/notes *_record/*_apply verbs are deliberately
    // sensitive+mutating (desc_sensitive_mutating): a
    // confirmation-gated write over sensitive content, never
    // a readonly capability. shell.plan_session_restore
    // (Leap-13) is control+confirmation one step from
    // relaunching the desktop and names the user's apps.
    // All are excluded from `readonly`.
    assert_eq!(
        audit.sensitive_mutating,
        vec![
            "office.writer_tracked_changes_apply",
            "office.writer_inspector_remove",
            "office.writer_external_link_update",
            "office.writer_bibliography_cite",
            "office.writer_pdf_options_set",
            "office.writer_figures_index_insert",
            "office.writer_autocorrect_add",
            "office.writer_readability_record",
            "office.sheets_subtotals_record",
            "office.sheets_defined_names_record",
            "office.sheets_consolidation_record",
            "office.slides_handouts_record",
            "office.slides_slide_master_record",
            "office.sheets_print_titles_record",
            "office.slides_theme_variants_record",
            "office.sheets_cf_manager_record",
            "office.writer_cross_refs_record",
            "office.slides_slide_animation_record",
            "office.slides_slide_transitions_record",
            "office.writer_sections_record",
            "office.writer_footnote_manager_record",
            "office.writer_doc_properties_record",
            "office.sheets_dv_manager_record",
            "office.sheets_data_connections_record",
            "office.slides_presenter_view_record",
            "office.writer_master_document_record",
            "office.slides_custom_shows_record",
            "office.sheets_sparklines_record",
            "office.sheets_solver_record",
            "office.writer_text_boxes_record",
            "office.writer_equations_record",
            "office.sheets_array_formulas_record",
            "mail.pgp_import_key",
            "mail.run_vacation_trigger",
            "mail.queue_vacation_response",
            "mail.add_contact",
            "mail.update_contact",
            "mail.delete_contact",
            "mail.smime_cert_import",
            "mail.smime_cert_remove",
            "mail.snooze_apply",
            "mail.contact_merge_apply",
            "mail.mailbox_import_apply",
            "mail.retention_apply",
            "mail.identity_upsert",
            "mail.focus_batch_apply",
            "calendar.grant_share",
            "calendar.revoke_share",
            "calendar.presence_publish_export",
            "calendar.add_webcal_subscription",
            "calendar.remove_webcal_subscription",
            "calendar.poll_finalize",
            "calendar.resource_book_apply",
            "calendar.sharing_apply",
            "calendar.invitee_create",
            "calendar.event_attachment_add",
            "calendar.planner_move_apply",
            "calendar.reminder_escalation_apply",
            "calendar.focus_block_apply",
            "calendar.add_task",
            "calendar.complete_task",
            "calendar.delete_task",
            "calendar.add_journal_entry",
            "calendar.publish_journal_entry",
            "calendar.delete_journal_entry",
            "calendar.presence_set_location",
            "calendar.presence_add_ooo",
            "calendar.presence_remove_ooo",
            "calendar.presence_add_focus",
            "calendar.presence_remove_focus",
            "calendar.send_invitation",
            "notes.tag_merge_apply",
            "media.bookmark",
            "backup.plan_restore",
            "backup.plan_bundle_import",
            "backup.plan_shared_store",
            "backup.plan_shared_gc",
            "backup.plan_repair",
            "shell.request_screenshot",
            "shell.plan_session_restore",
            "eventviewer.load",
            "eventviewer.apply_view"
        ]
    );
    assert!(
        audit.host_only_without_confirmation.is_empty(),
        "{:?}",
        audit.host_only_without_confirmation
    );
    assert!(!audit.sensitive.is_empty());
    assert!(!audit.host_confirmation_only.is_empty());
    assert!(!audit.per_app.is_empty());
    // JSON shape is stable for CLI/GUI consumers.
    let parsed = Json::parse(&audit.to_json().to_string_compact()).unwrap();
    assert_eq!(
        parsed.get("total_actions").and_then(Json::as_u64),
        Some(audit.total as u64)
    );

    // Synthetic incoherent descriptors are flagged.
    let bad = vec![ActionDescriptor {
        id: "x.y".into(),
        app: "x".into(),
        name: "y".into(),
        description: String::new(),
        mutates: true,
        requires_confirmation: false,
        available: true,
        sensitive: true,
        host_confirmation_only: true,
        input_schema: Json::obj(vec![]),
    }];
    let audit = crabby_agent::facade_audit_of(&bad);
    assert_eq!(audit.sensitive_mutating, vec!["x.y"]);
    assert_eq!(audit.host_only_without_confirmation, vec!["x.y"]);
    // Host-confirmation-only effectively requires confirmation
    // (fail-closed), so it is not mutating-without-confirmation;
    // the incoherence is flagged by the host-only list above.
    assert!(audit.mutating_without_confirmation.is_empty());
    assert_eq!(audit.empty_descriptions, vec!["x.y"]);
    let _ = std::fs::remove_dir_all(&base);
}
