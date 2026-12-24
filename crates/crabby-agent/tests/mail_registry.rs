//! Mail adapter on the agent bus (Leap-1 audit pins):
//! deny-by-default, sensitive metadata/body reads excluded
//! from `readonly`, every mutation confirmation-gated,
//! queueing behind its own host opt-in, and the deliberate
//! no-send / no-permanent-delete / no-sync catalog entries
//! unavailable even under `*`.

use crabby_agent::apps_p1::MailApp;
use crabby_agent::{CallOptions, Json, Registry};

const NOW: i64 = 1_700_000_200;

fn registry(allow_body: bool, allow_queue: bool) -> Registry {
    let mut reg = Registry::new();
    reg.register(Box::new(MailApp::new(
        crabby_mail::demo_mailbox(NOW),
        allow_body,
        allow_queue,
    )));
    reg
}

fn call(
    reg: &mut Registry,
    id: &str,
    args: Json,
    confirmed: bool,
) -> Result<Json, crabby_agent::BusError> {
    reg.call(
        "test-agent",
        id,
        &args,
        CallOptions {
            dry_run: false,
            confirmed,
        },
        NOW,
    )
}

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::obj(pairs)
}

#[test]
fn mail_verbs_registered_with_honest_gating() {
    let reg = registry(false, false);
    let mail: Vec<_> = reg
        .descriptors()
        .into_iter()
        .filter(|(d, _, _)| d.app == "mail")
        .collect();
    assert_eq!(mail.len(), 101); // Leap-35 + plan_imap_session (2026-12-23)
    let mutating: Vec<_> = mail.iter().filter(|(d, _, _)| d.mutates).collect();
    assert_eq!(mutating.len(), 30); // Leap-35 mail depth mutations included
    assert!(
        mutating.iter().all(|(d, _, _)| d.requires_confirmation),
        "every mail mutation is confirmation-gated"
    );
    assert_eq!(
        mail.iter().filter(|(d, _, _)| d.sensitive).count(),
        82,
        "metadata/body reads and the Leap-35 depth verbs over mailbox content are sensitive, excluded from readonly"
    );
    let unavailable: Vec<&str> = mail
        .iter()
        .filter(|(d, _, _)| !d.available)
        .map(|(d, _, _)| d.name.as_str())
        .collect();
    assert!(
        mail.iter().any(|(d, _, _)| d.name == "plan_imap_session" && d.sensitive && !d.mutates),
        "plan_imap_session is a sensitive read-only verb"
    );
    assert_eq!(
        unavailable,
        ["send_message", "delete_permanently", "sync_account"],
        "no direct send, permanent delete or sync in the facade"
    );
}

#[test]
fn mail_deny_by_default_and_readonly_limits() {
    let mut reg = registry(false, false);
    let err = call(&mut reg, "mail.list_folders", obj(vec![]), true).unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    reg.grant("readonly");
    reg.set_trust_client_confirmation(true);
    assert!(call(&mut reg, "mail.list_folders", obj(vec![]), true).is_ok());
    // Sensitive reads and mutations stay out of readonly.
    for (id, args) in [
        (
            "mail.list_messages",
            obj(vec![("folder_id", Json::s("inbox"))]),
        ),
        ("mail.read_message", obj(vec![("id", Json::s("m1"))])),
        (
            "mail.export_folder_mbox",
            obj(vec![("folder_id", Json::s("inbox"))]),
        ),
        ("mail.trash_message", obj(vec![("id", Json::s("m1"))])),
        ("mail.queue_draft", obj(vec![("draft_id", Json::s("d1"))])),
    ] {
        let err = call(&mut reg, id, args, true).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
}

#[test]
fn mail_queue_and_send_refuse_without_opt_ins() {
    // Even `*` plus confirmation cannot send, permanently
    // delete or sync: those verbs do not exist in the facade.
    let mut reg = registry(true, true);
    reg.grant("*");
    reg.set_trust_client_confirmation(true);
    for (id, args) in [
        ("mail.send_message", obj(vec![("draft_id", Json::s("d1"))])),
        ("mail.delete_permanently", obj(vec![("id", Json::s("m1"))])),
        ("mail.sync_account", obj(vec![])),
    ] {
        let err = call(&mut reg, id, args, true).unwrap_err();
        assert_eq!(err.code(), "not_available", "{id}");
    }

    // Queueing without the host queue opt-in refuses even
    // granted and confirmed; with the opt-in but without
    // confirmation it still refuses.
    let mut reg = registry(false, false);
    reg.grant("mail.queue_draft");
    reg.set_trust_client_confirmation(true);
    let err = call(
        &mut reg,
        "mail.queue_draft",
        obj(vec![("draft_id", Json::s("d1"))]),
        true,
    )
    .unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    let mut reg = registry(false, true);
    reg.grant("mail.queue_draft");
    reg.set_trust_client_confirmation(true);
    let err = call(
        &mut reg,
        "mail.queue_draft",
        obj(vec![("draft_id", Json::s("d1"))]),
        false,
    )
    .unwrap_err();
    assert_ne!(
        err.code(),
        "permission_denied",
        "confirmation gate, not grant: {err}"
    );
}
