//! P1 facade registry wiring: completeness against each
//! facade's own `actions()` catalog, per-app smoke dispatch,
//! and permission-denied paths (deny-by-default, readonly,
//! sensitive surfaces, unavailable verbs, MCP arg stripping).

use std::collections::BTreeSet;

use crabby_agent::apps_p1::{
    register_p1, ArchiveApp, BackupApp, BrowserApp, CalendarApp, MailApp, MediaApp, NotesApp,
    P1Options, PdfApp, StoreApp,
};
use crabby_agent::{mcp, CallOptions, Host, Json, Registry};

const NOW: i64 = 1_700_000_200;
const P1_APPS: [&str; 9] = [
    "browser", "mail", "calendar", "notes", "media", "pdf", "archive", "backup", "store",
];

fn registry_with_demo_state(opts: &P1Options) -> Registry {
    let mut history = crabby_browser::History::new();
    history.record("https://example.com/", "Example", 1_700_000_000);
    let mut bookmarks = crabby_browser::Bookmarks::new();
    bookmarks.add("Example", "https://example.com/", "", 1_700_000_000);
    let mut registry = Registry::new();
    registry.register(Box::new(BrowserApp::new(
        crabby_browser::Session::new(),
        history,
        bookmarks,
        crabby_browser::Downloads::new(),
        crabby_browser::PrivacySettings::default(),
        opts.allow_history,
    )));
    registry.register(Box::new(MailApp::new(
        crabby_mail::demo_mailbox(NOW),
        opts.allow_mail_body,
        opts.allow_mail_queue,
    )));
    registry.register(Box::new(CalendarApp::new(
        crabby_calendar::demo::demo_store(crabby_calendar::Date::new(2026, 12, 15).unwrap()),
        opts.allow_calendar_details,
    )));
    registry.register(Box::new(NotesApp::new(
        crabby_notes::demo_store(NOW),
        opts.allow_notes_body,
    )));
    registry.register(Box::new(MediaApp::new(
        crabby_media::demo::demo_library().0,
        opts.allow_media_scan,
    )));
    registry.register(Box::new(PdfApp::new(
        crabby_pdf::Document::sample(),
        crabby_pdf::AnnotationStore::new(),
        None,
        opts.allow_pdf_text,
    )));
    registry.register(Box::new(ArchiveApp::new(
        crabby_archive::sample_archive(),
        opts.archive_root.clone(),
        opts.allow_archive_content,
        opts.allow_overwrite,
    )));
    registry.register(Box::new(BackupApp::new(
        Vec::new(),
        opts.allow_overwrite,
        opts.allow_backup_prune,
    )));
    registry.register(Box::new(StoreApp::new(
        opts.store_pinned_key,
        &opts.store_channel,
    )));
    registry
}

fn call(reg: &mut Registry, id: &str, args: Json) -> Result<Json, crabby_agent::BusError> {
    reg.call(
        "test-agent",
        id,
        &args,
        CallOptions {
            dry_run: false,
            confirmed: true,
        },
        NOW,
    )
}

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::obj(pairs)
}

#[test]
fn every_facade_action_registered_exactly_once() {
    // Catalogs straight from the facades, independent of the
    // adapters under test.
    let catalogs: Vec<(&str, Vec<String>)> = vec![
        (
            "browser",
            crabby_browser::AgentApi::new(
                crabby_browser::Session::new(),
                crabby_browser::History::new(),
                crabby_browser::Bookmarks::new(),
                crabby_browser::Downloads::new(),
                crabby_browser::PrivacySettings::default(),
                crabby_browser::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "mail",
            crabby_mail::AgentApi::new(
                crabby_mail::MailStore::new(),
                crabby_mail::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "calendar",
            crabby_calendar::AgentApi::new(
                crabby_calendar::CalendarStore::new(),
                crabby_calendar::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "notes",
            crabby_notes::AgentApi::new(
                crabby_notes::Store::new(),
                crabby_notes::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "media",
            crabby_media::AgentApi::new(
                crabby_media::Library::new(),
                crabby_media::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "pdf",
            crabby_pdf::AgentApi::new(
                crabby_pdf::Document::sample(),
                crabby_pdf::AnnotationStore::new(),
                None,
                crabby_pdf::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "archive",
            crabby_archive::agent::AgentApi::new(
                crabby_archive::sample_archive(),
                None,
                crabby_archive::agent::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "backup",
            crabby_backup::agent::AgentApi::new(
                Vec::new(),
                crabby_backup::agent::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
        (
            "store",
            crabby_store::agent::AgentApi::new(
                None,
                "stable",
                crabby_store::agent::AgentPermissions::default(),
            )
            .actions()
            .iter()
            .map(|a| a.name.to_string())
            .collect(),
        ),
    ];

    let mut registry = Registry::new();
    register_p1(&mut registry, &P1Options::new());
    let descriptors = registry.descriptors();
    let ids: Vec<&str> = descriptors
        .iter()
        .map(|(d, _, _)| d.id.as_str())
        .filter(|id| !id.starts_with("bus."))
        .collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), unique.len(), "duplicate registrations: {ids:?}");

    // Documented extras: facade methods omitted from catalogs.
    let extras: BTreeSet<&str> = [
        "pdf.add_highlight",
        "backup.list_snapshots",
        "backup.history",
        // Leap-26: backup facade methods omitted from its
        // catalog, wired as extras like list_snapshots.
        "backup.service_plan",
        "backup.local_next_runs",
        "backup.verify_signatures",
        // Browser Leap-4 reading list: adapter-held model, no
        // facade catalog verbs yet.
        "browser.list_reading_list",
        "browser.save_reading_item",
        "browser.remove_reading_item",
        "browser.clear_read_reading_items",
    ]
    .into_iter()
    .collect();
    let mut expected: BTreeSet<String> = extras.iter().map(|s| s.to_string()).collect();
    for (app, names) in &catalogs {
        assert!(P1_APPS.contains(app));
        for name in names {
            expected.insert(format!("{app}.{name}"));
        }
    }
    let actual: BTreeSet<String> = ids.iter().map(|s| s.to_string()).collect();
    assert_eq!(actual, expected);
    // Catalog verbs (grown with the whole-app rounds) + 3
    // extras (incl. archive.probe). Set equality above is
    // the real check; this pins the total.
    // +1 browser.retry_download (Browser Leap-3, chief
    // recount 2026-12-17): 152 -> 153.
    // +5 browser reading-list extras and +1 store.history
    // (catalogued by the facade, previously missing from the
    // adapter table): 153 -> 159.
    // Recount 2026-12-18: pin was stale at 159 (measured
    // 163: +4 media settings/set_setting/ab_loop/bookmark
    // from the Media Leap-3 union); +2 mail sieve_preview/
    // generate_sieve_from_rules and +1 calendar
    // search_journal wired (same missing-table wiring)
    // = 166; +2 PDF Leap-3 list_pages/organize_pages = 168;
    // +1 archive.convert (Archive Leap-3, on main) = 169
    // (measured at landing 2026-12-18).
    // +5 backup timeline verbs +1 store.schedule_plan
    // (Backup/Store Leap-5) and the browser reading-list
    // set is 5 verbs (set_reading_item_read, not a separate
    // mark_reading_item): measured 179 (Glint repair
    // 2026-12-18).
    // +16 Leap-6 facade verbs wired Leap-7 (browser 4, mail
    // 2, calendar 1, backup 8, store 1): measured 195.
    // +4 Leap-7 facade verbs (browser.suggestions,
    // mail.run_vacation_trigger, calendar.task_dependencies,
    // store.host_conditions): measured 199.
    // +11 Leap-8 facade verbs (browser tab groups x10,
    // mail.sender_authentication): measured 210.
    // +12 Leap-9 facade verbs (browser site permissions x5,
    // calendar scheduling x5, backup diff/dry-run x2) and
    // +11 Leap-10 facade verbs (browser snapshots x4, mail
    // filter rules x4, store update x3), wired 2026-12-18
    // without updating this pin: measured 233.
    // +19 Leap-11 facade verbs (browser memory saver x11,
    // mail deferrals x4, calendar conflict planner x3,
    // backup retention_dry_run): measured 252.
    // +10 Leap-12 facade verbs (browser import/export +
    // site-permission planners x4, mail threading x1,
    // calendar availability x1, backup restore-point x2,
    // store channel/entitlement x2): measured 262.
    // +7 Leap-13 facade verbs (browser download queue x1,
    // mail retention/storage x2, calendar transitions x1,
    // backup coverage x1, store rollout/promotion x2):
    // measured 269.
    // +9 Leap-14 facade verbs (browser site-data x4 incl.
    // never-delegable clear_site_data, mail outbox x1,
    // calendar series split x2, backup drill x1, store
    // offline bundle x1): measured 278.
    // +7 facade verbs landed on main without adapter rows,
    // wired at catalog union landing (browser service
    // workers x2, calendar presence x4, mail
    // assess_message_safety): measured 285.
    // +2 calendar JSCalendar import/export and +3 calendar
    // facade verbs wired at the same time
    // (preview_availability, apply/build iTIP message;
    // Mail/Calendar Leap-22): measured 290. The set-equality
    // check above still fails on other lanes' unwired facade
    // verbs (backup/mail/store) landed without adapter rows.
    // +8 swoop fold-in adapter rows (HEAD pin) (notes recurring reminder,
    // mail carddav preview, archive edit, backup rotation
    // plan, media playlist import/export, pdf split plan,
    // store import preview): 298.
    // +4 mail Leap-15 facade verbs wired Leap-23
    // (pgp_key_summaries, pgp_assess_message, pgp_import_key,
    // mailbox_quota; Mail/Calendar chief lane): measured
    // 294. Set equality still fails only on other lanes'
    // unwired verbs (backup x9, store x8 at this landing);
    // mail and calendar catalogs are fully registered.
    // +3 mail Leap-24 JMAP facade verbs
    // (vacation_response, queue_vacation_response,
    // pending_jmap_edits; Mail/Calendar chief lane):
    // measured 297.
    // +6 Leap-25 facade verbs (mail autodiscovery x2,
    // calendar sharing/free-busy x4; Mail/Calendar chief
    // lane): measured 303.
    // +19 Leap-26 facade verbs (mail contacts/delivery/
    // ARC/CardDAV x7, calendar tasks/journal/presence
    // mutations x12; Mail/Calendar chief lane): measured
    // 322. Set equality above still fails only on other
    // lanes' unwired backup/store verbs.
    // +3 Leap-27 facade verbs (mail arc_verify, calendar
    // presence publish preview/export; Mail/Calendar chief
    // lane): measured 325.
    // +9 Leap-28 facade verbs (mail dkim_verify/tnef_inspect/
    // smime_assess, calendar schedule discovery/response
    // parse, freebusy_query_plan, webcal list/add/remove;
    // Mail/Calendar chief lane): measured 334. Set equality
    // above still fails only on other lanes' unwired
    // backup x9 / store x8 verbs; mail and calendar
    // catalogs are fully registered.
    // +8 Leap-29 facade verbs (mail managesieve_plan/parse,
    // thread_grouping, duplicate_assess; calendar
    // timezone_convert, vtimezone_generate, conflict_assess,
    // import_classify; Mail/Calendar chief lane): measured
    // 342. Set equality above still fails only on other
    // lanes' unwired backup/store verbs; mail and calendar
    // catalogs are fully registered.
    // +9 Leap-30 facade verbs (mail mailing_list_assess,
    // autocrypt_assess, compose_crypto_plan; calendar
    // poll_list, poll_assess, poll_finalize, template_list,
    // template_apply_plan, occurrence_scope_plan;
    // Mail/Calendar chief lane): measured 351 from the
    // actual registry set printed by the set-equality
    // failure above (actual 351, expected 368; the 17
    // missing are backup x9 + store x8 unwired verbs from
    // other lanes, no mail/calendar verbs missing, no
    // extras). This pin assert sits after set equality, so
    // it is not reached until those lanes wire their verbs.
    // +16 Leap-31 facade verbs (mail smime_cert_list,
    // smime_cert_assess, smime_cert_import,
    // smime_cert_remove, template_list,
    // template_render_plan, reminder_assess, snooze_plan,
    // snooze_apply; calendar category_list,
    // working_hours_assess, ooo_plan, travel_assess,
    // agenda_assess, agenda_export_plan, birthday_plan;
    // Mail/Calendar chief lane): measured 367 from the
    // actual registry set printed by the set-equality
    // failure above (actual 367, expected 384; the 17
    // missing are backup x9 + store x8 unwired verbs from
    // other lanes, no mail/calendar verbs missing, no
    // extras). This pin assert sits after set equality, so
    // it is not reached until those lanes wire their verbs.
    // +17 Leap-32 facade verbs (mail contact_group_list,
    // contact_merge_plan, contact_merge_apply,
    // mailbox_import_plan, mailbox_import_apply,
    // mailbox_export_plan, smart_folder_list,
    // smart_folder_assess, account_diagnostics; calendar
    // resource_list, resource_assess, resource_book_plan,
    // resource_book_apply, sharing_assess, sharing_plan,
    // sharing_apply, year_heatmap_assess; Mail/Calendar
    // chief lane): measured 384 from the actual registry
    // set printed by the set-equality failure above
    // (actual 384, expected 401; the 17 missing are
    // backup x9 + store x8 unwired verbs from other lanes,
    // no mail/calendar verbs missing, no extras). This pin
    // assert sits after set equality, so it is not reached
    // until those lanes wire their verbs.
    // +18 Leap-33 facade verbs (mail smart_query_validate,
    // retention_policy_list, retention_dry_run,
    // retention_apply, message_source_inspect,
    // print_preview_plan, identity_list, identity_upsert;
    // calendar booking_picker_plan, invitee_create,
    // event_attachment_list, event_attachment_add,
    // event_search_filter, planner_move_plan,
    // planner_move_apply, travel_dual_zone,
    // reminder_escalation_list, reminder_escalation_apply;
    // Mail/Calendar chief lane): measured 402 from the
    // actual registry set printed by the set-equality
    // failure above (actual 402, expected 419; the 17
    // missing are backup x9 + store x8 unwired verbs from
    // other lanes, no mail/calendar verbs missing, no
    // extras). This pin assert sits after set equality, so
    // it is not reached until those lanes wire their verbs.
    // +16 Leap-34 facade verbs (mail focus_queue,
    // focus_batch_apply, waiting_on_list, attachment_audit,
    // folder_forecast; calendar meeting_load, focus_blocks,
    // focus_block_apply, rsvp_tracker,
    // conflict_alternatives, series_health; notes
    // note_health, tag_taxonomy, tag_merge_apply,
    // hub_notes, checklist_rollup; Mail/Calendar/Notes
    // chief lane): 402 + 16 = 418 by construction (each
    // facade verb registered once above; verify against
    // the set-equality failure output when run). The 17
    // missing backup/store verbs are unchanged.
    // Merge union (chief/mailcal-next20 into
    // main+Browser+Explorer): HEAD pin 298, theirs pin
    // 418, common base 290. Pin arithmetic alone gives
    // 426, but HEAD's pin lags its own adapter table:
    // static rows+extras are 313+5=318 on HEAD (the
    // backup x9 / store x8 wiring and 3 backup extras
    // beyond the +8 swoop note; those are the verbs the
    // theirs-side notes above call unwired), 416+2=418
    // on theirs, 288+2=290 at base. Union static count:
    // 441 rows + 5 extras = 446. PROVISIONAL pin:
    // integrator recounts measured after all merges.
    // Five-branch union measured 2026-12-19: 542 unique P1 verbs (duplicate backup.rotation_plan facade entry deduped).
    // +4 facade verbs wired in apps_p1 (archive.package_info,
    // browser.reading_snapshot/export_reading_snapshot/
    // clear_reading_snapshot): 542 + 4 = 546.
    // +1 backup.catalog_search_all wired at chief 0611
    // integration (facade landed 0511 lane4 unwired): 547.
    // +2 store.storage_measure/storage_clear_cache
    // (chief lane 4 live storage, 2026-12-22): 549.
    assert_eq!(actual.len(), 549);
}

#[test]
fn deny_by_default_and_readonly_limits() {
    let opts = P1Options::new();
    let mut registry = registry_with_demo_state(&opts);
    // No grants: everything denied, including reads.
    for id in ["browser.list_tabs", "mail.list_folders", "store.search"] {
        let err = call(&mut registry, id, obj(vec![])).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    // Readonly grant: plain reads pass, mutations and
    // sensitive reads (facade-gated) do not.
    registry.grant("readonly");
    assert!(call(&mut registry, "mail.list_folders", obj(vec![])).is_ok());
    assert!(call(&mut registry, "store.search", obj(vec![])).is_ok());
    // Metadata lists that would launder sensitive reads (tab
    // URLs, note titles) are sensitive, not readonly.
    for id in [
        "browser.list_tabs",
        "notes.list_notes",
        "mail.list_messages",
        "archive.list",
    ] {
        let err = call(&mut registry, id, obj(vec![])).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    for (id, args) in [
        (
            "browser.open_tab",
            obj(vec![("input", Json::s("example.com"))]),
        ),
        ("notes.create_note", obj(vec![("title", Json::s("x"))])),
        ("mail.trash_message", obj(vec![("id", Json::s("m1"))])),
        (
            "store.install",
            obj(vec![
                ("app_id", Json::s("com.crabbyfiles.files")),
                ("artifact_hex", Json::s("00")),
            ]),
        ),
        // Sensitive reads are excluded from `readonly` on the
        // bus and facade-gated default-off besides.
        (
            "browser.search_history",
            obj(vec![("query", Json::s("example"))]),
        ),
        ("browser.top_sites", obj(vec![])),
        ("pdf.page_text", obj(vec![("page", Json::Num(0.0))])),
        ("archive.read_entry", obj(vec![("index", Json::Num(0.0))])),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}: {err}");
    }
    // Denials are audited.
    assert!(registry
        .audit_log()
        .iter()
        .any(|e| e.action_id == "browser.search_history"));
}

#[test]
fn per_app_smoke_via_registry_dispatch() {
    let mut opts = P1Options::new();
    opts.allow_history = true;
    opts.allow_mail_body = true;
    opts.allow_calendar_details = true;
    opts.allow_notes_body = true;
    opts.allow_pdf_text = true;
    opts.allow_archive_content = true;
    let mut registry = registry_with_demo_state(&opts);
    registry.grant("*");
    registry.set_trust_client_confirmation(true);

    // browser
    let tabs = call(&mut registry, "browser.list_tabs", obj(vec![])).unwrap();
    assert!(tabs.get("tabs").is_some());
    let hist = call(
        &mut registry,
        "browser.search_history",
        obj(vec![("query", Json::s("example"))]),
    )
    .unwrap();
    assert_eq!(
        hist.get("history").and_then(Json::as_arr).map(<[_]>::len),
        Some(1)
    );
    assert!(call(
        &mut registry,
        "browser.add_bookmark",
        obj(vec![
            ("title", Json::s("Rust")),
            ("url", Json::s("https://rust-lang.org/")),
        ]),
    )
    .is_ok());

    // mail
    let folders = call(&mut registry, "mail.list_folders", obj(vec![])).unwrap();
    let folder_id = folders
        .get("folders")
        .and_then(Json::as_arr)
        .and_then(|f| f.first())
        .and_then(|f| f.get("id"))
        .and_then(Json::as_str)
        .expect("demo mailbox has folders")
        .to_string();
    let messages = call(
        &mut registry,
        "mail.list_messages",
        obj(vec![("folder_id", Json::s(folder_id))]),
    )
    .unwrap();
    assert!(messages.get("messages").is_some());
    let draft = call(
        &mut registry,
        "mail.create_draft",
        obj(vec![
            ("account_id", Json::s("demo")),
            ("to", Json::Arr(vec![Json::s("a@example.com")])),
            ("subject", Json::s("hi")),
            ("body", Json::s("body")),
        ]),
    );
    // Account id depends on demo state; either a draft id or a
    // typed refusal is a valid smoke outcome, never a panic.
    assert!(draft.is_ok() || draft.unwrap_err().code() != "unknown_action");

    // calendar
    assert!(call(&mut registry, "calendar.list_calendars", obj(vec![])).is_ok());
    let occ = call(
        &mut registry,
        "calendar.occurrences_between",
        obj(vec![
            ("start_unix", Json::Num(1_700_000_000.0)),
            ("end_unix", Json::Num(1_730_000_000.0)),
        ]),
    );
    assert!(occ.is_ok(), "{occ:?}");

    // notes: create + trash + bus undo restores.
    let created = call(
        &mut registry,
        "notes.create_note",
        obj(vec![("title", Json::s("smoke")), ("body", Json::s("text"))]),
    )
    .unwrap();
    let note_id = created.get("id").and_then(Json::as_u64).expect("note id");
    let trashed = call(
        &mut registry,
        "notes.trash_note",
        obj(vec![("id", Json::Num(note_id as f64))]),
    )
    .unwrap();
    let undo_id = trashed
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("trash returns undo id")
        .to_string();
    assert!(call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .is_ok());
    let read = call(
        &mut registry,
        "notes.read_note",
        obj(vec![("id", Json::Num(note_id as f64))]),
    )
    .unwrap();
    assert!(read.get("note").is_some());

    // media
    assert!(call(&mut registry, "media.search", obj(vec![])).is_ok());
    assert!(call(&mut registry, "media.player_info", obj(vec![])).is_ok());
    assert!(call(&mut registry, "media.pause", obj(vec![])).is_ok());

    // pdf
    let info = call(&mut registry, "pdf.info", obj(vec![])).unwrap();
    assert!(info.get("page_count").is_some());
    assert!(call(
        &mut registry,
        "pdf.page_text",
        obj(vec![("page", Json::Num(0.0))]),
    )
    .is_ok());
    assert!(call(
        &mut registry,
        "pdf.add_note",
        obj(vec![("page", Json::Num(0.0)), ("text", Json::s("note"))]),
    )
    .is_ok());

    // archive
    let entries = call(&mut registry, "archive.list", obj(vec![])).unwrap();
    assert!(!entries
        .get("entries")
        .and_then(Json::as_arr)
        .unwrap()
        .is_empty());
    assert!(call(&mut registry, "archive.test_integrity", obj(vec![])).is_ok());
    assert!(call(
        &mut registry,
        "archive.read_entry",
        obj(vec![("index", Json::Num(0.0))]),
    )
    .is_ok());

    // backup (no jobs in session state)
    let jobs = call(&mut registry, "backup.list_jobs", obj(vec![])).unwrap();
    assert_eq!(
        jobs.get("jobs").and_then(Json::as_arr).map(<[_]>::len),
        Some(0)
    );

    // store
    assert!(call(&mut registry, "store.search", obj(vec![])).is_ok());
    assert!(call(&mut registry, "store.installed", obj(vec![])).is_ok());
    assert!(call(&mut registry, "store.update_offers", obj(vec![])).is_ok());
}

#[test]
fn unavailable_and_gated_verbs_refuse_even_when_granted() {
    let opts = P1Options::new(); // no store key, no overwrite/prune/queue
    let mut registry = registry_with_demo_state(&opts);
    registry.grant("*");
    registry.set_trust_client_confirmation(true);
    for (id, args) in [
        // browser.start_download is a real verb now (covered
        // by the browser facade tests with local fixtures).
        ("browser.set_privacy_settings", obj(vec![])),
        ("mail.delete_permanently", obj(vec![("id", Json::s("m1"))])),
        ("mail.sync_account", obj(vec![])),
        // Facade always refuses: no SMTP wired to it.
        ("mail.send_message", obj(vec![("draft_id", Json::s("d1"))])),
        // Queueing needs the separate host opt-in.
        ("mail.queue_draft", obj(vec![("draft_id", Json::s("d1"))])),
        // Invitation prep needs the calendar-details opt-in.
        (
            "calendar.send_invitation",
            obj(vec![("id", Json::s("evt-1"))]),
        ),
        ("notes.purge_note", obj(vec![("id", Json::Num(1.0))])),
        // Export needs the notes-body host opt-in (off here).
        ("notes.export_notes", obj(vec![])),
        // No pinned key: no manifest load, no install.
        (
            "store.load_manifest",
            obj(vec![("path", Json::s("/nonexistent.json"))]),
        ),
        (
            "store.install",
            obj(vec![
                ("app_id", Json::s("com.crabbyfiles.files")),
                ("artifact_hex", Json::s("00")),
            ]),
        ),
        // No archive root granted.
        ("archive.extract", obj(vec![("dest", Json::s("/tmp/x"))])),
        (
            "archive.extract_replace",
            obj(vec![("dest", Json::s("/tmp/x"))]),
        ),
        // Prune needs its own host opt-in.
        (
            "backup.apply_retention",
            obj(vec![("job_id", Json::s("j1"))]),
        ),
        // Scan needs its own host opt-in.
        (
            "media.scan",
            obj(vec![("roots", Json::Arr(vec![Json::s("/tmp")]))]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        // Catalog-unavailable verbs are never grantable, even
        // by `*`: not_available. Available but host-gated verbs
        // refuse permission_denied until the host opts in.
        let expected = if matches!(
            id,
            "browser.set_privacy_settings"
                | "mail.delete_permanently"
                | "mail.sync_account"
                | "notes.purge_note"
                | "mail.send_message"
        ) {
            "not_available"
        } else {
            "permission_denied"
        };
        assert_eq!(err.code(), expected, "{id}: {err}");
    }
    // Permanent-delete verbs exist only as unavailable catalog
    // entries: listed available:false, never allowed.
    for (desc, allowed, _) in registry.descriptors() {
        if desc.name.contains("permanent") || desc.name.starts_with("purge") {
            assert!(desc.mutates && desc.requires_confirmation, "{}", desc.id);
            assert!(!desc.available && !allowed, "{}", desc.id);
            assert!(desc.description.contains("[unavailable:"), "{}", desc.id);
        }
    }
}

#[test]
fn confirmation_required_without_host_trust() {
    let opts = P1Options::new();
    let mut registry = registry_with_demo_state(&opts);
    registry.grant("*");
    // trust_client_confirmation stays off: caller-asserted
    // confirmed must not self-approve a destructive verb.
    let err = call(
        &mut registry,
        "notes.trash_note",
        obj(vec![("id", Json::Num(1.0))]),
    )
    .unwrap_err();
    assert_eq!(err.code(), "needs_confirmation");
    // Host prompt approves server-side.
    registry.set_prompt(Box::new(|_| true));
    assert!(call(
        &mut registry,
        "notes.create_note",
        obj(vec![("title", Json::s("prompted"))]),
    )
    .is_ok());
}

#[test]
fn mcp_tools_granted_one_to_one_and_authority_args_stripped() {
    let opts = P1Options::new();
    let mut registry = registry_with_demo_state(&opts);
    registry.grant("*");
    // tools/list shows granted (available) actions only.
    let descriptor_ids: Vec<String> = registry
        .descriptors()
        .iter()
        .filter(|(_, allowed, _)| *allowed)
        .map(|(d, _, _)| d.id.clone())
        .collect();
    let mut host = Host::new(registry);
    let session = host
        .open_session("test-agent", vec!["*".to_string()])
        .unwrap();
    // tools/list mirrors granted descriptors 1:1.
    let list = mcp::handle_message(
        &mut host,
        &session,
        &Json::parse(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap(),
        NOW,
    )
    .unwrap();
    let tools = list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Json::as_arr)
        .unwrap()
        .to_vec();
    assert_eq!(tools.len(), descriptor_ids.len());
    let names: BTreeSet<String> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Json::as_str).map(str::to_string))
        .collect();
    for id in &descriptor_ids {
        assert!(names.contains(&mcp::tool_name(id)), "{id}");
    }
    // Caller-asserted actor/permissions/confirmed are stripped
    // and cannot self-approve (host trust is off).
    let resp = mcp::handle_message(
        &mut host,
        &session,
        &Json::parse(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes__trash_note","arguments":{"id":1,"actor":"admin","permissions":{"can_control":true},"confirmed":true}}}"#,
        )
        .unwrap(),
        NOW,
    )
    .unwrap();
    let result = resp.get("result").unwrap();
    assert_eq!(result.get("isError").and_then(Json::as_bool), Some(true));
    let code = result
        .get("structuredContent")
        .and_then(|c| c.get("code"))
        .and_then(Json::as_str)
        .unwrap_or("");
    assert_eq!(code, "needs_confirmation");
    // Audit records the host-side actor, not the asserted one.
    assert!(host
        .registry()
        .audit_log()
        .iter()
        .all(|e| e.actor == "test-agent"));
}

#[test]
fn import_ics_and_export_notes_flow_with_undo_and_gates() {
    // Without the notes-body opt-in, export refuses even granted.
    let opts = P1Options::new();
    let mut registry = registry_with_demo_state(&opts);
    registry.grant("*");
    registry.set_trust_client_confirmation(true);
    let err = call(&mut registry, "notes.export_notes", obj(vec![])).unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    let opts = P1Options {
        allow_notes_body: true,
        ..P1Options::new()
    };
    let mut registry = registry_with_demo_state(&opts);
    registry.grant("*");
    registry.set_trust_client_confirmation(true);

    // Export is a sensitive in-band read with bodies.
    let exported = call(&mut registry, "notes.export_notes", obj(vec![])).unwrap();
    let notes = exported.get("notes").unwrap().as_arr().unwrap();
    assert!(!notes.is_empty());
    assert!(notes
        .iter()
        .all(|n| n.get("body").and_then(Json::as_str).is_some()));
    assert_eq!(
        exported.get("truncated").and_then(Json::as_bool),
        Some(false)
    );
    // Sensitive: readonly must not include it.
    let mut readonly = registry_with_demo_state(&opts);
    readonly.grant("readonly");
    let err = call(&mut readonly, "notes.export_notes", obj(vec![])).unwrap_err();
    assert_eq!(err.code(), "permission_denied");

    // Import is additive, confirmation-gated, and undoable.
    let calendars = call(&mut registry, "calendar.list_calendars", obj(vec![])).unwrap();
    let calendar_id = calendars.get("calendars").unwrap().as_arr().unwrap()[0]
        .get("id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:bus-import-1@example\r\nDTSTART:20261220T090000Z\r\nDTEND:20261220T100000Z\r\nSUMMARY:Bus imported\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let imported = call(
        &mut registry,
        "calendar.import_ics",
        obj(vec![
            ("calendar_id", Json::s(&calendar_id)),
            ("ics", Json::s(ics)),
        ]),
    )
    .unwrap();
    assert_eq!(imported.get("imported").and_then(Json::as_f64), Some(1.0));
    let found = call(
        &mut registry,
        "calendar.search_events",
        obj(vec![("query", Json::s("Bus imported"))]),
    )
    .unwrap();
    assert!(!found.get("events").unwrap().as_arr().unwrap().is_empty());
    // Re-import skips the duplicate.
    let again = call(
        &mut registry,
        "calendar.import_ics",
        obj(vec![
            ("calendar_id", Json::s(&calendar_id)),
            ("ics", Json::s(ics)),
        ]),
    )
    .unwrap();
    assert_eq!(again.get("imported").and_then(Json::as_f64), Some(0.0));
    assert_eq!(
        again.get("skipped_duplicates").and_then(Json::as_f64),
        Some(1.0)
    );
    // Undo deletes exactly the imported event.
    let undo_id = imported
        .get("undo_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(&undo_id))]),
    )
    .unwrap();
    let found = call(
        &mut registry,
        "calendar.search_events",
        obj(vec![("query", Json::s("Bus imported"))]),
    )
    .unwrap();
    assert!(found.get("events").unwrap().as_arr().unwrap().is_empty());
}

#[test]
fn send_invitation_prepares_ics_in_band_never_sends() {
    let mut store = crabby_calendar::CalendarStore::new();
    store.add_calendar(crabby_calendar::Calendar::new("work", "Work", "#1E3A5F"));
    let start =
        crabby_calendar::DateTime::at(crabby_calendar::Date::new(2026, 12, 20).unwrap(), 9, 0);
    let end =
        crabby_calendar::DateTime::at(crabby_calendar::Date::new(2026, 12, 20).unwrap(), 10, 0);
    let mut event = crabby_calendar::Event::new("evt-1", "work", "Sync", start, end);
    event.attendees = vec!["sam@example.com".into()];
    store.events.push(event);
    let mut registry = Registry::new();
    registry.register(Box::new(CalendarApp::new(store, true)));
    registry.grant("calendar.send_invitation");
    registry.set_trust_client_confirmation(true);
    let result = call(
        &mut registry,
        "calendar.send_invitation",
        obj(vec![("id", Json::s("evt-1"))]),
    )
    .unwrap();
    assert_eq!(result.get("sent").and_then(Json::as_bool), Some(false));
    let ics = result.get("ics").and_then(Json::as_str).unwrap();
    assert!(ics.contains("METHOD:REQUEST"), "{ics}");
    assert!(ics.contains("sam@example.com"), "{ics}");
    // Sensitive + confirmation-gated descriptor.
    let (desc, allowed, _) = registry
        .descriptors()
        .into_iter()
        .find(|(d, _, _)| d.id == "calendar.send_invitation")
        .unwrap();
    assert!(desc.available && desc.sensitive && desc.requires_confirmation);
    assert!(allowed);
    // Unknown event is a typed refusal, not a fake send.
    let err = call(
        &mut registry,
        "calendar.send_invitation",
        obj(vec![("id", Json::s("ghost"))]),
    )
    .unwrap_err();
    assert_eq!(err.code(), "failed");
}

#[test]
fn browser_retry_download_dispatches_with_plan() {
    // Browser Leap-3 facade verb wired into the catalog
    // (chief recount 2026-12-17): a failed download retries
    // through the bus and reports the resume plan.
    let mut downloads = crabby_browser::Downloads::new();
    let id = downloads.start("https://example.com/a.bin", Some(10), NOW as u64);
    assert!(downloads.fail(id, "net"));
    let mut registry = Registry::new();
    registry.register(Box::new(BrowserApp::new(
        crabby_browser::Session::new(),
        crabby_browser::History::new(),
        crabby_browser::Bookmarks::new(),
        downloads,
        crabby_browser::PrivacySettings::default(),
        false,
    )));
    registry.grant("browser.retry_download");
    registry.set_trust_client_confirmation(true);
    let (desc, allowed, _) = registry
        .descriptors()
        .into_iter()
        .find(|(d, _, _)| d.id == "browser.retry_download")
        .unwrap();
    assert!(desc.available && desc.mutates && desc.requires_confirmation);
    assert!(allowed);
    let result = call(
        &mut registry,
        "browser.retry_download",
        obj(vec![("id", Json::Num(id as f64))]),
    )
    .unwrap();
    assert_eq!(result.get("id").and_then(Json::as_u64), Some(id));
    let plan = result.get("plan").and_then(Json::as_str).unwrap();
    assert!(plan.contains("restart from byte 0"), "{plan}");
    // Unknown id is a typed refusal, not a fake queue.
    let err = call(
        &mut registry,
        "browser.retry_download",
        obj(vec![("id", Json::Num(9999.0))]),
    )
    .unwrap_err();
    assert_eq!(err.code(), "failed");
}

#[test]
fn archive_convert_dispatches_with_undo() {
    // Archive-only registry: proves the Leap-3 convert verb is
    // bus-reachable end to end (descriptor, confirmation gate,
    // allowed_root confinement, undo) independent of other
    // apps' adapter state.
    let root = std::env::temp_dir().join(format!(
        "crabby-agent-archive-convert-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let mut registry = Registry::new();
    registry.register(Box::new(ArchiveApp::new(
        crabby_archive::sample_archive(),
        Some(root.clone()),
        false,
        false,
    )));
    let descriptors = registry.descriptors();
    let (desc, _allowed, _) = descriptors
        .iter()
        .find(|(d, _, _)| d.id == "archive.convert")
        .expect("archive.convert descriptor");
    assert!(desc.available && desc.mutates && desc.requires_confirmation);
    registry.grant("*");
    registry.set_trust_client_confirmation(true);
    let out = root.join("sample-converted.tar.xz");
    let result = call(
        &mut registry,
        "archive.convert",
        obj(vec![
            ("out", Json::s(out.to_string_lossy())),
            ("format", Json::s("tar_xz")),
        ]),
    )
    .unwrap();
    assert_eq!(
        result.get("verified_entries").and_then(Json::as_u64),
        Some(6)
    );
    assert!(out.is_file());
    assert!(crabby_archive::ArchiveDoc::open_path(&out)
        .unwrap()
        .test_integrity()
        .is_clean());
    // Never overwrites: second convert to the same path refuses.
    assert!(call(
        &mut registry,
        "archive.convert",
        obj(vec![("out", Json::s(out.to_string_lossy()))]),
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn leap7_catalog_wiring_dispatches_all_sixteen() {
    // Leap-6 facade verbs (browser 4, mail 2, calendar 1,
    // backup 8, store 1) bus-reachable end to end, with
    // deny-by-default / readonly / sensitive classification.
    let root =
        std::env::temp_dir().join(format!("crabby-agent-leap7-catalog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("src");
    let dest = root.join("dest");
    let import_dest = root.join("imported");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), b"hello leap7").unwrap();

    let mut registry = Registry::new();
    let mut history = crabby_browser::History::new();
    history.record("https://example.com/", "Example", (NOW - 10) as u64);
    history.record("https://other.example/", "Other", (NOW - 5) as u64);
    registry.register(Box::new(BrowserApp::new(
        crabby_browser::Session::new(),
        history,
        crabby_browser::Bookmarks::new(),
        crabby_browser::Downloads::new(),
        crabby_browser::PrivacySettings::default(),
        true,
    )));
    registry.register(Box::new(MailApp::new(
        crabby_mail::demo_mailbox(NOW),
        false,
        true,
    )));
    registry.register(Box::new(CalendarApp::new(
        crabby_calendar::demo::demo_store(crabby_calendar::Date::new(2026, 12, 15).unwrap()),
        false,
    )));
    registry.register(Box::new(BackupApp::new(
        vec![crabby_backup::BackupJob::new(
            "Leap7",
            vec![src.clone()],
            dest.clone(),
        )],
        false,
        false,
    )));
    registry.register(Box::new(StoreApp::new(None, "stable")));

    // Deny by default, then readonly excludes mutations and
    // the sensitive reads among the new verbs.
    for id in ["browser.export_reading_list", "store.resolve_plan"] {
        let err = call(&mut registry, id, obj(vec![])).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    registry.grant("readonly");
    for (id, args) in [
        ("browser.export_reading_list", obj(vec![])),
        (
            "mail.vacation_plan",
            obj(vec![("id", Json::s("x")), ("text", Json::s("away"))]),
        ),
        (
            "calendar.task_occurrences",
            obj(vec![
                ("ics", Json::s("")),
                ("start_unix", Json::Num(0.0)),
                ("end_unix", Json::Num(86_400.0)),
            ]),
        ),
        (
            "backup.churn",
            obj(vec![
                ("job_id", Json::s("leap7")),
                ("from_snapshot_id", Json::s("a")),
                ("to_snapshot_id", Json::s("b")),
            ]),
        ),
        (
            "browser.forget_history_host",
            obj(vec![("host", Json::s("example.com"))]),
        ),
        ("backup.execute_bundle_import", obj(vec![])),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}: {err}");
    }
    // Non-sensitive plain reads pass under readonly.
    assert!(call(
        &mut registry,
        "backup.chain_health",
        obj(vec![("job_id", Json::s("nope"))])
    )
    .is_err_and(|e| e.code() != "permission_denied"));
    let plan = call(
        &mut registry,
        "store.resolve_plan",
        obj(vec![(
            "requested",
            Json::Arr(vec![Json::s("com.crabbyfiles.files")]),
        )]),
    )
    .unwrap();
    assert_eq!(plan.get("can_proceed").and_then(Json::as_bool), Some(false));
    assert!(plan
        .get("blockers")
        .and_then(Json::as_arr)
        .is_some_and(|b| !b.is_empty()));

    registry.grant("*");
    registry.set_trust_client_confirmation(true);

    // Browser: save, update (+undo), export, import, forget.
    let saved = call(
        &mut registry,
        "browser.save_reading_item",
        obj(vec![
            ("title", Json::s("Example")),
            ("url", Json::s("https://example.com/")),
        ]),
    )
    .unwrap();
    let item_id = saved.get("id").and_then(Json::as_u64).expect("item id");
    let updated = call(
        &mut registry,
        "browser.update_reading_item",
        obj(vec![
            ("id", Json::Num(item_id as f64)),
            ("title", Json::s("Renamed")),
            ("tags", Json::s("docs, leap7")),
            ("note", Json::s("read later")),
        ]),
    )
    .unwrap();
    let undo_id = updated
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("update undo id")
        .to_string();
    assert!(call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .is_ok());
    let exported = call(&mut registry, "browser.export_reading_list", obj(vec![])).unwrap();
    let html = exported
        .get("html")
        .and_then(Json::as_str)
        .expect("export html")
        .to_string();
    assert!(html.contains("example.com"));
    let imported = call(
        &mut registry,
        "browser.import_reading_list",
        obj(vec![("html", Json::s(html))]),
    )
    .unwrap();
    assert_eq!(imported.get("added").and_then(Json::as_u64), Some(0));
    let forgot = call(
        &mut registry,
        "browser.forget_history_host",
        obj(vec![("host", Json::s("example.com"))]),
    )
    .unwrap();
    assert_eq!(forgot.get("removed").and_then(Json::as_u64), Some(1));

    // Mail: plan then queue a vacation reply (never sent).
    let folders = call(&mut registry, "mail.list_folders", obj(vec![])).unwrap();
    let inbox = folders
        .get("folders")
        .and_then(Json::as_arr)
        .and_then(|f| {
            f.iter()
                .find(|x| x.get("kind").and_then(Json::as_str) == Some("inbox"))
        })
        .and_then(|f| f.get("id"))
        .and_then(Json::as_str)
        .expect("inbox folder")
        .to_string();
    let messages = call(
        &mut registry,
        "mail.list_messages",
        obj(vec![("folder_id", Json::s(inbox))]),
    )
    .unwrap();
    let message_id = messages
        .get("messages")
        .and_then(Json::as_arr)
        .and_then(|m| m.first())
        .and_then(|m| m.get("id"))
        .and_then(Json::as_str)
        .expect("demo message")
        .to_string();
    let vplan = call(
        &mut registry,
        "mail.vacation_plan",
        obj(vec![
            ("id", Json::s(&message_id)),
            ("text", Json::s("Away this week.")),
        ]),
    )
    .unwrap();
    assert!(vplan.get("to").and_then(Json::as_str).is_some());
    let queued = call(
        &mut registry,
        "mail.queue_vacation_reply",
        obj(vec![
            ("id", Json::s(message_id)),
            ("text", Json::s("Away this week.")),
        ]),
    )
    .unwrap();
    assert!(queued.get("draft_id").and_then(Json::as_str).is_some());
    // Suppression ledger: an immediate second plan is refused.
    assert!(call(
        &mut registry,
        "mail.vacation_plan",
        obj(vec![
            (
                "id",
                Json::s(
                    messages
                        .get("messages")
                        .and_then(Json::as_arr)
                        .and_then(|m| m.first())
                        .and_then(|m| m.get("id"))
                        .and_then(Json::as_str)
                        .unwrap(),
                ),
            ),
            ("text", Json::s("Away this week.")),
        ]),
    )
    .is_err());

    // Calendar: stateless VTODO preview.
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Ship it\r\nSTATUS:NEEDS-ACTION\r\nDUE:20261220T120000Z\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let tasks = call(
        &mut registry,
        "calendar.task_occurrences",
        obj(vec![
            ("ics", Json::s(ics)),
            ("start_unix", Json::Num(1_797_000_000.0)),
            ("end_unix", Json::Num(1_798_000_000.0)),
        ]),
    )
    .unwrap();
    let task_rows = tasks.get("tasks").and_then(Json::as_arr).expect("tasks");
    assert_eq!(task_rows.len(), 1);
    assert_eq!(
        task_rows[0].get("summary").and_then(Json::as_str),
        Some("Ship it")
    );

    // Backup: run, timeline verbs, bundle round-trip.
    let run = call(
        &mut registry,
        "backup.run_backup",
        obj(vec![("job_id", Json::s("leap7"))]),
    )
    .unwrap();
    let snapshot_id = run
        .get("snapshot_id")
        .and_then(Json::as_str)
        .expect("snapshot id")
        .to_string();
    let churn = call(
        &mut registry,
        "backup.churn",
        obj(vec![
            ("job_id", Json::s("leap7")),
            ("from_snapshot_id", Json::s(&snapshot_id)),
            ("to_snapshot_id", Json::s(&snapshot_id)),
        ]),
    )
    .unwrap();
    assert_eq!(churn.get("unchanged").and_then(Json::as_u64), Some(1));
    let chain = call(
        &mut registry,
        "backup.chain_health",
        obj(vec![("job_id", Json::s("leap7"))]),
    )
    .unwrap();
    assert_eq!(chain.get("healthy").and_then(Json::as_bool), Some(true));
    let pit = call(
        &mut registry,
        "backup.point_in_time",
        obj(vec![
            ("job_id", Json::s("leap7")),
            ("at_unix", Json::Num((NOW + 86_400) as f64)),
        ]),
    )
    .unwrap();
    assert_eq!(pit.get("files_total").and_then(Json::as_u64), Some(1));
    let rel = pit
        .get("files")
        .and_then(Json::as_arr)
        .and_then(|f| f.first())
        .and_then(|f| f.get("rel_path"))
        .and_then(Json::as_str)
        .expect("pit file")
        .to_string();
    let sha = pit
        .get("files")
        .and_then(Json::as_arr)
        .and_then(|f| f.first())
        .and_then(|f| f.get("sha256_hex"))
        .and_then(Json::as_str)
        .expect("pit sha")
        .to_string();
    let rplan = call(
        &mut registry,
        "backup.restore_to_time_plan",
        obj(vec![
            ("job_id", Json::s("leap7")),
            ("at_unix", Json::Num((NOW + 86_400) as f64)),
            ("current", Json::obj(vec![(rel.as_str(), Json::s(sha))])),
        ]),
    )
    .unwrap();
    assert_eq!(rplan.get("unchanged_count").and_then(Json::as_u64), Some(1));

    let bundle = root.join("leap7.crabbundle");
    let exported_bundle = call(
        &mut registry,
        "backup.export_bundle",
        obj(vec![
            ("job_id", Json::s("leap7")),
            ("snapshot_id", Json::s(&snapshot_id)),
            ("out_path", Json::s(bundle.to_string_lossy())),
        ]),
    )
    .unwrap();
    assert_eq!(exported_bundle.get("files").and_then(Json::as_u64), Some(1));
    let inspected = call(
        &mut registry,
        "backup.inspect_bundle",
        obj(vec![("bundle", Json::s(bundle.to_string_lossy()))]),
    )
    .unwrap();
    assert_eq!(
        inspected.get("snapshot_id").and_then(Json::as_str),
        Some(snapshot_id.as_str())
    );
    let import_plan = call(
        &mut registry,
        "backup.plan_bundle_import",
        obj(vec![
            ("bundle", Json::s(bundle.to_string_lossy())),
            ("destination", Json::s(import_dest.to_string_lossy())),
        ]),
    )
    .unwrap();
    assert_eq!(
        import_plan.get("snapshot_exists").and_then(Json::as_bool),
        Some(false)
    );
    let executed = call(&mut registry, "backup.execute_bundle_import", obj(vec![])).unwrap();
    assert_eq!(
        executed.get("snapshot_id").and_then(Json::as_str),
        Some(snapshot_id.as_str())
    );
    // Pending plan consumed: a second execute refuses.
    assert!(call(&mut registry, "backup.execute_bundle_import", obj(vec![])).is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn leap7_facade_verbs_dispatch_all_four() {
    // Leap-7 facade verbs (browser.suggestions,
    // mail.run_vacation_trigger, calendar.task_dependencies,
    // store.host_conditions) bus-reachable end to end, with
    // deny-by-default / readonly / sensitive classification.
    let mut registry = Registry::new();
    let mut history = crabby_browser::History::new();
    history.record("https://rust.example/", "Rust", (NOW - 10) as u64);
    let mut bookmarks = crabby_browser::Bookmarks::new();
    bookmarks.add("Example", "https://example.com/", "", (NOW - 20) as u64);
    // History opt-in OFF: suggestions must not leak history.
    registry.register(Box::new(BrowserApp::new(
        crabby_browser::Session::new(),
        history,
        bookmarks,
        crabby_browser::Downloads::new(),
        crabby_browser::PrivacySettings::default(),
        false,
    )));
    // Mail with an enabled vacation config over one Inbox
    // message, queue opt-in ON (can_send inside the facade).
    let mut store = crabby_mail::MailStore::new();
    let acc = store.add_account("Me", "me@example.com");
    let inbox = store
        .system_folder(&acc, crabby_mail::FolderKind::Inbox)
        .unwrap()
        .id
        .clone();
    let raw = "From: alice@example.com\r\nTo: me@example.com\r\nSubject: Hi\r\nMessage-ID: <a1@example.com>\r\n\r\nhello\r\n";
    let mut msg = crabby_mail::parse_mime_message(raw).into_message(&acc, &inbox, NOW);
    msg.id = "m1".into();
    msg.date_unix = NOW - 60;
    store.messages.push(msg);
    store.vacation = crabby_mail::VacationConfig {
        enabled: true,
        days: 7,
        subject: None,
        message: "Away.".into(),
        from_unix: NOW - 3600,
        until_unix: 0,
        addresses: vec![],
    };
    registry.register(Box::new(MailApp::new(store, false, true)));
    registry.register(Box::new(CalendarApp::new(
        crabby_calendar::demo::demo_store(crabby_calendar::Date::new(2026, 12, 15).unwrap()),
        false,
    )));
    registry.register(Box::new(StoreApp::new(None, "stable")));

    let ics = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:a\r\nSUMMARY:A\r\nEND:VTODO\r\nBEGIN:VTODO\r\nUID:b\r\nSUMMARY:B\r\nRELATED-TO;RELTYPE=DEPENDS-ON:a\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    // Deny by default.
    for (id, args) in [
        (
            "browser.suggestions",
            obj(vec![("query", Json::s("example"))]),
        ),
        ("mail.run_vacation_trigger", obj(vec![])),
        (
            "calendar.task_dependencies",
            obj(vec![("ics", Json::s(ics))]),
        ),
        ("store.host_conditions", obj(vec![])),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    // Readonly: sensitive reads + the mutation stay out; the
    // plain host-conditions read passes.
    registry.grant("readonly");
    for (id, args) in [
        (
            "browser.suggestions",
            obj(vec![("query", Json::s("example"))]),
        ),
        ("mail.run_vacation_trigger", obj(vec![])),
        (
            "calendar.task_dependencies",
            obj(vec![("ics", Json::s(ics))]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}: {err}");
    }
    let conditions = call(&mut registry, "store.host_conditions", obj(vec![])).unwrap();
    assert!(conditions.get("observed").and_then(Json::as_arr).is_some());
    assert!(conditions.get("unknown").and_then(Json::as_arr).is_some());
    assert!(conditions
        .get("on_battery")
        .and_then(Json::as_bool)
        .is_some());

    registry.grant("*");
    registry.set_trust_client_confirmation(true);

    // Suggestions: bookmark hit, history-only hit withheld.
    let hits = call(
        &mut registry,
        "browser.suggestions",
        obj(vec![("query", Json::s("example"))]),
    )
    .unwrap();
    let rows = hits.get("suggestions").and_then(Json::as_arr).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get("bookmarked").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(rows[0].get("visit_count").and_then(Json::as_u64), Some(0));
    let withheld = call(
        &mut registry,
        "browser.suggestions",
        obj(vec![("query", Json::s("rust"))]),
    )
    .unwrap();
    assert_eq!(
        withheld
            .get("suggestions")
            .and_then(Json::as_arr)
            .map(|a| a.len()),
        Some(0),
        "history contributes nothing without its grant"
    );

    // Task dependencies: b blocked by a, a ready, no cycles.
    let deps = call(
        &mut registry,
        "calendar.task_dependencies",
        obj(vec![("ics", Json::s(ics))]),
    )
    .unwrap();
    let tasks = deps.get("tasks").and_then(Json::as_arr).unwrap();
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].get("ready").and_then(Json::as_bool), Some(true));
    assert_eq!(tasks[1].get("ready").and_then(Json::as_bool), Some(false));
    assert_eq!(
        tasks[1]
            .get("blocked_by")
            .and_then(Json::as_arr)
            .and_then(|a| a.first())
            .and_then(Json::as_str),
        Some("a")
    );
    assert_eq!(
        deps.get("cycles").and_then(Json::as_arr).map(|a| a.len()),
        Some(0)
    );

    // Vacation trigger: queues one reply (never sent), undo
    // unqueues it back to Drafts; ledger makes a re-run
    // suppress instead of duplicating.
    let report = call(&mut registry, "mail.run_vacation_trigger", obj(vec![])).unwrap();
    let queued = report.get("queued").and_then(Json::as_arr).unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(
        queued[0].get("to").and_then(Json::as_str),
        Some("alice@example.com")
    );
    let undo_id = report
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("trigger undo id")
        .to_string();
    let undone = call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .unwrap();
    assert_eq!(
        undone
            .get("unqueued")
            .and_then(Json::as_arr)
            .map(|a| a.len()),
        Some(1)
    );
    let rerun = call(&mut registry, "mail.run_vacation_trigger", obj(vec![])).unwrap();
    assert_eq!(
        rerun.get("queued").and_then(Json::as_arr).map(|a| a.len()),
        Some(0),
        "suppression ledger stands after undo"
    );
    assert_eq!(
        rerun
            .get("suppressed")
            .and_then(Json::as_arr)
            .map(|a| a.len()),
        Some(1)
    );
}

#[test]
fn leap8_tab_groups_and_sender_authentication_dispatch() {
    // Leap-8 facade verbs (browser tab groups x10,
    // mail.sender_authentication) bus-reachable end to end,
    // with facade gate classes preserved in the catalog:
    // list/sender_authentication are can_read reads (sensitive
    // at the bus), the eight group edits are
    // control+confirmation, close_tab_group is destructive
    // (always confirmed).
    let mut registry = Registry::new();
    registry.register(Box::new(BrowserApp::new(
        crabby_browser::Session::new(),
        crabby_browser::History::new(),
        crabby_browser::Bookmarks::new(),
        crabby_browser::Downloads::new(),
        crabby_browser::PrivacySettings::default(),
        false,
    )));
    let mut store = crabby_mail::MailStore::new();
    let acc = store.add_account("Me", "me@example.com");
    let inbox = store
        .system_folder(&acc, crabby_mail::FolderKind::Inbox)
        .unwrap()
        .id
        .clone();
    let raw = "From: Alice <alice@example.com>\r\nTo: me@example.com\r\nSubject: Hi\r\nMessage-ID: <a1@example.com>\r\n\r\nhello\r\n";
    let mut msg = crabby_mail::parse_mime_message(raw).into_message(&acc, &inbox, NOW);
    msg.id = "m1".into();
    msg.authentication = crabby_mail::evaluate_sender_authentication(
        &msg.from.clone(),
        None,
        &["mx.example; dmarc=fail header.from=example.com".to_string()],
        None,
        &[],
    );
    store.messages.push(msg);
    registry.register(Box::new(MailApp::new(store, false, false)));

    // Catalog gate classes.
    let desc = |reg: &Registry, id: &str| {
        reg.descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
            .0
    };
    for id in ["browser.list_tab_groups", "mail.sender_authentication"] {
        let d = desc(&registry, id);
        assert!(d.available && !d.mutates && d.sensitive, "{id}");
        assert!(!d.requires_confirmation, "{id}");
    }
    for id in [
        "browser.create_tab_group",
        "browser.rename_tab_group",
        "browser.set_tab_group_color",
        "browser.toggle_tab_group_collapsed",
        "browser.add_tab_to_group",
        "browser.remove_tab_from_group",
        "browser.ungroup_tabs",
        "browser.group_tabs_by_site",
        "browser.close_tab_group",
    ] {
        let d = desc(&registry, id);
        assert!(d.available && d.mutates && d.requires_confirmation, "{id}");
    }

    // Deny by default, then readonly keeps sensitive reads
    // and every group edit out.
    for (id, args) in [
        ("browser.list_tab_groups", obj(vec![])),
        (
            "mail.sender_authentication",
            obj(vec![("id", Json::s("m1"))]),
        ),
        (
            "browser.create_tab_group",
            obj(vec![("indices", Json::Arr(vec![Json::Num(0.0)]))]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    registry.grant("readonly");
    for (id, args) in [
        ("browser.list_tab_groups", obj(vec![])),
        (
            "mail.sender_authentication",
            obj(vec![("id", Json::s("m1"))]),
        ),
        ("browser.group_tabs_by_site", obj(vec![])),
        ("browser.close_tab_group", obj(vec![("id", Json::Num(1.0))])),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}: {err}");
    }

    registry.grant("*");
    registry.set_trust_client_confirmation(true);

    // Sender authentication verdict round-trips.
    let auth = call(
        &mut registry,
        "mail.sender_authentication",
        obj(vec![("id", Json::s("m1"))]),
    )
    .unwrap();
    let auth = auth.get("authentication").unwrap();
    assert_eq!(auth.get("verdict").and_then(Json::as_str), Some("failed"));
    assert_eq!(
        auth.get("from_domain").and_then(Json::as_str),
        Some("example.com")
    );
    assert_eq!(
        auth.get("dmarc")
            .and_then(|d| d.get("result"))
            .and_then(Json::as_str),
        Some("fail")
    );
    assert!(call(
        &mut registry,
        "mail.sender_authentication",
        obj(vec![("id", Json::s("nope"))]),
    )
    .is_err());

    // Tab groups: open tabs, create, edit, undo, dissolve.
    for input in ["example.com/a", "example.com/b", "rust-lang.org"] {
        call(
            &mut registry,
            "browser.open_tab",
            obj(vec![("input", Json::s(input))]),
        )
        .unwrap();
    }
    let created = call(
        &mut registry,
        "browser.create_tab_group",
        obj(vec![
            ("indices", Json::Arr(vec![Json::Num(0.0), Json::Num(1.0)])),
            ("name", Json::s("Work")),
            ("color", Json::s("purple")),
        ]),
    )
    .unwrap();
    let group = created.get("group").unwrap().clone();
    let gid = group.get("id").and_then(Json::as_u64).unwrap();
    assert_eq!(group.get("color").and_then(Json::as_str), Some("purple"));
    assert_eq!(
        group
            .get("member_indices")
            .and_then(Json::as_arr)
            .map(|a| a.len()),
        Some(2)
    );
    let listed = call(&mut registry, "browser.list_tab_groups", obj(vec![])).unwrap();
    assert_eq!(
        listed.get("groups").and_then(Json::as_arr).map(|a| a.len()),
        Some(1)
    );
    let renamed = call(
        &mut registry,
        "browser.rename_tab_group",
        obj(vec![
            ("id", Json::Num(gid as f64)),
            ("name", Json::s("Renamed")),
        ]),
    )
    .unwrap();
    assert_eq!(
        renamed
            .get("group")
            .and_then(|g| g.get("name"))
            .and_then(Json::as_str),
        Some("Renamed")
    );
    // Undo restores the prior name.
    let undo_id = renamed
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("rename undo id")
        .to_string();
    call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .unwrap();
    let listed = call(&mut registry, "browser.list_tab_groups", obj(vec![])).unwrap();
    assert_eq!(
        listed
            .get("groups")
            .and_then(Json::as_arr)
            .and_then(|a| a[0].get("name"))
            .and_then(Json::as_str),
        Some("Work")
    );
    let recolored = call(
        &mut registry,
        "browser.set_tab_group_color",
        obj(vec![
            ("id", Json::Num(gid as f64)),
            ("color", Json::s("cyan")),
        ]),
    )
    .unwrap();
    assert_eq!(
        recolored
            .get("group")
            .and_then(|g| g.get("color"))
            .and_then(Json::as_str),
        Some("cyan")
    );
    assert!(call(
        &mut registry,
        "browser.set_tab_group_color",
        obj(vec![
            ("id", Json::Num(gid as f64)),
            ("color", Json::s("plaid")),
        ]),
    )
    .is_err());
    let toggled = call(
        &mut registry,
        "browser.toggle_tab_group_collapsed",
        obj(vec![("id", Json::Num(gid as f64))]),
    )
    .unwrap();
    assert_eq!(
        toggled
            .get("group")
            .and_then(|g| g.get("collapsed"))
            .and_then(Json::as_bool),
        Some(true)
    );
    // Add the third tab, then remove it again.
    let tabs = call(&mut registry, "browser.list_tabs", obj(vec![])).unwrap();
    let tab_count = tabs.get("tabs").and_then(Json::as_arr).unwrap().len();
    let added = call(
        &mut registry,
        "browser.add_tab_to_group",
        obj(vec![
            ("index", Json::Num((tab_count - 1) as f64)),
            ("group_id", Json::Num(gid as f64)),
        ]),
    )
    .unwrap();
    assert_eq!(
        added
            .get("group")
            .and_then(|g| g.get("member_indices"))
            .and_then(Json::as_arr)
            .map(|a| a.len()),
        Some(3)
    );
    let tabs = call(&mut registry, "browser.list_tabs", obj(vec![])).unwrap();
    let member = tabs
        .get("tabs")
        .and_then(Json::as_arr)
        .unwrap()
        .iter()
        .position(|t| t.get("group_id").and_then(Json::as_u64) == Some(gid))
        .unwrap();
    let removed = call(
        &mut registry,
        "browser.remove_tab_from_group",
        obj(vec![("index", Json::Num(member as f64))]),
    )
    .unwrap();
    assert_eq!(
        removed.get("tab").and_then(|t| t.get("group_id")),
        Some(&Json::Null)
    );
    // Ungroup keeps tabs; undo recreates the group.
    let ungrouped = call(
        &mut registry,
        "browser.ungroup_tabs",
        obj(vec![("id", Json::Num(gid as f64))]),
    )
    .unwrap();
    assert_eq!(ungrouped.get("freed").and_then(Json::as_u64), Some(2));
    let undo_id = ungrouped
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("ungroup undo id")
        .to_string();
    call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .unwrap();
    let listed = call(&mut registry, "browser.list_tab_groups", obj(vec![])).unwrap();
    assert_eq!(
        listed.get("groups").and_then(Json::as_arr).map(|a| a.len()),
        Some(1)
    );
    // Group-by-site over the now-ungrouped example.com pair:
    // dissolve first, then let the verb regroup them.
    let gid2 = listed
        .get("groups")
        .and_then(Json::as_arr)
        .and_then(|a| a[0].get("id"))
        .and_then(Json::as_u64)
        .unwrap();
    call(
        &mut registry,
        "browser.ungroup_tabs",
        obj(vec![("id", Json::Num(gid2 as f64))]),
    )
    .unwrap();
    let by_site = call(&mut registry, "browser.group_tabs_by_site", obj(vec![])).unwrap();
    assert_eq!(by_site.get("created").and_then(Json::as_u64), Some(1));
    let site_gid = by_site
        .get("groups")
        .and_then(Json::as_arr)
        .and_then(|a| a[0].get("id"))
        .and_then(Json::as_u64)
        .unwrap();
    // Close is destructive: unconfirmed refuses even under `*`
    // with client confirmation not asserted for this call.
    let err = registry
        .call(
            "test-agent",
            "browser.close_tab_group",
            &obj(vec![("id", Json::Num(site_gid as f64))]),
            CallOptions {
                dry_run: false,
                confirmed: false,
            },
            NOW,
        )
        .unwrap_err();
    assert_eq!(err.code(), "needs_confirmation", "{err}");
    let closed = call(
        &mut registry,
        "browser.close_tab_group",
        obj(vec![("id", Json::Num(site_gid as f64))]),
    )
    .unwrap();
    assert_eq!(closed.get("closed").and_then(Json::as_u64), Some(2));
    let listed = call(&mut registry, "browser.list_tab_groups", obj(vec![])).unwrap();
    assert_eq!(
        listed.get("groups").and_then(Json::as_arr).map(|a| a.len()),
        Some(0)
    );
}

#[test]
fn leap9_site_permissions_scheduling_and_backup_dispatch() {
    // Leap-9 facade verbs bus-reachable end to end: browser
    // site permissions x5 (set_default_permission unavailable,
    // never grantable), calendar scheduling x5, backup
    // diff_snapshots/restore_dry_run. Sensitive reads stay out
    // of readonly; tightening-only rules hold at the bus.
    let mut registry = Registry::new();
    registry.register(Box::new(BrowserApp::new(
        crabby_browser::Session::new(),
        crabby_browser::History::new(),
        crabby_browser::Bookmarks::new(),
        crabby_browser::Downloads::new(),
        crabby_browser::PrivacySettings::default(),
        false,
    )));
    registry.register(Box::new(CalendarApp::new(
        crabby_calendar::CalendarStore::new(),
        false,
    )));
    registry.register(Box::new(BackupApp::new(Vec::new(), false, false)));

    let desc = |reg: &Registry, id: &str| {
        reg.descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
            .0
    };
    for id in [
        "browser.list_site_permissions",
        "browser.site_permission",
        "calendar.find_meeting_slots",
        "calendar.parse_freebusy",
        "calendar.list_tentative_holds",
        "backup.diff_snapshots",
        "backup.restore_dry_run",
    ] {
        let d = desc(&registry, id);
        assert!(d.available && !d.mutates && d.sensitive, "{id}");
        assert!(!d.requires_confirmation, "{id}");
    }
    for id in [
        "browser.set_site_permission",
        "browser.reset_site_permission",
        "calendar.place_tentative_hold",
        "calendar.release_tentative_hold",
    ] {
        let d = desc(&registry, id);
        assert!(d.available && d.mutates && d.requires_confirmation, "{id}");
    }
    let d = desc(&registry, "browser.set_default_permission");
    assert!(!d.available && d.mutates && d.requires_confirmation);

    registry.grant("readonly");
    for (id, args) in [
        ("browser.list_site_permissions", obj(vec![])),
        ("calendar.list_tentative_holds", obj(vec![])),
        (
            "backup.diff_snapshots",
            obj(vec![
                ("job_id", Json::s("j")),
                ("from_snapshot_id", Json::s("a")),
                ("to_snapshot_id", Json::s("b")),
            ]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}: {err}");
    }

    registry.grant("*");
    registry.set_trust_client_confirmation(true);
    // Unavailable even under `*`.
    let err = call(&mut registry, "browser.set_default_permission", obj(vec![])).unwrap_err();
    assert_eq!(err.code(), "not_available", "{err}");

    // Browser: tighten to block, allow refused, reset works.
    let set = call(
        &mut registry,
        "browser.set_site_permission",
        obj(vec![
            ("origin", Json::s("https://meet.example")),
            ("kind", Json::s("camera")),
            ("decision", Json::s("block")),
        ]),
    )
    .unwrap();
    assert_eq!(
        set.get("permission")
            .and_then(|p| p.get("decision"))
            .and_then(Json::as_str),
        Some("block")
    );
    let err = call(
        &mut registry,
        "browser.set_site_permission",
        obj(vec![
            ("origin", Json::s("https://meet.example")),
            ("kind", Json::s("camera")),
            ("decision", Json::s("allow")),
        ]),
    )
    .unwrap_err();
    assert!(err.to_string().contains("never delegable"), "{err}");
    let listed = call(&mut registry, "browser.list_site_permissions", obj(vec![])).unwrap();
    assert!(listed
        .get("permissions")
        .and_then(Json::as_arr)
        .is_some_and(|rows| rows
            .iter()
            .any(|r| { r.get("origin").and_then(Json::as_str) == Some("https://meet.example") })));
    let reset = call(
        &mut registry,
        "browser.reset_site_permission",
        obj(vec![
            ("origin", Json::s("https://meet.example")),
            ("kind", Json::s("camera")),
        ]),
    )
    .unwrap();
    assert_eq!(reset.get("removed").and_then(Json::as_bool), Some(true));

    // Calendar: hold place/list/release, slots, VFREEBUSY.
    // 2026-12-21 00:00 UTC = 1797811200.
    let day = 1_797_811_200i64;
    let hold = call(
        &mut registry,
        "calendar.place_tentative_hold",
        obj(vec![
            ("title", Json::s("Planning")),
            ("organizer", Json::s("organizer@example.com")),
            ("attendees", Json::Arr(vec![Json::s("alice@example.com")])),
            ("start_unix", Json::Num((day + 10 * 3600) as f64)),
            ("end_unix", Json::Num((day + 11 * 3600) as f64)),
            ("created_unix", Json::Num(day as f64)),
            ("expires_unix", Json::Num((day + 9 * 3600) as f64)),
        ]),
    )
    .unwrap();
    let hold_id = hold
        .get("hold")
        .and_then(|h| h.get("id"))
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    let holds = call(&mut registry, "calendar.list_tentative_holds", obj(vec![])).unwrap();
    assert_eq!(
        holds.get("holds").and_then(Json::as_arr).map(|a| a.len()),
        Some(1)
    );
    let slots = call(
        &mut registry,
        "calendar.find_meeting_slots",
        obj(vec![
            (
                "attendees",
                Json::Arr(vec![obj(vec![
                    ("address", Json::s("alice@example.com")),
                    ("zone", Json::s("UTC")),
                ])]),
            ),
            ("window_start_unix", Json::Num(day as f64)),
            ("window_end_unix", Json::Num((day + 86_400) as f64)),
            ("duration_minutes", Json::Num(60.0)),
        ]),
    )
    .unwrap();
    assert!(slots
        .get("slots")
        .and_then(Json::as_arr)
        .is_some_and(|a| !a.is_empty()));
    let fb = call(
        &mut registry,
        "calendar.parse_freebusy",
        obj(vec![(
            "ics",
            Json::s(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REPLY\r\nBEGIN:VFREEBUSY\r\nDTSTAMP:20261220T120000Z\r\nATTENDEE:mailto:alice@example.com\r\nFREEBUSY;FBTYPE=BUSY:20261221T140000Z/20261221T150000Z\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n",
            ),
        )]),
    )
    .unwrap();
    assert_eq!(
        fb.get("components")
            .and_then(Json::as_arr)
            .and_then(|a| a[0].get("busy_periods"))
            .and_then(Json::as_u64),
        Some(1)
    );
    let released = call(
        &mut registry,
        "calendar.release_tentative_hold",
        obj(vec![("id", Json::s(hold_id))]),
    )
    .unwrap();
    assert_eq!(
        released
            .get("hold")
            .and_then(|h| h.get("status"))
            .and_then(Json::as_str),
        Some("released")
    );

    // Backup verbs dispatch (unknown job is a facade error,
    // not unknown-action); keep_newer policy parses.
    for (id, args) in [
        (
            "backup.diff_snapshots",
            obj(vec![
                ("job_id", Json::s("nope")),
                ("from_snapshot_id", Json::s("a")),
                ("to_snapshot_id", Json::s("b")),
            ]),
        ),
        (
            "backup.restore_dry_run",
            obj(vec![
                ("job_id", Json::s("nope")),
                ("snapshot_id", Json::s("a")),
                ("target_root", Json::s("/tmp")),
                ("policy", Json::s("keep_newer")),
            ]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_ne!(err.code(), "unknown_action", "{id}: {err}");
        assert_ne!(err.code(), "invalid_input", "{id}: {err}");
    }
}

#[test]
fn swoop_fold_in_verbs_dispatch() {
    let mut opts = P1Options::new();
    let archive_root =
        std::env::temp_dir().join(format!("crabby-swoop-archive-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&archive_root);
    std::fs::create_dir_all(&archive_root).unwrap();
    opts.archive_root = Some(archive_root.clone());
    let mut registry = registry_with_demo_state(&opts);
    registry.grant("*");
    registry.set_trust_client_confirmation(true);

    // notes.set_recurring_reminder + exact undo.
    let created = call(
        &mut registry,
        "notes.create_note",
        obj(vec![("title", Json::s("Swoop note"))]),
    )
    .unwrap();
    let note_id = created.get("id").and_then(Json::as_u64).unwrap();
    let set = call(
        &mut registry,
        "notes.set_recurring_reminder",
        obj(vec![
            ("id", Json::Num(note_id as f64)),
            ("at", Json::Num((NOW + 86_400) as f64)),
            ("freq", Json::s("weekly")),
            ("interval", Json::Num(2.0)),
            ("remaining", Json::Num(3.0)),
        ]),
    )
    .unwrap();
    assert_eq!(
        set.get("repeat").and_then(Json::as_str),
        Some("every 2 weeks, 3 more")
    );
    let reminders = call(&mut registry, "notes.list_reminders", obj(vec![])).unwrap();
    assert!(reminders
        .get("reminders")
        .and_then(Json::as_arr)
        .unwrap()
        .iter()
        .any(|r| r.get("repeat").and_then(Json::as_str) == Some("every 2 weeks, 3 more")));
    let undo_id = set
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("recurring reminder undo id")
        .to_string();
    call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .unwrap();
    let reminders = call(&mut registry, "notes.list_reminders", obj(vec![])).unwrap();
    assert!(reminders
        .get("reminders")
        .and_then(Json::as_arr)
        .unwrap()
        .iter()
        .all(|r| r.get("id").and_then(Json::as_u64) != Some(note_id)));

    // mail.carddav_sync_preview: stateless, empty round.
    let preview = call(
        &mut registry,
        "mail.carddav_sync_preview",
        obj(vec![
            ("local_vcards", Json::s("")),
            (
                "state_text",
                Json::s(
                    "crabby-carddav-state v1\ncollection\t/dav/books/personal/\nsync-token\t\nctag\t\n",
                ),
            ),
            (
                "listing_xml",
                Json::s("<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\"></d:multistatus>"),
            ),
        ]),
    )
    .unwrap();
    assert_eq!(preview.get("conflicts").and_then(Json::as_u64), Some(0));

    // media playlist import/export round-trip + undo.
    let imported = call(
        &mut registry,
        "media.import_playlist",
        obj(vec![
            ("name", Json::s("Swoop mix")),
            ("text", Json::s("#EXTM3U\nmissing-track.mp3\n")),
            ("format", Json::s("m3u")),
        ]),
    )
    .unwrap();
    assert_eq!(imported.get("tracks").and_then(Json::as_u64), Some(0));
    let exported = call(
        &mut registry,
        "media.export_playlist",
        obj(vec![
            ("name", Json::s("Swoop mix")),
            ("format", Json::s("pls")),
        ]),
    )
    .unwrap();
    assert!(exported
        .get("text")
        .and_then(Json::as_str)
        .unwrap_or("")
        .contains("[playlist]"));
    let undo_id = imported
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("playlist import undo id")
        .to_string();
    call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .unwrap();
    let err = call(
        &mut registry,
        "media.export_playlist",
        obj(vec![("name", Json::s("Swoop mix"))]),
    )
    .unwrap_err();
    assert_ne!(err.code(), "unknown_action", "{err}");

    // pdf.split_plan validates ranges, plan only.
    let split = call(
        &mut registry,
        "pdf.split_plan",
        obj(vec![("ranges", Json::s("1"))]),
    )
    .unwrap();
    assert_eq!(
        split.get("groups").and_then(Json::as_arr).map(|g| g.len()),
        Some(1)
    );

    // archive.edit renames into a new archive under the root.
    let out = archive_root.join("edited.zip");
    let edited = call(
        &mut registry,
        "archive.edit",
        obj(vec![
            (
                "ops",
                Json::Arr(vec![obj(vec![
                    ("op", Json::s("rename")),
                    ("index", Json::Num(0.0)),
                    ("new_name", Json::s("renamed.txt")),
                ])]),
            ),
            ("out", Json::s(out.to_string_lossy())),
        ]),
    )
    .unwrap();
    // Entry 0 is a directory: the rename rewrites its prefix
    // for every child, so renamed counts the whole subtree.
    assert!(edited.get("renamed").and_then(Json::as_u64).unwrap_or(0) >= 1);
    assert!(out.exists());
    let undo_id = edited
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("archive edit undo id")
        .to_string();
    call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .unwrap();
    assert!(!out.exists());

    // backup.rotation_plan / store.import_preview dispatch to
    // the facades (honest refusals here: unknown job, no store
    // home configured), never unknown-action.
    for (id, args) in [
        (
            "backup.rotation_plan",
            obj(vec![
                ("job_id", Json::s("nope")),
                ("new_public_key_hex", Json::s("00".repeat(32))),
            ]),
        ),
        (
            "store.import_preview",
            obj(vec![("bundle_text", Json::s("not a bundle"))]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_ne!(err.code(), "unknown_action", "{id}: {err}");
        assert_ne!(err.code(), "invalid_input", "{id}: {err}");
    }
    let _ = std::fs::remove_dir_all(&archive_root);
}

#[test]
fn mail_pgp_and_quota_verbs_dispatch_with_gates() {
    // Leap-23 wiring of the Leap-15 mail facade verbs:
    // deny-by-default, readonly exclusion (all four are
    // sensitive), body-grant gate on assess, confirmation on
    // import, undo removing exactly the added key, and quota
    // honesty (unknown is not ok; seeded snapshot reported).
    let key = crabby_mail::generate_key("Bus Test", "bus@example.com", NOW as u32, 0).unwrap();
    let public = crabby_mail::export_public_key(&key);
    let signed = crabby_mail::clearsign(&key, "hello bus", NOW as u32).unwrap();

    let mut store = crabby_mail::MailStore::new();
    let acc = store.add_account("Me", "me@example.com");
    let inbox = store
        .system_folder(&acc, crabby_mail::FolderKind::Inbox)
        .unwrap()
        .id
        .clone();
    let raw = "From: alice@example.com\r\nTo: me@example.com\r\nSubject: Hi\r\nMessage-ID: <b1@example.com>\r\n\r\nhello\r\n";
    let mut msg = crabby_mail::parse_mime_message(raw).into_message(&acc, &inbox, NOW);
    msg.id = "m1".into();
    msg.body_text = signed;
    store.messages.push(msg);
    store.quota.snapshots.push(crabby_mail::QuotaSnapshot {
        account_id: acc.clone(),
        mailbox: "INBOX".into(),
        quota: crabby_mail::MailboxQuota {
            root: "INBOX".into(),
            resources: vec![crabby_mail::QuotaResource {
                name: "STORAGE".into(),
                usage: 850,
                limit: 1000,
            }],
        },
        fetched_at_unix: NOW - 60,
    });

    // Body grant OFF first: assess must refuse even granted.
    let mut registry = Registry::new();
    registry.register(Box::new(MailApp::new(store.clone(), false, false)));
    for (id, args) in [
        ("mail.pgp_key_summaries", obj(vec![])),
        ("mail.pgp_assess_message", obj(vec![("id", Json::s("m1"))])),
        (
            "mail.mailbox_quota",
            obj(vec![("account_id", Json::s(&acc))]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "{id}");
    }
    registry.grant("readonly");
    for (id, args) in [
        ("mail.pgp_key_summaries", obj(vec![])),
        ("mail.pgp_assess_message", obj(vec![("id", Json::s("m1"))])),
        (
            "mail.pgp_import_key",
            obj(vec![("key_block", Json::s(&public))]),
        ),
        (
            "mail.mailbox_quota",
            obj(vec![("account_id", Json::s(&acc))]),
        ),
    ] {
        let err = call(&mut registry, id, args).unwrap_err();
        assert_eq!(err.code(), "permission_denied", "readonly {id}: {err}");
    }
    registry.grant("*");
    registry.set_trust_client_confirmation(true);
    // Descriptors: import destructive+confirmation, all
    // sensitive, all available.
    for id in [
        "mail.pgp_key_summaries",
        "mail.pgp_assess_message",
        "mail.pgp_import_key",
        "mail.mailbox_quota",
    ] {
        let (desc, allowed, _) = registry
            .descriptors()
            .into_iter()
            .find(|(d, _, _)| d.id == id)
            .unwrap_or_else(|| panic!("{id} descriptor"));
        assert!(desc.available && desc.sensitive && allowed, "{id}");
        if id == "mail.pgp_import_key" {
            assert!(desc.mutates && desc.requires_confirmation, "{id}");
        } else {
            assert!(!desc.mutates, "{id}");
        }
    }
    // Assess without the body grant refuses (facade gate).
    let err = call(
        &mut registry,
        "mail.pgp_assess_message",
        obj(vec![("id", Json::s("m1"))]),
    )
    .unwrap_err();
    assert_eq!(err.code(), "permission_denied", "{err}");
    // Quota: seeded snapshot reported with pressure; unknown
    // account is known:false, never ok.
    let quota = call(
        &mut registry,
        "mail.mailbox_quota",
        obj(vec![("account_id", Json::s(&acc))]),
    )
    .unwrap();
    assert_eq!(quota.get("known").and_then(Json::as_bool), Some(true));
    let snap = &quota.get("snapshots").unwrap().as_arr().unwrap()[0];
    assert_eq!(snap.get("pressure").and_then(Json::as_str), Some("warning"));
    assert_eq!(snap.get("stale").and_then(Json::as_bool), Some(false));
    let unknown = call(
        &mut registry,
        "mail.mailbox_quota",
        obj(vec![("account_id", Json::s("ghost"))]),
    )
    .unwrap();
    assert_eq!(unknown.get("known").and_then(Json::as_bool), Some(false));
    // Import needs exactly one key argument.
    assert!(call(&mut registry, "mail.pgp_import_key", obj(vec![])).is_err());
    assert!(call(
        &mut registry,
        "mail.pgp_import_key",
        obj(vec![
            ("key_block", Json::s(&public)),
            ("key_block_hex", Json::s("00")),
        ]),
    )
    .is_err());
    // Summaries empty before import; import adds; summaries
    // name the key; re-import updates (no undo token claim).
    let empty = call(&mut registry, "mail.pgp_key_summaries", obj(vec![])).unwrap();
    assert_eq!(empty.get("count").and_then(Json::as_u64), Some(0));
    let imported = call(
        &mut registry,
        "mail.pgp_import_key",
        obj(vec![("key_block", Json::s(&public))]),
    )
    .unwrap();
    assert_eq!(imported.get("added").and_then(Json::as_u64), Some(1));
    let undo_id = imported
        .get("undo_id")
        .and_then(Json::as_str)
        .expect("import undo id")
        .to_string();
    let summaries = call(&mut registry, "mail.pgp_key_summaries", obj(vec![])).unwrap();
    assert_eq!(summaries.get("count").and_then(Json::as_u64), Some(1));
    assert!(summaries.get("keys").unwrap().as_arr().unwrap()[0]
        .as_str()
        .unwrap()
        .contains("bus@example.com"));
    // Audit detail for the sensitive import carries no key
    // material.
    assert!(registry
        .audit_log()
        .iter()
        .filter(|e| e.action_id == "mail.pgp_import_key")
        .all(|e| !e.detail.contains("BEGIN PGP")));
    // Undo removes exactly the added key.
    let undone = call(
        &mut registry,
        "bus.undo",
        obj(vec![("undo_id", Json::s(undo_id))]),
    )
    .unwrap();
    assert_eq!(undone.get("removed_keys").and_then(Json::as_u64), Some(1));
    let empty = call(&mut registry, "mail.pgp_key_summaries", obj(vec![])).unwrap();
    assert_eq!(empty.get("count").and_then(Json::as_u64), Some(0));

    // Body grant ON: assess verifies the clearsigned message.
    let mut registry = Registry::new();
    registry.register(Box::new(MailApp::new(store, true, false)));
    registry.grant("*");
    registry.set_trust_client_confirmation(true);
    call(
        &mut registry,
        "mail.pgp_import_key",
        obj(vec![("key_block", Json::s(&public))]),
    )
    .unwrap();
    let assessed = call(
        &mut registry,
        "mail.pgp_assess_message",
        obj(vec![("id", Json::s("m1"))]),
    )
    .unwrap();
    assert_eq!(
        assessed.get("kind").and_then(Json::as_str),
        Some("clearsigned")
    );
    let verdicts = assessed.get("verdicts").unwrap().as_arr().unwrap();
    assert!(verdicts
        .iter()
        .any(|v| v.get("valid").and_then(Json::as_bool) == Some(true)));
    assert!(assessed
        .get("recovered_text")
        .and_then(Json::as_str)
        .is_some_and(|t| t.contains("hello bus")));
}
