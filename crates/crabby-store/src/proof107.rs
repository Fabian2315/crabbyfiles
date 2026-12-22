//! Proof round 107 seeded tests: hostile/false-ready depth.
//! Each test was reproduced failing on the base before fixes.
//! Slice: the proof102 owed remainder — agent.rs schedule_plan
//! typed app_id format check (plus similar typed id lists) and
//! unseeded inline CLI/decode numerics that still accepted
//! non-canonical spellings.

#[test]
fn proof107_schedule_plan_refuses_format_spoof_app_id() {
    // schedule_plan only checked empty/overlong, so a typed
    // PendingUpdate whose app_id carries a zero-width, bidi,
    // variation-selector or control char planned (and rendered
    // in the queue plan) as the real app it spoofs, while the
    // CLI --pending spec parser refuses the same id.
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::schedule::{AutoUpdatePolicy, DeviceConditions, PendingUpdate};
    let mut api = AgentApi::new(None, "stable", AgentPermissions::default());
    let pending = |app_id: &str| {
        vec![PendingUpdate {
            app_id: app_id.into(),
            from_version: crate::Version::parse("0.1.3").unwrap(),
            to_version: crate::Version::parse("0.2.0").unwrap(),
            download_bytes: 1_000,
            security: true,
            released_unix: 1_700_000_000,
            attempts: 0,
            last_attempt_unix: None,
        }]
    };
    for bad in [
        "crabby\u{200b}-files",
        "crabby-files\u{e0100}",
        "crabby\u{202e}-files",
        "crabby\t-files",
        "crabby\u{115f}-files",
    ] {
        assert!(
            api.schedule_plan(
                &AutoUpdatePolicy::default(),
                &pending(bad),
                &DeviceConditions::default(),
                1_700_100_000,
                0,
                None,
            )
            .is_err(),
            "schedule_plan accepted spoofed app id {bad:?}"
        );
    }
    assert!(api
        .schedule_plan(
            &AutoUpdatePolicy::default(),
            &pending("crabby-files"),
            &DeviceConditions::default(),
            1_700_100_000,
            0,
            None,
        )
        .is_ok());
}

#[test]
fn proof107_agent_typed_id_lists_refuse_format_spoof() {
    // The other typed id-list plan verbs echoed caller ids into
    // plans/audit with no format check, while their CLI spec
    // parsers (--depends/--range-depends/--opt-in/--present)
    // refuse format-spoofed ids.
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::channels::UpdatePolicy;
    use crate::deps::{AppRelations, Dependency};
    use crate::offline_bundle::BundlePolicy;
    use crate::version_range::{OptionalPolicy, RangedRelation, RelationKind};
    let mut api = AgentApi::new(None, "stable", AgentPermissions::default());
    let spoof = "com.example\u{200b}.app".to_string();
    assert!(api.resolve_plan(&[spoof.clone()], &[], 0).is_err());
    let relations = vec![AppRelations {
        app_id: "com.example.app".into(),
        depends_on: vec![Dependency {
            app_id: spoof.clone(),
            min_version: None,
        }],
        conflicts_with: Vec::new(),
    }];
    assert!(api.resolve_plan(&[], &relations, 0).is_err());
    assert!(api
        .update_plan(&UpdatePolicy::default(), &relations, 0)
        .is_err());
    assert!(api
        .offline_bundle_plan(&[spoof.clone()], &[], &BundlePolicy::default(), 0)
        .is_err());
    let ranged = vec![RangedRelation {
        app_id: "com.example.app".into(),
        dependency: spoof.clone(),
        kind: RelationKind::Required,
        range: "^1.0.0".into(),
    }];
    assert!(api
        .resolve_plan_full(&[], &[], &ranged, &OptionalPolicy::new(), 0)
        .is_err());
    let mut policy = OptionalPolicy::new();
    policy.opt_in.insert(spoof);
    assert!(api.resolve_plan_full(&[], &[], &[], &policy, 0).is_err());
    // Clean ids still plan (blocked on no manifest is fine,
    // an Err is not).
    assert!(api
        .resolve_plan(&["com.example.app".to_string()], &[], 0)
        .is_ok());
}

#[test]
fn proof107_decode_numerics_are_canonical() {
    // These decodes used bare parse() with no canonical
    // re-check, so a hand-edited file with "+5"/"05" numerics
    // loaded as a record encode() would never write, while
    // their spec parsers already refuse the same spellings.
    use crate::dev_responses::DevResponsesBook;
    use crate::preorder::PreorderBook;
    use crate::sandbox_grants::SandboxGrantsBook;
    use crate::search_facets::SearchFacetsBook;
    use crate::storage_usage::StorageUsage;
    assert!(DevResponsesBook::decode(
        "crabby-store-dev-responses v1\nresponse: rev-1|com.example.app|5|published|thanks|-\n"
    )
    .is_ok());
    for bad in ["+5", "05", " 5"] {
        assert!(
            DevResponsesBook::decode(&format!(
                "crabby-store-dev-responses v1\nresponse: rev-1|com.example.app|{bad}|published|thanks|-\n"
            ))
            .is_err(),
            "dev-responses rating {bad:?} decoded"
        );
    }
    assert!(SandboxGrantsBook::decode(
        "crabby-store-sandbox-grants v1\ngrant: com.example.app|network|read|granted|1200\n"
    )
    .is_ok());
    for bad in ["+1200", "01200"] {
        assert!(
            SandboxGrantsBook::decode(&format!(
                "crabby-store-sandbox-grants v1\ngrant: com.example.app|network|read|granted|{bad}\n"
            ))
            .is_err(),
            "sandbox expiry {bad:?} decoded"
        );
    }
    assert!(SearchFacetsBook::decode(
        "crabby-store-search-facets v1\napp: com.example.app|productivity|48|0|42|everyone|linux\n"
    )
    .is_ok());
    for bad in [
        "app: com.example.app|productivity|+48|0|42|everyone|linux",
        "app: com.example.app|productivity|48|00|42|everyone|linux",
        "app: com.example.app|productivity|48|0|042|everyone|linux",
    ] {
        assert!(
            SearchFacetsBook::decode(&format!("crabby-store-search-facets v1\n{bad}\n")).is_err(),
            "facets record {bad:?} decoded"
        );
    }
    assert!(StorageUsage::decode(
        "crabby-store-storage-usage v1\nusage: com.example.app|cache=1024|1700000000\n"
    )
    .is_ok());
    for bad in [
        "usage: com.example.app|cache=+1024|1700000000",
        "usage: com.example.app|cache=01024|1700000000",
        "usage: com.example.app|cache=1024|+1700000000",
        "usage: com.example.app|cache=1024|01700000000",
    ] {
        assert!(
            StorageUsage::decode(&format!("crabby-store-storage-usage v1\n{bad}\n")).is_err(),
            "storage record {bad:?} decoded"
        );
    }
    assert!(PreorderBook::decode(
        "crabby-store-preorder v1\noffer: com.example.app|App|2027-03-15|5999|1000|USD|open\n"
    )
    .is_ok());
    for bad in [
        "offer: com.example.app|App|2027-03-15|+5999|1000|USD|open",
        "offer: com.example.app|App|2027-03-15|05999|1000|USD|open",
        "offer: com.example.app|App|2027-03-15|5999|01000|USD|open",
    ] {
        assert!(
            PreorderBook::decode(&format!("crabby-store-preorder v1\n{bad}\n")).is_err(),
            "preorder record {bad:?} decoded"
        );
    }
}

#[test]
fn proof107_dotted_and_clock_numerics_are_canonical() {
    // compat parse_version trimmed and bare-parsed each dotted
    // component ("+1.4", "01.4", " 1.4" all recorded as 1.4.0);
    // preorder valid_date bare-parsed fixed-width fields, so
    // "2027-+3-15" was a date; update windows bare-parsed
    // HH:MM, so "1:5-2:6"/"+01:05-02:06" persisted verbatim as
    // second spellings of the canonical window.
    use crate::compat::{parse_version, DeviceProfile};
    use crate::preorder::valid_date;
    use crate::update_scheduling::UpdateSchedule;
    assert_eq!(parse_version("1.4").unwrap(), (1, 4, 0));
    for bad in ["+1.4", "01.4", " 1.4", "1.04", "1.4 ", "1.+4"] {
        assert!(parse_version(bad).is_err(), "compat version {bad:?}");
        assert!(
            DeviceProfile::parse_spec(&format!(
                "CrabbyOS|{bad}|x86_64|8192|42000000000|1920|1080|yes"
            ))
            .is_err(),
            "device spec version {bad:?}"
        );
    }
    assert!(valid_date("2027-03-15").is_ok());
    for bad in ["2027-+3-15", "2027-03-+5", "+027-03-15"] {
        assert!(valid_date(bad).is_err(), "preorder date {bad:?}");
    }
    assert!(UpdateSchedule::parse_spec("com.example.app|01:05-02:06|allow|50|auto|21000").is_ok());
    for bad in ["1:5-2:6", "+01:05-02:06", "01:5-02:06", "001:05-02:06"] {
        assert!(
            UpdateSchedule::parse_spec(&format!("com.example.app|{bad}|allow|50|auto|21000"))
                .is_err(),
            "update window {bad:?}"
        );
    }
}
