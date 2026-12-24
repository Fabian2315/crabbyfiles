//! Proof round 151 seeded tests: hostile/false-ready depth.
//! Each test was reproduced failing on the base before fixes.
//! Slice: the proof107 owed remainder — single-id agent verbs
//! explicit format check and book spec text trims. The book
//! entry parsers trimmed every field before validate(), so a
//! padded spec minted the clean record valid_text() exists to
//! refuse; the `;`-joined book parsers silently dropped empty
//! segments; and the single-id list verbs treated a
//! whitespace-only id as "list all" and a format-spoofed id as
//! an empty result instead of refusing.

#[test]
fn proof151_agent_single_id_verbs_refuse_whitespace_and_spoof() {
    use crate::agent::{AgentApi, AgentPermissions};
    let home = std::env::temp_dir().join(format!("crabby-proof151-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let mut api =
        AgentApi::new(None, "stable", AgentPermissions::default()).with_store_home(home.clone());
    // Empty id still lists all (the documented spelling).
    assert!(api.reviews_list("", 1).is_ok());
    assert!(api.storage_usage_list("", 1).is_ok());
    assert!(api.app_compat_check("", 1).is_ok());
    assert!(api.editorial_list("", 1).is_ok());
    assert!(api.preorder_list("", "21000", 1).is_ok());
    assert!(api.addons_list("", 1).is_ok());
    for bad in [
        " ",
        "\t",
        " crabby-notes",
        "crabby-notes ",
        "crabby\u{200b}-notes",
        "crabby\u{202e}-notes",
    ] {
        assert!(api.reviews_list(bad, 1).is_err(), "reviews_list {bad:?}");
        assert!(
            api.storage_usage_list(bad, 1).is_err(),
            "storage_usage_list {bad:?}"
        );
        assert!(
            api.app_compat_check(bad, 1).is_err(),
            "app_compat_check {bad:?}"
        );
        assert!(
            api.editorial_list(bad, 1).is_err(),
            "editorial_list {bad:?}"
        );
        assert!(
            api.preorder_list(bad, "21000", 1).is_err(),
            "preorder_list {bad:?}"
        );
        assert!(api.addons_list(bad, 1).is_err(), "addons_list {bad:?}");
        assert!(api.install_plan(bad, 1).is_err(), "install_plan {bad:?}");
    }
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn proof151_bundle_and_verification_specs_are_exact() {
    use crate::bundle_depth::{BundleDepthBook, BundleDepthEntry};
    use crate::developer_verification::DeveloperVerificationBook;
    use crate::download_history::DownloadHistoryBook;
    let good = "creator-pack|Creator Pack|USD|2400|paint,notes|3|active|-|0";
    assert!(BundleDepthEntry::parse_spec(good).is_ok());
    for bad in [
        " creator-pack|Creator Pack|USD|2400|paint,notes|3|active|-|0",
        "creator-pack| Creator Pack |USD|2400|paint,notes|3|active|-|0",
        "creator-pack|Creator Pack| USD |2400|paint,notes|3|active|-|0",
        "creator-pack|Creator Pack|USD|2400|paint, notes|3|active|-|0",
        "creator-pack|Creator Pack|USD|2400| - |3|active|-|0",
        "creator-pack|Creator Pack|USD|2400|paint,notes|3| active |-|0",
        "creator-pack|Creator Pack|USD|2400|paint,notes|3|active| - |0",
    ] {
        assert!(BundleDepthEntry::parse_spec(bad).is_err(), "{bad:?}");
    }
    // Book level: padded owner, padded entry, empty segment.
    assert!(BundleDepthBook::parse_spec(" library", "", good).is_err());
    assert!(BundleDepthBook::parse_spec("library", "", &format!(" {good}")).is_err());
    assert!(BundleDepthBook::parse_spec("library", "", &format!("{good};")).is_err());
    assert!(BundleDepthBook::parse_spec("library", "", &format!("{good};;{good}")).is_err());
    assert!(BundleDepthBook::parse_spec("library", "", "").is_ok());
    // Lifecycle record grammar is exact too.
    let mut book = BundleDepthBook::parse_spec("library", "", good).unwrap();
    assert!(book.apply_record(" update:creator-pack:pdf:600").is_err());
    assert!(book
        .apply_record("update: creator-pack : pdf :600")
        .is_err());
    assert!(book.apply_record("gift:creator-pack: Alex ").is_err());

    let checks =
        "identity|passport-label|verified|22000|trust-safety;tax|w9-label|submitted|0|finance";
    assert!(DeveloperVerificationBook::parse_spec("Crabby Labs", "21020", checks).is_ok());
    assert!(DeveloperVerificationBook::parse_spec(" Crabby Labs ", "21020", checks).is_err());
    assert!(DeveloperVerificationBook::parse_spec("Crabby Labs", " 21020 ", checks).is_err());
    assert!(DeveloperVerificationBook::parse_spec(
        "Crabby Labs",
        "21020",
        "identity| passport-label |verified|22000|trust-safety"
    )
    .is_err());
    assert!(
        DeveloperVerificationBook::parse_spec("Crabby Labs", "21020", &format!("{checks};"))
            .is_err()
    );

    let hist = "crabby-notes|1.4.0|21000|48|completed|yes";
    assert!(DownloadHistoryBook::parse_spec("local", "90", hist).is_ok());
    assert!(DownloadHistoryBook::parse_spec(" local ", "90", hist).is_err());
    assert!(DownloadHistoryBook::parse_spec(
        "local",
        "90",
        " crabby-notes |1.4.0|21000|48|completed|yes"
    )
    .is_err());
    assert!(DownloadHistoryBook::parse_spec("local", "90", &format!("{hist}; ")).is_err());
}

#[test]
fn proof151_family_ratings_region_specs_are_exact() {
    use crate::family_approvals::FamilyApprovalsBook;
    use crate::ratings_histogram::RatingsHistogramBook;
    use crate::region_pricing::RegionPricingBook;
    let fam = "req-1|kid|crabby-media|parent|pending|21008|21011|1299";
    assert!(FamilyApprovalsBook::parse_spec("family", "21010", fam).is_ok());
    assert!(FamilyApprovalsBook::parse_spec(" family ", "21010", fam).is_err());
    assert!(FamilyApprovalsBook::parse_spec(
        "family",
        "21010",
        "req-1| kid |crabby-media|parent|pending|21008|21011|1299"
    )
    .is_err());
    assert!(FamilyApprovalsBook::parse_spec("family", "21010", &format!(";{fam}")).is_err());

    let hist = "crabby-notes|2|3|10|40|120|current";
    assert!(RatingsHistogramBook::parse_spec("local", "10", hist).is_ok());
    assert!(RatingsHistogramBook::parse_spec(" local", "10", hist).is_err());
    assert!(RatingsHistogramBook::parse_spec(
        "local",
        "10",
        "crabby-notes|2|3|10|40|120| current "
    )
    .is_err());
    assert!(RatingsHistogramBook::parse_spec("local", "10", &format!("{hist};")).is_err());

    let region = "com.example.starforge|US|USD|1999|no|yes|1000";
    assert!(RegionPricingBook::parse_spec("USD", "recorded fixture|2026-12-19", region).is_ok());
    assert!(RegionPricingBook::parse_spec(" USD ", "recorded fixture|2026-12-19", region).is_err());
    assert!(RegionPricingBook::parse_spec("USD", " recorded fixture|2026-12-19 ", region).is_err());
    assert!(RegionPricingBook::parse_spec(
        "USD",
        "recorded fixture|2026-12-19",
        "com.example.starforge| US |USD|1999|no|yes|1000"
    )
    .is_err());
    assert!(RegionPricingBook::parse_spec(
        "USD",
        "recorded fixture|2026-12-19",
        &format!("{region};;")
    )
    .is_err());
}

#[test]
fn proof151_remaining_book_specs_are_exact() {
    use crate::addons::Addon;
    use crate::dev_responses::DevResponsesBook;
    use crate::search_facets::SearchFacetsBook;
    use crate::subscriptions::SubscriptionsBook;
    use crate::update_scheduling::UpdateSchedulingBook;

    let resp = "rev-101|com.crabbyfiles.files|1|unanswered|none|-";
    assert!(DevResponsesBook::parse_spec(resp).is_ok());
    assert!(
        DevResponsesBook::parse_spec(" rev-101 |com.crabbyfiles.files|1|unanswered|none|-")
            .is_err()
    );
    assert!(DevResponsesBook::parse_spec(&format!("{resp};")).is_err());

    let facet = "com.crabbyfiles.files|productivity|48|0|42|everyone|windows,linux";
    assert!(SearchFacetsBook::parse_spec(facet).is_ok());
    assert!(SearchFacetsBook::parse_spec(
        "com.crabbyfiles.files| productivity |48|0|42|everyone|windows,linux"
    )
    .is_err());
    assert!(SearchFacetsBook::parse_spec(
        "com.crabbyfiles.files|productivity|48|0|42|everyone|windows, linux"
    )
    .is_err());
    assert!(SearchFacetsBook::parse_spec(&format!("{facet}; ")).is_err());

    let sub = "com.example.starforge|Pro|monthly|999|USD|trial|21000|yes|1";
    assert!(SubscriptionsBook::parse_spec(sub).is_ok());
    assert!(SubscriptionsBook::parse_spec(
        "com.example.starforge| Pro |monthly|999|USD|trial|21000|yes|1"
    )
    .is_err());
    assert!(SubscriptionsBook::parse_spec(&format!(" {sub}")).is_err());
    assert!(SubscriptionsBook::parse_spec(&format!("{sub};;{sub}")).is_err());

    let sched = "crabby-office|02:00-04:00|block|50|auto|21011";
    assert!(UpdateSchedulingBook::parse_spec("store", "21010", sched).is_ok());
    assert!(UpdateSchedulingBook::parse_spec(" store ", "21010", sched).is_err());
    assert!(UpdateSchedulingBook::parse_spec(
        "store",
        "21010",
        "crabby-office| 02:00-04:00 |block|50|auto|21011"
    )
    .is_err());
    assert!(UpdateSchedulingBook::parse_spec("store", "21010", &format!("{sched};")).is_err());

    let addon = "starforge-dlc-1|com.example.starforge|Ember Deep|dlc|1499|USD|1.2|listed";
    assert!(Addon::parse_spec(addon).is_ok());
    assert!(Addon::parse_spec(
        " starforge-dlc-1 |com.example.starforge|Ember Deep|dlc|1499|USD|1.2|listed"
    )
    .is_err());
    assert!(Addon::parse_spec(
        "starforge-dlc-1|com.example.starforge| Ember Deep |dlc|1499|USD|1.2|listed"
    )
    .is_err());
    assert!(Addon::parse_spec(
        "starforge-dlc-1|com.example.starforge|Ember Deep|dlc|1499| USD | 1.2 |listed"
    )
    .is_err());
}
