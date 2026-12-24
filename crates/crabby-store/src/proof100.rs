//! Proof round 100 seeded tests: hostile/false-ready depth.
//! Each test was reproduced failing on the base before fixes.

#[test]
fn proof100_canonical_extended_format_set_central() {
    // Canonical set: base is_format_char missed Mongolian
    // separators, variation selectors, object replacement,
    // shorthand/music formats, unassigned tag range, the
    // variation-selector supplement and unassigned U+2065.
    for c in [
        '\u{034f}',
        '\u{115f}',
        '\u{1160}',
        '\u{180b}',
        '\u{180c}',
        '\u{180d}',
        '\u{180e}',
        '\u{180f}',
        '\u{2028}',
        '\u{2029}',
        '\u{2065}',
        '\u{2800}',
        '\u{fe00}',
        '\u{fe0f}',
        '\u{fff9}',
        '\u{fffc}',
        '\u{1bca0}',
        '\u{1bca3}',
        '\u{1d173}',
        '\u{1d17a}',
        '\u{e0000}',
        '\u{e0002}',
        '\u{e001f}',
        '\u{e007f}',
        '\u{e0100}',
        '\u{e01ef}',
    ] {
        assert!(crate::is_format_char(c), "{c:?} must be refused");
    }
    assert!(!crate::is_format_char('a'));
}

#[test]
fn proof100_is_control_only_books_refuse_format_spoof_labels() {
    // These modules' valid_text/valid_label checked only
    // is_control, so invisible-format identities were recorded
    // and rendered as a second, spoofed name.
    use crate::bundle_depth::BundleDepthBook;
    use crate::bundles::Bundle;
    use crate::compat::DeviceProfile;
    use crate::detail_media::AppDetail;
    use crate::dev_responses::DevResponsesBook;
    use crate::developer_verification::DeveloperVerificationBook;
    use crate::download_history::DownloadHistoryBook;
    use crate::editorial::Collection;
    use crate::family_approvals::FamilyApprovalsBook;
    use crate::preorder::Offer;
    use crate::price_history::PriceHistory;
    use crate::ratings_histogram::RatingsHistogramBook;
    use crate::region_pricing::RegionPricingBook;
    use crate::search_facets::FacetEntry;
    use crate::subscriptions::SubscriptionsBook;
    use crate::update_notes_diff::UpdateNotesDiffBook;
    use crate::update_scheduling::UpdateSchedulingBook;

    assert!(Bundle::parse_spec(
        "creator-pack|Creator\u{e0100} Pack|USD|2499|com.example.photo-editor:1499,com.example.video-editor:1999"
    )
    .is_err());
    assert!(DeviceProfile::parse_spec(
        "Crabby\u{fe0f}OS|1.4|x86_64|8192|42000000000|1920|1080|yes"
    )
    .is_err());
    assert!(Collection::parse_spec(
        "staff-picks|Staff\u{180b} picks|Crabby editors|Small tools.|com.example.photo-editor|yes|published"
    )
    .is_err());
    assert!(Offer::parse_spec(
        "com.example.starforge|Star\u{fffc}forge|2027-03-15|5999|1000|USD|open"
    )
    .is_err());
    assert!(SubscriptionsBook::parse_spec(
        "com.example.starforge|Pro\u{1d173}|monthly|999|USD|trial|21000|yes|1"
    )
    .is_err());
    // Credential marker split by a zero-width char bypassed the
    // marker scan and was stored as a plan label.
    assert!(SubscriptionsBook::parse_spec(
        "com.example.starforge|pass\u{200b}word=x|monthly|999|USD|trial|21000|yes|1"
    )
    .is_err());
    assert!(FacetEntry::parse_spec(
        "com.crabbyfiles.files|productivity\u{e0000}|48|0|42|everyone|linux"
    )
    .is_err());
    assert!(AppDetail::decode(
        "crabby-store-app-detail v1\nmedia: com.example.a|screenshot|Shot\u{1bca0}|alt text|800|600\n"
    )
    .is_err());
    assert!(PriceHistory::decode(
        "crabby-store-price-history v1\nobs: com.example.a|USD|100|catalog\u{fe00}|1700200100\n"
    )
    .is_err());
    assert!(BundleDepthBook::parse_spec(
        "lib\u{e0002}rary",
        "",
        "creator-pack|Creator Pack|USD|2400|paint,notes|3|active|-|0"
    )
    .is_err());
    assert!(DevResponsesBook::parse_spec(
        "rev\u{2065}101|com.crabbyfiles.files|1|unanswered|none|-"
    )
    .is_err());
    assert!(DeveloperVerificationBook::parse_spec(
        "Crabby\u{180f} Labs",
        "21020",
        "identity|passport-label|verified|22000|trust-safety"
    )
    .is_err());
    assert!(DownloadHistoryBook::parse_spec(
        "loc\u{e01ef}al",
        "90",
        "crabby-notes|1.4.0|21000|48|completed|yes"
    )
    .is_err());
    assert!(FamilyApprovalsBook::parse_spec(
        "fam\u{fff9}ily",
        "21010",
        "req-1|kid|crabby-media|parent|pending|21008|21011|1299"
    )
    .is_err());
    assert!(RatingsHistogramBook::parse_spec(
        "loc\u{034f}al",
        "10",
        "crabby-notes|2|3|10|40|120|current"
    )
    .is_err());
    assert!(RegionPricingBook::parse_spec(
        "USD",
        "recorded\u{115f} fixture|2026-12-19",
        "com.example.starforge|US|USD|1999|no|yes|1000"
    )
    .is_err());
    assert!(UpdateNotesDiffBook::parse_spec(
        "com.example.field-notes",
        "1.4.0",
        "1.5.0",
        "",
        "feature|Faster\u{2028}sync"
    )
    .is_err());
    assert!(UpdateSchedulingBook::parse_spec(
        "sto\u{2800}re",
        "21010",
        "crabby-office|02:00-04:00|block|50|auto|21011"
    )
    .is_err());
}

#[test]
fn proof100_spec_numerics_are_canonical() {
    // Spec numerics accepted "+999", "0999" and padded " 999 "
    // as second spellings of one recorded value; encode() only
    // ever emits the canonical spelling.
    use crate::addons::Addon;
    use crate::bundles::Bundle;
    use crate::compat::DeviceProfile;
    use crate::preorder::Offer;
    use crate::sandbox_grants::SandboxGrantsBook;
    use crate::search_facets::FacetEntry;
    use crate::subscriptions::SubscriptionsBook;
    use crate::update_notes_diff::version_key;

    for bad in ["+999", "0999", " 999", "999 "] {
        assert!(
            SubscriptionsBook::parse_spec(&format!(
                "com.example.starforge|Pro|monthly|{bad}|USD|trial|21000|yes|1"
            ))
            .is_err(),
            "subscriptions price {bad:?} accepted"
        );
    }
    assert!(Bundle::parse_spec(
        "creator-pack|Creator Pack|USD|+2499|com.example.photo-editor:1499,com.example.video-editor:1999"
    )
    .is_err());
    assert!(Bundle::parse_spec(
        "creator-pack|Creator Pack|USD|2499|com.example.photo-editor:01499,com.example.video-editor:1999"
    )
    .is_err());
    assert!(
        DeviceProfile::parse_spec("CrabbyOS|1.4|x86_64|+8192|42000000000|1920|1080|yes").is_err()
    );
    assert!(
        Offer::parse_spec("com.example.starforge|Starforge|2027-03-15|05999|1000|USD|open")
            .is_err()
    );
    assert!(Addon::parse_spec(
        "starforge-dlc-1|com.example.starforge|Ember Deep|dlc|+1499|USD|1.2|listed"
    )
    .is_err());
    assert!(
        SandboxGrantsBook::parse_spec("com.example.field-notes|network|read|granted|01200")
            .is_err()
    );
    assert!(
        FacetEntry::parse_spec("com.crabbyfiles.files|productivity|048|0|42|everyone|linux")
            .is_err()
    );
    // Dotted version keys: "01" and padding are second spellings.
    assert!(version_key("01.2").is_err());
    assert!(version_key(" 1.2").is_err());
    assert!(version_key("1.02").is_err());
    assert!(version_key("1.2").is_ok());
    assert!(version_key("0.9").is_ok());
}
