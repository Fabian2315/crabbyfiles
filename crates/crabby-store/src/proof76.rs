//! Proof round 76 seeded tests: hostile/false-ready depth.
//! Each test was reproduced failing on the base before fixes.

use crate::entitlement::{
    evaluate_entitlement, plan_update_access, AccessDecision, ChannelOffer, Entitlement,
    EntitlementPolicy, EntitlementState, UpdateAccessInput,
};
use crate::gift_redeem::{code_from_payload, GiftPlans};
use crate::subscriptions::SubscriptionsBook;
use crate::{Channel, Version};

#[test]
fn proof76_gift_decode_refuses_noncanonical_escapes() {
    let mut plans = GiftPlans::default();
    let code = code_from_payload("0123456789A").unwrap();
    plans.plan(&code, "USD 25", 1_700_000_000).unwrap();
    let encoded = plans.encode();
    assert!(GiftPlans::decode(&encoded).is_ok());
    // %41 = 'A': esc() never emits it; identity rewrite of the
    // denomination must refuse, not silently decode.
    let forged = encoded.replace("USD 25", "%55SD 25");
    assert!(GiftPlans::decode(&forged).is_err(), "{forged}");
    // Lowercase hex is likewise non-canonical.
    let mut plans2 = GiftPlans::default();
    plans2.plan(&code, "a|b", 1_700_000_001).unwrap();
    let encoded2 = plans2.encode();
    assert!(encoded2.contains("%7C"));
    assert!(GiftPlans::decode(&encoded2.replace("%7C", "%7c")).is_err());
}

#[test]
fn proof76_subscriptions_decode_refuses_identity_escape() {
    let book = SubscriptionsBook::parse_spec(
        "com.example.starforge|Pro|monthly|999|USD|trial|21000|yes|1",
    )
    .unwrap();
    let encoded = book.encode();
    assert!(SubscriptionsBook::decode(&encoded).is_ok());
    // 'P' as %50 inside the escaped entry spec.
    let forged = encoded.replace("Pro", "%50ro");
    assert_ne!(forged, encoded);
    assert!(SubscriptionsBook::decode(&forged).is_err(), "{forged}");
}

#[test]
fn proof76_gift_label_refuses_extended_invisible_set() {
    let code = code_from_payload("0123456789A").unwrap();
    for bad in [
        "USD\u{206a}25",  // deprecated format
        "USD\u{fff9}25",  // interlinear annotation
        "USD\u{e0061}25", // tag character
        "USD\u{2028}25",  // line separator
        "USD\u{3164}25",  // hangul filler (invisible)
        "USD\u{2800}25",  // braille blank
        "USD\u{034f}25",  // combining grapheme joiner
        "USD\u{115f}25",  // hangul choseong filler
    ] {
        let mut plans = GiftPlans::default();
        assert!(plans.plan(&code, bad, 1).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn proof76_trial_without_end_is_not_unbounded_access() {
    let mut ent = Entitlement::new("com.example.app", EntitlementState::Trial);
    ent.ends_unix = None;
    let decision = evaluate_entitlement(
        &ent,
        &Version::parse("1.1.0").unwrap(),
        &Channel::Stable,
        &EntitlementPolicy::default(),
        1_700_000_000,
    );
    assert!(!decision.allows_update(), "{decision:?}");
    assert_eq!(decision, AccessDecision::DeniedExpired);
}

#[test]
fn proof76_plan_refuses_spoofed_app_id() {
    for bad_id in [
        "com.example\u{200b}.app",
        " com.example.app",
        "com.example.app ",
    ] {
        let input = UpdateAccessInput {
            app_id: bad_id.into(),
            install_id: String::new(),
            installed: Some(Version::parse("1.0.0").unwrap()),
            device_channel: Channel::Stable,
            offers: vec![ChannelOffer::new(
                Channel::Stable,
                Version::parse("1.1.0").unwrap(),
            )],
            entitlement: Entitlement::new(bad_id, EntitlementState::Owned),
            policy: EntitlementPolicy::default(),
            now_unix: 1_700_000_000,
        };
        assert!(plan_update_access(&input).is_err(), "{bad_id:?} accepted");
    }
}
