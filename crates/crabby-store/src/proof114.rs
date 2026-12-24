//! Proof round 114 seeded tests: hostile/false-ready depth.
//! Each test was reproduced failing on the base before fixes.
//! Slice: the proof107 owed remainder — single-id agent plan
//! verbs had no explicit format-spoof check, and the store's
//! central `is_format_char` still missed the proof106-113
//! canonical additions (Egyptian format controls, unassigned
//! specials, plane noncharacters), so every store validator /
//! sanitizer routing through it accepted those spoofs.

const EXTRA: [char; 10] = [
    '\u{13430}',
    '\u{1343f}',
    '\u{fdd0}',
    '\u{fdef}',
    '\u{fff0}',
    '\u{fff8}',
    '\u{fffe}',
    '\u{ffff}',
    '\u{1fffe}',
    '\u{10ffff}',
];

#[test]
fn proof114_canonical_parity_extra_format_set_central() {
    for c in EXTRA {
        assert!(
            crate::is_format_char(c),
            "store central is_format_char missed U+{:04X}",
            c as u32
        );
    }
    // Ordinary text, incl. ZWJ emoji sequences' joiner handled
    // by the pre-existing set, is unaffected for plain ids.
    assert!(!crate::is_format_char('a'));
    assert!(!crate::is_format_char('.'));
}

#[test]
fn proof114_book_specs_refuse_extra_format_spoof() {
    // Book validators route through central is_format_char:
    // an add-on title / preorder title carrying an Egyptian
    // format control or plane noncharacter rendered as the
    // clean title it spoofs and persisted verbatim.
    use crate::addons::Addon;
    use crate::preorder::PreorderBook;
    for c in EXTRA {
        assert!(
            Addon::parse_spec(&format!(
                "dlc-1|com.example.app|Theme{c}Pack|theme|100|USD|1.0|listed"
            ))
            .is_err(),
            "addon title with U+{:04X} accepted",
            c as u32
        );
        assert!(
            PreorderBook::decode(&format!(
                "crabby-store-preorder v1\noffer: com.example.app|App{c}|2027-03-15|5999|1000|USD|open\n"
            ))
            .is_err(),
            "preorder title with U+{:04X} decoded",
            c as u32
        );
    }
    assert!(Addon::parse_spec("dlc-1|com.example.app|Theme Pack|theme|100|USD|1.0|listed").is_ok());
}

#[test]
fn proof114_single_id_agent_verbs_refuse_format_spoof() {
    // The single-id plan verbs echoed caller ids into plans
    // and audit with no typed_id_ok check (proof107 fixed the
    // id-list verbs): a spoofed id planned/rendered as the
    // real app. Rollout and entitlement returned Ok plans for
    // spoofed ids on the base; channel resolution resolved
    // against installed state under the spoofed spelling.
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::channels::Channel;
    use crate::entitlement::{
        ChannelOffer, Entitlement, EntitlementPolicy, EntitlementState, UpdateAccessInput,
    };
    use crate::rollout_plan::{RolloutSchedule, WaveOutcomes};
    let mut api = AgentApi::new(None, "stable", AgentPermissions::default());
    let offers = vec![ChannelOffer::new(
        Channel::Stable,
        crate::Version::parse("1.1.0").unwrap(),
    )];
    for bad in [
        "com.example\u{200b}.app",
        "com.example\u{13430}.app",
        "com.example.app\u{fffe}",
        "com.example\u{202e}.app",
    ] {
        assert!(
            api.channel_resolution_plan(bad, &offers, 100).is_err(),
            "channel_resolution_plan accepted {bad:?}"
        );
        assert!(
            api.rollout_wave_plan(
                bad,
                &RolloutSchedule::default(),
                0,
                1_700_000_000,
                &WaveOutcomes::default(),
                1_700_100_000,
            )
            .is_err(),
            "rollout_wave_plan accepted {bad:?}"
        );
        let input = UpdateAccessInput {
            app_id: bad.into(),
            install_id: String::new(),
            installed: Some(crate::Version::parse("1.0.0").unwrap()),
            device_channel: Channel::Stable,
            offers: offers.clone(),
            entitlement: Entitlement::new(bad, EntitlementState::Owned),
            policy: EntitlementPolicy::default(),
            now_unix: 1_800_000_000,
        };
        assert!(
            api.entitlement_update_plan(&input, 101).is_err(),
            "entitlement_update_plan accepted {bad:?}"
        );
        // Spoofed install_id (rollout bucket identity) too.
        let mut input2 = input.clone();
        input2.app_id = "com.example.app".into();
        input2.install_id = bad.into();
        input2.entitlement = Entitlement::new("com.example.app", EntitlementState::Owned);
        assert!(
            api.entitlement_update_plan(&input2, 101).is_err(),
            "entitlement_update_plan accepted spoofed install_id {bad:?}"
        );
    }
    // uninstall_plan is the id-list verb proof107 missed.
    assert!(api
        .uninstall_plan(
            &["com.example\u{13430}.app".to_string()],
            &[],
            &[],
            &crate::deps::UninstallPolicy::default(),
            100,
        )
        .is_err());
    // Clean ids still plan.
    assert!(api
        .rollout_wave_plan(
            "com.example.app",
            &RolloutSchedule::default(),
            0,
            1_700_000_000,
            &WaveOutcomes::default(),
            1_700_100_000,
        )
        .is_ok());
}
