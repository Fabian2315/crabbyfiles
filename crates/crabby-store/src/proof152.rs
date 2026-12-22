//! Proof round 152 seeded tests: hostile/false-ready depth.
//! Each test was reproduced failing on the base before fixes.
//! Slice: the proof151 owed remainder — channels / entitlement /
//! gift_redeem / remote / version_range trim audit. Channel and
//! entitlement parsers trim-repaired and case-folded their input,
//! so a signed manifest channel `STABLE` (or ` stable`) minted
//! the built-in stable channel a stable device accepts, distinct
//! custom channels `Internal`/`internal` collapsed into one, and
//! a padded/folded entitlement token minted `Owned`. The gift
//! validator trim-repaired padded codes and its decoder accepted
//! CRLF / missing-final-LF files the writer never emits. Remote
//! config trim-repaired padded mirrors, pubkey hex and
//! Retry-After values, and the validators sidecar let a first
//! invalid etag leave the slot open for a duplicate, repaired
//! padded etag values, and accepted CRLF. Version ranges treated
//! control characters (CR/LF/VT/FF) as comparator separators.

#[test]
fn proof152_channel_parse_is_exact() {
    use crate::channels::Channel;
    assert_eq!(Channel::parse("stable"), Channel::Stable);
    assert_eq!(Channel::parse("beta"), Channel::Beta);
    assert_eq!(Channel::parse("nightly"), Channel::Nightly);
    assert_eq!(
        Channel::parse("internal"),
        Channel::Custom("internal".into())
    );
    // Folded/padded/spoofed spellings are custom channels with
    // their exact spelling preserved, never the built-in.
    for bad in [
        "Stable",
        "STABLE",
        " stable",
        "stable ",
        "stable\n",
        "beta\u{200b}",
        "\u{a0}nightly",
    ] {
        assert_eq!(
            Channel::parse(bad),
            Channel::Custom(bad.to_string()),
            "{bad:?}"
        );
        assert!(
            !Channel::Stable.accepts(&Channel::parse(bad)),
            "stable device must not accept {bad:?}"
        );
    }
    // Distinct custom spellings stay distinct.
    assert_ne!(Channel::parse("Internal"), Channel::parse("internal"));
    assert!(!Channel::parse("Internal").accepts(&Channel::parse("internal")));
    assert!(Channel::parse("Internal").accepts(&Channel::parse("Internal")));
}

#[test]
fn proof152_entitlement_state_parse_is_exact() {
    use crate::entitlement::EntitlementState;
    for (text, want) in [
        ("none", EntitlementState::None),
        ("trial", EntitlementState::Trial),
        ("owned", EntitlementState::Owned),
        ("expired", EntitlementState::Expired),
        ("refunded", EntitlementState::Refunded),
    ] {
        assert_eq!(EntitlementState::parse(text), Some(want), "{text:?}");
        assert_eq!(want.label(), text);
    }
    for bad in [
        " Owned",
        "owned ",
        "OWNED",
        "Owned",
        "owned\n",
        "owned\u{200b}",
        "\u{a0}trial",
        "",
        " owned",
    ] {
        assert_eq!(EntitlementState::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn proof152_gift_code_and_decode_are_exact() {
    use crate::gift_redeem::{code_from_payload, validate_code, GiftPlans};
    let code = code_from_payload("AB12CD34EF5").unwrap();
    assert!(validate_code(&code).is_ok());
    // Deliberate typed-code leniency kept: ASCII case only.
    assert!(validate_code(&code.to_ascii_lowercase()).is_ok());
    for bad in [
        format!(" {code}"),
        format!("{code} "),
        format!("{code}\n"),
        format!("\t{code}"),
        format!("\u{a0}{code}"),
        format!("{code}\u{200b}"),
    ] {
        assert!(validate_code(&bad).is_err(), "{bad:?}");
    }
    // Decoder accepts only the writer grammar: LF lines, final
    // LF present.
    let mut plans = GiftPlans::default();
    plans.plan(&code, "10 USD", 7).unwrap();
    let encoded = plans.encode();
    assert_eq!(GiftPlans::decode(&encoded).unwrap(), plans);
    assert!(GiftPlans::decode(&encoded.replace('\n', "\r\n")).is_err());
    assert!(GiftPlans::decode(encoded.trim_end_matches('\n')).is_err());
    assert!(GiftPlans::decode("crabby-store-gift-plans v1").is_err());
    assert!(GiftPlans::decode("crabby-store-gift-plans v1\n").is_ok());
}

#[test]
fn proof152_remote_config_and_retry_after_are_exact() {
    use crate::remote::{parse_pubkey_hex, parse_retry_after, resolve_remote_config_with_mirrors};
    let key_hex = "ab".repeat(32);
    assert!(parse_pubkey_hex(&key_hex).is_ok());
    for bad in [
        format!(" {key_hex}"),
        format!("{key_hex} "),
        format!("{key_hex}\n"),
        format!("\u{a0}{key_hex}"),
    ] {
        assert!(parse_pubkey_hex(&bad).is_err(), "{bad:?}");
    }
    assert_eq!(parse_retry_after(Some("60")), Some(60));
    assert_eq!(parse_retry_after(Some("0")), Some(0));
    for bad in ["+60", " 60", "60 ", "60\n", "6 0", "", "60.0"] {
        assert_eq!(parse_retry_after(Some(bad)), None, "{bad:?}");
    }
    // Padded mirrors are refused, not trim-repaired into a
    // configured mirror; exact mirrors still resolve.
    let pinned_key = Some([7u8; 32]);
    for bad_mirror in [
        " https://mirror.invalid/manifest.txt",
        "https://mirror.invalid/manifest.txt ",
        "https://mirror.invalid/manifest.txt\n",
    ] {
        assert!(
            resolve_remote_config_with_mirrors(
                "https://store.invalid/manifest.txt",
                &[bad_mirror],
                pinned_key,
                None,
                None,
                None,
                false,
            )
            .is_err(),
            "{bad_mirror:?}"
        );
    }
    let cfg = resolve_remote_config_with_mirrors(
        "https://store.invalid/manifest.txt",
        &["https://mirror.invalid/manifest.txt"],
        pinned_key,
        None,
        None,
        None,
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(cfg.mirror_urls, ["https://mirror.invalid/manifest.txt"]);
}

#[test]
fn proof152_validators_sidecar_is_exact() {
    use crate::remote::load_cached_validators;
    let dir = std::env::temp_dir().join(format!("crabby-proof152-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let url = "https://store.invalid/manifest.txt";
    let sidecar = dir.join("manifest-validators.txt");
    let write = |text: &str| std::fs::write(&sidecar, text).unwrap();
    // Writer grammar loads.
    write(&format!(
        "crabby-store-validators v1\nurl {url}\netag \"abc\"\n"
    ));
    assert_eq!(
        load_cached_validators(&dir, url).etag.as_deref(),
        Some("\"abc\"")
    );
    // A first invalid etag does not leave the slot open for a
    // duplicate second etag.
    write(&format!(
        "crabby-store-validators v1\nurl {url}\netag \u{200b}bad\netag \"abc\"\n"
    ));
    assert!(load_cached_validators(&dir, url).is_empty());
    // Padded etag values are not trim-repaired.
    write(&format!(
        "crabby-store-validators v1\nurl {url}\netag  \"abc\" \n"
    ));
    assert!(load_cached_validators(&dir, url).is_empty());
    // CRLF / missing final LF are not the writer grammar.
    write(&format!(
        "crabby-store-validators v1\r\nurl {url}\r\netag \"abc\"\r\n"
    ));
    assert!(load_cached_validators(&dir, url).is_empty());
    write(&format!(
        "crabby-store-validators v1\nurl {url}\netag \"abc\""
    ));
    assert!(load_cached_validators(&dir, url).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proof152_version_range_control_separators_refused() {
    use crate::version_range::VersionRange;
    assert!(VersionRange::parse(">=1.0.0 <2.0.0").is_some());
    assert!(VersionRange::parse(">=1.0.0\t<2.0.0").is_some());
    assert!(VersionRange::parse(" ^1.2.3 ").is_some());
    // Outer padding (incl. newline) is trimmed — corpus pin.
    assert!(VersionRange::parse(" \t^1.0.0\n ").is_some());
    for bad in [
        ">=1.0.0\n<2.0.0",
        ">=1.0.0\r<2.0.0",
        ">=1.0.0\u{b}<2.0.0",
        ">=1.0.0\u{c}<2.0.0",
        ">=1.0.0\u{0}<2.0.0",
        ">=1.0.0\u{7f}<2.0.0",
    ] {
        assert!(VersionRange::parse(bad).is_none(), "{bad:?}");
    }
}
