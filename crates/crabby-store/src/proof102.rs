//! Proof round 102 seeded tests: hostile/false-ready depth.
//! Each test was reproduced failing on the base before fixes.
//! Slice: the proof100 owed remainder — bin is_control-only id
//! checks (seeded in main.rs) plus unaudited decode/spec parses
//! in the lib modules proof100 did not touch.

#[test]
fn proof102_wishlist_collection_refuses_invisible_fillers() {
    // valid_collection whitelists is_alphanumeric, but the
    // Hangul fillers U+115F/U+3164/U+FFA0 are alphanumeric
    // (Lo) yet render blank: "Later<invisible>" was a second,
    // spoofed collection identity in the persisted file.
    use crate::wishlist::{valid_collection, Wishlist};
    for bad in ["Later\u{115f}", "Later\u{3164}", "Later\u{ffa0}"] {
        assert!(!valid_collection(bad), "{bad:?} accepted");
        assert!(
            Wishlist::decode(&format!(
                "crabby-store-wishlist v1\nwish: com.example.app|{bad}\n"
            ))
            .is_err(),
            "{bad:?} decoded"
        );
    }
    assert!(valid_collection("Later"));
}

#[test]
fn proof102_state_channel_refuses_format_spoof() {
    // Channel::parse lowercases/trims and the state decode only
    // checked name() == text, so a persisted custom channel
    // "stab<ZWSP>le" (or with a tab) decoded and rendered as
    // the stable channel it is not.
    use crate::state::StoreState;
    for bad in ["stab\u{200b}le", "sta\tble", "stable\u{e0100}"] {
        assert!(
            StoreState::decode(&format!("crabby-store-state v1\nchannel: {bad}\n")).is_err(),
            "channel {bad:?} decoded"
        );
    }
    assert!(StoreState::decode("crabby-store-state v1\nchannel: stable\n").is_ok());
    assert!(StoreState::decode("crabby-store-state v1\nchannel: internal-2\n").is_ok());
}

#[test]
fn proof102_install_txn_decode_is_canonical() {
    // The journal doc claims canonical hash/size/version
    // spellings, but size/started used bare parse() ("+7",
    // "007", "-5") and versions went through Version::parse,
    // which trims and strips a leading 'v': spellings encode()
    // never emits were accepted as the same journal.
    use crate::txn::InstallTxn;
    let good = format!(
        "crabby-store-install-txn v1\napp: com.example.app\nfrom: 1.0.0\nto: 1.1.0\nsha256: {}\nsize: 7\nstarted: 100\n",
        "a".repeat(64)
    );
    assert!(InstallTxn::decode(&good).is_ok());
    for bad in [
        good.replace("size: 7", "size: +7"),
        good.replace("size: 7", "size: 007"),
        good.replace("started: 100", "started: +100"),
        good.replace("started: 100", "started: 0100"),
        good.replace("started: 100", "started: -5"),
        good.replace("to: 1.1.0", "to: v1.1.0"),
        good.replace("from: 1.0.0", "from:  1.0.0"),
    ] {
        assert!(InstallTxn::decode(&bad).is_err(), "{bad:?} decoded");
    }
}

#[test]
fn proof102_library_marker_matches_remote_strictness() {
    // library::parse_marker claimed the same format remote
    // writes, but accepted "+7"/"007" sizes, uppercase sha256
    // (lowercased silently) and "v1.0.0" versions, reporting a
    // hand-spelled marker SelfConsistent where the staged
    // parser refuses the same bytes.
    use crate::library::{audit_library, Integrity};
    use crate::state::StoreState;
    let bytes = b"1234567";
    let sha = crate::hex_encode(&foundation::crypto::sha256(bytes));
    for (tag, version, hash, size) in [
        ("plus-size", "1.0.0", sha.clone(), "+7".to_string()),
        ("zero-size", "1.0.0", sha.clone(), "007".to_string()),
        ("upper-sha", "1.0.0", sha.to_ascii_uppercase(), "7".into()),
        ("v-version", "v1.0.0", sha.clone(), "7".into()),
    ] {
        let home = std::env::temp_dir().join(format!(
            "crabby-store-proof102-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let dir = home.join("install/com.example.app/1.0.0");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("artifact.bin"), bytes).unwrap();
        std::fs::write(
            dir.join("installed.txt"),
            format!(
                "crabby-store-installed v1\napp: com.example.app\nversion: {version}\nsha256: {hash}\nsize: {size}\nsource: test\n"
            ),
        )
        .unwrap();
        let audit = audit_library(&home, &StoreState::default(), None);
        assert_eq!(audit.findings.len(), 1, "{tag}: {:?}", audit.findings);
        assert!(
            matches!(audit.findings[0].integrity, Integrity::BadMarker(_)),
            "{tag}: {:?}",
            audit.findings[0].integrity
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[test]
fn proof102_parental_spec_fields_are_not_padded() {
    // parse_age/parse_yes_no trimmed their field, so spec and
    // decode records with padded " 12"/" yes" — spellings
    // encode() never emits — were accepted as canonical.
    use crate::parental::FamilyProfile;
    assert!(FamilyProfile::parse_spec("Kids|12|no|yes|").is_ok());
    assert!(FamilyProfile::parse_spec("Kids| 12|no|yes|").is_err());
    assert!(FamilyProfile::parse_spec("Kids|12 |no|yes|").is_err());
    assert!(FamilyProfile::parse_spec("Kids|12| no|yes|").is_err());
    assert!(FamilyProfile::parse_spec("Kids|12|no|yes |").is_err());
}

#[test]
fn proof102_download_queue_action_bytes_are_canonical() {
    // The shared CLI/GUI/agent action spelling parsed bytes
    // with bare parse(): "enqueue:app:1.0.0:+100" and "0100"
    // were second spellings of one recorded byte count, while
    // the queue file decode already refuses them.
    use crate::download_queue::DownloadQueue;
    let mut queue = DownloadQueue::default();
    assert!(queue
        .apply("enqueue:com.example.app:1.0.0:+100", 100)
        .is_err());
    assert!(queue
        .apply("enqueue:com.example.app:1.0.0:0100", 100)
        .is_err());
    queue
        .apply("enqueue:com.example.app:1.0.0:100", 100)
        .unwrap();
    queue.apply("start:com.example.app", 100).unwrap();
    assert!(queue.apply("progress:com.example.app:+50", 100).is_err());
    assert!(queue.apply("progress:com.example.app:050", 100).is_err());
    assert!(queue.apply("progress:com.example.app:50", 100).is_ok());
}
