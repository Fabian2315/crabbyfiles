//! Proof round 24 seeded hostile/false-ready regressions.
use crabby_agent_types::{is_sensitive_file_name, RateWindow};

#[test]
fn rate_window_does_not_reset_repeatedly_at_time_boundary() {
    // Saturating expiry arithmetic must not mint a fresh window
    // on every admit when the clock sits at i64::MAX.
    let mut window = RateWindow::new(60, 1, i64::MAX - 10);
    assert!(window.admit(i64::MAX).is_ok());
    assert!(
        window.admit(i64::MAX).is_err(),
        "second admit inside the same window must be refused"
    );
    // A genuinely elapsed window still resets.
    let mut window = RateWindow::new(60, 1, 100);
    assert!(window.admit(100).is_ok());
    assert!(window.admit(159).is_err());
    assert!(window.admit(160).is_ok());
    // Backwards clock never resets.
    assert!(window.admit(0).is_err());
}

#[test]
fn sensitive_backup_copies_stay_sensitive() {
    for name in [
        "server.pem.bak",
        "server.pem.bak.old",
        ".npmrc.bak",
        "auth.json.old",
        "wallet.dat.save",
        ".envrc~",
        "shadow.bak",
        "key.p12.orig",
        ".ssh.bak",
        "kubeconfig.backup",
    ] {
        assert!(is_sensitive_file_name(name), "{name}");
    }
    for name in ["notes.md.bak", "keyboard.key.txt", "monkey.txt.bak"] {
        assert!(!is_sensitive_file_name(name), "{name}");
    }
}
