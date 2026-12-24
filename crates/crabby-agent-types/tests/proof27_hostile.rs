//! Proof round 27 seeded hostile/false-ready regressions.
use crabby_agent_types::{redact_secrets, validate_actor_id};

#[test]
fn redaction_covers_own_bare_token_shapes() {
    // The suite's own bearer shapes must not survive redaction
    // when they appear bare in a plan/detail/error (no key=
    // prefix to trigger the assignment path): confirmation
    // tokens are ct_+64hex, undo ids undo_+32hex, session ids
    // sess_+32hex. Lowercase hex has no uppercase, so the
    // generic long-base64 rule never fires on them.
    for secret in [
        format!("ct_{}", "ab12".repeat(16)),
        format!("undo_{}", "cd34".repeat(8)),
        format!("sess_{}", "ef56".repeat(8)),
    ] {
        let out = redact_secrets(&format!("planned with {secret} pending"));
        assert!(!out.contains(&secret), "{secret} -> {out}");
    }
    // Ordinary words containing those substrings are not tokens.
    assert_eq!(
        redact_secrets("product_123456 shipped"),
        "product_123456 shipped"
    );
}

#[test]
fn actor_validation_rejects_braille_blank_impersonation() {
    // U+2800 BRAILLE PATTERN BLANK renders as a space in many
    // fonts: "agent\u{2800}" impersonates "agent" in prompts
    // and audit rows exactly like the NBSP/tag variants.
    assert!(validate_actor_id("agent\u{2800}").is_err());
    assert!(validate_actor_id("agent").is_ok());
}
