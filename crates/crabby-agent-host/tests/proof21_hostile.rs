#[test]
fn sanitize_covers_variation_selectors_and_tags() {
    for c in ['\u{fe0f}', '\u{e0041}', '\u{180b}', '\u{1d173}'] {
        let out = crabby_agent_host::sanitize_display(&format!("a{c}b"));
        assert!(!out.contains(c), "{c:?} -> {out:?}");
    }
}
