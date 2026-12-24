//! RFC 5321 / RFC 5322 `addr-spec` parsing and canonicalisation.
//!
//! Until now the crate refused two legal mailbox shapes by
//! name in `GAPS.md`: quoted-string local parts
//! (`"a b"@example.com`, `"a@b"@example.com`) and domain
//! literals (`maya@[127.0.0.1]`, `maya@[IPv6:2001:db8::1]`).
//! Refusing them dropped real senders/recipients from header
//! parsing, and the old whitespace-stripping in
//! `Address::full()` would have silently rewritten a stored
//! quoted local part into a *different* mailbox.
//!
//! This module is the one place that decides what a mailbox
//! is. It is deliberately narrower than the full RFC 5322
//! grammar, and every narrowing is a refusal, never a repair:
//!
//! - ASCII only. SMTPUTF8 (RFC 6531) envelope addresses keep
//!   their separate validator in `protocol`; a non-ASCII
//!   addr-spec here is refused, not transliterated.
//! - No CFWS/comments/folding inside the addr-spec itself
//!   (callers strip comments at the address level), no tab
//!   or control characters anywhere, and a space may appear
//!   only inside a quoted-string local part.
//! - Local part: dot-atom (atext, no leading/trailing/double
//!   dot) or a quoted-string with qtext/quoted-pair only.
//!   Empty quoted local parts (`""@example.com`) are refused:
//!   they carry no deliverable identity. The local part as
//!   written, quotes included, is at most 64 octets
//!   (RFC 5321 section 4.5.3.1); the whole addr-spec is at
//!   most 254 octets.
//! - Named domain: the crate's existing public-domain shape
//!   (dotted labels, final label at least two ASCII letters).
//!   Single-label and all-numeric-TLD domains stay refused
//!   here exactly as before, so account/discovery callers see
//!   no widening beyond the two shapes above.
//! - Domain literal: `[IPv4]`, `[IPv6:...]` (RFC 5321 form;
//!   a bare `[::1]` without the tag is refused), or a general
//!   address literal `[tag:content]` whose content is
//!   restricted to characters that cannot break address-list
//!   splitting or comment stripping (no parentheses, commas,
//!   semicolons, angle brackets, quotes, `@`, or spaces).
//!   IPv4 octets with leading zeros are refused (octal
//!   ambiguity in other parsers), as are out-of-range octets.
//!
//! Canonical form: a quoted local part that decodes to a
//! valid dot-atom is emitted bare (`"maya"@x` and `maya@x`
//! are the same mailbox); any other local part is emitted as
//! a minimally-escaped quoted-string. Named domains and
//! literal tags are case-folded, IPv6 literals are compressed
//! via the standard library, and the local part's case is
//! preserved (it is technically case-sensitive).
//! [`Mailbox::identity_key`] additionally folds local-part
//! case, matching how the rest of the app has always compared
//! participants.

use std::net::Ipv6Addr;

/// Longest addr-spec accepted, in octets (RFC 5321 path cap
/// minus the angle brackets).
pub const MAX_MAILBOX_BYTES: usize = 254;
/// Longest local part accepted as written, quotes included.
pub const MAX_LOCAL_BYTES: usize = 64;
/// Longest domain accepted as written, brackets included.
pub const MAX_DOMAIN_BYTES: usize = 253;

/// The domain half of a mailbox, in canonical form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailDomain {
    /// Dotted public domain, case-folded (`example.com`).
    Named(String),
    /// Domain literal *without* the brackets, canonical
    /// (`127.0.0.1`, `IPv6:2001:db8::1`, `tag:content`).
    Literal(String),
}

impl MailDomain {
    /// Canonical rendering, brackets included for literals.
    pub fn render(&self) -> String {
        match self {
            MailDomain::Named(d) => d.clone(),
            MailDomain::Literal(l) => format!("[{l}]"),
        }
    }

    pub fn is_literal(&self) -> bool {
        matches!(self, MailDomain::Literal(_))
    }
}

/// A parsed mailbox. `local` is the *decoded* local part
/// (quotes removed, quoted-pairs resolved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mailbox {
    local: String,
    local_was_quoted: bool,
    domain: MailDomain,
}

fn is_atext(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

/// A decoded local part that may be emitted without quotes.
fn is_dot_atom(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= MAX_LOCAL_BYTES
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.bytes().all(|b| is_atext(b) || b == b'.')
}

/// Minimally-escaped rendering of a decoded local part.
fn render_local(local: &str) -> String {
    if is_dot_atom(local) {
        return local.to_string();
    }
    let mut out = String::with_capacity(local.len() + 2);
    out.push('"');
    for c in local.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn parse_named_domain(domain: &str) -> Option<MailDomain> {
    if domain.len() < 4 || domain.len() > MAX_DOMAIN_BYTES || !domain.contains('.') {
        return None;
    }
    let tld = domain.rsplit('.').next().unwrap_or("");
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let ok = domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    ok.then(|| MailDomain::Named(domain.to_ascii_lowercase()))
}

fn parse_ipv4(inner: &str) -> Option<String> {
    let mut octets = [0u16; 4];
    let mut parts = inner.split('.');
    for slot in &mut octets {
        let part = parts.next()?;
        // No leading zeros: "010" is octal to some parsers and
        // decimal to others, so it names no agreed host.
        if part.is_empty()
            || part.len() > 3
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        *slot = part.parse().ok()?;
        if *slot > 255 {
            return None;
        }
    }
    if parts.next().is_some() {
        return None;
    }
    Some(format!(
        "{}.{}.{}.{}",
        octets[0], octets[1], octets[2], octets[3]
    ))
}

fn parse_domain_literal(domain: &str) -> Option<MailDomain> {
    let inner = domain.strip_prefix('[')?.strip_suffix(']')?;
    if inner.is_empty() || inner.len() + 2 > MAX_DOMAIN_BYTES {
        return None;
    }
    // IPv4 literal: digits and dots only. Anything of that
    // shape that is not a valid dotted quad is refused here
    // rather than reinterpreted as a general literal.
    if inner.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return parse_ipv4(inner).map(MailDomain::Literal);
    }
    let (tag, content) = inner.split_once(':')?;
    if tag.eq_ignore_ascii_case("ipv6") {
        // Zone identifiers ("fe80::1%eth0") are refused: the
        // standard parser rejects '%', and a scoped address
        // is not a mail destination another host agrees on.
        let addr: Ipv6Addr = content.parse().ok()?;
        return Some(MailDomain::Literal(format!("IPv6:{addr}")));
    }
    // General address literal (RFC 5321): standardized tag
    // plus content. Content is restricted to characters that
    // survive address-list splitting, comment stripping, and
    // header generation unchanged.
    let tag_ok = !tag.is_empty()
        && tag.len() <= 32
        && tag
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let content_ok = !content.is_empty()
        && content.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'/'
                        | b'='
                        | b'?'
                        | b'^'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b':'
                )
        });
    if tag_ok && content_ok {
        Some(MailDomain::Literal(format!(
            "{}:{content}",
            tag.to_ascii_lowercase()
        )))
    } else {
        None
    }
}

impl Mailbox {
    /// Parse one addr-spec exactly as written. No trimming or
    /// repair: padded input is not a mailbox.
    pub fn parse(raw: &str) -> Option<Mailbox> {
        if raw.is_empty() || raw.len() > MAX_MAILBOX_BYTES || !raw.is_ascii() {
            return None;
        }
        // Controls (tab included) and DEL are refused anywhere,
        // quoted or not; a space is handled by the local-part
        // parser, which admits it only inside quotes.
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let (local, local_was_quoted, domain) = if let Some(rest) = raw.strip_prefix('"') {
            // Quoted-string local part: qtext is printable
            // ASCII except '"' and '\'; a quoted-pair escapes
            // one printable-or-space character.
            let bytes = rest.as_bytes();
            let mut decoded = String::new();
            let mut i = 0;
            let closing = loop {
                let b = *bytes.get(i)?;
                match b {
                    b'"' => break i,
                    b'\\' => {
                        let next = *bytes.get(i + 1)?;
                        if !(0x20..=0x7e).contains(&next) {
                            return None;
                        }
                        decoded.push(next as char);
                        i += 2;
                    }
                    0x20..=0x7e => {
                        decoded.push(b as char);
                        i += 1;
                    }
                    _ => return None,
                }
            };
            // Written local part, quotes included.
            if closing + 2 > MAX_LOCAL_BYTES || decoded.is_empty() {
                return None;
            }
            let domain = rest[closing + 1..].strip_prefix('@')?;
            (decoded, true, domain)
        } else {
            let (local, domain) = raw.split_once('@')?;
            if !is_dot_atom(local) {
                return None;
            }
            (local.to_string(), false, domain)
        };
        if domain.is_empty() || domain.len() > MAX_DOMAIN_BYTES {
            return None;
        }
        let domain = if domain.starts_with('[') {
            parse_domain_literal(domain)?
        } else {
            // A space or bracket outside a literal, or a second
            // '@', fails the named-domain label rules.
            parse_named_domain(domain)?
        };
        Some(Mailbox {
            local,
            local_was_quoted,
            domain,
        })
    }

    /// Decoded local part (quotes removed).
    pub fn local(&self) -> &str {
        &self.local
    }

    pub fn local_was_quoted(&self) -> bool {
        self.local_was_quoted
    }

    pub fn domain(&self) -> &MailDomain {
        &self.domain
    }

    /// The named domain, or `None` for a domain literal.
    /// Discovery/DNS callers must use this so a literal is
    /// never looked up as if it were a public domain.
    pub fn named_domain(&self) -> Option<&str> {
        match &self.domain {
            MailDomain::Named(d) => Some(d),
            MailDomain::Literal(_) => None,
        }
    }

    pub fn is_domain_literal(&self) -> bool {
        self.domain.is_literal()
    }

    /// Canonical addr-spec: minimal quoting, folded domain,
    /// compressed IPv6. Reparsing it yields the same mailbox.
    pub fn canonical(&self) -> String {
        format!("{}@{}", render_local(&self.local), self.domain.render())
    }

    /// Comparison key for participant/contact identity: the
    /// canonical form with local-part case folded, matching
    /// the app's long-standing participant comparison.
    pub fn identity_key(&self) -> String {
        format!(
            "{}@{}",
            render_local(&self.local.to_ascii_lowercase()),
            self.domain.render()
        )
    }

    /// Same mailbox under [`Mailbox::identity_key`] rules, so
    /// `"Maya"@EXAMPLE.com` and `maya@example.com` agree,
    /// while `"a b"@example.com` and `ab@example.com` do not.
    pub fn same_mailbox(&self, other: &Mailbox) -> bool {
        self.identity_key() == other.identity_key()
    }
}

/// Parse one addr-spec; see [`Mailbox::parse`].
pub fn parse_mailbox(raw: &str) -> Option<Mailbox> {
    Mailbox::parse(raw)
}

/// Whether `raw` is one mailbox this crate accepts.
pub fn is_valid_mailbox(raw: &str) -> bool {
    Mailbox::parse(raw).is_some()
}

/// Canonical form of `raw`, or `None` if it is not a mailbox.
pub fn canonical_mailbox(raw: &str) -> Option<String> {
    Mailbox::parse(raw).map(|m| m.canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(raw: &str) -> String {
        canonical_mailbox(raw).unwrap_or_else(|| panic!("expected valid mailbox: {raw:?}"))
    }

    #[test]
    fn dot_atom_and_named_domain_unchanged() {
        assert_eq!(canon("maya+tag@Example.CO.uk"), "maya+tag@example.co.uk");
        assert_eq!(
            canon("first.last@sub.example.com"),
            "first.last@sub.example.com"
        );
        let m = parse_mailbox("Maya@EXAMPLE.com").unwrap();
        assert_eq!(m.local(), "Maya");
        assert!(!m.local_was_quoted());
        assert_eq!(m.named_domain(), Some("example.com"));
        assert!(!m.is_domain_literal());
    }

    #[test]
    fn quoted_local_parts_round_trip() {
        // Space, '@', dots, and specials inside quotes are data.
        assert_eq!(canon("\"a b\"@example.com"), "\"a b\"@example.com");
        assert_eq!(canon("\"a@b\"@example.com"), "\"a@b\"@example.com");
        assert_eq!(
            canon("\"..maya..\"@example.com"),
            "\"..maya..\"@example.com"
        );
        assert_eq!(
            canon("\"a,b;c:d<e>\"@example.com"),
            "\"a,b;c:d<e>\"@example.com"
        );
        assert_eq!(
            canon("\"a\\\"b\\\\c\"@example.com"),
            "\"a\\\"b\\\\c\"@example.com"
        );
        // A quoted dot-atom canonicalises to the bare form and
        // is the same mailbox.
        assert_eq!(canon("\"maya\"@example.com"), "maya@example.com");
        assert_eq!(canon("\"ma\\ya\"@example.com"), "maya@example.com");
        let quoted = parse_mailbox("\"Maya\"@EXAMPLE.com").unwrap();
        let bare = parse_mailbox("maya@example.com").unwrap();
        assert!(quoted.local_was_quoted());
        assert!(quoted.same_mailbox(&bare));
        // But a space is identity, never stripped away.
        let spaced = parse_mailbox("\"a b\"@example.com").unwrap();
        let joined = parse_mailbox("ab@example.com").unwrap();
        assert!(!spaced.same_mailbox(&joined));
        assert_eq!(spaced.local(), "a b");
    }

    #[test]
    fn domain_literals_round_trip() {
        assert_eq!(canon("maya@[127.0.0.1]"), "maya@[127.0.0.1]");
        assert_eq!(canon("maya@[0.0.0.0]"), "maya@[0.0.0.0]");
        assert_eq!(
            canon("maya@[IPv6:2001:0DB8:0000:0000:0000:ff00:0042:8329]"),
            "maya@[IPv6:2001:db8::ff00:42:8329]"
        );
        assert_eq!(canon("maya@[ipv6:::1]"), "maya@[IPv6:::1]");
        assert_eq!(
            canon("maya@[IPv6:0:0:0:0:0:ffff:192.0.2.1]"),
            "maya@[IPv6:::ffff:192.0.2.1]"
        );
        assert_eq!(
            canon("maya@[X-Tag:some.content]"),
            "maya@[x-tag:some.content]"
        );
        let m = parse_mailbox("maya@[127.0.0.1]").unwrap();
        assert!(m.is_domain_literal());
        assert_eq!(m.named_domain(), None);
        // Quoted local plus literal domain together.
        assert_eq!(canon("\"a b\"@[127.0.0.1]"), "\"a b\"@[127.0.0.1]");
    }

    #[test]
    fn hostile_and_malformed_mailboxes_refused() {
        for bad in [
            "",
            "maya",
            "maya@",
            "@example.com",
            "maya@@example.com",
            "maya@example.com@evil.example",
            ".maya@example.com",
            "maya.@example.com",
            "ma..ya@example.com",
            "ma ya@example.com",
            "maya@exam ple.com",
            " maya@example.com",
            "maya@example.com ",
            "\tmaya@example.com",
            "\"maya@example.com",       // unterminated quote
            "\"maya\"example.com",      // missing @
            "\"\"@example.com",         // empty quoted local
            "\"ma\tya\"@example.com",   // tab inside quotes
            "\"ma\nya\"@example.com",   // header injection
            "\"ma\\",                   // dangling quoted-pair
            "\"a\"b@example.com",       // junk after quoted local
            "maya@127.0.0.1",           // bare IPv4 is not a named domain
            "maya@[999.1.1.1]",         // octet out of range
            "maya@[010.0.0.1]",         // leading-zero octet
            "maya@[127.0.1]",           // short dotted quad
            "maya@[127.0.0.1.5]",       // long dotted quad
            "maya@[::1]",               // IPv6 without the tag
            "maya@[IPv6:]",             // empty IPv6
            "maya@[IPv6:fe80::1%eth0]", // zone identifier
            "maya@[IPv6:2001:db8::g]",  // bad hex group
            "maya@[localhost]",         // untagged literal
            "maya@[]",
            "maya@[127.0.0.1", // unterminated literal
            "maya@127.0.0.1]",
            "maya@[tag:]",      // empty general content
            "maya@[:content]",  // empty tag
            "maya@[tag:a b]",   // space in literal
            "maya@[tag:a,b]",   // list separator in literal
            "maya@[tag:a(b)]",  // comment syntax in literal
            "maya@example",     // single-label domain
            "maya@example.123", // numeric TLD
            "maya@bb.c",        // one-letter TLD
            "maya@-example.com",
            "maya@example-.com",
            "maya@exam_ple.com",
            "üser@example.com", // SMTPUTF8 is a separate path
            "maya@exämple.com",
            "<maya@example.com>", // angle form is Address::parse
            "Maya <maya@example.com>",
            "maya@example.com (Maya)", // comments stripped by caller
        ] {
            assert!(parse_mailbox(bad).is_none(), "must refuse {bad:?}");
            assert!(!is_valid_mailbox(bad), "must refuse {bad:?}");
        }
    }

    #[test]
    fn length_bounds_enforced_as_written() {
        let local64 = format!("{}@example.com", "a".repeat(64));
        assert!(is_valid_mailbox(&local64));
        let local65 = format!("{}@example.com", "a".repeat(65));
        assert!(!is_valid_mailbox(&local65));
        // Quoted: 62 content chars + 2 quotes = 64 as written.
        let quoted64 = format!("\"{}\"@example.com", "a ".repeat(31));
        assert_eq!(quoted64.split('@').next().unwrap().len(), 64);
        assert!(is_valid_mailbox(&quoted64));
        let quoted66 = format!("\"{}\"@example.com", "a ".repeat(32));
        assert!(!is_valid_mailbox(&quoted66));
        // Whole addr-spec cap.
        let long_domain = format!("maya@{}.example.com", "a".repeat(240));
        assert!(!is_valid_mailbox(&long_domain));
        // Label cap.
        let long_label = format!("maya@{}.com", "a".repeat(64));
        assert!(!is_valid_mailbox(&long_label));
    }

    #[test]
    fn canonical_form_reparses_to_same_mailbox() {
        for raw in [
            "maya@example.com",
            "\"a b\"@example.com",
            "\"a@b\"@[IPv6:2001:db8::1]",
            "maya@[127.0.0.1]",
            "\"maya\"@EXAMPLE.com",
            "maya@[X-Tag:some.content]",
        ] {
            let once = parse_mailbox(raw).unwrap();
            let twice = parse_mailbox(&once.canonical()).unwrap();
            assert_eq!(once.canonical(), twice.canonical(), "{raw}");
            assert!(once.same_mailbox(&twice), "{raw}");
        }
    }

    #[test]
    fn mutations_never_panic() {
        // Deterministic truncation/mutation sweep over shapes
        // exercising every parser branch.
        let seeds = [
            "\"a b\\\"c\"@[IPv6:2001:db8::1]",
            "maya+tag@sub.example.co.uk",
            "\"..\"@[127.0.0.1]",
            "maya@[tag:a:b.c]",
        ];
        for seed in seeds {
            for cut in 0..=seed.len() {
                if seed.is_char_boundary(cut) {
                    let _ = parse_mailbox(&seed[..cut]);
                }
            }
            for i in 0..seed.len() {
                for replacement in ['"', '\\', '@', '[', ']', ':', '.', ' ', '\t', '<', '>'] {
                    let mut mutated = seed.to_string();
                    mutated.replace_range(i..i + 1, &replacement.to_string());
                    if let Some(m) = parse_mailbox(&mutated) {
                        // Anything accepted must canonicalise to
                        // a mailbox that reparses identically.
                        let reparsed = parse_mailbox(&m.canonical())
                            .unwrap_or_else(|| panic!("canonical must reparse: {mutated:?}"));
                        assert_eq!(m.canonical(), reparsed.canonical());
                    }
                }
            }
        }
    }
}
