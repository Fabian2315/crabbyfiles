//! IMAP4rev2 session profile (RFC 9051), atomic REPLACE
//! (RFC 8508) and message limits (RFC 9738) — chief lane 3,
//! 2026-12-23.
//!
//! Pure model: capability interpretation, limit parsing and
//! batch planning, REPLACE request validation and result
//! parsing. Wire methods live on `ImapClient` in
//! `crate::protocol`; draft upload in `crate::wiring` uses
//! `UID REPLACE` when advertised so an edited draft replaces
//! its server copy atomically instead of APPEND + STORE
//! `\Deleted` + UID EXPUNGE with a window where both copies
//! (or, on a crash, a duplicate) exist.
//!
//! Honest limits: no real-server proof yet (Cyrus/Dovecot/
//! Stalwart/Gmail rev2 + REPLACE advertisement variants are
//! owed, see `docs/TESTING_BACKLOG.md`); enabling rev2 is
//! best-effort post-auth like UTF8=ACCEPT — a server that
//! advertises IMAP4rev2 but refuses `ENABLE IMAP4rev2` keeps
//! the rev1 session and that is reported, not hidden.

use crate::protocol::{MailError, MailResult};

fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}

/// Extensions RFC 9051 folds into IMAP4rev2: a server
/// advertising `IMAP4rev2` implements these whether or not it
/// also advertises each token separately (many rev2 servers
/// omit the folded tokens). Capability checks must therefore
/// treat them as offered. `CHILDREN` (RFC 3348) and
/// `CREATE-SPECIAL-USE` (RFC 6154) are *not* folded in and
/// still need their own advertisement.
pub const REV2_IMPLIED_CAPS: &[&str] = &[
    "ENABLE",
    "NAMESPACE",
    "UNSELECT",
    "UIDPLUS",
    "ESEARCH",
    "SEARCHRES",
    "IDLE",
    "SASL-IR",
    "LIST-EXTENDED",
    "LIST-STATUS",
    "MOVE",
    "BINARY",
    "SPECIAL-USE",
    "STATUS=SIZE",
    "LITERAL-",
];

/// True when `cap` is offered by `capabilities`, counting the
/// RFC 9051 folded-in extensions when `IMAP4rev2` is present.
/// Tokens are stored uppercased; comparison is
/// case-insensitive anyway.
pub fn capability_offered(capabilities: &[String], cap: &str) -> bool {
    let want = cap.to_ascii_uppercase();
    if capabilities.iter().any(|c| c.eq_ignore_ascii_case(&want)) {
        return true;
    }
    want != "IMAP4REV2"
        && REV2_IMPLIED_CAPS.contains(&want.as_str())
        && capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case("IMAP4REV2"))
}

/// RFC 9738 limits. `MESSAGELIMIT=n` bounds messages per
/// SEARCH/FETCH/STORE/COPY/MOVE (and UID variants), APPEND
/// and UID EXPUNGE; `SAVELIMIT=n` bounds only COPY/APPEND
/// (and UID variants). A malformed or zero value is treated
/// as not advertised — never guessed into a number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MessageLimits {
    pub message_limit: Option<u64>,
    pub save_limit: Option<u64>,
}

pub fn parse_message_limits(capabilities: &[String]) -> MessageLimits {
    let mut out = MessageLimits::default();
    for cap in capabilities {
        let upper = cap.to_ascii_uppercase();
        for (prefix, slot) in [
            ("MESSAGELIMIT=", &mut out.message_limit),
            ("SAVELIMIT=", &mut out.save_limit),
        ] {
            if let Some(v) = upper.strip_prefix(prefix) {
                if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(n) = v.parse::<u64>() {
                        if n > 0 {
                            *slot = Some(n);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Which RFC 9738 limit governs a command family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    /// SEARCH/FETCH/STORE/MOVE/UID EXPUNGE: MESSAGELIMIT only.
    Process,
    /// COPY/APPEND (and UID variants): the tighter of
    /// MESSAGELIMIT and SAVELIMIT when both are advertised.
    Save,
}

impl MessageLimits {
    pub fn limit_for(&self, kind: LimitKind) -> Option<u64> {
        match kind {
            LimitKind::Process => self.message_limit,
            LimitKind::Save => match (self.message_limit, self.save_limit) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        }
    }

    /// Pre-flight one command's message count. Over the
    /// advertised limit is refused locally by name instead of
    /// earning a tagged NO mid-sync.
    pub fn check(&self, kind: LimitKind, count: usize) -> MailResult<()> {
        if let Some(limit) = self.limit_for(kind) {
            if count as u64 > limit {
                return invalid(format!(
                    "command touches {count} messages, over the server {} limit of {limit}; split it into batches",
                    match kind {
                        LimitKind::Process => "MESSAGELIMIT",
                        LimitKind::Save => "MESSAGELIMIT/SAVELIMIT",
                    }
                ));
            }
        }
        Ok(())
    }

    /// Batch sizes for `total` messages: the caller's own
    /// chunk size, shrunk to the advertised limit when that
    /// is smaller. Never zero, never larger than `chunk`.
    pub fn plan_batches(&self, kind: LimitKind, total: usize, chunk: usize) -> Vec<usize> {
        let chunk = chunk.max(1);
        let size = match self.limit_for(kind) {
            Some(limit) => chunk.min(limit.max(1) as usize),
            None => chunk,
        };
        let mut out = Vec::new();
        let mut left = total;
        while left > 0 {
            let take = size.min(left);
            out.push(take);
            left -= take;
        }
        out
    }
}

/// RFC 9738 section 3.2 search criteria for paging past a
/// MESSAGELIMIT-truncated SEARCH: `UIDAFTER n` / `UIDBEFORE
/// n` (strictly greater / smaller UID). Zero is refused —
/// UIDs are nz-numbers and `UIDAFTER 0` would silently mean
/// "everything" to some servers.
pub fn uid_after_criterion(uid: u64) -> MailResult<String> {
    if uid == 0 || uid > u64::from(u32::MAX) {
        return invalid("UIDAFTER needs a non-zero 32-bit UID");
    }
    Ok(format!("UIDAFTER {uid}"))
}

pub fn uid_before_criterion(uid: u64) -> MailResult<String> {
    if uid == 0 || uid > u64::from(u32::MAX) {
        return invalid("UIDBEFORE needs a non-zero 32-bit UID");
    }
    Ok(format!("UIDBEFORE {uid}"))
}

/// Interpreted session profile for status/diagnostics/agent
/// reporting. Every field is derived from the advertised
/// capability list plus the ENABLE-confirmed set; nothing is
/// assumed about a server that has not advertised it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImapSessionProfile {
    pub rev1_advertised: bool,
    pub rev2_advertised: bool,
    pub rev2_enabled: bool,
    pub utf8_accept_advertised: bool,
    /// UTF-8 mailbox names / literal8 APPEND are legal:
    /// UTF8=ACCEPT enabled, or rev2 enabled (RFC 9051 makes
    /// UTF-8 the session default).
    pub utf8_session: bool,
    pub replace_advertised: bool,
    pub limits: MessageLimits,
    /// Folded-in extensions the server did not also advertise
    /// by name (informational: they are still usable).
    pub implied_only: Vec<String>,
}

pub fn session_profile(capabilities: &[String], enabled: &[String]) -> ImapSessionProfile {
    let has = |cap: &str| capabilities.iter().any(|c| c.eq_ignore_ascii_case(cap));
    let rev2_advertised = has("IMAP4REV2");
    let rev2_enabled = enabled.iter().any(|c| c.eq_ignore_ascii_case("IMAP4REV2"));
    let utf8_enabled = enabled
        .iter()
        .any(|c| c.eq_ignore_ascii_case("UTF8=ACCEPT"));
    ImapSessionProfile {
        rev1_advertised: has("IMAP4REV1"),
        rev2_advertised,
        rev2_enabled,
        utf8_accept_advertised: has("UTF8=ACCEPT"),
        utf8_session: utf8_enabled || rev2_enabled,
        replace_advertised: has("REPLACE"),
        limits: parse_message_limits(capabilities),
        implied_only: if rev2_advertised {
            REV2_IMPLIED_CAPS
                .iter()
                .filter(|cap| !has(cap))
                .map(|cap| cap.to_string())
                .collect()
        } else {
            Vec::new()
        },
    }
}

impl ImapSessionProfile {
    /// One-line honest summary for the status line /
    /// diagnostics dialog. Says "advertised, not enabled"
    /// rather than claiming rev2 when ENABLE was refused or
    /// has not run yet.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.rev2_enabled {
            parts.push("IMAP4rev2 session".into());
        } else if self.rev2_advertised {
            parts.push("IMAP4rev2 advertised (rev1 session)".into());
        } else if self.rev1_advertised {
            parts.push("IMAP4rev1 session".into());
        } else {
            parts.push("IMAP session (capabilities unknown)".into());
        }
        if self.utf8_session {
            parts.push("UTF-8 mailbox names".into());
        }
        if self.replace_advertised {
            parts.push("atomic draft replace".into());
        }
        if let Some(n) = self.limits.message_limit {
            parts.push(format!("MESSAGELIMIT {n}"));
        }
        if let Some(n) = self.limits.save_limit {
            parts.push(format!("SAVELIMIT {n}"));
        }
        parts.join(", ")
    }

    /// Detail lines for diagnostics/agent reporting.
    pub fn detail_lines(&self) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if !self.implied_only.is_empty() {
            lines.push(format!(
                "rev2 folded-in extensions not advertised by name (still usable): {}",
                self.implied_only.join(" ")
            ));
        }
        if self.rev2_advertised && !self.rev2_enabled {
            lines.push(
                "ENABLE IMAP4rev2 not confirmed on this connection; rev1 semantics (RECENT/UNSEEN) still apply"
                    .into(),
            );
        }
        lines
    }
}

/// Outcome of a REPLACE / UID REPLACE (RFC 8508). APPENDUID
/// may arrive in an untagged OK before the EXPUNGE (the form
/// RFC 8508 section 4.3 advises) or in the tagged OK; both
/// are captured. `expunged_seq` is the sequence number the
/// server reported expunged, when it reported one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplaceResult {
    pub uid_validity: Option<u64>,
    pub uid: Option<u64>,
    pub expunged_seq: Option<u32>,
}

/// Validate a REPLACE target before anything is sent: the
/// replaced message is named by UID (UID REPLACE) or
/// sequence number (REPLACE), both nz-numbers, and the
/// replacement must be non-empty within the size cap.
pub fn validate_replace(id: u64, raw_len: usize, max_len: usize) -> MailResult<()> {
    if id == 0 || id > u64::from(u32::MAX) {
        return invalid("REPLACE needs a non-zero 32-bit message id");
    }
    if raw_len == 0 {
        return invalid("cannot REPLACE with an empty message");
    }
    if raw_len > max_len {
        return invalid("replacement message exceeds the APPEND size cap");
    }
    Ok(())
}

/// Parse REPLACE untagged lines + tagged OK into a result.
/// A malformed APPENDUID is ignored (reported as unknown),
/// never guessed; a second, different APPENDUID is a
/// protocol error — the server replaced one message and
/// must name exactly one new UID.
pub fn parse_replace_result(untagged: &[String], tagged_ok: &str) -> MailResult<ReplaceResult> {
    let mut out = ReplaceResult::default();
    let mut note_appenduid = |validity: u64, uid: u64| -> MailResult<()> {
        if let (Some(v), Some(u)) = (out.uid_validity, out.uid) {
            if v != validity || u != uid {
                return Err(MailError::Protocol(format!(
                    "REPLACE reported two different APPENDUIDs ({v} {u} and {validity} {uid})"
                )));
            }
        }
        out.uid_validity = Some(validity);
        out.uid = Some(uid);
        Ok(())
    };
    for line in untagged.iter().map(String::as_str).chain([tagged_ok]) {
        let upper = line.to_ascii_uppercase();
        if let Some(i) = upper.find("[APPENDUID ") {
            let rest = &line[i + 11..];
            if let Some(end) = rest.find(']') {
                let fields: Vec<&str> = rest[..end].split_whitespace().collect();
                if fields.len() == 2 {
                    if let (Ok(v), Ok(u)) = (fields[0].parse::<u64>(), fields[1].parse::<u64>()) {
                        if v > 0 && u > 0 && v <= u64::from(u32::MAX) && u <= u64::from(u32::MAX) {
                            note_appenduid(v, u)?;
                        }
                    }
                }
            }
        }
        // "* <seq> EXPUNGE"
        let mut words = upper.split_whitespace();
        if words.next() == Some("*") {
            if let (Some(seq), Some("EXPUNGE")) = (words.next(), words.next()) {
                if let Ok(n) = seq.parse::<u32>() {
                    if n > 0 {
                        out.expunged_seq = Some(n);
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rev2_implies_folded_extensions_only() {
        let c = caps(&["IMAP4REV1", "IMAP4REV2", "AUTH=PLAIN"]);
        for cap in REV2_IMPLIED_CAPS {
            assert!(capability_offered(&c, cap), "{cap} implied by rev2");
        }
        assert!(!capability_offered(&c, "CHILDREN"));
        assert!(!capability_offered(&c, "CREATE-SPECIAL-USE"));
        assert!(!capability_offered(&c, "REPLACE"));
        assert!(capability_offered(&c, "IMAP4REV2"));
        let c1 = caps(&["IMAP4REV1", "IDLE"]);
        assert!(capability_offered(&c1, "IDLE"));
        assert!(!capability_offered(&c1, "MOVE"));
        assert!(!capability_offered(&c1, "IMAP4REV2"));
    }

    #[test]
    fn limits_parse_and_batch() {
        let limits =
            parse_message_limits(&caps(&["IMAP4REV2", "MESSAGELIMIT=1000", "SAVELIMIT=250"]));
        assert_eq!(limits.message_limit, Some(1000));
        assert_eq!(limits.save_limit, Some(250));
        assert_eq!(limits.limit_for(LimitKind::Process), Some(1000));
        assert_eq!(limits.limit_for(LimitKind::Save), Some(250));
        assert!(limits.check(LimitKind::Save, 251).is_err());
        assert!(limits.check(LimitKind::Process, 251).is_ok());
        assert_eq!(
            limits.plan_batches(LimitKind::Save, 600, 200),
            vec![200, 200, 200]
        );
        assert_eq!(
            limits.plan_batches(LimitKind::Save, 600, 500),
            vec![250, 250, 100]
        );
        let bad = parse_message_limits(&caps(&["MESSAGELIMIT=0", "SAVELIMIT=abc"]));
        assert_eq!(bad, MessageLimits::default());
        assert_eq!(bad.plan_batches(LimitKind::Process, 5, 2), vec![2, 2, 1]);
        assert_eq!(
            bad.plan_batches(LimitKind::Process, 0, 2),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn profile_summary_is_honest_about_enable() {
        let c = caps(&["IMAP4REV1", "IMAP4REV2", "REPLACE", "MESSAGELIMIT=1000"]);
        let p = session_profile(&c, &[]);
        assert!(p.rev2_advertised && !p.rev2_enabled && !p.utf8_session);
        assert!(p.summary().contains("advertised (rev1 session)"));
        assert!(p.summary().contains("atomic draft replace"));
        assert!(!p.implied_only.is_empty());
        let p2 = session_profile(&c, &caps(&["IMAP4REV2"]));
        assert!(p2.rev2_enabled && p2.utf8_session);
        assert!(p2.summary().starts_with("IMAP4rev2 session"));
        let p3 = session_profile(&caps(&["IMAP4REV1"]), &[]);
        assert_eq!(p3.summary(), "IMAP4rev1 session");
        assert!(p3.implied_only.is_empty());
    }

    #[test]
    fn replace_result_untagged_and_tagged_forms() {
        let r = parse_replace_result(
            &[
                "* OK [APPENDUID 1 2000] Replacement Message ready".into(),
                "* 5 EXISTS".into(),
                "* 4 EXPUNGE".into(),
            ],
            "a003 OK Replace completed",
        )
        .unwrap();
        assert_eq!(r.uid_validity, Some(1));
        assert_eq!(r.uid, Some(2000));
        assert_eq!(r.expunged_seq, Some(4));
        let r = parse_replace_result(&[], "a003 OK [APPENDUID 55 42] done").unwrap();
        assert_eq!(r.uid, Some(42));
        let r = parse_replace_result(&["* 4 EXPUNGE".into()], "a003 OK done").unwrap();
        assert_eq!(r.uid, None);
        assert_eq!(r.expunged_seq, Some(4));
        assert!(parse_replace_result(
            &["* OK [APPENDUID 1 2000] ready".into()],
            "a003 OK [APPENDUID 1 2001] done",
        )
        .is_err());
        assert!(validate_replace(0, 10, 100).is_err());
        assert!(validate_replace(7, 0, 100).is_err());
        assert!(validate_replace(7, 101, 100).is_err());
        assert!(validate_replace(7, 10, 100).is_ok());
    }

    #[test]
    fn uid_after_before_criteria() {
        assert_eq!(uid_after_criterion(25000).unwrap(), "UIDAFTER 25000");
        assert_eq!(uid_before_criterion(9).unwrap(), "UIDBEFORE 9");
        assert!(uid_after_criterion(0).is_err());
        assert!(uid_before_criterion(u64::from(u32::MAX) + 1).is_err());
    }
}
