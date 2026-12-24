//! IMAP MULTISEARCH (RFC 7377): one `ESEARCH IN (...)`
//! command searching many mailboxes at once, instead of a
//! SELECT + SEARCH round trip per folder (which also
//! disrupts the currently selected mailbox).
//!
//! Source options reuse the RFC 5465 `filter-mailboxes`
//! specifiers (`selected`, `personal`, `subscribed`,
//! `mailboxes`, `subtree`) with RFC 7377's differences:
//! `selected-delayed` is not valid here and is refused by
//! name, and `subtree-one` (the named mailbox plus its
//! immediate children) is added. Each mailbox with matches
//! answers with its own `* ESEARCH` line carrying the
//! `TAG` / `MAILBOX` / `UIDVALIDITY` correlators exactly
//! once and UID results (message numbers are meaningless
//! for unselected mailboxes); a mailbox with no matches
//! answers nothing at all, even under MIN/MAX/COUNT, so an
//! empty overall result is the tagged OK with zero
//! untagged lines. The wire command lives on `ImapClient`
//! in [`crate::protocol`] (`multisearch`), gated on the
//! `MULTISEARCH` capability by name.
//!
//! Honest limits: protocol layer only — sync and the GUI
//! still search the selected folder with plain
//! `UID SEARCH` (no cross-folder search surface yet); no
//! real-server proof yet. Scope options (the parenthesised
//! tail RFC 7377 reserves for future extensions, none
//! defined) are refused by name rather than invented.
//! Parsers are bounded and total: hostile replies are
//! refused by name, never panicked on and never silently
//! clamped or merged.

use crate::imap_esearch::{parse_esearch_line, EsearchResult, MAX_IMAP_NUMBER};
use crate::protocol::{MailError, MailResult};

/// Bounds: one command cannot name an unbounded mailbox
/// set, and one reply flood cannot grow memory without
/// limit (the 64 KiB line cap in `protocol` is the outer
/// bound per line; these bound the aggregates).
pub const MAX_MULTISEARCH_SOURCES: usize = 16;
pub const MAX_MULTISEARCH_MAILBOXES: usize = 256;
pub const MAX_MULTISEARCH_MAILBOX_BYTES: usize = 1_024;
pub const MAX_MULTISEARCH_RESULTS: usize = 4_096;

fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}
fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}

/// One source specifier inside `IN (...)` (RFC 7377
/// section 2.2, specifiers from RFC 5465 section 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MultiSearchSource {
    /// The currently selected mailbox (the default when
    /// no source options are given at all).
    Selected,
    /// All mailboxes in the personal namespace.
    Personal,
    /// All subscribed mailboxes.
    Subscribed,
    /// Exactly the named mailboxes (no wildcard expansion).
    Mailboxes(Vec<String>),
    /// The named mailboxes and every selectable mailbox
    /// subordinate to them, indefinitely deep.
    Subtree(Vec<String>),
    /// The named mailboxes and their selectable immediate
    /// children, one hierarchy level down (RFC 7377 only;
    /// NOTIFY does not have this specifier).
    SubtreeOne(Vec<String>),
}

impl MultiSearchSource {
    pub fn keyword(&self) -> &'static str {
        match self {
            MultiSearchSource::Selected => "selected",
            MultiSearchSource::Personal => "personal",
            MultiSearchSource::Subscribed => "subscribed",
            MultiSearchSource::Mailboxes(_) => "mailboxes",
            MultiSearchSource::Subtree(_) => "subtree",
            MultiSearchSource::SubtreeOne(_) => "subtree-one",
        }
    }
    fn mailboxes(&self) -> &[String] {
        match self {
            MultiSearchSource::Mailboxes(m)
            | MultiSearchSource::Subtree(m)
            | MultiSearchSource::SubtreeOne(m) => m,
            _ => &[],
        }
    }
    /// Whether this source names concrete mailboxes (as
    /// opposed to a server-defined set like `personal`).
    pub fn is_named(&self) -> bool {
        matches!(
            self,
            MultiSearchSource::Mailboxes(_)
                | MultiSearchSource::Subtree(_)
                | MultiSearchSource::SubtreeOne(_)
        )
    }
}

/// A validated set of source specifiers for one
/// `ESEARCH IN (...)` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSearchRequest {
    pub sources: Vec<MultiSearchSource>,
}

impl MultiSearchRequest {
    pub fn new(sources: Vec<MultiSearchSource>) -> MailResult<Self> {
        let request = Self { sources };
        request.validate()?;
        Ok(request)
    }
    /// The common case: exactly these folders.
    pub fn mailboxes<I, S>(names: I) -> MailResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::new(vec![MultiSearchSource::Mailboxes(
            names.into_iter().map(Into::into).collect(),
        )])
    }
    /// Every mailbox in the personal namespace.
    pub fn personal() -> Self {
        Self {
            sources: vec![MultiSearchSource::Personal],
        }
    }
    pub fn includes_selected(&self) -> bool {
        self.sources
            .iter()
            .any(|s| matches!(s, MultiSearchSource::Selected))
    }
    /// True only for the sole-`selected` form, the one
    /// shape where the SEARCHRES `SAVE` return option is
    /// legal (RFC 7377 section 2.2).
    pub fn is_sole_selected(&self) -> bool {
        self.sources.len() == 1 && self.includes_selected()
    }
    /// Every concrete mailbox name mentioned, in order.
    pub fn named_mailboxes(&self) -> Vec<&str> {
        self.sources
            .iter()
            .flat_map(|s| s.mailboxes().iter().map(String::as_str))
            .collect()
    }

    pub fn validate(&self) -> MailResult<()> {
        if self.sources.is_empty() {
            return invalid(
                "MULTISEARCH IN (...) needs at least one source specifier \
                 (omit the source options entirely for the selected mailbox)",
            );
        }
        if self.sources.len() > MAX_MULTISEARCH_SOURCES {
            return invalid(format!(
                "MULTISEARCH names {} source specifiers, cap is {MAX_MULTISEARCH_SOURCES}",
                self.sources.len()
            ));
        }
        let mut seen_keywords: Vec<&'static str> = Vec::new();
        let mut seen_mailboxes: Vec<String> = Vec::new();
        let mut total_mailboxes = 0usize;
        for source in &self.sources {
            let keyword = source.keyword();
            if seen_keywords.contains(&keyword) {
                return invalid(format!(
                    "MULTISEARCH repeats the {keyword} source specifier; merge its mailboxes into one"
                ));
            }
            seen_keywords.push(keyword);
            let mailboxes = source.mailboxes();
            if source.is_named() && mailboxes.is_empty() {
                return invalid(format!("MULTISEARCH {keyword} names no mailboxes"));
            }
            total_mailboxes += mailboxes.len();
            if total_mailboxes > MAX_MULTISEARCH_MAILBOXES {
                return invalid(format!(
                    "MULTISEARCH names more than {MAX_MULTISEARCH_MAILBOXES} mailboxes"
                ));
            }
            for mailbox in mailboxes {
                validate_mailbox_name(mailbox)?;
                // RFC 7377 section 2.2: a client SHOULD NOT
                // resolve to the same mailbox twice and a
                // server MAY BAD it, so exact repeats (with
                // INBOX folded, as IMAP requires) are refused
                // locally instead of sent to fail. Overlap
                // through subtree/personal cannot be decided
                // locally and is left to the server.
                let folded = fold_mailbox(mailbox);
                if seen_mailboxes.contains(&folded) {
                    return invalid(format!(
                        "MULTISEARCH names mailbox {mailbox:?} more than once"
                    ));
                }
                seen_mailboxes.push(folded);
            }
        }
        Ok(())
    }

    /// Wire form of the source options, e.g.
    /// `IN (mailboxes "INBOX" "Sent" personal)`.
    /// Validates first; an invalid request renders nothing.
    pub fn source_opts_wire(&self) -> MailResult<String> {
        self.validate()?;
        let mut parts: Vec<String> = Vec::new();
        for source in &self.sources {
            let mut part = source.keyword().to_string();
            for mailbox in source.mailboxes() {
                part.push(' ');
                part.push_str(&quote_mailbox(mailbox));
            }
            parts.push(part);
        }
        Ok(format!("IN ({})", parts.join(" ")))
    }
}

/// INBOX is case-insensitive in IMAP; every other mailbox
/// name is case-sensitive.
fn fold_mailbox(name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        name.to_string()
    }
}

fn validate_mailbox_name(name: &str) -> MailResult<()> {
    if name.is_empty() || name.len() > MAX_MULTISEARCH_MAILBOX_BYTES {
        return invalid(format!(
            "MULTISEARCH mailbox name is empty or over {MAX_MULTISEARCH_MAILBOX_BYTES} bytes"
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return invalid(format!(
            "MULTISEARCH mailbox name {name:?} contains control characters"
        ));
    }
    Ok(())
}

fn quote_mailbox(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    out.push('"');
    for c in name.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Split wire text into whitespace tokens, keeping a
/// parenthesised group or quoted string as one token.
fn tokenize(text: &str) -> MailResult<Vec<String>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i] == b'(' {
            let mut depth = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    b'"' => {
                        i += 1;
                        while i < bytes.len() && bytes[i] != b'"' {
                            if bytes[i] == b'\\' {
                                i += 1;
                            }
                            i += 1;
                        }
                        if i >= bytes.len() {
                            return proto("unterminated quoted string in MULTISEARCH text");
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            if depth != 0 {
                return proto("unbalanced parentheses in MULTISEARCH text");
            }
        } else if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return proto("unterminated quoted string in MULTISEARCH text");
            }
            i += 1;
        } else {
            while i < bytes.len() && bytes[i] != b' ' {
                i += 1;
            }
        }
        tokens.push(text[start..i].to_string());
        if tokens.len() > 1_024 {
            return proto("too many tokens in MULTISEARCH text");
        }
    }
    Ok(tokens)
}

fn unquote(token: &str) -> MailResult<String> {
    let inner = token
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or_else(|| MailError::Protocol(format!("expected quoted string, got {token:?}")))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(escaped @ ('"' | '\\')) => out.push(escaped),
                _ => return proto("bad escape in quoted string in MULTISEARCH text"),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// An IMAP `astring`: quoted string, or a bare atom with no
/// specials. Used for the MAILBOX correlator, which
/// servers may send either way.
fn parse_astring(token: &str) -> MailResult<String> {
    if token.starts_with('"') {
        return unquote(token);
    }
    let ok = !token.is_empty()
        && token.len() <= MAX_MULTISEARCH_MAILBOX_BYTES
        && token.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
        });
    if !ok {
        return proto(format!("bad astring {token:?} in MULTISEARCH reply"));
    }
    Ok(token.to_string())
}

/// Parse the source options back from wire form
/// (`IN (mailboxes "INBOX" subtree-one "Archive")`), the
/// inverse of [`MultiSearchRequest::source_opts_wire`].
/// `selected-delayed` and the reserved scope-options tail
/// are refused by name.
pub fn parse_multisearch_source_opts(text: &str) -> MailResult<MultiSearchRequest> {
    let tokens = tokenize(text.trim())?;
    if tokens.len() != 2 || !tokens[0].eq_ignore_ascii_case("IN") {
        return proto(format!(
            "MULTISEARCH source options must be IN (...), got {text:?}"
        ));
    }
    let inner = tokens[1]
        .strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .ok_or_else(|| {
            MailError::Protocol("MULTISEARCH source options not parenthesised".into())
        })?;
    let fields = tokenize(inner)?;
    let mut sources: Vec<MultiSearchSource> = Vec::new();
    let mut i = 0;
    while i < fields.len() {
        let keyword = fields[i].to_ascii_lowercase();
        i += 1;
        match keyword.as_str() {
            "selected" => sources.push(MultiSearchSource::Selected),
            "personal" => sources.push(MultiSearchSource::Personal),
            "subscribed" => sources.push(MultiSearchSource::Subscribed),
            "selected-delayed" => {
                return proto(
                    "selected-delayed is not a valid MULTISEARCH source (RFC 7377 section 2.2)",
                )
            }
            "mailboxes" | "subtree" | "subtree-one" => {
                let mut names = Vec::new();
                while i < fields.len() && fields[i].starts_with('"') {
                    names.push(unquote(&fields[i])?);
                    i += 1;
                }
                if names.is_empty() {
                    return proto(format!("MULTISEARCH {keyword} names no mailboxes"));
                }
                sources.push(match keyword.as_str() {
                    "mailboxes" => MultiSearchSource::Mailboxes(names),
                    "subtree" => MultiSearchSource::Subtree(names),
                    _ => MultiSearchSource::SubtreeOne(names),
                });
            }
            other if other.starts_with('(') => {
                return proto(
                    "MULTISEARCH scope options are reserved by RFC 7377 and none are defined; refusing by name",
                )
            }
            other => {
                return proto(format!(
                    "unknown MULTISEARCH source specifier {other:?}"
                ))
            }
        }
    }
    MultiSearchRequest::new(sources).map_err(|e| match e {
        MailError::InvalidInput(msg) => MailError::Protocol(msg),
        other => other,
    })
}

/// One mailbox's answer to a MULTISEARCH command: the
/// correlators plus the ordinary ESEARCH aggregates for
/// that mailbox (UIDs, per RFC 7377 section 2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSearchMailboxResult {
    pub mailbox: String,
    pub uidvalidity: u64,
    pub result: EsearchResult,
}

impl MultiSearchMailboxResult {
    /// Matches in this mailbox when the server said so
    /// (COUNT, else the ALL size); `None` is unknown, not
    /// zero — a no-match mailbox sends no line at all.
    pub fn match_count(&self) -> Option<u64> {
        self.result.count.or_else(|| self.result.all_count())
    }
}

/// Parse one untagged line as a MULTISEARCH per-mailbox
/// reply; `Ok(None)` for lines that are not `* ESEARCH`.
/// A plain ESEARCH line without the three correlators is
/// refused here: in a MULTISEARCH answer it cannot be
/// attributed to a mailbox, and guessing would corrupt
/// the result set.
pub fn parse_multisearch_line(line: &str) -> MailResult<Option<MultiSearchMailboxResult>> {
    let tokens = tokenize(line.trim_end())?;
    if tokens.len() < 2 || tokens[0] != "*" || !tokens[1].eq_ignore_ascii_case("ESEARCH") {
        return Ok(None);
    }
    let Some(group_token) = tokens.get(2).filter(|t| t.starts_with('(')) else {
        return proto("MULTISEARCH ESEARCH reply lacks the (TAG MAILBOX UIDVALIDITY) correlators");
    };
    let inner = group_token
        .strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .ok_or_else(|| MailError::Protocol("bad MULTISEARCH correlator group".into()))?;
    let group = tokenize(inner)?;
    let mut tag: Option<String> = None;
    let mut mailbox: Option<String> = None;
    let mut uidvalidity: Option<u64> = None;
    let mut i = 0;
    while i < group.len() {
        let name = group[i].to_ascii_uppercase();
        let value = group.get(i + 1).ok_or_else(|| {
            MailError::Protocol(format!("MULTISEARCH correlator {name} without a value"))
        })?;
        match name.as_str() {
            "TAG" => {
                if tag.is_some() {
                    return proto("duplicate TAG correlator in MULTISEARCH reply");
                }
                tag = Some(unquote(value)?);
            }
            "MAILBOX" => {
                if mailbox.is_some() {
                    return proto("duplicate MAILBOX correlator in MULTISEARCH reply");
                }
                mailbox = Some(parse_astring(value)?);
            }
            "UIDVALIDITY" => {
                if uidvalidity.is_some() {
                    return proto("duplicate UIDVALIDITY correlator in MULTISEARCH reply");
                }
                uidvalidity = Some(parse_uidvalidity(value)?);
            }
            other => {
                return proto(format!(
                    "unknown MULTISEARCH correlator {other:?} in ESEARCH reply"
                ))
            }
        }
        i += 2;
    }
    let (Some(tag), Some(mailbox), Some(uidvalidity)) = (tag, mailbox, uidvalidity) else {
        return proto(
            "MULTISEARCH ESEARCH reply must carry TAG, MAILBOX and UIDVALIDITY correlators exactly once each",
        );
    };
    if mailbox.is_empty() || mailbox.len() > MAX_MULTISEARCH_MAILBOX_BYTES {
        return proto("MULTISEARCH MAILBOX correlator is empty or oversized");
    }
    if mailbox.chars().any(|c| c.is_control()) {
        return proto("MULTISEARCH MAILBOX correlator contains control characters");
    }
    // Rebuild the plain ESEARCH line and let the RFC 4731
    // parser own the aggregates (bounds, duplicates,
    // cross-field warnings).
    let rest = tokens[3..].join(" ");
    let rebuilt = format!("* ESEARCH (TAG {}) {rest}", quote_mailbox(&tag));
    let mut result = parse_esearch_line(&rebuilt)?
        .ok_or_else(|| MailError::Protocol("MULTISEARCH reply did not parse as ESEARCH".into()))?;
    if !result.uid {
        return proto(
            "MULTISEARCH ESEARCH reply lacks the UID marker (RFC 7377 replies are always UIDs)",
        );
    }
    if result.count == Some(0) {
        // RFC 7377 section 2.1: no line at all for a
        // no-match mailbox, even under COUNT. Report the
        // inconsistency, keep the data.
        result.warnings.push(format!(
            "MULTISEARCH reply for {mailbox:?} reports COUNT 0; RFC 7377 servers omit no-match mailboxes entirely"
        ));
    }
    Ok(Some(MultiSearchMailboxResult {
        mailbox,
        uidvalidity,
        result,
    }))
}

fn parse_uidvalidity(token: &str) -> MailResult<u64> {
    let ok = !token.is_empty()
        && token.len() <= 10
        && token.bytes().all(|b| b.is_ascii_digit())
        && !token.starts_with('0');
    if !ok {
        return proto(format!("bad UIDVALIDITY {token:?} in MULTISEARCH reply"));
    }
    let value: u64 = token
        .parse()
        .map_err(|_| MailError::Protocol(format!("bad UIDVALIDITY {token:?}")))?;
    if value == 0 || value > MAX_IMAP_NUMBER {
        return proto(format!("UIDVALIDITY {value} out of IMAP range"));
    }
    Ok(value)
}

/// Collect the per-mailbox replies from one command's
/// untagged lines. Non-ESEARCH lines are ignored; ESEARCH
/// lines must all carry the same TAG (a second tag means
/// a pipelined command's answer leaked into this one) and
/// no mailbox may answer twice.
pub fn collect_multisearch_results(lines: &[String]) -> MailResult<Vec<MultiSearchMailboxResult>> {
    let mut out: Vec<MultiSearchMailboxResult> = Vec::new();
    let mut seen_tag: Option<String> = None;
    for line in lines {
        let Some(entry) = parse_multisearch_line(line)? else {
            continue;
        };
        if out.len() >= MAX_MULTISEARCH_RESULTS {
            return proto(format!(
                "MULTISEARCH answer exceeds {MAX_MULTISEARCH_RESULTS} mailbox replies"
            ));
        }
        if let Some(tag) = &entry.result.tag {
            match &seen_tag {
                None => seen_tag = Some(tag.clone()),
                Some(expected) if expected != tag => {
                    return proto(format!(
                        "MULTISEARCH replies mix TAG {expected:?} and {tag:?}; pipelined answers must not be merged"
                    ));
                }
                _ => {}
            }
        }
        let folded = fold_mailbox(&entry.mailbox);
        if out.iter().any(|e| fold_mailbox(&e.mailbox) == folded) {
            return proto(format!(
                "MULTISEARCH mailbox {:?} answered twice",
                entry.mailbox
            ));
        }
        out.push(entry);
    }
    Ok(out)
}

/// Roll-up over the per-mailbox answers, for a status line
/// or a cross-folder result header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiSearchSummary {
    /// Mailboxes that answered (i.e. had matches; silent
    /// mailboxes are not counted and not assumed empty
    /// beyond what RFC 7377 guarantees).
    pub mailboxes_with_matches: usize,
    /// Total matches, only when every answering mailbox
    /// reported a count (COUNT or ALL); otherwise `None`,
    /// never a partial sum dressed as a total.
    pub total_matches: Option<u64>,
    /// Per-mailbox warnings, prefixed with the mailbox.
    pub warnings: Vec<String>,
}

pub fn summarize_multisearch(results: &[MultiSearchMailboxResult]) -> MultiSearchSummary {
    let mut total: Option<u64> = Some(0);
    let mut warnings = Vec::new();
    for entry in results {
        match (total, entry.match_count()) {
            (Some(sum), Some(count)) => total = sum.checked_add(count),
            _ => total = None,
        }
        for warning in &entry.result.warnings {
            warnings.push(format!("{}: {warning}", entry.mailbox));
        }
    }
    MultiSearchSummary {
        mailboxes_with_matches: results.len(),
        total_matches: total,
        warnings,
    }
}

/// True when the capability list advertises MULTISEARCH
/// (exact token, case-insensitive; `MULTISEARCH2`-style
/// neighbours do not count).
pub fn capabilities_offer_multisearch(capabilities: &[String]) -> bool {
    capabilities
        .iter()
        .any(|cap| cap.eq_ignore_ascii_case("MULTISEARCH"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_opts_wire_rfc7377_examples() {
        let request = MultiSearchRequest::new(vec![
            MultiSearchSource::Mailboxes(vec!["folder1".into()]),
            MultiSearchSource::Subtree(vec!["folder2".into()]),
        ])
        .unwrap();
        assert_eq!(
            request.source_opts_wire().unwrap(),
            "IN (mailboxes \"folder1\" subtree \"folder2\")"
        );
        let request = MultiSearchRequest::new(vec![
            MultiSearchSource::Mailboxes(vec!["folder1".into()]),
            MultiSearchSource::SubtreeOne(vec!["folder2".into()]),
        ])
        .unwrap();
        assert_eq!(
            request.source_opts_wire().unwrap(),
            "IN (mailboxes \"folder1\" subtree-one \"folder2\")"
        );
        assert_eq!(
            MultiSearchRequest::personal().source_opts_wire().unwrap(),
            "IN (personal)"
        );
        // Quotes and backslashes in names are escaped, not
        // allowed to break out of the quoted string.
        let request = MultiSearchRequest::mailboxes(["a\"b\\c"]).unwrap();
        assert_eq!(
            request.source_opts_wire().unwrap(),
            "IN (mailboxes \"a\\\"b\\\\c\")"
        );
    }

    #[test]
    fn source_opts_round_trip() {
        for wire in [
            "IN (selected)",
            "IN (personal subscribed)",
            "IN (mailboxes \"INBOX\" \"Sent Items\" subtree \"Archive\" subtree-one \"Projects\")",
            "IN (mailboxes \"a\\\"b\\\\c\")",
        ] {
            let parsed = parse_multisearch_source_opts(wire).unwrap();
            assert_eq!(parsed.source_opts_wire().unwrap(), wire, "{wire}");
        }
    }

    #[test]
    fn source_validation_refuses_by_name() {
        // Empty, repeated specifier, empty named list.
        assert!(MultiSearchRequest::new(vec![]).is_err());
        assert!(MultiSearchRequest::new(vec![
            MultiSearchSource::Personal,
            MultiSearchSource::Personal,
        ])
        .is_err());
        assert!(MultiSearchRequest::mailboxes(Vec::<String>::new()).is_err());
        // Same mailbox twice, INBOX folded, across specifiers.
        assert!(MultiSearchRequest::mailboxes(["INBOX", "inbox"]).is_err());
        assert!(MultiSearchRequest::new(vec![
            MultiSearchSource::Mailboxes(vec!["Archive".into()]),
            MultiSearchSource::Subtree(vec!["Archive".into()]),
        ])
        .is_err());
        // Case-sensitive names are distinct mailboxes.
        assert!(MultiSearchRequest::mailboxes(["Archive", "archive"]).is_ok());
        // Injection / control characters / oversized names.
        assert!(MultiSearchRequest::mailboxes(["INBOX\r\nA001 LOGOUT"]).is_err());
        assert!(MultiSearchRequest::mailboxes(["a\u{2028}b"]).is_err());
        assert!(MultiSearchRequest::mailboxes(["x".repeat(1_025)]).is_err());
        assert!(MultiSearchRequest::mailboxes([""]).is_err());
        // Caps.
        let many: Vec<String> = (0..257).map(|i| format!("folder{i}")).collect();
        assert!(MultiSearchRequest::mailboxes(many).is_err());
        // selected-delayed and scope options refused by name.
        let err = parse_multisearch_source_opts("IN (selected-delayed)").unwrap_err();
        assert!(format!("{err:?}").contains("selected-delayed"), "{err:?}");
        assert!(parse_multisearch_source_opts("IN (personal (X-FOO 1))").is_err());
        assert!(parse_multisearch_source_opts("IN (inboxes)").is_err());
        assert!(parse_multisearch_source_opts("mailboxes \"INBOX\"").is_err());
        assert!(parse_multisearch_source_opts("IN ()").is_err());
        assert!(parse_multisearch_source_opts("IN (mailboxes)").is_err());
    }

    #[test]
    fn parse_rfc7377_example_replies() {
        let entry = parse_multisearch_line(
            "* ESEARCH (TAG \"tag1\" MAILBOX \"folder1\" UIDVALIDITY 1) UID ALL 4001,4003,4005,4007,4009",
        )
        .unwrap()
        .unwrap();
        assert_eq!(entry.mailbox, "folder1");
        assert_eq!(entry.uidvalidity, 1);
        assert_eq!(entry.result.tag.as_deref(), Some("tag1"));
        assert!(entry.result.uid);
        assert_eq!(entry.match_count(), Some(5));
        assert_eq!(
            entry.result.expand_all(10).unwrap(),
            vec![4001, 4003, 4005, 4007, 4009]
        );
        // Correlator order is free; MAILBOX may be a bare atom.
        let entry = parse_multisearch_line(
            "* ESEARCH (UIDVALIDITY 503 MAILBOX folder2/banana TAG \"tag1\") UID ALL 3002,4004",
        )
        .unwrap()
        .unwrap();
        assert_eq!(entry.mailbox, "folder2/banana");
        assert_eq!(entry.uidvalidity, 503);
        // Aggregates without ALL.
        let entry = parse_multisearch_line(
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 9) UID MIN 2 MAX 84 COUNT 3",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (entry.result.min, entry.result.max, entry.match_count()),
            (Some(2), Some(84), Some(3))
        );
        // Non-ESEARCH lines are not ours.
        assert!(parse_multisearch_line("* 3 EXISTS").unwrap().is_none());
        assert!(parse_multisearch_line("* SEARCH 1 2").unwrap().is_none());
    }

    #[test]
    fn parse_hostile_replies_refused_by_name() {
        for line in [
            // No correlators / partial correlators.
            "* ESEARCH UID ALL 1,2",
            "* ESEARCH (TAG \"t\") UID ALL 1,2",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\") UID ALL 1,2",
            "* ESEARCH (MAILBOX \"INBOX\" UIDVALIDITY 1) UID ALL 1,2",
            // Duplicated / unknown correlators.
            "* ESEARCH (TAG \"t\" TAG \"u\" MAILBOX \"INBOX\" UIDVALIDITY 1) UID ALL 1",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" MAILBOX \"Sent\" UIDVALIDITY 1) UID ALL 1",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 1 X-FOO 2) UID ALL 1",
            // Bad UIDVALIDITY values.
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 0) UID ALL 1",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 01) UID ALL 1",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 4294967296) UID ALL 1",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY abc) UID ALL 1",
            // Message numbers instead of UIDs.
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 1) ALL 1,2",
            // Empty mailbox, bad escapes, unbalanced group.
            "* ESEARCH (TAG \"t\" MAILBOX \"\" UIDVALIDITY 1) UID ALL 1",
            "* ESEARCH (TAG \"t\" MAILBOX \"IN\\qBOX\" UIDVALIDITY 1) UID ALL 1",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 1 UID ALL 1",
            // Hostile aggregates still refused via ESEARCH parser.
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 1) UID ALL 0",
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 1) UID COUNT 1 COUNT 2",
        ] {
            assert!(
                parse_multisearch_line(line).is_err(),
                "must refuse {line:?}"
            );
        }
        // COUNT 0 is kept but warned about (RFC 7377 omits
        // no-match mailboxes instead).
        let entry = parse_multisearch_line(
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 1) UID COUNT 0",
        )
        .unwrap()
        .unwrap();
        assert_eq!(entry.match_count(), Some(0));
        assert_eq!(entry.result.warnings.len(), 1);
        assert!(entry.result.warnings[0].contains("COUNT 0"));
    }

    #[test]
    fn collect_and_summarize() {
        let lines: Vec<String> = [
            "* ESEARCH (TAG \"tag1\" MAILBOX \"folder1\" UIDVALIDITY 1) UID ALL 4001,4003",
            "* 5 EXISTS",
            "* ESEARCH (TAG \"tag1\" MAILBOX \"folder2/peach\" UIDVALIDITY 3) UID COUNT 7",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let results = collect_multisearch_results(&lines).unwrap();
        assert_eq!(results.len(), 2);
        let summary = summarize_multisearch(&results);
        assert_eq!(summary.mailboxes_with_matches, 2);
        assert_eq!(summary.total_matches, Some(9));
        // No lines at all is the honest no-matches answer.
        let empty = collect_multisearch_results(&[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(summarize_multisearch(&empty).total_matches, Some(0));
        // A mailbox without COUNT/ALL makes the total
        // unknown, never a partial sum.
        let lines: Vec<String> = vec![
            "* ESEARCH (TAG \"t\" MAILBOX \"INBOX\" UIDVALIDITY 1) UID MIN 4".into(),
            "* ESEARCH (TAG \"t\" MAILBOX \"Sent\" UIDVALIDITY 2) UID COUNT 3".into(),
        ];
        let summary = summarize_multisearch(&collect_multisearch_results(&lines).unwrap());
        assert_eq!(summary.total_matches, None);
        // Mixed tags and duplicate mailboxes are refused.
        let lines: Vec<String> = vec![
            "* ESEARCH (TAG \"a\" MAILBOX \"INBOX\" UIDVALIDITY 1) UID ALL 1".into(),
            "* ESEARCH (TAG \"b\" MAILBOX \"Sent\" UIDVALIDITY 2) UID ALL 2".into(),
        ];
        assert!(collect_multisearch_results(&lines).is_err());
        let lines: Vec<String> = vec![
            "* ESEARCH (TAG \"a\" MAILBOX \"INBOX\" UIDVALIDITY 1) UID ALL 1".into(),
            "* ESEARCH (TAG \"a\" MAILBOX \"inbox\" UIDVALIDITY 1) UID ALL 2".into(),
        ];
        assert!(collect_multisearch_results(&lines).is_err());
    }

    #[test]
    fn capability_matching_is_exact() {
        let caps: Vec<String> = ["IMAP4rev1", "MULTISEARCH", "ESEARCH"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(capabilities_offer_multisearch(&caps));
        let caps: Vec<String> = ["IMAP4rev1", "MULTISEARCH2", "X-MULTISEARCH"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(!capabilities_offer_multisearch(&caps));
    }

    #[test]
    fn sole_selected_shape() {
        let sole = MultiSearchRequest::new(vec![MultiSearchSource::Selected]).unwrap();
        assert!(sole.is_sole_selected() && sole.includes_selected());
        let mixed = MultiSearchRequest::new(vec![
            MultiSearchSource::Selected,
            MultiSearchSource::Personal,
        ])
        .unwrap();
        assert!(!mixed.is_sole_selected() && mixed.includes_selected());
        assert!(!MultiSearchRequest::personal().includes_selected());
    }
}
