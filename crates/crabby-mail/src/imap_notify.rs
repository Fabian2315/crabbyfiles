//! IMAP NOTIFY (RFC 5465): server push notifications for
//! mailboxes beyond the one selected folder.
//!
//! Until now Crabby Mail's push story was IDLE (RFC 2177)
//! on the single selected folder plus polling sync of
//! every other folder: new mail, flag changes, and
//! expunges elsewhere, mailbox create/delete/rename,
//! subscription changes, and mailbox/server metadata
//! changes were invisible until the next poll. This module
//! is the NOTIFY surface, as an `impl` block on
//! [`ImapClient`] beside the protocol core (the same shape
//! as `imap_shared`):
//!
//! - [`NotifyRequest`] / [`NotifyGroup`] / [`NotifyEvent`]:
//!   the subscription model — event groups over the
//!   `selected` / `selected-delayed` / `personal` /
//!   `subscribed` / `subtree <mailboxes>` /
//!   `mailboxes <mailboxes>` filters, the eight RFC 5465
//!   events (`MessageNew`, `MessageExpunge`, `FlagChange`,
//!   `AnnotationChange`, `MailboxName`,
//!   `SubscriptionChange`, `MailboxMetadataChange`,
//!   `ServerMetadataChange`) plus vendor events preserved
//!   by name, validated `MessageNew`/`FlagChange`
//!   fetch-attribute lists, and the `STATUS`
//!   initial-status request. Validation refuses, by name:
//!   duplicate groups, `selected` together with
//!   `selected-delayed`, duplicate events or mailboxes,
//!   mailbox-name/subscription/metadata events on a
//!   selected group (RFC 5465 forbids them there), fetch
//!   attributes on events that cannot carry them, and a
//!   fetch-attribute list with no `UID` (the notification
//!   would not identify the message). Nothing is clamped
//!   or guessed; [`NotifyRequest::normalized`] is the
//!   explicit, opt-in dedupe.
//! - [`ImapClient::notify_set`] (`NOTIFY SET [STATUS]
//!   (...)`) returning the initial untagged notifications
//!   the server sends back, and
//!   [`ImapClient::notify_none`] (`NOTIFY NONE`). Both are
//!   capability-gated on `NOTIFY`: a server known not to
//!   advertise it is refused locally with
//!   [`MailError::Unsupported`] and nothing is sent.
//! - [`parse_notification`]: bounded parsing of the
//!   untagged lines NOTIFY produces —
//!   `* OK [NOTIFICATIONOVERFLOW]`, `* <n> EXISTS/RECENT/
//!   EXPUNGE`, `* VANISHED [(EARLIER)] <uid-set>`,
//!   `* <n> FETCH (...)` (UID/FLAGS/MODSEQ extracted, other
//!   items preserved), `* LIST (...) <delim> <mailbox>`,
//!   `* STATUS <mailbox> (<item> <n> ...)`, and
//!   `* METADATA <mailbox> (<entry> <value> ...)` — into a
//!   typed [`NotifyNotification`]. Unknown untagged lines
//!   are preserved verbatim as `Other`, never dropped or
//!   reinterpreted; hostile lines (overflowing counts,
//!   unbalanced lists, control bytes) are refused by name.
//!
//! Honest limits: protocol layer only — sync/GUI still
//! IDLE on the selected folder and poll the rest in this
//! bundle (no NOTIFY-driven resync wiring, no GUI
//! surface), notifications arriving during other commands
//! are not yet routed out of the command loop, and no
//! real Cyrus/Dovecot/Gmail proof exists yet; mock-stream
//! tests only. Bounds follow the Leap-2 discipline.

use crate::protocol::{
    check_no_injection, imap_quote, parse_quoted, ImapClient, MailError, MailResult, Transport,
};

/// Most event groups in one `NOTIFY SET`.
pub const MAX_NOTIFY_GROUPS: usize = 16;
/// Most events in one event group.
pub const MAX_NOTIFY_EVENTS_PER_GROUP: usize = 16;
/// Most mailboxes named across `subtree`/`mailboxes` groups.
pub const MAX_NOTIFY_MAILBOXES: usize = 256;
/// Longest mailbox name accepted in a group (bytes).
pub const MAX_NOTIFY_MAILBOX_BYTES: usize = 1_024;
/// Most fetch attributes on one `MessageNew`/`FlagChange`.
pub const MAX_NOTIFY_FETCH_ATTS: usize = 32;
/// Longest single fetch attribute accepted (bytes).
pub const MAX_NOTIFY_FETCH_ATT_BYTES: usize = 512;
/// Most initial notifications kept from one `NOTIFY SET`.
pub const MAX_NOTIFY_INITIAL_NOTIFICATIONS: usize = 4_096;
/// Longest untagged line handed to [`parse_notification`].
pub const MAX_NOTIFICATION_LINE_BYTES: usize = 256 * 1024;

fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}
fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}

// ------------------------------------------------------------ model

/// Which mailboxes an event group watches (RFC 5465
/// section 4.1 `filter-mailboxes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotifyFilter {
    /// The currently selected mailbox, notifications as
    /// they happen.
    Selected,
    /// The selected mailbox, but notifications may be
    /// delayed until the next command (the pre-NOTIFY
    /// behaviour, requested explicitly).
    SelectedDelayed,
    /// All mailboxes in the personal namespace.
    Personal,
    /// All subscribed mailboxes.
    Subscribed,
    /// The named mailboxes and their children.
    Subtree(Vec<String>),
    /// Exactly the named mailboxes.
    Mailboxes(Vec<String>),
}

impl NotifyFilter {
    /// Wire keyword for the fixed filters; `subtree` /
    /// `mailboxes` render with their list in
    /// [`NotifyRequest::to_wire`].
    pub fn keyword(&self) -> &'static str {
        match self {
            NotifyFilter::Selected => "selected",
            NotifyFilter::SelectedDelayed => "selected-delayed",
            NotifyFilter::Personal => "personal",
            NotifyFilter::Subscribed => "subscribed",
            NotifyFilter::Subtree(_) => "subtree",
            NotifyFilter::Mailboxes(_) => "mailboxes",
        }
    }
    pub fn is_selected(&self) -> bool {
        matches!(self, NotifyFilter::Selected | NotifyFilter::SelectedDelayed)
    }
    fn mailboxes(&self) -> &[String] {
        match self {
            NotifyFilter::Subtree(m) | NotifyFilter::Mailboxes(m) => m,
            _ => &[],
        }
    }
    /// Whether this filter may cover `mailbox`, given the
    /// currently selected folder name if known. `None`
    /// means the filter's reach is server-defined
    /// (`personal` / `subscribed`) and cannot be decided
    /// locally — never guessed.
    pub fn may_cover(&self, mailbox: &str, selected: Option<&str>) -> Option<bool> {
        match self {
            NotifyFilter::Selected | NotifyFilter::SelectedDelayed => {
                selected.map(|s| s == mailbox)
            }
            NotifyFilter::Personal | NotifyFilter::Subscribed => None,
            NotifyFilter::Mailboxes(list) => Some(list.iter().any(|m| m == mailbox)),
            NotifyFilter::Subtree(list) => Some(list.iter().any(|root| {
                mailbox == root
                    || mailbox
                        .strip_prefix(root.as_str())
                        .is_some_and(|rest| rest.starts_with(['/', '.']))
            })),
        }
    }
}

/// One RFC 5465 event kind. Vendor/extension events are
/// preserved by name (`Vendor`) so a future extension is
/// visible in the model instead of silently dropped; they
/// render verbatim and the server's own BAD is surfaced
/// if it does not know them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotifyEventKind {
    MessageNew,
    MessageExpunge,
    FlagChange,
    AnnotationChange,
    MailboxName,
    SubscriptionChange,
    MailboxMetadataChange,
    ServerMetadataChange,
    Vendor(String),
}

impl NotifyEventKind {
    pub fn wire_name(&self) -> &str {
        match self {
            NotifyEventKind::MessageNew => "MessageNew",
            NotifyEventKind::MessageExpunge => "MessageExpunge",
            NotifyEventKind::FlagChange => "FlagChange",
            NotifyEventKind::AnnotationChange => "AnnotationChange",
            NotifyEventKind::MailboxName => "MailboxName",
            NotifyEventKind::SubscriptionChange => "SubscriptionChange",
            NotifyEventKind::MailboxMetadataChange => "MailboxMetadataChange",
            NotifyEventKind::ServerMetadataChange => "ServerMetadataChange",
            NotifyEventKind::Vendor(name) => name,
        }
    }
    /// Parse a wire event name (case-insensitive for the
    /// RFC names). Unknown names become `Vendor` only if
    /// they are a safe atom; anything else is refused.
    pub fn parse(name: &str) -> MailResult<NotifyEventKind> {
        let kind = match name.to_ascii_lowercase().as_str() {
            "messagenew" => NotifyEventKind::MessageNew,
            "messageexpunge" => NotifyEventKind::MessageExpunge,
            "flagchange" => NotifyEventKind::FlagChange,
            "annotationchange" => NotifyEventKind::AnnotationChange,
            "mailboxname" => NotifyEventKind::MailboxName,
            "subscriptionchange" => NotifyEventKind::SubscriptionChange,
            "mailboxmetadatachange" => NotifyEventKind::MailboxMetadataChange,
            "servermetadatachange" => NotifyEventKind::ServerMetadataChange,
            _ => {
                validate_vendor_event(name)?;
                NotifyEventKind::Vendor(name.to_string())
            }
        };
        Ok(kind)
    }
    /// Only `MessageNew` and `FlagChange` may carry a
    /// fetch-attribute list (RFC 5465 section 4.2).
    pub fn allows_fetch_atts(&self) -> bool {
        matches!(
            self,
            NotifyEventKind::MessageNew | NotifyEventKind::FlagChange
        )
    }
    /// Events RFC 5465 forbids on `selected` /
    /// `selected-delayed` groups: they describe mailboxes
    /// other than (or the server beyond) the selected one.
    fn forbidden_on_selected(&self) -> bool {
        matches!(
            self,
            NotifyEventKind::MailboxName
                | NotifyEventKind::SubscriptionChange
                | NotifyEventKind::MailboxMetadataChange
                | NotifyEventKind::ServerMetadataChange
        )
    }
}

fn validate_vendor_event(name: &str) -> MailResult<()> {
    if name.is_empty() || name.len() > 64 {
        return invalid("NOTIFY vendor event name is empty or too long");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return invalid(format!(
            "NOTIFY vendor event name {name:?} is not a safe atom"
        ));
    }
    Ok(())
}

/// One event in a group, with its fetch attributes
/// (`MessageNew` / `FlagChange` only; empty = server
/// default notification).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyEvent {
    pub kind: NotifyEventKind,
    pub fetch_atts: Vec<String>,
}

impl NotifyEvent {
    pub fn new(kind: NotifyEventKind) -> NotifyEvent {
        NotifyEvent {
            kind,
            fetch_atts: Vec::new(),
        }
    }
    pub fn message_new(fetch_atts: &[&str]) -> NotifyEvent {
        NotifyEvent {
            kind: NotifyEventKind::MessageNew,
            fetch_atts: fetch_atts.iter().map(|s| s.to_string()).collect(),
        }
    }
    pub fn flag_change(fetch_atts: &[&str]) -> NotifyEvent {
        NotifyEvent {
            kind: NotifyEventKind::FlagChange,
            fetch_atts: fetch_atts.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// One `filter-mailboxes (events)` group. An empty event
/// list is legal wire (it turns notifications off for
/// that filter) and is kept as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyGroup {
    pub filter: NotifyFilter,
    pub events: Vec<NotifyEvent>,
}

impl NotifyGroup {
    pub fn new(filter: NotifyFilter, events: Vec<NotifyEvent>) -> NotifyGroup {
        NotifyGroup { filter, events }
    }
}

/// A whole `NOTIFY SET` request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotifyRequest {
    /// Ask for initial `* STATUS` for the watched
    /// mailboxes (`NOTIFY SET STATUS (...)`).
    pub status: bool,
    pub groups: Vec<NotifyGroup>,
}

impl NotifyRequest {
    /// The common watch: new mail + flag changes +
    /// expunges across the personal namespace with UID /
    /// FLAGS / ENVELOPE on arrival, mailbox renames and
    /// subscription changes, and initial STATUS. A
    /// starting point for sync wiring, not a claim that
    /// sync uses it yet.
    pub fn personal_watch() -> NotifyRequest {
        NotifyRequest {
            status: true,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Personal,
                vec![
                    NotifyEvent::message_new(&["UID", "FLAGS", "ENVELOPE", "INTERNALDATE"]),
                    NotifyEvent::new(NotifyEventKind::MessageExpunge),
                    NotifyEvent::flag_change(&["UID", "FLAGS"]),
                    NotifyEvent::new(NotifyEventKind::MailboxName),
                    NotifyEvent::new(NotifyEventKind::SubscriptionChange),
                ],
            )],
        }
    }

    /// Validate the whole request; every refusal names
    /// the offending group/event/attribute.
    pub fn validate(&self) -> MailResult<()> {
        if self.groups.is_empty() {
            return invalid("NOTIFY SET needs at least one event group (use NOTIFY NONE to clear)");
        }
        if self.groups.len() > MAX_NOTIFY_GROUPS {
            return invalid(format!(
                "NOTIFY SET has {} event groups, cap is {MAX_NOTIFY_GROUPS}",
                self.groups.len()
            ));
        }
        let mut seen_filters: Vec<&'static str> = Vec::new();
        let mut total_mailboxes = 0usize;
        for group in &self.groups {
            let keyword = group.filter.keyword();
            if seen_filters.contains(&keyword) {
                return invalid(format!(
                    "NOTIFY SET repeats the {keyword} event group; merge its events into one group"
                ));
            }
            seen_filters.push(keyword);
            let mailboxes = group.filter.mailboxes();
            if matches!(
                group.filter,
                NotifyFilter::Subtree(_) | NotifyFilter::Mailboxes(_)
            ) && mailboxes.is_empty()
            {
                return invalid(format!("NOTIFY {keyword} group names no mailboxes"));
            }
            total_mailboxes += mailboxes.len();
            if total_mailboxes > MAX_NOTIFY_MAILBOXES {
                return invalid(format!(
                    "NOTIFY SET names more than {MAX_NOTIFY_MAILBOXES} mailboxes"
                ));
            }
            let mut seen_mailboxes: Vec<&str> = Vec::new();
            for mailbox in mailboxes {
                if mailbox.is_empty() || mailbox.len() > MAX_NOTIFY_MAILBOX_BYTES {
                    return invalid(format!(
                        "NOTIFY {keyword} mailbox name is empty or over {MAX_NOTIFY_MAILBOX_BYTES} bytes"
                    ));
                }
                check_no_injection("NOTIFY mailbox name", mailbox)?;
                if seen_mailboxes.contains(&mailbox.as_str()) {
                    return invalid(format!(
                        "NOTIFY {keyword} group repeats mailbox {mailbox:?}"
                    ));
                }
                seen_mailboxes.push(mailbox);
            }
            if group.events.len() > MAX_NOTIFY_EVENTS_PER_GROUP {
                return invalid(format!(
                    "NOTIFY {keyword} group has {} events, cap is {MAX_NOTIFY_EVENTS_PER_GROUP}",
                    group.events.len()
                ));
            }
            let mut seen_events: Vec<String> = Vec::new();
            for event in &group.events {
                let name = event.kind.wire_name().to_string();
                if seen_events.contains(&name) {
                    return invalid(format!("NOTIFY {keyword} group repeats event {name}"));
                }
                seen_events.push(name.clone());
                if let NotifyEventKind::Vendor(vendor) = &event.kind {
                    validate_vendor_event(vendor)?;
                }
                if group.filter.is_selected() && event.kind.forbidden_on_selected() {
                    return invalid(format!(
                        "NOTIFY event {name} is not allowed on the {keyword} group (RFC 5465)"
                    ));
                }
                validate_fetch_atts(event)?;
            }
        }
        if seen_filters.contains(&"selected") && seen_filters.contains(&"selected-delayed") {
            return invalid(
                "NOTIFY SET cannot combine selected and selected-delayed groups; pick one",
            );
        }
        Ok(())
    }

    /// Explicit opt-in dedupe: duplicate events (first
    /// wins, including its fetch attributes), duplicate
    /// mailboxes, and duplicate fetch attributes are
    /// removed; group order and event order are kept.
    /// Duplicate groups are *not* merged — that stays a
    /// validation error so two callers' intent is never
    /// silently fused.
    pub fn normalized(&self) -> NotifyRequest {
        let mut out = self.clone();
        for group in &mut out.groups {
            let mut seen: Vec<String> = Vec::new();
            group.events.retain(|event| {
                let name = event.kind.wire_name().to_string();
                if seen.contains(&name) {
                    false
                } else {
                    seen.push(name);
                    true
                }
            });
            for event in &mut group.events {
                let mut seen_atts: Vec<String> = Vec::new();
                event.fetch_atts.retain(|att| {
                    let key = att.to_ascii_uppercase();
                    if seen_atts.contains(&key) {
                        false
                    } else {
                        seen_atts.push(key);
                        true
                    }
                });
            }
            let mailboxes = match &mut group.filter {
                NotifyFilter::Subtree(m) | NotifyFilter::Mailboxes(m) => Some(m),
                _ => None,
            };
            if let Some(mailboxes) = mailboxes {
                let mut seen: Vec<String> = Vec::new();
                mailboxes.retain(|m| {
                    if seen.contains(m) {
                        false
                    } else {
                        seen.push(m.clone());
                        true
                    }
                });
            }
        }
        out
    }

    /// Render the wire command (without tag). Validates
    /// first; an invalid request renders nothing.
    pub fn to_wire(&self) -> MailResult<String> {
        self.validate()?;
        let mut out = String::from("NOTIFY SET");
        if self.status {
            out.push_str(" STATUS");
        }
        for group in &self.groups {
            out.push_str(" (");
            out.push_str(group.filter.keyword());
            let mailboxes = group.filter.mailboxes();
            if !mailboxes.is_empty() {
                out.push(' ');
                if mailboxes.len() == 1 {
                    out.push_str(&imap_quote(&mailboxes[0])?);
                } else {
                    let quoted: Vec<String> = mailboxes
                        .iter()
                        .map(|m| imap_quote(m))
                        .collect::<MailResult<_>>()?;
                    out.push_str(&format!("({})", quoted.join(" ")));
                }
            }
            out.push_str(" (");
            let events: Vec<String> = group
                .events
                .iter()
                .map(|event| {
                    if event.fetch_atts.is_empty() {
                        event.kind.wire_name().to_string()
                    } else {
                        format!(
                            "{} ({})",
                            event.kind.wire_name(),
                            event.fetch_atts.join(" ")
                        )
                    }
                })
                .collect();
            out.push_str(&events.join(" "));
            out.push_str("))");
        }
        Ok(out)
    }
}

fn validate_fetch_atts(event: &NotifyEvent) -> MailResult<()> {
    if event.fetch_atts.is_empty() {
        return Ok(());
    }
    if !event.kind.allows_fetch_atts() {
        return invalid(format!(
            "NOTIFY event {} cannot carry fetch attributes (only MessageNew/FlagChange can)",
            event.kind.wire_name()
        ));
    }
    if event.fetch_atts.len() > MAX_NOTIFY_FETCH_ATTS {
        return invalid(format!(
            "NOTIFY {} has {} fetch attributes, cap is {MAX_NOTIFY_FETCH_ATTS}",
            event.kind.wire_name(),
            event.fetch_atts.len()
        ));
    }
    let mut seen: Vec<String> = Vec::new();
    for att in &event.fetch_atts {
        validate_fetch_att(att)?;
        let key = att.to_ascii_uppercase();
        if seen.contains(&key) {
            return invalid(format!(
                "NOTIFY {} repeats fetch attribute {att}",
                event.kind.wire_name()
            ));
        }
        seen.push(key);
    }
    if !seen.iter().any(|a| a == "UID") {
        return invalid(format!(
            "NOTIFY {} fetch attributes must include UID, or the notification cannot identify the message",
            event.kind.wire_name()
        ));
    }
    Ok(())
}

/// One fetch attribute: the RFC 3501 set NOTIFY clients
/// use, `BODY[...]`/`BODY.PEEK[...]` sections (bounded),
/// and `X-` vendor attributes preserved by name. Anything
/// else is refused by name rather than sent to fail as a
/// server BAD.
fn validate_fetch_att(att: &str) -> MailResult<()> {
    if att.is_empty() || att.len() > MAX_NOTIFY_FETCH_ATT_BYTES {
        return invalid("NOTIFY fetch attribute is empty or too long");
    }
    check_no_injection("NOTIFY fetch attribute", att)?;
    let upper = att.to_ascii_uppercase();
    match upper.as_str() {
        "UID" | "FLAGS" | "ENVELOPE" | "INTERNALDATE" | "RFC822.SIZE" | "BODYSTRUCTURE"
        | "BODY" | "RFC822" | "RFC822.HEADER" | "RFC822.TEXT" => return Ok(()),
        _ => {}
    }
    if let Some(rest) = upper
        .strip_prefix("BODY.PEEK[")
        .or_else(|| upper.strip_prefix("BODY["))
    {
        let Some(section) = rest.strip_suffix(']') else {
            return invalid(format!(
                "NOTIFY fetch attribute {att} has an unclosed section"
            ));
        };
        return validate_body_section(att, section);
    }
    if upper.starts_with("X-")
        && upper
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
    {
        return Ok(());
    }
    invalid(format!(
        "NOTIFY fetch attribute {att} is not a recognised fetch item"
    ))
}

fn validate_body_section(att: &str, section: &str) -> MailResult<()> {
    // section = [part "."] ("HEADER" / "HEADER.FIELDS" [" .NOT"]
    //   SP "(" header-list ")" / "TEXT" / "MIME") / part
    let mut rest = section;
    // Optional numeric part prefix, e.g. "1.2." or bare "1".
    let part_end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    if part_end > 0 {
        let part = &rest[..part_end];
        if part.starts_with('.') || part.ends_with("..") {
            return invalid(format!(
                "NOTIFY fetch attribute {att} has a bad part number"
            ));
        }
        rest = &rest[part_end..];
        if rest.is_empty() {
            // Bare part, e.g. BODY[1] / BODY[1.2] (trailing
            // dot already excluded by the checks above
            // unless the part was exactly "1.").
            if part.ends_with('.') {
                return invalid(format!(
                    "NOTIFY fetch attribute {att} has a bad part number"
                ));
            }
            return Ok(());
        }
        let Some(stripped) = rest.strip_prefix('.') else {
            return invalid(format!("NOTIFY fetch attribute {att} has a bad section"));
        };
        rest = stripped;
    }
    match rest {
        "HEADER" | "TEXT" | "MIME" => Ok(()),
        _ => {
            for prefix in ["HEADER.FIELDS.NOT (", "HEADER.FIELDS ("] {
                if let Some(list) = rest.strip_prefix(prefix).and_then(|r| r.strip_suffix(')')) {
                    if list.is_empty() || list.len() > 256 {
                        return invalid(format!(
                            "NOTIFY fetch attribute {att} has an empty or oversized header list"
                        ));
                    }
                    if list
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ' '))
                        && !list.starts_with(' ')
                        && !list.ends_with(' ')
                        && !list.contains("  ")
                    {
                        return Ok(());
                    }
                    return invalid(format!(
                        "NOTIFY fetch attribute {att} has a bad header list"
                    ));
                }
            }
            invalid(format!(
                "NOTIFY fetch attribute {att} has an unrecognised section {section:?}"
            ))
        }
    }
}

// ------------------------------------------------------------ notifications

/// One untagged notification line, typed. Unknown lines
/// are `Other` verbatim — preserved, never dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotifyNotification {
    /// `* OK [NOTIFICATIONOVERFLOW] ...`: the server
    /// dropped notifications; the client must resync.
    Overflow,
    Exists(u64),
    Recent(u64),
    Expunge(u64),
    /// `* VANISHED [(EARLIER)] <uid-set>` (QRESYNC form
    /// of expunge notifications).
    Vanished {
        earlier: bool,
        uid_set: String,
    },
    /// `* <seq> FETCH (...)`: UID/FLAGS/MODSEQ extracted,
    /// every other item preserved as raw `name value`
    /// text in `other_items`.
    Fetch {
        seq: u64,
        uid: Option<u64>,
        flags: Vec<String>,
        modseq: Option<u64>,
        other_items: Vec<String>,
    },
    /// `* LIST (<flags>) <delimiter|NIL> <mailbox>`
    /// (MailboxName / SubscriptionChange notifications,
    /// and the initial listing after NOTIFY SET STATUS).
    List {
        flags: Vec<String>,
        delimiter: Option<String>,
        mailbox: String,
    },
    /// `* STATUS <mailbox> (<item> <n> ...)`. Items are
    /// kept in wire order, unknown items included.
    Status {
        mailbox: String,
        items: Vec<(String, u64)>,
    },
    /// `* METADATA <mailbox> (<entry> <value|NIL> ...)`.
    Metadata {
        mailbox: String,
        entries: Vec<(String, Option<String>)>,
    },
    /// Any other `* OK [CODE ...]` response code.
    OkCode(String),
    /// Anything else untagged, verbatim.
    Other(String),
}

impl NotifyNotification {
    /// True when the only honest reaction is a resync of
    /// the affected scope (overflow, or a count change
    /// with no UID detail).
    pub fn requires_resync(&self) -> bool {
        matches!(
            self,
            NotifyNotification::Overflow
                | NotifyNotification::Exists(_)
                | NotifyNotification::Expunge(_)
                | NotifyNotification::Vanished { .. }
        )
    }
}

/// Parse one untagged line. `Ok(None)` for a line that is
/// not untagged at all (tagged/continuation/empty);
/// hostile untagged lines are `Err` by name.
pub fn parse_notification(line: &str) -> MailResult<Option<NotifyNotification>> {
    if line.len() > MAX_NOTIFICATION_LINE_BYTES {
        return proto("notification line exceeds the size cap");
    }
    if line.chars().any(|c| c.is_control() && c != '\u{1}') {
        return proto("notification line contains control characters");
    }
    let Some(rest) = line.strip_prefix("* ") else {
        return Ok(None);
    };
    let rest = rest.trim_end();
    if rest.is_empty() {
        return Ok(None);
    }
    let upper = rest.to_ascii_uppercase();
    if upper.starts_with("OK [NOTIFICATIONOVERFLOW]") {
        return Ok(Some(NotifyNotification::Overflow));
    }
    if let Some(code) = upper.strip_prefix("OK [") {
        let code = code.split(']').next().unwrap_or("").trim().to_string();
        return Ok(Some(NotifyNotification::OkCode(code)));
    }
    if let Some(vanished) = upper.strip_prefix("VANISHED") {
        let vanished = vanished.trim_start();
        let (earlier, uid_set) = match vanished.strip_prefix("(EARLIER)") {
            Some(set) => (true, set.trim()),
            None => (false, vanished),
        };
        if uid_set.is_empty()
            || uid_set.len() > 8_192
            || !uid_set
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, ':' | ',' | '*'))
        {
            return proto(format!("malformed VANISHED uid-set {uid_set:?}"));
        }
        return Ok(Some(NotifyNotification::Vanished {
            earlier,
            uid_set: uid_set.to_string(),
        }));
    }
    // "* <n> EXISTS|RECENT|EXPUNGE|FETCH (...)"
    let mut parts = rest.splitn(3, ' ');
    let first = parts.next().unwrap_or("");
    if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) {
        let n: u64 = first
            .parse()
            .map_err(|_| MailError::Protocol(format!("notification count {first} overflows")))?;
        let verb = parts.next().unwrap_or("").to_ascii_uppercase();
        return match verb.as_str() {
            "EXISTS" => Ok(Some(NotifyNotification::Exists(n))),
            "RECENT" => Ok(Some(NotifyNotification::Recent(n))),
            "EXPUNGE" => Ok(Some(NotifyNotification::Expunge(n))),
            "FETCH" => {
                let items = parts.next().unwrap_or("").trim();
                parse_fetch_notification(n, items).map(Some)
            }
            _ => Ok(Some(NotifyNotification::Other(line.to_string()))),
        };
    }
    if upper.starts_with("LIST ") {
        return parse_list_notification(&rest[5..]).map(Some);
    }
    if upper.starts_with("STATUS ") {
        return parse_status_notification(&rest[7..]).map(Some);
    }
    if upper.starts_with("METADATA ") {
        return parse_metadata_notification(&rest[9..]).map(Some);
    }
    Ok(Some(NotifyNotification::Other(line.to_string())))
}

fn parse_fetch_notification(seq: u64, items: &str) -> MailResult<NotifyNotification> {
    let inner = items
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| {
            MailError::Protocol("FETCH notification is not a parenthesised list".into())
        })?;
    let mut uid = None;
    let mut flags = Vec::new();
    let mut modseq = None;
    let mut other_items = Vec::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let (name, after) = match rest.find(' ') {
            Some(i) => (&rest[..i], rest[i + 1..].trim_start()),
            None => (rest, ""),
        };
        let upper_name = name.to_ascii_uppercase();
        match upper_name.as_str() {
            "UID" => {
                let (value, tail) = take_atom(after);
                uid = Some(value.parse::<u64>().map_err(|_| {
                    MailError::Protocol(format!("FETCH UID {value:?} is not a number"))
                })?);
                rest = tail;
            }
            "FLAGS" => {
                let (list, tail) = take_paren(after)?;
                flags = list.split_whitespace().map(|s| s.to_string()).collect();
                if flags.len() > 64 {
                    return proto("FETCH notification carries too many flags");
                }
                rest = tail;
            }
            "MODSEQ" => {
                let (list, tail) = take_paren(after)?;
                modseq = Some(list.trim().parse::<u64>().map_err(|_| {
                    MailError::Protocol(format!("FETCH MODSEQ {list:?} is not a number"))
                })?);
                rest = tail;
            }
            _ => {
                // Preserve `name value` verbatim: value is
                // a parenthesised list, a quoted string, a
                // literal placeholder, or one atom.
                let (value, tail) = if after.starts_with('(') {
                    let (list, tail) = take_paren(after)?;
                    (format!("({list})"), tail)
                } else if after.starts_with('"') {
                    let (_, remainder) = parse_quoted(after).ok_or_else(|| {
                        MailError::Protocol(
                            "unterminated quoted string in FETCH notification".into(),
                        )
                    })?;
                    (
                        after[..after.len() - remainder.len()].to_string(),
                        remainder.trim_start(),
                    )
                } else {
                    let (value, tail) = take_atom(after);
                    (value.to_string(), tail)
                };
                if other_items.len() >= 64 {
                    return proto("FETCH notification carries too many items");
                }
                other_items.push(if value.is_empty() {
                    name.to_string()
                } else {
                    format!("{name} {value}")
                });
                rest = tail;
            }
        }
        rest = rest.trim_start();
    }
    Ok(NotifyNotification::Fetch {
        seq,
        uid,
        flags,
        modseq,
        other_items,
    })
}

fn take_atom(s: &str) -> (&str, &str) {
    match s.find(' ') {
        Some(i) => (&s[..i], s[i + 1..].trim_start()),
        None => (s, ""),
    }
}

/// Take a balanced `(...)` group (quoted strings inside
/// may contain parentheses); returns the inner text and
/// the remainder. Depth- and length-bounded.
fn take_paren(s: &str) -> MailResult<(String, &str)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') {
        return proto("expected a parenthesised list in notification");
    }
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let (_, remainder) = parse_quoted(&s[i..]).ok_or_else(|| {
                    MailError::Protocol("unterminated quoted string in notification".into())
                })?;
                i = s.len() - remainder.len();
                continue;
            }
            b'(' => {
                depth += 1;
                if depth > 32 {
                    return proto("notification list nesting exceeds the depth cap");
                }
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((s[1..i].to_string(), s[i + 1..].trim_start()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    proto("unbalanced parenthesised list in notification")
}

fn take_string(s: &str) -> MailResult<(String, &str)> {
    let s = s.trim_start();
    if s.starts_with('"') {
        let (value, remainder) = parse_quoted(s).ok_or_else(|| {
            MailError::Protocol("unterminated quoted string in notification".into())
        })?;
        Ok((value, remainder.trim_start()))
    } else {
        let (atom, tail) = take_atom(s);
        if atom.is_empty() {
            return proto("expected a string in notification");
        }
        Ok((atom.to_string(), tail))
    }
}

fn parse_list_notification(rest: &str) -> MailResult<NotifyNotification> {
    let (flags_text, rest) = take_paren(rest.trim_start())?;
    let flags: Vec<String> = flags_text
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    if flags.len() > 64 {
        return proto("LIST notification carries too many flags");
    }
    let rest = rest.trim_start();
    let (delimiter, rest) = if rest.to_ascii_uppercase().starts_with("NIL") {
        (None, rest[3..].trim_start())
    } else {
        let (delim, tail) = take_string(rest)?;
        (Some(delim), tail)
    };
    let (mailbox, _tail) = take_string(rest)?;
    if mailbox.len() > MAX_NOTIFY_MAILBOX_BYTES {
        return proto("LIST notification mailbox name exceeds the cap");
    }
    Ok(NotifyNotification::List {
        flags,
        delimiter,
        mailbox,
    })
}

fn parse_status_notification(rest: &str) -> MailResult<NotifyNotification> {
    let (mailbox, rest) = take_string(rest)?;
    if mailbox.len() > MAX_NOTIFY_MAILBOX_BYTES {
        return proto("STATUS notification mailbox name exceeds the cap");
    }
    let (inner, _tail) = take_paren(rest.trim_start())?;
    let tokens: Vec<&str> = inner.split_whitespace().collect();
    if tokens.len() % 2 != 0 {
        return proto("STATUS notification items are not name/value pairs");
    }
    if tokens.len() / 2 > 64 {
        return proto("STATUS notification carries too many items");
    }
    let mut items = Vec::new();
    for pair in tokens.chunks_exact(2) {
        let value: u64 = pair[1].parse().map_err(|_| {
            MailError::Protocol(format!(
                "STATUS item {} value {:?} is not a number",
                pair[0], pair[1]
            ))
        })?;
        items.push((pair[0].to_ascii_uppercase(), value));
    }
    Ok(NotifyNotification::Status { mailbox, items })
}

fn parse_metadata_notification(rest: &str) -> MailResult<NotifyNotification> {
    let (mailbox, rest) = take_string(rest)?;
    if mailbox.len() > MAX_NOTIFY_MAILBOX_BYTES {
        return proto("METADATA notification mailbox name exceeds the cap");
    }
    let (inner, _tail) = take_paren(rest.trim_start())?;
    let mut entries = Vec::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let (name, tail) = take_string(rest)?;
        let tail = tail.trim_start();
        let (value, tail) = if tail.to_ascii_uppercase().starts_with("NIL") {
            (None, tail[3..].trim_start())
        } else {
            let (value, tail) = take_string(tail)?;
            if value.len() > 64 * 1024 {
                return proto("METADATA notification value exceeds the cap");
            }
            (Some(value), tail)
        };
        entries.push((name, value));
        if entries.len() > 256 {
            return proto("METADATA notification carries too many entries");
        }
        rest = tail.trim_start();
    }
    Ok(NotifyNotification::Metadata { mailbox, entries })
}

// ------------------------------------------------------------ client

/// What one `NOTIFY SET` came back with: the initial
/// untagged notifications (STATUS/LIST/EXISTS...) parsed,
/// plus any untagged lines that could not be parsed,
/// preserved verbatim (capped) instead of failing the
/// whole command after the server already applied it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotifySetOutcome {
    pub notifications: Vec<NotifyNotification>,
    pub unparsed: Vec<String>,
}

impl<T: Transport> ImapClient<T> {
    pub fn supports_notify(&self) -> bool {
        self.has_cap("NOTIFY")
    }

    fn require_notify_cap(&mut self) -> MailResult<()> {
        if self.capabilities().is_empty() {
            let _ = self.capability();
        }
        if !self.capabilities().is_empty() && !self.has_cap("NOTIFY") {
            return Err(MailError::Unsupported(
                "server does not advertise IMAP NOTIFY; fall back to IDLE plus polling".into(),
            ));
        }
        Ok(())
    }

    /// `NOTIFY SET [STATUS] (group ...)` (RFC 5465
    /// section 4.1). Replaces any previous NOTIFY
    /// subscription on this connection. The request is
    /// validated locally first; an invalid request or an
    /// unadvertised extension sends nothing.
    pub fn notify_set(&mut self, request: &NotifyRequest) -> MailResult<NotifySetOutcome> {
        let wire = request.to_wire()?;
        self.require_notify_cap()?;
        let lines = self.command(&wire, None)?;
        let mut outcome = NotifySetOutcome::default();
        for line in &lines {
            match parse_notification(&line.text) {
                Ok(Some(notification)) => {
                    if outcome.notifications.len() >= MAX_NOTIFY_INITIAL_NOTIFICATIONS {
                        return proto(
                            "NOTIFY SET initial notifications exceed the cap; resync instead",
                        );
                    }
                    outcome.notifications.push(notification);
                }
                Ok(None) => {}
                Err(_) => {
                    if outcome.unparsed.len() < 64 {
                        outcome.unparsed.push(line.text.clone());
                    }
                }
            }
        }
        Ok(outcome)
    }

    /// `NOTIFY NONE` (RFC 5465 section 4.1): clear the
    /// subscription; the connection returns to
    /// selected-mailbox-only updates.
    pub fn notify_none(&mut self) -> MailResult<()> {
        self.require_notify_cap()?;
        self.command("NOTIFY NONE", None)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::{self, Cursor, Read, Write};
    use std::rc::Rc;

    struct MockTransport {
        incoming: Cursor<Vec<u8>>,
        written: Rc<RefCell<Vec<u8>>>,
    }
    impl Read for MockTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.incoming.read(buf)
        }
    }
    impl Write for MockTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Transport for MockTransport {
        fn is_encrypted(&self) -> bool {
            true
        }
        fn start_tls(&mut self, _host: &str) -> MailResult<()> {
            Ok(())
        }
    }

    fn client(script: &str) -> (ImapClient<MockTransport>, Rc<RefCell<Vec<u8>>>) {
        let written = Rc::new(RefCell::new(Vec::new()));
        let transport = MockTransport {
            incoming: Cursor::new(script.as_bytes().to_vec()),
            written: written.clone(),
        };
        (ImapClient::new(transport).unwrap(), written)
    }
    fn sent(written: &Rc<RefCell<Vec<u8>>>) -> String {
        String::from_utf8(written.borrow().clone()).unwrap()
    }

    const GREETING: &str = "* OK [CAPABILITY IMAP4rev1 NOTIFY IDLE] ready\r\n";

    #[test]
    fn notify_wire_rendering_rfc_examples() {
        // RFC 5465 section 4.1 style examples.
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Personal,
                vec![NotifyEvent::message_new(&["UID", "FLAGS"])],
            )],
        };
        assert_eq!(
            req.to_wire().unwrap(),
            "NOTIFY SET (personal (MessageNew (UID FLAGS)))"
        );
        let req = NotifyRequest {
            status: true,
            groups: vec![
                NotifyGroup::new(
                    NotifyFilter::Selected,
                    vec![
                        NotifyEvent::message_new(&[
                            "UID",
                            "FLAGS",
                            "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]",
                        ]),
                        NotifyEvent::new(NotifyEventKind::MessageExpunge),
                    ],
                ),
                NotifyGroup::new(
                    NotifyFilter::Subtree(vec!["INBOX".into(), "Archive".into()]),
                    vec![NotifyEvent::new(NotifyEventKind::MailboxName)],
                ),
                NotifyGroup::new(
                    NotifyFilter::Mailboxes(vec!["Sent Items".into()]),
                    vec![NotifyEvent::flag_change(&["UID", "FLAGS"])],
                ),
            ],
        };
        assert_eq!(
            req.to_wire().unwrap(),
            "NOTIFY SET STATUS (selected (MessageNew (UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]) MessageExpunge)) (subtree (\"INBOX\" \"Archive\") (MailboxName)) (mailboxes \"Sent Items\" (FlagChange (UID FLAGS)))"
        );
        // Empty event list is legal wire (filter off).
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(NotifyFilter::Subscribed, vec![])],
        };
        assert_eq!(req.to_wire().unwrap(), "NOTIFY SET (subscribed ())");
        // personal_watch is valid as shipped.
        NotifyRequest::personal_watch().validate().unwrap();
        // Vendor events render by name; unknown names parse
        // to Vendor only as safe atoms.
        assert_eq!(
            NotifyEventKind::parse("X-CustomThing").unwrap(),
            NotifyEventKind::Vendor("X-CustomThing".into())
        );
        assert_eq!(
            NotifyEventKind::parse("messagenew").unwrap(),
            NotifyEventKind::MessageNew
        );
        assert!(NotifyEventKind::parse("bad name").is_err());
        assert!(NotifyEventKind::parse("bad)").is_err());
    }

    #[test]
    fn notify_validation_refuses_by_name() {
        let bad = |req: NotifyRequest| req.validate().unwrap_err().to_string();
        assert!(bad(NotifyRequest::default()).contains("at least one event group"));
        // Duplicate group, selected+selected-delayed.
        let req = NotifyRequest {
            status: false,
            groups: vec![
                NotifyGroup::new(NotifyFilter::Personal, vec![]),
                NotifyGroup::new(NotifyFilter::Personal, vec![]),
            ],
        };
        assert!(bad(req).contains("repeats the personal"));
        let req = NotifyRequest {
            status: false,
            groups: vec![
                NotifyGroup::new(NotifyFilter::Selected, vec![]),
                NotifyGroup::new(NotifyFilter::SelectedDelayed, vec![]),
            ],
        };
        assert!(bad(req).contains("cannot combine selected"));
        // Metadata/name events forbidden on selected.
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Selected,
                vec![NotifyEvent::new(NotifyEventKind::MailboxName)],
            )],
        };
        assert!(bad(req).contains("not allowed on the selected"));
        // Duplicate event / mailbox / fetch att; missing UID;
        // atts on the wrong event; unknown att; bad section.
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Personal,
                vec![
                    NotifyEvent::new(NotifyEventKind::MessageExpunge),
                    NotifyEvent::new(NotifyEventKind::MessageExpunge),
                ],
            )],
        };
        assert!(bad(req).contains("repeats event MessageExpunge"));
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Mailboxes(vec!["INBOX".into(), "INBOX".into()]),
                vec![],
            )],
        };
        assert!(bad(req).contains("repeats mailbox"));
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Personal,
                vec![NotifyEvent::message_new(&["FLAGS"])],
            )],
        };
        assert!(bad(req).contains("must include UID"));
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Personal,
                vec![NotifyEvent {
                    kind: NotifyEventKind::MessageExpunge,
                    fetch_atts: vec!["UID".into()],
                }],
            )],
        };
        assert!(bad(req).contains("cannot carry fetch attributes"));
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Personal,
                vec![NotifyEvent::message_new(&["UID", "WIDGET"])],
            )],
        };
        assert!(bad(req).contains("WIDGET is not a recognised"));
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Personal,
                vec![NotifyEvent::message_new(&["UID", "BODY[HEADER.FIELDS ()]"])],
            )],
        };
        assert!(bad(req).contains("header list"));
        // Injection in a mailbox name is refused, not quoted away.
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Mailboxes(vec!["INBOX\r\nA001 LOGOUT".into()]),
                vec![],
            )],
        };
        assert!(req.validate().is_err());
        // normalized() dedupes events/mailboxes/atts, first wins.
        let req = NotifyRequest {
            status: false,
            groups: vec![NotifyGroup::new(
                NotifyFilter::Mailboxes(vec!["INBOX".into(), "INBOX".into()]),
                vec![
                    NotifyEvent::message_new(&["UID", "FLAGS", "flags"]),
                    NotifyEvent::message_new(&["UID"]),
                ],
            )],
        };
        let norm = req.normalized();
        norm.validate().unwrap();
        assert_eq!(norm.groups[0].events.len(), 1);
        assert_eq!(norm.groups[0].events[0].fetch_atts, vec!["UID", "FLAGS"]);
        // may_cover: server-defined filters are None, never guessed.
        assert_eq!(NotifyFilter::Personal.may_cover("INBOX", None), None);
        assert_eq!(
            NotifyFilter::Subtree(vec!["INBOX".into()]).may_cover("INBOX.Receipts", None),
            Some(true)
        );
        assert_eq!(
            NotifyFilter::Subtree(vec!["INBOX".into()]).may_cover("INBOX2", None),
            Some(false)
        );
        assert_eq!(
            NotifyFilter::Selected.may_cover("INBOX", Some("INBOX")),
            Some(true)
        );
        assert_eq!(NotifyFilter::Selected.may_cover("INBOX", None), None);
    }

    #[test]
    fn notification_parsing_all_kinds_and_hostile() {
        assert_eq!(
            parse_notification("* OK [NOTIFICATIONOVERFLOW] too many").unwrap(),
            Some(NotifyNotification::Overflow)
        );
        assert!(NotifyNotification::Overflow.requires_resync());
        assert_eq!(
            parse_notification("* 23 EXISTS").unwrap(),
            Some(NotifyNotification::Exists(23))
        );
        assert_eq!(
            parse_notification("* 2 EXPUNGE").unwrap(),
            Some(NotifyNotification::Expunge(2))
        );
        assert_eq!(
            parse_notification("* VANISHED (EARLIER) 100:105,107").unwrap(),
            Some(NotifyNotification::Vanished {
                earlier: true,
                uid_set: "100:105,107".into()
            })
        );
        assert_eq!(
            parse_notification(
                "* 5 FETCH (UID 44 FLAGS (\\Seen \\Flagged) MODSEQ (12345) RFC822.SIZE 678)"
            )
            .unwrap(),
            Some(NotifyNotification::Fetch {
                seq: 5,
                uid: Some(44),
                flags: vec!["\\Seen".into(), "\\Flagged".into()],
                modseq: Some(12345),
                other_items: vec!["RFC822.SIZE 678".into()],
            })
        );
        assert_eq!(
            parse_notification("* LIST (\\HasNoChildren \\Subscribed) \"/\" \"INBOX.Receipts\"")
                .unwrap(),
            Some(NotifyNotification::List {
                flags: vec!["\\HasNoChildren".into(), "\\Subscribed".into()],
                delimiter: Some("/".into()),
                mailbox: "INBOX.Receipts".into(),
            })
        );
        assert_eq!(
            parse_notification("* LIST (\\NonExistent) NIL \"Old Folder\"").unwrap(),
            Some(NotifyNotification::List {
                flags: vec!["\\NonExistent".into()],
                delimiter: None,
                mailbox: "Old Folder".into(),
            })
        );
        assert_eq!(
            parse_notification(
                "* STATUS \"INBOX\" (MESSAGES 23 UNSEEN 4 UIDNEXT 100 UIDVALIDITY 7 HIGHESTMODSEQ 99 X-CUSTOM 1)"
            )
            .unwrap(),
            Some(NotifyNotification::Status {
                mailbox: "INBOX".into(),
                items: vec![
                    ("MESSAGES".into(), 23),
                    ("UNSEEN".into(), 4),
                    ("UIDNEXT".into(), 100),
                    ("UIDVALIDITY".into(), 7),
                    ("HIGHESTMODSEQ".into(), 99),
                    ("X-CUSTOM".into(), 1),
                ],
            })
        );
        assert_eq!(
            parse_notification(
                "* METADATA \"INBOX\" (/shared/comment \"team\" /private/color NIL)"
            )
            .unwrap(),
            Some(NotifyNotification::Metadata {
                mailbox: "INBOX".into(),
                entries: vec![
                    ("/shared/comment".into(), Some("team".into())),
                    ("/private/color".into(), None),
                ],
            })
        );
        // Unknown untagged preserved; tagged/empty are None.
        assert_eq!(
            parse_notification("* OK [UIDVALIDITY 7] ok").unwrap(),
            Some(NotifyNotification::OkCode("UIDVALIDITY 7".into()))
        );
        assert_eq!(
            parse_notification("* X-WIDGET spinning").unwrap(),
            Some(NotifyNotification::Other("* X-WIDGET spinning".into()))
        );
        assert_eq!(parse_notification("a001 OK done").unwrap(), None);
        assert_eq!(parse_notification("").unwrap(), None);
        // Hostile lines refused by name, never panics.
        assert!(parse_notification("* 99999999999999999999999999 EXISTS").is_err());
        assert!(parse_notification("* 5 FETCH (UID notanumber)").is_err());
        assert!(parse_notification("* 5 FETCH (FLAGS (\\Seen)").is_err());
        assert!(parse_notification("* STATUS \"INBOX\" (MESSAGES many)").is_err());
        assert!(parse_notification("* STATUS \"INBOX\" (MESSAGES)").is_err());
        assert!(parse_notification("* VANISHED 1;DROP").is_err());
        assert!(parse_notification("* LIST (\\Seen) \"/\" \"unterminated").is_err());
        // Prefix/mutation sweep never panics.
        let samples = [
            "* OK [NOTIFICATIONOVERFLOW] x",
            "* 5 FETCH (UID 44 FLAGS (\\Seen) MODSEQ (9) BODY[HEADER] \"a)b\")",
            "* LIST (\\HasChildren) \"/\" \"INBOX\"",
            "* STATUS \"INBOX\" (MESSAGES 1 UNSEEN 0)",
            "* METADATA \"INBOX\" (/shared/comment \"x\")",
            "* VANISHED (EARLIER) 1:9",
        ];
        for sample in samples {
            for end in 0..=sample.len() {
                if sample.is_char_boundary(end) {
                    let _ = parse_notification(&sample[..end]);
                }
            }
            let mut mutated = sample.as_bytes().to_vec();
            for i in 0..mutated.len() {
                let orig = mutated[i];
                mutated[i] = b'(';
                let _ = parse_notification(&String::from_utf8_lossy(&mutated));
                mutated[i] = b'"';
                let _ = parse_notification(&String::from_utf8_lossy(&mutated));
                mutated[i] = orig;
            }
        }
    }

    #[test]
    fn notify_mock_wire_set_none_and_capability_refusal() {
        let script = format!(
            "{GREETING}\
             * STATUS \"INBOX\" (MESSAGES 23 UNSEEN 4)\r\n\
             * LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
             * 23 EXISTS\r\n\
             a001 OK NOTIFY done\r\n\
             a002 OK cleared\r\n"
        );
        let (mut c, written) = client(&script);
        assert!(c.supports_notify());
        let outcome = c.notify_set(&NotifyRequest::personal_watch()).unwrap();
        assert_eq!(outcome.notifications.len(), 3);
        assert!(matches!(
            outcome.notifications[0],
            NotifyNotification::Status { .. }
        ));
        assert!(outcome.unparsed.is_empty());
        c.notify_none().unwrap();
        assert_eq!(
            sent(&written),
            "a001 NOTIFY SET STATUS (personal (MessageNew (UID FLAGS ENVELOPE INTERNALDATE) MessageExpunge FlagChange (UID FLAGS) MailboxName SubscriptionChange))\r\n\
             a002 NOTIFY NONE\r\n"
        );
        // Unadvertised NOTIFY: refused locally, nothing sent.
        let script = "* OK [CAPABILITY IMAP4rev1 IDLE] ready\r\n";
        let (mut c, written) = client(script);
        assert!(!c.supports_notify());
        let err = c
            .notify_set(&NotifyRequest::personal_watch())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not advertise IMAP NOTIFY"), "{err}");
        assert!(c.notify_none().is_err());
        assert_eq!(sent(&written), "");
        // Invalid request also sends nothing, even with the cap.
        let (mut c, written) = client(GREETING);
        assert!(c.notify_set(&NotifyRequest::default()).is_err());
        assert_eq!(sent(&written), "");
    }
}
