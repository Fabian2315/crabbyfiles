//! Mail Leap-30: mailing-list actions (RFC 2369 / 2919 /
//! 8058), Autocrypt Level 1 assessment surface, and compose
//! crypto readiness + sign/encrypt planning.
//!
//! What already existed and is reused, not duplicated:
//! `List-Unsubscribe` / `List-Id` storage and mailto/https
//! unsubscribe parsing (`interop`), Autocrypt header
//! build/parse, peer harvesting with gossip, the Level 1
//! encryption recommendation and PGP/MIME compose
//! (`openpgp`, `pgp_surface`), and S/MIME CMS assessment
//! (`smime`, signature verification only).
//!
//! What this module adds:
//! * `List-Post` / `List-Help` / `List-Subscribe` parsing and
//!   a unified mailing-list assessment with per-action plans.
//!   One-click unsubscribe (RFC 8058) is planned as an exact
//!   POST (host shown, body fixed) and is only ever sent by
//!   a live session after an explicit user confirmation;
//!   this module performs no network I/O, never follows an
//!   http target, and never unsubscribes automatically.
//! * Autocrypt header summarisation (fingerprint, user IDs,
//!   created/expiry, revoked, secret-material refusal),
//!   gossip collection for group mail, peer staleness, and
//!   per-recipient compose readiness. A harvested key is
//!   never presented as trusted.
//! * A per-recipient S/MIME-certificate / PGP-key readiness
//!   matrix, a sign-only vs encrypt+sign decision, explicit
//!   plaintext-downgrade warnings, a memory-hole style
//!   subject-protection header plan, and secret-free draft
//!   crypto state. PGP signing/encryption runs through the
//!   existing verified compose path; S/MIME compose has no
//!   verified signing path in this crate, so S/MIME rows are
//!   labelled plan-only, never faked.

use crate::openpgp::{parse_autocrypt_header, parse_keys, KeyTrust, Keyring};
use crate::pgp_surface::{encryption_recommendation, AutocryptPeers, EncryptionRecommendation};
use crate::{is_valid_email, Message};

pub const MAX_LIST_TARGETS: usize = 16;
const MAX_LIST_HEADER_BYTES: usize = 4096;

// ------------------------------------------------------------ mailing lists

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListActionKind {
    Post,
    Help,
    Subscribe,
    Unsubscribe,
}

impl ListActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ListActionKind::Post => "post",
            ListActionKind::Help => "help",
            ListActionKind::Subscribe => "subscribe",
            ListActionKind::Unsubscribe => "unsubscribe",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ListActionKind::Post => "Post to list",
            ListActionKind::Help => "List help",
            ListActionKind::Subscribe => "Subscribe",
            ListActionKind::Unsubscribe => "Unsubscribe",
        }
    }
    fn header_name(self) -> &'static str {
        match self {
            ListActionKind::Post => "List-Post",
            ListActionKind::Help => "List-Help",
            ListActionKind::Subscribe => "List-Subscribe",
            ListActionKind::Unsubscribe => "List-Unsubscribe",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListTarget {
    pub kind: ListActionKind,
    /// The target exactly as written inside the angle
    /// brackets (or the bare value), bounded and control-free.
    pub raw: String,
    /// Lowercase scheme: `mailto`, `https`, `http`, or other.
    pub scheme: String,
    /// Host for http(s) targets, address for mailto targets.
    pub host_or_address: String,
    /// Decoded mailto subject, when present.
    pub mailto_subject: Option<String>,
    /// Decoded mailto body, when present (bounded).
    pub mailto_body: Option<String>,
    /// True only for mailto with a valid address and https
    /// with a host. http and exotic schemes are shown for
    /// honesty but never actionable.
    pub actionable: bool,
    pub warning: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailingListInfo {
    /// Human description from `List-Id` (before the brackets).
    pub description: Option<String>,
    /// The list identifier inside `List-Id` brackets.
    pub list_id: Option<String>,
    pub targets: Vec<ListTarget>,
    /// RFC 8058 `List-Unsubscribe-Post: List-Unsubscribe=One-Click`.
    pub one_click: bool,
    pub warnings: Vec<String>,
}

impl MailingListInfo {
    pub fn is_mailing_list(&self) -> bool {
        self.list_id.is_some() || !self.targets.is_empty()
    }
    pub fn targets_of(&self, kind: ListActionKind) -> Vec<&ListTarget> {
        self.targets.iter().filter(|t| t.kind == kind).collect()
    }
    pub fn summary(&self) -> String {
        if !self.is_mailing_list() {
            return "No mailing-list headers on this message".into();
        }
        let name = self
            .description
            .clone()
            .or_else(|| self.list_id.clone())
            .unwrap_or_else(|| "Mailing list".into());
        format!(
            "{name}: {} list action target(s){}",
            self.targets.len(),
            if self.one_click {
                ", one-click unsubscribe offered"
            } else {
                ""
            }
        )
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Split an RFC 2369 header value into targets. Targets are
/// angle-bracketed and may contain commas in queries, so
/// bracket splitting wins; a bare comma list is the fallback.
/// `List-Post: NO` (posting not allowed) yields no target and
/// a warning, per RFC 2369 section 3.4.
fn split_targets(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = raw;
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>') else {
            break;
        };
        parts.push(rest[open + 1..open + close].trim().to_string());
        rest = &rest[open + close + 1..];
        if parts.len() >= MAX_LIST_TARGETS {
            return parts;
        }
    }
    if parts.is_empty() {
        parts = raw
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .take(MAX_LIST_TARGETS)
            .collect();
    }
    parts
}

fn parse_target(kind: ListActionKind, raw: &str) -> ListTarget {
    let raw: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(1024)
        .collect::<String>()
        .trim()
        .to_string();
    let lower = raw.to_ascii_lowercase();
    let scheme = lower
        .split(':')
        .next()
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        })
        .unwrap_or("")
        .to_string();
    let mut host_or_address = String::new();
    let mut mailto_subject = None;
    let mut mailto_body = None;
    let mut actionable = false;
    let mut warning = None;
    match scheme.as_str() {
        "mailto" => {
            let rest = &raw[7.min(raw.len())..];
            let (address, query) = match rest.split_once('?') {
                Some((a, q)) => (a, Some(q)),
                None => (rest, None),
            };
            let address = percent_decode(address);
            if let Some(query) = query {
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        match k.to_ascii_lowercase().as_str() {
                            "subject" => mailto_subject = Some(percent_decode(v)),
                            "body" => {
                                mailto_body = Some(percent_decode(v).chars().take(2000).collect())
                            }
                            _ => {}
                        }
                    }
                }
            }
            host_or_address = address.clone();
            if is_valid_email(&address) {
                actionable = true;
            } else {
                warning = Some(format!("mailto target {address:?} is not a valid address"));
            }
        }
        "https" | "http" => {
            let after = raw.split("://").nth(1).unwrap_or("");
            let authority = after.split(['/', '?', '#']).next().unwrap_or("");
            // Strip any userinfo: the host shown for the
            // confirm dialog must be the real destination.
            let hostport = authority.rsplit('@').next().unwrap_or(authority);
            let host = hostport
                .split(':')
                .next()
                .unwrap_or("")
                .trim_matches(['[', ']'])
                .to_ascii_lowercase();
            host_or_address = host.clone();
            if raw.chars().any(|c| c.is_whitespace()) {
                warning = Some("URL contains whitespace; refused".into());
            } else if host.is_empty() || !host.contains('.') && host != "localhost" {
                warning = Some(format!("URL host {host:?} is not a plausible host"));
            } else if scheme == "http" {
                warning = Some(
                    "plain http target: shown for honesty, never followed or posted to".into(),
                );
            } else {
                actionable = true;
            }
            if authority.contains('@') {
                let note = "URL carries userinfo; the real host is shown separately";
                warning = Some(match warning {
                    Some(w) => format!("{w}; {note}"),
                    None => note.into(),
                });
            }
        }
        "" => {
            warning = Some("target has no scheme; refused".into());
        }
        other => {
            warning = Some(format!("scheme {other:?} is not offered for list actions"));
        }
    }
    ListTarget {
        kind,
        raw,
        scheme,
        host_or_address,
        mailto_subject,
        mailto_body,
        actionable,
        warning,
    }
}

fn parse_list_id(raw: &str) -> (Option<String>, Option<String>) {
    let raw = raw.trim();
    if let (Some(open), Some(close)) = (raw.find('<'), raw.rfind('>')) {
        if close > open {
            let id: String = raw[open + 1..close]
                .chars()
                .filter(|c| !c.is_control() && !c.is_whitespace())
                .take(512)
                .collect();
            let desc: String = raw[..open]
                .trim()
                .trim_matches('"')
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
                .trim()
                .to_string();
            return (
                if desc.is_empty() { None } else { Some(desc) },
                if id.is_empty() { None } else { Some(id) },
            );
        }
    }
    let id: String = raw
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(512)
        .collect();
    (None, if id.is_empty() { None } else { Some(id) })
}

/// Assess every mailing-list header stored on a message.
/// Pure parsing: nothing is fetched, followed, or sent.
pub fn assess_mailing_list(msg: &Message) -> MailingListInfo {
    let mut info = MailingListInfo {
        one_click: msg.list_unsubscribe_post,
        ..MailingListInfo::default()
    };
    if let Some(raw) = &msg.list_id {
        let (desc, id) = parse_list_id(raw);
        info.description = desc;
        info.list_id = id;
    }
    for (kind, raw) in [
        (ListActionKind::Post, &msg.list_post),
        (ListActionKind::Help, &msg.list_help),
        (ListActionKind::Subscribe, &msg.list_subscribe),
        (ListActionKind::Unsubscribe, &msg.list_unsubscribe),
    ] {
        let Some(raw) = raw else { continue };
        if raw.len() > MAX_LIST_HEADER_BYTES {
            info.warnings.push(format!(
                "{} header exceeds {MAX_LIST_HEADER_BYTES} bytes; ignored",
                kind.header_name()
            ));
            continue;
        }
        if kind == ListActionKind::Post && raw.trim().eq_ignore_ascii_case("NO") {
            info.warnings
                .push("List-Post: NO - posting to this list is not allowed".into());
            continue;
        }
        for part in split_targets(raw) {
            if info.targets.len() >= MAX_LIST_TARGETS * 4 {
                info.warnings
                    .push("too many list targets; the rest were ignored".into());
                break;
            }
            let target = parse_target(kind, &part);
            if let Some(w) = &target.warning {
                info.warnings.push(format!("{}: {w}", kind.header_name()));
            }
            info.targets.push(target);
        }
    }
    if info.one_click
        && !info
            .targets_of(ListActionKind::Unsubscribe)
            .iter()
            .any(|t| t.scheme == "https" && t.actionable)
    {
        info.warnings.push(
            "List-Unsubscribe-Post claims one-click but no actionable https unsubscribe target is present"
                .into(),
        );
    }
    info
}

/// The exact RFC 8058 one-click POST, planned but not sent.
/// Live sending is session-gated in the GUI and only ever
/// happens after the user confirms the exact host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneClickPlan {
    pub url: String,
    pub host: String,
    pub method: &'static str,
    pub content_type: &'static str,
    pub body: &'static str,
    pub requires_confirm: bool,
    /// Honest state label: this plan has not been sent.
    pub state_label: &'static str,
}

impl OneClickPlan {
    pub fn summary(&self) -> String {
        format!(
            "POST {} to {} (host {}) with body {:?}; not sent - a live session sends only after you confirm this exact host",
            self.content_type, self.url, self.host, self.body
        )
    }
    /// The wire request a confirmed live session would send.
    /// No cookies, no credentials, no referrer.
    pub fn request_text(&self) -> String {
        format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.url,
            self.host,
            self.content_type,
            self.body.len(),
            self.body
        )
    }
}

pub fn plan_one_click_unsubscribe(info: &MailingListInfo) -> Option<OneClickPlan> {
    if !info.one_click {
        return None;
    }
    let target = info
        .targets_of(ListActionKind::Unsubscribe)
        .into_iter()
        .find(|t| t.scheme == "https" && t.actionable)?;
    Some(OneClickPlan {
        url: target.raw.clone(),
        host: target.host_or_address.clone(),
        method: "POST",
        content_type: "application/x-www-form-urlencoded",
        body: "List-Unsubscribe=One-Click",
        requires_confirm: true,
        state_label: "planned only; live send is session-gated and needs explicit confirmation",
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListActionPlan {
    pub kind: ListActionKind,
    pub label: String,
    pub target: String,
    pub host_or_address: String,
    pub actionable: bool,
    pub requires_confirm: bool,
    pub note: String,
}

/// One plan row per target, in banner order (post, help,
/// subscribe, unsubscribe). https unsubscribe rows always
/// require confirmation; mailto rows compose a draft the
/// user reviews; http/exotic rows are never actionable.
pub fn list_action_plans(info: &MailingListInfo) -> Vec<ListActionPlan> {
    let mut plans = Vec::new();
    for kind in [
        ListActionKind::Post,
        ListActionKind::Help,
        ListActionKind::Subscribe,
        ListActionKind::Unsubscribe,
    ] {
        for target in info.targets_of(kind) {
            let (requires_confirm, note) = if !target.actionable {
                (
                    false,
                    target
                        .warning
                        .clone()
                        .unwrap_or_else(|| "not actionable".into()),
                )
            } else if target.scheme == "mailto" {
                (
                    false,
                    "opens a prefilled draft you review before sending".into(),
                )
            } else if kind == ListActionKind::Unsubscribe {
                if info.one_click {
                    (
                        true,
                        format!(
                            "one-click POST to {} only after you confirm the exact host; never automatic",
                            target.host_or_address
                        ),
                    )
                } else {
                    (
                        true,
                        format!(
                            "opens {} only after confirmation; the link is never fetched automatically",
                            target.host_or_address
                        ),
                    )
                }
            } else {
                (
                    true,
                    format!(
                        "opens {} only after confirmation; never fetched automatically",
                        target.host_or_address
                    ),
                )
            };
            plans.push(ListActionPlan {
                kind,
                label: kind.label().into(),
                target: target.raw.clone(),
                host_or_address: target.host_or_address.clone(),
                actionable: target.actionable,
                requires_confirm,
                note,
            });
        }
    }
    plans
}

/// Prefilled draft for a mailto list target: (to, subject,
/// body). The user reviews and sends it themselves; nothing
/// is queued by this helper.
pub fn mailto_draft_for(
    info: &MailingListInfo,
    kind: ListActionKind,
) -> Option<(String, String, String)> {
    let target = info
        .targets_of(kind)
        .into_iter()
        .find(|t| t.scheme == "mailto" && t.actionable)?;
    let subject = target
        .mailto_subject
        .clone()
        .unwrap_or_else(|| kind.as_str().to_string());
    let body = target.mailto_body.clone().unwrap_or_else(|| match kind {
        ListActionKind::Unsubscribe => {
            "Please unsubscribe this address from the mailing list.\n".into()
        }
        ListActionKind::Subscribe => "Please subscribe this address to the mailing list.\n".into(),
        ListActionKind::Help => "Please send help information for this mailing list.\n".into(),
        ListActionKind::Post => String::new(),
    });
    Some((target.host_or_address.clone(), subject, body))
}

// ------------------------------------------------------------ Autocrypt

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocryptSummary {
    pub addr: String,
    pub prefer_encrypt_mutual: bool,
    pub fingerprint: Option<String>,
    pub user_ids: Vec<String>,
    pub created_unix: Option<i64>,
    pub expires_unix: Option<i64>,
    pub expired: bool,
    pub revoked: bool,
    /// Keydata carried secret material: refused, never stored.
    pub secret_refused: bool,
    pub via_gossip: bool,
    pub warnings: Vec<String>,
}

impl AutocryptSummary {
    pub fn summary(&self) -> String {
        format!(
            "{} prefer-encrypt={} key {}{} (unverified; presence is not trust)",
            self.addr,
            if self.prefer_encrypt_mutual {
                "mutual"
            } else {
                "nopreference"
            },
            self.fingerprint.as_deref().unwrap_or("unparseable"),
            if self.via_gossip { " via gossip" } else { "" }
        )
    }
}

/// Summarise one `Autocrypt:` / `Autocrypt-Gossip:` header
/// value. Parses the keydata for fingerprint/user IDs/
/// created/expiry; never trusts it, and secret material is
/// refused by name. No private key material is retained.
pub fn summarize_autocrypt_header(
    value: &str,
    via_gossip: bool,
    now_unix: i64,
) -> AutocryptSummary {
    let mut out = AutocryptSummary {
        addr: String::new(),
        prefer_encrypt_mutual: false,
        fingerprint: None,
        user_ids: Vec::new(),
        created_unix: None,
        expires_unix: None,
        expired: false,
        revoked: false,
        secret_refused: false,
        via_gossip,
        warnings: Vec::new(),
    };
    let header = match parse_autocrypt_header(value) {
        Ok(h) => h,
        Err(e) => {
            out.warnings.push(format!("unusable Autocrypt header: {e}"));
            return out;
        }
    };
    out.addr = header.addr.clone();
    out.prefer_encrypt_mutual = header.prefer_encrypt;
    match parse_keys(&header.keydata) {
        Ok(keys) => {
            if keys.len() != 1 {
                out.warnings.push(format!(
                    "keydata carries {} keys, expected exactly 1",
                    keys.len()
                ));
            }
            if let Some(key) = keys.first() {
                if key.has_secret() {
                    out.secret_refused = true;
                    out.warnings
                        .push("keydata contains secret material; refused and not stored".into());
                    return out;
                }
                out.fingerprint = Some(key.fingerprint_hex());
                out.user_ids = key
                    .user_ids
                    .iter()
                    .map(|u| u.text.clone())
                    .take(8)
                    .collect();
                out.created_unix = Some(i64::from(key.primary.created));
                let now32 = now_unix.clamp(0, i64::from(u32::MAX)) as u32;
                let status = key.status(now32);
                out.expires_unix = status.expires_unix.map(i64::from);
                out.expired = status.expired;
                out.revoked = status.revoked || key.trust == KeyTrust::Revoked;
                if out.expired {
                    out.warnings.push("Autocrypt key is expired".into());
                }
                if out.revoked {
                    out.warnings.push("Autocrypt key is revoked".into());
                }
                if !status.self_sig_valid {
                    out.warnings
                        .push("key self-signature does not verify".into());
                }
                if !key
                    .emails()
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&header.addr))
                {
                    out.warnings.push(format!(
                        "key has no user ID for {}; not importable for that address",
                        header.addr
                    ));
                }
            }
        }
        Err(e) => out.warnings.push(format!("keydata does not parse: {e}")),
    }
    out
}

/// Gossip summaries for group mail: only headers whose addr
/// is an actual recipient (To/Cc) of the message, matching
/// the harvest rule in `pgp_surface`.
pub fn collect_gossip_summaries(msg: &Message, now_unix: i64) -> Vec<AutocryptSummary> {
    let recipients: Vec<String> = msg
        .to
        .iter()
        .chain(&msg.cc)
        .map(|a| a.email.to_ascii_lowercase())
        .collect();
    msg.autocrypt_gossip
        .iter()
        .take(8)
        .map(|v| summarize_autocrypt_header(v, true, now_unix))
        .filter(|s| recipients.contains(&s.addr.to_ascii_lowercase()))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerFreshness {
    Fresh,
    Stale,
    /// Last-seen is in the future (clock skew / replay).
    Future,
    Unknown,
}

impl PeerFreshness {
    pub fn as_str(self) -> &'static str {
        match self {
            PeerFreshness::Fresh => "fresh",
            PeerFreshness::Stale => "stale",
            PeerFreshness::Future => "future-dated",
            PeerFreshness::Unknown => "unknown",
        }
    }
}

/// Autocrypt Level 1 staleness: a peer header older than
/// 35 days no longer counts as current preference state.
pub fn peer_freshness(last_seen_unix: i64, now_unix: i64) -> PeerFreshness {
    if last_seen_unix <= 0 {
        return PeerFreshness::Unknown;
    }
    if last_seen_unix > now_unix + 86_400 {
        return PeerFreshness::Future;
    }
    if now_unix - last_seen_unix > crate::pgp_surface::AUTOCRYPT_STALE_SECS {
        PeerFreshness::Stale
    } else {
        PeerFreshness::Fresh
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocryptRecipientRow {
    pub addr: String,
    /// mutual / nopreference / gossip-only / stale / missing
    pub state: &'static str,
    pub fingerprint: Option<String>,
    pub last_seen_unix: Option<i64>,
    pub freshness: PeerFreshness,
    pub has_usable_key: bool,
    pub warning: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocryptReadiness {
    pub rows: Vec<AutocryptRecipientRow>,
    pub recommendation: EncryptionRecommendation,
    pub own_prefer_encrypt: bool,
    pub warnings: Vec<String>,
}

impl AutocryptReadiness {
    pub fn summary(&self) -> String {
        format!(
            "{} recipient(s); {}; own prefer-encrypt={}",
            self.rows.len(),
            self.recommendation.label(),
            if self.own_prefer_encrypt {
                "mutual"
            } else {
                "nopreference"
            }
        )
    }
}

/// Per-recipient Autocrypt compose readiness. Assess-only:
/// compose never auto-encrypts silently, and a stale or
/// gossip-only key is flagged rather than trusted.
pub fn assess_autocrypt_readiness(
    recipients: &[String],
    own_prefer_encrypt: bool,
    keyring: &Keyring,
    peers: &AutocryptPeers,
    now_unix: i64,
) -> AutocryptReadiness {
    let now32 = now_unix.clamp(0, i64::from(u32::MAX)) as u32;
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for addr in recipients.iter().take(64) {
        let addr = addr.trim().to_ascii_lowercase();
        let peer = peers.peer(&addr);
        let usable = keyring.encryption_key_for(&addr, now32).is_some();
        let (state, freshness, warning) = match peer {
            None => (
                "missing",
                PeerFreshness::Unknown,
                Some(format!("no Autocrypt state for {addr}")),
            ),
            Some(p) => {
                let fresh = peer_freshness(p.last_seen_unix, now_unix);
                if fresh == PeerFreshness::Stale {
                    (
                        "stale",
                        fresh,
                        Some(format!(
                            "Autocrypt state for {addr} is stale (last seen {}); preference may have changed",
                            p.last_seen_unix
                        )),
                    )
                } else if p.via_gossip {
                    (
                        "gossip-only",
                        fresh,
                        Some(format!(
                            "key for {addr} arrived via Autocrypt-Gossip, never directly; unverified"
                        )),
                    )
                } else if p.prefer_encrypt {
                    ("mutual", fresh, None)
                } else {
                    ("nopreference", fresh, None)
                }
            }
        };
        if let Some(w) = &warning {
            warnings.push(w.clone());
        }
        if !usable {
            warnings.push(format!("no usable encryption key for {addr}"));
        }
        rows.push(AutocryptRecipientRow {
            addr,
            state,
            fingerprint: peer.map(|p| p.fingerprint.clone()),
            last_seen_unix: peer.map(|p| p.last_seen_unix),
            freshness,
            has_usable_key: usable,
            warning,
        });
    }
    let recommendation =
        encryption_recommendation(recipients, own_prefer_encrypt, keyring, peers, now32);
    AutocryptReadiness {
        rows,
        recommendation,
        own_prefer_encrypt,
        warnings,
    }
}

// ------------------------------------------------------------ compose crypto

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyReadiness {
    Present,
    Expired,
    Missing,
    Untrusted,
    Revoked,
}

impl KeyReadiness {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyReadiness::Present => "present",
            KeyReadiness::Expired => "expired",
            KeyReadiness::Missing => "missing",
            KeyReadiness::Untrusted => "untrusted",
            KeyReadiness::Revoked => "revoked",
        }
    }
    pub fn usable(self) -> bool {
        matches!(self, KeyReadiness::Present | KeyReadiness::Untrusted)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposeCryptoInput {
    pub addr: String,
    pub pgp: KeyReadiness,
    pub pgp_fingerprint: Option<String>,
    pub smime: KeyReadiness,
    pub smime_subject: Option<String>,
    pub smime_expires_unix: Option<i64>,
    /// Autocrypt prefer-encrypt for this recipient, if known.
    pub autocrypt_mutual: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComposeCryptoDecision {
    Plaintext,
    SignOnly,
    EncryptAndSign,
    /// Encryption was wanted but a recipient lacks a usable
    /// key: sending plaintext needs an explicit confirm
    /// naming those recipients.
    BlockedDowngrade,
}

impl ComposeCryptoDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            ComposeCryptoDecision::Plaintext => "plaintext",
            ComposeCryptoDecision::SignOnly => "sign-only",
            ComposeCryptoDecision::EncryptAndSign => "encrypt+sign",
            ComposeCryptoDecision::BlockedDowngrade => "blocked-downgrade",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposeCryptoPlan {
    pub decision: ComposeCryptoDecision,
    pub rows: Vec<ComposeCryptoInput>,
    pub downgrade_recipients: Vec<String>,
    pub requires_plaintext_confirm: bool,
    pub warnings: Vec<String>,
    /// Outer (visible) subject under subject protection.
    pub outer_subject: String,
    /// Inner protected headers (memory-hole style), empty
    /// when subject protection is off or not encrypting.
    pub inner_headers: Vec<(String, String)>,
    /// Honest execution label per mechanism.
    pub execution_label: String,
}

impl ComposeCryptoPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} for {} recipient(s){}; {}",
            self.decision.as_str(),
            self.rows.len(),
            if self.downgrade_recipients.is_empty() {
                String::new()
            } else {
                format!("; downgrade: {}", self.downgrade_recipients.join(", "))
            },
            self.execution_label
        )
    }
}

/// Build readiness inputs from the real keyring + Autocrypt
/// peer state. S/MIME certificates are caller-supplied
/// summaries (subject, expiry) because this crate assesses
/// CMS but holds no S/MIME certificate store; absent means
/// missing, never assumed present.
pub fn compose_crypto_inputs(
    recipients: &[String],
    keyring: &Keyring,
    peers: &AutocryptPeers,
    smime_certs: &[(String, String, Option<i64>)],
    now_unix: i64,
) -> Vec<ComposeCryptoInput> {
    let now32 = now_unix.clamp(0, i64::from(u32::MAX)) as u32;
    recipients
        .iter()
        .take(64)
        .map(|addr| {
            let addr = addr.trim().to_ascii_lowercase();
            let keys = keyring.by_email(&addr);
            let (pgp, pgp_fingerprint) = if keys.is_empty() {
                (KeyReadiness::Missing, None)
            } else if let Some(key) = keyring.encryption_key_for(&addr, now32) {
                let readiness = if key.trust == KeyTrust::Verified || key.trust == KeyTrust::Own {
                    KeyReadiness::Present
                } else {
                    KeyReadiness::Untrusted
                };
                (readiness, Some(key.fingerprint_hex()))
            } else if keys.iter().any(|k| k.status(now32).revoked) {
                (KeyReadiness::Revoked, Some(keys[0].fingerprint_hex()))
            } else {
                (KeyReadiness::Expired, Some(keys[0].fingerprint_hex()))
            };
            let cert = smime_certs
                .iter()
                .find(|(a, _, _)| a.eq_ignore_ascii_case(&addr));
            let (smime, smime_subject, smime_expires_unix) = match cert {
                None => (KeyReadiness::Missing, None, None),
                Some((_, subject, expiry)) => {
                    let readiness = match expiry {
                        Some(exp) if *exp < now_unix => KeyReadiness::Expired,
                        _ => KeyReadiness::Untrusted,
                    };
                    (readiness, Some(subject.clone()), *expiry)
                }
            };
            ComposeCryptoInput {
                autocrypt_mutual: peers.peer(&addr).map(|p| p.prefer_encrypt),
                addr,
                pgp,
                pgp_fingerprint,
                smime,
                smime_subject,
                smime_expires_unix,
            }
        })
        .collect()
}

/// Sign/encrypt decision + downgrade + subject-protection
/// plan. Plan/assess only at this layer: any send-affecting
/// change is always-confirm in the GUI/agent surface, and
/// plaintext after a downgrade needs the explicit confirm
/// this plan flags.
#[allow(clippy::too_many_arguments)]
pub fn plan_compose_crypto(
    rows: Vec<ComposeCryptoInput>,
    want_sign: bool,
    want_encrypt: bool,
    own_signing_ready: bool,
    subject: &str,
    protect_subject: bool,
    downgrade_confirmed_for: &[String],
) -> ComposeCryptoPlan {
    let mut warnings = Vec::new();
    let mut downgrade_recipients = Vec::new();
    for row in &rows {
        if row.pgp == KeyReadiness::Untrusted {
            warnings.push(format!(
                "PGP key for {} is present but unverified",
                row.addr
            ));
        }
        if row.smime == KeyReadiness::Untrusted {
            warnings.push(format!(
                "S/MIME certificate for {} is present but its chain is not validated (plan-only)",
                row.addr
            ));
        }
        if want_encrypt && !row.pgp.usable() && !row.smime.usable() {
            downgrade_recipients.push(row.addr.clone());
        }
    }
    if want_sign && !own_signing_ready {
        warnings.push(
            "signing was requested but no unlocked own signing key is ready; the message would go unsigned"
                .into(),
        );
    }
    let all_confirmed = !downgrade_recipients.is_empty()
        && downgrade_recipients.iter().all(|a| {
            downgrade_confirmed_for
                .iter()
                .any(|c| c.eq_ignore_ascii_case(a))
        });
    let decision = if want_encrypt && !downgrade_recipients.is_empty() && !all_confirmed {
        ComposeCryptoDecision::BlockedDowngrade
    } else if want_encrypt && downgrade_recipients.is_empty() && !rows.is_empty() {
        ComposeCryptoDecision::EncryptAndSign
    } else if want_sign && own_signing_ready {
        ComposeCryptoDecision::SignOnly
    } else {
        ComposeCryptoDecision::Plaintext
    };
    if decision == ComposeCryptoDecision::BlockedDowngrade {
        warnings.push(format!(
            "encryption wanted but {} lack(s) a usable key; sending plaintext needs explicit confirmation naming them",
            downgrade_recipients.join(", ")
        ));
    }
    if all_confirmed && want_encrypt {
        warnings.push(format!(
            "plaintext downgrade explicitly confirmed for {}; the message will not be encrypted",
            downgrade_recipients.join(", ")
        ));
    }
    let encrypting = decision == ComposeCryptoDecision::EncryptAndSign;
    let (outer_subject, inner_headers) = if protect_subject && encrypting {
        (
            "...".to_string(),
            vec![
                ("Subject".to_string(), subject.to_string()),
                (
                    "Protected-Headers".to_string(),
                    "v1 (memory-hole style plan)".to_string(),
                ),
            ],
        )
    } else {
        if protect_subject && !encrypting {
            warnings.push(
                "subject protection only applies inside an encrypted part; the subject stays visible"
                    .into(),
            );
        }
        (subject.to_string(), Vec::new())
    };
    let execution_label = if encrypting || decision == ComposeCryptoDecision::SignOnly {
        "PGP sign/encrypt runs through the existing verified compose path; S/MIME compose is plan-only (no verified S/MIME signing path in this crate)"
            .into()
    } else {
        "plan only; nothing is signed, encrypted, or sent by this assessment".into()
    };
    ComposeCryptoPlan {
        requires_plaintext_confirm: decision == ComposeCryptoDecision::BlockedDowngrade,
        decision,
        rows,
        downgrade_recipients,
        warnings,
        outer_subject,
        inner_headers,
        execution_label,
    }
}

/// Secret-free draft crypto state, persisted on the draft.
/// Carries choices and confirmed downgrade addresses only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DraftCryptoState {
    /// plaintext / sign-only / encrypt+sign
    pub mode: String,
    pub protect_subject: bool,
    pub downgrade_confirmed_for: Vec<String>,
    pub updated_unix: i64,
}

impl DraftCryptoState {
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-mail draft crypto v1\n");
        out.push_str(&format!("mode={}\n", self.mode));
        out.push_str(&format!(
            "protect-subject={}\n",
            if self.protect_subject { 1 } else { 0 }
        ));
        out.push_str(&format!("updated={}\n", self.updated_unix));
        for addr in self.downgrade_confirmed_for.iter().take(64) {
            if is_valid_email(addr) {
                out.push_str(&format!(
                    "downgrade-confirmed={}\n",
                    addr.to_ascii_lowercase()
                ));
            }
        }
        out
    }
    pub fn deserialize(text: &str) -> DraftCryptoState {
        let mut state = DraftCryptoState {
            mode: "plaintext".into(),
            ..DraftCryptoState::default()
        };
        for line in text.lines().take(80) {
            if let Some(v) = line.strip_prefix("mode=") {
                if matches!(v, "plaintext" | "sign-only" | "encrypt+sign") {
                    state.mode = v.to_string();
                }
            } else if let Some(v) = line.strip_prefix("protect-subject=") {
                state.protect_subject = v == "1";
            } else if let Some(v) = line.strip_prefix("updated=") {
                state.updated_unix = v.parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("downgrade-confirmed=") {
                let addr = v.trim().to_ascii_lowercase();
                if is_valid_email(&addr) && state.downgrade_confirmed_for.len() < 64 {
                    state.downgrade_confirmed_for.push(addr);
                }
            }
            // Anything else (including anything secret-shaped)
            // is ignored on load, never echoed back.
        }
        state
    }
}

pub fn draft_crypto_state_for(plan: &ComposeCryptoPlan, now_unix: i64) -> DraftCryptoState {
    DraftCryptoState {
        mode: match plan.decision {
            ComposeCryptoDecision::EncryptAndSign => "encrypt+sign".into(),
            ComposeCryptoDecision::SignOnly => "sign-only".into(),
            _ => "plaintext".into(),
        },
        protect_subject: !plan.inner_headers.is_empty(),
        downgrade_confirmed_for: if plan.requires_plaintext_confirm {
            Vec::new()
        } else {
            plan.downgrade_recipients.clone()
        },
        updated_unix: now_unix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::generate_key;
    use crate::{Address, Flags};

    fn msg_with_list() -> Message {
        let mut m = Message {
            id: "m1".into(),
            account_id: "a".into(),
            folder_id: "inbox".into(),
            message_id_header: None,
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(Some("News"), "news@example.com"),
            to: vec![Address::new(None, "me@example.com")],
            cc: vec![Address::new(None, "peer@example.com")],
            bcc: Vec::new(),
            subject: "Weekly".into(),
            date_unix: 1_700_000_000,
            body_text: "hi".into(),
            body_html: None,
            flags: Flags::default(),
            attachments: Vec::new(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: Some(
                "<mailto:leave@lists.example.com?subject=unsubscribe%20me>, <https://lists.example.com/unsubscribe/abc?x=1,2>"
                    .into(),
            ),
            list_unsubscribe_post: true,
            list_id: Some("\"Rust Weekly\" <news.lists.example.com>".into()),
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: Some("<mailto:rust@lists.example.com>".into()),
            list_help: Some("<https://lists.example.com/help>, <mailto:help@lists.example.com>".into()),
            list_subscribe: Some("<http://lists.example.com/subscribe>".into()),
        };
        m.flags.read = true;
        m
    }

    #[test]
    fn list_headers_parse_all_kinds_and_http_is_never_actionable() {
        let info = assess_mailing_list(&msg_with_list());
        assert!(info.is_mailing_list());
        assert_eq!(info.description.as_deref(), Some("Rust Weekly"));
        assert_eq!(info.list_id.as_deref(), Some("news.lists.example.com"));
        assert_eq!(info.targets_of(ListActionKind::Post).len(), 1);
        assert_eq!(info.targets_of(ListActionKind::Help).len(), 2);
        let sub = &info.targets_of(ListActionKind::Subscribe)[0];
        assert_eq!(sub.scheme, "http");
        assert!(!sub.actionable);
        assert!(sub.warning.as_deref().unwrap().contains("never followed"));
        let plans = list_action_plans(&info);
        let unsub_https = plans
            .iter()
            .find(|p| p.kind == ListActionKind::Unsubscribe && p.target.starts_with("https"))
            .unwrap();
        assert!(unsub_https.requires_confirm);
        assert_eq!(unsub_https.host_or_address, "lists.example.com");
        let (to, subject, _) = mailto_draft_for(&info, ListActionKind::Unsubscribe).unwrap();
        assert_eq!(to, "leave@lists.example.com");
        assert_eq!(subject, "unsubscribe me");
    }

    #[test]
    fn one_click_plan_is_exact_and_never_sent() {
        let info = assess_mailing_list(&msg_with_list());
        let plan = plan_one_click_unsubscribe(&info).unwrap();
        assert_eq!(plan.host, "lists.example.com");
        assert_eq!(plan.body, "List-Unsubscribe=One-Click");
        assert!(plan.requires_confirm);
        assert!(plan
            .request_text()
            .contains("POST https://lists.example.com/unsubscribe/abc?x=1,2"));
        assert!(plan.summary().contains("not sent"));
        // No one-click header, no plan.
        let mut m = msg_with_list();
        m.list_unsubscribe_post = false;
        assert!(plan_one_click_unsubscribe(&assess_mailing_list(&m)).is_none());
        // Userinfo cannot disguise the host.
        let mut m = msg_with_list();
        m.list_unsubscribe = Some("<https://lists.example.com@evil.example.net/u>".into());
        let info = assess_mailing_list(&m);
        assert_eq!(
            plan_one_click_unsubscribe(&info).unwrap().host,
            "evil.example.net"
        );
    }

    #[test]
    fn list_post_no_and_exotic_schemes_are_refused() {
        let mut m = msg_with_list();
        m.list_post = Some("NO".into());
        m.list_help = Some("<ftp://lists.example.com/help>".into());
        let info = assess_mailing_list(&m);
        assert!(info.targets_of(ListActionKind::Post).is_empty());
        assert!(info.warnings.iter().any(|w| w.contains("List-Post: NO")));
        assert!(!info.targets_of(ListActionKind::Help)[0].actionable);
    }

    #[test]
    fn autocrypt_summary_and_gossip_and_staleness() {
        let key = generate_key("Peer", "peer@example.com", 1_700_000_000, 0).unwrap();
        let header =
            crate::openpgp::build_autocrypt_header(&key, "peer@example.com", true).unwrap();
        let s = summarize_autocrypt_header(&header, false, 1_700_100_000);
        assert_eq!(s.addr, "peer@example.com");
        assert!(s.prefer_encrypt_mutual);
        assert_eq!(
            s.fingerprint.as_deref(),
            Some(key.fingerprint_hex().as_str())
        );
        assert!(!s.secret_refused);
        assert!(s.summary().contains("unverified"));
        // Gossip only for actual recipients.
        let mut m = msg_with_list();
        m.autocrypt_gossip = vec![header.clone()];
        assert_eq!(collect_gossip_summaries(&m, 1_700_100_000).len(), 1);
        m.cc.clear();
        assert!(collect_gossip_summaries(&m, 1_700_100_000).is_empty());
        assert_eq!(
            peer_freshness(1_700_000_000, 1_700_100_000),
            PeerFreshness::Fresh
        );
        assert_eq!(
            peer_freshness(1_700_000_000, 1_700_000_000 + 40 * 86_400),
            PeerFreshness::Stale
        );
        assert_eq!(peer_freshness(0, 1_700_000_000), PeerFreshness::Unknown);
    }

    #[test]
    fn compose_crypto_matrix_downgrade_and_subject_plan() {
        let rows = vec![
            ComposeCryptoInput {
                addr: "peer@example.com".into(),
                pgp: KeyReadiness::Untrusted,
                pgp_fingerprint: Some("ABCD".into()),
                smime: KeyReadiness::Missing,
                smime_subject: None,
                smime_expires_unix: None,
                autocrypt_mutual: Some(true),
            },
            ComposeCryptoInput {
                addr: "nokey@example.com".into(),
                pgp: KeyReadiness::Missing,
                pgp_fingerprint: None,
                smime: KeyReadiness::Expired,
                smime_subject: Some("CN=nokey".into()),
                smime_expires_unix: Some(10),
                autocrypt_mutual: None,
            },
        ];
        let plan = plan_compose_crypto(rows.clone(), true, true, true, "Secret subject", true, &[]);
        assert_eq!(plan.decision, ComposeCryptoDecision::BlockedDowngrade);
        assert!(plan.requires_plaintext_confirm);
        assert_eq!(plan.downgrade_recipients, vec!["nokey@example.com"]);
        // Confirmed downgrade: sign-only, subject stays visible.
        let plan = plan_compose_crypto(
            rows.clone(),
            true,
            true,
            true,
            "Secret subject",
            true,
            &["nokey@example.com".into()],
        );
        assert_eq!(plan.decision, ComposeCryptoDecision::SignOnly);
        assert_eq!(plan.outer_subject, "Secret subject");
        // All keys usable: encrypt+sign with protected subject.
        let mut rows2 = rows;
        rows2[1].pgp = KeyReadiness::Present;
        let plan = plan_compose_crypto(rows2, true, true, true, "Secret subject", true, &[]);
        assert_eq!(plan.decision, ComposeCryptoDecision::EncryptAndSign);
        assert_eq!(plan.outer_subject, "...");
        assert!(plan
            .inner_headers
            .iter()
            .any(|(k, v)| k == "Subject" && v == "Secret subject"));
        assert!(plan.execution_label.contains("S/MIME compose is plan-only"));
        // Draft state round-trips and carries no secrets.
        let state = draft_crypto_state_for(&plan, 123);
        let text = state.serialize();
        assert!(!text.contains("Secret"));
        assert_eq!(DraftCryptoState::deserialize(&text), state);
        let hostile = DraftCryptoState::deserialize(
            "mode=encrypt+sign\npassphrase=hunter2\ndowngrade-confirmed=bad addr\n",
        );
        assert!(hostile.downgrade_confirmed_for.is_empty());
        assert!(!hostile.serialize().contains("hunter2"));
    }

    #[test]
    fn autocrypt_readiness_flags_missing_and_stale() {
        let ring = Keyring::new();
        let mut peers = AutocryptPeers::new();
        peers.peers.push(crate::AutocryptPeer {
            addr: "peer@example.com".into(),
            fingerprint: "ABCD".into(),
            prefer_encrypt: true,
            last_seen_unix: 1_600_000_000,
            via_gossip: false,
        });
        let ready = assess_autocrypt_readiness(
            &["peer@example.com".into(), "gone@example.com".into()],
            true,
            &ring,
            &peers,
            1_700_000_000,
        );
        assert_eq!(ready.rows[0].state, "stale");
        assert_eq!(ready.rows[1].state, "missing");
        assert_eq!(ready.recommendation, EncryptionRecommendation::Disable);
    }
}
