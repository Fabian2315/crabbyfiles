//! IMAP URLAUTH (RFC 4467) + IMAP URLs (RFC 5092), chief
//! lane 3, 2026-12-23: authorized-URL minting for CATENATE
//! (RFC 4469) URL parts, `GENURLAUTH`, `URLFETCH`, and
//! `RESETKEY` revocation.
//!
//! This module is the pure model: strict bounded parsing and
//! building of IMAP URLs, the URLAUTH rump/full forms,
//! `EXPIRE`, access identifiers, mechanism names, and the
//! untagged `GENURLAUTH` / `URLFETCH` / `URLMECH` response
//! shapes. The wire methods live on `ImapClient` in
//! `crate::protocol` and are capability-gated by name.
//!
//! Security posture: an authorized URL is a pawn ticket --
//! whoever holds it can redeem the named message/part subject
//! to its access identifier. Tokens are therefore redacted in
//! `Debug` and in [`ImapUrl::redacted`], never echoed in error
//! messages, and a URL carrying a password (`user:pass@`) is
//! refused by name everywhere. The owner userid in the
//! authority is *not* a credential (RFC 4467 requires it: it
//! names whose mailbox access key table mints the token).
//!
//! Honest limits: protocol layer only; no GUI surface, no
//! BURL (SMTP) submission use, and no real-server proof yet
//! (see `docs/TESTING_BACKLOG.md`). Minting is the server's
//! job -- this crate never computes or verifies a token
//! itself, it only validates the shape of what the server
//! returns against what was requested.

use crate::protocol::{MailError, MailResult};

fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}
fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}

/// Caps so a hostile server / caller cannot force unbounded
/// work through URLAUTH.
pub const MAX_IMAP_URL_LEN: usize = 2048;
pub const MAX_URLAUTH_BATCH: usize = 64;
pub const MAX_URLAUTH_TOKEN_HEX: usize = 512;
pub const MAX_URLFETCH_TOTAL_BYTES: usize = 32 * 1024 * 1024;

// ------------------------------------------------------------ access / mechanism

/// RFC 4467 authorized access identifier: who may redeem the
/// authorized URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlAuthAccess {
    /// `submit+<userid>`: message-submission entities acting
    /// on behalf of that userid only.
    Submit(String),
    /// `user+<userid>`: sessions logged in as that userid.
    User(String),
    /// `authuser`: any authenticated session.
    AuthUser,
    /// `anonymous`: any session, including anonymous. This is
    /// the unrestricted pawn ticket; planners warn on it.
    Anonymous,
}

impl UrlAuthAccess {
    pub fn as_str(&self) -> String {
        match self {
            UrlAuthAccess::Submit(u) => format!("submit+{u}"),
            UrlAuthAccess::User(u) => format!("user+{u}"),
            UrlAuthAccess::AuthUser => "authuser".into(),
            UrlAuthAccess::Anonymous => "anonymous".into(),
        }
    }
    /// Parse an access identifier. Prefixes are
    /// case-insensitive; the userid is preserved as written
    /// (percent-encoded form, as it rides in the URL).
    pub fn parse(value: &str) -> MailResult<UrlAuthAccess> {
        let lower = value.to_ascii_lowercase();
        if lower == "authuser" {
            return Ok(UrlAuthAccess::AuthUser);
        }
        if lower == "anonymous" {
            return Ok(UrlAuthAccess::Anonymous);
        }
        for (prefix, make) in [
            ("submit+", UrlAuthAccess::Submit as fn(String) -> _),
            ("user+", UrlAuthAccess::User as fn(String) -> _),
        ] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                let userid = &value[value.len() - rest.len()..];
                validate_enc_userid(userid)?;
                return Ok(make(userid.to_string()));
            }
        }
        invalid(format!(
            "unknown URLAUTH access identifier {:?}; use submit+<userid>, \
             user+<userid>, authuser, or anonymous",
            value.split('+').next().unwrap_or("")
        ))
    }
}

/// A userid as it rides in an IMAP URL (`iuserauth` /
/// `enc-user`): percent-encoded, no authority/path delimiters.
/// A raw `@`, `:`, `/`, `;`, `?`, `#`, whitespace or control
/// would let one field smuggle another, so all are refused.
pub fn validate_enc_userid(userid: &str) -> MailResult<()> {
    if userid.is_empty() || userid.len() > 255 {
        return invalid("URLAUTH userid is empty or exceeds 255 characters");
    }
    validate_pct_encoded(userid, "userid")?;
    if userid.bytes().any(|b| {
        b <= b' '
            || b == 0x7f
            || matches!(b, b'@' | b':' | b'/' | b';' | b'?' | b'#' | b'"' | b'\\')
    }) {
        return invalid("URLAUTH userid contains a delimiter or control character");
    }
    Ok(())
}

fn validate_pct_encoded(value: &str, what: &str) -> MailResult<()> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return invalid(format!("{what} contains a malformed percent-encoding"));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Validate a URLAUTH mechanism name (`INTERNAL` or a
/// registered `ALPHA / DIGIT / "-" / "."` token) and return
/// its canonical uppercase form. Mechanism names are
/// case-insensitive on the wire.
pub fn validate_mechanism(mechanism: &str) -> MailResult<String> {
    if mechanism.is_empty() || mechanism.len() > 64 {
        return invalid("URLAUTH mechanism name is empty or exceeds 64 characters");
    }
    if !mechanism
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return invalid(format!(
            "URLAUTH mechanism {mechanism:?} is not a mechanism token"
        ));
    }
    Ok(mechanism.to_ascii_uppercase())
}

// ------------------------------------------------------------ IMAP URL

/// One parsed IMAP URL (RFC 5092) with its optional URLAUTH
/// tail (RFC 4467). `mailbox` is kept percent-encoded as
/// written; use [`ImapUrl::mailbox_decoded`] for display.
/// `token` is the pawn-ticket secret: `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct ImapUrl {
    pub owner: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub mailbox: String,
    pub uid_validity: Option<u64>,
    pub uid: Option<u64>,
    pub section: Option<String>,
    pub partial: Option<(u64, u64)>,
    pub expire_unix: Option<i64>,
    pub access: Option<UrlAuthAccess>,
    pub mechanism: Option<String>,
    pub token: Option<String>,
}

impl std::fmt::Debug for ImapUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapUrl")
            .field("owner", &self.owner)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("mailbox", &self.mailbox)
            .field("uid_validity", &self.uid_validity)
            .field("uid", &self.uid)
            .field("section", &self.section)
            .field("partial", &self.partial)
            .field("expire_unix", &self.expire_unix)
            .field("access", &self.access)
            .field("mechanism", &self.mechanism)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl ImapUrl {
    /// True when this is a full authorized URL (access +
    /// mechanism + token), redeemable as-is.
    pub fn is_authorized(&self) -> bool {
        self.access.is_some() && self.mechanism.is_some() && self.token.is_some()
    }
    /// True when this is a GENURLAUTH rump: access present,
    /// mechanism/token not yet minted.
    pub fn is_rump(&self) -> bool {
        self.access.is_some() && self.mechanism.is_none() && self.token.is_none()
    }
    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.expire_unix.is_some_and(|e| now_unix > e)
    }
    pub fn mailbox_decoded(&self) -> String {
        pct_decode(&self.mailbox)
    }
    /// Canonical serialization. The token rides along: treat
    /// the result as a secret.
    pub fn to_url(&self) -> String {
        let mut out = String::from("imap://");
        if let Some(owner) = &self.owner {
            out.push_str(owner);
            out.push('@');
        }
        out.push_str(&self.host);
        if let Some(port) = self.port {
            out.push_str(&format!(":{port}"));
        }
        out.push('/');
        out.push_str(&self.mailbox);
        if let Some(v) = self.uid_validity {
            out.push_str(&format!(";UIDVALIDITY={v}"));
        }
        if let Some(uid) = self.uid {
            out.push_str(&format!("/;UID={uid}"));
        }
        if let Some(section) = &self.section {
            out.push_str(&format!("/;SECTION={section}"));
        }
        if let Some((start, len)) = self.partial {
            out.push_str(&format!(";PARTIAL={start}.{len}"));
        }
        if let Some(expire) = self.expire_unix {
            out.push_str(&format!(";EXPIRE={}", format_rfc3339_utc(expire)));
        }
        if let Some(access) = &self.access {
            out.push_str(&format!(";URLAUTH={}", access.as_str()));
            if let (Some(mech), Some(token)) = (&self.mechanism, &self.token) {
                out.push_str(&format!(":{}:{}", mech.to_ascii_lowercase(), token));
            }
        }
        out
    }
    /// Same URL with the token replaced, safe for logs,
    /// dialogs, and audit entries.
    pub fn redacted(&self) -> String {
        let mut copy = self.clone();
        if copy.token.is_some() {
            copy.token = Some("REDACTED".into());
        }
        copy.to_url()
    }
    /// The message identity two URLs must agree on for one to
    /// be the minted form of the other (everything except the
    /// mechanism/token tail; access and expiry included,
    /// compared case-insensitively where the RFC allows).
    fn same_target(&self, other: &ImapUrl) -> bool {
        self.owner.as_deref().map(str::to_ascii_lowercase)
            == other.owner.as_deref().map(str::to_ascii_lowercase)
            && self.host.eq_ignore_ascii_case(&other.host)
            && self.port == other.port
            && self.mailbox == other.mailbox
            && self.uid_validity == other.uid_validity
            && self.uid == other.uid
            && self.section.as_deref().map(str::to_ascii_uppercase)
                == other.section.as_deref().map(str::to_ascii_uppercase)
            && self.partial == other.partial
            && self.expire_unix == other.expire_unix
            && self
                .access
                .as_ref()
                .map(|a| a.as_str().to_ascii_lowercase())
                == other
                    .access
                    .as_ref()
                    .map(|a| a.as_str().to_ascii_lowercase())
    }
}

/// Parse an IMAP URL strictly. Both message forms in the
/// wild are accepted (`/INBOX;UID=42` and
/// `/INBOX/;UID=42/;SECTION=1.2`); unknown `;PARAM=` tails,
/// fragments, passwords, whitespace/controls, and malformed
/// percent-encodings are refused by name. A URLAUTH tail
/// must be last and must name a specific message (RFC 4467:
/// never a server, mailbox list, whole mailbox, or search).
pub fn parse_imap_url(url: &str) -> MailResult<ImapUrl> {
    if url.len() > MAX_IMAP_URL_LEN {
        return invalid(format!("IMAP URL exceeds {MAX_IMAP_URL_LEN} characters"));
    }
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return invalid("IMAP URL contains whitespace or control characters");
    }
    if url.contains('#') {
        return invalid("IMAP URL must not carry a fragment");
    }
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("imap://") else {
        return invalid(format!(
            "URL must be an imap:// URL, got {:?}",
            url.split(':').next().unwrap_or("")
        ));
    };
    let rest = &url[url.len() - rest.len()..];
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return invalid("IMAP URL has no host");
    }
    let (owner, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hp)) => {
            if userinfo.contains(':') {
                return invalid(
                    "IMAP URL must not embed a password; the authority \
                     userid names the mailbox owner only",
                );
            }
            validate_enc_userid(userinfo)?;
            (Some(userinfo.to_string()), hp)
        }
        None => (None, authority),
    };
    let (host, port) = parse_hostport(hostport)?;
    if path.is_empty() {
        return invalid("IMAP URL has no mailbox path");
    }
    // Path segments: mailbox[;UIDVALIDITY=n] then optional
    // /;UID=n[/;SECTION=s] -- also the compact ;UID=n form
    // glued to the mailbox segment. The ;EXPIRE/;URLAUTH tail
    // is peeled off the whole remainder first because it must
    // be last (RFC 4467) and its value contains ':'/'+'.
    let (path, expire_unix, access, mechanism, token) = peel_urlauth_tail(path)?;
    let mut segments = path.split('/');
    let mailbox_segment = segments.next().unwrap_or("");
    let (mailbox, mut uid_validity, mut uid, mut section, mut partial) =
        parse_mailbox_segment(mailbox_segment)?;
    for segment in segments {
        if segment.is_empty() {
            return invalid("IMAP URL path contains an empty segment");
        }
        let Some(params) = segment.strip_prefix(';') else {
            return invalid(format!(
                "IMAP URL path segment {segment:?} is not a ;UID/;SECTION parameter"
            ));
        };
        for param in params.split(';') {
            let (name, value) = split_param(param)?;
            match name.to_ascii_uppercase().as_str() {
                "UID" => set_once(&mut uid, parse_positive(value, "UID")?, "UID")?,
                "UIDVALIDITY" => set_once(
                    &mut uid_validity,
                    parse_positive(value, "UIDVALIDITY")?,
                    "UIDVALIDITY",
                )?,
                "SECTION" => {
                    validate_section(value)?;
                    set_once(&mut section, value.to_string(), "SECTION")?
                }
                "PARTIAL" => set_once(&mut partial, parse_partial(value)?, "PARTIAL")?,
                other => {
                    return invalid(format!(
                        "IMAP URL parameter ;{other}= is not supported here"
                    ))
                }
            }
        }
    }
    if section.is_some() && uid.is_none() {
        return invalid("IMAP URL ;SECTION= without ;UID= names no message part");
    }
    if partial.is_some() && uid.is_none() {
        return invalid("IMAP URL ;PARTIAL= without ;UID= names no message part");
    }
    if access.is_some() && uid.is_none() {
        return invalid(
            "URLAUTH applies only to a specific message or part; \
             this URL names a whole mailbox",
        );
    }
    Ok(ImapUrl {
        owner,
        host,
        port,
        mailbox,
        uid_validity,
        uid,
        section,
        partial,
        expire_unix,
        access,
        mechanism,
        token,
    })
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> MailResult<()> {
    if slot.is_some() {
        return invalid(format!("IMAP URL repeats ;{name}="));
    }
    *slot = Some(value);
    Ok(())
}

fn split_param(param: &str) -> MailResult<(&str, &str)> {
    param
        .split_once('=')
        .filter(|(n, v)| !n.is_empty() && !v.is_empty())
        .ok_or_else(|| {
            MailError::InvalidInput(format!("IMAP URL parameter ;{param} has no =value"))
        })
}

fn parse_positive(value: &str, name: &str) -> MailResult<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return invalid(format!("IMAP URL ;{name}={value:?} is not a number"));
    }
    let n: u64 = value
        .parse()
        .map_err(|_| MailError::InvalidInput(format!("IMAP URL ;{name}= overflows")))?;
    if n == 0 {
        return invalid(format!("IMAP URL ;{name}=0 is not a valid identifier"));
    }
    Ok(n)
}

fn parse_partial(value: &str) -> MailResult<(u64, u64)> {
    let (start, len) = value
        .split_once('.')
        .ok_or_else(|| MailError::InvalidInput("IMAP URL ;PARTIAL= needs start.length".into()))?;
    let start = if start == "0" {
        0
    } else {
        parse_positive(start, "PARTIAL")?
    };
    Ok((start, parse_positive(len, "PARTIAL")?))
}

fn validate_section(section: &str) -> MailResult<()> {
    if section.is_empty()
        || section.len() > 255
        || !section
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'(' | b')' | b' '))
        || section.contains("..")
        || section.starts_with('.')
        || section.ends_with('.')
    {
        return invalid(format!("IMAP URL ;SECTION={section:?} is malformed"));
    }
    Ok(())
}

fn parse_mailbox_segment(
    segment: &str,
) -> MailResult<(
    String,
    Option<u64>,
    Option<u64>,
    Option<String>,
    Option<(u64, u64)>,
)> {
    let mut parts = segment.split(';');
    let mailbox = parts.next().unwrap_or("");
    if mailbox.is_empty() {
        return invalid("IMAP URL has an empty mailbox name");
    }
    validate_pct_encoded(mailbox, "mailbox")?;
    if mailbox.bytes().any(|b| matches!(b, b'?' | b'"' | b'\\')) {
        return invalid("IMAP URL mailbox contains a delimiter character");
    }
    let (mut uid_validity, mut uid, mut section, mut partial) = (None, None, None, None);
    for param in parts {
        let (name, value) = split_param(param)?;
        match name.to_ascii_uppercase().as_str() {
            "UIDVALIDITY" => set_once(
                &mut uid_validity,
                parse_positive(value, "UIDVALIDITY")?,
                "UIDVALIDITY",
            )?,
            "UID" => set_once(&mut uid, parse_positive(value, "UID")?, "UID")?,
            "SECTION" => {
                validate_section(value)?;
                set_once(&mut section, value.to_string(), "SECTION")?
            }
            "PARTIAL" => set_once(&mut partial, parse_partial(value)?, "PARTIAL")?,
            other => {
                return invalid(format!(
                    "IMAP URL parameter ;{other}= is not supported here"
                ))
            }
        }
    }
    Ok((mailbox.to_string(), uid_validity, uid, section, partial))
}

/// Peel `[;EXPIRE=<rfc3339>];URLAUTH=<access>[:<mech>:<token>]`
/// off the end of the path. Returns the remaining path plus
/// the tail fields. Anything after the URLAUTH value, a
/// second tail, or a token without a mechanism is refused.
fn peel_urlauth_tail(
    path: &str,
) -> MailResult<(
    &str,
    Option<i64>,
    Option<UrlAuthAccess>,
    Option<String>,
    Option<String>,
)> {
    let lower = path.to_ascii_lowercase();
    let urlauth_at = lower.find(";urlauth=");
    let expire_at = lower.find(";expire=");
    if let (Some(e), Some(u)) = (expire_at, urlauth_at) {
        if e > u {
            return invalid("IMAP URL ;EXPIRE= must precede ;URLAUTH= (URLAUTH is last)");
        }
    }
    let tail_start = match (expire_at, urlauth_at) {
        (Some(e), _) => Some(e),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };
    let Some(tail_start) = tail_start else {
        return Ok((path, None, None, None, None));
    };
    let (head, tail) = path.split_at(tail_start);
    let mut expire_unix = None;
    let mut rest = tail;
    if lower[tail_start..].starts_with(";expire=") {
        let after = &rest[";expire=".len()..];
        let end = after
            .to_ascii_lowercase()
            .find(";urlauth=")
            .unwrap_or(after.len());
        expire_unix = Some(parse_rfc3339_utc(&after[..end])?);
        rest = &after[end..];
    }
    if rest.is_empty() {
        // EXPIRE without URLAUTH: legal RFC 4467 shape, the
        // expiry still binds whoever redeems the URL.
        return Ok((head, expire_unix, None, None, None));
    }
    let Some(value) = rest.strip_prefix(";URLAUTH=").or_else(|| {
        rest.get(..9)
            .filter(|p| p.eq_ignore_ascii_case(";urlauth="))
            .map(|_| &rest[9..])
    }) else {
        return invalid("IMAP URL tail is malformed");
    };
    if value.to_ascii_lowercase().contains(";urlauth=") || value.contains(';') {
        return invalid("IMAP URL ;URLAUTH= must be the last component, exactly once");
    }
    // access[:mechanism:token] -- the userid inside submit+/
    // user+ is percent-encoded, so ':' only separates fields.
    let mut fields = value.split(':');
    let access = UrlAuthAccess::parse(fields.next().unwrap_or(""))?;
    let (mechanism, token) = match (fields.next(), fields.next(), fields.next()) {
        (None, None, None) => (None, None),
        (Some(mech), Some(token), None) => {
            let mech = validate_mechanism(mech)?;
            if token.len() < 32
                || token.len() > MAX_URLAUTH_TOKEN_HEX
                || !token.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return invalid(
                    "URLAUTH token must be at least 32 hexadecimal digits \
                     (128 bits, RFC 4467)",
                );
            }
            (Some(mech), Some(token.to_ascii_lowercase()))
        }
        _ => {
            return invalid(
                "URLAUTH tail must be ;URLAUTH=<access> (rump) or \
                 ;URLAUTH=<access>:<mechanism>:<token> (full)",
            )
        }
    };
    Ok((head, expire_unix, Some(access), mechanism, token))
}

fn parse_hostport(hostport: &str) -> MailResult<(String, Option<u16>)> {
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return invalid("IMAP URL IPv6 host is missing its closing ]");
        };
        if addr.is_empty()
            || !addr
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return invalid("IMAP URL IPv6 host is malformed");
        }
        let port = match after.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None if after.is_empty() => None,
            None => return invalid("IMAP URL authority after IPv6 host is malformed"),
        };
        (format!("[{addr}]"), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(parse_port(p)?)),
            None => (hostport.to_string(), None),
        }
    };
    if host.is_empty()
        || host.len() > 255
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'[' | b']' | b':'))
        || host.starts_with(['-', '.'])
        || host.contains("..")
    {
        return invalid(format!("IMAP URL host {host:?} is malformed"));
    }
    Ok((host, port))
}

fn parse_port(value: &str) -> MailResult<u16> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return invalid(format!("IMAP URL port {value:?} is not a number"));
    }
    let port: u32 = value
        .parse()
        .map_err(|_| MailError::InvalidInput("IMAP URL port overflows".into()))?;
    if port == 0 || port > 65535 {
        return invalid(format!("IMAP URL port {port} is out of range"));
    }
    Ok(port as u16)
}

// ------------------------------------------------------------ building / planning

/// Percent-encode one URL component (mailbox / userid):
/// everything outside the unreserved set is encoded, so a
/// mailbox named `A/B;C` cannot smuggle path structure.
pub fn pct_encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(n) = u8::from_str_radix(hex, 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Build the GENURLAUTH rump for one message/part. `mailbox`
/// and `owner` are raw (unencoded) names; both are
/// percent-encoded here.
#[allow(clippy::too_many_arguments)]
pub fn build_urlauth_rump(
    owner: &str,
    host: &str,
    port: Option<u16>,
    mailbox: &str,
    uid_validity: Option<u64>,
    uid: u64,
    section: Option<&str>,
    expire_unix: Option<i64>,
    access: &UrlAuthAccess,
) -> MailResult<ImapUrl> {
    if uid == 0 {
        return invalid("URLAUTH UID is zero");
    }
    if mailbox.is_empty() {
        return invalid("URLAUTH mailbox is empty");
    }
    if let Some(section) = section {
        validate_section(section)?;
    }
    let url = ImapUrl {
        owner: Some(pct_encode_component(owner)),
        host: host.to_string(),
        port,
        mailbox: pct_encode_component(mailbox),
        uid_validity,
        uid: Some(uid),
        section: section.map(str::to_string),
        partial: None,
        expire_unix,
        access: Some(access.clone()),
        mechanism: None,
        token: None,
    };
    // Round-trip through the strict parser so a builder bug
    // can never emit a URL the parser would refuse.
    parse_imap_url(&url.to_url())
}

/// A reviewed minting plan: the rump to send, the mechanism
/// to ask for, and the warnings a human should see before a
/// pawn ticket is created. Planning never contacts a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlAuthPlan {
    pub rump: String,
    pub redacted_rump: String,
    pub mechanism: String,
    pub access: UrlAuthAccess,
    pub expire_unix: Option<i64>,
    pub warnings: Vec<String>,
}

pub fn plan_urlauth(rump_url: &str, mechanism: &str, now_unix: i64) -> MailResult<UrlAuthPlan> {
    let parsed = parse_imap_url(rump_url)?;
    validate_rump(&parsed, now_unix)?;
    let mechanism = validate_mechanism(mechanism)?;
    let mut warnings = Vec::new();
    match &parsed.access {
        Some(UrlAuthAccess::Anonymous) => warnings.push(
            "anonymous access: anyone holding the minted URL can redeem it, \
             no login required"
                .into(),
        ),
        Some(UrlAuthAccess::AuthUser) => warnings.push(
            "authuser access: any authenticated user of the server can redeem \
             the minted URL"
                .into(),
        ),
        _ => {}
    }
    if parsed.expire_unix.is_none() {
        warnings.push(
            "no EXPIRE: the minted URL stays valid until RESETKEY revokes \
             the mailbox access key"
                .into(),
        );
    }
    if mechanism != "INTERNAL" {
        warnings.push(format!(
            "mechanism {mechanism} is not INTERNAL; the server may refuse it \
             or disclose mechanism data via URLMECH"
        ));
    }
    Ok(UrlAuthPlan {
        redacted_rump: parsed.redacted(),
        rump: parsed.to_url(),
        mechanism,
        access: parsed.access.clone().unwrap(),
        expire_unix: parsed.expire_unix,
        warnings,
    })
}

/// Validate a rump about to be sent to GENURLAUTH: owner
/// present (RFC 4467 makes `iuserauth` mandatory), access
/// present, not already minted, not already expired.
pub fn validate_rump(url: &ImapUrl, now_unix: i64) -> MailResult<()> {
    if url.owner.is_none() {
        return invalid(
            "GENURLAUTH URL has no owner userid in its authority; \
             the server cannot tell whose mailbox access key to use",
        );
    }
    if url.access.is_none() {
        return invalid(
            "GENURLAUTH URL has no ;URLAUTH=<access> rump; add submit+<userid>, \
             user+<userid>, authuser, or anonymous",
        );
    }
    if url.is_authorized() {
        return invalid("URL is already authorized; GENURLAUTH takes the rump form");
    }
    if url.uid.is_none() {
        return invalid("GENURLAUTH URL names no specific message (;UID= missing)");
    }
    if url.is_expired(now_unix) {
        return invalid("GENURLAUTH URL is already past its ;EXPIRE= instant");
    }
    Ok(())
}

/// Validate a full authorized URL about to be redeemed
/// (URLFETCH / CATENATE URL part).
pub fn validate_authorized(url: &ImapUrl, now_unix: i64) -> MailResult<()> {
    if !url.is_authorized() {
        return invalid(
            "URL is not a full authorized URL (;URLAUTH=<access>:<mechanism>:<token> \
             missing)",
        );
    }
    if url.is_expired(now_unix) {
        return invalid("authorized URL is past its ;EXPIRE= instant");
    }
    Ok(())
}

/// Check a server-minted URL against the rump + mechanism
/// that were requested. A server (or a MITM-shaped bug) that
/// returns a ticket for a *different* message, access, or
/// expiry than asked is a protocol error, never silently
/// accepted -- the caller would otherwise forward the wrong
/// mail with a valid ticket attached.
pub fn validate_minted(rump: &ImapUrl, mechanism: &str, minted: &ImapUrl) -> MailResult<()> {
    if !minted.is_authorized() {
        return proto("GENURLAUTH response URL is not a full authorized URL");
    }
    if !rump.same_target(minted) {
        return proto(
            "GENURLAUTH response URL does not match the requested message/access; \
             refusing the mismatched ticket",
        );
    }
    let want = validate_mechanism(mechanism).map_err(|e| MailError::Protocol(e.to_string()))?;
    if minted.mechanism.as_deref() != Some(want.as_str()) {
        return proto(format!(
            "GENURLAUTH response mechanism {:?} does not match requested {want}",
            minted.mechanism.as_deref().unwrap_or("")
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ response parsing

/// Split one untagged response tail into IMAP strings:
/// quoted strings, literal placeholders (`\u{1}N\u{1}` into
/// `literals`), `NIL`, or bare atoms. Bounded; anything else
/// is a protocol error. Returns `None` for `NIL`.
fn split_imap_strings(tail: &str, literals: &[Vec<u8>]) -> MailResult<Vec<Option<Vec<u8>>>> {
    let mut out: Vec<Option<Vec<u8>>> = Vec::new();
    let mut rest = tail.trim();
    while !rest.is_empty() {
        if out.len() > MAX_URLAUTH_BATCH * 2 {
            return proto("URLAUTH response carries too many strings");
        }
        if let Some(after) = rest.strip_prefix('"') {
            let (value, remainder) = crate::protocol::parse_quoted(rest).ok_or_else(|| {
                MailError::Protocol("unterminated quoted string in URLAUTH response".into())
            })?;
            let _ = after;
            out.push(Some(value.into_bytes()));
            rest = remainder.trim_start();
        } else if rest.starts_with('\u{1}') {
            let end = rest[1..]
                .find('\u{1}')
                .ok_or_else(|| MailError::Protocol("malformed literal placeholder".into()))?
                + 1;
            let index: usize = rest[1..end]
                .parse()
                .map_err(|_| MailError::Protocol("malformed literal placeholder".into()))?;
            let bytes = literals
                .get(index)
                .ok_or_else(|| MailError::Protocol("literal placeholder out of range".into()))?;
            out.push(Some(bytes.clone()));
            rest = rest[end + 1..].trim_start();
        } else {
            let atom_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let atom = &rest[..atom_end];
            if atom.eq_ignore_ascii_case("NIL") {
                out.push(None);
            } else if atom.is_empty()
                || atom
                    .bytes()
                    .any(|b| matches!(b, b'(' | b')' | b'{' | b'}' | b'%'))
            {
                return proto(format!("unexpected token {atom:?} in URLAUTH response"));
            } else {
                out.push(Some(atom.as_bytes().to_vec()));
            }
            rest = rest[atom_end..].trim_start();
        }
    }
    Ok(out)
}

fn untagged_tail<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let upper = text.to_ascii_uppercase();
    let prefix = format!("* {name}");
    if upper.starts_with(&prefix) && text[prefix.len()..].chars().next().is_none_or(|c| c == ' ') {
        Some(text[prefix.len()..].trim_start())
    } else {
        None
    }
}

/// Parse one `* GENURLAUTH <url>...` untagged line into the
/// minted URLs. Non-GENURLAUTH lines return `Ok(None)` so
/// the caller can scan a whole command's untagged set.
pub fn parse_genurlauth_line(text: &str, literals: &[Vec<u8>]) -> MailResult<Option<Vec<ImapUrl>>> {
    let Some(tail) = untagged_tail(text, "GENURLAUTH") else {
        return Ok(None);
    };
    let strings = split_imap_strings(tail, literals)?;
    if strings.is_empty() {
        return proto("GENURLAUTH response carries no URLs");
    }
    let mut urls = Vec::with_capacity(strings.len());
    for item in strings {
        let bytes = item.ok_or_else(|| {
            MailError::Protocol("GENURLAUTH response carries NIL instead of a URL".into())
        })?;
        let text = String::from_utf8(bytes)
            .map_err(|_| MailError::Protocol("GENURLAUTH response URL is not UTF-8".into()))?;
        urls.push(
            parse_imap_url(&text)
                .map_err(|e| MailError::Protocol(format!("GENURLAUTH response: {e}")))?,
        );
    }
    Ok(Some(urls))
}

/// One `URLFETCH` result: the URL as echoed by the server
/// (token redacted in `Debug` via [`ImapUrl`]) and its data,
/// `None` when the server answered `NIL` (invalid/expired/
/// unauthorized URL -- RFC 4467 requires NIL, not an error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlFetchResult {
    pub url: ImapUrl,
    pub data: Option<Vec<u8>>,
}

/// Parse one `* URLFETCH <url> <nstring>...` untagged line
/// into URL/data pairs.
pub fn parse_urlfetch_line(
    text: &str,
    literals: &[Vec<u8>],
) -> MailResult<Option<Vec<UrlFetchResult>>> {
    let Some(tail) = untagged_tail(text, "URLFETCH") else {
        return Ok(None);
    };
    let strings = split_imap_strings(tail, literals)?;
    if strings.is_empty() || strings.len() % 2 != 0 {
        return proto("URLFETCH response is not URL/data pairs");
    }
    let mut out = Vec::with_capacity(strings.len() / 2);
    let mut total = 0usize;
    for pair in strings.chunks_exact(2) {
        let url_bytes = pair[0].clone().ok_or_else(|| {
            MailError::Protocol("URLFETCH response carries NIL instead of a URL".into())
        })?;
        let url_text = String::from_utf8(url_bytes)
            .map_err(|_| MailError::Protocol("URLFETCH response URL is not UTF-8".into()))?;
        let url = parse_imap_url(&url_text)
            .map_err(|e| MailError::Protocol(format!("URLFETCH response: {e}")))?;
        if let Some(data) = &pair[1] {
            total = total.saturating_add(data.len());
            if total > MAX_URLFETCH_TOTAL_BYTES {
                return proto("URLFETCH response exceeds the 32 MiB cap");
            }
        }
        out.push(UrlFetchResult {
            url,
            data: pair[1].clone(),
        });
    }
    Ok(Some(out))
}

/// One mechanism from a `[URLMECH ...]` response code.
/// `data` is the optional base64 mechanism-specific blob;
/// for non-INTERNAL mechanisms it can be key material, so
/// `Debug` redacts it and callers must not log it.
#[derive(Clone, PartialEq, Eq)]
pub struct UrlMech {
    pub name: String,
    pub data: Option<String>,
}

impl std::fmt::Debug for UrlMech {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlMech")
            .field("name", &self.name)
            .field("data", &self.data.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Parse a `[URLMECH INTERNAL XSAMPLE=<base64>]` response
/// code out of a tagged or untagged OK line. `Ok(None)` when
/// the line carries no URLMECH code.
pub fn parse_urlmech(text: &str) -> MailResult<Option<Vec<UrlMech>>> {
    let upper = text.to_ascii_uppercase();
    let Some(start) = upper.find("[URLMECH") else {
        return Ok(None);
    };
    let after = &text[start + "[URLMECH".len()..];
    let Some(end) = after.find(']') else {
        return proto("URLMECH response code is unterminated");
    };
    let mut mechs = Vec::new();
    for token in after[..end].split_whitespace() {
        if mechs.len() > 32 {
            return proto("URLMECH response code lists too many mechanisms");
        }
        let (name, data) = match token.split_once('=') {
            Some((n, d)) => {
                if d.is_empty()
                    || d.len() > 4096
                    || !d
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                {
                    return proto("URLMECH mechanism data is not bounded base64");
                }
                (n, Some(d.to_string()))
            }
            None => (token, None),
        };
        let name = validate_mechanism(name)
            .map_err(|e| MailError::Protocol(format!("URLMECH response: {e}")))?;
        if name == "INTERNAL" && data.is_some() {
            return proto("URLMECH INTERNAL must not carry mechanism data");
        }
        mechs.push(UrlMech { name, data });
    }
    if mechs.is_empty() {
        return proto("URLMECH response code lists no mechanisms");
    }
    Ok(Some(mechs))
}

// ------------------------------------------------------------ RFC 3339 EXPIRE

/// Parse an RFC 3339 date-time (`2027-01-01T00:00:00Z`,
/// offsets allowed) to unix seconds. Strict field ranges;
/// leap seconds are refused rather than guessed.
pub fn parse_rfc3339_utc(value: &str) -> MailResult<i64> {
    let bad = || MailError::InvalidInput(format!(";EXPIRE={value:?} is not an RFC 3339 date-time"));
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return Err(bad());
    }
    let num = |from: usize, len: usize| -> MailResult<i64> {
        let s = value.get(from..from + len).ok_or_else(bad)?;
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        s.parse().map_err(|_| bad())
    };
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't') {
        return Err(bad());
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return Err(bad());
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month as u32) as i64
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }
    let mut rest = &value[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return Err(bad());
        }
        rest = &frac[digits..];
    }
    let offset_secs: i64 = if rest.eq_ignore_ascii_case("z") {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let oh: i64 = rest[1..3].parse().map_err(|_| bad())?;
        let om: i64 = rest[4..6].parse().map_err(|_| bad())?;
        if oh > 23 || om > 59 {
            return Err(bad());
        }
        let magnitude = oh * 3600 + om * 60;
        if rest.starts_with('-') {
            -magnitude
        } else {
            magnitude
        }
    } else {
        return Err(bad());
    };
    Ok(days_from_civil(year, month as u32, day as u32) * 86_400
        + hour * 3600
        + minute * 60
        + second
        - offset_secs)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days from civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_rfc3339_utc(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "91354a473744909de610943775f92038";

    #[test]
    fn rfc4467_example_round_trips() {
        let rump =
            parse_imap_url("imap://joe@example.com/INBOX/;uid=20/;section=1.2;urlauth=submit+fred")
                .unwrap();
        assert_eq!(rump.owner.as_deref(), Some("joe"));
        assert_eq!(rump.uid, Some(20));
        assert_eq!(rump.section.as_deref(), Some("1.2"));
        assert!(rump.is_rump());
        validate_rump(&rump, 0).unwrap();

        let full = parse_imap_url(&format!(
            "imap://joe@example.com/INBOX/;uid=20/;section=1.2\
             ;urlauth=submit+fred:internal:{TOKEN}"
        ))
        .unwrap();
        assert!(full.is_authorized());
        assert_eq!(full.mechanism.as_deref(), Some("INTERNAL"));
        validate_minted(&rump, "INTERNAL", &full).unwrap();
        // Token never leaks through Debug or redacted().
        assert!(!format!("{full:?}").contains(TOKEN));
        assert!(!full.redacted().contains(TOKEN));
        assert!(full.to_url().contains(TOKEN));
        // Canonical form re-parses to the same value.
        assert_eq!(parse_imap_url(&full.to_url()).unwrap(), full);
    }

    #[test]
    fn compact_and_plain_forms_parse() {
        let plain = parse_imap_url("imap://mail.example.org/INBOX;UID=42/;SECTION=2").unwrap();
        assert_eq!(plain.owner, None);
        assert_eq!(plain.uid, Some(42));
        let validity = parse_imap_url("imap://joe@h.example/INBOX;UIDVALIDITY=777/;UID=9").unwrap();
        assert_eq!(validity.uid_validity, Some(777));
        let partial = parse_imap_url("imap://joe@h.example/INBOX/;UID=9;PARTIAL=0.1024").unwrap();
        assert_eq!(partial.partial, Some((0, 1024)));
        let v6 = parse_imap_url("imap://joe@[2001:db8::1]:993/INBOX/;UID=9").unwrap();
        assert_eq!(v6.host, "[2001:db8::1]");
        assert_eq!(v6.port, Some(993));
    }

    #[test]
    fn hostile_urls_refused_by_name() {
        for (url, needle) in [
            ("imap://joe:secret@example.com/INBOX/;UID=1", "password"),
            ("https://example.com/INBOX/;UID=1", "imap://"),
            ("imap://example.com/INBOX#frag", "fragment"),
            ("imap://example.com/IN BOX", "whitespace"),
            ("imap://example.com/", "no mailbox"),
            ("imap://example.com/INBOX;UID=0", "UID=0"),
            ("imap://example.com/INBOX;UID=abc", "not a number"),
            ("imap://example.com/INBOX;UID=1;UID=2", "repeats"),
            ("imap://example.com/INBOX;SEARCH=foo", "not supported"),
            ("imap://example.com/INBOX/;SECTION=1", "without ;UID="),
            (
                "imap://joe@example.com/INBOX;URLAUTH=anonymous",
                "whole mailbox",
            ),
            (
                "imap://joe@example.com/INBOX/;UID=1;URLAUTH=submit+fred:internal:abcd",
                "32 hexadecimal",
            ),
            (
                "imap://joe@example.com/INBOX/;UID=1;URLAUTH=everyone",
                "access identifier",
            ),
            (
                "imap://joe@example.com/INBOX/;UID=1;URLAUTH=authuser:internal",
                "rump",
            ),
            (
                "imap://joe@example.com/INBOX/;UID=1;URLAUTH=authuser;EXPIRE=2027-01-01T00:00:00Z",
                "last",
            ),
            ("imap://joe@example.com:99999/INBOX/;UID=1", "port"),
            ("imap://joe@example.com/IN%2/;UID=1", "percent"),
            (
                "imap://joe@example.com/INBOX/;UID=1;EXPIRE=tomorrow",
                "EXPIRE",
            ),
        ] {
            let err = parse_imap_url(url).unwrap_err();
            assert!(
                err.to_string().contains(needle),
                "{url}: {err} should mention {needle}"
            );
            assert!(!err.to_string().contains("secret"), "{url}: {err}");
        }
    }

    #[test]
    fn expire_parses_and_binds() {
        let url = parse_imap_url(
            "imap://joe@example.com/INBOX/;UID=1\
             ;EXPIRE=2027-01-01T00:00:00Z;URLAUTH=authuser",
        )
        .unwrap();
        assert_eq!(url.expire_unix, Some(1_798_761_600));
        assert!(!url.is_expired(1_798_761_600));
        assert!(url.is_expired(1_798_761_601));
        // Offset form names the same instant.
        assert_eq!(
            parse_rfc3339_utc("2027-01-01T02:00:00+02:00").unwrap(),
            1_798_761_600
        );
        assert_eq!(format_rfc3339_utc(1_798_761_600), "2027-01-01T00:00:00Z");
        assert!(parse_rfc3339_utc("2027-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc("2027-01-01T24:00:00Z").is_err());
        // Expired rump is refused before minting.
        assert!(validate_rump(&url, 1_798_761_601).is_err());
    }

    #[test]
    fn builder_encodes_and_plan_warns() {
        let rump = build_urlauth_rump(
            "joe smith",
            "mail.example.org",
            None,
            "Archive/2026;Q1",
            Some(777),
            42,
            Some("2"),
            None,
            &UrlAuthAccess::Anonymous,
        )
        .unwrap();
        assert_eq!(rump.owner.as_deref(), Some("joe%20smith"));
        assert_eq!(rump.mailbox_decoded(), "Archive/2026;Q1");
        let plan = plan_urlauth(&rump.to_url(), "internal", 0).unwrap();
        assert_eq!(plan.mechanism, "INTERNAL");
        assert_eq!(plan.warnings.len(), 2, "{:?}", plan.warnings);
        assert!(plan.warnings[0].contains("anonymous"));
        assert!(plan.warnings[1].contains("EXPIRE"));
        // Owner-less and access-less rumps are refused.
        assert!(plan_urlauth(
            "imap://h.example/INBOX/;UID=1;URLAUTH=authuser",
            "INTERNAL",
            0
        )
        .unwrap_err()
        .to_string()
        .contains("owner"));
        assert!(
            plan_urlauth("imap://joe@h.example/INBOX/;UID=1", "INTERNAL", 0)
                .unwrap_err()
                .to_string()
                .contains("access")
        );
    }

    #[test]
    fn minted_mismatch_is_protocol_error() {
        let rump =
            parse_imap_url("imap://joe@example.com/INBOX/;UID=20;URLAUTH=user+fred").unwrap();
        for minted in [
            format!("imap://joe@example.com/INBOX/;UID=21;URLAUTH=user+fred:internal:{TOKEN}"),
            format!("imap://joe@example.com/INBOX/;UID=20;URLAUTH=anonymous:internal:{TOKEN}"),
            format!("imap://joe@example.com/Trash/;UID=20;URLAUTH=user+fred:internal:{TOKEN}"),
            format!("imap://joe@example.com/INBOX/;UID=20;URLAUTH=user+fred:xsample:{TOKEN}"),
        ] {
            let minted = parse_imap_url(&minted).unwrap();
            let err = validate_minted(&rump, "INTERNAL", &minted).unwrap_err();
            assert!(matches!(err, MailError::Protocol(_)), "{err}");
            assert!(!err.to_string().contains(TOKEN));
        }
    }

    #[test]
    fn response_lines_parse_bounded() {
        let line = format!(
            "* GENURLAUTH \"imap://joe@example.com/INBOX/;UID=20\
             ;URLAUTH=submit+fred:internal:{TOKEN}\""
        );
        let urls = parse_genurlauth_line(&line, &[]).unwrap().unwrap();
        assert_eq!(urls.len(), 1);
        assert!(urls[0].is_authorized());
        assert!(parse_genurlauth_line("* 2 EXISTS", &[]).unwrap().is_none());
        assert!(parse_genurlauth_line("* GENURLAUTH NIL", &[]).is_err());

        let fetch = format!(
            "* URLFETCH \"imap://joe@example.com/INBOX/;UID=20\
             ;URLAUTH=submit+fred:internal:{TOKEN}\" \u{1}0\u{1} \
             \"imap://joe@example.com/INBOX/;UID=21\
             ;URLAUTH=submit+fred:internal:{TOKEN}\" NIL"
        );
        let results = parse_urlfetch_line(&fetch, &[b"part bytes".to_vec()])
            .unwrap()
            .unwrap();
        assert_eq!(results[0].data.as_deref(), Some(b"part bytes".as_slice()));
        assert_eq!(results[1].data, None);
        assert!(parse_urlfetch_line("* URLFETCH \"imap://h/INBOX\"", &[]).is_err());

        let mechs = parse_urlmech("a33 OK [URLMECH INTERNAL XSAMPLE=P34OKhO7VEk=] done")
            .unwrap()
            .unwrap();
        assert_eq!(mechs[0].name, "INTERNAL");
        assert_eq!(mechs[1].name, "XSAMPLE");
        assert!(!format!("{:?}", mechs[1]).contains("P34OKhO7VEk"));
        assert!(parse_urlmech("a33 OK done").unwrap().is_none());
        assert!(parse_urlmech("a33 OK [URLMECH INTERNAL=abc] done").is_err());
    }

    #[test]
    fn truncation_sweep_never_panics() {
        let full = format!(
            "imap://joe@example.com/INBOX;UIDVALIDITY=7/;UID=20/;SECTION=1.2\
             ;EXPIRE=2027-01-01T00:00:00Z;URLAUTH=submit+fred:internal:{TOKEN}"
        );
        for cut in 0..full.len() {
            let _ = parse_imap_url(&full[..cut]);
            let _ = parse_genurlauth_line(&full[..cut], &[]);
            let _ = parse_urlfetch_line(&full[..cut], &[]);
            let _ = parse_urlmech(&full[..cut]);
        }
        for mutated in [
            full.replace("submit+fred", "submit+"),
            full.replace("internal", "in ternal"),
            full.replace(TOKEN, &"z".repeat(64)),
            full.replace("INBOX", "%zz"),
        ] {
            assert!(parse_imap_url(&mutated).is_err(), "{mutated}");
        }
    }
}
