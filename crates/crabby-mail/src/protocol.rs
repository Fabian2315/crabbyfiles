//! IMAP (RFC 3501 subset) and SMTP submission (RFC 5321/6409
//! subset) over the suite's own TLS 1.3 client
//! (`foundation::tls_client`), plus the persistent offline outbox
//! queue.
//!
//! Security rules enforced here, not left to callers:
//! - Passwords travel only inside [`Secret`], whose `Debug` is
//!   redacted and whose bytes are overwritten on drop. Secrets are
//!   never logged, never put in errors (server text is scrubbed of
//!   the secret before it can reach an error), and never persisted
//!   (the offline queue stores envelope + raw message only).
//! - Credentials are refused on a plaintext transport: `LOGIN` /
//!   `AUTH` require implicit TLS or a completed STARTTLS upgrade,
//!   and a server advertising `LOGINDISABLED` is honoured. There is
//!   no downgrade path: `TlsMode::StartTls` fails if the server
//!   does not offer STARTTLS.
//! - STARTTLS upgrade refuses to proceed if plaintext bytes are
//!   still buffered past the tagged OK / 220 reply (response
//!   injection guard).
//! - Every value interpolated into a command or header is checked
//!   for CR/LF/control injection; IMAP strings are quoted+escaped,
//!   SMTP DATA is dot-stuffed, Bcc never appears in the raw message.
//! - Response sizes are capped (line 64 KiB, literal 32 MiB,
//!   SMTP reply 64 lines) so a hostile server cannot OOM the client.
//!
//! IMAP IDLE (RFC 2177; both the blocking event-handler loop and
//! the start/poll/done watcher API), APPEND with UIDPLUS
//! `APPENDUID` (RFC 3501/4315), EXPUNGE / UID EXPUNGE, untagged
//! mailbox events (EXISTS/RECENT/EXPUNGE/flag FETCH/VANISHED),
//! LITERAL+ / LITERAL- (RFC 7888: APPEND uses a
//! non-synchronizing `{n+}` literal when the server advertises
//! it -- any size for LITERAL+, up to 4096 octets for LITERAL-,
//! synchronizing otherwise, including when capabilities are
//! still unknown), and
//! CONDSTORE (RFC 7162, obsoleting RFC 4551: `ENABLE
//! CONDSTORE`, `SELECT (CONDSTORE)`, HIGHESTMODSEQ/NOMODSEQ,
//! `CHANGEDSINCE` flag fetch, and conditional `UID STORE
//! (UNCHANGEDSINCE m)` with `[MODIFIED uid-set]` conflict
//! reporting) and QRESYNC (RFC 7162:
//! `ENABLE QRESYNC`, `SELECT (QRESYNC (...))` with
//! `VANISHED (EARLIER)` + changed-flag FETCH, and
//! `CHANGEDSINCE ... VANISHED`) are implemented and
//! mock-server tested below, and wired in `crate::wiring`
//! (persistent IDLE session, incremental sync with CONDSTORE
//! flag refresh + expunge reconciliation + UIDVALIDITY
//! relabeling, pending-APPEND queue, draft upload). Local
//! flag edits and permanent deletions are persisted as
//! pending server changes and pushed before importing
//! (batched `UID STORE +|-FLAGS` deltas; `+FLAGS (\\Deleted)`
//! + `UID EXPUNGE`, refused without UIDPLUS so other
//! clients' deleted mail is never plain-EXPUNGEd, with an
//! import guard against resurrection while pending). MOVE
//! (RFC 6851: `UID MOVE` with `[COPYUID ...]` destination
//! labelling) is implemented with a `UID COPY` + `\Deleted` +
//! `UID EXPUNGE` fallback for servers without it (refused
//! honestly when neither MOVE nor UIDPLUS is offered, since a
//! plain EXPUNGE would also remove other clients' deleted
//! mail), and sync pushes pending local moves/trash to the
//! server before importing, so a message filed or trashed
//! locally does not resurrect in its old folder on the next
//! cycle. SPECIAL-USE (RFC 6154): folder listing asks for
//! `\Sent`/`\Trash`/`\Drafts`/`\Junk`/`\Archive` attributes
//! (`LIST ... RETURN (SPECIAL-USE)` with LIST-EXTENDED, else a
//! plain LIST merged with the SPECIAL-USE selection list, which
//! alone would omit custom folders), so localized folder names
//! map to system kinds by attribute instead of English-name
//! guessing; a server refusing the extension form falls back
//! to the plain listing. Folder counts ride the same listing
//! when the server advertises LIST-STATUS (RFC 5819):
//! `RETURN (... STATUS (MESSAGES RECENT UNSEEN UIDNEXT
//! UIDVALIDITY))` (plus `HIGHESTMODSEQ` with CONDSTORE,
//! RFC 7162) attaches a [`FolderStatus`] to each
//! [`RemoteFolder`] from the interleaved untagged STATUS
//! lines, so unread/total counts and UIDNEXT/UIDVALIDITY are
//! known without SELECT-ing every folder; a server refusing
//! the STATUS return option degrades to the SPECIAL-USE /
//! plain forms above, and `status()` issues the base
//! RFC 3501 `STATUS` command for one folder on demand. SASL
//! XOAUTH2 and OAUTHBEARER (RFC 7628, preferred when both are
//! advertised) are implemented for IMAP and SMTP and driven by
//! the OAuth2 flow in `crate::oauth` (docs/CRABBY_MAIL_OAUTH.md),
//! which completes with a configured client id until Crabby
//! registers its own. Password sign-in negotiates too: LOGIN
//! normally, but `AUTHENTICATE PLAIN` / `CRAM-MD5` (RFC 2195)
//! when the server advertises `LOGINDISABLED` with those
//! mechanisms, SCRAM-SHA-256/-SHA-1 (RFC 7677/5802) when
//! offered (preferred: the password never crosses the wire
//! and the server signature is always verified; no channel
//! binding / `-PLUS`, no SASLprep — see `crate::sasl`), and
//! SMTP falls back to CRAM-MD5 when it is the only mechanism
//! offered. SASL initial responses are sent
//! inline only when the server advertises SASL-IR (RFC 4959);
//! otherwise the challenge round-trip is spoken, which strict
//! servers require. After sign-in, `ENABLE UTF8=ACCEPT`
//! (RFC 6855) is turned on when advertised, and APPEND of a
//! non-ASCII message then uses the `UTF8 (~{n} ...)` literal8
//! form instead of depending on the server accepting raw 8bit
//! in a plain literal.
//!
//! SMTP submission uses PIPELINING (RFC 2920: `MAIL FROM` +
//! all `RCPT TO` in one flush, replies read in order, a failed
//! `MAIL FROM` drains the queued `RCPT TO` replies before
//! `RSET`), CHUNKING/`BDAT` (RFC 3030: exact byte-count chunks,
//! no dot-stuffing; chosen automatically for large messages
//! when advertised, or forced via `SmtpClient::send_bdat`),
//! SIZE (RFC 1870: pre-flight refusal over the advertised
//! limit plus a `SIZE=` MAIL parameter) and 8BITMIME
//! (RFC 6152: `BODY=8BITMIME` when the raw message carries
//! non-ASCII bytes, which `build_raw`'s 8bit body can).
//! Enhanced status codes (RFC 3463) on the final reply are
//! surfaced on the receipt. DSN (RFC 3461: `NOTIFY=`/`ORCPT=`
//! on `RCPT TO`, `RET=`/`ENVID=` on `MAIL FROM`, ENVID/ORCPT
//! values xtext-encoded) and SMTPUTF8 (RFC 6531: the
//! `SMTPUTF8` MAIL parameter plus UTF-8 envelope addresses
//! and header fields per RFC 6532) are available through
//! [`SmtpSendOptions`] / `send_with_options`; requesting DSN
//! parameters, or sending a UTF-8 envelope/header, to a
//! server that did not advertise the extension is refused
//! with [`MailError::Unsupported`] before `MAIL FROM`, never
//! silently dropped or downgraded. The remaining standard
//! submission extensions ride the same options struct:
//! REQUIRETLS (RFC 8689, refused on plaintext), FUTURERELEASE
//! (RFC 4865 `HOLDFOR=`/`HOLDUNTIL=`, advertised maximum
//! enforced), DELIVERBY (RFC 2852 `BY=`, advertised
//! return-mode minimum enforced) and MT-PRIORITY (RFC 6710,
//! -9..=9), each gated on its EHLO advertisement and
//! reported on the receipt. All of it is mock-server
//! tested.
//!
//! IMAP4rev2 (RFC 9051): folded-in extensions (ENABLE,
//! NAMESPACE, UNSELECT, UIDPLUS, ESEARCH, SEARCHRES, IDLE,
//! SASL-IR, LIST-EXTENDED, LIST-STATUS, MOVE, BINARY,
//! SPECIAL-USE, STATUS=SIZE, LITERAL-) count as offered when
//! `IMAP4rev2` is advertised even if the token itself is
//! omitted; post-auth `ENABLE IMAP4rev2` is attempted
//! best-effort (refusal keeps the honest rev1 session), after
//! which STATUS asks DELETED instead of the removed RECENT
//! item and UTF-8 mailbox names are session-legal. Atomic
//! REPLACE / UID REPLACE (RFC 8508) and MESSAGELIMIT /
//! SAVELIMIT (RFC 9738) pre-flight + batch planning live in
//! `crate::imap_rev2`; draft upload uses UID REPLACE when
//! advertised.
//!
//! Honest limits: BDAT chunks are sent stop-and-wait (each
//! chunk's 250 is read before the next chunk) rather than
//! pipelined together, so a mid-message rejection can `RSET`
//! cleanly; BINARYMIME is never negotiated (content is
//! CRLF-normalized text, so `BODY=BINARYMIME` would be a lie).
//! DSN/SMTPUTF8 and the submission extensions above are
//! protocol-layer only: no compose UI or
//! outbox persistence for the options yet, and no
//! real-provider proof for any of them, quoted-string
//! local-parts are not accepted, internationalized domain
//! names are sent as U-labels (no IDNA/punycode conversion —
//! the receiving server must handle them, which is exactly
//! what SMTPUTF8 negotiation establishes). QRESYNC
//! seq-match-data is never sent (the
//! known-UIDs form is used; omitted when it would exceed the
//! UID-set cap, in which case the server reports every
//! expunge since the modseq), no GSSAPI, no SCRAM channel
//! binding (`-PLUS` only servers are refused honestly, never
//! downgraded silently), and
//! TLS is the foundation TLS
//! 1.3-only client (servers requiring TLS 1.2 will fail the
//! handshake). Account setup and the credential source
//! (session/env/OS-keychain/OAuth) live in `crate::wiring`;
//! until an account is configured the window opens on the
//! labeled demo mailbox.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use foundation::tls_client::{RootStore, TlsConnectConfig, TlsStream};

use crate::imap_esearch::{
    capabilities_offer_search, parse_esearch_line, parse_sort_line, parse_thread_line,
    sort_keys_wire, validate_search_charset, EsearchResult, EsearchReturn, PartialRange,
    SortCriterion, SortKey, ThreadAlgorithm, ThreadTreeNode,
};
use crate::imap_gmail::{
    gmail_label_wire, gmail_labels_wire, imap_id_wire, parse_gmail_fetch_line, parse_imap_id_line,
    validate_gmail_raw, within_wire, GmailFetch, WithinAge,
};
use crate::imap_multisearch::{
    capabilities_offer_multisearch, collect_multisearch_results, MultiSearchMailboxResult,
    MultiSearchRequest,
};
use crate::quota::{
    capabilities_offer_quota, parse_quota_responses, quota_resources_from_capabilities,
    validate_setquota, MailboxQuota, QuotaRoot, QuotaSnapshot,
};
use crate::{
    apply_rules, base64_encode, civil_from_days, decode_transfer_bytes, encode_quoted_printable,
    mime_filename_param, parse_imap_label_identity, parse_mime_message,
    text_body_needs_quoted_printable, valid_mime_section, Address, Attachment, ComposeDraft, Flags,
    FolderKind, MailStore, Message, ParsedMessage, PendingExpunge, PendingFlagChange, ServerConfig,
    SyncState, TlsMode, MAX_STORED_ATTACHMENT_BYTES,
};

pub const MAX_LINE: usize = 64 * 1024;
pub const MAX_LITERAL: usize = 32 * 1024 * 1024;
/// Leap-2 wire bounds: one IMAP response record (all its
/// literals together), one command's untagged flood, SMTP
/// recipients / raw size accepted locally, and capability
/// tokens retained from a greeting/EHLO.
pub const MAX_RESPONSE_LITERALS: usize = 8;
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_UNTAGGED_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_SMTP_RECIPIENTS: usize = 256;
pub const MAX_RAW_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CAPABILITIES: usize = 128;
/// RFC 7888: a `LITERAL-` server accepts non-synchronizing
/// literals only up to this many octets; larger APPENDs must
/// still synchronize. `LITERAL+` has no such limit.
pub const LITERAL_MINUS_MAX: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------- secret

/// A password held only for the duration of a connect. Not
/// `Clone`, redacted `Debug`, bytes overwritten on drop.
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Secret {
        Secret(value.into())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Best-effort overwrite; not a guarantee against copies the
        // allocator already made, but keeps the live buffer clean.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for b in bytes.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(&self.0);
    }
}

/// How a connect authenticates: a password / app password, or
/// an OAuth2 access token presented via SASL OAUTHBEARER /
/// XOAUTH2 (negotiated per connection). Both are
/// `Secret`s (redacted, zero-on-drop, refused on plaintext by
/// the protocol methods); the distinction is only which SASL
/// mechanism is spoken.
pub enum AuthCredential {
    Password(Secret),
    XOAuth2(Secret),
}

impl AuthCredential {
    pub fn password(value: impl Into<String>) -> AuthCredential {
        AuthCredential::Password(Secret::new(value))
    }
    pub fn xoauth2(access_token: impl Into<String>) -> AuthCredential {
        AuthCredential::XOAuth2(Secret::new(access_token))
    }
    pub fn secret(&self) -> &Secret {
        match self {
            AuthCredential::Password(s) | AuthCredential::XOAuth2(s) => s,
        }
    }
    pub fn is_oauth(&self) -> bool {
        matches!(self, AuthCredential::XOAuth2(_))
    }
    pub fn kind_label(&self) -> &'static str {
        match self {
            AuthCredential::Password(_) => "password",
            AuthCredential::XOAuth2(_) => "OAuth token",
        }
    }
    /// Authenticate an IMAP client, negotiating the mechanism
    /// the server actually offers (LOGIN / AUTHENTICATE PLAIN /
    /// CRAM-MD5 for passwords, OAUTHBEARER / XOAUTH2 for
    /// tokens).
    pub fn authenticate_imap<T: Transport>(
        &self,
        client: &mut ImapClient<T>,
        username: &str,
    ) -> MailResult<()> {
        match self {
            AuthCredential::Password(secret) => client.authenticate_password(username, secret),
            AuthCredential::XOAuth2(token) => client.authenticate_token(username, token),
        }
    }
    /// Authenticate an SMTP client, negotiating the mechanism
    /// the server actually offers.
    pub fn authenticate_smtp<T: Transport>(
        &self,
        client: &mut SmtpClient<T>,
        username: &str,
    ) -> MailResult<()> {
        match self {
            AuthCredential::Password(secret) => client.authenticate(username, secret),
            AuthCredential::XOAuth2(token) => client.authenticate_token(username, token),
        }
    }
}

impl fmt::Debug for AuthCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthCredential::{} (<redacted>)", self.kind_label())
    }
}

/// Scrub a secret (and its base64 form) out of server-supplied
/// text before that text can reach an error or the UI.
pub(crate) fn scrub(text: &str, secret: Option<&Secret>) -> String {
    let mut out = text.to_string();
    if let Some(s) = secret {
        if !s.0.is_empty() {
            out = out.replace(&s.0, "<redacted>");
            let b64 = base64_encode(s.0.as_bytes());
            if b64.len() >= 4 {
                out = out.replace(&b64, "<redacted>");
            }
        }
    }
    out.chars().take(300).collect()
}

// ---------------------------------------------------------------- errors / state

#[derive(Debug)]
pub enum MailError {
    Io(io::Error),
    Tls(String),
    Protocol(String),
    /// Server refused a command; text is secret-scrubbed.
    Server(String),
    AuthFailed(String),
    /// Credentials would have crossed a plaintext connection.
    InsecureTransport(&'static str),
    InvalidInput(String),
    UnknownAccount(String),
    NotConfigured(&'static str),
    /// Recognized but not offered by this server (e.g. no IDLE).
    Unsupported(String),
}

impl fmt::Display for MailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MailError::Io(e) => write!(f, "network error: {e}"),
            MailError::Tls(m) => write!(f, "TLS error: {m}"),
            MailError::Protocol(m) => write!(f, "protocol error: {m}"),
            MailError::Server(m) => write!(f, "server refused: {m}"),
            MailError::AuthFailed(m) => write!(f, "authentication failed: {m}"),
            MailError::InsecureTransport(m) => {
                write!(f, "refusing to send credentials unencrypted: {m}")
            }
            MailError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            MailError::UnknownAccount(id) => write!(f, "unknown account {id}"),
            MailError::NotConfigured(m) => write!(f, "not configured: {m}"),
            MailError::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}
impl std::error::Error for MailError {}
impl From<io::Error> for MailError {
    fn from(e: io::Error) -> Self {
        MailError::Io(e)
    }
}

pub type MailResult<T> = Result<T, MailError>;

fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}
fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}

/// Connection lifecycle, surfaced to the UI instead of a fake
/// green dot. `Offline` means queued work is waiting for a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    TlsHandshaking,
    Authenticating,
    Connected,
    Selected(String),
    Offline,
    Failed(String),
}

impl ConnectionState {
    pub fn label(&self) -> String {
        match self {
            ConnectionState::Disconnected => "Not connected".into(),
            ConnectionState::Connecting => "Connecting...".into(),
            ConnectionState::TlsHandshaking => "Securing connection (TLS)...".into(),
            ConnectionState::Authenticating => "Signing in...".into(),
            ConnectionState::Connected => "Connected".into(),
            ConnectionState::Selected(f) => format!("Connected - {f}"),
            ConnectionState::Offline => "Offline - mail will queue".into(),
            ConnectionState::Failed(m) => format!("Connection failed: {m}"),
        }
    }
    pub fn is_connected(&self) -> bool {
        matches!(
            self,
            ConnectionState::Connected | ConnectionState::Selected(_)
        )
    }
}

// ---------------------------------------------------------------- transport

/// A byte stream that knows whether it is encrypted and can be
/// upgraded in place for STARTTLS. Tests inject a mock transport
/// over a loopback socket; production uses [`RealTransport`].
pub trait Transport: Read + Write {
    fn is_encrypted(&self) -> bool;
    /// Upgrade a plaintext stream to TLS for `host` (SNI +
    /// certificate hostname verification).
    fn start_tls(&mut self, host: &str) -> MailResult<()>;
    /// Adjust the read timeout. IDLE raises it past the normal
    /// command timeout and restores it afterwards. The default
    /// is a no-op for transports that cannot adjust it; such a
    /// transport's own timeout then bounds an IDLE wait, which
    /// `idle` surfaces as a clean re-issue point, not an error.
    fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> MailResult<()> {
        Ok(())
    }
}

enum Inner {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
}

/// Production transport: plain TCP, or the foundation TLS 1.3
/// client for implicit TLS / STARTTLS upgrade.
pub struct RealTransport {
    inner: Option<Inner>,
}

impl RealTransport {
    pub fn is_encrypted(&self) -> bool {
        matches!(self.inner, Some(Inner::Tls(_)))
    }
}

impl Read for RealTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            Some(Inner::Plain(s)) => s.read(buf),
            Some(Inner::Tls(s)) => s.read(buf),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "transport closed",
            )),
        }
    }
}
impl Write for RealTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.inner {
            Some(Inner::Plain(s)) => s.write(buf),
            Some(Inner::Tls(s)) => s.write(buf),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "transport closed",
            )),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            Some(Inner::Plain(s)) => s.flush(),
            Some(Inner::Tls(s)) => s.flush(),
            None => Ok(()),
        }
    }
}

fn tls_config() -> MailResult<TlsConnectConfig> {
    let roots = RootStore::system_cached()
        .map_err(|e| MailError::Tls(format!("loading system trust roots: {e}")))?;
    let mut cfg = TlsConnectConfig::new(roots);
    cfg.alpn = Vec::new(); // mail protocols do not negotiate ALPN here
    cfg.timeout = Some(IO_TIMEOUT);
    Ok(cfg)
}

impl Transport for RealTransport {
    fn is_encrypted(&self) -> bool {
        RealTransport::is_encrypted(self)
    }
    fn start_tls(&mut self, host: &str) -> MailResult<()> {
        match self.inner.take() {
            Some(Inner::Plain(tcp)) => {
                let tls = TlsStream::connect_over(tcp, host, &tls_config()?)
                    .map_err(|e| MailError::Tls(e.to_string()))?;
                self.inner = Some(Inner::Tls(Box::new(tls)));
                Ok(())
            }
            other => {
                self.inner = other;
                proto("STARTTLS on an already-encrypted or closed transport")
            }
        }
    }
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> MailResult<()> {
        match &self.inner {
            Some(Inner::Plain(tcp)) => tcp.set_read_timeout(timeout)?,
            Some(Inner::Tls(tls)) => tls.set_read_timeout(timeout)?,
            None => {
                return Err(MailError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "transport closed",
                )))
            }
        }
        Ok(())
    }
}

fn validate_host(host: &str) -> MailResult<()> {
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '@')
    {
        return invalid(format!("bad server host {host:?}"));
    }
    Ok(())
}

fn tcp_connect(host: &str, port: u16) -> MailResult<TcpStream> {
    validate_host(host)?;
    if port == 0 {
        return invalid("server port is 0");
    }
    let mut last: Option<io::Error> = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, IO_TIMEOUT) {
            Ok(s) => {
                s.set_read_timeout(Some(IO_TIMEOUT))?;
                s.set_write_timeout(Some(IO_TIMEOUT))?;
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(MailError::Io(last.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "host did not resolve")
    })))
}

/// Open the production transport for a server config. Implicit
/// TLS handshakes immediately; StartTls/None return plaintext and
/// the protocol client performs (or refuses) the upgrade.
pub fn connect_transport(config: &ServerConfig) -> MailResult<RealTransport> {
    match config.tls {
        TlsMode::ImplicitTls => {
            validate_host(&config.host)?;
            let tls = TlsStream::connect(&config.host, config.port, &tls_config()?)
                .map_err(|e| MailError::Tls(e.to_string()))?;
            Ok(RealTransport {
                inner: Some(Inner::Tls(Box::new(tls))),
            })
        }
        TlsMode::StartTls | TlsMode::None => Ok(RealTransport {
            inner: Some(Inner::Plain(tcp_connect(&config.host, config.port)?)),
        }),
    }
}

// ---------------------------------------------------------------- buffered line IO

struct Conn<T: Transport> {
    t: T,
    buf: Vec<u8>,
    pos: usize,
}

impl<T: Transport> Conn<T> {
    fn new(t: T) -> Self {
        Conn {
            t,
            buf: Vec::new(),
            pos: 0,
        }
    }
    fn buffered(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn fill(&mut self) -> MailResult<bool> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 8192];
        let n = self.t.read(&mut chunk)?;
        if n == 0 {
            return Ok(false);
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(true)
    }
    /// One CRLF/LF-terminated line, terminator stripped.
    fn read_line(&mut self) -> MailResult<Vec<u8>> {
        loop {
            if let Some(i) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + i;
                let mut line = self.buf[self.pos..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.pos = end + 1;
                if line.len() > MAX_LINE {
                    return proto("server line exceeds 64 KiB cap");
                }
                return Ok(line);
            }
            if self.buffered() > MAX_LINE {
                return proto("server line exceeds 64 KiB cap");
            }
            if !self.fill()? {
                return Err(MailError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed the connection",
                )));
            }
        }
    }
    fn read_exact(&mut self, n: usize) -> MailResult<Vec<u8>> {
        if n > MAX_LITERAL {
            return proto(format!("literal of {n} bytes exceeds 32 MiB cap"));
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let avail = self.buffered();
            if avail > 0 {
                let take = avail.min(n - out.len());
                out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
            } else if !self.fill()? {
                return Err(MailError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed inside a literal",
                )));
            }
        }
        Ok(out)
    }
    fn write_line(&mut self, line: &str) -> MailResult<()> {
        self.t.write_all(line.as_bytes())?;
        self.t.write_all(b"\r\n")?;
        self.t.flush()?;
        Ok(())
    }
    fn write_all(&mut self, data: &[u8]) -> MailResult<()> {
        self.t.write_all(data)?;
        self.t.flush()?;
        Ok(())
    }
    /// STARTTLS upgrade with the injection guard: nothing may be
    /// buffered past the upgrade reply.
    fn upgrade_tls(&mut self, host: &str) -> MailResult<()> {
        if self.buffered() > 0 {
            return proto("plaintext bytes buffered past STARTTLS reply; refusing upgrade");
        }
        self.t.start_tls(host)
    }
}

pub(crate) fn check_no_injection(what: &str, value: &str) -> MailResult<()> {
    // U+2028/U+2029 are line breaks to some parsers even
    // though they are not Cc controls: refuse, never emit a
    // header another reader could split differently.
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return invalid(format!("{what} contains control characters"));
    }
    Ok(())
}

/// IMAP quoted-string with `\` and `"` escaped.
pub(crate) fn imap_quote(value: &str) -> MailResult<String> {
    check_no_injection("IMAP string", value)?;
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// Parse a quoted string at the start of `s`; returns
/// (unescaped value, remainder after the closing quote).
pub(crate) fn parse_quoted(s: &str) -> Option<(String, &str)> {
    let s = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                let (_, next) = chars.next()?;
                out.push(next);
            }
            '"' => return Some((out, &s[i + 1..])),
            _ => out.push(c),
        }
    }
    None
}

// ---------------------------------------------------------------- IMAP

/// Per-folder counts from an untagged `* STATUS` response
/// (RFC 3501 section 6.3.10 items, carried on LIST by
/// RFC 5819 LIST-STATUS). Every field is optional: a server
/// reports only the items it was asked for and supports, and
/// an absent item is `None`, never a fabricated zero.
/// `highest_modseq` is the CONDSTORE (RFC 7162) STATUS item,
/// requested only when the server advertises CONDSTORE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FolderStatus {
    pub messages: Option<u64>,
    pub recent: Option<u64>,
    pub unseen: Option<u64>,
    pub uid_next: Option<u64>,
    pub uid_validity: Option<u64>,
    pub highest_modseq: Option<u64>,
    /// RFC 9051 `DELETED` STATUS item (rev2 sessions ask for
    /// it instead of the removed `RECENT`).
    pub deleted: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteFolder {
    pub name: String,
    pub delimiter: Option<String>,
    pub attributes: Vec<String>,
    pub kind: FolderKind,
    /// Counts from LIST-STATUS (RFC 5819) when the server
    /// advertised it and answered; `None` when not asked
    /// (no capability), refused, or omitted for this folder
    /// (e.g. a `\Noselect` parent, which RFC 5819 forbids
    /// STATUS for). Never synthesized from the local store.
    pub status: Option<FolderStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelectInfo {
    pub exists: u32,
    pub recent: u32,
    pub uid_validity: Option<u64>,
    pub uid_next: Option<u64>,
    pub read_only: bool,
    /// CONDSTORE (RFC 7162) highest modification sequence, when
    /// the server reports one (`[HIGHESTMODSEQ n]`).
    pub highest_modseq: Option<u64>,
    /// True when the server answered `[NOMODSEQ]`: this folder
    /// has no permanent modseqs, so `CHANGEDSINCE` /
    /// `UNCHANGEDSINCE` must not be used for it and any stored
    /// modseq for the folder is stale. Distinct from
    /// `highest_modseq == None` on a plain SELECT that simply
    /// never asked.
    pub nomodseq: bool,
}

/// How a conditional flag store changes flags (RFC 7162
/// `UID STORE (UNCHANGEDSINCE m) [+|-]FLAGS (...)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagStoreMode {
    Add,
    Remove,
    Replace,
}

/// Outcome of a conditional `UID STORE (UNCHANGEDSINCE m)`.
/// The tagged reply is OK even when some messages conflict;
/// those UIDs arrive in the `[MODIFIED uid-set]` response code
/// and their flags were NOT changed by this store. `updated`
/// holds the FETCH records for messages the store applied to,
/// `conflict_state` the FETCH records (current flags/modseq,
/// when the server sent them) for the conflicted ones, so the
/// caller can re-sync or retry against the newer modseq
/// instead of silently overwriting another client's change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConditionalStoreResult {
    pub updated: Vec<(u64, Flags, Option<u64>)>,
    pub modified: Vec<u64>,
    pub conflict_state: Vec<(u64, Flags, Option<u64>)>,
}

impl ConditionalStoreResult {
    /// True when every requested message was stored (no
    /// `[MODIFIED ...]` conflict was reported).
    pub fn all_applied(&self) -> bool {
        self.modified.is_empty()
    }
}

/// RFC 2177 recommends re-issuing IDLE at least every 29 minutes
/// so NAT/firewall state and server timers do not kill the wait.
/// `idle` uses this as its read timeout and returns cleanly at
/// that point so the caller can immediately re-IDLE.
pub const IDLE_REISSUE_SECS: u64 = 29 * 60;

/// QRESYNC (RFC 7162) quick-resynchronisation parameters for
/// [`ImapClient::select_qresync`]: the UIDVALIDITY and
/// HIGHESTMODSEQ from the previous sync of the same folder,
/// plus optionally the UIDs held locally (`known-uids`, a
/// concrete UID set without `*`). The server answers with
/// `VANISHED (EARLIER)` for known UIDs expunged since
/// `modseq` and flag FETCH records for messages changed since
/// then, instead of the client diffing a full UID SEARCH.
/// Seq-match-data is not sent (see module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QresyncParams {
    pub uid_validity: u64,
    pub modseq: u64,
    pub known_uids: Option<String>,
}

impl QresyncParams {
    fn validate(&self) -> MailResult<()> {
        if self.uid_validity == 0 || self.modseq == 0 {
            return invalid("QRESYNC needs a non-zero UIDVALIDITY and modseq");
        }
        if let Some(known) = &self.known_uids {
            validate_uid_set(known)?;
            if known.contains('*') {
                return invalid("QRESYNC known-uids must be concrete UIDs, not *");
            }
        }
        Ok(())
    }
    fn select_param(&self) -> String {
        match &self.known_uids {
            Some(known) => format!(
                " (QRESYNC ({} {} {}))",
                self.uid_validity, self.modseq, known
            ),
            None => format!(" (QRESYNC ({} {}))", self.uid_validity, self.modseq),
        }
    }
}

/// Result of a QRESYNC SELECT: the usual [`SelectInfo`] plus
/// what changed since the supplied modseq. `vanished_earlier`
/// is only trustworthy when `info.uid_validity` still equals
/// the requested validity (a conforming server sends no
/// VANISHED at all on a validity mismatch; callers check
/// anyway before deleting local mail).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QresyncSelect {
    pub info: SelectInfo,
    pub vanished_earlier: Vec<u64>,
    pub flag_changes: Vec<(u64, Flags, Option<u64>)>,
}

/// Result of `UID FETCH ... (CHANGEDSINCE m VANISHED)`
/// (RFC 7162): flag changes plus the UIDs from the requested
/// set that were expunged since `m`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangedSinceVanished {
    pub changed: Vec<(u64, Flags, Option<u64>)>,
    pub vanished: Vec<u64>,
}

/// Compact a UID list into range form (`1,2,3,5` -> `1:3,5`)
/// for a QRESYNC known-uids parameter. Input need not be
/// sorted or unique. Returns `None` for an empty list or a
/// result over the 4096-byte UID-set cap, so the caller omits
/// known-uids rather than sending an over-long command line.
pub fn compact_uid_set(uids: &[u64]) -> Option<String> {
    let mut sorted: Vec<u64> = uids.iter().copied().filter(|u| *u > 0).collect();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let (mut start, mut prev) = (sorted[0], sorted[0]);
    for uid in sorted.into_iter().skip(1) {
        if uid == prev + 1 {
            prev = uid;
        } else {
            parts.push(if start == prev {
                start.to_string()
            } else {
                format!("{start}:{prev}")
            });
            start = uid;
            prev = uid;
        }
    }
    parts.push(if start == prev {
        start.to_string()
    } else {
        format!("{start}:{prev}")
    });
    let joined = parts.join(",");
    (joined.len() <= 4096).then_some(joined)
}

/// An untagged mailbox update, as delivered during IDLE and
/// collected during any other command (see
/// [`ImapClient::take_events`]). Sequence numbers are only valid
/// at the instant they arrive; UIDs are the stable key, which is
/// why `apply_mailbox_events` never deletes by sequence number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxEvent {
    Exists {
        count: u32,
    },
    Recent {
        count: u32,
    },
    /// `* n EXPUNGE`: message at sequence `seq` was removed and
    /// later sequence numbers shifted down by one.
    Expunge {
        seq: u32,
    },
    /// `* n FETCH (UID u FLAGS (...) [MODSEQ m])` with no body
    /// literal: a flag change made by another client.
    FlagsChanged {
        seq: u32,
        uid: Option<u64>,
        flags: Flags,
        modseq: Option<u64>,
    },
    /// `* VANISHED [(EARLIER)] uid-set` (QRESYNC, RFC 7162).
    Vanished {
        uid_set: String,
        earlier: bool,
    },
    /// Server is closing the connection; text is scrubbed.
    Bye(String),
}

/// Result of an APPEND. `uid`/`uid_validity` come from the
/// UIDPLUS `[APPENDUID validity uid]` response code and are
/// `None` on servers without UIDPLUS (the message was still
/// stored; the caller just cannot label it by UID yet).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppendResult {
    pub uid_validity: Option<u64>,
    pub uid: Option<u64>,
}

/// Result of a `UID MOVE` (RFC 6851) or `UID COPY` (RFC 3501).
/// `source_uids`/`dest_uids` come from the UIDPLUS
/// `[COPYUID <dest-validity> <source-set> <dest-set>]` response
/// code and are parallel (same length, same order); both are
/// empty when the server sent no COPYUID (no UIDPLUS), in
/// which case a tagged OK is the only evidence and the caller
/// re-labels by Message-ID on the next sync of the destination.
/// A requested UID missing from a present COPYUID source set
/// was not moved (it no longer exists in the source folder).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MoveResult {
    /// UIDVALIDITY of the destination folder, from COPYUID.
    pub dest_uid_validity: Option<u64>,
    pub source_uids: Vec<u64>,
    pub dest_uids: Vec<u64>,
    /// Sequence numbers expunged from the source folder, in
    /// arrival order (each valid only as reported).
    pub expunged: Vec<u32>,
    /// True when the server performed a real MOVE; false for
    /// the COPY + `\Deleted` + UID EXPUNGE fallback.
    pub used_move: bool,
    /// False for a plain COPY (source copies stay by design)
    /// and on the fallback path when the COPY landed but
    /// marking/expunging the source copy then failed: the
    /// destination copy exists (relabel to it; retrying the
    /// whole move would file a duplicate), and the source copy
    /// remains until another client expunges it.
    pub source_removed: bool,
    /// Scrubbed reason when `source_removed` is false.
    pub source_removal_error: Option<String>,
}

impl MoveResult {
    /// Destination UID for a moved source UID, when COPYUID
    /// reported one.
    pub fn dest_uid_for(&self, source_uid: u64) -> Option<u64> {
        self.source_uids
            .iter()
            .position(|u| *u == source_uid)
            .and_then(|i| self.dest_uids.get(i).copied())
    }
    /// True when COPYUID was reported at all, so absence of a
    /// UID from `source_uids` means "not moved", not "unknown".
    pub fn has_copyuid(&self) -> bool {
        self.dest_uid_validity.is_some()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteMessage {
    pub seq: u32,
    pub uid: Option<u64>,
    pub flags: Flags,
    /// Per-message CONDSTORE modseq when the FETCH carried one
    /// (only requested while CONDSTORE is active).
    pub modseq: Option<u64>,
    pub size_bytes: Option<u64>,
    pub internal_date: Option<String>,
    /// Parsed headers (fetch_headers) or full message (fetch_message).
    pub parsed: ParsedMessage,
    /// Raw literal bytes as received (headers block or RFC 5322).
    pub raw: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImapSearch {
    pub unseen_only: bool,
    pub flagged_only: bool,
    pub from_contains: Option<String>,
    pub subject_contains: Option<String>,
    pub text_contains: Option<String>,
    /// RFC 3501 date, e.g. `1-Dec-2026` (validated, no injection).
    pub since: Option<String>,
    /// `HEADER Message-ID <value>` — used to check whether a
    /// sent message already reached the server Sent folder
    /// before re-APPENDing it.
    pub header_message_id: Option<String>,
    /// UID set/range criteria, e.g. `101:*` for incremental
    /// sync (validated as a UID set, no injection).
    pub uid_range: Option<String>,
    /// RFC 6203 FUZZY: wrap the criteria above in one
    /// `FUZZY (...)` search key and let the server match
    /// inexactly (implementation-defined; results may vary
    /// between searches). Needs at least one explicit
    /// criterion and the `SEARCH=FUZZY` capability, both
    /// enforced before anything is sent.
    pub fuzzy: bool,
    /// RFC 5032 WITHIN: internal-date age keys in seconds
    /// (`OLDER n` / `YOUNGER n`); needs the `WITHIN`
    /// capability, enforced before anything is sent.
    pub older_secs: Option<u64>,
    pub younger_secs: Option<u64>,
    /// Gmail `X-GM-RAW` query (Gmail search syntax, passed
    /// through uninterpreted); needs `X-GM-EXT-1`.
    pub gmail_raw: Option<String>,
    /// Gmail `X-GM-MSGID` / `X-GM-THRID` 64-bit IDs; needs
    /// `X-GM-EXT-1`.
    pub gmail_msgid: Option<u64>,
    pub gmail_thrid: Option<u64>,
    /// Gmail `X-GM-LABELS` single-label key; needs
    /// `X-GM-EXT-1`.
    pub gmail_label: Option<String>,
}

impl ImapSearch {
    fn to_criteria(&self) -> MailResult<String> {
        let mut parts: Vec<String> = Vec::new();
        if self.unseen_only {
            parts.push("UNSEEN".into());
        }
        if self.flagged_only {
            parts.push("FLAGGED".into());
        }
        let needle = |what: &str, v: &str| -> MailResult<String> {
            if v.trim().is_empty() || v.chars().count() > 512 {
                return invalid(format!("bad {what} search text"));
            }
            imap_quote(v)
        };
        if let Some(v) = &self.from_contains {
            parts.push(format!("FROM {}", needle("FROM", v)?));
        }
        if let Some(v) = &self.subject_contains {
            parts.push(format!("SUBJECT {}", needle("SUBJECT", v)?));
        }
        if let Some(v) = &self.text_contains {
            parts.push(format!("TEXT {}", needle("TEXT", v)?));
        }
        if let Some(v) = &self.since {
            // d-Mon-yyyy with a real month and day range.
            let fields: Vec<&str> = v.split('-').collect();
            let valid = fields.len() == 3
                && fields[0]
                    .parse::<u32>()
                    .is_ok_and(|d| (1..=31).contains(&d))
                && matches!(
                    fields[1].to_ascii_lowercase().as_str(),
                    "jan"
                        | "feb"
                        | "mar"
                        | "apr"
                        | "may"
                        | "jun"
                        | "jul"
                        | "aug"
                        | "sep"
                        | "oct"
                        | "nov"
                        | "dec"
                )
                && fields[2].len() == 4
                && fields[2].bytes().all(|b| b.is_ascii_digit());
            if !valid {
                return invalid(format!("bad SINCE date {v:?}"));
            }
            parts.push(format!("SINCE {v}"));
        }
        if let Some(v) = &self.header_message_id {
            parts.push(format!("HEADER Message-ID {}", needle("HEADER", v)?));
        }
        if let Some(secs) = self.older_secs {
            parts.push(within_wire(WithinAge::Older(secs))?);
        }
        if let Some(secs) = self.younger_secs {
            parts.push(within_wire(WithinAge::Younger(secs))?);
        }
        if let Some(v) = &self.gmail_raw {
            if self.fuzzy {
                return invalid("X-GM-RAW cannot ride inside a FUZZY search key");
            }
            parts.push(format!("X-GM-RAW {}", validate_gmail_raw(v)?));
        }
        if let Some(id) = self.gmail_msgid {
            if id == 0 {
                return invalid("X-GM-MSGID must be non-zero");
            }
            parts.push(format!("X-GM-MSGID {id}"));
        }
        if let Some(id) = self.gmail_thrid {
            if id == 0 {
                return invalid("X-GM-THRID must be non-zero");
            }
            parts.push(format!("X-GM-THRID {id}"));
        }
        if let Some(v) = &self.gmail_label {
            parts.push(format!("X-GM-LABELS {}", gmail_label_wire(v)?));
        }
        if let Some(v) = &self.uid_range {
            validate_uid_set(v)?;
            parts.push(format!("UID {v}"));
        }
        if parts.is_empty() {
            if self.fuzzy {
                return invalid("FUZZY search needs at least one explicit criterion, not bare ALL");
            }
            parts.push("ALL".into());
        }
        if self.fuzzy {
            Ok(format!("FUZZY ({})", parts.join(" ")))
        } else {
            Ok(parts.join(" "))
        }
    }
}

pub fn flags_to_imap(flags: &Flags) -> String {
    let mut parts = Vec::new();
    if flags.read {
        parts.push("\\Seen");
    }
    if flags.answered {
        parts.push("\\Answered");
    }
    if flags.flagged {
        parts.push("\\Flagged");
    }
    if flags.deleted {
        parts.push("\\Deleted");
    }
    if flags.draft {
        parts.push("\\Draft");
    }
    format!("({})", parts.join(" "))
}

pub fn parse_imap_flags(list: &str) -> Flags {
    let mut flags = Flags::default();
    // IMAP separates flags with SP only; NBSP/tab-glued
    // tokens are not flags another reader would agree on.
    for token in list.split([' ', '(', ')']) {
        match token.to_ascii_lowercase().as_str() {
            "\\seen" => flags.read = true,
            "\\flagged" => flags.flagged = true,
            "\\answered" => flags.answered = true,
            "\\draft" => flags.draft = true,
            "\\deleted" => flags.deleted = true,
            _ => {}
        }
    }
    flags
}

pub(crate) struct ImapLine {
    pub(crate) text: String,
    pub(crate) literals: Vec<Vec<u8>>,
}

/// One untagged update received while idling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdleEvent {
    Exists(u32),
    Recent(u32),
    Expunge(u32),
    /// `* n FETCH (...)` flag/content update (raw line kept).
    Fetch(String),
    /// `* VANISHED [(EARLIER)] uid-set` (QRESYNC, RFC 7162):
    /// replaces EXPUNGE once QRESYNC is enabled on the IDLE
    /// connection. Carries the raw UID set.
    Vanished(String),
    Bye(String),
    Timeout,
    Other(String),
}

impl IdleEvent {
    /// True when the folder changed and a resync is worthwhile.
    pub fn needs_resync(&self) -> bool {
        matches!(
            self,
            IdleEvent::Exists(_)
                | IdleEvent::Recent(_)
                | IdleEvent::Expunge(_)
                | IdleEvent::Fetch(_)
                | IdleEvent::Vanished(_)
        )
    }
}

fn parse_idle_event(text: &str) -> IdleEvent {
    let upper = text.to_ascii_uppercase();
    if upper.starts_with("* BYE") {
        return IdleEvent::Bye(scrub(text, None));
    }
    if let Some(MailboxEvent::Vanished { uid_set, .. }) = parse_untagged_event(text) {
        return IdleEvent::Vanished(uid_set);
    }
    let mut parts = text.split_whitespace();
    if parts.next() == Some("*") {
        if let Some(n) = parts.next().and_then(|n| n.parse::<u32>().ok()) {
            return match parts.next().unwrap_or("").to_ascii_uppercase().as_str() {
                "EXISTS" => IdleEvent::Exists(n),
                "RECENT" => IdleEvent::Recent(n),
                "EXPUNGE" => IdleEvent::Expunge(n),
                "FETCH" => IdleEvent::Fetch(scrub(text, None)),
                _ => IdleEvent::Other(scrub(text, None)),
            };
        }
    }
    IdleEvent::Other(scrub(text, None))
}

pub struct ImapClient<T: Transport> {
    conn: Conn<T>,
    tag: u32,
    state: ConnectionState,
    capabilities: Vec<String>,
    selected: Option<String>,
    pending_events: Vec<MailboxEvent>,
    idle_tag: Option<String>,
    /// Extensions turned on with ENABLE (RFC 5161), e.g. QRESYNC.
    enabled: Vec<String>,
    /// CONDSTORE is active for the selected folder (via
    /// `ENABLE CONDSTORE`/`ENABLE QRESYNC` connection-wide, or
    /// a `SELECT (CONDSTORE)` / QRESYNC SELECT for this folder).
    /// `CHANGEDSINCE` and `UNCHANGEDSINCE` are only legal then.
    condstore_active: bool,
    /// Selected folder answered `[NOMODSEQ]`.
    selected_nomodseq: bool,
    /// `ENABLE CONDSTORE` was refused on this connection;
    /// do not re-ask for every folder (SELECT (CONDSTORE)
    /// remains the per-folder fallback).
    condstore_enable_refused: bool,
    /// Mechanism that actually signed this connection in
    /// (negotiation result, for status/diagnostics).
    last_auth_mechanism: Option<crate::sasl::SaslMechanism>,
    /// Endpoint identity for OAUTHBEARER host/port pairs.
    peer_host: Option<String>,
    peer_port: Option<u16>,
}

impl ImapClient<RealTransport> {
    /// Connect per the account's IMAP config, performing the
    /// STARTTLS upgrade when configured (never downgrading).
    pub fn connect(config: &ServerConfig) -> MailResult<Self> {
        let transport = connect_transport(config)?;
        let mut client = ImapClient::new(transport)?;
        client.set_peer(&config.host, config.port);
        if config.tls == TlsMode::StartTls {
            client.start_tls(&config.host)?;
        }
        Ok(client)
    }
}

impl<T: Transport> ImapClient<T> {
    /// Wrap a transport and consume the greeting.
    pub fn new(transport: T) -> MailResult<Self> {
        let mut client = ImapClient {
            conn: Conn::new(transport),
            tag: 0,
            state: ConnectionState::Connecting,
            capabilities: Vec::new(),
            selected: None,
            pending_events: Vec::new(),
            idle_tag: None,
            enabled: Vec::new(),
            condstore_active: false,
            selected_nomodseq: false,
            condstore_enable_refused: false,
            last_auth_mechanism: None,
            peer_host: None,
            peer_port: None,
        };
        let greeting = client.read_line()?;
        let upper = greeting.text.to_ascii_uppercase();
        if upper.starts_with("* BYE") {
            client.state = ConnectionState::Failed("server refused connection".into());
            return Err(MailError::Server(scrub(&greeting.text, None)));
        }
        if !(upper.starts_with("* OK") || upper.starts_with("* PREAUTH")) {
            return proto(format!(
                "unexpected IMAP greeting: {}",
                scrub(&greeting.text, None)
            ));
        }
        client.capabilities = parse_capability_bracket(&greeting.text);
        client.state = if upper.starts_with("* PREAUTH") {
            ConnectionState::Connected
        } else {
            ConnectionState::Disconnected
        };
        Ok(client)
    }

    pub fn state(&self) -> &ConnectionState {
        &self.state
    }
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }
    pub fn is_encrypted(&self) -> bool {
        self.conn.t.is_encrypted()
    }

    fn read_line(&mut self) -> MailResult<ImapLine> {
        // A line may end in a literal marker `{n}`; the literal
        // bytes follow, then the rest of the response line. Loop
        // so multi-literal responses assemble into one record with
        // \u{1}N\u{1} placeholders marking each literal.
        let mut text = String::new();
        let mut literals: Vec<Vec<u8>> = Vec::new();
        let mut literal_bytes = 0usize;
        loop {
            let raw = self.conn.read_line()?;
            if raw.contains(&0) {
                return proto("server line contains NUL bytes");
            }
            let line = String::from_utf8_lossy(&raw).into_owned();
            if text.len() + line.len() > 256 * 1024 {
                return proto("IMAP response text exceeds 256 KiB cap");
            }
            if let Some(n) = trailing_literal_len(&line) {
                if literals.len() >= MAX_RESPONSE_LITERALS {
                    return proto("IMAP response carries too many literals");
                }
                literal_bytes = literal_bytes.saturating_add(n);
                if literal_bytes > MAX_RESPONSE_BYTES {
                    return proto("IMAP response literals exceed 32 MiB total cap");
                }
                let head = line[..line.rfind('{').unwrap()].to_string();
                text.push_str(&head);
                text.push_str(&format!("\u{1}{}\u{1}", literals.len()));
                literals.push(self.conn.read_exact(n)?);
                // Continuation of the same response follows.
                continue;
            }
            text.push_str(&line);
            return Ok(ImapLine { text, literals });
        }
    }

    /// Run a tagged command; returns untagged lines. `secret` is
    /// only used to scrub server text out of errors.
    pub(crate) fn command(
        &mut self,
        cmd: &str,
        secret: Option<&Secret>,
    ) -> MailResult<Vec<ImapLine>> {
        Ok(self.command_with_tagged(cmd, secret)?.0)
    }

    /// Like [`ImapClient::command`], but also returns the tagged
    /// OK line text, for response codes that live there
    /// (`[MODIFIED uid-set]`, `[APPENDUID ...]`).
    pub(crate) fn command_with_tagged(
        &mut self,
        cmd: &str,
        secret: Option<&Secret>,
    ) -> MailResult<(Vec<ImapLine>, String)> {
        self.tag = self.tag.wrapping_add(1).max(1);
        let tag = format!("a{:03}", self.tag);
        self.conn.write_line(&format!("{tag} {cmd}"))?;
        let mut untagged = Vec::new();
        let mut untagged_bytes = 0usize;
        loop {
            let line = self.read_line()?;
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                let upper = rest.to_ascii_uppercase();
                if upper.starts_with("OK") {
                    // Refresh capabilities if the OK carried them.
                    let caps = parse_capability_bracket(&line.text);
                    if !caps.is_empty() {
                        self.capabilities = caps;
                    }
                    return Ok((untagged, line.text.clone()));
                }
                if upper.starts_with("NO") || upper.starts_with("BAD") {
                    return Err(MailError::Server(scrub(rest, secret)));
                }
                return proto(format!(
                    "unexpected tagged reply: {}",
                    scrub(&line.text, secret)
                ));
            }
            if line.text.to_ascii_uppercase().starts_with("* BYE") {
                self.state = ConnectionState::Disconnected;
                return Err(MailError::Server(scrub(&line.text, secret)));
            }
            if line.text.starts_with("+ ") || line.text == "+" {
                return proto("unexpected IMAP continuation request");
            }
            if let Some(event) = parse_untagged_event(&line.text) {
                if self.pending_events.len() < 10_000 {
                    self.pending_events.push(event);
                }
            }
            untagged_bytes = untagged_bytes
                .saturating_add(line.text.len())
                .saturating_add(line.literals.iter().map(|l| l.len()).sum::<usize>());
            if untagged_bytes > MAX_UNTAGGED_BYTES {
                return proto("untagged responses exceed 128 MiB total cap");
            }
            untagged.push(line);
            if untagged.len() > 100_000 {
                return proto("too many untagged responses");
            }
        }
    }

    pub fn capability(&mut self) -> MailResult<Vec<String>> {
        let lines = self.command("CAPABILITY", None)?;
        for line in &lines {
            let upper = line.text.to_ascii_uppercase();
            if let Some(i) = upper.find("* CAPABILITY") {
                self.capabilities = sanitize_capabilities(line.text[i + 12..].split_whitespace());
            }
        }
        Ok(self.capabilities.clone())
    }

    pub(crate) fn has_cap(&self, cap: &str) -> bool {
        // RFC 9051: IMAP4rev2 folds in extensions many servers
        // then omit by name; they still count as offered.
        crate::imap_rev2::capability_offered(&self.capabilities, cap)
    }

    /// True when the server advertises IMAP4rev2 (RFC 9051).
    pub fn supports_imap4rev2(&self) -> bool {
        self.has_cap("IMAP4REV2")
    }
    /// True once `ENABLE IMAP4rev2` was confirmed here.
    pub fn imap4rev2_enabled(&self) -> bool {
        self.enabled.iter().any(|c| c == "IMAP4REV2")
    }
    /// True when the server advertises REPLACE (RFC 8508).
    pub fn supports_replace(&self) -> bool {
        self.has_cap("REPLACE")
    }
    /// RFC 9738 MESSAGELIMIT/SAVELIMIT as advertised.
    pub fn message_limits(&self) -> crate::imap_rev2::MessageLimits {
        crate::imap_rev2::parse_message_limits(&self.capabilities)
    }
    /// Interpreted session profile (rev1/rev2, UTF-8 session,
    /// REPLACE, limits) for status/diagnostics reporting.
    pub fn session_profile(&self) -> crate::imap_rev2::ImapSessionProfile {
        crate::imap_rev2::session_profile(&self.capabilities, &self.enabled)
    }

    pub fn supports_idle(&self) -> bool {
        self.has_cap("IDLE")
    }
    pub fn supports_uidplus(&self) -> bool {
        self.has_cap("UIDPLUS")
    }
    pub fn supports_move(&self) -> bool {
        self.has_cap("MOVE")
    }
    pub fn supports_condstore(&self) -> bool {
        self.has_cap("CONDSTORE")
    }
    pub fn supports_qresync(&self) -> bool {
        self.has_cap("QRESYNC")
    }
    pub fn supports_enable(&self) -> bool {
        self.has_cap("ENABLE")
    }
    /// RFC 6154 `SPECIAL-USE`: server can label Sent/Trash/
    /// Drafts/Junk/Archive folders with attributes.
    pub fn supports_special_use(&self) -> bool {
        self.has_cap("SPECIAL-USE")
    }
    /// RFC 5258 `LIST-EXTENDED`: enables `LIST ... RETURN (...)`.
    pub fn supports_list_extended(&self) -> bool {
        self.has_cap("LIST-EXTENDED")
    }
    /// RFC 5819 `LIST-STATUS`: `LIST ... RETURN (STATUS (...))`
    /// returns per-folder counts with the listing.
    pub fn supports_list_status(&self) -> bool {
        self.has_cap("LIST-STATUS")
    }
    /// RFC 7888 `LITERAL+`: non-synchronizing APPEND literals
    /// of any size.
    pub fn supports_literal_plus(&self) -> bool {
        self.has_cap("LITERAL+")
    }
    /// RFC 7888 `LITERAL-`: non-synchronizing APPEND literals
    /// up to [`LITERAL_MINUS_MAX`] octets.
    pub fn supports_literal_minus(&self) -> bool {
        self.has_cap("LITERAL-")
    }
    /// Leap-15 quota (RFC 2087 `QUOTA`, or RFC 9208
    /// `QUOTA=RES-*` which replaced the plain token).
    pub fn supports_quota(&self) -> bool {
        capabilities_offer_quota(&self.capabilities)
    }
    /// Resource names advertised via `QUOTA=RES-*`; empty for
    /// a plain RFC 2087 `QUOTA` server.
    pub fn quota_resource_names(&self) -> Vec<String> {
        quota_resources_from_capabilities(&self.capabilities)
    }

    fn require_quota(&mut self) -> MailResult<()> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        if !self.capabilities.is_empty() && !self.supports_quota() {
            return Err(MailError::NotConfigured(
                "server does not advertise IMAP QUOTA",
            ));
        }
        Ok(())
    }

    /// `GETQUOTAROOT <mailbox>` (RFC 2087 section 4.3): which
    /// quota roots govern the mailbox, plus the quota for each
    /// root the server reports inline. Refused locally when
    /// the server is known not to advertise quota.
    pub fn get_quota_root(
        &mut self,
        mailbox: &str,
    ) -> MailResult<(Vec<QuotaRoot>, Vec<MailboxQuota>)> {
        check_no_injection("mailbox name", mailbox)?;
        self.require_quota()?;
        let lines = self.command(&format!("GETQUOTAROOT {}", imap_quote(mailbox)?), None)?;
        let texts: Vec<String> = lines.iter().map(|l| l.text.clone()).collect();
        Ok(parse_quota_responses(&texts))
    }

    /// `GETQUOTA <root>` (RFC 2087 section 4.2): the quota for
    /// one root. `Ok(None)` when the server answered OK with
    /// no quota line for that root (reported, not invented).
    pub fn get_quota(&mut self, root: &str) -> MailResult<Option<MailboxQuota>> {
        check_no_injection("quota root", root)?;
        self.require_quota()?;
        let lines = self.command(&format!("GETQUOTA {}", imap_quote(root)?), None)?;
        let texts: Vec<String> = lines.iter().map(|l| l.text.clone()).collect();
        let (_, quotas) = parse_quota_responses(&texts);
        let mut quotas = quotas;
        if let Some(i) = quotas.iter().position(|q| q.root == root) {
            return Ok(Some(quotas.remove(i)));
        }
        Ok(quotas.into_iter().next())
    }

    /// `SETQUOTA <root> (<resource> <limit> ...)` (RFC 2087
    /// section 4.1). An admin operation on most servers: a
    /// refusal surfaces as [`MailError::Server`], never hidden.
    /// Returns the quota the server reports back, if any.
    pub fn set_quota(
        &mut self,
        root: &str,
        resources: &[(String, u64)],
    ) -> MailResult<Option<MailboxQuota>> {
        check_no_injection("quota root", root)?;
        validate_setquota(resources).map_err(MailError::InvalidInput)?;
        self.require_quota()?;
        let list: Vec<String> = resources
            .iter()
            .map(|(name, limit)| format!("{} {}", name.to_ascii_uppercase(), limit))
            .collect();
        let lines = self.command(
            &format!("SETQUOTA {} ({})", imap_quote(root)?, list.join(" ")),
            None,
        )?;
        let texts: Vec<String> = lines.iter().map(|l| l.text.clone()).collect();
        Ok(parse_quota_responses(&texts).1.into_iter().next())
    }
    /// True once `ENABLE QRESYNC` succeeded on this connection.
    pub fn qresync_enabled(&self) -> bool {
        self.enabled.iter().any(|c| c == "QRESYNC")
    }
    /// True once `ENABLE CONDSTORE` succeeded on this
    /// connection. Enabling QRESYNC implicitly enables
    /// CONDSTORE (RFC 7162), so that counts too.
    pub fn condstore_enabled(&self) -> bool {
        self.enabled
            .iter()
            .any(|c| c == "CONDSTORE" || c == "QRESYNC")
    }
    /// True when CONDSTORE is active for the selected folder
    /// (connection-wide ENABLE, or `SELECT (CONDSTORE)`).
    pub fn condstore_active(&self) -> bool {
        self.condstore_active
    }
    /// Folder currently SELECTed/EXAMINEd, if any.
    pub fn selected_folder(&self) -> Option<&str> {
        self.selected.as_deref()
    }
    /// Drain untagged mailbox events collected during commands
    /// since the last call (IDLE returns its events directly and
    /// does not queue them here).
    pub fn take_events(&mut self) -> Vec<MailboxEvent> {
        std::mem::take(&mut self.pending_events)
    }

    /// Error only when capabilities are known and `cap` is
    /// absent; with unknown capabilities the command is attempted
    /// and the server's own NO/BAD is surfaced.
    fn require_cap(&mut self, cap: &str) -> MailResult<()> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        if !self.capabilities.is_empty() && !self.has_cap(cap) {
            return Err(MailError::NotConfigured(match cap {
                "IDLE" => "server does not advertise IMAP IDLE",
                "CONDSTORE" => "server does not advertise CONDSTORE",
                "UIDPLUS" => "server does not advertise UIDPLUS",
                "MOVE" => "server does not advertise MOVE",
                "QRESYNC" => "server does not advertise QRESYNC",
                "ENABLE" => "server does not advertise ENABLE",
                _ => "server does not advertise a required IMAP extension",
            }));
        }
        Ok(())
    }

    /// STARTTLS upgrade (RFC 3501 §6.2.1): requires the capability,
    /// then re-reads capabilities on the encrypted channel.
    pub fn start_tls(&mut self, host: &str) -> MailResult<()> {
        if self.is_encrypted() {
            return Ok(());
        }
        if self.capabilities.is_empty() {
            self.capability()?;
        }
        if !self.has_cap("STARTTLS") {
            return Err(MailError::InsecureTransport(
                "server does not offer STARTTLS and plaintext login is refused",
            ));
        }
        self.state = ConnectionState::TlsHandshaking;
        self.command("STARTTLS", None)?;
        self.conn.upgrade_tls(host)?;
        self.capabilities.clear();
        self.capability()?;
        self.state = ConnectionState::Disconnected;
        Ok(())
    }

    pub fn login(&mut self, username: &str, secret: &Secret) -> MailResult<()> {
        check_no_injection("username", username)?;
        if username.is_empty() || secret.is_empty() {
            return invalid("username and password are required");
        }
        if !self.is_encrypted() {
            return Err(MailError::InsecureTransport(
                "IMAP LOGIN requires implicit TLS or STARTTLS",
            ));
        }
        if self.has_cap("LOGINDISABLED") {
            return Err(MailError::InsecureTransport(
                "server advertises LOGINDISABLED on this connection",
            ));
        }
        self.state = ConnectionState::Authenticating;
        let cmd = format!(
            "LOGIN {} {}",
            imap_quote(username)?,
            imap_quote(secret.expose())?
        );
        match self.command(&cmd, Some(secret)) {
            Ok(_) => {
                self.state = ConnectionState::Connected;
                self.last_auth_mechanism = Some(crate::sasl::SaslMechanism::Login);
                // Capabilities change after login on many servers.
                let _ = self.capability();
                self.enable_utf8_accept_best_effort();
                Ok(())
            }
            Err(MailError::Server(m)) => {
                self.state = ConnectionState::Failed("sign-in refused".into());
                Err(MailError::AuthFailed(scrub(&m, Some(secret))))
            }
            Err(e) => {
                self.state = ConnectionState::Failed("sign-in failed".into());
                Err(e)
            }
        }
    }

    /// STATUS items asked for, in one place so LIST-STATUS
    /// and the standalone STATUS command agree. HIGHESTMODSEQ
    /// is a CONDSTORE item (RFC 7162 section 3.1.2): asking a
    /// non-CONDSTORE server for it is a BAD, so it is included
    /// only when advertised.
    fn status_items(&self) -> &'static str {
        // RFC 9051 removed the RECENT STATUS item (and the
        // \Recent flag / UNSEEN response code); a rev2 session
        // asks DELETED instead. Asking a strict rev2 server
        // for RECENT is a BAD.
        match (self.imap4rev2_enabled(), self.supports_condstore()) {
            (true, true) => "MESSAGES UNSEEN DELETED UIDNEXT UIDVALIDITY HIGHESTMODSEQ",
            (true, false) => "MESSAGES UNSEEN DELETED UIDNEXT UIDVALIDITY",
            (false, true) => "MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY HIGHESTMODSEQ",
            (false, false) => "MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY",
        }
    }

    /// List every folder, asking for SPECIAL-USE attributes
    /// (RFC 6154) when the server advertises them so localized
    /// system folders (e.g. `Papierkorb` with `\Trash`) map by
    /// attribute, not by English leaf name, and for per-folder
    /// counts via LIST-STATUS (RFC 5819) when advertised, so
    /// unread/total and UIDNEXT/UIDVALIDITY are known without
    /// SELECT-ing every folder. With LIST-EXTENDED (RFC 5258)
    /// one `LIST "" "*" RETURN (...)` carries both options;
    /// without it the SPECIAL-USE selection form returns *only*
    /// special folders, so it is merged into a plain listing
    /// instead of replacing it (custom folders must not
    /// vanish), and counts stay unknown (`status: None`).
    /// A tagged NO/BAD for an extension form (server
    /// advertised more than it implements) degrades one rung
    /// at a time -- STATUS+SPECIAL-USE, then SPECIAL-USE,
    /// then plain+selection -- rather than failing the
    /// listing; transport errors still propagate.
    pub fn list_folders(&mut self) -> MailResult<Vec<RemoteFolder>> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        if self.supports_list_extended()
            && (self.supports_special_use() || self.supports_list_status())
        {
            let mut options: Vec<String> = Vec::new();
            if self.supports_special_use() {
                options.push("SPECIAL-USE".to_string());
            }
            if self.supports_list_status() {
                options.push(format!("STATUS ({})", self.status_items()));
            }
            // Richest first, then drop STATUS, then drop both
            // (the plain+selection path below).
            for keep in (1..=options.len()).rev() {
                let cmd = format!("LIST \"\" \"*\" RETURN ({})", options[..keep].join(" "));
                match self.list_folders_cmd(&cmd) {
                    Ok(folders) => return Ok(folders),
                    Err(MailError::Server(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let mut folders = self.list_folders_cmd("LIST \"\" \"*\"")?;
        if self.supports_special_use() {
            match self.list_folders_cmd("LIST (SPECIAL-USE) \"\" \"*\"") {
                Ok(special) => merge_special_use(&mut folders, special),
                Err(MailError::Server(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(folders)
    }

    fn list_folders_cmd(&mut self, cmd: &str) -> MailResult<Vec<RemoteFolder>> {
        let lines = self.command(cmd, None)?;
        let mut out = Vec::new();
        let mut statuses: Vec<(String, FolderStatus)> = Vec::new();
        for line in &lines {
            if let Some(folder) = parse_list_line(&line.text) {
                out.push(folder);
            } else if let Some(status) = parse_status_line(&line.text) {
                statuses.push(status);
            }
        }
        // RFC 5819 interleaves each * STATUS after its * LIST,
        // but attach by name afterwards so ordering (and a
        // STATUS for a folder the LIST omitted) cannot
        // misattribute counts.
        for (name, status) in statuses {
            if let Some(folder) = out.iter_mut().find(|f| {
                f.name == name
                    || (name.eq_ignore_ascii_case("INBOX") && f.name.eq_ignore_ascii_case("INBOX"))
            }) {
                folder.status = Some(status);
            }
        }
        Ok(out)
    }

    /// Counts for one folder via the base RFC 3501 `STATUS`
    /// command (same items as LIST-STATUS), without SELECT-ing
    /// it. Prefer the counts already on [`RemoteFolder`] from
    /// `list_folders` when present; this is for refreshing a
    /// single folder. RFC 3501 warns STATUS is not a polling
    /// substitute for the selected folder (untagged EXISTS /
    /// flag FETCH already cover that), so callers should not
    /// point it at the selected mailbox in a loop.
    pub fn status(&mut self, folder: &str) -> MailResult<FolderStatus> {
        let cmd = format!("STATUS {} ({})", imap_quote(folder)?, self.status_items());
        let lines = self.command(&cmd, None)?;
        for line in &lines {
            if let Some((name, status)) = parse_status_line(&line.text) {
                if name == folder
                    || (name.eq_ignore_ascii_case("INBOX") && folder.eq_ignore_ascii_case("INBOX"))
                {
                    return Ok(status);
                }
            }
        }
        proto(format!("STATUS {folder:?} returned no status line"))
    }

    pub fn select(&mut self, folder: &str) -> MailResult<SelectInfo> {
        Ok(self.select_inner(folder, false, "")?.0)
    }
    pub fn examine(&mut self, folder: &str) -> MailResult<SelectInfo> {
        Ok(self.select_inner(folder, true, "")?.0)
    }

    /// SELECT with the CONDSTORE parameter (RFC 7162): asks the
    /// server to report `[HIGHESTMODSEQ n]` and to include
    /// MODSEQ in FETCH responses, enabling `fetch_changed_since`
    /// flag sync. Refused locally when the server is known not
    /// to advertise CONDSTORE, rather than sending a parameter
    /// it would reject as BAD.
    pub fn select_condstore(&mut self, folder: &str) -> MailResult<SelectInfo> {
        self.require_cap("CONDSTORE")?;
        Ok(self.select_inner(folder, false, " (CONDSTORE)")?.0)
    }

    /// Shared `ENABLE <ext>` (RFC 5161): refused locally when
    /// the server is known not to advertise the extension or
    /// ENABLE; a tagged OK whose `* ENABLED` omits the
    /// extension is surfaced as unsupported, never silently
    /// assumed on. Previously enabled extensions are kept
    /// (ENABLE is cumulative on a connection).
    fn enable_extension(&mut self, ext: &str) -> MailResult<()> {
        if self.enabled.iter().any(|c| c == ext) {
            return Ok(());
        }
        self.require_cap(ext)?;
        self.require_cap("ENABLE")?;
        let lines = self.command(&format!("ENABLE {ext}"), None)?;
        let mut confirmed: Vec<String> = Vec::new();
        for line in &lines {
            let upper = line.text.to_ascii_uppercase();
            if let Some(i) = upper.find("* ENABLED") {
                confirmed = line.text[i + 9..]
                    .split_whitespace()
                    .map(|c| c.to_ascii_uppercase())
                    .collect();
            }
        }
        if !confirmed.iter().any(|c| c == ext) {
            return Err(MailError::Unsupported(format!(
                "server did not confirm ENABLE {ext}"
            )));
        }
        for cap in confirmed {
            if !self.enabled.contains(&cap) {
                self.enabled.push(cap);
            }
        }
        if ext == "CONDSTORE" || ext == "QRESYNC" {
            self.condstore_active = true;
        }
        Ok(())
    }

    /// `ENABLE CONDSTORE` (RFC 5161 + RFC 7162): turns
    /// CONDSTORE on connection-wide, so a plain SELECT reports
    /// `[HIGHESTMODSEQ n]` (or `[NOMODSEQ]`) and FETCH/IDLE
    /// flag records carry MODSEQ, without needing the
    /// `SELECT (CONDSTORE)` parameter per folder. Idempotent;
    /// a no-op when QRESYNC already enabled it implicitly.
    /// Refusal (NO/BAD, or `* ENABLED` omitting CONDSTORE) is
    /// an error: callers fall back to `SELECT (CONDSTORE)`,
    /// then to plain SELECT + batched flag FETCH.
    pub fn enable_condstore(&mut self) -> MailResult<()> {
        if self.condstore_enabled() {
            self.condstore_active = true;
            return Ok(());
        }
        if self.condstore_enable_refused {
            return Err(MailError::Unsupported(
                "server already refused ENABLE CONDSTORE on this connection".into(),
            ));
        }
        let result = self.enable_extension("CONDSTORE");
        if matches!(
            result,
            Err(MailError::Server(_) | MailError::Unsupported(_))
        ) {
            self.condstore_enable_refused = true;
        }
        result
    }

    /// `ENABLE QRESYNC` (RFC 5161 + RFC 7162): must precede a
    /// QRESYNC SELECT, and switches expunge reporting on this
    /// connection from `* n EXPUNGE` to `* VANISHED uid-set`
    /// (including during IDLE). Idempotent.
    pub fn enable_qresync(&mut self) -> MailResult<()> {
        self.enable_extension("QRESYNC")
    }

    /// SELECT with QRESYNC quick resynchronisation (RFC 7162):
    /// enables QRESYNC first, then asks what was expunged or
    /// flag-changed since `params.modseq`. The VANISHED /
    /// flag-FETCH records are returned in [`QresyncSelect`]
    /// and not also queued for [`ImapClient::take_events`].
    pub fn select_qresync(
        &mut self,
        folder: &str,
        params: &QresyncParams,
    ) -> MailResult<QresyncSelect> {
        params.validate()?;
        self.enable_qresync()?;
        let queued_before = self.pending_events.len();
        let (info, lines) = self.select_inner(folder, false, &params.select_param())?;
        self.pending_events.truncate(queued_before);
        let mut out = QresyncSelect {
            info,
            ..QresyncSelect::default()
        };
        for line in &lines {
            match parse_untagged_event(&line.text) {
                Some(MailboxEvent::Vanished {
                    uid_set,
                    earlier: true,
                }) => {
                    out.vanished_earlier.extend(parse_uid_set(&uid_set));
                }
                Some(MailboxEvent::FlagsChanged {
                    uid: Some(uid),
                    flags,
                    modseq,
                    ..
                }) => out.flag_changes.push((uid, flags, modseq)),
                _ => {}
            }
        }
        out.vanished_earlier.sort_unstable();
        out.vanished_earlier.dedup();
        Ok(out)
    }

    fn select_inner(
        &mut self,
        folder: &str,
        read_only: bool,
        param: &str,
    ) -> MailResult<(SelectInfo, Vec<ImapLine>)> {
        let verb = if read_only { "EXAMINE" } else { "SELECT" };
        let lines = self.command(&format!("{verb} {}{param}", imap_quote(folder)?), None)?;
        let mut info = SelectInfo {
            read_only,
            ..SelectInfo::default()
        };
        for line in &lines {
            let upper = line.text.to_ascii_uppercase();
            if upper.ends_with(" EXISTS") {
                info.exists = nth_number(&line.text)
                    .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                    .unwrap_or(0);
            } else if upper.ends_with(" RECENT") {
                info.recent = nth_number(&line.text)
                    .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                    .unwrap_or(0);
            } else if upper.contains("UIDVALIDITY") {
                info.uid_validity = bracket_number(&line.text, "UIDVALIDITY");
            } else if upper.contains("UIDNEXT") {
                info.uid_next = bracket_number(&line.text, "UIDNEXT");
            } else if upper.contains("[NOMODSEQ]") {
                info.highest_modseq = None;
                info.nomodseq = true;
            } else if upper.contains("HIGHESTMODSEQ") {
                info.highest_modseq = bracket_number(&line.text, "HIGHESTMODSEQ");
                info.nomodseq = false;
            } else if upper.contains("[READ-ONLY]") {
                info.read_only = true;
            }
        }
        self.selected = Some(folder.to_string());
        self.state = ConnectionState::Selected(folder.to_string());
        // CONDSTORE is active for this folder when enabled
        // connection-wide or requested via the SELECT
        // parameter; a plain SELECT on a fresh connection
        // turns a previous folder's SELECT (CONDSTORE) off.
        let param_upper = param.to_ascii_uppercase();
        self.condstore_active = self.condstore_enabled()
            || param_upper.contains("CONDSTORE")
            || param_upper.contains("QRESYNC");
        self.selected_nomodseq = info.nomodseq;
        Ok((info, lines))
    }

    /// UID SEARCH in the selected folder. A `fuzzy` criteria
    /// set (RFC 6203) is refused locally unless the server
    /// advertises `SEARCH=FUZZY`.
    pub fn search(&mut self, criteria: &ImapSearch) -> MailResult<Vec<u64>> {
        let wire = criteria.to_criteria()?;
        self.require_criteria_caps(criteria)?;
        let lines = self.command(&format!("UID SEARCH {wire}"), None)?;
        let mut out = Vec::new();
        for line in &lines {
            let upper = line.text.to_ascii_uppercase();
            if let Some(i) = upper.find("* SEARCH") {
                out.extend(
                    line.text[i + 8..]
                        .split_whitespace()
                        .filter_map(|n| n.parse::<u64>().ok()),
                );
            }
        }
        Ok(out)
    }

    // ---- ESEARCH / ESORT / SEARCHRES / SORT / THREAD ----
    // Model and parsers live in crate::imap_esearch. Every
    // command below is capability-gated by name: when the
    // server's capabilities are known and the extension is
    // absent, the call is refused locally with
    // MailError::Unsupported and nothing is sent.

    pub fn supports_esearch(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "ESEARCH")
    }
    /// RFC 7377 MULTISEARCH (multimailbox `ESEARCH IN`).
    pub fn supports_multisearch(&self) -> bool {
        capabilities_offer_multisearch(&self.capabilities)
    }
    pub fn supports_esort(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "ESORT")
    }
    pub fn supports_sort(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "SORT")
    }
    pub fn supports_thread(&self, algorithm: ThreadAlgorithm) -> bool {
        capabilities_offer_search(&self.capabilities, algorithm.capability())
    }
    pub fn supports_searchres(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "SEARCHRES")
    }
    /// RFC 9394 PARTIAL (paged SEARCH/FETCH). The older
    /// RFC 5267 `CONTEXT=SEARCH`/`CONTEXT=SORT` spellings
    /// also accept the PARTIAL return option and are
    /// honoured by the gates below.
    pub fn supports_partial(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "PARTIAL")
    }
    /// RFC 6203 FUZZY search (`SEARCH=FUZZY`).
    pub fn supports_fuzzy(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "SEARCH=FUZZY")
    }
    /// Gmail extensions (`X-GM-EXT-1`): labels, stable
    /// message/thread IDs, raw Gmail search.
    pub fn supports_gmail_ext(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "X-GM-EXT-1")
    }
    /// RFC 5032 WITHIN (`OLDER`/`YOUNGER` age keys).
    pub fn supports_within(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "WITHIN")
    }
    /// RFC 2971 ID (client/server identification).
    pub fn supports_imap_id(&self) -> bool {
        capabilities_offer_search(&self.capabilities, "ID")
    }

    /// Capability gates for the criteria themselves, shared
    /// by SEARCH/ESEARCH/SORT/ESORT/THREAD: FUZZY needs
    /// `SEARCH=FUZZY`, age keys need `WITHIN`, Gmail keys
    /// need `X-GM-EXT-1`. Refused locally, nothing sent.
    fn require_criteria_caps(&mut self, criteria: &ImapSearch) -> MailResult<()> {
        if criteria.fuzzy {
            self.require_search_cap("SEARCH=FUZZY")?;
        }
        if criteria.older_secs.is_some() || criteria.younger_secs.is_some() {
            self.require_search_cap("WITHIN")?;
        }
        if criteria.gmail_raw.is_some()
            || criteria.gmail_msgid.is_some()
            || criteria.gmail_thrid.is_some()
            || criteria.gmail_label.is_some()
        {
            self.require_search_cap("X-GM-EXT-1")?;
        }
        Ok(())
    }

    fn require_search_cap(&mut self, capability: &str) -> MailResult<()> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        if !self.capabilities.is_empty()
            && !capabilities_offer_search(&self.capabilities, capability)
        {
            return Err(MailError::Unsupported(format!(
                "server does not advertise IMAP {capability}"
            )));
        }
        Ok(())
    }

    /// Like `require_search_cap`, but any one of the named
    /// capabilities satisfies the gate (PARTIAL vs the
    /// RFC 5267 CONTEXT spellings).
    fn require_any_search_cap(&mut self, capabilities: &[&str], what: &str) -> MailResult<()> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        if !self.capabilities.is_empty()
            && !capabilities
                .iter()
                .any(|cap| capabilities_offer_search(&self.capabilities, cap))
        {
            return Err(MailError::Unsupported(format!(
                "server does not advertise IMAP {} (needed for {what})",
                capabilities.join(" or ")
            )));
        }
        Ok(())
    }

    /// Gates shared by ESEARCH/ESORT: SAVE needs SEARCHRES,
    /// PARTIAL needs PARTIAL (or the RFC 5267 CONTEXT
    /// spelling for this command), FUZZY criteria and the
    /// RELEVANCY return option need SEARCH=FUZZY, and
    /// RELEVANCY without a FUZZY key is refused locally
    /// (RFC 6203 section 4) rather than sent for a BAD.
    fn require_return_option_caps(
        &mut self,
        criteria: &ImapSearch,
        options: EsearchReturn,
        context_capability: &str,
    ) -> MailResult<()> {
        if options.save {
            self.require_search_cap("SEARCHRES")?;
        }
        if options.partial.is_some() {
            self.require_any_search_cap(&["PARTIAL", context_capability], "PARTIAL return option")?;
        }
        if options.relevancy && !criteria.fuzzy {
            return invalid("RELEVANCY return option needs a FUZZY search key (RFC 6203)");
        }
        self.require_criteria_caps(criteria)?;
        Ok(())
    }

    fn require_selected(&self, what: &str) -> MailResult<()> {
        if self.selected.is_none() {
            return invalid(format!("{what} requires a selected folder"));
        }
        Ok(())
    }

    /// `UID SEARCH RETURN (...) criteria` (RFC 4731 ESEARCH;
    /// SAVE in the return options is RFC 5182 SEARCHRES and
    /// additionally requires that capability). Only the
    /// requested aggregates cross the wire: COUNT/MIN/MAX
    /// answers never transfer the full UID list.
    pub fn esearch(
        &mut self,
        criteria: &ImapSearch,
        options: EsearchReturn,
    ) -> MailResult<EsearchResult> {
        self.require_selected("UID SEARCH RETURN")?;
        let wire = options.wire()?;
        self.require_search_cap("ESEARCH")?;
        self.require_return_option_caps(criteria, options, "CONTEXT=SEARCH")?;
        let lines = self.command(
            &format!("UID SEARCH {wire} {}", criteria.to_criteria()?),
            None,
        )?;
        for line in &lines {
            if let Some(result) = parse_esearch_line(&line.text)? {
                if !result.uid {
                    return proto("ESEARCH reply to a UID SEARCH lacks the UID marker");
                }
                return Ok(result);
            }
        }
        proto("server sent no ESEARCH reply")
    }

    /// `ESEARCH IN (...) [RETURN (...)] criteria`
    /// (RFC 7377 MULTISEARCH): search many mailboxes in
    /// one command without disturbing the selected
    /// mailbox. One result per mailbox that had matches
    /// (silent mailboxes had none, per RFC 7377 section
    /// 2.1); an empty vec is the honest no-matches answer.
    /// `options: None` sends no RETURN, which implies ALL.
    /// SAVE is legal only for the sole-`selected` source
    /// and a `selected` source needs a selected folder;
    /// both are refused locally, nothing sent.
    pub fn multisearch(
        &mut self,
        request: &MultiSearchRequest,
        criteria: &ImapSearch,
        options: Option<EsearchReturn>,
    ) -> MailResult<Vec<MultiSearchMailboxResult>> {
        let source_opts = request.source_opts_wire()?;
        if request.includes_selected() {
            self.require_selected("ESEARCH IN (selected ...)")?;
        }
        if let Some(options) = options {
            if options.save && !request.is_sole_selected() {
                return invalid(
                    "SEARCHRES SAVE is only valid when selected is the sole MULTISEARCH source (RFC 7377 section 2.2)",
                );
            }
        }
        self.require_search_cap("MULTISEARCH")?;
        match options {
            Some(options) => {
                self.require_return_option_caps(criteria, options, "CONTEXT=SEARCH")?;
            }
            None => {
                if criteria.fuzzy {
                    self.require_search_cap("SEARCH=FUZZY")?;
                }
            }
        }
        let return_opts = match options {
            Some(options) => format!(" {}", options.wire()?),
            None => String::new(),
        };
        let lines = self.command(
            &format!(
                "ESEARCH {source_opts}{return_opts} {}",
                criteria.to_criteria()?
            ),
            None,
        )?;
        let texts: Vec<String> = lines.iter().map(|line| line.text.clone()).collect();
        collect_multisearch_results(&texts)
    }

    /// `UID SORT (keys) charset criteria` (RFC 5256): UIDs in
    /// server sort order. DISPLAYFROM/DISPLAYTO keys
    /// (RFC 5957) ride the same SORT capability.
    pub fn sort_search(
        &mut self,
        criteria: &ImapSearch,
        keys: &[SortCriterion],
        charset: &str,
    ) -> MailResult<Vec<u64>> {
        self.require_selected("UID SORT")?;
        validate_search_charset(charset)?;
        let relevancy_sort = keys.iter().any(|k| k.key == SortKey::Relevancy);
        if relevancy_sort && !criteria.fuzzy {
            return invalid("RELEVANCY sort key needs a FUZZY search key (RFC 6203)");
        }
        let keys = sort_keys_wire(keys)?;
        self.require_search_cap("SORT")?;
        self.require_criteria_caps(criteria)?;
        let lines = self.command(
            &format!("UID SORT {keys} {charset} {}", criteria.to_criteria()?),
            None,
        )?;
        for line in &lines {
            if let Some(result) = parse_sort_line(&line.text)? {
                return Ok(result);
            }
        }
        proto("server sent no SORT reply")
    }

    /// `UID SORT RETURN (...) (keys) charset criteria`
    /// (RFC 5267 ESORT): ESEARCH aggregates over the sorted
    /// result; ALL keeps sort order (see
    /// [`EsearchResult::all`]).
    pub fn esort_search(
        &mut self,
        criteria: &ImapSearch,
        keys: &[SortCriterion],
        charset: &str,
        options: EsearchReturn,
    ) -> MailResult<EsearchResult> {
        self.require_selected("UID SORT RETURN")?;
        validate_search_charset(charset)?;
        if keys.iter().any(|k| k.key == SortKey::Relevancy) && !criteria.fuzzy {
            return invalid("RELEVANCY sort key needs a FUZZY search key (RFC 6203)");
        }
        let keys = sort_keys_wire(keys)?;
        let wire = options.wire()?;
        self.require_search_cap("ESORT")?;
        self.require_return_option_caps(criteria, options, "CONTEXT=SORT")?;
        let lines = self.command(
            &format!(
                "UID SORT {wire} {keys} {charset} {}",
                criteria.to_criteria()?
            ),
            None,
        )?;
        for line in &lines {
            if let Some(result) = parse_esearch_line(&line.text)? {
                if !result.uid {
                    return proto("ESORT reply to a UID SORT lacks the UID marker");
                }
                return Ok(result);
            }
        }
        proto("server sent no ESEARCH reply to ESORT")
    }

    /// `UID THREAD algorithm charset criteria` (RFC 5256):
    /// the server's thread forest, dummy roots (`id: None`)
    /// preserved where a parent message is missing.
    pub fn thread_search(
        &mut self,
        criteria: &ImapSearch,
        algorithm: ThreadAlgorithm,
        charset: &str,
    ) -> MailResult<Vec<ThreadTreeNode>> {
        self.require_selected("UID THREAD")?;
        validate_search_charset(charset)?;
        self.require_search_cap(algorithm.capability())?;
        self.require_criteria_caps(criteria)?;
        let lines = self.command(
            &format!(
                "UID THREAD {} {charset} {}",
                algorithm.wire(),
                criteria.to_criteria()?
            ),
            None,
        )?;
        for line in &lines {
            if let Some(result) = parse_thread_line(&line.text)? {
                return Ok(result);
            }
        }
        proto("server sent no THREAD reply")
    }

    /// `UID FETCH $ (...)` (RFC 5182): headers for the saved
    /// search result, without re-sending the UID list. The
    /// saved set is whatever the last SAVE search stored;
    /// this client does not track its contents, so callers
    /// must use it immediately after that search.
    pub fn fetch_saved_headers(&mut self) -> MailResult<Vec<RemoteMessage>> {
        self.require_selected("UID FETCH $")?;
        self.require_search_cap("SEARCHRES")?;
        let items = if self.condstore_active {
            "UID FLAGS MODSEQ INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS \
             (FROM TO CC SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES \
              LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST LIST-ID)]"
        } else {
            "UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS \
             (FROM TO CC SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES \
              LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST LIST-ID)]"
        };
        let lines = self.command(&format!("UID FETCH $ ({items})"), None)?;
        let mut out = Vec::new();
        for line in lines {
            if let Some(msg) = parse_fetch_line(line) {
                out.push(msg);
            }
        }
        Ok(out)
    }

    /// `UID STORE $ +|-FLAGS (...)` (RFC 5182). `\\Deleted`
    /// is refused like [`ImapClient::store_flags_set`]:
    /// permanent deletion goes through the expunge path.
    pub fn store_saved_flags(&mut self, add: &Flags, remove: &Flags) -> MailResult<()> {
        self.require_selected("UID STORE $")?;
        if add.deleted || remove.deleted {
            return invalid("UID STORE $ flag delta must not carry \\Deleted");
        }
        self.require_search_cap("SEARCHRES")?;
        for (sign, flags) in [('+', add), ('-', remove)] {
            let list = flags_to_imap(flags);
            if list == "()" {
                continue;
            }
            self.command(&format!("UID STORE $ {sign}FLAGS {list}"), None)?;
        }
        Ok(())
    }

    fn saved_move_or_copy(&mut self, verb: &str, dest_folder: &str) -> MailResult<MoveResult> {
        self.require_selected(&format!("UID {verb} $"))?;
        if let Some(selected) = &self.selected {
            let same = selected == dest_folder
                || (selected.eq_ignore_ascii_case("INBOX")
                    && dest_folder.eq_ignore_ascii_case("INBOX"));
            if same {
                return invalid(format!(
                    "UID {verb} $ destination is the selected folder itself"
                ));
            }
        }
        self.require_search_cap("SEARCHRES")?;
        if verb == "MOVE" {
            self.require_search_cap("MOVE")?;
        }
        let queued_before = self.pending_events.len();
        let (lines, tagged) =
            self.command_with_tagged(&format!("UID {verb} $ {}", imap_quote(dest_folder)?), None)?;
        self.pending_events.truncate(queued_before);
        let mut result = parse_copyuid(&tagged);
        result.used_move = verb == "MOVE";
        result.source_removed = verb == "MOVE";
        result.expunged = lines
            .iter()
            .filter_map(|l| parse_untagged_event(&l.text))
            .filter_map(|e| match e {
                MailboxEvent::Expunge { seq } => Some(seq),
                _ => None,
            })
            .collect();
        Ok(result)
    }

    /// `UID COPY $ dest` (RFC 5182): copy the saved search
    /// result without re-sending its UID list.
    pub fn copy_saved(&mut self, dest_folder: &str) -> MailResult<MoveResult> {
        self.saved_move_or_copy("COPY", dest_folder)
    }

    /// `UID MOVE $ dest` (RFC 5182 + RFC 6851). No COPY +
    /// expunge fallback: without MOVE this refuses honestly
    /// rather than approximating a move of a set whose
    /// contents this client has not enumerated.
    pub fn move_saved(&mut self, dest_folder: &str) -> MailResult<MoveResult> {
        self.saved_move_or_copy("MOVE", dest_folder)
    }

    /// `UID FETCH set (UID X-GM-MSGID X-GM-THRID
    /// X-GM-LABELS)` (Gmail `X-GM-EXT-1`): stable cross-label
    /// message ID, Gmail thread ID, and decoded label list
    /// per message. Capability-gated; a malformed Gmail item
    /// in any reply refuses the whole fetch by name rather
    /// than returning half-trusted metadata.
    pub fn fetch_gmail_meta(&mut self, uid_set: &str) -> MailResult<Vec<GmailFetch>> {
        self.require_selected("UID FETCH X-GM")?;
        validate_uid_set(uid_set)?;
        self.require_search_cap("X-GM-EXT-1")?;
        let lines = self.command(
            &format!("UID FETCH {uid_set} (UID X-GM-MSGID X-GM-THRID X-GM-LABELS)"),
            None,
        )?;
        let mut out = Vec::new();
        for line in &lines {
            if let Some(meta) = parse_gmail_fetch_line(&line.text)? {
                out.push(meta);
            }
        }
        Ok(out)
    }

    /// `UID STORE set [+|-]X-GM-LABELS[.SILENT] (labels)`
    /// (Gmail `X-GM-EXT-1`): add, remove, or replace labels
    /// without folder COPY/MOVE pretence. Replace with an
    /// empty list clears all user/system labels the server
    /// allows clearing; add/remove need at least one label.
    /// Returns the FETCH records the server sent back (empty
    /// under `.SILENT` on a conforming server).
    pub fn store_gmail_labels(
        &mut self,
        uid_set: &str,
        mode: FlagStoreMode,
        labels: &[String],
        silent: bool,
    ) -> MailResult<Vec<GmailFetch>> {
        self.require_selected("UID STORE X-GM-LABELS")?;
        validate_uid_set(uid_set)?;
        if labels.is_empty() && mode != FlagStoreMode::Replace {
            return invalid("X-GM-LABELS add/remove needs at least one label");
        }
        let list = gmail_labels_wire(labels)?;
        self.require_search_cap("X-GM-EXT-1")?;
        let sign = match mode {
            FlagStoreMode::Add => "+",
            FlagStoreMode::Remove => "-",
            FlagStoreMode::Replace => "",
        };
        let suffix = if silent { ".SILENT" } else { "" };
        let lines = self.command(
            &format!("UID STORE {uid_set} {sign}X-GM-LABELS{suffix} {list}"),
            None,
        )?;
        let mut out = Vec::new();
        for line in &lines {
            if let Some(meta) = parse_gmail_fetch_line(&line.text)? {
                out.push(meta);
            }
        }
        Ok(out)
    }

    /// RFC 2971 `ID`: announce the given fields (empty list
    /// announces `ID NIL`) and return the server's fields.
    /// Capability-gated on `ID`; field validation lives in
    /// [`crate::imap_gmail::imap_id_wire`]. Callers announce
    /// product fields only — never account or host data.
    pub fn identify(
        &mut self,
        fields: &[(String, Option<String>)],
    ) -> MailResult<Vec<(String, Option<String>)>> {
        let wire = imap_id_wire(fields)?;
        self.require_search_cap("ID")?;
        let lines = self.command(&wire, None)?;
        for line in &lines {
            if let Some(server) = parse_imap_id_line(&line.text)? {
                return Ok(server);
            }
        }
        proto("server sent no ID reply")
    }

    fn fetch(&mut self, uid_set: &str, items: &str) -> MailResult<Vec<RemoteMessage>> {
        validate_uid_set(uid_set)?;
        let lines = self.command(&format!("UID FETCH {uid_set} ({items})"), None)?;
        let mut out = Vec::new();
        for line in lines {
            if let Some(msg) = parse_fetch_line(line) {
                out.push(msg);
            }
        }
        Ok(out)
    }

    /// Header FETCH items shared by `fetch_headers` and
    /// `fetch_headers_partial`. MODSEQ is only a legal FETCH
    /// item with CONDSTORE active; asking otherwise earns a
    /// BAD on strict servers, so it rides along only then.
    /// List headers ride along always so unsubscribe
    /// survives sync.
    fn header_items(&self) -> &'static str {
        if self.condstore_active {
            "UID FLAGS MODSEQ INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS \
             (FROM TO CC SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES \
              LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST LIST-ID)]"
        } else {
            "UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS \
             (FROM TO CC SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES \
              LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST LIST-ID)]"
        }
    }

    /// Headers + flags + size for a UID set (`1:*`, `4,9`, `12`).
    /// BODY.PEEK so fetching never marks mail read server-side.
    pub fn fetch_headers(&mut self, uid_set: &str) -> MailResult<Vec<RemoteMessage>> {
        self.fetch(uid_set, self.header_items())
    }

    /// `UID FETCH <set> (headers) (PARTIAL range)` (RFC 9394
    /// section 3.3): only the requested page of a UID set
    /// whose size the caller does not know (e.g. `1:*` with
    /// `-1:-30` for the newest 30) crosses the wire. With
    /// `changed_since`, the RFC 7162 CHANGEDSINCE modifier
    /// rides in the same modifier list — the server selects
    /// the page first, then reports flag changes inside it —
    /// and CONDSTORE must be active, exactly as for
    /// [`ImapClient::fetch_changed_since`]. Refused locally,
    /// nothing sent, when PARTIAL is not advertised.
    pub fn fetch_headers_partial(
        &mut self,
        uid_set: &str,
        range: PartialRange,
        changed_since: Option<u64>,
    ) -> MailResult<Vec<RemoteMessage>> {
        self.require_selected("UID FETCH (PARTIAL)")?;
        validate_uid_set(uid_set)?;
        if changed_since == Some(0) {
            return invalid("CHANGEDSINCE needs a non-zero modseq");
        }
        self.require_search_cap("PARTIAL")?;
        let modifiers = match changed_since {
            Some(modseq) => {
                if self.selected_nomodseq {
                    return Err(MailError::Unsupported(
                        "folder has no permanent modseqs ([NOMODSEQ]); CHANGEDSINCE is unavailable"
                            .into(),
                    ));
                }
                if !self.condstore_active {
                    return Err(MailError::Unsupported(
                        "CONDSTORE is not active for the selected folder; enable it or SELECT (CONDSTORE) first"
                            .into(),
                    ));
                }
                format!("PARTIAL {} CHANGEDSINCE {modseq}", range.wire())
            }
            None => format!("PARTIAL {}", range.wire()),
        };
        let lines = self.command(
            &format!(
                "UID FETCH {uid_set} ({}) ({modifiers})",
                self.header_items()
            ),
            None,
        )?;
        let mut out = Vec::new();
        for line in lines {
            if let Some(msg) = parse_fetch_line(line) {
                out.push(msg);
            }
        }
        Ok(out)
    }

    /// Full RFC 5322 message for one UID, parsed via the existing
    /// MIME parser.
    pub fn fetch_message(&mut self, uid: u64) -> MailResult<Option<RemoteMessage>> {
        let items = if self.condstore_active {
            "UID FLAGS MODSEQ INTERNALDATE RFC822.SIZE BODY.PEEK[]"
        } else {
            "UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[]"
        };
        let mut msgs = self.fetch(&uid.to_string(), items)?;
        Ok(if msgs.is_empty() {
            None
        } else {
            Some(msgs.remove(0))
        })
    }

    /// One MIME part body for a UID (`UID FETCH <uid>
    /// (UID BODY.PEEK[<section>]<offset.length>)`), returned as
    /// the still transfer-encoded literal bytes. Partial fetches
    /// keep every literal bounded (a hostile or huge part cannot
    /// force one giant allocation) and the assembled encoded
    /// body is capped by `max_encoded`; `BODY.PEEK` so fetching
    /// never marks mail read. `Ok(None)` means the server
    /// reported no such part (`NIL` / no FETCH record).
    pub fn fetch_body_section(
        &mut self,
        uid: u64,
        section: &str,
        max_encoded: usize,
    ) -> MailResult<Option<Vec<u8>>> {
        self.fetch_body_section_chunked(uid, section, max_encoded, REFETCH_CHUNK_BYTES)
    }

    fn fetch_body_section_chunked(
        &mut self,
        uid: u64,
        section: &str,
        max_encoded: usize,
        chunk_len: usize,
    ) -> MailResult<Option<Vec<u8>>> {
        if !valid_mime_section(section) {
            return invalid(format!("bad MIME section {section:?}"));
        }
        if chunk_len == 0 {
            return invalid("partial fetch chunk length is 0");
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            let offset = out.len();
            let lines = self.command(
                &format!("UID FETCH {uid} (UID BODY.PEEK[{section}]<{offset}.{chunk_len}>)"),
                None,
            )?;
            let mut chunk: Option<Vec<u8>> = None;
            for line in lines {
                let upper = line.text.to_ascii_uppercase();
                if !upper.contains(" FETCH ") && !upper.contains(" FETCH(") {
                    continue;
                }
                // The record must be for the UID we asked for;
                // a different message's part is never accepted.
                if let Some(msg) = parse_fetch_line(ImapLine {
                    text: line.text.clone(),
                    literals: Vec::new(),
                }) {
                    if let Some(got_uid) = msg.uid {
                        if got_uid != uid {
                            return proto(format!(
                                "server returned UID {got_uid} for a fetch of UID {uid}"
                            ));
                        }
                    }
                }
                if upper.contains(&format!("BODY[{section}]"))
                    || upper.contains(&format!("BODY.PEEK[{section}]"))
                {
                    if upper.contains(" NIL") && line.literals.is_empty() {
                        chunk = None;
                    } else {
                        chunk = line.literals.into_iter().next();
                    }
                }
            }
            let Some(bytes) = chunk else {
                // NIL / no record: at offset 0 there is no such
                // part; later it is just end-of-part.
                return Ok(if out.is_empty() { None } else { Some(out) });
            };
            if bytes.len() > chunk_len {
                return proto(format!(
                    "server returned {} bytes for a {chunk_len}-byte partial fetch",
                    bytes.len()
                ));
            }
            if out.len() + bytes.len() > max_encoded {
                return proto(format!(
                    "attachment part exceeds the {} MiB re-fetch cap",
                    MAX_REFETCH_ATTACHMENT_BYTES / (1024 * 1024)
                ));
            }
            let short = bytes.len() < chunk_len;
            out.extend_from_slice(&bytes);
            if short {
                return Ok(Some(out));
            }
        }
    }

    /// Add/remove flags on one UID (`UID STORE`). `\Recent` is
    /// server-owned and never sent.
    pub fn store_flags(
        &mut self,
        uid: u64,
        add: &Flags,
        remove: &Flags,
    ) -> MailResult<Option<Flags>> {
        let mut last = None;
        for (sign, flags) in [('+', add), ('-', remove)] {
            let list = flags_to_imap(flags);
            if list == "()" {
                continue;
            }
            let lines = self.command(&format!("UID STORE {uid} {sign}FLAGS {list}"), None)?;
            for line in lines {
                if let Some(msg) = parse_fetch_line(line) {
                    last = Some(msg.flags);
                }
            }
        }
        Ok(last)
    }

    /// Add/remove flags on a UID set in at most two commands
    /// (`UID STORE <set> +FLAGS (...)` then `-FLAGS (...)`).
    /// `\\Deleted` in either delta is refused: permanent
    /// deletion goes through the expunge path, never a bare
    /// flag delta that other clients would see half-done.
    pub fn store_flags_set(
        &mut self,
        uid_set: &str,
        add: &Flags,
        remove: &Flags,
    ) -> MailResult<()> {
        validate_uid_set(uid_set)?;
        if add.deleted || remove.deleted {
            return invalid("UID STORE flag delta must not carry \\Deleted");
        }
        if self.selected.is_none() {
            return invalid("UID STORE requires a selected folder");
        }
        for (sign, flags) in [('+', add), ('-', remove)] {
            let list = flags_to_imap(flags);
            if list == "()" {
                continue;
            }
            self.command(&format!("UID STORE {uid_set} {sign}FLAGS {list}"), None)?;
        }
        Ok(())
    }

    /// Conditional flag store (RFC 7162): `UID STORE set
    /// (UNCHANGEDSINCE m) [+|-]FLAGS (...)` applies only to
    /// messages whose modseq is still `<= m` (i.e. unchanged
    /// since the caller last synced them at modseq `m`).
    /// Messages another client touched since then are NOT
    /// overwritten: the tagged OK carries `[MODIFIED uid-set]`
    /// naming them, returned in
    /// [`ConditionalStoreResult::modified`] with any FETCH
    /// records the server sent for them in `conflict_state`.
    /// Requires CONDSTORE active for the selected folder
    /// (`enable_condstore` / `select_condstore` / QRESYNC) and
    /// a folder with permanent modseqs; on a `[NOMODSEQ]`
    /// folder this is refused locally so the caller falls back
    /// to an unconditional [`ImapClient::store_flags`] knowingly
    /// rather than sending a modifier the server must reject.
    /// FETCH records are returned, not also queued for
    /// [`ImapClient::take_events`].
    pub fn store_flags_unchanged_since(
        &mut self,
        uid_set: &str,
        mode: FlagStoreMode,
        flags: &Flags,
        unchanged_since: u64,
    ) -> MailResult<ConditionalStoreResult> {
        validate_uid_set(uid_set)?;
        if unchanged_since == 0 {
            return invalid("UNCHANGEDSINCE needs a non-zero modseq");
        }
        let list = flags_to_imap(flags);
        if list == "()" {
            return invalid("conditional STORE needs at least one flag");
        }
        if self.selected.is_none() {
            return invalid("UID STORE requires a selected folder");
        }
        self.require_cap("CONDSTORE")?;
        if self.selected_nomodseq {
            return Err(MailError::Unsupported(
                "folder has no permanent modseqs ([NOMODSEQ]); conditional STORE is unavailable"
                    .into(),
            ));
        }
        if !self.condstore_active {
            return Err(MailError::Unsupported(
                "CONDSTORE is not active for the selected folder; enable it or SELECT (CONDSTORE) first"
                    .into(),
            ));
        }
        let sign = match mode {
            FlagStoreMode::Add => "+",
            FlagStoreMode::Remove => "-",
            FlagStoreMode::Replace => "",
        };
        let queued_before = self.pending_events.len();
        let (lines, tagged) = self.command_with_tagged(
            &format!("UID STORE {uid_set} (UNCHANGEDSINCE {unchanged_since}) {sign}FLAGS {list}"),
            None,
        )?;
        self.pending_events.truncate(queued_before);
        let mut result = ConditionalStoreResult {
            modified: parse_modified_uids(&tagged),
            ..ConditionalStoreResult::default()
        };
        for line in &lines {
            if let Some(MailboxEvent::FlagsChanged {
                uid: Some(uid),
                flags,
                modseq,
                ..
            }) = parse_untagged_event(&line.text)
            {
                if result.modified.contains(&uid) {
                    result.conflict_state.push((uid, flags, modseq));
                } else {
                    result.updated.push((uid, flags, modseq));
                }
            }
        }
        Ok(result)
    }

    /// Enter IDLE on the selected folder. Pair with
    /// [`ImapClient::idle_poll`] and [`ImapClient::idle_done`];
    /// re-issue at least every 25 minutes (servers may drop
    /// idle connections after 30).
    pub fn idle_start(&mut self) -> MailResult<()> {
        if self.idle_tag.is_some() {
            return proto("already in IDLE");
        }
        if self.selected.is_none() {
            return proto("IDLE requires a selected folder");
        }
        if !self.capabilities.is_empty() && !self.has_cap("IDLE") {
            return Err(MailError::Unsupported(
                "server does not advertise IDLE; fall back to polling".into(),
            ));
        }
        self.tag += 1;
        let tag = format!("a{:03}", self.tag);
        self.conn.write_line(&format!("{tag} IDLE"))?;
        loop {
            let line = self.read_line()?;
            if line.text.starts_with('+') {
                self.idle_tag = Some(tag);
                return Ok(());
            }
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                return Err(MailError::Server(scrub(rest, None)));
            }
            // Untagged updates before continuation are dropped
            // here; the caller resyncs after IDLE anyway.
        }
    }

    /// Wait up to `timeout` for one untagged IDLE update.
    /// `IdleEvent::Timeout` means nothing arrived; the IDLE
    /// session stays open.
    pub fn idle_poll(&mut self, timeout: Duration) -> MailResult<IdleEvent> {
        if self.idle_tag.is_none() {
            return proto("not in IDLE");
        }
        self.conn.t.set_read_timeout(Some(timeout))?;
        let result = self.read_line();
        let _ = self.conn.t.set_read_timeout(Some(IO_TIMEOUT));
        match result {
            Ok(line) => Ok(parse_idle_event(&line.text)),
            Err(MailError::Io(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(IdleEvent::Timeout)
            }
            Err(e) => {
                self.idle_tag = None;
                Err(e)
            }
        }
    }

    /// Leave IDLE (sends DONE) and collect any final updates.
    pub fn idle_done(&mut self) -> MailResult<Vec<IdleEvent>> {
        let Some(tag) = self.idle_tag.take() else {
            return proto("not in IDLE");
        };
        self.conn.write_line("DONE")?;
        let mut events = Vec::new();
        loop {
            let line = self.read_line()?;
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                let upper = rest.to_ascii_uppercase();
                if upper.starts_with("OK") {
                    return Ok(events);
                }
                return Err(MailError::Server(scrub(rest, None)));
            }
            events.push(parse_idle_event(&line.text));
            if events.len() > 10_000 {
                return proto("too many IDLE updates");
            }
        }
    }

    /// Convenience: IDLE until the first real update or
    /// `timeout`, then DONE. Returns the updates seen (empty on
    /// timeout). This is the push-notification primitive the
    /// wiring layer loops on.
    pub fn idle_wait(&mut self, timeout: Duration) -> MailResult<Vec<IdleEvent>> {
        self.idle_start()?;
        let mut events = Vec::new();
        if !timeout.is_zero() {
            match self.idle_poll(timeout) {
                Ok(IdleEvent::Timeout) => {}
                Ok(event) => {
                    let bye = matches!(event, IdleEvent::Bye(_));
                    events.push(event);
                    if bye {
                        self.idle_tag = None;
                        return Ok(events);
                    }
                }
                Err(e) => {
                    let _ = self.idle_done();
                    return Err(e);
                }
            }
        }
        events.extend(self.idle_done()?);
        Ok(events)
    }

    /// Endpoint identity (host/port) for OAUTHBEARER's
    /// optional host/port key-value pairs. Set by `connect`;
    /// mock-transport callers may set it explicitly.
    pub fn set_peer(&mut self, host: &str, port: u16) {
        self.peer_host = Some(host.to_string());
        self.peer_port = Some(port);
    }

    /// The SASL mechanism that signed this connection in, once
    /// authenticated (negotiation result for status lines).
    pub fn last_auth_mechanism(&self) -> Option<crate::sasl::SaslMechanism> {
        self.last_auth_mechanism
    }

    pub fn supports_sasl_ir(&self) -> bool {
        self.has_cap("SASL-IR")
    }
    pub fn supports_utf8_accept(&self) -> bool {
        self.has_cap("UTF8=ACCEPT")
    }
    pub fn utf8_accept_enabled(&self) -> bool {
        // RFC 9051: an enabled rev2 session is UTF-8 by
        // default, no separate UTF8=ACCEPT needed.
        self.enabled.iter().any(|c| c == "UTF8=ACCEPT") || self.imap4rev2_enabled()
    }

    /// `ENABLE UTF8=ACCEPT` (RFC 6855): after this the server
    /// accepts UTF-8 mailbox names and `UTF8 (~{n} ...)`
    /// APPEND literal8 payloads. Refused locally when not
    /// advertised; a server that advertises but does not
    /// confirm is an honest error (see `enable_extension`).
    pub fn enable_utf8_accept(&mut self) -> MailResult<()> {
        self.enable_extension("UTF8=ACCEPT")
    }

    /// `ENABLE IMAP4rev2` (RFC 9051 section 6.3.1 via RFC
    /// 5161): switches the session to rev2 semantics (UTF-8
    /// mailbox names, ESEARCH answers, no RECENT/UNSEEN,
    /// STATUS DELETED). Refused locally when not advertised;
    /// unconfirmed ENABLE is an honest error.
    pub fn enable_imap4rev2(&mut self) -> MailResult<()> {
        self.enable_extension("IMAP4REV2")
    }

    fn enable_rev2_best_effort(&mut self) {
        // Post-auth nicety, never a sign-in failure: a server
        // advertising rev2 but refusing ENABLE keeps the rev1
        // session, and session_profile() reports exactly that.
        if self.supports_imap4rev2() && self.has_cap("ENABLE") {
            let _ = self.enable_imap4rev2();
        }
    }

    fn enable_utf8_accept_best_effort(&mut self) {
        self.enable_rev2_best_effort();
        // Post-auth nicety, never a sign-in failure: servers
        // that advertise UTF8=ACCEPT but refuse ENABLE still
        // get plain-literal APPENDs, as before.
        if self.supports_utf8_accept() && self.has_cap("ENABLE") {
            let _ = self.enable_utf8_accept();
        }
    }

    /// Password sign-in with mechanism negotiation: SCRAM
    /// whenever offered (password never sent, server proof
    /// verified), else the LOGIN command normally, but when
    /// the server advertises LOGINDISABLED (LOGIN refused)
    /// while offering AUTH=PLAIN / AUTH=CRAM-MD5, speak SASL
    /// instead of failing. Encrypted transports only, every
    /// mechanism.
    pub fn authenticate_password(&mut self, username: &str, secret: &Secret) -> MailResult<()> {
        let advertised = crate::sasl::imap_advertised_mechanisms(&self.capabilities);
        let chosen = crate::sasl::choose_password_mechanism(&advertised);
        if let Some(mechanism) = chosen.filter(|m| m.is_scram()) {
            return self.authenticate_scram(mechanism, username, secret);
        }
        if self.has_cap("LOGINDISABLED") {
            return match chosen {
                Some(crate::sasl::SaslMechanism::Plain) => {
                    self.authenticate_plain(username, secret)
                }
                Some(crate::sasl::SaslMechanism::CramMd5) => {
                    self.authenticate_cram_md5(username, secret)
                }
                _ => Err(MailError::InsecureTransport(
                    "server advertises LOGINDISABLED and offers no supported AUTH mechanism (SCRAM-SHA-256/SCRAM-SHA-1/PLAIN/CRAM-MD5)",
                )),
            };
        }
        self.login(username, secret)
    }

    /// SASL SCRAM-SHA-256 / SCRAM-SHA-1 (RFC 7677 / 5802).
    /// Encrypted transports only; the server signature is
    /// verified before success is reported.
    pub fn authenticate_scram(
        &mut self,
        mechanism: crate::sasl::SaslMechanism,
        username: &str,
        secret: &Secret,
    ) -> MailResult<()> {
        let client =
            crate::sasl::ScramClient::generate(mechanism, username).map_err(MailError::Protocol)?;
        let initial = base64_encode(client.client_first().as_bytes());
        self.authenticate_sasl(mechanism, username, secret, Some(initial), Some(client))
    }

    /// SASL PLAIN (RFC 4616). Encrypted transports only.
    pub fn authenticate_plain(&mut self, username: &str, secret: &Secret) -> MailResult<()> {
        let initial = crate::sasl::plain_initial_response(username, secret.expose());
        self.authenticate_sasl(
            crate::sasl::SaslMechanism::Plain,
            username,
            secret,
            Some(initial),
            None,
        )
    }

    /// SASL CRAM-MD5 (RFC 2195): challenge-response, the
    /// password itself never crosses the wire. Encrypted
    /// transports only (the challenge is not a substitute for
    /// TLS; it only avoids sending the password).
    pub fn authenticate_cram_md5(&mut self, username: &str, secret: &Secret) -> MailResult<()> {
        self.authenticate_sasl(
            crate::sasl::SaslMechanism::CramMd5,
            username,
            secret,
            None,
            None,
        )
    }

    /// OAuth2 token sign-in with mechanism negotiation:
    /// OAUTHBEARER (RFC 7628) when advertised, else XOAUTH2.
    /// When the server advertised neither (and capabilities
    /// are known) that is an honest error naming both, rather
    /// than a doomed AUTHENTICATE.
    pub fn authenticate_token(&mut self, username: &str, access_token: &Secret) -> MailResult<()> {
        let advertised = crate::sasl::imap_advertised_mechanisms(&self.capabilities);
        match crate::sasl::choose_token_mechanism(&advertised) {
            Some(crate::sasl::SaslMechanism::OAuthBearer) => {
                self.authenticate_oauthbearer(username, access_token)
            }
            Some(_) => self.authenticate_xoauth2(username, access_token),
            None if !self.capabilities.is_empty() => Err(MailError::AuthFailed(
                "server advertises neither AUTH=OAUTHBEARER nor AUTH=XOAUTH2".into(),
            )),
            // Unknown capabilities: historical default.
            None => self.authenticate_xoauth2(username, access_token),
        }
    }

    /// SASL OAUTHBEARER (RFC 7628). Encrypted transports only;
    /// the token is scrubbed from every error, including the
    /// server's JSON error challenge (only its `status` field
    /// is surfaced).
    pub fn authenticate_oauthbearer(
        &mut self,
        username: &str,
        access_token: &Secret,
    ) -> MailResult<()> {
        let initial = crate::sasl::oauthbearer_initial_response(
            username,
            access_token.expose(),
            self.peer_host.as_deref(),
            self.peer_port,
        );
        self.authenticate_sasl(
            crate::sasl::SaslMechanism::OAuthBearer,
            username,
            access_token,
            Some(initial),
            None,
        )
    }

    /// SASL XOAUTH2 (Google/Microsoft OAuth2 bearer dialect).
    /// Encrypted transports only; the token is scrubbed from
    /// every error, including the server's JSON error challenge.
    pub fn authenticate_xoauth2(
        &mut self,
        username: &str,
        access_token: &Secret,
    ) -> MailResult<()> {
        let initial = crate::oauth::xoauth2_initial_response(username, access_token.expose());
        self.authenticate_sasl(
            crate::sasl::SaslMechanism::XOAuth2,
            username,
            access_token,
            Some(initial),
            None,
        )
    }

    /// One IMAP `AUTHENTICATE <mech>` exchange.
    ///
    /// Wire rules honoured here:
    /// - encrypted transports only, whatever the mechanism;
    /// - the initial response rides the AUTHENTICATE line
    ///   only when SASL-IR (RFC 4959) is advertised; otherwise
    ///   it answers the server's continuation request (strict
    ///   servers BAD an unsolicited initial response);
    /// - CRAM-MD5 has no initial response: the continuation
    ///   carries the base64 challenge;
    /// - SCRAM continuations carry server-first then
    ///   server-final; the server signature is verified, and
    ///   a tagged OK without it (continuation or `[SASL …]`
    ///   additional data) is an authentication failure;
    /// - a token mechanism's error challenge (base64 JSON) is
    ///   answered with an empty response to collect the tagged
    ///   NO, and only its `status` field reaches the error;
    /// - any other unexpected challenge is cancelled with
    ///   `*` (RFC 3501 SASL cancel) instead of guessing.
    fn authenticate_sasl(
        &mut self,
        mechanism: crate::sasl::SaslMechanism,
        username: &str,
        secret: &Secret,
        initial: Option<String>,
        mut scram: Option<crate::sasl::ScramClient>,
    ) -> MailResult<()> {
        check_no_injection("username", username)?;
        if username.is_empty() || secret.is_empty() {
            return invalid("username and credential are required");
        }
        if !self.is_encrypted() {
            return Err(MailError::InsecureTransport(
                "IMAP AUTHENTICATE requires implicit TLS or STARTTLS",
            ));
        }
        if !self.capabilities.is_empty() {
            let advertised = crate::sasl::imap_advertised_mechanisms(&self.capabilities);
            if !advertised.is_empty()
                && !advertised
                    .iter()
                    .any(|m| crate::sasl::SaslMechanism::from_name(m) == Some(mechanism))
            {
                return Err(MailError::AuthFailed(format!(
                    "server does not advertise AUTH={}",
                    mechanism.name()
                )));
            }
        }
        self.state = ConnectionState::Authenticating;
        self.tag = self.tag.wrapping_add(1).max(1);
        let tag = format!("a{:03}", self.tag);
        let mut pending_initial = initial;
        let mut initial_sent = false;
        if self.supports_sasl_ir() {
            if let Some(initial) = pending_initial.take() {
                self.conn.write_line(&format!(
                    "{tag} AUTHENTICATE {} {initial}",
                    mechanism.name()
                ))?;
                initial_sent = true;
            }
        }
        if !initial_sent {
            self.conn
                .write_line(&format!("{tag} AUTHENTICATE {}", mechanism.name()))?;
        }
        let mut oauth_status: Option<String> = None;
        let mut scram_verified = false;
        loop {
            let line = self.read_line()?;
            if line.text.starts_with('+') {
                let challenge = line.text[1..].trim();
                if let Some(initial) = pending_initial.take() {
                    // No SASL-IR: the continuation is where the
                    // initial response belongs.
                    self.conn.write_line(&initial)?;
                    initial_sent = true;
                    continue;
                }
                match mechanism {
                    crate::sasl::SaslMechanism::CramMd5 if !initial_sent => {
                        let decoded = crate::base64_decode(challenge).ok_or_else(|| {
                            MailError::Protocol("CRAM-MD5 challenge is not valid base64".into())
                        })?;
                        if decoded.len() > 1024 {
                            return proto("CRAM-MD5 challenge exceeds 1 KiB cap");
                        }
                        let response =
                            crate::sasl::cram_md5_response(username, secret.expose(), &decoded);
                        self.conn.write_line(&base64_encode(response.as_bytes()))?;
                        initial_sent = true;
                    }
                    m if m.is_scram() => {
                        let decoded = crate::base64_decode(challenge).ok_or_else(|| {
                            MailError::Protocol("SCRAM challenge is not valid base64".into())
                        })?;
                        if decoded.len() > crate::sasl::SCRAM_MAX_MESSAGE_BYTES {
                            return proto("SCRAM challenge exceeds size cap");
                        }
                        let message = String::from_utf8_lossy(&decoded).into_owned();
                        let Some(client) = scram.as_mut() else {
                            return proto("SCRAM exchange without client state");
                        };
                        if !client.awaiting_server_final() {
                            let client_final = client
                                .client_final(&message, secret.expose())
                                .map_err(MailError::AuthFailed)?;
                            self.conn
                                .write_line(&base64_encode(client_final.as_bytes()))?;
                        } else {
                            match client.verify_server_final(&message) {
                                Ok(()) => {
                                    scram_verified = true;
                                    // Empty response collects the
                                    // tagged OK (RFC 5802 §5).
                                    self.conn.write_line("")?;
                                }
                                Err(e) => {
                                    let _ = self.conn.write_line("*");
                                    self.state = ConnectionState::Failed("sign-in refused".into());
                                    return Err(MailError::AuthFailed(scrub(&e, Some(secret))));
                                }
                            }
                        }
                        initial_sent = true;
                    }
                    m if m.is_token() => {
                        // Error challenge: remember only the
                        // status, answer empty for the tagged NO.
                        oauth_status = crate::sasl::oauth_error_status(challenge);
                        self.conn.write_line("")?;
                    }
                    _ => {
                        // Unexpected extra challenge: cancel
                        // rather than improvise a response.
                        self.conn.write_line("*")?;
                    }
                }
                continue;
            }
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                let upper = rest.to_ascii_uppercase();
                if upper.starts_with("OK") {
                    if mechanism.is_scram() && !scram_verified {
                        // Some servers deliver server-final as
                        // [SASL <base64>] additional data on the
                        // tagged OK instead of a continuation.
                        let additional = line
                            .text
                            .split("[SASL ")
                            .nth(1)
                            .and_then(|rest| rest.split(']').next())
                            .map(|b64| b64.trim().to_string());
                        let verified = additional
                            .as_deref()
                            .and_then(crate::base64_decode)
                            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                            .and_then(|message| {
                                scram
                                    .as_ref()
                                    .map(|client| client.verify_server_final(&message).is_ok())
                            })
                            .unwrap_or(false);
                        if !verified {
                            self.state = ConnectionState::Failed("sign-in refused".into());
                            return Err(MailError::AuthFailed(
                                "SCRAM server did not prove itself (no valid server                                  signature); refusing to report sign-in success"
                                    .into(),
                            ));
                        }
                    }
                    self.state = ConnectionState::Connected;
                    self.last_auth_mechanism = Some(mechanism);
                    let caps = parse_capability_bracket(&line.text);
                    if !caps.is_empty() {
                        self.capabilities = caps;
                    }
                    let _ = self.capability();
                    self.enable_utf8_accept_best_effort();
                    return Ok(());
                }
                self.state = ConnectionState::Failed("sign-in refused".into());
                let detail = match &oauth_status {
                    Some(status) => format!(
                        "{} sign-in refused by server (status: {status})",
                        mechanism.name()
                    ),
                    None => scrub(rest, Some(secret)),
                };
                return Err(MailError::AuthFailed(detail));
            }
            if line.text.to_ascii_uppercase().starts_with("* BYE") {
                self.state = ConnectionState::Disconnected;
                return Err(MailError::AuthFailed(scrub(&line.text, Some(secret))));
            }
            // Untagged chatter during AUTHENTICATE is tolerated.
        }
    }

    pub fn noop(&mut self) -> MailResult<()> {
        self.command("NOOP", None).map(|_| ())
    }

    /// Wait for mailbox updates with IDLE (RFC 2177) in the
    /// selected folder. Blocking: `handler` is called for each
    /// event as it arrives and returning `false` ends the wait;
    /// `max_events > 0` also ends it after that many events.
    /// Events arriving after `DONE` but before the tagged OK are
    /// included in the returned list (handler not called for
    /// those, since the wait is already over).
    ///
    /// The read timeout is raised to [`IDLE_REISSUE_SECS`] for
    /// the wait and restored afterwards on every path. A read
    /// timeout is a clean re-issue point, not an error: `DONE`
    /// is sent, the tagged OK consumed, and the events so far
    /// returned so the caller can immediately re-IDLE. A server
    /// `* BYE` ends the connection and is returned as an error
    /// carrying the events' loss honestly (state Disconnected).
    pub fn idle<F: FnMut(&MailboxEvent) -> bool>(
        &mut self,
        max_events: usize,
        mut handler: F,
    ) -> MailResult<Vec<MailboxEvent>> {
        if self.selected.is_none() {
            return invalid("IDLE requires a selected folder");
        }
        self.require_cap("IDLE")?;
        self.conn
            .t
            .set_read_timeout(Some(Duration::from_secs(IDLE_REISSUE_SECS)))?;
        let result = self.idle_inner(max_events, &mut handler);
        // Restore the normal command timeout even on error; a
        // failure to restore only matters if the wait succeeded.
        let restored = self.conn.t.set_read_timeout(Some(IO_TIMEOUT));
        match (result, restored) {
            (Ok(events), Ok(())) => Ok(events),
            (Ok(_), Err(e)) => Err(e),
            (Err(e), _) => Err(e),
        }
    }

    fn idle_inner<F: FnMut(&MailboxEvent) -> bool>(
        &mut self,
        max_events: usize,
        handler: &mut F,
    ) -> MailResult<Vec<MailboxEvent>> {
        self.tag += 1;
        let tag = format!("a{:03}", self.tag);
        self.conn.write_line(&format!("{tag} IDLE"))?;
        let mut events: Vec<MailboxEvent> = Vec::new();
        let mut stop_after_continuation = false;
        // Phase 1: continuation request, possibly preceded by
        // untagged updates. A tagged reply here means the server
        // refused IDLE outright; no DONE may be sent.
        loop {
            let line = self.read_line()?;
            if line.text.starts_with('+') {
                break;
            }
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                return Err(MailError::Server(scrub(rest, None)));
            }
            if line.text.to_ascii_uppercase().starts_with("* BYE") {
                self.state = ConnectionState::Disconnected;
                self.selected = None;
                return Err(MailError::Server(scrub(&line.text, None)));
            }
            if let Some(event) = parse_untagged_event(&line.text) {
                let keep_going = handler(&event);
                events.push(event);
                if !keep_going || (max_events > 0 && events.len() >= max_events) {
                    // DONE is only legal after the continuation;
                    // remember to stop as soon as it arrives.
                    stop_after_continuation = true;
                }
            }
        }
        if stop_after_continuation {
            return self.idle_finish(&tag, events);
        }
        // Phase 2: idling. Read until handler/max/timeout stops us.
        loop {
            match self.read_line() {
                Ok(line) => {
                    if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                        // Server ended IDLE itself (e.g. timeout NO).
                        let upper = rest.to_ascii_uppercase();
                        if upper.starts_with("OK") {
                            return Ok(events);
                        }
                        return Err(MailError::Server(scrub(rest, None)));
                    }
                    if line.text.to_ascii_uppercase().starts_with("* BYE") {
                        self.state = ConnectionState::Disconnected;
                        self.selected = None;
                        return Err(MailError::Server(scrub(&line.text, None)));
                    }
                    if let Some(event) = parse_untagged_event(&line.text) {
                        let keep_going = handler(&event);
                        events.push(event);
                        if events.len() > 100_000 {
                            return proto("too many IDLE events");
                        }
                        if !keep_going || (max_events > 0 && events.len() >= max_events) {
                            break;
                        }
                    }
                    // Other untagged lines (e.g. * OK still here)
                    // are keepalives, not events.
                }
                Err(MailError::Io(e))
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    break; // re-issue point
                }
                Err(e) => return Err(e),
            }
        }
        self.idle_finish(&tag, events)
    }

    /// Send DONE and consume replies up to the tagged OK,
    /// keeping any events that raced with it.
    fn idle_finish(
        &mut self,
        tag: &str,
        mut events: Vec<MailboxEvent>,
    ) -> MailResult<Vec<MailboxEvent>> {
        // If DONE cannot be written the connection is dead; the
        // read below surfaces the real error.
        let _ = self.conn.write_line("DONE");
        loop {
            let line = self.read_line()?;
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                let upper = rest.to_ascii_uppercase();
                if upper.starts_with("OK") {
                    return Ok(events);
                }
                return Err(MailError::Server(scrub(rest, None)));
            }
            if line.text.to_ascii_uppercase().starts_with("* BYE") {
                self.state = ConnectionState::Disconnected;
                self.selected = None;
                return Err(MailError::Server(scrub(&line.text, None)));
            }
            if let Some(event) = parse_untagged_event(&line.text) {
                events.push(event);
                if events.len() > 100_000 {
                    return proto("too many IDLE events");
                }
            }
        }
    }

    /// CREATE a folder. Exists mainly so an APPEND that fails
    /// with `[TRYCREATE]` can be recovered by the caller:
    /// create, then append again.
    pub fn create_folder(&mut self, folder: &str) -> MailResult<()> {
        self.command(&format!("CREATE {}", imap_quote(folder)?), None)
            .map(|_| ())
    }

    /// APPEND a raw RFC 5322 message to `folder` (RFC 3501
    /// section 6.3.11), e.g. filing a sent copy in Sent or a
    /// draft in Drafts with the `\Draft` flag. When the server
    /// advertises RFC 7888 `LITERAL+` (any size) or `LITERAL-`
    /// (payload up to [`LITERAL_MINUS_MAX`] octets) the literal
    /// is non-synchronizing (`{n+}`): command and body go in one
    /// flight, saving a round trip, and a refusal such as
    /// `[TRYCREATE]` arrives only after the server has consumed
    /// and discarded the body -- the caller can still CREATE and
    /// retry, it just spent the bandwidth. Otherwise (including
    /// unknown capabilities, which are never guessed at) the
    /// literal synchronizes: the body is sent only after the
    /// server's continuation request, so a refusal never
    /// receives it. `date_unix` becomes the INTERNALDATE; `None`
    /// lets the server stamp arrival time. A trailing CRLF is
    /// added when missing. Returns the UIDPLUS APPENDUID when
    /// offered.
    pub fn append(
        &mut self,
        folder: &str,
        flags: &Flags,
        date_unix: Option<i64>,
        raw: &[u8],
    ) -> MailResult<AppendResult> {
        if raw.is_empty() {
            return invalid("cannot APPEND an empty message");
        }
        if raw.len() > MAX_LITERAL {
            return invalid("message exceeds the 32 MiB APPEND cap");
        }
        if raw.contains(&0) {
            return invalid("message contains NUL bytes");
        }
        let mut payload = raw.to_vec();
        if !payload.ends_with(b"\n") {
            payload.extend_from_slice(b"\r\n");
        }
        let date_part = match date_unix {
            Some(unix) => format!(" \"{}\"", format_imap_internal_date(unix)),
            None => String::new(),
        };
        let non_synchronizing = use_non_synchronizing_literal(&self.capabilities, payload.len());
        // RFC 6855: with UTF8=ACCEPT enabled, a non-ASCII
        // payload goes as a literal8 inside UTF8 (...), the
        // form servers that reject raw 8bit in plain literals
        // require. ASCII payloads keep the plain form.
        let utf8_literal = self.utf8_accept_enabled() && !payload.is_ascii();
        self.tag += 1;
        let tag = format!("a{:03}", self.tag);
        if utf8_literal {
            self.conn.write_line(&format!(
                "{tag} APPEND {} {}{} UTF8 (~{{{}{}}}",
                imap_quote(folder)?,
                flags_to_imap(flags),
                date_part,
                payload.len(),
                if non_synchronizing { "+" } else { "" }
            ))?;
        } else {
            self.conn.write_line(&format!(
                "{tag} APPEND {} {}{} {{{}{}}}",
                imap_quote(folder)?,
                flags_to_imap(flags),
                date_part,
                payload.len(),
                if non_synchronizing { "+" } else { "" }
            ))?;
        }
        if !non_synchronizing {
            // Wait for the continuation; untagged updates may
            // precede it, and a tagged NO/BAD means do not send
            // the literal.
            loop {
                let line = self.read_line()?;
                if line.text.starts_with('+') {
                    break;
                }
                if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                    return Err(MailError::Server(scrub(rest, None)));
                }
                if line.text.to_ascii_uppercase().starts_with("* BYE") {
                    self.state = ConnectionState::Disconnected;
                    self.selected = None;
                    return Err(MailError::Server(scrub(&line.text, None)));
                }
                if let Some(event) = parse_untagged_event(&line.text) {
                    if self.pending_events.len() < 10_000 {
                        self.pending_events.push(event);
                    }
                }
            }
        }
        self.conn.write_all(&payload)?;
        if utf8_literal {
            self.conn.write_all(b")\r\n")?;
        } else {
            self.conn.write_all(b"\r\n")?;
        }
        loop {
            let line = self.read_line()?;
            // A stray continuation (a server must not send one
            // for a non-synchronizing literal) is ignored, never
            // mistaken for the tagged result.
            if line.text.starts_with('+') {
                continue;
            }
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                let upper = rest.to_ascii_uppercase();
                if upper.starts_with("OK") {
                    return Ok(parse_appenduid(&line.text));
                }
                return Err(MailError::Server(scrub(rest, None)));
            }
            if line.text.to_ascii_uppercase().starts_with("* BYE") {
                self.state = ConnectionState::Disconnected;
                self.selected = None;
                return Err(MailError::Server(scrub(&line.text, None)));
            }
            if let Some(event) = parse_untagged_event(&line.text) {
                if self.pending_events.len() < 10_000 {
                    self.pending_events.push(event);
                }
            }
        }
    }

    /// APPEND a composed message (Sent copy: pass `\Seen` flags;
    /// the message Date doubles as INTERNALDATE).
    pub fn append_outgoing(
        &mut self,
        folder: &str,
        flags: &Flags,
        msg: &OutgoingMessage,
    ) -> MailResult<AppendResult> {
        let raw = msg.build_raw()?;
        self.append(folder, flags, Some(msg.date_unix), raw.as_bytes())
    }

    /// APPEND a compose draft to a Drafts folder with `\Draft`
    /// set (merged into `flags`), so other clients see it as a
    /// draft. The local draft is untouched; deleting the server
    /// copy on send is the caller's sync policy.
    pub fn append_draft(
        &mut self,
        folder: &str,
        draft: &ComposeDraft,
        from: Address,
        now_unix: i64,
    ) -> MailResult<AppendResult> {
        let msg = OutgoingMessage::from_draft(draft, from, now_unix);
        let flags = Flags {
            draft: true,
            ..Flags::default()
        };
        self.append_outgoing(folder, &flags, &msg)
    }

    /// Atomic REPLACE (RFC 8508): replace message `id` in the
    /// selected folder with `raw` filed into `folder`, in one
    /// command — no APPEND/STORE/EXPUNGE window with two
    /// copies. `by_uid` selects `UID REPLACE` (draft upload)
    /// over sequence-number `REPLACE`. Refused locally when
    /// REPLACE is not advertised, when nothing is selected
    /// (REPLACE is a selected-state command), or when the
    /// APPENDLIMIT / RFC 9738 save limit pre-flight fails.
    /// APPENDUID is captured from the untagged OK form RFC
    /// 8508 section 4.3 advises as well as the tagged OK.
    pub fn replace_message(
        &mut self,
        id: u64,
        by_uid: bool,
        folder: &str,
        flags: &Flags,
        date_unix: Option<i64>,
        raw: &[u8],
    ) -> MailResult<crate::imap_rev2::ReplaceResult> {
        crate::imap_rev2::validate_replace(id, raw.len(), MAX_LITERAL)?;
        if raw.contains(&0) {
            return invalid("message contains NUL bytes");
        }
        if self.selected.is_none() {
            return invalid("REPLACE requires a selected folder");
        }
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        if !self.supports_replace() {
            return Err(MailError::Unsupported(
                "server does not advertise IMAP REPLACE".into(),
            ));
        }
        self.append_limit().check(raw.len())?;
        self.message_limits()
            .check(crate::imap_rev2::LimitKind::Save, 1)?;
        let mut payload = raw.to_vec();
        if !payload.ends_with(b"\n") {
            payload.extend_from_slice(b"\r\n");
        }
        let date_part = match date_unix {
            Some(unix) => format!(" \"{}\"", format_imap_internal_date(unix)),
            None => String::new(),
        };
        // Same literal rules as APPEND: non-synchronizing when
        // LITERAL+/LITERAL- (incl. rev2-implied) allows, UTF8
        // literal8 for non-ASCII on a UTF-8 session.
        let utf8_literal = self.utf8_accept_enabled() && !payload.is_ascii();
        let marker = self.append_literal_marker(payload.len(), utf8_literal);
        let head = format!(
            "{}REPLACE {id} {} {}{}{}",
            if by_uid { "UID " } else { "" },
            imap_quote(folder)?,
            flags_to_imap(flags),
            date_part,
            if utf8_literal {
                format!(" UTF8 ({marker}")
            } else {
                format!(" {marker}")
            }
        );
        let tail = if utf8_literal {
            ")".to_string()
        } else {
            String::new()
        };
        let (untagged, ok) =
            self.append_segments_with_untagged(vec![(head, Some(payload)), (tail, None)])?;
        crate::imap_rev2::parse_replace_result(&untagged, &ok)
    }

    /// Replace a compose draft's server copy atomically
    /// (`UID REPLACE` into the Drafts folder, `\Draft` set).
    /// Caller must have the Drafts folder selected (REPLACE
    /// names the old message in the selected folder).
    pub fn replace_draft(
        &mut self,
        old_uid: u64,
        folder: &str,
        draft: &ComposeDraft,
        from: Address,
        now_unix: i64,
    ) -> MailResult<crate::imap_rev2::ReplaceResult> {
        let msg = OutgoingMessage::from_draft(draft, from, now_unix);
        let raw = msg.build_raw()?;
        let flags = Flags {
            draft: true,
            ..Flags::default()
        };
        self.replace_message(
            old_uid,
            true,
            folder,
            &flags,
            Some(msg.date_unix),
            raw.as_bytes(),
        )
    }

    // -------------------------------------------------- IMAP access extensions
    // BINARY (RFC 3516), CATENATE (RFC 4469), MULTIAPPEND
    // (RFC 3502), APPENDLIMIT (RFC 7889), UNSELECT (RFC 3691),
    // SAVEDATE (RFC 8514), PREVIEW (RFC 8970), OBJECTID
    // (RFC 8474), STATUS=SIZE (RFC 8438). Model/parsers in
    // `crate::imap_access`. Every method is capability-gated by
    // name: an extension the server does not advertise is
    // refused locally with `MailError::Unsupported` and nothing
    // is sent (stricter than `require_cap`, which tolerates
    // unknown capabilities for older paths).

    fn require_access_cap(&mut self, cap: &str) -> MailResult<()> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        // APPENDLIMIT may arrive as APPENDLIMIT=n.
        let offered = self.has_cap(cap)
            || (cap == "APPENDLIMIT"
                && crate::imap_access::parse_append_limit(&self.capabilities).advertised);
        if !offered {
            return Err(MailError::Unsupported(format!(
                "server does not advertise IMAP {cap}"
            )));
        }
        Ok(())
    }

    pub fn supports_binary(&self) -> bool {
        self.has_cap("BINARY")
    }
    pub fn supports_catenate(&self) -> bool {
        self.has_cap("CATENATE")
    }
    pub fn supports_multiappend(&self) -> bool {
        self.has_cap("MULTIAPPEND")
    }
    pub fn supports_unselect(&self) -> bool {
        self.has_cap("UNSELECT")
    }
    pub fn supports_savedate(&self) -> bool {
        self.has_cap("SAVEDATE")
    }
    pub fn supports_preview(&self) -> bool {
        self.has_cap("PREVIEW")
    }
    pub fn supports_objectid(&self) -> bool {
        self.has_cap("OBJECTID")
    }
    pub fn supports_status_size(&self) -> bool {
        self.has_cap("STATUS=SIZE")
    }
    pub fn supports_urlauth(&self) -> bool {
        self.has_cap("URLAUTH")
    }
    /// RFC 7889 APPENDLIMIT state from current capabilities.
    pub fn append_limit(&self) -> crate::imap_access::AppendLimit {
        crate::imap_access::parse_append_limit(&self.capabilities)
    }

    /// Fetch one MIME part already transfer-decoded by the
    /// server (RFC 3516 `UID FETCH (BINARY[section]<offset.len>
    /// BINARY.SIZE[section])`), chunked like
    /// `fetch_body_section` but the assembled bytes are the
    /// decoded part, capped by `max_decoded`. `Ok(None)` means
    /// the server reported no such part (NIL / no record). A
    /// chunk for a different UID, a wrong partial offset, or
    /// more bytes than requested is a protocol error.
    pub fn fetch_binary_section(
        &mut self,
        uid: u64,
        section: &str,
        max_decoded: usize,
    ) -> MailResult<Option<crate::imap_access::BinarySection>> {
        if !valid_mime_section(section) {
            return invalid(format!("bad MIME section {section:?}"));
        }
        if uid == 0 {
            return invalid("UID is zero");
        }
        self.require_access_cap("BINARY")?;
        let chunk_len = REFETCH_CHUNK_BYTES;
        let mut out: Vec<u8> = Vec::new();
        let mut binary_size: Option<u64> = None;
        loop {
            let offset = out.len();
            let lines = self.command(
                &format!(
                    "UID FETCH {uid} (UID BINARY.SIZE[{section}] BINARY[{section}]<{offset}.{chunk_len}>)"
                ),
                None,
            )?;
            let mut record: Option<crate::imap_access::BinarySection> = None;
            for line in &lines {
                if !line.text.to_ascii_uppercase().contains(" FETCH ") {
                    continue;
                }
                let parsed =
                    crate::imap_access::parse_binary_section(&line.text, &line.literals, section)?;
                if let Some(got) = parsed.uid {
                    if got != uid {
                        return proto(format!(
                            "server returned UID {got} for a fetch of UID {uid}"
                        ));
                    }
                }
                if parsed.data.is_some() || parsed.binary_size.is_some() {
                    record = Some(parsed);
                }
            }
            let Some(record) = record else {
                return Ok(if out.is_empty() {
                    None
                } else {
                    Some(crate::imap_access::BinarySection {
                        uid: Some(uid),
                        data: Some(out),
                        binary_size,
                        partial_offset: Some(0),
                    })
                });
            };
            if record.binary_size.is_some() {
                binary_size = record.binary_size;
            }
            if let Some(applied) = record.partial_offset {
                if applied != offset as u64 {
                    return proto(format!(
                        "server applied BINARY offset {applied}, requested {offset}"
                    ));
                }
            }
            let Some(bytes) = record.data else {
                return Ok(if out.is_empty() {
                    None
                } else {
                    Some(crate::imap_access::BinarySection {
                        uid: Some(uid),
                        data: Some(out),
                        binary_size,
                        partial_offset: Some(0),
                    })
                });
            };
            if bytes.len() > chunk_len {
                return proto(format!(
                    "server returned {} bytes for a {chunk_len}-byte BINARY partial fetch",
                    bytes.len()
                ));
            }
            if out.len() + bytes.len() > max_decoded {
                return proto("decoded BINARY part exceeds the caller cap");
            }
            let short = bytes.len() < chunk_len;
            out.extend_from_slice(&bytes);
            if short {
                if let Some(size) = binary_size {
                    if size != out.len() as u64 {
                        return proto(format!(
                            "BINARY.SIZE says {size} octets, assembled {}",
                            out.len()
                        ));
                    }
                }
                return Ok(Some(crate::imap_access::BinarySection {
                    uid: Some(uid),
                    data: Some(out),
                    binary_size,
                    partial_offset: Some(0),
                }));
            }
        }
    }

    /// Run one APPEND-family command built from alternating
    /// text/literal segments: each `(text, Some(bytes))` sends
    /// `text` as a line ending in the literal marker the caller
    /// already placed, waits for the continuation unless the
    /// marker is non-synchronizing (`+}`), then sends the raw
    /// bytes; the final `(text, None)` segment is written plus
    /// CRLF. Returns the tagged OK line text. A tagged refusal
    /// before a synchronizing literal means the literal is
    /// never sent.
    fn append_segments(&mut self, segments: Vec<(String, Option<Vec<u8>>)>) -> MailResult<String> {
        Ok(self.append_segments_with_untagged(segments)?.1)
    }

    /// Like `append_segments`, also returning untagged lines
    /// (REPLACE reports APPENDUID/EXPUNGE there).
    fn append_segments_with_untagged(
        &mut self,
        segments: Vec<(String, Option<Vec<u8>>)>,
    ) -> MailResult<(Vec<String>, String)> {
        self.tag = self.tag.wrapping_add(1).max(1);
        let tag = format!("a{:03}", self.tag);
        let mut first = true;
        for (text, literal) in segments {
            if first {
                self.conn.write_line(&format!("{tag} {text}"))?;
                first = false;
            } else if literal.is_some() || !text.is_empty() {
                // Continuation of the same command line after a
                // literal: text (often starting with a space)
                // then CRLF only when no literal follows.
                self.conn.write_all(text.as_bytes())?;
                if literal.is_some() {
                    self.conn.write_all(b"\r\n")?;
                }
            }
            if let Some(bytes) = literal {
                if !text.ends_with("+}") {
                    loop {
                        let line = self.read_line()?;
                        if line.text.starts_with('+') {
                            break;
                        }
                        if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                            return Err(MailError::Server(scrub(rest, None)));
                        }
                        if line.text.to_ascii_uppercase().starts_with("* BYE") {
                            self.state = ConnectionState::Disconnected;
                            self.selected = None;
                            return Err(MailError::Server(scrub(&line.text, None)));
                        }
                        if let Some(event) = parse_untagged_event(&line.text) {
                            if self.pending_events.len() < 10_000 {
                                self.pending_events.push(event);
                            }
                        }
                    }
                }
                self.conn.write_all(&bytes)?;
            }
        }
        self.conn.write_all(b"\r\n")?;
        let mut untagged: Vec<String> = Vec::new();
        loop {
            let line = self.read_line()?;
            if line.text.starts_with('+') {
                continue;
            }
            if let Some(rest) = line.text.strip_prefix(&format!("{tag} ")) {
                let upper = rest.to_ascii_uppercase();
                if upper.starts_with("OK") {
                    return Ok((untagged, line.text.clone()));
                }
                return Err(MailError::Server(scrub(rest, None)));
            }
            if line.text.to_ascii_uppercase().starts_with("* BYE") {
                self.state = ConnectionState::Disconnected;
                self.selected = None;
                return Err(MailError::Server(scrub(&line.text, None)));
            }
            if let Some(event) = parse_untagged_event(&line.text) {
                if self.pending_events.len() < 10_000 {
                    self.pending_events.push(event);
                }
            }
            if untagged.len() < 10_000 {
                untagged.push(line.text.clone());
            }
        }
    }

    fn append_literal_marker(&self, len: usize, binary: bool) -> String {
        let non_sync = use_non_synchronizing_literal(&self.capabilities, len);
        format!(
            "{}{{{}{}}}",
            if binary { "~" } else { "" },
            len,
            if non_sync { "+" } else { "" }
        )
    }

    fn append_head(
        &self,
        folder: &str,
        flags: &Flags,
        date_unix: Option<i64>,
    ) -> MailResult<String> {
        let date_part = match date_unix {
            Some(unix) => format!(" \"{}\"", format_imap_internal_date(unix)),
            None => String::new(),
        };
        Ok(format!(
            "APPEND {} {}{}",
            imap_quote(folder)?,
            flags_to_imap(flags),
            date_part
        ))
    }

    /// APPEND with the RFC 3516 `BINARY` literal8 form, for a
    /// message carrying raw 8-bit/binary content a plain literal
    /// cannot hold. APPENDLIMIT pre-flight applies.
    pub fn append_binary(
        &mut self,
        folder: &str,
        flags: &Flags,
        date_unix: Option<i64>,
        raw: &[u8],
    ) -> MailResult<AppendResult> {
        if raw.is_empty() {
            return invalid("cannot APPEND an empty message");
        }
        if raw.len() > MAX_LITERAL {
            return invalid("message exceeds the 32 MiB APPEND cap");
        }
        self.require_access_cap("BINARY")?;
        self.append_limit().check(raw.len())?;
        let mut payload = raw.to_vec();
        if !payload.ends_with(b"\n") {
            payload.extend_from_slice(b"\r\n");
        }
        let head = format!(
            "{} BINARY {}",
            self.append_head(folder, flags, date_unix)?,
            self.append_literal_marker(payload.len(), true)
        );
        let ok = self.append_segments(vec![(head, Some(payload)), (String::new(), None)])?;
        Ok(parse_appenduid(&ok))
    }

    /// APPEND assembled server-side from CATENATE parts
    /// (RFC 4469): client TEXT literals plus `imap://` URL
    /// references to messages/parts the server already holds,
    /// so forwarding does not re-upload the original. APPENDLIMIT
    /// pre-flight covers the TEXT bytes (URL part sizes are the
    /// server's to judge; a `[TOOBIG]` refusal is surfaced).
    pub fn append_catenate(
        &mut self,
        folder: &str,
        flags: &Flags,
        date_unix: Option<i64>,
        parts: &[crate::imap_access::CatenatePart],
    ) -> MailResult<AppendResult> {
        crate::imap_access::validate_catenate_parts(parts)?;
        self.require_access_cap("CATENATE")?;
        let text_bytes: usize = parts
            .iter()
            .map(|p| match p {
                crate::imap_access::CatenatePart::Text(b) => b.len(),
                crate::imap_access::CatenatePart::Url(_) => 0,
            })
            .sum();
        self.append_limit().check(text_bytes)?;
        let mut segments: Vec<(String, Option<Vec<u8>>)> = Vec::new();
        let mut pending = format!("{} CATENATE (", self.append_head(folder, flags, date_unix)?);
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                pending.push(' ');
            }
            match part {
                crate::imap_access::CatenatePart::Text(bytes) => {
                    pending.push_str(&format!(
                        "TEXT {}",
                        self.append_literal_marker(bytes.len(), false)
                    ));
                    segments.push((std::mem::take(&mut pending), Some(bytes.clone())));
                }
                crate::imap_access::CatenatePart::Url(url) => {
                    pending.push_str(&format!("URL {}", imap_quote(url)?));
                }
            }
        }
        pending.push(')');
        segments.push((pending, None));
        let ok = self.append_segments(segments)?;
        Ok(parse_appenduid(&ok))
    }

    // -------------------------------------------------- IMAP URLAUTH (RFC 4467)
    // GENURLAUTH / URLFETCH / RESETKEY. Model in
    // `crate::imap_urlauth`; every method is capability-gated
    // by name and validates its inputs locally before anything
    // is sent. Minted URLs are pawn tickets: they are returned
    // to the caller and never logged here.

    /// Mint authorized URLs for one or more rumps in a single
    /// `GENURLAUTH` command (RFC 4467 BASE.6.3.GENURLAUTH).
    /// Each request is `(rump_url, mechanism)`; the rump must
    /// carry the owner userid and a `;URLAUTH=<access>` tail.
    /// The server must return exactly one full authorized URL
    /// per request, in order, for the same message/access/
    /// expiry and mechanism -- anything else is a protocol
    /// error and no ticket is handed back.
    pub fn gen_urlauth(
        &mut self,
        requests: &[(&str, &str)],
        now_unix: i64,
    ) -> MailResult<Vec<crate::imap_urlauth::ImapUrl>> {
        if requests.is_empty() {
            return invalid("GENURLAUTH needs at least one URL/mechanism pair");
        }
        if requests.len() > crate::imap_urlauth::MAX_URLAUTH_BATCH {
            return invalid(format!(
                "GENURLAUTH batch of {} exceeds cap {}",
                requests.len(),
                crate::imap_urlauth::MAX_URLAUTH_BATCH
            ));
        }
        let mut rumps = Vec::with_capacity(requests.len());
        let mut mechanisms = Vec::with_capacity(requests.len());
        let mut cmd = String::from("GENURLAUTH");
        for (rump, mechanism) in requests {
            let parsed = crate::imap_urlauth::parse_imap_url(rump)?;
            crate::imap_urlauth::validate_rump(&parsed, now_unix)?;
            let mechanism = crate::imap_urlauth::validate_mechanism(mechanism)?;
            cmd.push(' ');
            cmd.push_str(&imap_quote(&parsed.to_url())?);
            cmd.push(' ');
            cmd.push_str(&mechanism);
            rumps.push(parsed);
            mechanisms.push(mechanism);
        }
        self.require_access_cap("URLAUTH")?;
        let lines = self.command(&cmd, None)?;
        let mut minted: Vec<crate::imap_urlauth::ImapUrl> = Vec::new();
        for line in &lines {
            if let Some(urls) =
                crate::imap_urlauth::parse_genurlauth_line(&line.text, &line.literals)?
            {
                minted.extend(urls);
            }
        }
        if minted.len() != rumps.len() {
            return proto(format!(
                "GENURLAUTH returned {} URLs for {} requests",
                minted.len(),
                rumps.len()
            ));
        }
        for ((rump, mechanism), url) in rumps.iter().zip(&mechanisms).zip(&minted) {
            crate::imap_urlauth::validate_minted(rump, mechanism, url)?;
        }
        Ok(minted)
    }

    /// Mint one authorized URL (single-pair `GENURLAUTH`).
    pub fn gen_urlauth_one(
        &mut self,
        rump_url: &str,
        mechanism: &str,
        now_unix: i64,
    ) -> MailResult<crate::imap_urlauth::ImapUrl> {
        Ok(self
            .gen_urlauth(&[(rump_url, mechanism)], now_unix)?
            .into_iter()
            .next()
            .unwrap())
    }

    /// Redeem full authorized URLs with `URLFETCH`
    /// (RFC 4467 BASE.6.3.URLFETCH): the server returns the
    /// named message/part data, or `NIL` per URL it will not
    /// honour (invalid, expired, or access-denied -- that is
    /// a per-URL answer, not a command failure). Results must
    /// echo the requested URLs in order; data is capped.
    pub fn urlfetch(
        &mut self,
        urls: &[&str],
        now_unix: i64,
    ) -> MailResult<Vec<crate::imap_urlauth::UrlFetchResult>> {
        if urls.is_empty() {
            return invalid("URLFETCH needs at least one authorized URL");
        }
        if urls.len() > crate::imap_urlauth::MAX_URLAUTH_BATCH {
            return invalid(format!(
                "URLFETCH batch of {} exceeds cap {}",
                urls.len(),
                crate::imap_urlauth::MAX_URLAUTH_BATCH
            ));
        }
        let mut parsed_urls = Vec::with_capacity(urls.len());
        let mut cmd = String::from("URLFETCH");
        for url in urls {
            let parsed = crate::imap_urlauth::parse_imap_url(url)?;
            crate::imap_urlauth::validate_authorized(&parsed, now_unix)?;
            cmd.push(' ');
            cmd.push_str(&imap_quote(&parsed.to_url())?);
            parsed_urls.push(parsed);
        }
        self.require_access_cap("URLAUTH")?;
        let lines = self.command(&cmd, None)?;
        let mut results: Vec<crate::imap_urlauth::UrlFetchResult> = Vec::new();
        for line in &lines {
            if let Some(batch) =
                crate::imap_urlauth::parse_urlfetch_line(&line.text, &line.literals)?
            {
                results.extend(batch);
            }
        }
        if results.len() != parsed_urls.len() {
            return proto(format!(
                "URLFETCH returned {} results for {} URLs",
                results.len(),
                parsed_urls.len()
            ));
        }
        for (want, got) in parsed_urls.iter().zip(&results) {
            // The echo must be the same ticket: same target,
            // access, mechanism, and token. A server answering
            // with a different URL's data is a protocol error.
            if want.to_url().to_ascii_lowercase() != got.url.to_url().to_ascii_lowercase() {
                return proto("URLFETCH response URL does not echo the requested authorized URL");
            }
        }
        Ok(results)
    }

    /// Revoke authorized URLs with `RESETKEY` (RFC 4467
    /// BASE.6.3.RESETKEY). With a mailbox: a fresh mailbox
    /// access key is generated for it, revoking every URL
    /// minted under the old key; the `[URLMECH ...]` code
    /// (returned here, mechanism data redacted in `Debug`)
    /// names the mechanisms now in force. With no mailbox:
    /// all of the user's mailbox access keys are removed,
    /// revoking every authorized URL they minted. This is
    /// destructive to outstanding tickets by design -- there
    /// is no undo, only re-minting.
    pub fn resetkey(
        &mut self,
        mailbox: Option<&str>,
        mechanisms: &[&str],
    ) -> MailResult<Vec<crate::imap_urlauth::UrlMech>> {
        let mut cmd = String::from("RESETKEY");
        match mailbox {
            Some(mailbox) => {
                if mailbox.is_empty() {
                    return invalid("RESETKEY mailbox is empty");
                }
                cmd.push(' ');
                cmd.push_str(&imap_quote(mailbox)?);
                for mechanism in mechanisms {
                    cmd.push(' ');
                    cmd.push_str(&crate::imap_urlauth::validate_mechanism(mechanism)?);
                }
            }
            None => {
                if !mechanisms.is_empty() {
                    return invalid("RESETKEY mechanism names require a mailbox argument");
                }
            }
        }
        self.require_access_cap("URLAUTH")?;
        let (lines, tagged) = self.command_with_tagged(&cmd, None)?;
        for line in lines.iter().map(|l| &l.text).chain([&tagged]) {
            if let Some(mechs) = crate::imap_urlauth::parse_urlmech(line)? {
                return Ok(mechs);
            }
        }
        // RFC 4467 expects a URLMECH code on the mailbox form;
        // a server that omits it has still done the reset, so
        // report the honest empty set instead of failing a
        // completed revocation.
        Ok(Vec::new())
    }

    /// CATENATE with URLAUTH minting: URL parts that are not
    /// already full authorized URLs are minted first (plain
    /// `imap://host/...` parts gain `owner` and `access`;
    /// rump parts keep their own access), then the assembled
    /// APPEND runs exactly like [`ImapClient::append_catenate`].
    /// This is the forward-without-re-upload path: the server
    /// copies the original part under a ticket scoped to
    /// `access`, optionally expiring at `expire_unix`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_catenate_authorized(
        &mut self,
        folder: &str,
        flags: &Flags,
        date_unix: Option<i64>,
        parts: &[crate::imap_access::CatenatePart],
        owner: &str,
        access: &crate::imap_urlauth::UrlAuthAccess,
        expire_unix: Option<i64>,
        now_unix: i64,
    ) -> MailResult<AppendResult> {
        crate::imap_urlauth::validate_enc_userid(&crate::imap_urlauth::pct_encode_component(
            owner,
        ))?;
        let mut resolved: Vec<crate::imap_access::CatenatePart> = Vec::with_capacity(parts.len());
        let mut to_mint: Vec<(usize, String)> = Vec::new();
        for part in parts {
            match part {
                crate::imap_access::CatenatePart::Text(_) => resolved.push(part.clone()),
                crate::imap_access::CatenatePart::Url(url) => {
                    let mut parsed = crate::imap_urlauth::parse_imap_url(url)?;
                    if parsed.is_authorized() {
                        crate::imap_urlauth::validate_authorized(&parsed, now_unix)?;
                        resolved.push(crate::imap_access::CatenatePart::Url(parsed.to_url()));
                    } else {
                        if parsed.uid.is_none() {
                            return invalid(
                                "CATENATE URL part names no specific message                                  (;UID= missing); URLAUTH cannot mint it",
                            );
                        }
                        if parsed.owner.is_none() {
                            parsed.owner = Some(crate::imap_urlauth::pct_encode_component(owner));
                        }
                        if parsed.access.is_none() {
                            parsed.access = Some(access.clone());
                        }
                        if parsed.expire_unix.is_none() {
                            parsed.expire_unix = expire_unix;
                        }
                        crate::imap_urlauth::validate_rump(&parsed, now_unix)?;
                        to_mint.push((resolved.len(), parsed.to_url()));
                        resolved.push(crate::imap_access::CatenatePart::Url(String::new()));
                    }
                }
            }
        }
        if !to_mint.is_empty() {
            let requests: Vec<(&str, &str)> = to_mint
                .iter()
                .map(|(_, rump)| (rump.as_str(), "INTERNAL"))
                .collect();
            let minted = self.gen_urlauth(&requests, now_unix)?;
            for ((index, _), url) in to_mint.iter().zip(minted) {
                resolved[*index] = crate::imap_access::CatenatePart::Url(url.to_url());
            }
        }
        self.append_catenate(folder, flags, date_unix, &resolved)
    }

    /// Append several messages in one command (RFC 3502
    /// MULTIAPPEND), each with its own flags/date. All-or-
    /// nothing on the server. APPENDLIMIT pre-flight applies to
    /// every message; the APPENDUID set must not claim more
    /// messages than were sent.
    pub fn append_multi(
        &mut self,
        folder: &str,
        messages: &[(Flags, Option<i64>, Vec<u8>)],
    ) -> MailResult<crate::imap_access::MultiAppendResult> {
        if messages.is_empty() {
            return invalid("MULTIAPPEND needs at least one message");
        }
        if messages.len() > crate::imap_access::MAX_MULTIAPPEND_MESSAGES {
            return invalid(format!(
                "MULTIAPPEND message count {} exceeds cap {}",
                messages.len(),
                crate::imap_access::MAX_MULTIAPPEND_MESSAGES
            ));
        }
        self.require_access_cap("MULTIAPPEND")?;
        self.message_limits()
            .check(crate::imap_rev2::LimitKind::Save, messages.len())?;
        let mut segments: Vec<(String, Option<Vec<u8>>)> = Vec::new();
        for (i, (flags, date_unix, raw)) in messages.iter().enumerate() {
            if raw.is_empty() {
                return invalid("cannot APPEND an empty message");
            }
            if raw.len() > MAX_LITERAL {
                return invalid("message exceeds the 32 MiB APPEND cap");
            }
            if raw.contains(&0) {
                return invalid("message contains NUL bytes");
            }
            self.append_limit().check(raw.len())?;
            let mut payload = raw.clone();
            if !payload.ends_with(b"\n") {
                payload.extend_from_slice(b"\r\n");
            }
            let head = if i == 0 {
                format!(
                    "{} {}",
                    self.append_head(folder, flags, *date_unix)?,
                    self.append_literal_marker(payload.len(), false)
                )
            } else {
                let date_part = match date_unix {
                    Some(unix) => format!(" \"{}\"", format_imap_internal_date(*unix)),
                    None => String::new(),
                };
                format!(
                    " {}{} {}",
                    flags_to_imap(flags),
                    date_part,
                    self.append_literal_marker(payload.len(), false)
                )
            };
            segments.push((head, Some(payload)));
        }
        segments.push((String::new(), None));
        let ok = self.append_segments(segments)?;
        crate::imap_access::parse_multi_appenduid(&ok, messages.len())
    }

    /// Leave the selected folder without expunging (RFC 3691
    /// UNSELECT). Local selected state clears only on tagged
    /// OK; a refusal leaves the selection as it was.
    pub fn unselect(&mut self) -> MailResult<()> {
        if self.selected.is_none() {
            return invalid("UNSELECT requires a selected folder");
        }
        self.require_access_cap("UNSELECT")?;
        self.command("UNSELECT", None)?;
        self.selected = None;
        self.condstore_active = false;
        Ok(())
    }

    /// SAVEDATE (RFC 8514) / PREVIEW (RFC 8970) / OBJECTID
    /// (RFC 8474) metadata for a UID set. Each requested item
    /// is capability-gated by name before anything is sent;
    /// asking for none is refused locally.
    pub fn fetch_message_meta(
        &mut self,
        uid_set: &str,
        want_savedate: bool,
        preview: Option<(Option<u32>, bool)>,
        want_objectid: bool,
    ) -> MailResult<Vec<crate::imap_access::MessageMeta>> {
        validate_uid_set(uid_set)?;
        if !want_savedate && preview.is_none() && !want_objectid {
            return invalid("fetch_message_meta asked for no metadata items");
        }
        let mut items = vec!["UID".to_string()];
        if want_savedate {
            self.require_access_cap("SAVEDATE")?;
            items.push("SAVEDATE".to_string());
        }
        if let Some((length, fuzzy)) = preview {
            self.require_access_cap("PREVIEW")?;
            items.push(format!(
                "PREVIEW{}",
                crate::imap_access::preview_param(length, fuzzy)?
            ));
        }
        if want_objectid {
            self.require_access_cap("OBJECTID")?;
            items.push("EMAILID".to_string());
            items.push("THREADID".to_string());
        }
        let lines = self.command(&format!("UID FETCH {uid_set} ({})", items.join(" ")), None)?;
        let mut out = Vec::new();
        for line in &lines {
            if line.text.to_ascii_uppercase().contains(" FETCH ") {
                out.push(crate::imap_access::parse_message_meta(
                    &line.text,
                    &line.literals,
                )?);
            }
        }
        Ok(out)
    }

    /// STATUS with the SIZE (RFC 8438) and MAILBOXID
    /// (RFC 8474) items the server advertises, alongside the
    /// base items. Neither extension advertised is refused
    /// locally -- plain `status()` is the honest path then.
    pub fn status_extended(
        &mut self,
        folder: &str,
    ) -> MailResult<crate::imap_access::ExtendedFolderStatus> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        let mut items = self.status_items().to_string();
        let mut extended = false;
        if self.supports_status_size() {
            items.push_str(" SIZE");
            extended = true;
        }
        if self.supports_objectid() {
            items.push_str(" MAILBOXID");
            extended = true;
        }
        if !extended {
            return Err(MailError::Unsupported(
                "server advertises neither STATUS=SIZE nor OBJECTID".into(),
            ));
        }
        let cmd = format!("STATUS {} ({})", imap_quote(folder)?, items);
        let lines = self.command(&cmd, None)?;
        for line in &lines {
            if let Some((name, status)) = crate::imap_access::parse_extended_status_line(&line.text)
            {
                if name == folder
                    || (name.eq_ignore_ascii_case("INBOX") && folder.eq_ignore_ascii_case("INBOX"))
                {
                    return Ok(status);
                }
            }
        }
        proto(format!("STATUS {folder:?} returned no status line"))
    }

    /// EXPUNGE the selected folder: permanently remove every
    /// `\Deleted` message. Returns the expunged sequence numbers
    /// in arrival order (each is valid only as reported, since
    /// later numbers shift). Destructive and irreversible on the
    /// server; callers confirm with the user first.
    pub fn expunge(&mut self) -> MailResult<Vec<u32>> {
        if self.selected.is_none() {
            return invalid("EXPUNGE requires a selected folder");
        }
        let lines = self.command("EXPUNGE", None)?;
        Ok(lines
            .iter()
            .filter_map(|l| parse_untagged_event(&l.text))
            .filter_map(|e| match e {
                MailboxEvent::Expunge { seq } => Some(seq),
                _ => None,
            })
            .collect())
    }

    /// UID EXPUNGE (UIDPLUS, RFC 4315): expunge only the
    /// `\Deleted` messages in `uid_set`, leaving other clients'
    /// deleted-but-not-expunged mail alone. Refused locally when
    /// UIDPLUS is known to be absent.
    pub fn uid_expunge(&mut self, uid_set: &str) -> MailResult<Vec<u32>> {
        if self.selected.is_none() {
            return invalid("UID EXPUNGE requires a selected folder");
        }
        validate_uid_set(uid_set)?;
        self.require_cap("UIDPLUS")?;
        let lines = self.command(&format!("UID EXPUNGE {uid_set}"), None)?;
        Ok(lines
            .iter()
            .filter_map(|l| parse_untagged_event(&l.text))
            .filter_map(|e| match e {
                MailboxEvent::Expunge { seq } => Some(seq),
                _ => None,
            })
            .collect())
    }

    /// Shared `UID MOVE`/`UID COPY <set> <dest>` runner: parses
    /// the `[COPYUID ...]` response code from the tagged OK
    /// and collects untagged EXPUNGE sequence numbers. MOVE
    /// untagged EXPUNGE/VANISHED records are returned here,
    /// not also queued for [`ImapClient::take_events`], so a
    /// move the caller itself requested is never re-applied
    /// as another client's expunge.
    fn uid_move_or_copy(
        &mut self,
        verb: &str,
        uid_set: &str,
        dest_folder: &str,
    ) -> MailResult<MoveResult> {
        if self.selected.is_none() {
            return invalid(format!("UID {verb} requires a selected folder"));
        }
        validate_uid_set(uid_set)?;
        if uid_set.contains('*') {
            return invalid(format!(
                "UID {verb} needs concrete UIDs, not an open-ended set"
            ));
        }
        if let Some(selected) = &self.selected {
            // Only INBOX is case-insensitive (RFC 3501); other
            // folder names differing in case are distinct.
            let same = selected == dest_folder
                || (selected.eq_ignore_ascii_case("INBOX")
                    && dest_folder.eq_ignore_ascii_case("INBOX"));
            if same {
                return invalid(format!(
                    "UID {verb} destination is the selected folder itself"
                ));
            }
        }
        let queued_before = self.pending_events.len();
        let (lines, tagged) = self.command_with_tagged(
            &format!("UID {verb} {uid_set} {}", imap_quote(dest_folder)?),
            None,
        )?;
        self.pending_events.truncate(queued_before);
        let mut result = parse_copyuid(&tagged);
        result.used_move = verb == "MOVE";
        result.source_removed = verb == "MOVE";
        result.expunged = lines
            .iter()
            .filter_map(|l| parse_untagged_event(&l.text))
            .filter_map(|e| match e {
                MailboxEvent::Expunge { seq } => Some(seq),
                _ => None,
            })
            .collect();
        Ok(result)
    }

    /// `UID MOVE` (RFC 6851): atomically move `uid_set` from
    /// the selected folder to `dest_folder`, preserving flags
    /// and INTERNALDATE. Refused locally when the server is
    /// known not to advertise MOVE, so the caller can fall
    /// back knowingly. A `[TRYCREATE]` refusal surfaces as
    /// [`MailError::Server`] with the code in its text, like
    /// APPEND, so the caller can CREATE and retry once.
    pub fn uid_move(&mut self, uid_set: &str, dest_folder: &str) -> MailResult<MoveResult> {
        self.require_cap("MOVE")?;
        self.uid_move_or_copy("MOVE", uid_set, dest_folder)
    }

    /// `UID COPY` (RFC 3501 section 6.4.7): copy `uid_set`
    /// from the selected folder to `dest_folder`, leaving the
    /// source copies in place. The COPYUID result shape is
    /// the same as MOVE's.
    pub fn uid_copy(&mut self, uid_set: &str, dest_folder: &str) -> MailResult<MoveResult> {
        self.uid_move_or_copy("COPY", uid_set, dest_folder)
    }

    /// Move `uid_set` to `dest_folder` by the best mechanism
    /// the server offers: `UID MOVE` (RFC 6851) when
    /// advertised (or when capabilities are unknown and the
    /// attempt is not refused as an unknown command), else
    /// `UID COPY` + `UID STORE +FLAGS (\Deleted)` +
    /// `UID EXPUNGE`. The fallback needs UIDPLUS for the
    /// targeted expunge; without MOVE or UIDPLUS this refuses
    /// with [`MailError::Unsupported`] rather than issuing a
    /// plain EXPUNGE that would also permanently remove other
    /// clients' `\Deleted` mail. A `[TRYCREATE]` refusal from
    /// either mechanism propagates before anything is copied,
    /// so the caller can CREATE the destination and retry the
    /// whole move once. If the fallback COPY lands but the
    /// source removal then fails, the result reports
    /// `source_removed: false` instead of erroring, so the
    /// caller relabels to the destination copy rather than
    /// retrying into a duplicate.
    pub fn move_messages(&mut self, uid_set: &str, dest_folder: &str) -> MailResult<MoveResult> {
        if self.capabilities.is_empty() {
            let _ = self.capability();
        }
        if self.supports_move() || self.capabilities.is_empty() {
            match self.uid_move(uid_set, dest_folder) {
                Ok(result) => return Ok(result),
                // Capabilities were unknown and the server
                // rejected MOVE as an unknown command: fall
                // through to the COPY sequence. Any other
                // refusal (TRYCREATE, quota, read-only) would
                // hit COPY too, so it propagates as-is.
                Err(MailError::Server(text)) if text.to_ascii_uppercase().starts_with("BAD") => {
                    self.capabilities.retain(|c| c != "MOVE");
                }
                Err(e) => return Err(e),
            }
        }
        if !self.supports_uidplus() {
            return Err(MailError::Unsupported(
                "server offers neither MOVE nor UIDPLUS; refusing a plain EXPUNGE \
                 that would also remove other clients' deleted mail"
                    .into(),
            ));
        }
        let mut result = self.uid_copy(uid_set, dest_folder)?;
        let deleted = Flags {
            deleted: true,
            ..Flags::default()
        };
        let removal = self
            .command(
                &format!("UID STORE {uid_set} +FLAGS {}", flags_to_imap(&deleted)),
                None,
            )
            .and_then(|_| self.uid_expunge(uid_set));
        match removal {
            Ok(expunged) => {
                result.expunged = expunged;
                result.source_removed = true;
            }
            Err(e) => {
                result.source_removed = false;
                result.source_removal_error = Some(e.to_string());
            }
        }
        Ok(result)
    }

    /// CONDSTORE flag sync (RFC 7162): `UID FETCH set (UID FLAGS
    /// MODSEQ) (CHANGEDSINCE modseq)` returns only messages
    /// whose flags changed after `modseq` (from a previous
    /// [`SelectInfo::highest_modseq`]). Returns
    /// (uid, flags, modseq) triples. Messages expunged since
    /// then are not reported by CONDSTORE alone; use
    /// [`ImapClient::fetch_changed_since_vanished`] (QRESYNC)
    /// or a QRESYNC SELECT for those.
    pub fn fetch_changed_since(
        &mut self,
        uid_set: &str,
        modseq: u64,
    ) -> MailResult<Vec<(u64, Flags, Option<u64>)>> {
        validate_uid_set(uid_set)?;
        if modseq == 0 {
            return invalid("CHANGEDSINCE needs a non-zero modseq");
        }
        self.require_cap("CONDSTORE")?;
        if self.selected_nomodseq {
            return Err(MailError::Unsupported(
                "folder has no permanent modseqs ([NOMODSEQ]); CHANGEDSINCE is unavailable".into(),
            ));
        }
        if !self.condstore_active {
            return Err(MailError::Unsupported(
                "CONDSTORE is not active for the selected folder; enable it or SELECT (CONDSTORE) first"
                    .into(),
            ));
        }
        let lines = self.command(
            &format!("UID FETCH {uid_set} (UID FLAGS MODSEQ) (CHANGEDSINCE {modseq})"),
            None,
        )?;
        let mut out = Vec::new();
        for line in &lines {
            if let Some(MailboxEvent::FlagsChanged {
                uid: Some(uid),
                flags,
                modseq,
                ..
            }) = parse_untagged_event(&line.text)
            {
                out.push((uid, flags, modseq));
            }
        }
        Ok(out)
    }

    /// QRESYNC flag sync (RFC 7162): like
    /// [`ImapClient::fetch_changed_since`] plus the `VANISHED`
    /// modifier, so UIDs from `uid_set` expunged since
    /// `modseq` are reported too instead of needing a full
    /// SEARCH diff. QRESYNC must already be enabled on this
    /// connection (before SELECT, per RFC 7162); this never
    /// enables it mid-folder behind the caller's back.
    pub fn fetch_changed_since_vanished(
        &mut self,
        uid_set: &str,
        modseq: u64,
    ) -> MailResult<ChangedSinceVanished> {
        validate_uid_set(uid_set)?;
        if modseq == 0 {
            return invalid("CHANGEDSINCE needs a non-zero modseq");
        }
        if !self.qresync_enabled() {
            return Err(MailError::Unsupported(
                "QRESYNC is not enabled on this connection; enable it before SELECT".into(),
            ));
        }
        let queued_before = self.pending_events.len();
        let lines = self.command(
            &format!("UID FETCH {uid_set} (UID FLAGS MODSEQ) (CHANGEDSINCE {modseq} VANISHED)"),
            None,
        )?;
        self.pending_events.truncate(queued_before);
        let mut out = ChangedSinceVanished::default();
        for line in &lines {
            match parse_untagged_event(&line.text) {
                Some(MailboxEvent::Vanished { uid_set, .. }) => {
                    out.vanished.extend(parse_uid_set(&uid_set));
                }
                Some(MailboxEvent::FlagsChanged {
                    uid: Some(uid),
                    flags,
                    modseq,
                    ..
                }) => out.changed.push((uid, flags, modseq)),
                _ => {}
            }
        }
        out.vanished.sort_unstable();
        out.vanished.dedup();
        Ok(out)
    }

    pub fn logout(&mut self) -> MailResult<()> {
        // Server replies * BYE then tagged OK; tolerate either.
        self.tag += 1;
        let tag = format!("a{:03}", self.tag);
        let _ = self.conn.write_line(&format!("{tag} LOGOUT"));
        for _ in 0..4 {
            match self.read_line() {
                Ok(line) if line.text.starts_with(&format!("{tag} ")) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        self.state = ConnectionState::Disconnected;
        self.selected = None;
        self.enabled.clear();
        self.condstore_active = false;
        self.selected_nomodseq = false;
        self.condstore_enable_refused = false;
        Ok(())
    }
}

fn trailing_literal_len(line: &str) -> Option<usize> {
    let line = line.trim_end();
    if !line.ends_with('}') {
        return None;
    }
    let open = line.rfind('{')?;
    let inner = &line[open + 1..line.len() - 1];
    let inner = inner.strip_suffix('+').unwrap_or(inner);
    if inner.is_empty() || !inner.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    inner.parse::<usize>().ok()
}

fn sanitize_capabilities<'a>(tokens: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in tokens {
        let token = token.trim().to_ascii_uppercase();
        if token.is_empty()
            || token.len() > 64
            || !token
                .chars()
                .all(|c| c.is_ascii_graphic() && c != '[' && c != ']')
            || out.contains(&token)
        {
            continue;
        }
        out.push(token);
        if out.len() >= MAX_CAPABILITIES {
            break;
        }
    }
    out
}

fn parse_capability_bracket(text: &str) -> Vec<String> {
    let upper = text.to_ascii_uppercase();
    let Some(i) = upper.find("[CAPABILITY") else {
        return Vec::new();
    };
    let rest = &text[i + 11..];
    let end = rest.find(']').unwrap_or(rest.len());
    sanitize_capabilities(rest[..end].split_whitespace())
}

fn nth_number(text: &str) -> Option<u64> {
    text.split_whitespace().find_map(|w| w.parse::<u64>().ok())
}

/// Exact IMAP nz-number: digits, no sign, no leading zero,
/// non-zero, within `max`. No trim-repair of glued junk.
fn exact_nz_number(raw: &str, max: u64) -> Option<u64> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse::<u64>().ok().filter(|n| *n > 0 && *n <= max)
}

/// The `UID <nz>` item of a FETCH record, exactly. Outer
/// `None` is a malformed/duplicate UID item (refuse the
/// record); inner `None` is a record with no UID item.
fn fetch_uid(text: &str) -> Option<Option<u64>> {
    let words: Vec<&str> = text.split(' ').collect();
    let mut found: Option<u64> = None;
    for pair in words.windows(2) {
        if pair[0].eq_ignore_ascii_case("UID") || pair[0].eq_ignore_ascii_case("(UID") {
            if found.is_some() {
                return None;
            }
            let raw = pair[1].strip_suffix(')').unwrap_or(pair[1]);
            found = Some(exact_nz_number(raw, u64::from(u32::MAX))?);
        }
    }
    Some(found)
}

fn bracket_number(text: &str, key: &str) -> Option<u64> {
    // Exact key boundary and value terminator: a lookalike
    // key (`UIDVALIDITYX`), a value glued to junk
    // (`10abc`), or a later stray number after a non-numeric
    // value vouches for nothing. UIDVALIDITY/UIDNEXT are
    // nz-numbers; MODSEQ in a FETCH record is parenthesized;
    // RFC822.SIZE alone may be zero.
    let upper = text.to_ascii_uppercase();
    let mut from = 0;
    loop {
        let i = upper[from..].find(key)? + from;
        let before_ok = i == 0 || matches!(text.as_bytes()[i - 1], b'[' | b'(' | b' ');
        let after = &text[i + key.len()..];
        if !before_ok || !after.starts_with(' ') {
            from = i + key.len();
            continue;
        }
        let rest = &after[1..];
        let (digits, tail) = if key == "MODSEQ" {
            let inner = rest.strip_prefix('(')?;
            let close = inner.find(')')?;
            (&inner[..close], &inner[close + 1..])
        } else {
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            (&rest[..end], &rest[end..])
        };
        if digits.is_empty()
            || (digits.len() > 1 && digits.starts_with('0'))
            || !(tail.is_empty() || tail.starts_with([' ', ']', ')']))
        {
            return None;
        }
        let n: u64 = digits.parse().ok()?;
        let max = match key {
            "UIDVALIDITY" | "UIDNEXT" => u64::from(u32::MAX),
            _ => u64::MAX,
        };
        if n > max || (n == 0 && key != "RFC822.SIZE") {
            return None;
        }
        return Some(n);
    }
}

fn folder_kind(name: &str, attributes: &[String]) -> FolderKind {
    for attr in attributes {
        match attr.to_ascii_lowercase().as_str() {
            "\\sent" => return FolderKind::Sent,
            "\\drafts" => return FolderKind::Drafts,
            "\\trash" => return FolderKind::Trash,
            "\\junk" => return FolderKind::Spam,
            "\\archive" | "\\all" => return FolderKind::Archive,
            "\\inbox" => return FolderKind::Inbox,
            _ => {}
        }
    }
    let leaf = name.rsplit(['/', '.']).next().unwrap_or(name);
    match leaf.to_ascii_lowercase().as_str() {
        "inbox" => FolderKind::Inbox,
        "sent" | "sent items" | "sent mail" => FolderKind::Sent,
        "drafts" | "draft" => FolderKind::Drafts,
        "trash" | "deleted" | "deleted items" => FolderKind::Trash,
        "spam" | "junk" | "junk e-mail" => FolderKind::Spam,
        "archive" | "all mail" => FolderKind::Archive,
        _ => FolderKind::Custom,
    }
}

/// Merge a SPECIAL-USE selection listing into a plain listing:
/// attributes are unioned (case-insensitively) onto the folder
/// of the same exact name and its kind recomputed; a special
/// folder the plain listing omitted is appended.
fn merge_special_use(folders: &mut Vec<RemoteFolder>, special: Vec<RemoteFolder>) {
    for sp in special {
        match folders.iter_mut().find(|f| f.name == sp.name) {
            Some(existing) => {
                for attr in sp.attributes {
                    if !existing
                        .attributes
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&attr))
                    {
                        existing.attributes.push(attr);
                    }
                }
                existing.kind = folder_kind(&existing.name, &existing.attributes);
                if existing.status.is_none() {
                    existing.status = sp.status;
                }
            }
            None => folders.push(sp),
        }
    }
}

/// Parse one untagged `* STATUS "name" (MESSAGES n UNSEEN n
/// ...)` line (RFC 3501 section 6.3.10; also the LIST-STATUS
/// companion line of RFC 5819). The mailbox name may be a
/// quoted string (escapes honoured) or a bare atom. Unknown
/// items (e.g. RFC 8438 `SIZE`, not requested) and malformed
/// values are skipped per item, never fatal and never
/// invented; a line with no recognizable item yields a
/// status of all `None` only when the shape is right, so
/// callers can tell "server answered, said nothing" from
/// "not a STATUS line" (`None`).
fn parse_status_line(text: &str) -> Option<(String, FolderStatus)> {
    let upper = text.to_ascii_uppercase();
    let start = upper.find("* STATUS ")? + 9;
    let rest = text[start..].trim_start();
    let (name, rest) = if rest.starts_with('"') {
        parse_quoted(rest)?
    } else {
        let end = rest.find(char::is_whitespace)?;
        (rest[..end].to_string(), &rest[end..])
    };
    if name.is_empty() {
        return None;
    }
    let rest = rest.trim_start().strip_prefix('(')?;
    let close = rest.rfind(')')?;
    let mut status = FolderStatus::default();
    let mut words = rest[..close].split_whitespace();
    while let Some(item) = words.next() {
        let Some(value) = words.next() else { break };
        let Ok(n) = value.parse::<u64>() else {
            continue;
        };
        match item.to_ascii_uppercase().as_str() {
            "MESSAGES" => status.messages = Some(n),
            "RECENT" => status.recent = Some(n),
            "UNSEEN" => status.unseen = Some(n),
            "UIDNEXT" => status.uid_next = Some(n),
            "UIDVALIDITY" => status.uid_validity = Some(n),
            "HIGHESTMODSEQ" => status.highest_modseq = Some(n),
            "DELETED" => status.deleted = Some(n),
            _ => {}
        }
    }
    Some((name, status))
}

fn parse_list_line(text: &str) -> Option<RemoteFolder> {
    // * LIST (\HasNoChildren \Sent) "/" "Sent"
    let upper = text.to_ascii_uppercase();
    let start = upper.find("* LIST ")? + 7;
    let rest = text[start..].trim_start();
    let rest = rest.strip_prefix('(')?;
    let close = rest.find(')')?;
    let attributes: Vec<String> = rest[..close]
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let mut rest = rest[close + 1..].trim_start();
    let delimiter = if let Some(r) = rest.strip_prefix("NIL") {
        rest = r.trim_start();
        None
    } else if rest.starts_with('"') {
        let (delim, r) = parse_quoted(rest)?;
        rest = r.trim_start();
        Some(delim)
    } else {
        return None;
    };
    let name = if rest.starts_with('"') {
        parse_quoted(rest)?.0
    } else {
        rest.trim().to_string()
    };
    if name.is_empty() {
        return None;
    }
    let kind = folder_kind(&name, &attributes);
    Some(RemoteFolder {
        name,
        delimiter,
        attributes,
        kind,
        status: None,
    })
}

fn parse_fetch_line(line: ImapLine) -> Option<RemoteMessage> {
    // * 3 FETCH (UID 42 FLAGS (\Seen) RFC822.SIZE 123 BODY[...] {n}\u{1}0\u{1})
    let upper = line.text.to_ascii_uppercase();
    if !upper.contains(" FETCH (") && !upper.contains(" FETCH(") {
        // STORE replies use the same shape; anything else is not a
        // message record.
        return None;
    }
    // Saturate, never wrap: a hostile sequence number above
    // u32::MAX must not alias a real low sequence number.
    let seq = nth_number(&line.text)
        .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
        .unwrap_or(0);
    let uid = fetch_uid(&line.text)?;
    let flags = match (upper.find("FLAGS ("), line.text.find(')')) {
        (Some(i), _) => {
            let rest = &line.text[i + 7..];
            let end = rest.find(')').unwrap_or(rest.len());
            parse_imap_flags(&rest[..end])
        }
        _ => Flags::default(),
    };
    let size_bytes = bracket_number(&line.text, "RFC822.SIZE");
    let internal_date = upper.find("INTERNALDATE ").and_then(|i| {
        let rest = line.text[i + 13..].trim_start();
        parse_quoted(rest).map(|(v, _)| v)
    });
    let raw = line.literals.into_iter().next().unwrap_or_default();
    let raw_text = String::from_utf8_lossy(&raw).into_owned();
    // Header-only literals have no blank line; give the MIME
    // parser one so headers and (empty) body split correctly.
    let to_parse = if raw_text.contains("\n\n") || raw_text.contains("\r\n\r\n") {
        raw_text
    } else {
        format!("{raw_text}\r\n\r\n")
    };
    Some(RemoteMessage {
        seq,
        uid,
        flags,
        modseq: bracket_number(&line.text, "MODSEQ").filter(|v| *v > 0),
        size_bytes,
        internal_date,
        parsed: parse_mime_message(&to_parse),
        raw,
    })
}

// ---------------------------------------------------------------- mailbox events

fn validate_uid_set(uid_set: &str) -> MailResult<()> {
    let bad = uid_set.is_empty()
        || uid_set.len() > 4096
        || !uid_set
            .chars()
            .all(|c| c.is_ascii_digit() || c == ':' || c == ',' || c == '*')
        || uid_set.starts_with([',', ':'])
        || uid_set.ends_with([',', ':'])
        || uid_set.contains(",,")
        || uid_set.contains("::")
        || uid_set.contains("**")
        || uid_set.split(',').any(|part| {
            // Each member is `n`, `*`, `n:m`, `n:*` or `*:m`
            // with non-zero, no-leading-zero numbers; `*:*`
            // and a bare range of stars are not UID sets.
            let valid_num = |v: &str| {
                !v.is_empty()
                    && v.len() <= 10
                    && v.bytes().all(|b| b.is_ascii_digit())
                    && !v.starts_with('0')
            };
            let valid = match part.split_once(':') {
                Some((a, b)) => {
                    (valid_num(a) || a == "*")
                        && (valid_num(b) || b == "*")
                        && !(a == "*" && b == "*")
                }
                None => valid_num(part) || part == "*",
            };
            !valid
        });
    if bad {
        return invalid(format!("bad UID set {uid_set:?}"));
    }
    Ok(())
}

/// Parse one untagged response line into a [`MailboxEvent`].
/// Returns `None` for lines that are not mailbox updates (LIST,
/// SEARCH, CAPABILITY, body FETCH literals, `* OK ...` keepalives
/// other than BYE, ...). Pure and total: hostile input yields
/// `None`, never a panic.
pub fn parse_untagged_event(text: &str) -> Option<MailboxEvent> {
    let upper = text.to_ascii_uppercase();
    if upper == "* BYE" || upper.starts_with("* BYE ") {
        return Some(MailboxEvent::Bye(scrub(text, None)));
    }
    if let Some(rest) = upper.strip_prefix("* VANISHED ") {
        let (earlier, set) = match rest.strip_prefix("(EARLIER) ") {
            Some(r) => (true, r),
            None => (false, rest),
        };
        if validate_uid_set(set).is_ok() {
            return Some(MailboxEvent::Vanished {
                uid_set: set.to_string(),
                earlier,
            });
        }
        return None;
    }
    // * <seq> EXISTS|RECENT|EXPUNGE|FETCH (...) with exact
    // SP separation and an exact sequence number.
    let mut words = text.splitn(4, ' ');
    if words.next()? != "*" {
        return None;
    }
    let seq_raw = words.next()?;
    if seq_raw.is_empty()
        || !seq_raw.bytes().all(|b| b.is_ascii_digit())
        || (seq_raw.len() > 1 && seq_raw.starts_with('0'))
    {
        return None;
    }
    let seq: u32 = seq_raw.parse().ok()?;
    let verb = words.next()?.to_ascii_uppercase();
    let tail = words.next();
    match verb.as_str() {
        "EXISTS" if tail.is_none() => Some(MailboxEvent::Exists { count: seq }),
        "RECENT" if tail.is_none() => Some(MailboxEvent::Recent { count: seq }),
        "EXPUNGE" if tail.is_none() && seq > 0 => Some(MailboxEvent::Expunge { seq }),
        "FETCH" if seq > 0 => {
            // Body/header fetches are command results, not flag
            // events; only flag-only FETCH records count here.
            if upper.contains("BODY[") || upper.contains("BODY.PEEK[") {
                return None;
            }
            let flags_at = upper
                .find(" FLAGS (")
                .map(|i| i + 1)
                .or_else(|| upper.find("(FLAGS (").map(|i| i + 1))?;
            let rest = &text[flags_at + 7..];
            let end = rest.find(')')?;
            if rest[..end].contains('(') {
                return None;
            }
            let flags = parse_imap_flags(&rest[..end]);
            let uid = fetch_uid(text)?;
            // A malformed/duplicate MODSEQ item vouches for no
            // modseq, but does not discard an otherwise exact
            // UID/FLAGS update (some servers send it bare).
            let modseq = if upper.matches("MODSEQ").count() == 1 {
                bracket_number(text, "MODSEQ")
            } else {
                None
            };
            Some(MailboxEvent::FlagsChanged {
                seq,
                uid,
                flags,
                modseq,
            })
        }
        _ => None,
    }
}

/// `[MODIFIED uid-set]` from a tagged conditional-STORE OK
/// (RFC 7162): the UIDs the store did not apply to because
/// their modseq moved past UNCHANGEDSINCE. Sorted, deduped,
/// expansion-capped via [`parse_uid_set`].
fn parse_modified_uids(tagged: &str) -> Vec<u64> {
    let upper = tagged.to_ascii_uppercase();
    let Some(i) = upper.find("[MODIFIED") else {
        return Vec::new();
    };
    let rest = &tagged[i + 9..];
    let end = rest.find(']').unwrap_or(rest.len());
    let set = rest[..end].trim();
    if validate_uid_set(set).is_err() {
        return Vec::new();
    }
    let mut uids = parse_uid_set(set);
    uids.sort_unstable();
    uids.dedup();
    uids
}

/// RFC 7888: may an APPEND literal of `len` octets be sent
/// non-synchronizing (`{n+}`) given the advertised
/// capabilities? `LITERAL+` allows any size, `LITERAL-` only
/// up to [`LITERAL_MINUS_MAX`]. Anything else -- no capability,
/// unknown (empty) capabilities, or a lookalike token such as
/// `LITERAL` / `LITERAL++` -- synchronizes, which every IMAP
/// server accepts. Capability tokens are stored uppercased;
/// the comparison is case-insensitive anyway so a malformed
/// casing can never widen or narrow the decision by accident
/// beyond an exact token match.
fn use_non_synchronizing_literal(capabilities: &[String], len: usize) -> bool {
    let has = |cap: &str| crate::imap_rev2::capability_offered(capabilities, cap);
    has("LITERAL+") || (len <= LITERAL_MINUS_MAX && has("LITERAL-"))
}

/// `[APPENDUID <uidvalidity> <uid>]` from a tagged APPEND OK.
fn parse_appenduid(text: &str) -> AppendResult {
    let upper = text.to_ascii_uppercase();
    let Some(i) = upper.find("[APPENDUID ") else {
        return AppendResult::default();
    };
    let rest = &text[i + 11..];
    let Some(end) = rest.find(']') else {
        return AppendResult::default();
    };
    let fields: Vec<&str> = rest[..end].split(' ').collect();
    if fields.len() != 2 {
        return AppendResult::default();
    }
    let (Some(validity), Some(uid)) = (
        exact_nz_number(fields[0], u64::from(u32::MAX)),
        exact_nz_number(fields[1], u64::from(u32::MAX)),
    ) else {
        return AppendResult::default();
    };
    AppendResult {
        uid_validity: Some(validity),
        uid: Some(uid),
    }
}

/// `[COPYUID <dest-validity> <source-set> <dest-set>]` from a
/// tagged MOVE/COPY OK (RFC 4315/6851). Malformed or
/// length-mismatched sets yield the default (no COPYUID)
/// rather than a partial mapping a caller might trust.
fn parse_copyuid(text: &str) -> MoveResult {
    let upper = text.to_ascii_uppercase();
    let Some(i) = upper.find("[COPYUID ") else {
        return MoveResult::default();
    };
    let rest = &text[i + 9..];
    let Some(end) = rest.find(']') else {
        return MoveResult::default();
    };
    let fields: Vec<&str> = rest[..end].split(' ').collect();
    if fields.len() != 3 {
        return MoveResult::default();
    }
    let Some(validity) = exact_nz_number(fields[0], u64::from(u32::MAX)) else {
        return MoveResult::default();
    };
    let (source, dest) = (fields[1], fields[2]);
    if validate_uid_set(source).is_err()
        || validate_uid_set(dest).is_err()
        || source.contains('*')
        || dest.contains('*')
    {
        return MoveResult::default();
    }
    let source_uids = parse_uid_set(source);
    let dest_uids = parse_uid_set(dest);
    if source_uids.is_empty() || source_uids.len() != dest_uids.len() {
        return MoveResult::default();
    }
    MoveResult {
        dest_uid_validity: Some(validity),
        source_uids,
        dest_uids,
        ..MoveResult::default()
    }
}

/// RFC 3501 date-time for APPEND INTERNALDATE, always UTC:
/// `15-Dec-2026 10:00:00 +0000` (day not zero-padded).
pub fn format_imap_internal_date(unix: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{}-{}-{} {:02}:{:02}:{:02} +0000",
        d,
        MONTHS[(m - 1) as usize],
        y,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Expand a UID set (`4,9:11,20:*` without `*` support: `*` is
/// open-ended and cannot be expanded locally, so sets containing
/// it yield only their concrete members). Ranges are capped so a
/// hostile VANISHED cannot force a huge allocation.
pub fn parse_uid_set(set: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for part in set.split(',') {
        if out.len() >= 100_000 {
            break;
        }
        if let Some((a, b)) = part.split_once(':') {
            // Exact nz-number endpoints only: `0`, `01`, `+1`
            // and space-padded members expand to nothing.
            // A `*` endpoint stays unexpanded (see above).
            if let (Some(a), Some(b)) = (exact_nz_number(a, u64::MAX), exact_nz_number(b, u64::MAX))
            {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                // Expand up to the cap, never past it and never
                // silently drop the whole range: callers treat
                // the result as a resync hint, and a truncated
                // prefix is more honest than an empty set.
                // Offset iteration keeps u64::MAX itself in
                // the set instead of saturating it away.
                let room = 100_000usize.saturating_sub(out.len()) as u64;
                let take = (hi - lo).saturating_add(1).min(room);
                out.extend((0..take).map(|offset| lo + offset));
            }
        } else if let Some(n) = exact_nz_number(part, u64::MAX) {
            out.push(n);
        }
    }
    out
}

/// What applying a batch of mailbox events did to the local store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventApplyReport {
    pub flags_updated: usize,
    /// Local messages removed via VANISHED (stable UIDs).
    pub removed: usize,
    /// EXPUNGE notices seen. Sequence numbers cannot be mapped
    /// to local messages reliably, so these only set
    /// `needs_resync`; nothing is deleted on their say-so.
    pub expunges_seen: usize,
    /// Latest EXISTS count, when reported.
    pub exists: Option<u32>,
    /// True when the caller should re-sync the folder (expunge
    /// by sequence, unknown UID flag change, or BYE).
    pub needs_resync: bool,
}

/// Apply one server flag record to a local message, honouring
/// CONDSTORE modseq order (RFC 7162): a record whose modseq is
/// older than the one already stored is a stale, duplicated or
/// out-of-order delivery and must not roll flags (or the stored
/// modseq, which drives `UNCHANGEDSINCE` conflict detection)
/// backwards. An equal modseq with different flags is likewise
/// inconsistent -- a real flag change bumps the modseq -- so the
/// first record wins. A record without a modseq carries no
/// ordering information (plain FETCH snapshot) and applies as
/// before, keeping any stored modseq. Returns true when the
/// visible flags changed.
fn apply_server_flags(msg: &mut Message, flags: Flags, modseq: Option<u64>) -> bool {
    if let (Some(incoming), Some(stored)) = (modseq, msg.modseq) {
        if incoming <= stored {
            return false;
        }
    }
    let changed = msg.flags != flags;
    msg.flags = flags;
    if modseq.is_some() {
        msg.modseq = modseq;
    }
    changed
}

/// UID a sync label claims for the folder `folder_id`, or `None`
/// when the label names a different (or unidentifiable) remote
/// folder. A bare UID is only unique inside one mailbox under
/// one UIDVALIDITY: a message filed locally into Trash still
/// carries its `imap:` Inbox label, and a VANISHED/flag event
/// for Trash UID 42 must never delete or reflag the Inbox
/// message that happens to share UID 42. The label folder is
/// accepted when it matches the local folder's name/kind (or
/// INBOX), or a synced remote folder that maps to this local
/// folder; a label validity contradicting the synced validity
/// for that folder is rejected too. Anything else is ambiguous
/// and the caller asks for a re-sync instead of acting.
fn event_label_uid(
    store: &MailStore,
    account_id: &str,
    folder_id: &str,
    labels: &[String],
) -> Option<u64> {
    let folder = store.folder(folder_id)?;
    for label in labels {
        let Some((label_folder, label_validity, uid)) = parse_imap_label_identity(label) else {
            continue;
        };
        let name_matches = label_folder.eq_ignore_ascii_case(&folder.name)
            || (folder.kind == FolderKind::Inbox && label_folder.eq_ignore_ascii_case("INBOX"))
            || (folder.kind != FolderKind::Custom
                && label_folder.eq_ignore_ascii_case(folder.kind.label()));
        // Synced remote folders mapping to this local folder
        // (system kinds by conventional name, custom by name),
        // e.g. `[Gmail]/Trash` for the local Trash folder.
        let synced = store.folder_sync.iter().find(|f| {
            f.account_id == account_id && f.remote_folder.eq_ignore_ascii_case(&label_folder)
        });
        // A synced remote name maps to this local folder when
        // its final component names the same system kind
        // (`[Gmail]/Trash`, `Deleted Items` -> Trash) or, for
        // custom folders, the same name. Any other synced
        // folder is a different mailbox, however similar.
        let synced_matches = synced.is_some_and(|f| {
            if folder.kind == FolderKind::Custom {
                return f.remote_folder.eq_ignore_ascii_case(&folder.name);
            }
            let leaf = f
                .remote_folder
                .rsplit(['/', '.'])
                .next()
                .unwrap_or(&f.remote_folder)
                .to_ascii_lowercase();
            let inferred = match leaf.as_str() {
                "inbox" => Some(FolderKind::Inbox),
                "sent" | "sent items" | "sent mail" => Some(FolderKind::Sent),
                "drafts" => Some(FolderKind::Drafts),
                "trash" | "deleted items" | "deleted" | "bin" => Some(FolderKind::Trash),
                "spam" | "junk" | "junk e-mail" => Some(FolderKind::Spam),
                "archive" | "all mail" => Some(FolderKind::Archive),
                _ => None,
            };
            inferred == Some(folder.kind)
        });
        if !name_matches && !synced_matches {
            continue;
        }
        if let (Some(expected), Some(actual)) =
            (synced.and_then(|f| f.uid_validity), label_validity)
        {
            if expected != actual {
                continue;
            }
        }
        return Some(uid);
    }
    None
}

/// True when any label is an `imap:` identity at all (used to
/// tell "event for mail we hold under another folder/validity"
/// apart from purely local mail).
fn has_imap_label(labels: &[String]) -> bool {
    labels
        .iter()
        .any(|l| parse_imap_label_identity(l).is_some())
}

/// Apply IDLE/command events for one folder to the local store:
/// flag changes update matching messages by UID, VANISHED
/// removes by UID, EXISTS/EXPUNGE/BYE are reported for the
/// caller's re-sync decision. Messages without an IMAP label
/// (local drafts, demo mail) are never touched.
pub fn apply_mailbox_events(
    store: &mut MailStore,
    account_id: &str,
    folder_id: &str,
    events: &[MailboxEvent],
) -> EventApplyReport {
    let mut report = EventApplyReport::default();
    for event in events {
        match event {
            MailboxEvent::Exists { count } => report.exists = Some(*count),
            MailboxEvent::Recent { .. } => {}
            MailboxEvent::Expunge { .. } => {
                report.expunges_seen += 1;
                report.needs_resync = true;
            }
            MailboxEvent::Bye(_) => report.needs_resync = true,
            MailboxEvent::FlagsChanged {
                uid: Some(uid),
                flags,
                modseq,
                ..
            } => {
                // Resolve identities first (immutable store),
                // then apply: only labels naming this folder
                // under its synced validity may match.
                let ids: Vec<String> = store
                    .messages
                    .iter()
                    .filter(|m| {
                        m.account_id == account_id
                            && m.folder_id == folder_id
                            && event_label_uid(store, account_id, folder_id, &m.labels)
                                == Some(*uid)
                    })
                    .map(|m| m.id.clone())
                    .collect();
                let mut matched = false;
                for msg in store.messages.iter_mut().filter(|m| ids.contains(&m.id)) {
                    // Stale/duplicate records (modseq not newer)
                    // still count as matched -- the message is
                    // known -- but change nothing.
                    apply_server_flags(msg, *flags, *modseq);
                    matched = true;
                }
                if matched {
                    report.flags_updated += 1;
                } else {
                    // A message we do not have changed flags; a
                    // re-sync will import or reconcile it.
                    report.needs_resync = true;
                }
            }
            MailboxEvent::FlagsChanged { uid: None, .. } => {
                report.needs_resync = true;
            }
            MailboxEvent::Vanished { uid_set, .. } => {
                let uids = parse_uid_set(uid_set);
                let gone: Vec<String> = store
                    .messages
                    .iter()
                    .filter(|m| {
                        m.account_id == account_id
                            && m.folder_id == folder_id
                            && event_label_uid(store, account_id, folder_id, &m.labels)
                                .is_some_and(|u| uids.contains(&u))
                    })
                    .map(|m| m.id.clone())
                    .collect();
                // A held message whose label names another
                // folder/validity but shares a vanished UID is
                // ambiguous, never deleted on UID alone.
                if store.messages.iter().any(|m| {
                    m.account_id == account_id
                        && m.folder_id == folder_id
                        && has_imap_label(&m.labels)
                        && event_label_uid(store, account_id, folder_id, &m.labels).is_none()
                }) {
                    report.needs_resync = true;
                }
                let before = store.messages.len();
                store.messages.retain(|m| !gone.contains(&m.id));
                report.removed += before - store.messages.len();
            }
        }
    }
    // An unpushed local flag edit stays on top of the server
    // flags just applied; it is still queued for the next sync.
    store.reapply_pending_flag_changes();
    report
}

// ---------------------------------------------------------------- outgoing message

#[derive(Clone, Debug, PartialEq)]
pub struct OutgoingMessage {
    pub from: Address,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub subject: String,
    pub body: String,
    pub in_reply_to: Option<String>,
    /// `References` chain, bare ids (Leap-6).
    pub references: Vec<String>,
    /// Extra headers emitted verbatim after validation
    /// (Leap-6; reserved names refused, see `build_raw`).
    pub extra_headers: Vec<(String, String)>,
    pub message_id: Option<String>,
    pub date_unix: i64,
    /// Attachments with their bytes; sent as multipart/mixed.
    /// Metadata-only attachments (no bytes) are refused at
    /// build time rather than silently dropped.
    pub attachments: Vec<Attachment>,
    /// Leap-16 PGP/MIME: prebuilt RFC 3156 body; when set,
    /// `body` is emitted verbatim under this Content-Type and
    /// `attachments` must be empty (they are inside the
    /// protected inner part).
    pub pgp_mime_content_type: Option<String>,
    /// Leap-17 iMIP: prebuilt `multipart/alternative`
    /// content type carrying a `text/calendar` scheduling
    /// part; `body` is emitted verbatim under it and
    /// `attachments` must be empty. Mutually exclusive with
    /// the PGP/MIME prebuilt body.
    pub imip_content_type: Option<String>,
    /// Leap-16 Autocrypt header value for our own key,
    /// emitted folded. `None` when no own key / opted out.
    pub autocrypt_header: Option<String>,
}

fn encode_header_text(value: &str) -> String {
    // A single ASCII token too long to fold (>70) is encoded
    // too: left raw it would force a header line past the
    // RFC 5322 998-octet limit.
    if value.is_ascii() && !value.contains("=?") && value.split(' ').all(|w| w.len() <= 70) {
        value.to_string()
    } else {
        // RFC 2047 encoded-words are at most 75 chars; chunk the
        // UTF-8 on scalar boundaries into <=45-byte payloads
        // (60 base64 chars + 12 framing = 72) joined by folding
        // whitespace, which decoders join without a space.
        let mut words: Vec<String> = Vec::new();
        let mut chunk = String::new();
        for c in value.chars() {
            if chunk.len() + c.len_utf8() > 45 && !chunk.is_empty() {
                words.push(format!("=?UTF-8?B?{}?=", base64_encode(chunk.as_bytes())));
                chunk = String::new();
            }
            chunk.push(c);
        }
        if !chunk.is_empty() || words.is_empty() {
            words.push(format!("=?UTF-8?B?{}?=", base64_encode(chunk.as_bytes())));
        }
        words.join(" ")
    }
}

/// Fold a header line to <=78 columns where possible (hard cap
/// 998 per RFC 5322): break at spaces, continuation lines start
/// with one space. A single token longer than the limit is left
/// whole rather than split mid-token (encoded-words are
/// already chunked above).
fn fold_header(line: &str) -> String {
    if line.len() <= 78 {
        return line.to_string();
    }
    let mut out = String::new();
    let mut col = 0usize;
    for (i, word) in line.split(' ').enumerate() {
        if i == 0 {
            out.push_str(word);
            col = word.len();
        } else if col + 1 + word.len() <= 78 {
            out.push(' ');
            out.push_str(word);
            col += 1 + word.len();
        } else {
            out.push_str("\r\n ");
            out.push_str(word);
            col = 1 + word.len();
        }
    }
    out
}

fn valid_message_id(value: &str) -> Option<String> {
    // Exactly one optional angle pair: `<<a@x>>` or
    // `a@x> <b@x` is not an id we may re-emit as `<...>`
    // another reader would parse as a different id. The cap
    // leaves room for `Message-ID: <>` within 998 octets.
    let value = value.trim();
    let inner = match (value.strip_prefix('<'), value.strip_suffix('>')) {
        (Some(_), Some(_)) if value.len() >= 2 => &value[1..value.len() - 1],
        (None, None) => value,
        _ => return None,
    };
    if inner.is_empty()
        || inner.len() > 985
        || inner
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '<' || c == '>')
    {
        None
    } else {
        Some(inner.to_string())
    }
}

fn valid_content_type(value: &str) -> bool {
    let mut parts = value.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(t), Some(sub), None) => {
            !t.is_empty()
                && !sub.is_empty()
                && value.len() <= 128
                && value.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '.' | '+' | '_' | '!')
                })
        }
        _ => false,
    }
}

fn format_address_header(addr: &Address) -> MailResult<String> {
    check_no_injection("address", &addr.email)?;
    if !is_valid_smtp_address(&addr.email) {
        return invalid(format!("invalid email address {:?}", addr.email));
    }
    match &addr.name {
        Some(name) if !name.trim().is_empty() => {
            check_no_injection("display name", name)?;
            let name = name.trim();
            // RFC 6532: when the address itself is UTF-8 the
            // whole header field is UTF-8, so the display name
            // goes out raw (quoted if it carries specials)
            // instead of as an RFC 2047 encoded-word, which
            // RFC 6532 forbids in an internationalized field.
            // A purely ASCII address keeps the encoded-word
            // form, so existing messages are byte-identical.
            let display = if addr.email.is_ascii() {
                // ASCII specials must be quoted or the comma in
                // `Doe, John <...>` splits the address list for
                // every other reader. Encoded-word lookalikes
                // and unfoldable tokens still encode instead.
                if name.is_ascii()
                    && !name.contains("=?")
                    && name.split(' ').all(|w| w.len() <= 70)
                    && name.chars().any(|c| "()<>[]:;@\\,.\"".contains(c))
                {
                    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
                } else {
                    encode_header_text(name)
                }
            } else if name.chars().any(|c| "\"(),:;<>@[\\]".contains(c)) {
                format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
            } else {
                name.to_string()
            };
            Ok(format!("{display} <{}>", addr.email))
        }
        _ => Ok(addr.email.clone()),
    }
}

pub fn format_rfc2822_date(unix: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} +0000",
        DAYS[days.rem_euclid(7) as usize],
        d,
        MONTHS[(m - 1) as usize],
        y,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

impl OutgoingMessage {
    pub fn from_draft(draft: &ComposeDraft, from: Address, now_unix: i64) -> OutgoingMessage {
        let parse = |list: &[String]| {
            list.iter()
                .flat_map(|t| crate::parse_address_list(t))
                .collect::<Vec<_>>()
        };
        OutgoingMessage {
            from,
            to: parse(&draft.to),
            cc: parse(&draft.cc),
            bcc: parse(&draft.bcc),
            subject: draft.subject.clone(),
            body: draft.body.clone(),
            in_reply_to: draft.in_reply_to.clone(),
            references: draft.references.clone(),
            extra_headers: draft.extra_headers.clone(),
            message_id: None,
            date_unix: now_unix,
            attachments: draft.attachments.clone(),
            pgp_mime_content_type: draft.pgp_mime_content_type.clone(),
            imip_content_type: None,
            autocrypt_header: None,
        }
    }

    /// Envelope recipients (To+Cc+Bcc), de-duplicated.
    pub fn recipients(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for addr in self.to.iter().chain(&self.cc).chain(&self.bcc) {
            if !out.iter().any(|e| e.eq_ignore_ascii_case(&addr.email)) {
                out.push(addr.email.clone());
            }
        }
        out
    }

    /// Build the RFC 5322 message. Bcc is envelope-only and never
    /// written into the headers; CR/LF in any header field is an
    /// error, not silently stripped.
    pub fn build_raw(&self) -> MailResult<String> {
        check_no_injection("subject", &self.subject)?;
        if self.subject.chars().count() > 998 {
            return invalid("subject exceeds 998 characters");
        }
        if self.body.len() > crate::MAX_BODY_TEXT_BYTES {
            return invalid("message body exceeds the local size cap");
        }
        if self.body.contains('\0') {
            return invalid("message body contains NUL bytes");
        }
        let recipient_count = self.to.len() + self.cc.len() + self.bcc.len();
        if recipient_count > MAX_SMTP_RECIPIENTS {
            return invalid(format!(
                "too many recipients ({recipient_count}, max {MAX_SMTP_RECIPIENTS})"
            ));
        }
        if self.attachments.len() > crate::MAX_MIME_ATTACHMENTS {
            return invalid("too many attachments");
        }
        let attachment_bytes: u64 = self
            .attachments
            .iter()
            .map(|a| a.data.len() as u64)
            .fold(0u64, u64::saturating_add);
        if attachment_bytes > crate::MAX_TOTAL_STORED_ATTACHMENT_BYTES as u64 {
            return invalid("attachments exceed the total size cap");
        }
        if self.to.is_empty() && self.cc.is_empty() && self.bcc.is_empty() {
            return invalid("message has no recipients");
        }
        let mut out = String::new();
        out.push_str(&fold_header(&format!(
            "From: {}",
            format_address_header(&self.from)?
        )));
        out.push_str("\r\n");
        let join = |list: &[Address]| -> MailResult<String> {
            list.iter()
                .map(format_address_header)
                .collect::<MailResult<Vec<_>>>()
                .map(|v| v.join(", "))
        };
        if !self.to.is_empty() {
            out.push_str(&fold_header(&format!("To: {}", join(&self.to)?)));
            out.push_str("\r\n");
        }
        if !self.cc.is_empty() {
            out.push_str(&fold_header(&format!("Cc: {}", join(&self.cc)?)));
            out.push_str("\r\n");
        }
        out.push_str(&fold_header(&format!(
            "Subject: {}",
            encode_header_text(self.subject.trim())
        )));
        out.push_str("\r\n");
        out.push_str(&format!(
            "Date: {}\r\n",
            format_rfc2822_date(self.date_unix)
        ));
        if let Some(mid) = &self.message_id {
            let mid = valid_message_id(mid)
                .ok_or_else(|| MailError::InvalidInput(format!("bad Message-ID {mid:?}")))?;
            out.push_str(&format!("Message-ID: <{mid}>\r\n"));
        }
        if let Some(irt) = &self.in_reply_to {
            let irt = valid_message_id(irt)
                .ok_or_else(|| MailError::InvalidInput(format!("bad In-Reply-To {irt:?}")))?;
            out.push_str(&format!("In-Reply-To: <{irt}>\r\n"));
        }
        if !self.references.is_empty() {
            if self.references.len() > 64 {
                return invalid("too many References ids");
            }
            let mut refs = Vec::new();
            for r in &self.references {
                let id = valid_message_id(r)
                    .ok_or_else(|| MailError::InvalidInput(format!("bad References id {r:?}")))?;
                refs.push(format!("<{id}>"));
            }
            out.push_str(&fold_header(&format!("References: {}", refs.join(" "))));
            out.push_str("\r\n");
        }
        // Leap-6 extra headers: token name, no controls, and
        // never a reserved header the builder owns (a draft
        // must not spoof From/Date/Content-* or duplicate
        // threading headers).
        if self.extra_headers.len() > 8 {
            return invalid("too many extra headers");
        }
        const RESERVED: &[&str] = &[
            "from",
            "to",
            "cc",
            "bcc",
            "subject",
            "date",
            "message-id",
            "in-reply-to",
            "references",
            "mime-version",
            "autocrypt",
            "autocrypt-gossip",
            // Trace/auth headers a draft must not spoof: they
            // are added by relays/receivers, never the author.
            "received",
            "return-path",
            "authentication-results",
            "dkim-signature",
            "arc-seal",
            "arc-message-signature",
            "arc-authentication-results",
            "resent-from",
            "resent-to",
            "resent-cc",
            "resent-date",
            "resent-message-id",
            "resent-sender",
        ];
        for (name, value) in &self.extra_headers {
            let lower = name.to_ascii_lowercase();
            if name.is_empty()
                || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || RESERVED.contains(&lower.as_str())
                || lower.starts_with("content-")
            {
                return invalid(format!("extra header name {name:?} is not allowed"));
            }
            check_no_injection("extra header value", value)?;
            if value.chars().count() > 998 {
                return invalid("extra header value too long");
            }
            // Non-ASCII / encoded-word-lookalike values encode
            // like a subject: raw UTF-8 here is only legal
            // under SMTPUTF8, and a literal `=?...?=` would be
            // reinterpreted by the receiver.
            out.push_str(&fold_header(&format!(
                "{name}: {}",
                encode_header_text(value.trim())
            )));
            out.push_str("\r\n");
        }
        // Leap-16 Autocrypt: our own key header, folded
        // inside keydata (unfolding + whitespace-tolerant
        // base64 parsing restores it; see parse_autocrypt_header).
        if let Some(value) = &self.autocrypt_header {
            check_no_injection("autocrypt header", value)?;
            if value.len() > 16_384 || !value.starts_with("addr=") {
                return invalid("autocrypt header value is not usable");
            }
            out.push_str("Autocrypt: ");
            let mut col = 11usize;
            for word in value.split(' ') {
                // Long keydata token: hard-fold at 72 cols.
                let mut rest = word;
                loop {
                    let room = 78usize.saturating_sub(col);
                    if rest.len() <= room {
                        out.push_str(rest);
                        col += rest.len();
                        break;
                    }
                    // Never slice mid-char: the addr part may
                    // carry UTF-8 (SMTPUTF8) at a fold point.
                    let mut take = room.max(1).min(rest.len());
                    while take > 0 && !rest.is_char_boundary(take) {
                        take -= 1;
                    }
                    if take == 0 {
                        take = rest.chars().next().map_or(0, |c| c.len_utf8());
                    }
                    out.push_str(&rest[..take]);
                    out.push_str("\r\n ");
                    col = 1;
                    rest = &rest[take..];
                }
                out.push(' ');
                col += 1;
                if col > 72 {
                    out.push_str("\r\n ");
                    col = 1;
                }
            }
            out.push_str("\r\n");
        }
        out.push_str("MIME-Version: 1.0\r\n");
        let body = self.body.replace("\r\n", "\n").replace('\r', "\n");
        if self.pgp_mime_content_type.is_some() && self.imip_content_type.is_some() {
            return invalid("message carries both PGP/MIME and iMIP prebuilt bodies");
        }
        if let Some(content_type) = &self.imip_content_type {
            // Leap-17 iMIP scheduling reply: prebuilt
            // multipart/alternative with a text/calendar
            // part. Anything else is refused so a draft
            // cannot smuggle an arbitrary content type.
            if !self.attachments.is_empty() {
                return invalid("iMIP message carries attachments outside the scheduling part");
            }
            let lower = content_type.to_ascii_lowercase();
            if !lower.starts_with("multipart/alternative")
                || !lower.contains("boundary=")
                || content_type.chars().any(|c| c.is_control())
                || content_type.len() > 512
                || !body.contains("text/calendar")
                || !body.contains("BEGIN:VCALENDAR")
            {
                return invalid("iMIP content type/body is not a scheduling multipart");
            }
            out.push_str(&fold_header(&format!("Content-Type: {content_type}")));
            out.push_str("\r\n\r\n");
            out.push_str(&body.replace('\n', "\r\n"));
        } else if let Some(content_type) = &self.pgp_mime_content_type {
            // Leap-16 PGP/MIME: body is the prebuilt RFC 3156
            // multipart. Attachments outside it would leak
            // around the envelope, so they are refused.
            if !self.attachments.is_empty() {
                return invalid("PGP/MIME message carries attachments outside the protected part");
            }
            let lower = content_type.to_ascii_lowercase();
            if !(lower.starts_with("multipart/signed") || lower.starts_with("multipart/encrypted"))
                || content_type.chars().any(|c| c.is_control())
                || content_type.len() > 512
            {
                return invalid("PGP/MIME content type is not a signed/encrypted multipart");
            }
            out.push_str(&fold_header(&format!("Content-Type: {content_type}")));
            out.push_str("\r\n\r\n");
            out.push_str(&body.replace('\n', "\r\n"));
        } else if self.attachments.is_empty() {
            out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
            if text_body_needs_quoted_printable(&body) {
                // Over-long lines / trailing WSP / controls:
                // quoted-printable keeps every line legal and
                // the bytes exact (and pure ASCII, so no
                // 8BITMIME dependence).
                out.push_str("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
                out.push_str(&encode_quoted_printable(&body));
            } else {
                out.push_str("Content-Transfer-Encoding: 8bit\r\n");
                out.push_str("\r\n");
                out.push_str(&body.replace('\n', "\r\n"));
            }
        } else {
            // Deterministic boundary that cannot occur in the
            // base64 payloads. It is predictable, so a body
            // quoting it (forwarding our own mail) lengthens
            // it until the body/filenames cannot spoof a
            // delimiter, instead of refusing to send.
            let mut boundary = format!("crabby-mail-{}-{}", self.date_unix, self.attachments.len());
            while body.contains(&boundary)
                || self
                    .attachments
                    .iter()
                    .any(|a| a.filename.contains(&boundary))
            {
                boundary.push_str("-x");
            }
            out.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n"
            ));
            out.push_str("\r\n");
            out.push_str(&format!("--{boundary}\r\n"));
            out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
            if text_body_needs_quoted_printable(&body) {
                out.push_str("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
                out.push_str(&encode_quoted_printable(&body));
            } else {
                out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
                out.push_str(&body.replace('\n', "\r\n"));
            }
            if !out.ends_with("\r\n") {
                out.push_str("\r\n");
            }
            for att in &self.attachments {
                if att.data.is_empty() && att.size_bytes > 0 {
                    return invalid(format!(
                        "attachment {:?} has no stored bytes and cannot be sent",
                        att.filename
                    ));
                }
                check_no_injection("attachment filename", &att.filename)?;
                if !valid_content_type(&att.content_type) {
                    return invalid(format!(
                        "invalid attachment content type {:?}",
                        att.content_type
                    ));
                }
                let filename = crate::sanitize_attachment_filename(&att.filename);
                out.push_str(&format!("--{boundary}\r\n"));
                out.push_str(&fold_header(&format!(
                    "Content-Type: {}; {}",
                    att.content_type,
                    mime_filename_param("name", &filename)
                )));
                out.push_str("\r\n");
                out.push_str("Content-Transfer-Encoding: base64\r\n");
                out.push_str(&fold_header(&format!(
                    "Content-Disposition: attachment; {}",
                    mime_filename_param("filename", &filename)
                )));
                out.push_str("\r\n\r\n");
                let encoded = base64_encode(&att.data);
                for chunk in encoded.as_bytes().chunks(76) {
                    out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
                    out.push_str("\r\n");
                }
            }
            out.push_str(&format!("--{boundary}--\r\n"));
        }
        if !out.ends_with("\r\n") {
            out.push_str("\r\n");
        }
        if out.len() > MAX_RAW_MESSAGE_BYTES {
            return invalid("built message exceeds the 64 MiB raw cap");
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- SMTP

/// How the message body crossed the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpBodyTransport {
    /// Classic `DATA` with dot-stuffing (RFC 5321).
    Data,
    /// `BDAT` chunks (RFC 3030 CHUNKING); `chunks` counts the
    /// BDAT commands sent, the last carrying `LAST`.
    Bdat { chunks: u32 },
}

/// Bytes per `BDAT` chunk. 64 KiB keeps each stop-and-wait
/// round trip's payload large enough to matter on a slow link
/// while bounding how much is re-sent if a chunk is refused.
pub const BDAT_CHUNK_BYTES: usize = 64 * 1024;

/// `send` switches from `DATA` to `BDAT` at this size when the
/// server advertises CHUNKING: below it the DATA terminator
/// scan/dot-stuffing cost is noise, above it exact byte counts
/// win (and a mid-message size refusal arrives per chunk
/// instead of after the whole upload).
pub const BDAT_AUTO_THRESHOLD_BYTES: usize = 256 * 1024;

// ---------------------------------------------------------------- DSN / SMTPUTF8

/// RFC 3461 `NOTIFY=` conditions for one recipient. `never`
/// is exclusive: combining it with any other condition is a
/// client error, refused before anything is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DsnNotify {
    pub success: bool,
    pub failure: bool,
    pub delay: bool,
    pub never: bool,
}

impl DsnNotify {
    pub fn never() -> DsnNotify {
        DsnNotify {
            never: true,
            ..Default::default()
        }
    }
    /// The common request: tell me if it lands or bounces.
    pub fn success_and_failure() -> DsnNotify {
        DsnNotify {
            success: true,
            failure: true,
            ..Default::default()
        }
    }
    pub fn is_empty(&self) -> bool {
        !self.success && !self.failure && !self.delay && !self.never
    }
    fn validate(&self) -> MailResult<()> {
        if self.is_empty() {
            return invalid("DSN NOTIFY requested with no conditions");
        }
        if self.never && (self.success || self.failure || self.delay) {
            return invalid("DSN NOTIFY=NEVER cannot combine with SUCCESS/FAILURE/DELAY");
        }
        Ok(())
    }
    /// Wire form: `NEVER`, or the comma-joined conditions in
    /// RFC order.
    pub fn as_param(&self) -> String {
        if self.never {
            return "NEVER".into();
        }
        let mut parts = Vec::new();
        if self.success {
            parts.push("SUCCESS");
        }
        if self.failure {
            parts.push("FAILURE");
        }
        if self.delay {
            parts.push("DELAY");
        }
        parts.join(",")
    }
}

/// RFC 3461 `RET=`: how much of the original message a DSN
/// should return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsnRet {
    /// `RET=FULL` — the entire original message.
    Full,
    /// `RET=HDRS` — headers only.
    Headers,
}

impl DsnRet {
    pub fn as_param(&self) -> &'static str {
        match self {
            DsnRet::Full => "FULL",
            DsnRet::Headers => "HDRS",
        }
    }
}

/// RFC 4865 `FUTURERELEASE`: hold the message at the
/// submission server before delivery. Exactly one form per
/// send (the enum makes `HOLDFOR` + `HOLDUNTIL` together
/// unrepresentable, as the RFC requires).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FutureRelease {
    /// `HOLDFOR=<seconds>` from submission.
    HoldFor(u64),
    /// `HOLDUNTIL=<date-time>`: RFC 3339 UTC form only
    /// (`YYYY-MM-DDTHH:MM:SSZ`), validated as a real
    /// calendar date/time before anything is sent.
    HoldUntil(String),
}

impl FutureRelease {
    /// Wire form of the `MAIL FROM` parameter.
    pub fn as_param(&self) -> String {
        match self {
            FutureRelease::HoldFor(seconds) => format!("HOLDFOR={seconds}"),
            FutureRelease::HoldUntil(when) => format!("HOLDUNTIL={when}"),
        }
    }
    fn validate(&self) -> MailResult<()> {
        match self {
            FutureRelease::HoldFor(seconds) => {
                if *seconds == 0 || *seconds > MAX_HOLD_SECONDS {
                    return invalid(format!(
                        "FUTURERELEASE HOLDFOR must be 1..={MAX_HOLD_SECONDS} seconds"
                    ));
                }
            }
            FutureRelease::HoldUntil(when) => {
                if !is_valid_hold_until(when) {
                    return invalid(format!(
                        "FUTURERELEASE HOLDUNTIL {when:?} is not a valid UTC date-time (YYYY-MM-DDTHH:MM:SSZ)"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Local cap on a requested hold: ten years. The server's
/// advertised `FUTURERELEASE <max>` (when parseable) is the
/// tighter, governing limit at send time.
pub const MAX_HOLD_SECONDS: u64 = 10 * 365 * 24 * 3600;

/// Strict RFC 3339 UTC date-time check for `HOLDUNTIL`:
/// fixed width, real calendar date (leap years honoured),
/// no offsets, no fractional seconds, no injection surface.
pub fn is_valid_hold_until(when: &str) -> bool {
    let b = when.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    let num = |from: usize, len: usize| -> Option<u32> {
        let part = &when[from..from + len];
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        num(0, 4),
        num(5, 2),
        num(8, 2),
        num(11, 2),
        num(14, 2),
        num(17, 2),
    ) else {
        return false;
    };
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    day >= 1 && day <= days
}

/// RFC 2852 `DELIVERBY` mode: what happens when the
/// deadline passes undelivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliverByMode {
    /// `R`: return the message to the sender.
    Return,
    /// `N`: notify the sender, keep trying.
    Notify,
}

/// RFC 2852 `BY=` `MAIL FROM` parameter: deliver within
/// `seconds` of submission (negative means the deadline is
/// already that far in the past, per the RFC's relative
/// form), then `mode`; `trace` adds `;T` (trace each relay
/// that handles it past the deadline).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliverBy {
    pub seconds: i64,
    pub mode: DeliverByMode,
    pub trace: bool,
}

/// Local cap on `|BY=|` seconds: one year either way.
pub const MAX_DELIVER_BY_SECONDS: i64 = 365 * 24 * 3600;

impl DeliverBy {
    /// Wire form of the `MAIL FROM` parameter value.
    pub fn as_param(&self) -> String {
        let mode = match self.mode {
            DeliverByMode::Return => "R",
            DeliverByMode::Notify => "N",
        };
        if self.trace {
            format!("{};{mode};T", self.seconds)
        } else {
            format!("{};{mode}", self.seconds)
        }
    }
    fn validate(&self) -> MailResult<()> {
        if self.seconds.abs() > MAX_DELIVER_BY_SECONDS {
            return invalid(format!(
                "DELIVERBY BY seconds must be within +/-{MAX_DELIVER_BY_SECONDS}"
            ));
        }
        Ok(())
    }
}

/// Per-send submission options: DSN (RFC 3461),
/// REQUIRETLS (RFC 8689), FUTURERELEASE (RFC 4865),
/// DELIVERBY (RFC 2852) and MT-PRIORITY (RFC 6710). The
/// default requests nothing, which keeps plain `send`
/// byte-identical to before. Any field set requires the
/// server to advertise the matching extension; otherwise
/// the send is refused with [`MailError::Unsupported`]
/// before `MAIL FROM` — options the caller asked for are
/// never silently dropped or downgraded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmtpSendOptions {
    /// `NOTIFY=` applied to every `RCPT TO`.
    pub dsn_notify: Option<DsnNotify>,
    /// `RET=` on `MAIL FROM`.
    pub dsn_ret: Option<DsnRet>,
    /// `ENVID=` envelope identifier on `MAIL FROM`
    /// (xtext-encoded on the wire; the encoded form is
    /// capped at the RFC's 100 characters).
    pub dsn_envid: Option<String>,
    /// Also send `ORCPT=` (the original recipient, xtext)
    /// on every `RCPT TO`: `rfc822;` for ASCII recipients,
    /// `utf-8;` (RFC 6533) for UTF-8 ones.
    pub dsn_orcpt: bool,
    /// RFC 8689 `REQUIRETLS` on `MAIL FROM`: every relay
    /// must use TLS or the message must not be delivered.
    /// Refused locally on a plaintext connection and when
    /// the server does not advertise `REQUIRETLS`.
    pub require_tls: bool,
    /// RFC 4865 hold (`HOLDFOR=`/`HOLDUNTIL=`) on
    /// `MAIL FROM`; refused when `FUTURERELEASE` is not
    /// advertised or the hold exceeds the advertised max.
    pub future_release: Option<FutureRelease>,
    /// RFC 2852 `BY=` on `MAIL FROM`; refused when
    /// `DELIVERBY` is not advertised, or (return mode)
    /// below the server's advertised minimum.
    pub deliver_by: Option<DeliverBy>,
    /// RFC 6710 `MT-PRIORITY=` on `MAIL FROM`, -9 (lowest)
    /// to 9 (highest), 0 normal. Envelope only; the
    /// matching message header is the caller's raw text.
    pub mt_priority: Option<i8>,
}

impl SmtpSendOptions {
    pub fn is_default(&self) -> bool {
        *self == SmtpSendOptions::default()
    }
    /// Human-readable list of requested options, for compose
    /// notes, queue status and refusal messages.
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(notify) = &self.dsn_notify {
            parts.push(format!(
                "DSN notify {}",
                notify.as_param().to_ascii_lowercase()
            ));
        }
        if let Some(ret) = &self.dsn_ret {
            parts.push(format!(
                "DSN return {}",
                ret.as_param().to_ascii_lowercase()
            ));
        }
        if self.dsn_envid.is_some() {
            parts.push("DSN envelope id".into());
        }
        if self.dsn_orcpt {
            parts.push("DSN original-recipient".into());
        }
        if self.require_tls {
            parts.push("require TLS".into());
        }
        if let Some(hold) = &self.future_release {
            parts.push(match hold {
                FutureRelease::HoldFor(secs) => format!("hold {secs}s"),
                FutureRelease::HoldUntil(when) => format!("hold until {when}"),
            });
        }
        if let Some(by) = &self.deliver_by {
            parts.push(format!(
                "deliver within {}s ({})",
                by.seconds,
                match by.mode {
                    DeliverByMode::Return => "return",
                    DeliverByMode::Notify => "notify",
                }
            ));
        }
        if let Some(priority) = self.mt_priority {
            parts.push(format!("priority {priority}"));
        }
        if parts.is_empty() {
            "none".into()
        } else {
            parts.join(", ")
        }
    }
    /// Strict bounded persistence form (`v1;key=value;...`),
    /// stored on drafts and queued messages. The default
    /// serializes to `v1` alone; callers store `None` for it.
    pub fn serialize(&self) -> String {
        let mut out = String::from("v1");
        if let Some(notify) = &self.dsn_notify {
            out.push_str(";notify=");
            out.push_str(&notify.as_param().to_ascii_lowercase());
        }
        if let Some(ret) = &self.dsn_ret {
            out.push_str(";ret=");
            out.push_str(&ret.as_param().to_ascii_lowercase());
        }
        if let Some(envid) = &self.dsn_envid {
            // xtext, with the token separator also encoded.
            out.push_str(";envid=");
            out.push_str(&xtext_encode(envid).replace(';', "+3B"));
        }
        if self.dsn_orcpt {
            out.push_str(";orcpt=1");
        }
        if self.require_tls {
            out.push_str(";requiretls=1");
        }
        if let Some(hold) = &self.future_release {
            match hold {
                FutureRelease::HoldFor(secs) => out.push_str(&format!(";holdfor={secs}")),
                FutureRelease::HoldUntil(when) => out.push_str(&format!(";holduntil={when}")),
            }
        }
        if let Some(by) = &self.deliver_by {
            out.push_str(&format!(
                ";by={},{}{}",
                by.seconds,
                match by.mode {
                    DeliverByMode::Return => "r",
                    DeliverByMode::Notify => "n",
                },
                if by.trace { ",t" } else { "" }
            ));
        }
        if let Some(priority) = self.mt_priority {
            out.push_str(&format!(";priority={priority}"));
        }
        out
    }
    /// Parse the persistence form. Unknown/duplicate tokens,
    /// out-of-range values and trailing garbage are refused
    /// by name; nothing is clamped or dropped silently.
    pub fn parse(text: &str) -> MailResult<SmtpSendOptions> {
        if text.len() > 512 {
            return invalid("stored send options are too long");
        }
        let mut tokens = text.split(';');
        if tokens.next() != Some("v1") {
            return invalid("stored send options have an unknown version");
        }
        let mut options = SmtpSendOptions::default();
        let mut seen: Vec<&str> = Vec::new();
        for token in tokens {
            let Some((key, value)) = token.split_once('=') else {
                return invalid(format!("stored send option {token:?} is malformed"));
            };
            if seen.contains(&key) {
                return invalid(format!("stored send option {key:?} is duplicated"));
            }
            seen.push(key);
            match key {
                "notify" => {
                    let mut notify = DsnNotify::default();
                    for part in value.split(',') {
                        match part {
                            "success" => notify.success = true,
                            "failure" => notify.failure = true,
                            "delay" => notify.delay = true,
                            "never" => notify.never = true,
                            _ => {
                                return invalid(format!(
                                    "stored DSN notify value {part:?} is unknown"
                                ))
                            }
                        }
                    }
                    options.dsn_notify = Some(notify);
                }
                "ret" => {
                    options.dsn_ret = Some(match value {
                        "full" => DsnRet::Full,
                        "hdrs" => DsnRet::Headers,
                        _ => return invalid(format!("stored DSN ret value {value:?} is unknown")),
                    });
                }
                "envid" => options.dsn_envid = Some(xtext_decode(value)?),
                "orcpt" if value == "1" => options.dsn_orcpt = true,
                "requiretls" if value == "1" => options.require_tls = true,
                "holdfor" => {
                    let secs: u64 = value.parse().map_err(|_| {
                        MailError::InvalidInput("stored holdfor is not a number".into())
                    })?;
                    options.future_release = Some(FutureRelease::HoldFor(secs));
                }
                "holduntil" => {
                    options.future_release = Some(FutureRelease::HoldUntil(value.to_string()));
                }
                "by" => {
                    let mut parts = value.split(',');
                    let seconds: i64 =
                        parts.next().and_then(|v| v.parse().ok()).ok_or_else(|| {
                            MailError::InvalidInput("stored deliver-by is malformed".into())
                        })?;
                    let mode = match parts.next() {
                        Some("r") => DeliverByMode::Return,
                        Some("n") => DeliverByMode::Notify,
                        _ => return invalid("stored deliver-by mode is unknown"),
                    };
                    let trace = match parts.next() {
                        None => false,
                        Some("t") => true,
                        _ => return invalid("stored deliver-by trace flag is unknown"),
                    };
                    if parts.next().is_some() {
                        return invalid("stored deliver-by has extra fields");
                    }
                    options.deliver_by = Some(DeliverBy {
                        seconds,
                        mode,
                        trace,
                    });
                }
                "priority" => {
                    options.mt_priority = Some(value.parse().map_err(|_| {
                        MailError::InvalidInput("stored priority is not a number".into())
                    })?);
                }
                _ => return invalid(format!("stored send option {key:?} is unknown")),
            }
        }
        if options.future_release.is_some()
            && seen.contains(&"holdfor")
            && seen.contains(&"holduntil")
        {
            return invalid("stored send options carry both hold forms");
        }
        options.validate()?;
        Ok(options)
    }
    pub fn wants_dsn(&self) -> bool {
        self.dsn_notify.is_some()
            || self.dsn_ret.is_some()
            || self.dsn_envid.is_some()
            || self.dsn_orcpt
    }
    pub fn validate(&self) -> MailResult<()> {
        if let Some(notify) = &self.dsn_notify {
            notify.validate()?;
        }
        if let Some(envid) = &self.dsn_envid {
            check_no_injection("DSN ENVID", envid)?;
            if envid.is_empty() {
                return invalid("DSN ENVID must not be empty");
            }
            if xtext_encode(envid).len() > 100 {
                return invalid("DSN ENVID exceeds 100 characters once xtext-encoded");
            }
        }
        if let Some(hold) = &self.future_release {
            hold.validate()?;
        }
        if let Some(by) = &self.deliver_by {
            by.validate()?;
        }
        if let Some(priority) = self.mt_priority {
            if !(-9..=9).contains(&priority) {
                return invalid("MT-PRIORITY must be between -9 and 9");
            }
        }
        Ok(())
    }
}

/// RFC 3461 xtext encoding: printable ASCII except `+` and
/// `=` passes through; every other byte becomes `+XX`
/// (uppercase hex). Used for `ENVID=` and the address part
/// of `ORCPT=`.
pub fn xtext_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if (0x21..=0x7e).contains(&b) && b != b'+' && b != b'=' {
            out.push(b as char);
        } else {
            out.push_str(&format!("+{b:02X}"));
        }
    }
    out
}

/// Strict inverse of [`xtext_encode`]: `+XX` hex escapes,
/// printable ASCII otherwise; anything else is refused.
pub fn xtext_decode(value: &str) -> MailResult<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                let hex = value
                    .get(i + 1..i + 3)
                    .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or_else(|| MailError::InvalidInput("bad xtext escape".into()))?;
                out.push(u8::from_str_radix(hex, 16).expect("hex checked"));
                i += 3;
            }
            b if (0x21..=0x7e).contains(&b) && b != b'=' => {
                out.push(b);
                i += 1;
            }
            _ => return invalid("bad xtext character"),
        }
    }
    String::from_utf8(out).map_err(|_| MailError::InvalidInput("xtext is not valid UTF-8".into()))
}

/// Envelope-address validation for SMTP submission,
/// UTF-8 aware (RFC 6531): the local-part may carry UTF-8
/// atext and the domain may be U-labels. Deliberately
/// stricter than the UI's `is_valid_email` on ASCII shape
/// (dot rules, label rules, length caps) because this value
/// goes on the wire inside `MAIL FROM:`/`RCPT TO:`.
/// Quoted-string local parts and domain literals are
/// accepted via the shared `mailbox` parser (RFC 5321
/// `Mailbox`); the UTF-8 dot-atom path below is unchanged.
pub fn is_valid_smtp_address(address: &str) -> bool {
    if crate::mailbox::is_valid_mailbox(address) {
        return true;
    }
    if address.is_empty()
        || address.len() > 254
        || address.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let mut parts = address.split('@');
    let (local, domain) = match (parts.next(), parts.next(), parts.next()) {
        (Some(l), Some(d), None) => (l, d),
        _ => return false,
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .chars()
            .all(|c| c.is_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c))
    {
        return false;
    }
    domain.len() >= 4
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
}

/// Whether this submission needs SMTPUTF8 (RFC 6531): a
/// UTF-8 envelope address, or UTF-8 anywhere in the header
/// block of the raw message. A UTF-8 *body* alone does not
/// need it — that is 8BITMIME's job.
pub fn needs_smtputf8(envelope_from: &str, recipients: &[String], raw_message: &str) -> bool {
    if !envelope_from.is_ascii() || recipients.iter().any(|r| !r.is_ascii()) {
        return true;
    }
    let normalized = raw_message.replace("\r\n", "\n").replace('\r', "\n");
    let header_block = normalized.split("\n\n").next().unwrap_or("");
    !header_block.is_ascii()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpReceipt {
    pub accepted: Vec<String>,
    pub rejected: Vec<(String, String)>,
    /// Server's final 250 text (usually carries a queue id).
    pub server_reply: String,
    /// RFC 3463 enhanced status code from the final reply
    /// (e.g. `2.0.0`), when the server sent one.
    pub enhanced_code: Option<String>,
    /// Body transport actually used, and whether the envelope
    /// commands were pipelined (RFC 2920) — reported, not
    /// assumed, so the UI/queue never claims a fast path the
    /// server did not offer.
    pub body_transport: SmtpBodyTransport,
    pub pipelined_envelope: bool,
    /// DSN parameters (RFC 3461) were requested and sent.
    pub dsn_requested: bool,
    /// The `SMTPUTF8` MAIL parameter (RFC 6531) was sent
    /// because the envelope or headers carry UTF-8.
    pub smtputf8_used: bool,
    /// The RFC 8689 `REQUIRETLS` MAIL parameter was sent.
    pub requiretls_requested: bool,
    /// RFC 4865 hold parameter actually sent
    /// (`HOLDFOR=...` / `HOLDUNTIL=...`), when requested.
    pub future_release_param: Option<String>,
    /// RFC 2852 `BY=` value actually sent, when requested.
    pub deliver_by_param: Option<String>,
    /// RFC 6710 `MT-PRIORITY=` value actually sent.
    pub mt_priority: Option<i8>,
}

/// Parse an RFC 3463 enhanced status code (`2.0.0`, `5.7.26`)
/// from the start of an SMTP reply line's text. Returns `None`
/// for plain text replies; the class digit must match the
/// reply code's class so a queue id like `2.0.0abc` or a
/// version string is not mistaken for one.
pub fn parse_enhanced_code(reply_code: u16, text: &str) -> Option<String> {
    // SP is the only separator and each part is exact digits
    // with no sign and no leading zero: `+2.0.0`, `02.0.0`
    // and a NBSP-glued queue id are not enhanced codes.
    let first = text.split(' ').next()?;
    let mut parts = first.split('.');
    let mut nums = [0u16; 3];
    for slot in &mut nums {
        let part = parts.next()?;
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    let [class, subject, detail] = nums;
    if parts.next().is_some()
        || !(2..=5).contains(&class)
        || class != reply_code / 100
        || subject > 999
        || detail > 999
    {
        return None;
    }
    Some(format!("{class}.{subject}.{detail}"))
}

struct SmtpReply {
    code: u16,
    lines: Vec<String>,
}

pub struct SmtpClient<T: Transport> {
    conn: Conn<T>,
    state: ConnectionState,
    extensions: Vec<String>,
    ehlo_domain: String,
    last_auth_mechanism: Option<crate::sasl::SaslMechanism>,
    peer_host: Option<String>,
    peer_port: Option<u16>,
}

impl SmtpClient<RealTransport> {
    pub fn connect(config: &ServerConfig, ehlo_domain: &str) -> MailResult<Self> {
        let transport = connect_transport(config)?;
        let mut client = SmtpClient::new(transport, ehlo_domain)?;
        client.set_peer(&config.host, config.port);
        if config.tls == TlsMode::StartTls {
            client.start_tls(&config.host)?;
        }
        Ok(client)
    }
}

impl<T: Transport> SmtpClient<T> {
    pub fn new(transport: T, ehlo_domain: &str) -> MailResult<Self> {
        check_no_injection("EHLO domain", ehlo_domain)?;
        let ehlo_ok = !ehlo_domain.is_empty()
            && ehlo_domain.len() <= 253
            && !ehlo_domain.contains(char::is_whitespace)
            && ehlo_domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'));
        if !ehlo_ok {
            return invalid(format!("bad EHLO domain {ehlo_domain:?}"));
        }
        let mut client = SmtpClient {
            conn: Conn::new(transport),
            state: ConnectionState::Connecting,
            extensions: Vec::new(),
            ehlo_domain: ehlo_domain.to_string(),
            last_auth_mechanism: None,
            peer_host: None,
            peer_port: None,
        };
        let greeting = client.read_reply()?;
        if greeting.code != 220 {
            client.state = ConnectionState::Failed("server refused connection".into());
            return Err(MailError::Server(scrub(&greeting.lines.join(" "), None)));
        }
        client.ehlo()?;
        client.state = ConnectionState::Disconnected;
        Ok(client)
    }

    pub fn state(&self) -> &ConnectionState {
        &self.state
    }
    pub fn extensions(&self) -> &[String] {
        &self.extensions
    }
    pub fn is_encrypted(&self) -> bool {
        self.conn.t.is_encrypted()
    }
    fn has_ext(&self, name: &str) -> bool {
        self.extensions
            .iter()
            .any(|e| e.split_whitespace().next() == Some(name))
    }
    /// RFC 2920 PIPELINING advertised in the last EHLO reply.
    pub fn supports_pipelining(&self) -> bool {
        self.has_ext("PIPELINING")
    }
    /// RFC 3030 CHUNKING (`BDAT`) advertised in the last EHLO.
    pub fn supports_chunking(&self) -> bool {
        self.has_ext("CHUNKING")
    }
    /// RFC 6152 8BITMIME advertised in the last EHLO reply.
    pub fn supports_8bitmime(&self) -> bool {
        self.has_ext("8BITMIME")
    }
    /// RFC 3461 DSN advertised in the last EHLO reply.
    pub fn supports_dsn(&self) -> bool {
        self.has_ext("DSN")
    }
    /// RFC 6531 SMTPUTF8 advertised in the last EHLO reply.
    pub fn supports_smtputf8(&self) -> bool {
        self.has_ext("SMTPUTF8")
    }
    /// RFC 8689 REQUIRETLS advertised in the last EHLO.
    pub fn supports_requiretls(&self) -> bool {
        self.has_ext("REQUIRETLS")
    }
    /// RFC 4865 FUTURERELEASE advertised in the last EHLO.
    pub fn supports_future_release(&self) -> bool {
        self.has_ext("FUTURERELEASE")
    }
    /// Advertised `FUTURERELEASE <max-seconds>` hold limit.
    /// `None` when not advertised or the parameter is not a
    /// plain bounded integer (hostile/garbled EHLO values
    /// are never guessed at; the extension gate still
    /// applies, the numeric cap just cannot be enforced
    /// locally and the server decides).
    pub fn future_release_max_seconds(&self) -> Option<u64> {
        self.ext_param_u64("FUTURERELEASE")
    }
    /// RFC 2852 DELIVERBY advertised in the last EHLO.
    pub fn supports_deliverby(&self) -> bool {
        self.has_ext("DELIVERBY")
    }
    /// Advertised `DELIVERBY [<min-seconds>]`: the smallest
    /// return-mode `BY=` the server accepts. `None` when
    /// not advertised, advertised without the optional
    /// parameter, or the parameter is not a plain bounded
    /// integer.
    pub fn deliverby_min_seconds(&self) -> Option<u64> {
        self.ext_param_u64("DELIVERBY")
    }
    /// RFC 6710 MT-PRIORITY advertised in the last EHLO.
    pub fn supports_mt_priority(&self) -> bool {
        self.has_ext("MT-PRIORITY")
    }
    /// First parameter of an EHLO extension as a bounded
    /// unsigned integer (at most 10 digits, so no overflow
    /// games from a hostile server).
    fn ext_param_u64(&self, name: &str) -> Option<u64> {
        self.extensions.iter().find_map(|e| {
            let mut parts = e.split_whitespace();
            if parts.next() == Some(name) {
                parts.next().and_then(|n| {
                    if !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit()) {
                        n.parse::<u64>().ok()
                    } else {
                        None
                    }
                })
            } else {
                None
            }
        })
    }
    /// RFC 1870 SIZE limit in bytes. `None` when SIZE is not
    /// advertised or advertised as `SIZE 0` (no fixed limit).
    pub fn max_message_size(&self) -> Option<u64> {
        self.extensions
            .iter()
            .find_map(|e| {
                let mut parts = e.split_whitespace();
                if parts.next() == Some("SIZE") {
                    parts.next().and_then(|n| n.parse::<u64>().ok())
                } else {
                    None
                }
            })
            .filter(|n| *n > 0)
    }
    fn auth_mechanisms(&self) -> Vec<String> {
        self.extensions
            .iter()
            .find(|e| e.starts_with("AUTH "))
            .map(|e| e[5..].split_whitespace().map(str::to_string).collect())
            .unwrap_or_default()
    }

    fn read_reply(&mut self) -> MailResult<SmtpReply> {
        let mut lines: Vec<String> = Vec::new();
        let mut reply_code: Option<u16> = None;
        let mut total_bytes = 0usize;
        loop {
            let raw = self.conn.read_line()?;
            if raw.contains(&0) {
                return proto("SMTP reply contains NUL bytes");
            }
            total_bytes = total_bytes.saturating_add(raw.len());
            if total_bytes > 256 * 1024 {
                return proto("SMTP reply exceeds 256 KiB cap");
            }
            let line = String::from_utf8_lossy(&raw).into_owned();
            if line.len() < 3 || !line[..3].chars().all(|c| c.is_ascii_digit()) {
                return proto(format!("malformed SMTP reply: {}", scrub(&line, None)));
            }
            let code: u16 = line[..3].parse().unwrap();
            if !(100..=599).contains(&code) {
                return proto(format!("SMTP reply code {code} out of range"));
            }
            // A multiline reply keeps one code throughout; a
            // code change mid-reply is a desync, not a reply.
            match reply_code {
                None => reply_code = Some(code),
                Some(first) if first != code => {
                    return proto(format!(
                        "SMTP multiline reply changed code {first} -> {code}"
                    ));
                }
                _ => {}
            }
            let sep = line.as_bytes().get(3).copied();
            lines.push(line[4.min(line.len())..].to_string());
            if lines.len() > 64 {
                return proto("SMTP reply exceeds 64 lines");
            }
            match sep {
                Some(b'-') => continue,
                Some(b' ') | None => return Ok(SmtpReply { code, lines }),
                _ => return proto("malformed SMTP reply separator"),
            }
        }
    }

    fn expect(
        &mut self,
        codes: &[u16],
        what: &str,
        secret: Option<&Secret>,
    ) -> MailResult<SmtpReply> {
        let reply = self.read_reply()?;
        if codes.contains(&reply.code) {
            Ok(reply)
        } else if reply.code == 535 || reply.code == 530 {
            Err(MailError::AuthFailed(scrub(
                &format!("{} {}", reply.code, reply.lines.join(" ")),
                secret,
            )))
        } else {
            Err(MailError::Server(scrub(
                &format!("{what}: {} {}", reply.code, reply.lines.join(" ")),
                secret,
            )))
        }
    }

    fn ehlo(&mut self) -> MailResult<()> {
        self.conn
            .write_line(&format!("EHLO {}", self.ehlo_domain))?;
        let reply = self.read_reply()?;
        if reply.code != 250 {
            // Pre-ESMTP server: HELO, no extensions (so no AUTH,
            // no STARTTLS — credential sending will refuse).
            self.conn
                .write_line(&format!("HELO {}", self.ehlo_domain))?;
            self.expect(&[250], "HELO", None)?;
            self.extensions.clear();
            return Ok(());
        }
        // First line is the server greeting/domain; the rest are
        // extensions. Some servers put extensions on every line.
        // First line is usually the server domain, but some
        // servers put an extension there; keep a first line
        // that names a known extension instead of dropping it.
        const KNOWN: &[&str] = &[
            "STARTTLS",
            "AUTH",
            "PIPELINING",
            "CHUNKING",
            "8BITMIME",
            "DSN",
            "SMTPUTF8",
            "SIZE",
            "ENHANCEDSTATUSCODES",
            "BINARYMIME",
            "REQUIRETLS",
            "FUTURERELEASE",
            "DELIVERBY",
            "MT-PRIORITY",
        ];
        self.extensions = reply
            .lines
            .iter()
            .enumerate()
            .filter(|(i, l)| {
                *i > 0
                    || l.trim()
                        .to_ascii_uppercase()
                        .split_whitespace()
                        .next()
                        .is_some_and(|w| KNOWN.contains(&w))
            })
            .map(|(_, l)| l.trim().to_ascii_uppercase())
            .filter(|l| {
                !l.is_empty()
                    && l.len() <= 256
                    && l.chars().all(|c| c.is_ascii_graphic() || c == ' ')
            })
            .take(MAX_CAPABILITIES)
            .collect();
        Ok(())
    }

    pub fn start_tls(&mut self, host: &str) -> MailResult<()> {
        if self.is_encrypted() {
            return Ok(());
        }
        if !self.has_ext("STARTTLS") {
            return Err(MailError::InsecureTransport(
                "server does not offer STARTTLS and plaintext AUTH is refused",
            ));
        }
        self.state = ConnectionState::TlsHandshaking;
        self.conn.write_line("STARTTLS")?;
        self.expect(&[220], "STARTTLS", None)?;
        self.conn.upgrade_tls(host)?;
        self.extensions.clear();
        self.ehlo()?;
        self.state = ConnectionState::Disconnected;
        Ok(())
    }

    /// Endpoint identity (host/port) for OAUTHBEARER's
    /// optional host/port key-value pairs.
    pub fn set_peer(&mut self, host: &str, port: u16) {
        self.peer_host = Some(host.to_string());
        self.peer_port = Some(port);
    }

    /// The SASL mechanism that signed this connection in.
    pub fn last_auth_mechanism(&self) -> Option<crate::sasl::SaslMechanism> {
        self.last_auth_mechanism
    }

    /// AUTH mechanisms from the last EHLO reply.
    pub fn advertised_auth_mechanisms(&self) -> Vec<String> {
        self.auth_mechanisms()
    }

    /// Password AUTH with mechanism negotiation:
    /// SCRAM-SHA-256 preferred, then PLAIN, SCRAM-SHA-1,
    /// CRAM-MD5 (RFC 2195, for the servers that offer nothing
    /// else), then LOGIN. Encrypted only.
    pub fn authenticate(&mut self, username: &str, secret: &Secret) -> MailResult<()> {
        check_no_injection("username", username)?;
        if username.is_empty() || secret.is_empty() {
            return invalid("username and password are required");
        }
        if !self.is_encrypted() {
            return Err(MailError::InsecureTransport(
                "SMTP AUTH requires implicit TLS or STARTTLS",
            ));
        }
        let mechs = self.auth_mechanisms();
        self.state = ConnectionState::Authenticating;
        let chosen = crate::sasl::choose_password_mechanism(&mechs);
        let result = match chosen {
            Some(mechanism) if mechanism.is_scram() => {
                self.authenticate_scram_inner(mechanism, username, secret)
            }
            Some(crate::sasl::SaslMechanism::Plain) => {
                let token = crate::sasl::plain_initial_response(username, secret.expose());
                self.conn
                    .write_line(&format!("AUTH PLAIN {token}"))
                    .and_then(|()| self.expect(&[235], "AUTH PLAIN", Some(secret)))
                    .map(|_| crate::sasl::SaslMechanism::Plain)
            }
            Some(crate::sasl::SaslMechanism::CramMd5) => {
                self.authenticate_cram_md5_inner(username, secret)
            }
            Some(crate::sasl::SaslMechanism::Login) => (|| {
                self.conn.write_line("AUTH LOGIN")?;
                self.expect(&[334], "AUTH LOGIN", Some(secret))?;
                self.conn.write_line(&base64_encode(username.as_bytes()))?;
                self.expect(&[334], "AUTH LOGIN username", Some(secret))?;
                self.conn
                    .write_line(&base64_encode(secret.expose().as_bytes()))?;
                self.expect(&[235], "AUTH LOGIN password", Some(secret))?;
                Ok(crate::sasl::SaslMechanism::Login)
            })(),
            _ => Err(MailError::AuthFailed(format!(
                "server offers no supported AUTH mechanism (SCRAM-SHA-256/PLAIN/SCRAM-SHA-1/CRAM-MD5/LOGIN); advertised: {}",
                if mechs.is_empty() {
                    "none".to_string()
                } else {
                    mechs.join(" ")
                }
            ))),
        };
        self.finish_auth(result)
    }

    fn authenticate_scram_inner(
        &mut self,
        mechanism: crate::sasl::SaslMechanism,
        username: &str,
        secret: &Secret,
    ) -> MailResult<crate::sasl::SaslMechanism> {
        let mut client =
            crate::sasl::ScramClient::generate(mechanism, username).map_err(MailError::Protocol)?;
        let initial = base64_encode(client.client_first().as_bytes());
        self.conn
            .write_line(&format!("AUTH {} {initial}", mechanism.name()))?;
        let mut verified = false;
        loop {
            let reply = self.read_reply()?;
            let challenge_b64 = reply
                .lines
                .first()
                .and_then(|l| l.split_whitespace().last())
                .unwrap_or("")
                .to_string();
            match reply.code {
                334 => {
                    let decoded = crate::base64_decode(&challenge_b64).ok_or_else(|| {
                        MailError::Protocol("SCRAM challenge is not valid base64".into())
                    })?;
                    if decoded.len() > crate::sasl::SCRAM_MAX_MESSAGE_BYTES {
                        return proto("SCRAM challenge exceeds size cap");
                    }
                    let message = String::from_utf8_lossy(&decoded).into_owned();
                    if !client.awaiting_server_final() {
                        let client_final = client
                            .client_final(&message, secret.expose())
                            .map_err(MailError::AuthFailed)?;
                        self.conn
                            .write_line(&base64_encode(client_final.as_bytes()))?;
                    } else {
                        client
                            .verify_server_final(&message)
                            .map_err(|e| MailError::AuthFailed(scrub(&e, Some(secret))))?;
                        verified = true;
                        // Empty response collects the 235.
                        self.conn.write_line("")?;
                    }
                }
                235 => {
                    if !verified {
                        // Server-final may ride the 235 text.
                        let ok = crate::base64_decode(&challenge_b64)
                            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                            .map(|message| client.verify_server_final(&message).is_ok())
                            .unwrap_or(false);
                        if !ok {
                            return Err(MailError::AuthFailed(
                                "SCRAM server did not prove itself (no valid server \
                                 signature); refusing to report sign-in success"
                                    .into(),
                            ));
                        }
                    }
                    return Ok(mechanism);
                }
                _ => {
                    return Err(MailError::AuthFailed(scrub(
                        &format!("{} {}", reply.code, reply.lines.join(" ")),
                        Some(secret),
                    )));
                }
            }
        }
    }

    fn authenticate_cram_md5_inner(
        &mut self,
        username: &str,
        secret: &Secret,
    ) -> MailResult<crate::sasl::SaslMechanism> {
        self.conn.write_line("AUTH CRAM-MD5")?;
        let reply = self.expect(&[334], "AUTH CRAM-MD5", Some(secret))?;
        // 334 text is the base64 challenge (possibly after an
        // enhanced status code).
        let challenge_b64 = reply
            .lines
            .first()
            .and_then(|l| l.split_whitespace().last())
            .unwrap_or("");
        let challenge = crate::base64_decode(challenge_b64)
            .ok_or_else(|| MailError::Protocol("CRAM-MD5 challenge is not valid base64".into()))?;
        if challenge.len() > 1024 {
            return proto("CRAM-MD5 challenge exceeds 1 KiB cap");
        }
        let response = crate::sasl::cram_md5_response(username, secret.expose(), &challenge);
        self.conn.write_line(&base64_encode(response.as_bytes()))?;
        self.expect(&[235], "AUTH CRAM-MD5 response", Some(secret))?;
        Ok(crate::sasl::SaslMechanism::CramMd5)
    }

    /// OAuth2 token AUTH with mechanism negotiation:
    /// OAUTHBEARER (RFC 7628) when advertised, else XOAUTH2.
    pub fn authenticate_token(&mut self, username: &str, access_token: &Secret) -> MailResult<()> {
        let mechs = self.auth_mechanisms();
        match crate::sasl::choose_token_mechanism(&mechs) {
            Some(crate::sasl::SaslMechanism::OAuthBearer) => {
                self.authenticate_oauthbearer(username, access_token)
            }
            Some(_) => self.authenticate_xoauth2(username, access_token),
            None if !mechs.is_empty() => Err(MailError::AuthFailed(format!(
                "server advertises neither AUTH OAUTHBEARER nor AUTH XOAUTH2 (advertised: {})",
                mechs.join(" ")
            ))),
            None => self.authenticate_xoauth2(username, access_token),
        }
    }

    /// AUTH OAUTHBEARER (RFC 7628) with an OAuth2 access
    /// token. Encrypted only; a 334 error challenge is
    /// answered empty and only its JSON `status` is surfaced.
    pub fn authenticate_oauthbearer(
        &mut self,
        username: &str,
        access_token: &Secret,
    ) -> MailResult<()> {
        let initial = crate::sasl::oauthbearer_initial_response(
            username,
            access_token.expose(),
            self.peer_host.as_deref(),
            self.peer_port,
        );
        self.authenticate_token_mechanism(
            crate::sasl::SaslMechanism::OAuthBearer,
            username,
            access_token,
            initial,
        )
    }

    /// AUTH XOAUTH2 with an OAuth2 access token. Encrypted
    /// only; a 334 error challenge is answered empty per spec.
    pub fn authenticate_xoauth2(
        &mut self,
        username: &str,
        access_token: &Secret,
    ) -> MailResult<()> {
        let initial = crate::oauth::xoauth2_initial_response(username, access_token.expose());
        self.authenticate_token_mechanism(
            crate::sasl::SaslMechanism::XOAuth2,
            username,
            access_token,
            initial,
        )
    }

    fn authenticate_token_mechanism(
        &mut self,
        mechanism: crate::sasl::SaslMechanism,
        username: &str,
        access_token: &Secret,
        initial: String,
    ) -> MailResult<()> {
        check_no_injection("username", username)?;
        if username.is_empty() || access_token.is_empty() {
            return invalid("username and access token are required");
        }
        if !self.is_encrypted() {
            return Err(MailError::InsecureTransport(
                "SMTP token AUTH requires implicit TLS or STARTTLS",
            ));
        }
        let mechs = self.auth_mechanisms();
        if !mechs.is_empty()
            && !mechs
                .iter()
                .any(|m| crate::sasl::SaslMechanism::from_name(m) == Some(mechanism))
        {
            return Err(MailError::AuthFailed(format!(
                "server does not advertise AUTH {}",
                mechanism.name()
            )));
        }
        self.state = ConnectionState::Authenticating;
        let result = (|| -> MailResult<crate::sasl::SaslMechanism> {
            self.conn
                .write_line(&format!("AUTH {} {initial}", mechanism.name()))?;
            let reply = self.read_reply()?;
            if reply.code == 334 {
                // Error challenge (base64 JSON): answer empty
                // to collect the final refusal, surfacing only
                // the JSON status field.
                let status = reply
                    .lines
                    .first()
                    .and_then(|l| l.split_whitespace().last())
                    .and_then(crate::sasl::oauth_error_status);
                self.conn.write_line("")?;
                return match self.expect(&[235], "AUTH token", Some(access_token)) {
                    Ok(_) => Ok(mechanism),
                    Err(_) => Err(MailError::AuthFailed(match status {
                        Some(status) => format!(
                            "{} sign-in refused by server (status: {status})",
                            mechanism.name()
                        ),
                        None => format!("{} sign-in refused by server", mechanism.name()),
                    })),
                };
            }
            if reply.code == 235 {
                return Ok(mechanism);
            }
            Err(MailError::AuthFailed(scrub(
                &format!("{} {}", reply.code, reply.lines.join(" ")),
                Some(access_token),
            )))
        })();
        self.finish_auth(result)
    }

    fn finish_auth(&mut self, result: MailResult<crate::sasl::SaslMechanism>) -> MailResult<()> {
        match result {
            Ok(mechanism) => {
                self.state = ConnectionState::Connected;
                self.last_auth_mechanism = Some(mechanism);
                Ok(())
            }
            Err(e) => {
                self.state = ConnectionState::Failed("sign-in refused".into());
                Err(e)
            }
        }
    }

    /// Submit one message: MAIL FROM, RCPT TO per recipient
    /// (partial rejection is reported, not hidden), then the
    /// body. The envelope is pipelined when the server
    /// advertises PIPELINING (RFC 2920); the body goes by
    /// `BDAT` (RFC 3030) when CHUNKING is advertised and the
    /// message is at least [`BDAT_AUTO_THRESHOLD_BYTES`],
    /// otherwise by dot-stuffed `DATA`. Over the advertised
    /// SIZE limit (RFC 1870) the message is refused before
    /// `MAIL FROM` is sent.
    pub fn send(
        &mut self,
        envelope_from: &str,
        recipients: &[String],
        raw_message: &str,
    ) -> MailResult<SmtpReceipt> {
        self.send_inner(
            envelope_from,
            recipients,
            raw_message,
            None,
            &SmtpSendOptions::default(),
        )
    }

    /// Like [`SmtpClient::send`] with DSN options
    /// ([`SmtpSendOptions`], RFC 3461). SMTPUTF8 (RFC 6531)
    /// is not an option flag: it is used exactly when the
    /// envelope or headers carry UTF-8, and refused with
    /// [`MailError::Unsupported`] when the server did not
    /// advertise it — as is any DSN request to a server
    /// without the `DSN` extension. Both refusals happen
    /// before `MAIL FROM` is sent.
    pub fn send_with_options(
        &mut self,
        envelope_from: &str,
        recipients: &[String],
        raw_message: &str,
        options: &SmtpSendOptions,
    ) -> MailResult<SmtpReceipt> {
        self.send_inner(envelope_from, recipients, raw_message, None, options)
    }

    /// Like [`SmtpClient::send`] but forces the RFC 3030
    /// `BDAT` body transport at any size. Errors with
    /// [`MailError::Unsupported`] before sending anything when
    /// the server did not advertise CHUNKING — never silently
    /// falls back to DATA, so callers testing/depending on
    /// exact byte-count transfer know what happened.
    pub fn send_bdat(
        &mut self,
        envelope_from: &str,
        recipients: &[String],
        raw_message: &str,
    ) -> MailResult<SmtpReceipt> {
        if !self.supports_chunking() {
            return Err(MailError::Unsupported(
                "server does not advertise CHUNKING (BDAT)".into(),
            ));
        }
        self.send_inner(
            envelope_from,
            recipients,
            raw_message,
            Some(true),
            &SmtpSendOptions::default(),
        )
    }

    /// [`SmtpClient::send_bdat`] with DSN options; DSN and
    /// SMTPUTF8 parameters ride the envelope exactly as in
    /// [`SmtpClient::send_with_options`], only the body
    /// transport differs.
    pub fn send_bdat_with_options(
        &mut self,
        envelope_from: &str,
        recipients: &[String],
        raw_message: &str,
        options: &SmtpSendOptions,
    ) -> MailResult<SmtpReceipt> {
        if !self.supports_chunking() {
            return Err(MailError::Unsupported(
                "server does not advertise CHUNKING (BDAT)".into(),
            ));
        }
        self.send_inner(envelope_from, recipients, raw_message, Some(true), options)
    }

    fn send_inner(
        &mut self,
        envelope_from: &str,
        recipients: &[String],
        raw_message: &str,
        force_bdat: Option<bool>,
        options: &SmtpSendOptions,
    ) -> MailResult<SmtpReceipt> {
        options.validate()?;
        check_no_injection("envelope sender", envelope_from)?;
        if !is_valid_smtp_address(envelope_from) {
            return invalid(format!("invalid envelope sender {envelope_from:?}"));
        }
        if recipients.is_empty() {
            return invalid("no envelope recipients");
        }
        if recipients.len() > MAX_SMTP_RECIPIENTS {
            return invalid(format!(
                "too many recipients ({}, max {MAX_SMTP_RECIPIENTS})",
                recipients.len()
            ));
        }
        if raw_message.len() > MAX_RAW_MESSAGE_BYTES {
            return invalid("raw message exceeds the 64 MiB local cap");
        }
        if raw_message.contains('\0') {
            return invalid("raw message contains NUL bytes");
        }
        for rcpt in recipients {
            check_no_injection("recipient", rcpt)?;
            if !is_valid_smtp_address(rcpt) {
                return invalid(format!("invalid recipient {rcpt:?}"));
            }
        }
        // Extension gates, before anything is sent: DSN
        // parameters the caller asked for, and UTF-8 in the
        // envelope/headers, must never be silently dropped
        // or downgraded to a form the server did not agree to.
        if options.wants_dsn() && !self.supports_dsn() {
            return Err(MailError::Unsupported(
                "server does not advertise DSN (delivery status notifications)".into(),
            ));
        }
        let smtputf8_used = needs_smtputf8(envelope_from, recipients, raw_message);
        if smtputf8_used && !self.supports_smtputf8() {
            return Err(MailError::Unsupported(
                "message envelope or headers carry UTF-8 but the server does not advertise SMTPUTF8".into(),
            ));
        }
        if options.require_tls {
            if !self.supports_requiretls() {
                return Err(MailError::Unsupported(
                    "server does not advertise REQUIRETLS (RFC 8689); refusing to send without the TLS-required guarantee".into(),
                ));
            }
            if !self.is_encrypted() {
                return Err(MailError::Unsupported(
                    "REQUIRETLS requires a TLS connection to the submission server; this connection is plaintext".into(),
                ));
            }
        }
        if let Some(hold) = &options.future_release {
            if !self.supports_future_release() {
                return Err(MailError::Unsupported(
                    "server does not advertise FUTURERELEASE (RFC 4865); refusing to send without the requested hold".into(),
                ));
            }
            if let (FutureRelease::HoldFor(seconds), Some(max)) =
                (hold, self.future_release_max_seconds())
            {
                if *seconds > max {
                    return Err(MailError::Unsupported(format!(
                        "FUTURERELEASE HOLDFOR {seconds}s exceeds the server's advertised maximum of {max}s"
                    )));
                }
            }
        }
        if let Some(by) = &options.deliver_by {
            if !self.supports_deliverby() {
                return Err(MailError::Unsupported(
                    "server does not advertise DELIVERBY (RFC 2852); refusing to send without the requested deadline".into(),
                ));
            }
            if by.mode == DeliverByMode::Return {
                if let Some(min) = self.deliverby_min_seconds() {
                    if by.seconds < min as i64 {
                        return Err(MailError::Unsupported(format!(
                            "DELIVERBY BY={}s return mode is below the server's advertised minimum of {min}s",
                            by.seconds
                        )));
                    }
                }
            }
        }
        if options.mt_priority.is_some() && !self.supports_mt_priority() {
            return Err(MailError::Unsupported(
                "server does not advertise MT-PRIORITY (RFC 6710); refusing to silently drop the requested priority".into(),
            ));
        }
        // CRLF-normalize once; both transports send this form.
        // DATA additionally dot-stuffs, BDAT sends it verbatim
        // under exact byte counts.
        let normalized = raw_message
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n");
        let body = normalized.as_bytes();
        if let Some(limit) = self.max_message_size() {
            if body.len() as u64 > limit {
                return Err(MailError::Server(format!(
                    "message is {} bytes, over the server's advertised SIZE limit of {limit} bytes; not sent",
                    body.len()
                )));
            }
        }
        let use_bdat = force_bdat
            .unwrap_or(self.supports_chunking() && body.len() >= BDAT_AUTO_THRESHOLD_BYTES);
        // MAIL FROM parameters, only for extensions the server
        // actually advertised: SIZE= (RFC 1870) and
        // BODY=8BITMIME (RFC 6152) when the raw bytes are not
        // plain ASCII (build_raw emits an 8bit UTF-8 body).
        let mut mail_cmd = format!("MAIL FROM:<{envelope_from}>");
        if self.has_ext("SIZE") {
            mail_cmd.push_str(&format!(" SIZE={}", body.len()));
        }
        if body.iter().any(|b| *b >= 0x80) && self.supports_8bitmime() {
            mail_cmd.push_str(" BODY=8BITMIME");
        }
        // DSN MAIL parameters (RFC 3461); the gate above has
        // already established the server advertised DSN.
        if let Some(ret) = &options.dsn_ret {
            mail_cmd.push_str(&format!(" RET={}", ret.as_param()));
        }
        if let Some(envid) = &options.dsn_envid {
            mail_cmd.push_str(&format!(" ENVID={}", xtext_encode(envid)));
        }
        if smtputf8_used {
            mail_cmd.push_str(" SMTPUTF8");
        }
        // Submission-extension MAIL parameters; the gates
        // above established each was advertised (and, for
        // REQUIRETLS, that this connection is encrypted).
        if options.require_tls {
            mail_cmd.push_str(" REQUIRETLS");
        }
        if let Some(hold) = &options.future_release {
            mail_cmd.push(' ');
            mail_cmd.push_str(&hold.as_param());
        }
        if let Some(by) = &options.deliver_by {
            mail_cmd.push_str(&format!(" BY={}", by.as_param()));
        }
        if let Some(priority) = options.mt_priority {
            mail_cmd.push_str(&format!(" MT-PRIORITY={priority}"));
        }
        let rcpt_cmd = |rcpt: &str| -> String {
            let mut cmd = format!("RCPT TO:<{rcpt}>");
            if let Some(notify) = &options.dsn_notify {
                cmd.push_str(&format!(" NOTIFY={}", notify.as_param()));
            }
            if options.dsn_orcpt {
                let addr_type = if rcpt.is_ascii() { "rfc822" } else { "utf-8" };
                cmd.push_str(&format!(" ORCPT={addr_type};{}", xtext_encode(rcpt)));
            }
            cmd
        };
        let pipelined = self.supports_pipelining();
        let (accepted, rejected) = if pipelined {
            // RFC 2920: one flush for the whole envelope group,
            // then read exactly one reply per command, in order.
            let mut group = String::new();
            group.push_str(&mail_cmd);
            group.push_str("\r\n");
            for rcpt in recipients {
                group.push_str(&rcpt_cmd(rcpt));
                group.push_str("\r\n");
            }
            self.conn.write_all(group.as_bytes())?;
            let mail_reply = self.read_reply()?;
            let mut rcpt_replies = Vec::with_capacity(recipients.len());
            for _ in recipients {
                rcpt_replies.push(self.read_reply()?);
            }
            if mail_reply.code != 250 {
                // RCPT replies (typically 503) are already
                // drained above; RSET leaves a clean session.
                let _ = self.conn.write_line("RSET");
                let _ = self.read_reply();
                return Err(MailError::Server(scrub(
                    &format!(
                        "MAIL FROM: {} {}",
                        mail_reply.code,
                        mail_reply.lines.join(" ")
                    ),
                    None,
                )));
            }
            collect_rcpt_outcomes(recipients, rcpt_replies)
        } else {
            self.conn.write_line(&mail_cmd)?;
            self.expect(&[250], "MAIL FROM", None)?;
            let mut replies = Vec::with_capacity(recipients.len());
            for rcpt in recipients {
                self.conn.write_line(&rcpt_cmd(rcpt))?;
                replies.push(self.read_reply()?);
            }
            collect_rcpt_outcomes(recipients, replies)
        };
        if accepted.is_empty() {
            let _ = self.conn.write_line("RSET");
            let _ = self.read_reply();
            return Err(MailError::Server(format!(
                "all recipients rejected: {}",
                rejected
                    .iter()
                    .map(|(r, why)| format!("{r} ({why})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        let (reply, body_transport) = if use_bdat {
            self.send_body_bdat(body)?
        } else {
            (self.send_body_data(&normalized)?, SmtpBodyTransport::Data)
        };
        Ok(SmtpReceipt {
            accepted,
            rejected,
            enhanced_code: reply
                .lines
                .first()
                .and_then(|l| parse_enhanced_code(reply.code, l)),
            server_reply: scrub(&reply.lines.join(" "), None),
            body_transport,
            pipelined_envelope: pipelined,
            dsn_requested: options.wants_dsn(),
            smtputf8_used,
            requiretls_requested: options.require_tls,
            future_release_param: options.future_release.as_ref().map(|hold| hold.as_param()),
            deliver_by_param: options.deliver_by.as_ref().map(|by| by.as_param()),
            mt_priority: options.mt_priority,
        })
    }

    /// Dot-stuffed `DATA` body (RFC 5321). `normalized` is
    /// CRLF line endings throughout.
    fn send_body_data(&mut self, normalized: &str) -> MailResult<SmtpReply> {
        self.conn.write_line("DATA")?;
        self.expect(&[354], "DATA", None)?;
        let mut payload = String::new();
        for line in normalized.split("\r\n") {
            if line.starts_with('.') {
                payload.push('.');
            }
            payload.push_str(line);
            payload.push_str("\r\n");
        }
        // split() leaves a trailing empty piece when the message
        // ends with CRLF, which already produced the final CRLF.
        payload.push_str(".\r\n");
        self.conn.write_all(payload.as_bytes())?;
        self.expect(&[250], "message body", None)
    }

    /// `BDAT` body (RFC 3030): exact byte-count chunks, no
    /// dot-stuffing, final chunk flagged `LAST`. Chunks are
    /// stop-and-wait (see module docs); a refused chunk aborts
    /// the transaction with `RSET` so the session stays usable
    /// and the server discards the partial message. An empty
    /// body is a single `BDAT 0 LAST`.
    fn send_body_bdat(&mut self, body: &[u8]) -> MailResult<(SmtpReply, SmtpBodyTransport)> {
        let mut chunks: u32 = 0;
        let mut offset = 0usize;
        loop {
            let end = (offset + BDAT_CHUNK_BYTES).min(body.len());
            let last = end == body.len();
            let cmd = if last {
                format!("BDAT {} LAST", end - offset)
            } else {
                format!("BDAT {}", end - offset)
            };
            self.conn.write_line(&cmd)?;
            if end > offset {
                self.conn.write_all(&body[offset..end])?;
            }
            chunks += 1;
            let reply = self.read_reply()?;
            if reply.code != 250 {
                let _ = self.conn.write_line("RSET");
                let _ = self.read_reply();
                return Err(MailError::Server(scrub(
                    &format!(
                        "BDAT chunk {chunks} refused: {} {}",
                        reply.code,
                        reply.lines.join(" ")
                    ),
                    None,
                )));
            }
            if last {
                return Ok((reply, SmtpBodyTransport::Bdat { chunks }));
            }
            offset = end;
        }
    }

    pub fn send_outgoing(&mut self, msg: &OutgoingMessage) -> MailResult<SmtpReceipt> {
        let raw = msg.build_raw()?;
        self.send(&msg.from.email, &msg.recipients(), &raw)
    }

    /// [`SmtpClient::send_outgoing`] with DSN options.
    /// UTF-8 addresses in `msg` build RFC 6532 headers and
    /// take the SMTPUTF8 path (refused up front when the
    /// server did not advertise it).
    pub fn send_outgoing_with_options(
        &mut self,
        msg: &OutgoingMessage,
        options: &SmtpSendOptions,
    ) -> MailResult<SmtpReceipt> {
        let raw = msg.build_raw()?;
        self.send_with_options(&msg.from.email, &msg.recipients(), &raw, options)
    }

    pub fn quit(&mut self) {
        let _ = self.conn.write_line("QUIT");
        let _ = self.read_reply();
        self.state = ConnectionState::Disconnected;
    }
}

/// Split RCPT TO replies into accepted/rejected, preserving
/// recipient order. 251 (forwarded) counts as accepted.
fn collect_rcpt_outcomes(
    recipients: &[String],
    replies: Vec<SmtpReply>,
) -> (Vec<String>, Vec<(String, String)>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for (rcpt, reply) in recipients.iter().zip(replies) {
        if reply.code == 250 || reply.code == 251 {
            accepted.push(rcpt.clone());
        } else {
            rejected.push((
                rcpt.clone(),
                scrub(&format!("{} {}", reply.code, reply.lines.join(" ")), None),
            ));
        }
    }
    (accepted, rejected)
}

fn ehlo_domain_for(email: &str) -> String {
    email
        .rsplit('@')
        .next()
        .filter(|d| {
            !d.is_empty()
                && d.contains('.')
                && d.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        })
        .unwrap_or("crabby.local")
        .to_string()
}

/// Insert the RFC 6710 `MT-PRIORITY` header at the end of
/// the header block, unless one is already present (the
/// caller's explicit header wins; envelope still carries
/// the requested value). Raw messages here use LF endings
/// from `build_raw`; CRLF input is preserved.
pub fn with_mt_priority_header(raw: &str, priority: i8) -> String {
    let (head, rest) = match raw.find("\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i..]),
        None => match raw.find("\n\n") {
            Some(i) => (&raw[..i], &raw[i..]),
            None => return raw.to_string(),
        },
    };
    let has_header = head
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with("mt-priority:"));
    if has_header {
        return raw.to_string();
    }
    let eol = if rest.starts_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    format!("{head}{eol}MT-PRIORITY: {priority}{rest}")
}

// ---------------------------------------------------------------- offline queue

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueState {
    Queued,
    Sending,
    /// Gave up after max attempts; retained for manual retry.
    Failed,
    Sent,
}

impl QueueState {
    pub fn label(self) -> &'static str {
        match self {
            QueueState::Queued => "Queued in Outbox - will send when connected",
            QueueState::Sending => "Sending...",
            QueueState::Failed => "Sending failed - kept in Outbox for retry",
            QueueState::Sent => "Sent",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            QueueState::Queued => "queued",
            QueueState::Sending => "sending",
            QueueState::Failed => "failed",
            QueueState::Sent => "sent",
        }
    }
    pub fn from_str(s: &str) -> Option<QueueState> {
        match s {
            "queued" => Some(QueueState::Queued),
            // A crash mid-send must not strand mail in Sending.
            "sending" => Some(QueueState::Queued),
            "failed" => Some(QueueState::Failed),
            "sent" => Some(QueueState::Sent),
            _ => None,
        }
    }
}

pub const MAX_QUEUE_ATTEMPTS: u32 = 8;

/// One persisted outbox entry: envelope + raw message only.
/// Deliberately no credential field of any kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedMessage {
    pub id: String,
    pub account_id: String,
    pub draft_id: String,
    pub envelope_from: String,
    pub recipients: Vec<String>,
    pub raw_message: String,
    pub queued_unix: i64,
    pub attempts: u32,
    pub next_attempt_unix: i64,
    pub state: QueueState,
    pub last_error: Option<String>,
    /// Leap-24: JMAP Email id of the imported draft for
    /// this queued message, recorded after `Email/import`
    /// so a retry after a crash/failure reuses the same
    /// server draft instead of importing a duplicate.
    /// `None` for SMTP entries and never-imported mail.
    pub jmap_email_id: Option<String>,
    /// Submission options requested at compose time (DSN,
    /// REQUIRETLS, FUTURERELEASE, DELIVERBY, MT-PRIORITY).
    /// Persisted with the entry and sent exactly as queued;
    /// a server that does not advertise a requested
    /// extension refuses the send by name and the entry
    /// stays queued. Default = plain submission.
    pub send_options: SmtpSendOptions,
}

impl QueuedMessage {
    pub fn new(
        id: &str,
        account_id: &str,
        draft_id: &str,
        msg: &OutgoingMessage,
        now_unix: i64,
    ) -> MailResult<QueuedMessage> {
        Self::new_with_options(
            id,
            account_id,
            draft_id,
            msg,
            now_unix,
            SmtpSendOptions::default(),
        )
    }

    /// Queue with compose-time submission options. Options
    /// are validated here so a bad request fails at queue
    /// time, not after the undo window. A requested
    /// MT-PRIORITY also adds the RFC 6710 message header
    /// (unless the raw message already carries one), so
    /// envelope and header agree.
    pub fn new_with_options(
        id: &str,
        account_id: &str,
        draft_id: &str,
        msg: &OutgoingMessage,
        now_unix: i64,
        send_options: SmtpSendOptions,
    ) -> MailResult<QueuedMessage> {
        send_options.validate()?;
        let mut raw_message = msg.build_raw()?;
        if let Some(priority) = send_options.mt_priority {
            raw_message = with_mt_priority_header(&raw_message, priority);
        }
        Ok(QueuedMessage {
            id: id.to_string(),
            account_id: account_id.to_string(),
            draft_id: draft_id.to_string(),
            envelope_from: msg.from.email.clone(),
            recipients: msg.recipients(),
            raw_message,
            queued_unix: now_unix,
            attempts: 0,
            next_attempt_unix: now_unix,
            state: QueueState::Queued,
            last_error: None,
            jmap_email_id: None,
            send_options,
        })
    }

    /// Structural validity of a persisted queue entry. A
    /// hand-edited/corrupt store entry that fails this is
    /// parked as Failed by `drain_queue`, never sent and
    /// never silently dropped.
    pub fn validate(&self) -> MailResult<()> {
        if self.id.is_empty() || self.account_id.is_empty() {
            return invalid("queued message has no id/account");
        }
        check_no_injection("envelope sender", &self.envelope_from)?;
        if !is_valid_smtp_address(&self.envelope_from) {
            return invalid(format!(
                "bad queued envelope sender {:?}",
                self.envelope_from
            ));
        }
        if self.recipients.is_empty() || self.recipients.len() > MAX_SMTP_RECIPIENTS {
            return invalid("queued message recipient count out of bounds");
        }
        for rcpt in &self.recipients {
            check_no_injection("recipient", rcpt)?;
            if !is_valid_smtp_address(rcpt) {
                return invalid(format!("bad queued recipient {rcpt:?}"));
            }
        }
        if self.raw_message.is_empty() || self.raw_message.len() > MAX_RAW_MESSAGE_BYTES {
            return invalid("queued raw message size out of bounds");
        }
        if self.raw_message.contains('\0') {
            return invalid("queued raw message contains NUL bytes");
        }
        self.send_options.validate()?;
        Ok(())
    }

    pub fn is_due(&self, now_unix: i64) -> bool {
        self.state == QueueState::Queued && self.next_attempt_unix <= now_unix
    }

    /// Exponential backoff: 30s, 60s, ... capped at 1h.
    pub fn backoff_secs(attempts: u32) -> i64 {
        let shift = attempts.saturating_sub(1).min(7);
        (30i64 << shift).min(3600)
    }

    fn record_failure(&mut self, now_unix: i64, error: &MailError) {
        self.attempts += 1;
        self.last_error = Some(scrub(&error.to_string(), None));
        if self.attempts >= MAX_QUEUE_ATTEMPTS {
            self.state = QueueState::Failed;
        } else {
            self.state = QueueState::Queued;
            self.next_attempt_unix = now_unix.saturating_add(Self::backoff_secs(self.attempts));
        }
    }

    /// Manual retry of a failed entry.
    pub fn requeue(&mut self, now_unix: i64) {
        self.attempts = 0;
        self.state = QueueState::Queued;
        self.next_attempt_unix = now_unix;
        self.last_error = None;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainReport {
    pub sent_ids: Vec<String>,
    pub failed_ids: Vec<String>,
    pub deferred: usize,
}

/// Attempt every due queue entry through `send`. Sent entries are
/// removed; failures stay with backoff. The caller persists the
/// store before/after so a crash cannot lose or duplicate mail
/// silently (at-least-once: a crash after server 250 but before
/// persist can re-send, which is the safe direction for mail).
pub fn drain_queue<F>(
    queue: &mut Vec<QueuedMessage>,
    account_id: &str,
    now_unix: i64,
    mut send: F,
) -> DrainReport
where
    F: FnMut(&QueuedMessage) -> MailResult<SmtpReceipt>,
{
    let mut report = DrainReport::default();
    let mut i = 0;
    while i < queue.len() {
        if queue[i].account_id != account_id {
            i += 1;
            continue;
        }
        if !queue[i].is_due(now_unix) {
            if queue[i].state == QueueState::Queued {
                report.deferred += 1;
            }
            i += 1;
            continue;
        }
        if let Err(e) = queue[i].validate() {
            queue[i].state = QueueState::Failed;
            queue[i].last_error = Some(scrub(&e.to_string(), None));
            report.failed_ids.push(queue[i].id.clone());
            i += 1;
            continue;
        }
        // Clamp a hand-edited attempt count into range.
        queue[i].attempts = queue[i].attempts.min(MAX_QUEUE_ATTEMPTS);
        queue[i].state = QueueState::Sending;
        match send(&queue[i].clone()) {
            Ok(_) => {
                report.sent_ids.push(queue[i].id.clone());
                queue.remove(i);
            }
            Err(e) => {
                queue[i].record_failure(now_unix, &e);
                report.failed_ids.push(queue[i].id.clone());
                i += 1;
            }
        }
    }
    report
}

// ---------------------------------------------------------------- store integration

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub folders_seen: usize,
    pub folders_created: usize,
    /// Folders actually SELECTed and imported from.
    pub folders_synced: usize,
    /// Per-folder failures (secret-scrubbed); other folders
    /// still sync. Login/LIST failures remain fatal.
    pub folder_errors: Vec<String>,
    pub inbox_exists: u32,
    pub imported: usize,
    pub already_present: usize,
    pub uid_validity: Option<u64>,
    /// Local copies removed because another client expunged /
    /// moved them (labelled UID no longer on the server).
    pub removed: usize,
    /// Existing messages whose flags changed server-side.
    pub flags_refreshed: usize,
    /// Folders whose UIDVALIDITY changed since the last sync
    /// (labels stripped, messages re-matched by Message-ID).
    pub validity_changed_folders: usize,
    /// Previously synced remote folders absent from this
    /// cycle's LIST (deleted/renamed on the server, or a
    /// partial/hostile listing). Local folders, messages and
    /// sync state are kept -- a listing alone never deletes
    /// local mail -- and the names are reported so the
    /// disappearance is visible instead of silent.
    pub vanished_folders: Vec<String>,
    /// Folders resynchronised with QRESYNC (RFC 7162) instead
    /// of CONDSTORE/plain SELECT on this cycle.
    pub qresync_folders: usize,
    /// Folders where CONDSTORE reported a HIGHESTMODSEQ this
    /// cycle (flag sync can use CHANGEDSINCE next cycle).
    pub condstore_folders: usize,
    /// Folders that answered `[NOMODSEQ]` (no permanent
    /// modseqs): flag sync fell back to batched header FETCH
    /// and any stored modseq for the folder was cleared.
    pub nomodseq_folders: usize,
    /// Pending local moves/trash pushed to the server
    /// (UID MOVE, or COPY+delete fallback) before importing.
    pub moves_pushed: usize,
    /// Pending moves whose server copy was already gone from
    /// the source folder (moved/expunged by another client);
    /// the stale label was dropped, the local copy kept.
    pub moves_already_gone: usize,
    /// Pending moves that could not be pushed this cycle
    /// (secret-scrubbed); they stay pending and retry next
    /// cycle, and the import guard keeps the server copy
    /// from resurrecting in the source folder meanwhile.
    pub move_errors: Vec<String>,
    /// Pending local flag edits pushed (`UID STORE` deltas).
    pub flags_pushed: usize,
    /// Flag edits that conflicted with another client's change
    /// (conditional STORE): adopted server state, delta stays
    /// pending; detail in `server_change_errors`.
    pub flag_conflicts: usize,
    /// Pending permanent deletions pushed (`UID EXPUNGE`).
    pub expunges_pushed: usize,
    /// Pending flag/expunge pushes that could not complete
    /// this cycle (secret-scrubbed); they stay pending (or
    /// were dropped as unidentifiable) and the import guard
    /// keeps a pending expunge from resurrecting meanwhile.
    pub server_change_errors: Vec<String>,
    /// Leap-15: quota roots refreshed from the server this
    /// cycle (0 when the server does not advertise QUOTA).
    pub quota_roots_seen: usize,
    /// Leap-15: worst quota pressure label after the refresh
    /// (`ok`/`warning`/`critical`/`over quota`), `None` when
    /// quota is unknown for this account.
    pub quota_pressure: Option<&'static str>,
    /// Leap-15: quota refresh failure (secret-scrubbed),
    /// non-fatal: mail sync already succeeded.
    pub quota_error: Option<String>,
    /// Leap-24 (JMAP): local flag/move edits pushed via
    /// `Email/set` this cycle.
    pub jmap_edits_pushed: usize,
    /// Leap-24 (JMAP): permanent deletions pushed via
    /// `Email/set` destroy this cycle.
    pub jmap_destroys_pushed: usize,
    /// Leap-24 (JMAP): edits the server already satisfied
    /// (another client made the same change, or the email
    /// was already gone for a destroy).
    pub jmap_edits_already_applied: usize,
    /// Leap-24 (JMAP): edits kept queued because the server
    /// state conflicted (stateMismatch / moved elsewhere);
    /// detail in `jmap_edit_errors`.
    pub jmap_edit_conflicts: usize,
    /// Leap-24 (JMAP): edits still queued after this cycle.
    pub jmap_edits_pending: usize,
    /// Leap-24 (JMAP): per-edit push failures/conflicts
    /// (secret-scrubbed); those edits stay queued.
    pub jmap_edit_errors: Vec<String>,
    /// Leap-24 (JMAP): local folders pruned because the
    /// server mailbox no longer exists.
    pub folders_pruned: usize,
    /// Leap-24 (JMAP): initial-sync paging stopped early
    /// (cancelled or per-mailbox cap) with older mail not
    /// yet fetched; the Email state was not advanced, so
    /// the next sync continues the initial sync instead of
    /// claiming completeness.
    pub initial_sync_incomplete: bool,
    /// Leap-24 (JMAP): a queued VacationResponse update was
    /// accepted by the server this cycle.
    pub vacation_pushed: bool,
    /// Leap-24 (JMAP): VacationResponse fetch/push failure
    /// (secret-scrubbed), non-fatal; a queued update stays
    /// queued.
    pub vacation_error: Option<String>,
}

/// Log in over an already-connected IMAP client, mirror the
/// folder list, and import the newest `limit` messages (full
/// body) from every remote folder except a remote Outbox,
/// de-duplicated per folder by UIDVALIDITY+UID label and by
/// Message-ID. Existing messages get their flags refreshed. A
/// folder that fails to SELECT/SEARCH/fetch is recorded in
/// `folder_errors` and skipped; login and LIST failures are
/// fatal for the cycle.
pub fn sync_with_client<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    secret: &Secret,
    now_unix: i64,
    limit: usize,
) -> MailResult<SyncReport> {
    // Borrow the caller's secret without copying it into a new
    // allocation: AuthCredential owns its Secret, so the
    // password path goes through the shared core below with a
    // borrowed view.
    sync_with_client_auth_view(
        store,
        account_id,
        client,
        &AuthView::Password(secret),
        now_unix,
        limit,
    )
}

/// Like [`sync_with_client`], authenticating with a password or
/// an OAuth2 access token (XOAUTH2) per `auth`.
pub fn sync_with_client_auth<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    auth: &AuthCredential,
    now_unix: i64,
    limit: usize,
) -> MailResult<SyncReport> {
    sync_with_client_auth_view(
        store,
        account_id,
        client,
        &AuthView::from_credential(auth),
        now_unix,
        limit,
    )
}

/// Borrowed credential view so the legacy `&Secret` entry
/// points share the auth core without copying the secret.
enum AuthView<'a> {
    Password(&'a Secret),
    XOAuth2(&'a Secret),
}

impl<'a> AuthView<'a> {
    fn from_credential(auth: &'a AuthCredential) -> AuthView<'a> {
        match auth {
            AuthCredential::Password(s) => AuthView::Password(s),
            AuthCredential::XOAuth2(s) => AuthView::XOAuth2(s),
        }
    }
    fn secret(&self) -> &Secret {
        match self {
            AuthView::Password(s) | AuthView::XOAuth2(s) => s,
        }
    }
    fn authenticate_imap<T: Transport>(
        &self,
        client: &mut ImapClient<T>,
        username: &str,
    ) -> MailResult<()> {
        match self {
            AuthView::Password(s) => client.authenticate_password(username, s),
            AuthView::XOAuth2(s) => client.authenticate_token(username, s),
        }
    }
    fn authenticate_smtp<T: Transport>(
        &self,
        client: &mut SmtpClient<T>,
        username: &str,
    ) -> MailResult<()> {
        match self {
            AuthView::Password(s) => client.authenticate(username, s),
            AuthView::XOAuth2(s) => client.authenticate_token(username, s),
        }
    }
}

fn sync_with_client_auth_view<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    auth: &AuthView<'_>,
    now_unix: i64,
    limit: usize,
) -> MailResult<SyncReport> {
    let secret = auth.secret();
    let account = store
        .account(account_id)
        .cloned()
        .ok_or_else(|| MailError::UnknownAccount(account_id.to_string()))?;
    let config = account.imap.clone().ok_or(MailError::NotConfigured(
        "no IMAP server configured for this account",
    ))?;
    let mut report = SyncReport::default();
    let result = (|| -> MailResult<()> {
        auth.authenticate_imap(client, &config.username)?;
        let mut remote_folders = client.list_folders()?;
        // Duplicate LIST entries (hostile or buggy server) must
        // not sync one mailbox twice in a cycle.
        let mut seen_names: Vec<String> = Vec::new();
        remote_folders.retain(|f| {
            let key = f.name.to_ascii_lowercase();
            if seen_names.contains(&key) {
                false
            } else {
                seen_names.push(key);
                true
            }
        });
        report.folders_seen = remote_folders.len();
        for remote in &remote_folders {
            let exists = store
                .account_folders(account_id)
                .iter()
                .any(|f| f.name.eq_ignore_ascii_case(&remote.name));
            let system_exists = remote.kind != FolderKind::Custom
                && store.system_folder(account_id, remote.kind).is_some();
            if !exists && !system_exists {
                if store
                    .add_custom_folder(account_id, &remote.name, None)
                    .is_ok()
                {
                    report.folders_created += 1;
                }
            }
        }
        // Record the server-reported counts (LIST-STATUS) on the
        // matching local folders for the sidebar badges. The
        // mapping mirrors the sync loop below: system kinds by
        // kind, custom folders by name. A listing without counts
        // clears any stale badge instead of leaving it behind.
        for remote in &remote_folders {
            let local = store.folders.iter_mut().find(|f| {
                f.account_id == account_id
                    && if remote.kind != FolderKind::Custom {
                        f.kind == remote.kind
                    } else {
                        f.kind == FolderKind::Custom && f.name.eq_ignore_ascii_case(&remote.name)
                    }
            });
            if let Some(folder) = local {
                folder.remote_status = remote.status;
            }
        }
        if !remote_folders.iter().any(|f| f.kind == FolderKind::Inbox) {
            remote_folders.insert(
                0,
                RemoteFolder {
                    name: "INBOX".to_string(),
                    delimiter: None,
                    attributes: Vec::new(),
                    kind: FolderKind::Inbox,
                    status: None,
                },
            );
        }
        // Inbox first so a partial failure still lands new mail.
        remote_folders.sort_by_key(|f| if f.kind == FolderKind::Inbox { 0 } else { 1 });
        // Vanishing mailboxes: a previously synced folder the
        // server no longer lists. Keep every local copy and
        // the sync state (a partial/hostile LIST must not wipe
        // mail); report the names. Pending operations naming
        // such a folder keep failing honestly as pending, and
        // a later LIST that lists it again resumes sync.
        report.vanished_folders = store
            .folder_sync
            .iter()
            .filter(|f| f.account_id == account_id)
            .filter(|f| {
                !remote_folders
                    .iter()
                    .any(|r| r.name.eq_ignore_ascii_case(&f.remote_folder))
            })
            .map(|f| f.remote_folder.clone())
            .collect();
        // Push pending local moves/trash before importing, so
        // the server copy leaves its old folder first and the
        // import below cannot resurrect it there as a
        // duplicate of the locally filed copy. A failed push
        // is reported, not fatal: the import guard in
        // sync_one_folder covers the still-pending copy.
        let moves = push_pending_moves_with_client(store, account_id, client, &remote_folders);
        report.moves_pushed = moves.moved;
        report.moves_already_gone = moves.already_gone;
        report.move_errors = moves
            .errors
            .iter()
            .map(|e| scrub(e, Some(secret)))
            .collect();
        // Then pending flag edits / permanent deletions, also
        // before importing: a pushed expunge removes the
        // server copy so import cannot resurrect it, and a
        // pushed flag delta means the flag refresh below reads
        // back the user's own edit instead of reverting it.
        // Flag identity resolves after moves, so an edit on a
        // just-moved message lands on its destination UID.
        let changes =
            push_pending_server_changes_with_client(store, account_id, client, &remote_folders);
        report.flags_pushed = changes.flags_pushed;
        report.flag_conflicts = changes.conflicts;
        report.expunges_pushed = changes.expunges_pushed;
        report.server_change_errors = changes
            .errors
            .iter()
            .map(|e| scrub(e, Some(secret)))
            .collect();
        for remote in &remote_folders {
            if remote.kind == FolderKind::Outbox {
                continue;
            }
            let local_id = if remote.kind != FolderKind::Custom {
                store
                    .system_folder(account_id, remote.kind)
                    .map(|f| f.id.clone())
            } else {
                store
                    .account_folders(account_id)
                    .iter()
                    .find(|f| f.name.eq_ignore_ascii_case(&remote.name))
                    .map(|f| f.id.clone())
            };
            let Some(local_id) = local_id else {
                report
                    .folder_errors
                    .push(format!("{}: no local folder", remote.name));
                continue;
            };
            match sync_one_folder(
                store,
                account_id,
                client,
                remote,
                &local_id,
                now_unix,
                limit,
                &mut report,
            ) {
                Ok(()) => report.folders_synced += 1,
                Err(e) => report.folder_errors.push(format!(
                    "{}: {}",
                    remote.name,
                    scrub(&e.to_string(), Some(secret))
                )),
            }
        }
        // Flag refresh above wrote server flags over any edit
        // whose push failed; put the still-pending delta back
        // on top so it stays visible until it lands.
        store.reapply_pending_flag_changes();
        // Leap-15: best-effort quota refresh (RFC 2087/9208).
        // Only when the server already advertised QUOTA on this
        // connection (no extra CAPABILITY round-trip, no new
        // failure mode for servers without it); a quota failure
        // is reported on the report, never fails the sync.
        if client.supports_quota() {
            match client.get_quota_root("INBOX") {
                Ok((_roots, quotas)) => {
                    report.quota_roots_seen = quotas.len();
                    for quota in quotas {
                        store.quota.upsert(QuotaSnapshot {
                            account_id: account_id.to_string(),
                            mailbox: "INBOX".to_string(),
                            quota,
                            fetched_at_unix: now_unix,
                        });
                    }
                }
                Err(e) => {
                    report.quota_error = Some(scrub(&e.to_string(), Some(secret)));
                }
            }
            report.quota_pressure = store.quota.worst_pressure(account_id).map(|p| p.label());
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
                acc.sync_state = SyncState::Connected;
            }
            Ok(report)
        }
        Err(e) => {
            if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
                acc.sync_state = match e {
                    MailError::Io(_) => SyncState::Offline,
                    _ => SyncState::Failed,
                };
            }
            Err(e)
        }
    }
}

/// Local label tying a message to its server identity in one
/// folder: `imap:<uidvalidity>:<uid>` for Inbox (legacy shape),
/// `imap:<folder>:<uidvalidity>:<uid>` elsewhere.
pub fn imap_label(remote: &RemoteFolder, uid_validity: Option<u64>, uid: u64) -> String {
    let validity = uid_validity.map(|v| v.to_string()).unwrap_or_default();
    if remote.kind == FolderKind::Inbox {
        format!("imap:{validity}:{uid}")
    } else {
        format!("imap:{}:{validity}:{uid}", remote.name.to_ascii_lowercase())
    }
}

/// Parse an `imap:` label for `remote` into (uidvalidity, uid).
/// Validity must be numeric (or empty for servers that never
/// reported one), which keeps another folder's label from
/// parsing as this folder's.
pub fn parse_imap_label(label: &str, remote: &RemoteFolder) -> Option<(String, u64)> {
    let prefix = if remote.kind == FolderKind::Inbox {
        "imap:".to_string()
    } else {
        format!("imap:{}:", remote.name.to_ascii_lowercase())
    };
    let rest = label.strip_prefix(&prefix)?;
    let (validity, uid) = rest.rsplit_once(':')?;
    if !validity.is_empty() && !validity.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((validity.to_string(), uid.parse::<u64>().ok()?))
}

/// A local move/trash of server mail that has not reached the
/// server yet: the message sits in a different local folder
/// than the remote folder its `imap:` sync label names. This
/// is derived state (no separate queue to persist): filing,
/// trashing, archiving and rule moves all become pending
/// moves automatically, and a pushed move rewrites the label
/// to the destination so it stops being pending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingMove {
    pub message_id: String,
    pub source_remote_folder: String,
    pub source_uid: u64,
    pub source_uid_validity: Option<u64>,
    pub dest_remote_folder: String,
    pub dest_kind: FolderKind,
}

/// Outcome of [`push_pending_moves_with_client`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MovePushReport {
    pub moved: usize,
    pub already_gone: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

/// Remote name + kind a local folder maps to, given the
/// server's LIST. System folders map by kind (so Trash finds
/// `[Gmail]/Trash` or `Deleted Items`), custom folders by
/// case-insensitive name with the server's exact spelling
/// winning. `None` for the local-only Outbox: mail filed
/// there is never pushed. A system/custom folder the server
/// does not list yet maps to its conventional/local name, so
/// the push can CREATE it on `[TRYCREATE]`.
fn dest_remote_for(
    folder: &crate::Folder,
    remote_folders: &[RemoteFolder],
) -> Option<(String, FolderKind)> {
    match folder.kind {
        FolderKind::Outbox => None,
        FolderKind::Inbox => Some((
            remote_folders
                .iter()
                .find(|f| f.kind == FolderKind::Inbox)
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "INBOX".to_string()),
            FolderKind::Inbox,
        )),
        kind if kind != FolderKind::Custom => Some((
            remote_folders
                .iter()
                .find(|f| f.kind == kind)
                .map(|f| f.name.clone())
                .unwrap_or_else(|| kind.label().to_string()),
            kind,
        )),
        _ => Some((
            remote_folders
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(&folder.name))
                .map(|f| f.name.clone())
                .unwrap_or_else(|| folder.name.clone()),
            FolderKind::Custom,
        )),
    }
}

/// True when `source` and `dest` name the same remote folder.
/// Exact match, INBOX in any case, or a legacy lowercased
/// label folder (`imap:sent:...` written before folder-sync
/// state existed) against the server's spelling. Two custom
/// folders differing only in case stay distinct when the
/// source spelling is exact.
fn same_remote_folder(source: &str, dest: &str, dest_kind: FolderKind) -> bool {
    if source == dest {
        return true;
    }
    if dest_kind == FolderKind::Inbox && source.eq_ignore_ascii_case("INBOX") {
        return true;
    }
    source == source.to_ascii_lowercase() && source.eq_ignore_ascii_case(dest)
}

/// Every pending local move for the account, in store order.
/// Local/demo mail without an `imap:` label, mail already in
/// the folder its label names, and mail filed into the
/// Outbox are not pending.
pub fn pending_moves(
    store: &MailStore,
    account_id: &str,
    remote_folders: &[RemoteFolder],
) -> Vec<PendingMove> {
    let mut out = Vec::new();
    for msg in store.messages.iter().filter(|m| m.account_id == account_id) {
        let Some(folder) = store.folder(&msg.folder_id) else {
            continue;
        };
        if folder.account_id != account_id {
            continue;
        }
        let Some((dest_remote_folder, dest_kind)) = dest_remote_for(folder, remote_folders) else {
            continue;
        };
        let Some(mut source) = remote_attachment_ref(store, msg) else {
            continue;
        };
        // A legacy label only kept the lowercased folder name;
        // SELECT needs the server's exact spelling when LIST
        // knows it.
        if let Some(exact) = remote_folders
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(&source.remote_folder))
        {
            source.remote_folder = exact.name.clone();
        }
        if same_remote_folder(&source.remote_folder, &dest_remote_folder, dest_kind) {
            continue;
        }
        out.push(PendingMove {
            message_id: msg.id.clone(),
            source_remote_folder: source.remote_folder,
            source_uid: source.uid,
            source_uid_validity: source.uid_validity,
            dest_remote_folder,
            dest_kind,
        });
    }
    out
}

/// Push every pending local move to the server over an
/// already-authenticated client, grouped by source ->
/// destination so each group is one SELECT + one UID MOVE
/// (or COPY fallback) with a batched UID set. The source
/// folder's UIDVALIDITY is verified against the sync label
/// before moving: on a mismatch the UID may name a different
/// message, so that move stays pending with an error instead
/// of moving the wrong mail. `[TRYCREATE]` creates the
/// destination and retries the group once. Successful moves
/// rewrite the message label to the COPYUID destination
/// identity (or drop it when the server sent no COPYUID, so
/// destination sync re-labels by Message-ID); UIDs COPYUID
/// omits were already gone from the source and just lose
/// their stale label. Failures leave messages pending for
/// the next cycle; nothing local is deleted either way.
pub fn push_pending_moves_with_client<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    remote_folders: &[RemoteFolder],
) -> MovePushReport {
    let pending = pending_moves(store, account_id, remote_folders);
    let mut report = MovePushReport::default();
    // Group by (source, dest, kind), preserving first-seen order.
    let mut groups: Vec<((String, String, FolderKind), Vec<PendingMove>)> = Vec::new();
    for mv in pending {
        let key = (
            mv.source_remote_folder.clone(),
            mv.dest_remote_folder.clone(),
            mv.dest_kind,
        );
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, group)) => group.push(mv),
            None => groups.push((key, vec![mv])),
        }
    }
    for ((source, dest, dest_kind), group) in groups {
        let info = match client.select(&source) {
            Ok(info) => info,
            Err(e) => {
                report.failed += group.len();
                report.errors.push(format!("move {source} -> {dest}: {e}"));
                continue;
            }
        };
        let (ready, mismatched): (Vec<PendingMove>, Vec<PendingMove>) = group
            .into_iter()
            .partition(|mv| match (mv.source_uid_validity, info.uid_validity) {
                (Some(expected), Some(actual)) => expected == actual,
                _ => true,
            });
        if !mismatched.is_empty() {
            report.failed += mismatched.len();
            report.errors.push(format!(
                "move {source} -> {dest}: UIDVALIDITY of {source} changed since \
                 sync; {} message(s) left pending rather than moving the wrong mail",
                mismatched.len()
            ));
        }
        if ready.is_empty() {
            continue;
        }
        let uids: Vec<u64> = ready.iter().map(|mv| mv.source_uid).collect();
        let uid_set = compact_uid_set(&uids).unwrap_or_else(|| {
            uids.iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        });
        let attempt = client.move_messages(&uid_set, &dest);
        let attempt = match attempt {
            Err(e) if e.to_string().to_ascii_uppercase().contains("TRYCREATE") => {
                match client.create_folder(&dest) {
                    Ok(()) => client.move_messages(&uid_set, &dest),
                    Err(create_err) => Err(create_err),
                }
            }
            other => other,
        };
        let result = match attempt {
            Ok(result) => result,
            Err(e) => {
                report.failed += ready.len();
                report.errors.push(format!("move {source} -> {dest}: {e}"));
                continue;
            }
        };
        if !result.source_removed {
            report.errors.push(format!(
                "move {source} -> {dest}: copied, but the source copy could not \
                 be removed ({})",
                result
                    .source_removal_error
                    .as_deref()
                    .unwrap_or("unknown error")
            ));
        }
        let source_remote = RemoteFolder {
            name: source.clone(),
            delimiter: None,
            attributes: Vec::new(),
            kind: if source.eq_ignore_ascii_case("INBOX") {
                FolderKind::Inbox
            } else {
                FolderKind::Custom
            },
            status: None,
        };
        let dest_remote = RemoteFolder {
            name: dest.clone(),
            delimiter: None,
            attributes: Vec::new(),
            kind: dest_kind,
            status: None,
        };
        for mv in &ready {
            let dest_uid = result.dest_uid_for(mv.source_uid);
            let gone = result.has_copyuid() && dest_uid.is_none();
            if let Some(msg) = store.messages.iter_mut().find(|m| m.id == mv.message_id) {
                msg.labels
                    .retain(|label| parse_imap_label(label, &source_remote).is_none());
                if let (Some(uid), Some(validity)) = (dest_uid, result.dest_uid_validity) {
                    let label = imap_label(&dest_remote, Some(validity), uid);
                    if !msg.labels.contains(&label) {
                        msg.labels.push(label);
                    }
                }
            }
            if gone {
                report.already_gone += 1;
            } else {
                report.moved += 1;
            }
        }
    }
    report
}

/// Outcome of [`push_pending_server_changes_with_client`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerChangePushReport {
    pub flags_pushed: usize,
    pub expunges_pushed: usize,
    /// Entries dropped because their server identity could no
    /// longer be trusted (message/label gone, UIDVALIDITY
    /// changed): pushing them could flag or expunge the wrong
    /// message, so they are reported, not retried forever.
    pub dropped: usize,
    pub failed: usize,
    /// Flag edits another client touched first (conditional
    /// STORE `[MODIFIED ...]`): server state was adopted, the
    /// local delta stays pending for the next cycle against
    /// the newer modseq, and the conflict is reported here
    /// instead of silently overwriting.
    pub conflicts: usize,
    pub errors: Vec<String>,
}

/// Exact remote spelling for a label/queue folder name, when
/// LIST knows it (labels keep non-Inbox names lowercased).
fn exact_remote_name(name: &str, remote_folders: &[RemoteFolder]) -> String {
    remote_folders
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name))
        .map(|f| f.name.clone())
        .unwrap_or_else(|| name.to_string())
}

fn validity_matches(expected: Option<u64>, actual: Option<u64>) -> bool {
    match (expected, actual) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => true,
    }
}

/// Push pending local flag edits and permanent deletions to
/// the server over an already-authenticated client.
///
/// Flag deltas are grouped by remote folder and delta shape,
/// so each group is one SELECT plus at most two batched
/// `UID STORE <set> +|-FLAGS (...)` commands (chunked at 200
/// UIDs). Only the delta is sent, never a full flag replace,
/// so flags another client changed meanwhile survive. When a
/// per-message modseq is persisted and the server offers
/// CONDSTORE, the push is conditional
/// (`UNCHANGEDSINCE m`): a message another client touched
/// since the last sync comes back `[MODIFIED ...]`, its
/// server flags/modseq are adopted locally, the local delta
/// stays pending for the next cycle, and the conflict is
/// counted in the report — never a silent overwrite. Without
/// a modseq (local mail, `[NOMODSEQ]`, no CONDSTORE) the push
/// is unconditional and a same-flag edit by another client
/// is last-writer-wins, as before. A UID the server no
/// longer has is a silent no-op per RFC 3501, counted as
/// pushed on the server's OK.
///
/// Permanent deletions group by folder: SELECT, verify
/// UIDVALIDITY, `UID STORE <set> +FLAGS (\Deleted)`, then
/// `UID EXPUNGE <set>`. Without UIDPLUS the push is refused
/// and stays pending (a plain EXPUNGE would also remove
/// other clients' `\Deleted` mail); the import guard keeps
/// the server copy from resurrecting meanwhile.
///
/// SELECT/STORE/EXPUNGE failures stay pending for the next
/// cycle. Entries whose message or label is gone, or whose
/// UIDVALIDITY changed since the edit, are dropped with an
/// error instead of acting on a UID that may now name a
/// different message.
pub fn push_pending_server_changes_with_client<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    remote_folders: &[RemoteFolder],
) -> ServerChangePushReport {
    let mut report = ServerChangePushReport::default();

    // ---- flag deltas ----
    // Resolve each entry to (folder, validity, uid) via the
    // message's current label (post-move identity).
    struct ResolvedFlag {
        change: PendingFlagChange,
        folder: String,
        uid_validity: Option<u64>,
        uid: u64,
        modseq: Option<u64>,
    }
    let mut resolved: Vec<ResolvedFlag> = Vec::new();
    let mut drop_flag_ids: Vec<String> = Vec::new();
    for change in store
        .pending_flag_changes
        .iter()
        .filter(|c| c.account_id == account_id)
        .cloned()
    {
        let message = store
            .message(&change.message_id)
            .filter(|m| m.account_id == account_id);
        let modseq = message.and_then(|m| m.modseq);
        let identity =
            message.and_then(|m| m.labels.iter().find_map(|l| parse_imap_label_identity(l)));
        match identity {
            Some((folder, uid_validity, uid)) => resolved.push(ResolvedFlag {
                folder: exact_remote_name(&folder, remote_folders),
                uid_validity,
                uid,
                modseq,
                change,
            }),
            None => {
                report.dropped += 1;
                report.errors.push(format!(
                    "flag edit for message {} dropped: no server copy is recorded \
                     for it anymore",
                    change.message_id
                ));
                drop_flag_ids.push(change.message_id);
            }
        }
    }
    // Group by (folder, add, remove), first-seen order.
    let mut groups: Vec<((String, Flags, Flags), Vec<ResolvedFlag>)> = Vec::new();
    for entry in resolved {
        let key = (entry.folder.clone(), entry.change.add, entry.change.remove);
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, group)) => group.push(entry),
            None => groups.push((key, vec![entry])),
        }
    }
    let mut done_flag_ids: Vec<String> = Vec::new();
    for ((folder, add, remove), group) in groups {
        // Conditional push needs CONDSTORE active on the
        // selected folder; enable it connection-wide when any
        // entry carries a modseq, falling back to a plain
        // SELECT (unconditional push) on refusal.
        let want_condstore =
            client.supports_condstore() && group.iter().any(|e| e.modseq.is_some());
        if want_condstore && !client.condstore_active {
            let _ = client.enable_condstore();
        }
        let selected = if want_condstore && client.condstore_active {
            client.select(&folder)
        } else if want_condstore {
            client
                .select_condstore(&folder)
                .or_else(|_| client.select(&folder))
        } else {
            client.select(&folder)
        };
        let info = match selected {
            Ok(info) => info,
            Err(e) => {
                report.failed += group.len();
                report.errors.push(format!("flag edit in {folder}: {e}"));
                continue;
            }
        };
        let (ready, mismatched): (Vec<ResolvedFlag>, Vec<ResolvedFlag>) = group
            .into_iter()
            .partition(|e| validity_matches(e.uid_validity, info.uid_validity));
        if !mismatched.is_empty() {
            report.dropped += mismatched.len();
            report.errors.push(format!(
                "flag edit in {folder}: UIDVALIDITY changed since sync; \
                 {} edit(s) dropped rather than flagging the wrong mail",
                mismatched.len()
            ));
            drop_flag_ids.extend(mismatched.into_iter().map(|e| e.change.message_id));
        }
        // Sub-group by modseq: conditional entries share one
        // UNCHANGEDSINCE value per command; entries without a
        // modseq (or on a [NOMODSEQ] folder) push
        // unconditionally as before.
        let mut by_modseq: Vec<(Option<u64>, Vec<&ResolvedFlag>)> = Vec::new();
        for entry in &ready {
            let key = if info.nomodseq { None } else { entry.modseq };
            match by_modseq.iter_mut().find(|(k, _)| *k == key) {
                Some((_, group)) => group.push(entry),
                None => by_modseq.push((key, vec![entry])),
            }
        }
        for (modseq, entries) in by_modseq {
            for chunk in entries.chunks(200) {
                let uids: Vec<u64> = chunk.iter().map(|e| e.uid).collect();
                let uid_set = compact_uid_set(&uids).unwrap_or_else(|| {
                    uids.iter()
                        .map(u64::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                });
                let conditional = match modseq {
                    Some(m) if client.condstore_active && !info.nomodseq => {
                        let mut modified: Vec<u64> = Vec::new();
                        let mut records: Vec<(u64, Flags, Option<u64>)> = Vec::new();
                        let mut failure: Option<MailError> = None;
                        // A combined add+remove delta is two
                        // STOREs; the first bumps each applied
                        // message's modseq, so reusing the
                        // original UNCHANGEDSINCE for the second
                        // would report a spurious conflict with
                        // our own edit. Track the per-UID modseq
                        // from the first result and condition
                        // the second STORE on that. UIDs that
                        // conflicted on the first STORE are
                        // skipped on the second: neither half
                        // applies, the whole delta stays pending.
                        let mut current: Vec<(u64, u64)> =
                            chunk.iter().map(|e| (e.uid, m)).collect();
                        for (mode, flags) in
                            [(FlagStoreMode::Add, &add), (FlagStoreMode::Remove, &remove)]
                        {
                            if flags_to_imap(flags) == "()" {
                                continue;
                            }
                            let mut by_current: Vec<(u64, Vec<u64>)> = Vec::new();
                            for (uid, cm) in &current {
                                if modified.contains(uid) {
                                    continue;
                                }
                                match by_current.iter_mut().find(|(k, _)| k == cm) {
                                    Some((_, group)) => group.push(*uid),
                                    None => by_current.push((*cm, vec![*uid])),
                                }
                            }
                            for (cm, group_uids) in by_current {
                                let group_set = compact_uid_set(&group_uids).unwrap_or_else(|| {
                                    group_uids
                                        .iter()
                                        .map(u64::to_string)
                                        .collect::<Vec<_>>()
                                        .join(",")
                                });
                                match client
                                    .store_flags_unchanged_since(&group_set, mode, flags, cm)
                                {
                                    Ok(result) => {
                                        for (uid, _, new_modseq) in &result.updated {
                                            if let (Some(slot), Some(new)) = (
                                                current.iter_mut().find(|(u, _)| u == uid),
                                                new_modseq,
                                            ) {
                                                slot.1 = *new;
                                            }
                                        }
                                        modified.extend(result.modified);
                                        records.extend(result.updated);
                                        records.extend(result.conflict_state);
                                    }
                                    Err(e) => {
                                        failure = Some(e);
                                        break;
                                    }
                                }
                            }
                            if failure.is_some() {
                                break;
                            }
                        }
                        Some((modified, records, failure))
                    }
                    _ => None,
                };
                match conditional {
                    Some((modified, records, None)) => {
                        // Adopt server records (new modseqs for
                        // applied entries; current state for
                        // conflicted ones) before reapplying
                        // still-pending local deltas below.
                        for (uid, flags, new_modseq) in &records {
                            if let Some(entry) = chunk.iter().find(|e| e.uid == *uid) {
                                if let Some(msg) = store.message_mut(&entry.change.message_id) {
                                    if modified.contains(uid) {
                                        // Adopt server state, but
                                        // never roll modseq/flags
                                        // back on a stale record.
                                        apply_server_flags(msg, *flags, *new_modseq);
                                    } else if new_modseq
                                        .is_some_and(|new| msg.modseq.is_none_or(|old| new > old))
                                    {
                                        msg.modseq = *new_modseq;
                                    }
                                }
                            }
                        }
                        for entry in chunk {
                            if modified.contains(&entry.uid) {
                                report.conflicts += 1;
                                report.errors.push(format!(
                                    "flag edit in {folder} for message {} conflicted: another client changed it since the last sync; server state adopted, local edit stays pending for the next cycle",
                                    entry.change.message_id
                                ));
                            } else {
                                report.flags_pushed += 1;
                                done_flag_ids.push(entry.change.message_id.clone());
                            }
                        }
                    }
                    Some((_, _, Some(MailError::Unsupported(_)))) | None => {
                        match client.store_flags_set(&uid_set, &add, &remove) {
                            Ok(()) => {
                                report.flags_pushed += chunk.len();
                                done_flag_ids
                                    .extend(chunk.iter().map(|e| e.change.message_id.clone()));
                            }
                            Err(e) => {
                                report.failed += chunk.len();
                                report.errors.push(format!("flag edit in {folder}: {e}"));
                            }
                        }
                    }
                    Some((_, _, Some(e))) => {
                        report.failed += chunk.len();
                        report.errors.push(format!("flag edit in {folder}: {e}"));
                    }
                }
            }
        }
    }
    if !done_flag_ids.is_empty() || !drop_flag_ids.is_empty() {
        store.pending_flag_changes.retain(|c| {
            c.account_id != account_id
                || !(done_flag_ids.contains(&c.message_id) || drop_flag_ids.contains(&c.message_id))
        });
    }
    // Conflicted entries adopted server flags above; their
    // still-pending local delta stays visible on top.
    if report.conflicts > 0 {
        store.reapply_pending_flag_changes();
    }

    // ---- permanent deletions ----
    let pending: Vec<PendingExpunge> = store
        .pending_expunges
        .iter()
        .filter(|e| e.account_id == account_id)
        .cloned()
        .collect();
    if pending.is_empty() {
        return report;
    }
    if client.capabilities.is_empty() {
        let _ = client.capability();
    }
    let mut groups: Vec<(String, Vec<PendingExpunge>)> = Vec::new();
    for entry in pending {
        let folder = exact_remote_name(&entry.remote_folder, remote_folders);
        match groups.iter_mut().find(|(f, _)| *f == folder) {
            Some((_, group)) => group.push(entry),
            None => groups.push((folder, vec![entry])),
        }
    }
    let mut done: Vec<PendingExpunge> = Vec::new();
    for (folder, group) in groups {
        if !client.supports_uidplus() {
            report.failed += group.len();
            report.errors.push(format!(
                "permanent deletion in {folder}: server does not advertise \
                 UIDPLUS; refusing a plain EXPUNGE that would also remove \
                 other clients' deleted mail ({} deletion(s) stay pending)",
                group.len()
            ));
            continue;
        }
        let info = match client.select(&folder) {
            Ok(info) => info,
            Err(e) => {
                report.failed += group.len();
                report
                    .errors
                    .push(format!("permanent deletion in {folder}: {e}"));
                continue;
            }
        };
        let (ready, mismatched): (Vec<PendingExpunge>, Vec<PendingExpunge>) = group
            .into_iter()
            .partition(|e| validity_matches(e.uid_validity, info.uid_validity));
        if !mismatched.is_empty() {
            report.dropped += mismatched.len();
            report.errors.push(format!(
                "permanent deletion in {folder}: UIDVALIDITY changed since \
                 sync; {} deletion(s) dropped rather than expunging the \
                 wrong mail (the old server copy is gone with the old \
                 validity)",
                mismatched.len()
            ));
            done.extend(mismatched);
        }
        let deleted = Flags {
            deleted: true,
            ..Flags::default()
        };
        for chunk in ready.chunks(200) {
            let uids: Vec<u64> = chunk.iter().map(|e| e.uid).collect();
            let uid_set = compact_uid_set(&uids).unwrap_or_else(|| {
                uids.iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            });
            let attempt = client
                .command(
                    &format!("UID STORE {uid_set} +FLAGS {}", flags_to_imap(&deleted)),
                    None,
                )
                .and_then(|_| client.uid_expunge(&uid_set));
            match attempt {
                Ok(_) => {
                    report.expunges_pushed += chunk.len();
                    done.extend(chunk.iter().cloned());
                }
                Err(e) => {
                    report.failed += chunk.len();
                    report
                        .errors
                        .push(format!("permanent deletion in {folder}: {e}"));
                }
            }
        }
    }
    if !done.is_empty() {
        store
            .pending_expunges
            .retain(|e| e.account_id != account_id || !done.contains(e));
    }
    report
}

/// Import the newest `limit` messages of one selected folder,
/// reconciling against what is already local:
///
/// - UIDVALIDITY change: stale `imap:` labels are stripped and
///   messages re-matched by Message-ID (never duplicated, never
///   deleted on a validity change alone).
/// - Expunge reconciliation: a local message whose labelled UID
///   no longer exists on the server was deleted/moved by
///   another client and is removed locally. Messages without a
///   label for this folder (locally filed Sent copies, drafts)
///   are never touched.
/// - Flag refresh: QRESYNC (RFC 7162) SELECT when the server
///   supports it and a UIDVALIDITY + modseq are on file (its
///   `VANISHED (EARLIER)` also removes expunged local copies,
///   and its flag FETCH replaces the refresh below), else
///   CONDSTORE (`ENABLE CONDSTORE` when offered, falling back
///   to `SELECT (CONDSTORE)` on refusal) `CHANGEDSINCE`, else
///   one batched header FETCH
///   per 50 known UIDs (not one round trip each). A QRESYNC
///   refusal falls back to CONDSTORE/plain SELECT; a network
///   failure does not (connection state would be unknown).
///   The UID SEARCH below still runs for the new-mail window
///   and as expunge reconciliation for anything QRESYNC did
///   not cover (e.g. UIDs never labelled locally).
/// - New UIDs in the window are fetched in full; Message-ID
///   dedupe attaches the label to the existing copy.
#[allow(clippy::too_many_arguments)]
fn sync_one_folder<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut ImapClient<T>,
    remote: &RemoteFolder,
    local_id: &str,
    now_unix: i64,
    limit: usize,
    report: &mut SyncReport,
) -> MailResult<()> {
    let prior = store
        .folder_sync
        .iter()
        .find(|f| f.account_id == account_id && f.remote_folder.eq_ignore_ascii_case(&remote.name))
        .cloned();
    // QRESYNC needs the prior validity + modseq and the UIDs
    // held locally under that validity, all before SELECT.
    let qresync_params = match (
        client.supports_qresync(),
        prior.as_ref().and_then(|f| f.uid_validity),
        prior.as_ref().and_then(|f| f.highest_modseq),
    ) {
        (true, Some(uid_validity), Some(modseq)) if uid_validity > 0 && modseq > 0 => {
            let validity = uid_validity.to_string();
            let held: Vec<u64> = store
                .messages
                .iter()
                .filter(|m| m.account_id == account_id && m.folder_id == local_id)
                .flat_map(|m| m.labels.iter())
                .filter_map(|label| parse_imap_label(label, remote))
                .filter(|(label_validity, _)| *label_validity == validity)
                .map(|(_, uid)| uid)
                .collect();
            Some(QresyncParams {
                uid_validity,
                modseq,
                known_uids: compact_uid_set(&held),
            })
        }
        _ => None,
    };
    let mut qresync: Option<QresyncSelect> = None;
    let info = match &qresync_params {
        Some(params) => match client.select_qresync(&remote.name, params) {
            Ok(selected) => {
                let info = selected.info.clone();
                qresync = Some(selected);
                report.qresync_folders += 1;
                info
            }
            // Server-side refusal (ENABLE/SELECT NO or BAD, or
            // QRESYNC not actually offered): the connection is
            // still usable, so fall back honestly. Io/Protocol
            // errors propagate: retrying on a dead or desynced
            // connection would only mask the failure.
            Err(MailError::Server(_) | MailError::Unsupported(_) | MailError::NotConfigured(_)) => {
                if client.supports_condstore() {
                    client.select_condstore(&remote.name)?
                } else {
                    client.select(&remote.name)?
                }
            }
            Err(e) => return Err(e),
        },
        None if client.supports_condstore() => {
            // Prefer connection-wide ENABLE CONDSTORE (plain
            // SELECT then reports HIGHESTMODSEQ and IDLE/FETCH
            // carry MODSEQ); a server refusal falls back to the
            // per-folder SELECT (CONDSTORE) parameter. Io /
            // protocol errors propagate: the connection state
            // would be unknown.
            match client.enable_condstore() {
                Ok(()) => client.select(&remote.name)?,
                Err(
                    MailError::Server(_) | MailError::Unsupported(_) | MailError::NotConfigured(_),
                ) => client.select_condstore(&remote.name)?,
                Err(e) => return Err(e),
            }
        }
        None => client.select(&remote.name)?,
    };
    if info.highest_modseq.is_some() {
        report.condstore_folders += 1;
    }
    if info.nomodseq {
        report.nomodseq_folders += 1;
    }
    if remote.kind == FolderKind::Inbox {
        report.inbox_exists = info.exists;
        report.uid_validity = info.uid_validity;
    }
    let validity = info.uid_validity.map(|v| v.to_string()).unwrap_or_default();
    // VANISHED/flag records are only trusted when the validity
    // the server just reported is the one QRESYNC was asked
    // about; on a mismatch they are dropped and the SEARCH
    // reconciliation below does the work.
    let qresync = qresync.filter(|_| {
        qresync_params
            .as_ref()
            .is_some_and(|params| info.uid_validity == Some(params.uid_validity))
    });

    // UIDVALIDITY changed since the labels were written (or a
    // legacy store has labels from another validity): strip the
    // stale labels so UIDs are never trusted across validities.
    // This covers copies filed into other local folders too
    // (a pending offline move): leaving their stale label in
    // place would make the move push fail on validity mismatch
    // forever and the import guard block the server copy
    // forever. Stripped copies are re-matched by Message-ID in
    // the import below and re-labelled under the new validity,
    // so the pending move can then proceed against the new
    // UID. Their per-message modseq belongs to the old validity
    // epoch and is cleared with the label.
    let validity_changed = matches!(
        (prior.as_ref().and_then(|f| f.uid_validity), info.uid_validity),
        (Some(before), Some(now)) if before != now
    );
    let mut stripped_ids: Vec<String> = Vec::new();
    if !validity.is_empty() {
        for msg in store
            .messages
            .iter_mut()
            .filter(|m| m.account_id == account_id)
        {
            let before = msg.labels.len();
            msg.labels
                .retain(|label| match parse_imap_label(label, remote) {
                    Some((label_validity, _)) => label_validity == validity,
                    None => true,
                });
            if msg.labels.len() != before {
                msg.modseq = None;
                stripped_ids.push(msg.id.clone());
            }
        }
        if validity_changed || !stripped_ids.is_empty() {
            report.validity_changed_folders += 1;
        }
    }

    if info.nomodseq {
        // No permanent modseqs here: stored per-message values
        // are meaningless and must not drive UNCHANGEDSINCE.
        for msg in store
            .messages
            .iter_mut()
            .filter(|m| m.account_id == account_id && m.folder_id == local_id)
        {
            msg.modseq = None;
        }
    }
    let mut uids = client.search(&ImapSearch::default())?;
    // UID 0 is never a real message (RFC 3501 nz-number); a
    // hostile/buggy SEARCH must not create a label for it.
    uids.retain(|uid| *uid > 0);
    uids.sort_unstable();
    uids.dedup();
    let server_uids: std::collections::HashSet<u64> = uids.iter().copied().collect();
    let take_from = uids.len().saturating_sub(limit.max(1));
    let window: Vec<u64> = uids[take_from..].to_vec();

    // Known local copies by UID (labels for this folder only).
    // Duplicate local copies of one UID (duplicate delivery,
    // a restored backup) are all tracked: expunge/flag
    // reconciliation that only saw one copy would leave the
    // other resurrecting deleted mail forever.
    fn build_known(
        store: &MailStore,
        account_id: &str,
        local_id: &str,
        remote: &RemoteFolder,
    ) -> std::collections::HashMap<u64, Vec<usize>> {
        let mut known: std::collections::HashMap<u64, Vec<usize>> =
            std::collections::HashMap::new();
        for (pos, msg) in store.messages.iter().enumerate() {
            if msg.account_id != account_id || msg.folder_id != local_id {
                continue;
            }
            for label in &msg.labels {
                if let Some((_, uid)) = parse_imap_label(label, remote) {
                    if uid > 0 {
                        known.entry(uid).or_default().push(pos);
                    }
                }
            }
        }
        known
    }
    let mut known = build_known(store, account_id, local_id, remote);

    // QRESYNC VANISHED (EARLIER): remove those local copies by
    // stable UID now; the SEARCH reconciliation below then
    // only catches anything QRESYNC did not cover, so nothing
    // is double-counted.
    if let Some(selected) = &qresync {
        if !selected.vanished_earlier.is_empty() {
            let gone: std::collections::HashSet<String> = selected
                .vanished_earlier
                .iter()
                .filter_map(|uid| known.get(uid))
                .flatten()
                .map(|pos| store.messages[*pos].id.clone())
                .collect();
            if !gone.is_empty() {
                let before = store.messages.len();
                store.messages.retain(|m| !gone.contains(&m.id));
                report.removed += before - store.messages.len();
                known = build_known(store, account_id, local_id, remote);
            }
        }
        // QRESYNC flag FETCH records are the flag refresh for
        // this cycle (see the skip below).
        for (uid, flags, modseq) in &selected.flag_changes {
            if let Some(positions) = known.get(uid) {
                let mut changed = false;
                for pos in positions {
                    changed |= apply_server_flags(&mut store.messages[*pos], *flags, *modseq);
                }
                if changed {
                    report.flags_refreshed += 1;
                }
            }
        }
    }

    // Expunge reconciliation: labelled UIDs the server no
    // longer has are gone. Collect message ids first; indices
    // shift on removal.
    let vanished: std::collections::HashSet<String> = known
        .iter()
        .filter(|(uid, _)| !server_uids.contains(uid))
        .flat_map(|(_, positions)| positions.iter())
        .map(|pos| store.messages[*pos].id.clone())
        .collect();
    if !vanished.is_empty() {
        let before = store.messages.len();
        store.messages.retain(|m| !vanished.contains(&m.id));
        report.removed += before - store.messages.len();
        known = build_known(store, account_id, local_id, remote);
    }

    let existing_window: Vec<u64> = window
        .iter()
        .copied()
        .filter(|uid| known.contains_key(uid))
        .collect();
    report.already_present += existing_window.len();

    // Flag refresh for the known window. Skipped when QRESYNC
    // already delivered every flag change since the prior
    // modseq during SELECT.
    if qresync.is_none() && !existing_window.is_empty() {
        let prior_modseq = prior.as_ref().and_then(|p| p.highest_modseq);
        let condstore_done = match (client.supports_condstore(), prior_modseq) {
            // [NOMODSEQ]: CHANGEDSINCE would be rejected; the
            // batched header FETCH below is the honest fallback.
            (true, Some(modseq)) if !info.nomodseq => {
                let uid_set = existing_window
                    .iter()
                    .map(|u| u.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                match client.fetch_changed_since(&uid_set, modseq) {
                    Ok(changed) => {
                        for (uid, flags, modseq) in changed {
                            if let Some(positions) = known.get(&uid) {
                                let mut any = false;
                                for pos in positions {
                                    any |= apply_server_flags(
                                        &mut store.messages[*pos],
                                        flags,
                                        modseq,
                                    );
                                }
                                if any {
                                    report.flags_refreshed += 1;
                                }
                            }
                        }
                        true
                    }
                    // A CONDSTORE failure must not lose the flag
                    // sync: fall through to batched headers.
                    Err(_) => false,
                }
            }
            _ => false,
        };
        if !condstore_done {
            // UID reuse inside one validity (hostile/buggy
            // server reassigning a UID to a different message):
            // the header Message-ID no longer matches the local
            // copy, so that copy is gone from the server in
            // every sense that matters. Remove it and let the
            // import below fetch the message now holding the
            // UID, instead of showing the old body forever.
            // (The CONDSTORE/QRESYNC paths carry no Message-ID,
            // so reuse there is only caught on a header cycle;
            // see GAPS.md.)
            let mut reused: Vec<u64> = Vec::new();
            for chunk in existing_window.chunks(50) {
                let uid_set = chunk
                    .iter()
                    .map(|u| u.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                if let Ok(headers) = client.fetch_headers(&uid_set) {
                    for header in headers {
                        if let Some(uid) = header.uid {
                            if let Some(positions) = known.get(&uid) {
                                let mismatch =
                                    header.parsed.message_id.as_deref().is_some_and(|mid| {
                                        positions.iter().all(|pos| {
                                            store.messages[*pos]
                                                .message_id_header
                                                .as_deref()
                                                .is_some_and(|held| held != mid)
                                        })
                                    });
                                if mismatch {
                                    reused.push(uid);
                                    continue;
                                }
                                let mut any = false;
                                for pos in positions {
                                    any |= apply_server_flags(
                                        &mut store.messages[*pos],
                                        header.flags,
                                        header.modseq,
                                    );
                                }
                                if any {
                                    report.flags_refreshed += 1;
                                }
                            }
                        }
                    }
                }
            }
            if !reused.is_empty() {
                let gone: std::collections::HashSet<String> = reused
                    .iter()
                    .filter_map(|uid| known.get(uid))
                    .flatten()
                    .map(|pos| store.messages[*pos].id.clone())
                    .collect();
                let before = store.messages.len();
                store.messages.retain(|m| !gone.contains(&m.id));
                report.removed += before - store.messages.len();
                known = build_known(store, account_id, local_id, remote);
            }
        }
    }

    // Import new UIDs in the window.
    for uid in &window {
        if known.contains_key(uid) {
            continue;
        }
        // Pending permanent deletion: the user deleted this
        // server copy locally and the expunge has not landed
        // yet (offline, or no UIDPLUS). Importing it would
        // resurrect mail the user already deleted for good.
        let pending_expunge = store.pending_expunges.iter().any(|e| {
            e.account_id == account_id
                && e.uid == *uid
                && same_remote_folder(&e.remote_folder, &remote.name, remote.kind)
                && match (e.uid_validity, info.uid_validity) {
                    (Some(expected), Some(actual)) => expected == actual,
                    _ => true,
                }
        });
        if pending_expunge {
            report.already_present += 1;
            continue;
        }
        let Some(message) = client.fetch_message(*uid)? else {
            continue;
        };
        let label = imap_label(remote, info.uid_validity, *uid);
        let flags = message.flags;
        if let Some(mid) = &message.parsed.message_id {
            if let Some(pos) = store.messages.iter().position(|m| {
                m.account_id == account_id
                    && m.folder_id == local_id
                    && m.message_id_header.as_deref() == Some(mid.as_str())
            }) {
                // Same message already local (validity change or
                // locally filed copy): attach the server label
                // and refresh flags instead of duplicating.
                if !store.messages[pos].labels.contains(&label) {
                    store.messages[pos].labels.push(label);
                }
                apply_server_flags(&mut store.messages[pos], flags, message.modseq);
                report.already_present += 1;
                continue;
            }
            // Cross-folder re-match after a UIDVALIDITY change:
            // the copy was filed locally (pending offline move)
            // and its stale label was stripped above. Attach
            // the new-validity label to that filed copy instead
            // of importing a duplicate here; the move push next
            // cycle then acts on the new UID. Only copies
            // stripped this cycle qualify, so a legitimately
            // separate copy of the same Message-ID in another
            // folder is never stolen.
            if let Some(pos) = store.messages.iter().position(|m| {
                m.account_id == account_id
                    && m.folder_id != local_id
                    && stripped_ids.contains(&m.id)
                    && m.message_id_header.as_deref() == Some(mid.as_str())
            }) {
                if !store.messages[pos].labels.contains(&label) {
                    store.messages[pos].labels.push(label);
                }
                report.already_present += 1;
                continue;
            }
            // Pending local move: the same Message-ID sits in
            // another local folder carrying this folder's sync
            // label (filed/trashed locally, push failed or not
            // yet run). Importing the server copy here would
            // resurrect it beside the filed copy; skip it and
            // let the move push settle the server state.
            let pending_elsewhere = store.messages.iter().any(|m| {
                m.account_id == account_id
                    && m.folder_id != local_id
                    && m.message_id_header.as_deref() == Some(mid.as_str())
                    && m.labels
                        .iter()
                        .any(|label| parse_imap_label(label, remote).is_some())
            });
            if pending_elsewhere {
                report.already_present += 1;
                continue;
            }
        }
        let modseq = message.modseq;
        let mut msg = message.parsed.into_message(account_id, local_id, now_unix);
        msg.flags = flags;
        msg.modseq = modseq;
        msg.labels.push(label);
        let new_id = store.add_message(msg);
        // Local rules run on newly imported mail only (never
        // retroactively on re-sync), matching desktop clients.
        let _ = apply_rules(store, &new_id);
        report.imported += 1;
    }

    // Persist incremental state for the next cycle.
    let state = crate::FolderSyncState {
        account_id: account_id.to_string(),
        remote_folder: remote.name.clone(),
        uid_validity: info
            .uid_validity
            .or(prior.as_ref().and_then(|p| p.uid_validity)),
        // [NOMODSEQ] clears any stale stored modseq: keeping it
        // would send a meaningless CHANGEDSINCE/QRESYNC token
        // next cycle. A UIDVALIDITY change starts a new modseq
        // epoch: the prior value must not be carried into it
        // (QRESYNC with the new validity and an old-epoch
        // modseq could skip real changes), so only a value the
        // server reported this cycle is stored. Within one
        // validity the stored value never regresses: a lower
        // HIGHESTMODSEQ is stale/hostile, and keeping the
        // higher value only ever asks for fewer changes than
        // the server already confirmed. A plain SELECT that
        // reported nothing keeps the prior value.
        highest_modseq: if info.nomodseq {
            None
        } else if validity_changed {
            info.highest_modseq
        } else {
            match (
                info.highest_modseq,
                prior.as_ref().and_then(|p| p.highest_modseq),
            ) {
                (Some(now), Some(before)) => Some(now.max(before)),
                (now, before) => now.or(before),
            }
        },
        last_uid: uids.last().copied().unwrap_or(0),
    };
    match store
        .folder_sync
        .iter_mut()
        .find(|f| f.account_id == account_id && f.remote_folder.eq_ignore_ascii_case(&remote.name))
    {
        Some(existing) => *existing = state,
        None => store.folder_sync.push(state),
    }
    Ok(())
}

// ---------------------------------------------------------------- attachment re-fetch

/// Largest decoded attachment body fetched on demand. Bodies
/// over the 10 MiB local-store cap are fetched transiently and
/// saved straight to disk, never stored; this cap (checked
/// against the declared size before any fetch, and again on
/// the decoded bytes) keeps a hostile or accidental giant part
/// from exhausting memory. Larger parts are refused honestly
/// instead of being silently truncated.
pub const MAX_REFETCH_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;
/// Encoded-side cap: base64 inflates by 4/3 plus CRLF, so this
/// admits any part whose decoded size is within the cap above.
const MAX_REFETCH_ENCODED_BYTES: usize = 96 * 1024 * 1024;
/// Partial-fetch chunk (`BODY.PEEK[section]<offset.length>`).
const REFETCH_CHUNK_BYTES: usize = 1024 * 1024;

/// Where a local message lives on the server, recovered from
/// its `imap:` sync label plus the persisted folder-sync state
/// (exact remote folder name; labels only keep it lowercased
/// outside the Inbox).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteAttachmentRef {
    pub remote_folder: String,
    pub uid: u64,
    pub uid_validity: Option<u64>,
}

/// Recover the server identity of `msg`, or `None` for local /
/// demo mail that was never imported from IMAP.
pub fn remote_attachment_ref(store: &MailStore, msg: &Message) -> Option<RemoteAttachmentRef> {
    // Candidate remote folders: every folder this account has
    // synced (exact names), plus INBOX for legacy labels written
    // before folder-sync state existed.
    let mut candidates: Vec<RemoteFolder> = store
        .folder_sync
        .iter()
        .filter(|f| f.account_id == msg.account_id)
        .map(|f| RemoteFolder {
            kind: if f.remote_folder.eq_ignore_ascii_case("INBOX") {
                FolderKind::Inbox
            } else {
                FolderKind::Custom
            },
            name: f.remote_folder.clone(),
            delimiter: None,
            attributes: Vec::new(),
            status: None,
        })
        .collect();
    candidates.push(RemoteFolder {
        name: "INBOX".to_string(),
        delimiter: None,
        attributes: Vec::new(),
        kind: FolderKind::Inbox,
        status: None,
    });
    // The message's current local folder, in case it was filed
    // locally after import and its label names that folder.
    if let Some(folder) = store.folder(&msg.folder_id) {
        candidates.push(RemoteFolder {
            name: folder.name.clone(),
            delimiter: None,
            attributes: Vec::new(),
            kind: folder.kind,
            status: None,
        });
    }
    for label in &msg.labels {
        for remote in &candidates {
            if let Some((validity, uid)) = parse_imap_label(label, remote) {
                return Some(RemoteAttachmentRef {
                    remote_folder: remote.name.clone(),
                    uid,
                    uid_validity: validity.parse::<u64>().ok(),
                });
            }
        }
        // Legacy non-Inbox label with no folder-sync state left:
        // `imap:<folder>:<validity>:<uid>` still names the folder
        // (lowercased; SELECT is attempted with it as-is and a
        // server NO is surfaced honestly).
        if let Some(rest) = label.strip_prefix("imap:") {
            let parts: Vec<&str> = rest.rsplitn(3, ':').collect();
            if parts.len() == 3 {
                if let (Ok(uid), validity) = (parts[0].parse::<u64>(), parts[1]) {
                    if !parts[2].is_empty()
                        && (validity.is_empty() || validity.chars().all(|c| c.is_ascii_digit()))
                    {
                        return Some(RemoteAttachmentRef {
                            remote_folder: parts[2].to_string(),
                            uid,
                            uid_validity: validity.parse::<u64>().ok(),
                        });
                    }
                }
            }
        }
    }
    None
}

/// Why this metadata-only attachment cannot be re-fetched, or
/// `None` when clicking it should fetch. Pure/local checks
/// only; network, auth and server failures surface at fetch
/// time. A missing MIME section is not a blocker for server
/// mail: it is discovered at fetch time (legacy imports).
pub fn attachment_refetch_blocker(
    store: &MailStore,
    msg: &Message,
    att: &Attachment,
) -> Option<String> {
    if att.has_data() {
        return Some("attachment bytes are already stored locally".into());
    }
    if att.size_bytes > MAX_REFETCH_ATTACHMENT_BYTES as u64 {
        return Some(format!(
            "{} is {} - over the {} MiB on-demand fetch cap, so it stays metadata only",
            att.filename,
            att.size_label(),
            MAX_REFETCH_ATTACHMENT_BYTES / (1024 * 1024)
        ));
    }
    // JMAP-synced attachments carry their blob id as a label
    // (Leap-23); the fetch path downloads that blob.
    if msg.labels.iter().any(|l| l.starts_with("jmap-blob:")) {
        return None;
    }
    if remote_attachment_ref(store, msg).is_none() {
        return Some(format!(
            "{} is metadata only ({} not stored locally) and no server copy is \
             recorded for this message, so there is nothing to fetch from",
            att.filename,
            att.size_label()
        ));
    }
    None
}

/// A metadata-only attachment body fetched on demand. The bytes
/// are transient: the caller saves them to disk; they are only
/// written back into the local store when they fit the store
/// cap (oversized parts stay metadata-only locally).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentRefetch {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub mime_section: String,
    pub remote_folder: String,
    pub uid: u64,
}

/// Re-fetch one metadata-only attachment as a single MIME part
/// over an already-authenticated IMAP client: EXAMINE the
/// message's remote folder (read-only; `BODY.PEEK` also never
/// marks mail read), verify UIDVALIDITY still matches the sync
/// label (a changed validity means the UID may name a different
/// message, so the fetch is refused), then
/// `UID FETCH <uid> (UID BODY.PEEK[<section>]<...>)` in partial
/// chunks and transfer-decode strictly. Mail imported before
/// sections were recorded is discovered with one full-message
/// fetch first, and the section/encoding are backfilled into
/// the store either way. Declared/decoded size caps are
/// enforced before and after the fetch; a size mismatch with
/// the stored metadata is an error, not a silent save.
pub fn refetch_attachment_with_client<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    message_id: &str,
    attachment_index: usize,
    client: &mut ImapClient<T>,
) -> MailResult<AttachmentRefetch> {
    refetch_attachment_chunked(
        store,
        account_id,
        message_id,
        attachment_index,
        client,
        REFETCH_CHUNK_BYTES,
    )
}

fn refetch_attachment_chunked<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    message_id: &str,
    attachment_index: usize,
    client: &mut ImapClient<T>,
    chunk_len: usize,
) -> MailResult<AttachmentRefetch> {
    let msg = store
        .message(message_id)
        .filter(|m| m.account_id == account_id)
        .cloned()
        .ok_or_else(|| MailError::InvalidInput(format!("unknown message {message_id}")))?;
    let att = msg
        .attachments
        .get(attachment_index)
        .cloned()
        .ok_or_else(|| {
            MailError::InvalidInput(format!("message has no attachment #{attachment_index}"))
        })?;
    if let Some(blocker) = attachment_refetch_blocker(store, &msg, &att) {
        return invalid(blocker);
    }
    let remote = remote_attachment_ref(store, &msg)
        .expect("blocker check above proved a remote reference exists");
    let info = client.examine(&remote.remote_folder)?;
    if let (Some(expected), Some(actual)) = (remote.uid_validity, info.uid_validity) {
        if expected != actual {
            return proto(format!(
                "UIDVALIDITY of {} changed ({expected} -> {actual}) since this message \
                 was synced; sync again before fetching attachments so the UID cannot \
                 name a different message",
                remote.remote_folder
            ));
        }
    }

    // Section + encoding: recorded at import, or discovered
    // from one full-message fetch for legacy imports.
    let (section, encoding) = match (&att.mime_section, &att.transfer_encoding) {
        (Some(section), encoding) if valid_mime_section(section) => {
            (section.clone(), encoding.clone())
        }
        _ => {
            let full = client.fetch_message(remote.uid)?.ok_or_else(|| {
                MailError::Protocol(format!(
                    "message UID {} no longer exists in {}",
                    remote.uid, remote.remote_folder
                ))
            })?;
            let discovered = full
                .parsed
                .attachments
                .iter()
                .find(|a| {
                    a.filename == att.filename
                        && (att.size_bytes == 0 || a.size_bytes == att.size_bytes)
                })
                .or_else(|| full.parsed.attachments.get(attachment_index))
                .cloned()
                .ok_or_else(|| {
                    MailError::Protocol(
                        "the server copy of this message has no matching attachment part".into(),
                    )
                })?;
            let section = discovered.mime_section.clone().ok_or_else(|| {
                MailError::Protocol(
                    "could not determine the attachment's MIME section on the server".into(),
                )
            })?;
            // Backfill so the next fetch goes straight to the part.
            if let Some(stored) = store
                .message_mut(message_id)
                .and_then(|m| m.attachments.get_mut(attachment_index))
            {
                *stored = stored
                    .clone()
                    .with_remote_part(&section, discovered.transfer_encoding.as_deref());
            }
            (section, discovered.transfer_encoding)
        }
    };

    let encoded = client
        .fetch_body_section_chunked(remote.uid, &section, MAX_REFETCH_ENCODED_BYTES, chunk_len)?
        .ok_or_else(|| {
            MailError::Protocol(format!(
                "server reported no part {section} for UID {} in {} (message may have \
                 been moved or expunged; sync again)",
                remote.uid, remote.remote_folder
            ))
        })?;
    let data = decode_transfer_bytes(&encoded, encoding.as_deref()).map_err(MailError::Protocol)?;
    if data.len() > MAX_REFETCH_ATTACHMENT_BYTES {
        return proto(format!(
            "fetched attachment is {} bytes, over the {} MiB re-fetch cap; not saved",
            data.len(),
            MAX_REFETCH_ATTACHMENT_BYTES / (1024 * 1024)
        ));
    }
    if att.size_bytes > 0 && data.len() as u64 != att.size_bytes {
        return proto(format!(
            "fetched attachment is {} bytes but the stored metadata says {}; \
             refusing to save a part that does not match (sync again)",
            data.len(),
            att.size_bytes
        ));
    }
    // Keep small bodies locally so the next click is instant;
    // oversized bodies stay metadata-only by design.
    if data.len() <= MAX_STORED_ATTACHMENT_BYTES {
        if let Some(stored) = store
            .message_mut(message_id)
            .and_then(|m| m.attachments.get_mut(attachment_index))
        {
            stored.data = data.clone();
            stored.size_bytes = data.len() as u64;
            *stored = stored
                .clone()
                .with_remote_part(&section, encoding.as_deref());
        }
    }
    Ok(AttachmentRefetch {
        filename: att.filename,
        content_type: att.content_type,
        data,
        mime_section: section,
        remote_folder: remote.remote_folder,
        uid: remote.uid,
    })
}

/// Production IMAP sync: connect (TLS per config), sync, log out.
/// The secret is supplied by the caller from the session/env
/// credential source at connect time and is never stored.
pub fn sync_account(
    store: &mut MailStore,
    account_id: &str,
    secret: &Secret,
    now_unix: i64,
) -> MailResult<SyncReport> {
    sync_account_auth_view(store, account_id, &AuthView::Password(secret), now_unix)
}

/// Like [`sync_account`], with password or XOAUTH2 auth.
pub fn sync_account_auth(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
) -> MailResult<SyncReport> {
    sync_account_auth_view(
        store,
        account_id,
        &AuthView::from_credential(auth),
        now_unix,
    )
}

fn sync_account_auth_view(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthView<'_>,
    now_unix: i64,
) -> MailResult<SyncReport> {
    let config = store
        .account(account_id)
        .ok_or_else(|| MailError::UnknownAccount(account_id.to_string()))?
        .imap
        .clone()
        .ok_or(MailError::NotConfigured(
            "no IMAP server configured for this account",
        ))?;
    if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
        acc.sync_state = SyncState::Connecting;
    }
    let mut client = match ImapClient::connect(&config) {
        Ok(c) => c,
        Err(e) => {
            if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
                acc.sync_state = match e {
                    MailError::Io(_) => SyncState::Offline,
                    _ => SyncState::Failed,
                };
            }
            return Err(e);
        }
    };
    let result = sync_with_client_auth_view(store, account_id, &mut client, auth, now_unix, 100);
    let _ = client.logout();
    result
}

/// Drain due outbox entries through an authenticated SMTP
/// client; sent mail moves Outbox -> Sent in the local store.
pub fn send_queued_with_client<T: Transport>(
    store: &mut MailStore,
    account_id: &str,
    client: &mut SmtpClient<T>,
    now_unix: i64,
) -> DrainReport {
    // Collect draft ids of entries that will be attempted so sent
    // ones can be moved after the drain removes them.
    let draft_by_id: std::collections::HashMap<String, String> = store
        .outbox_queue
        .iter()
        .map(|q| (q.id.clone(), q.draft_id.clone()))
        .collect();
    let report = drain_queue(&mut store.outbox_queue, account_id, now_unix, |entry| {
        client.send_with_options(
            &entry.envelope_from,
            &entry.recipients,
            &entry.raw_message,
            &entry.send_options,
        )
    });
    if let Some(sent_id) = store
        .system_folder(account_id, FolderKind::Sent)
        .map(|f| f.id.clone())
    {
        for sent in &report.sent_ids {
            if let Some(draft_id) = draft_by_id.get(sent) {
                let outbox_msg = format!("outbox-{draft_id}");
                if let Some(msg) = store.messages.iter_mut().find(|m| m.id == outbox_msg) {
                    msg.folder_id = sent_id.clone();
                    msg.flags.read = true;
                }
            }
        }
    }
    report
}

/// Production queued-send: connect + AUTH + drain. When nothing
/// is due this still verifies the connection only if asked via
/// `force_connect`; otherwise it is a no-op offline.
pub fn send_queued(
    store: &mut MailStore,
    account_id: &str,
    secret: &Secret,
    now_unix: i64,
) -> MailResult<DrainReport> {
    send_queued_auth_view(store, account_id, &AuthView::Password(secret), now_unix)
}

/// Like [`send_queued`], with password or XOAUTH2 auth.
pub fn send_queued_auth(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthCredential,
    now_unix: i64,
) -> MailResult<DrainReport> {
    send_queued_auth_view(
        store,
        account_id,
        &AuthView::from_credential(auth),
        now_unix,
    )
}

fn send_queued_auth_view(
    store: &mut MailStore,
    account_id: &str,
    auth: &AuthView<'_>,
    now_unix: i64,
) -> MailResult<DrainReport> {
    let account = store
        .account(account_id)
        .cloned()
        .ok_or_else(|| MailError::UnknownAccount(account_id.to_string()))?;
    let config = account.smtp.clone().ok_or(MailError::NotConfigured(
        "no SMTP server configured for this account",
    ))?;
    if !store
        .outbox_queue
        .iter()
        .any(|q| q.account_id == account_id && q.is_due(now_unix))
    {
        return Ok(DrainReport {
            deferred: store
                .outbox_queue
                .iter()
                .filter(|q| q.account_id == account_id && q.state == QueueState::Queued)
                .count(),
            ..DrainReport::default()
        });
    }
    let mut client = SmtpClient::connect(&config, &ehlo_domain_for(&account.email))?;
    auth.authenticate_smtp(&mut client, &config.username)?;
    let report = send_queued_with_client(store, account_id, &mut client, now_unix);
    client.quit();
    Ok(report)
}

/// One-shot SMTP submission of a single message (connect, AUTH,
/// send, QUIT). Compose normally goes through the offline queue
/// instead so mail survives being offline.
pub fn send_message(
    config: &ServerConfig,
    secret: &Secret,
    msg: &OutgoingMessage,
) -> MailResult<SmtpReceipt> {
    send_message_auth_view(config, &AuthView::Password(secret), msg)
}

/// Like [`send_message`], with password or XOAUTH2 auth.
pub fn send_message_auth(
    config: &ServerConfig,
    auth: &AuthCredential,
    msg: &OutgoingMessage,
) -> MailResult<SmtpReceipt> {
    send_message_auth_view(config, &AuthView::from_credential(auth), msg)
}

fn send_message_auth_view(
    config: &ServerConfig,
    auth: &AuthView<'_>,
    msg: &OutgoingMessage,
) -> MailResult<SmtpReceipt> {
    let mut client = SmtpClient::connect(config, &ehlo_domain_for(&msg.from.email))?;
    auth.authenticate_smtp(&mut client, &config.username)?;
    let receipt = client.send_outgoing(msg);
    client.quit();
    receipt
}

// ---------------------------------------------------------------- mock-server tests
// No real account, host, or credential is used anywhere below:
// servers are loopback sockets scripted in-process, passwords are
// obvious fakes, and the test transport simulates the STARTTLS
// upgrade by flipping its encrypted flag (the real upgrade runs
// the foundation TLS handshake and needs a TLS server fixture).

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// Loopback transport; `start_tls` simulates a completed
    /// upgrade so protocol logic can be tested without certs.
    struct MockTransport {
        tcp: TcpStream,
        encrypted: bool,
    }
    impl Read for MockTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.tcp.read(buf)
        }
    }
    impl Write for MockTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tcp.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.tcp.flush()
        }
    }
    impl Transport for MockTransport {
        fn is_encrypted(&self) -> bool {
            self.encrypted
        }
        fn set_read_timeout(&mut self, timeout: Option<Duration>) -> MailResult<()> {
            self.tcp.set_read_timeout(timeout).map_err(MailError::Io)
        }
        fn start_tls(&mut self, _host: &str) -> MailResult<()> {
            self.encrypted = true;
            Ok(())
        }
    }

    type Transcript = Arc<Mutex<Vec<String>>>;

    /// Spawn a one-connection mock server. `handler` receives the
    /// buffered reader/writer and the shared transcript of every
    /// line the client sent.
    fn mock_server<F>(handler: F) -> (u16, Transcript, thread::JoinHandle<()>)
    where
        F: FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let transcript: Transcript = Arc::new(Mutex::new(Vec::new()));
        let t2 = transcript.clone();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            handler(&mut reader, &mut writer, &t2);
        });
        (port, transcript, handle)
    }

    fn send(w: &mut TcpStream, s: &str) {
        w.write_all(s.as_bytes()).unwrap();
        w.flush().unwrap();
    }
    fn recv(r: &mut BufReader<TcpStream>, t: &Transcript) -> String {
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let line = line.trim_end_matches(['\r', '\n']).to_string();
        t.lock().unwrap().push(line.clone());
        line
    }
    fn tag_of(line: &str) -> &str {
        line.split_whitespace().next().unwrap_or("a000")
    }
    fn connect_mock(port: u16, encrypted: bool) -> MockTransport {
        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        MockTransport { tcp, encrypted }
    }

    const HEADER_BLOCK: &str = "From: Maya Chen <maya@example.com>\r\n\
        To: demo@crabby.local\r\n\
        Subject: Quarterly report\r\n\
        Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
        Message-ID: <msg-42@example.com>\r\n";
    const FULL_MSG: &str = "From: Maya Chen <maya@example.com>\r\n\
        To: demo@crabby.local\r\n\
        Subject: Quarterly report\r\n\
        Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
        Message-ID: <msg-42@example.com>\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        \r\n\
        Hello (with parens) and a line\r\n\
        .dot-leading body line\r\n\
        Bye\r\n";

    /// Generic IMAP responder keyed on the command verb, so tests
    /// can drive any client sequence. `auth_ok=false` echoes the
    /// password back in the NO reply (hostile server) to prove
    /// error scrubbing.
    fn imap_handler(
        auth_ok: bool,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(
                w,
                "* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] mock ready\r\n",
            );
            let mut tls = false;
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    if tls {
                        send(
                            w,
                            "* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=XOAUTH2 SASL-IR IDLE UIDPLUS\r\n",
                        );
                    } else {
                        send(w, "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n");
                    }
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" STARTTLS") {
                    tls = true;
                    send(w, &format!("{tag} OK begin TLS\r\n"));
                } else if upper.contains(" LOGIN") {
                    if auth_ok {
                        send(w, &format!("{tag} OK [CAPABILITY IMAP4rev1] logged in\r\n"));
                    } else {
                        // Hostile echo: password is last quoted arg.
                        send(w, &format!("{tag} NO bad password in: {line}\r\n"));
                        return;
                    }
                } else if upper.contains(" LIST ") {
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                    send(w, "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"\r\n");
                    send(w, "* LIST (\\HasChildren) \"/\" \"Projects\"\r\n");
                    send(w, "* LIST (\\HasNoChildren \\Junk) \"/\" \"Spam\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" SELECT") || upper.contains(" EXAMINE") {
                    send(w, "* 2 EXISTS\r\n* 1 RECENT\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, "* OK [UIDNEXT 43] next\r\n");
                    send(
                        w,
                        "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n",
                    );
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UID SEARCH") {
                    send(w, "* SEARCH 41 42\r\n");
                    send(w, &format!("{tag} OK search done\r\n"));
                } else if upper.contains("UID FETCH") && upper.contains("HEADER.FIELDS") {
                    send(
                        w,
                        &format!(
                            "* 2 FETCH (UID 42 FLAGS (\\Seen \\Flagged) RFC822.SIZE {} \
                             INTERNALDATE \"15-Dec-2026 10:00:00 +0000\" \
                             BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID \
                             IN-REPLY-TO REFERENCES)] {{{}}}\r\n",
                            FULL_MSG.len(),
                            HEADER_BLOCK.len()
                        ),
                    );
                    send(w, HEADER_BLOCK);
                    send(w, ")\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains("UID FETCH") {
                    send(
                        w,
                        &format!(
                            "* 2 FETCH (UID 42 FLAGS (\\Flagged) RFC822.SIZE {} \
                             BODY[] {{{}}}\r\n",
                            FULL_MSG.len(),
                            FULL_MSG.len()
                        ),
                    );
                    send(w, FULL_MSG);
                    send(w, ")\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains("UID STORE") {
                    send(w, "* 2 FETCH (UID 42 FLAGS (\\Seen \\Flagged))\r\n");
                    send(w, &format!("{tag} OK store done\r\n"));
                } else if upper.contains(" APPEND") {
                    let n: usize = line
                        .rsplit('{')
                        .next()
                        .and_then(|x| x.trim_end_matches('}').parse().ok())
                        .unwrap_or(0);
                    send(w, "+ ready for literal\r\n");
                    let mut buf = vec![0u8; n + 2];
                    use std::io::Read as _;
                    let _ = r.read_exact(&mut buf);
                    t.lock()
                        .unwrap()
                        .push(format!("APPEND> {}", String::from_utf8_lossy(&buf)));
                    send(w, &format!("{tag} OK [APPENDUID 777 99] append done\r\n"));
                } else if upper.contains(" IDLE") {
                    send(w, "+ idling\r\n");
                    send(w, "* 3 EXISTS\r\n");
                    let done = recv(r, t);
                    assert_eq!(done, "DONE");
                    send(w, &format!("{tag} OK idle done\r\n"));
                } else if upper.contains("AUTHENTICATE XOAUTH2") {
                    if line.contains("dXNlcj1yZWplY3RAZXhhbXBs") {
                        send(w, "+ eyJzdGF0dXMiOiI0MDEifQ==\r\n");
                        let _empty = recv(r, t);
                        send(w, &format!("{tag} NO [AUTHENTICATIONFAILED] bad token\r\n"));
                    } else {
                        send(w, &format!("{tag} OK authenticated\r\n"));
                    }
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else if upper.contains(" NOOP") {
                    send(w, &format!("{tag} OK noop\r\n"));
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    #[test]
    fn imap_full_flow_over_starttls() {
        let (port, transcript, server) = mock_server(imap_handler(true));
        let mut client = ImapClient::new(connect_mock(port, false)).unwrap();
        assert!(!client.is_encrypted());
        client.start_tls("imap.example.com").unwrap();
        assert!(client.is_encrypted());
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        assert_eq!(client.state(), &ConnectionState::Connected);

        let folders = client.list_folders().unwrap();
        assert_eq!(folders.len(), 4);
        assert_eq!(folders[0].kind, FolderKind::Inbox);
        assert_eq!(folders[1].kind, FolderKind::Sent);
        assert_eq!(folders[2].kind, FolderKind::Custom);
        assert_eq!(folders[3].kind, FolderKind::Spam);
        assert_eq!(folders[0].delimiter.as_deref(), Some("/"));

        let info = client.select("INBOX").unwrap();
        assert_eq!(info.exists, 2);
        assert_eq!(info.uid_validity, Some(777));
        assert_eq!(info.uid_next, Some(43));
        assert_eq!(client.state(), &ConnectionState::Selected("INBOX".into()));

        let uids = client
            .search(&ImapSearch {
                unseen_only: true,
                from_contains: Some("maya \"quoted\"".into()),
                ..ImapSearch::default()
            })
            .unwrap();
        assert_eq!(uids, vec![41, 42]);

        let headers = client.fetch_headers("42").unwrap();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].uid, Some(42));
        assert!(headers[0].flags.read && headers[0].flags.flagged);
        assert_eq!(headers[0].parsed.subject, "Quarterly report");
        assert_eq!(
            headers[0].parsed.from.as_ref().unwrap().email,
            "maya@example.com"
        );
        assert_eq!(
            headers[0].parsed.message_id.as_deref(),
            Some("msg-42@example.com")
        );

        let full = client.fetch_message(42).unwrap().unwrap();
        assert!(full.parsed.body_text.contains("Hello (with parens)"));
        assert!(full.parsed.body_text.contains(".dot-leading"));
        assert!(full.flags.flagged && !full.flags.read);

        let flags = client
            .store_flags(
                42,
                &Flags {
                    read: true,
                    ..Flags::default()
                },
                &Flags::default(),
            )
            .unwrap()
            .unwrap();
        assert!(flags.read && flags.flagged);

        client.noop().unwrap();
        client.logout().unwrap();
        assert_eq!(client.state(), &ConnectionState::Disconnected);
        server.join().unwrap();

        let sent = transcript.lock().unwrap().join("\n");
        // Search term was quoted+escaped, not injected.
        assert!(
            sent.contains("UNSEEN FROM \"maya \\\"quoted\\\"\""),
            "{sent}"
        );
        assert!(sent.contains("UID STORE 42 +FLAGS (\\Seen)"), "{sent}");
        assert!(sent.contains("BODY.PEEK[]"), "{sent}");
    }

    #[test]
    fn imap_login_refused_on_plaintext_before_any_bytes() {
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1 LOGINDISABLED] mock\r\n");
            // Client must not send LOGIN; it will just disconnect.
            let _ = recv(r, t);
        });
        let mut client = ImapClient::new(connect_mock(port, false)).unwrap();
        let err = client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap_err();
        assert!(matches!(err, MailError::InsecureTransport(_)), "{err}");
        drop(client);
        server.join().unwrap();
        assert!(
            transcript.lock().unwrap().iter().all(|l| l.is_empty()),
            "no command (and no password) may cross plaintext"
        );
    }

    #[test]
    fn imap_auth_failure_scrubs_echoed_secret() {
        let (port, _t, server) = mock_server(imap_handler(false));
        let mut client = ImapClient::new(connect_mock(port, false)).unwrap();
        client.start_tls("imap.example.com").unwrap();
        let secret = Secret::new("fake-password-123");
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        let err = client.login("demo@crabby.local", &secret).unwrap_err();
        assert!(matches!(err, MailError::AuthFailed(_)), "{err}");
        assert!(
            !err.to_string().contains("fake-password-123"),
            "error leaked secret: {err}"
        );
        server.join().unwrap();
    }

    #[test]
    fn imap_oversized_literal_rejected_without_reading_it() {
        let (port, _t, server) = mock_server(|r, w, t| {
            send(w, "* OK mock\r\n");
            let line = recv(r, t);
            let tag = tag_of(&line).to_string();
            send(w, "* 1 FETCH (UID 1 BODY[] {999999999}\r\n");
            // Client should error on the cap, not wait for bytes.
            let _ = tag;
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let err = client.fetch_message(1).unwrap_err();
        assert!(err.to_string().contains("cap"), "{err}");
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn sync_imports_dedupes_and_creates_folders() {
        let (port, _t, server) = mock_server(imap_handler(true));
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@crabby.local");
        store.accounts[0].imap = Some(ServerConfig {
            host: "imap.example.com".into(),
            port: 993,
            tls: TlsMode::ImplicitTls,
            username: "demo@crabby.local".into(),
        });
        let mut client = ImapClient::new(connect_mock(port, false)).unwrap();
        client.start_tls("imap.example.com").unwrap();
        let report = sync_with_client(
            &mut store,
            &acc,
            &mut client,
            &Secret::new("fake-password-123"),
            1_700_000_000,
            100,
        )
        .unwrap();
        assert_eq!(report.folders_seen, 4);
        assert_eq!(report.folders_created, 1, "only Projects is new");
        assert_eq!(
            report.folders_synced, 4,
            "every folder syncs, not just Inbox"
        );
        assert!(
            report.folder_errors.is_empty(),
            "{:?}",
            report.folder_errors
        );
        // SEARCH returns 41 and 42 per folder; the mock serves
        // the same message for both, so per-folder Message-ID
        // dedupe keeps one copy in each of the four folders.
        assert_eq!(report.imported, 4);
        assert_eq!(report.already_present, 4);
        assert_eq!(store.accounts[0].sync_state, SyncState::Connected);
        let inbox = store.system_folder(&acc, FolderKind::Inbox).unwrap();
        let msgs = store.folder_messages(&inbox.id);
        assert_eq!(msgs.len(), 1);
        let sent = store.system_folder(&acc, FolderKind::Sent).unwrap();
        assert_eq!(store.folder_messages(&sent.id).len(), 1);
        assert_eq!(msgs[0].subject, "Quarterly report");
        assert!(msgs[0].labels.iter().any(|l| l == "imap:777:41"));
        client.logout().unwrap();
        server.join().unwrap();
        // Persisted store must not contain the password anywhere.
        assert!(!store.serialize().contains("fake-password-123"));
    }

    // ---------------- SMTP mock ----------------

    /// SMTP responder. `auth_plain=false` advertises only LOGIN.
    /// Captures DATA payload lines into the transcript prefixed
    /// with "DATA> ".
    fn smtp_handler(
        auth_plain: bool,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            let mut authed = false;
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    send(w, "250-mock.example.com greets you\r\n");
                    if !authed {
                        send(w, "250-STARTTLS\r\n");
                    }
                    if auth_plain {
                        send(w, "250-AUTH PLAIN LOGIN XOAUTH2\r\n");
                    } else {
                        send(w, "250-AUTH LOGIN\r\n");
                    }
                    send(w, "250 SIZE 10485760\r\n");
                } else if upper == "STARTTLS" {
                    send(w, "220 ready to start TLS\r\n");
                } else if upper.starts_with("AUTH XOAUTH2") {
                    if line.contains("YmFkdG9rZW4") {
                        send(w, "334 eyJzdGF0dXMiOiI0MDEifQ==\r\n");
                        let _empty = recv(r, t);
                        send(w, "535 authentication failed\r\n");
                    } else {
                        authed = true;
                        send(w, "235 authentication successful\r\n");
                    }
                } else if upper.starts_with("AUTH PLAIN") {
                    authed = true;
                    send(w, "235 authentication successful\r\n");
                } else if upper == "AUTH LOGIN" {
                    send(w, "334 VXNlcm5hbWU6\r\n");
                    let _user = recv(r, t);
                    send(w, "334 UGFzc3dvcmQ6\r\n");
                    let _pass = recv(r, t);
                    authed = true;
                    send(w, "235 authentication successful\r\n");
                } else if upper.starts_with("MAIL FROM") {
                    send(w, "250 sender ok\r\n");
                } else if upper.starts_with("RCPT TO") {
                    if upper.contains("REJECT@") {
                        send(w, "550 mailbox unavailable\r\n");
                    } else {
                        send(w, "250 recipient ok\r\n");
                    }
                } else if upper == "DATA" {
                    send(w, "354 end with <CR><LF>.<CR><LF>\r\n");
                    loop {
                        let data_line = recv(r, t);
                        t.lock().unwrap().push(format!("DATA> {data_line}"));
                        if data_line == "." {
                            break;
                        }
                    }
                    send(w, "250 queued as ABC123\r\n");
                } else if upper == "RSET" {
                    send(w, "250 reset ok\r\n");
                } else if upper == "QUIT" {
                    send(w, "221 bye\r\n");
                    return;
                } else {
                    send(w, "502 command not implemented\r\n");
                }
            }
        }
    }

    fn outgoing() -> OutgoingMessage {
        OutgoingMessage {
            from: Address::new(Some("Demo User"), "demo@crabby.local"),
            to: vec![Address::new(Some("Maya"), "maya@example.com")],
            cc: vec![],
            bcc: vec![Address::new(None, "hidden@example.com")],
            subject: "Report ready".into(),
            body: "Hi Maya,\n.hidden dot line\nDone.".into(),
            in_reply_to: Some("msg-42@example.com".into()),
            references: Vec::new(),
            extra_headers: Vec::new(),
            message_id: Some("out-1@crabby.local".into()),
            date_unix: 1_765_000_000,
            attachments: Vec::new(),
            pgp_mime_content_type: None,
            imip_content_type: None,
            autocrypt_header: None,
        }
    }

    #[test]
    fn smtp_full_flow_starttls_auth_plain_dotstuffing() {
        let (port, transcript, server) = mock_server(smtp_handler(true));
        let mut client = SmtpClient::new(connect_mock(port, false), "crabby.local").unwrap();
        client.start_tls("smtp.example.com").unwrap();
        assert!(client.is_encrypted());
        client
            .authenticate("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        assert_eq!(client.state(), &ConnectionState::Connected);
        let mut msg = outgoing();
        msg.to.push(Address::new(None, "reject@example.com"));
        let receipt = client.send_outgoing(&msg).unwrap();
        assert_eq!(
            receipt.accepted,
            vec!["maya@example.com", "hidden@example.com"]
        );
        assert_eq!(receipt.rejected.len(), 1);
        assert_eq!(receipt.rejected[0].0, "reject@example.com");
        assert!(receipt.server_reply.contains("ABC123"));
        client.quit();
        server.join().unwrap();

        let sent = transcript.lock().unwrap().join("\n");
        // AUTH PLAIN token decodes to \0user\0password.
        let token = sent
            .lines()
            .find(|l| l.starts_with("AUTH PLAIN "))
            .unwrap()
            .trim_start_matches("AUTH PLAIN ");
        let decoded = crate::base64_decode(token).unwrap();
        assert_eq!(decoded, b"\0demo@crabby.local\0fake-password-123");
        // Dot-stuffing, Bcc absent from DATA but present as RCPT.
        assert!(sent.contains("DATA> ..hidden dot line"), "{sent}");
        assert!(!sent.contains("DATA> Bcc"), "{sent}");
        assert!(sent.contains("RCPT TO:<hidden@example.com>"), "{sent}");
        assert!(sent.contains("DATA> Subject: Report ready"), "{sent}");
        assert!(sent.contains("DATA> In-Reply-To: <msg-42@example.com>"));
    }

    #[test]
    fn smtp_auth_login_fallback_and_plaintext_refusal() {
        // Plaintext: AUTH must refuse before sending anything.
        let (port, transcript, server) = mock_server(smtp_handler(false));
        let mut client = SmtpClient::new(connect_mock(port, false), "crabby.local").unwrap();
        let err = client
            .authenticate("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap_err();
        assert!(matches!(err, MailError::InsecureTransport(_)), "{err}");
        // Now upgrade and use AUTH LOGIN.
        client.start_tls("smtp.example.com").unwrap();
        client
            .authenticate("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("AUTH LOGIN"), "{sent}");
        // Password crossed only base64-encoded, after STARTTLS.
        let starttls_at = sent.find("STARTTLS").unwrap();
        let pass_at = sent.find(&base64_encode(b"fake-password-123")).unwrap();
        assert!(pass_at > starttls_at);
    }

    #[test]
    fn header_and_command_injection_rejected() {
        let mut msg = outgoing();
        msg.subject = "Hi\r\nBcc: victim@example.com".into();
        assert!(msg.build_raw().is_err());
        let mut msg = outgoing();
        msg.to = vec![Address::new(None, "a@example.com\r\nDATA")];
        assert!(msg.build_raw().is_err());
        assert!(imap_quote("INBOX\r\nLOGOUT").is_err());
        assert_eq!(imap_quote("a\"b\\c").unwrap(), "\"a\\\"b\\\\c\"");
        assert!(ImapSearch {
            since: Some("1-Dec-2026\r\nLOGOUT".into()),
            ..ImapSearch::default()
        }
        .to_criteria()
        .is_err());
        // Non-ASCII subject is encoded-word, never raw header bytes.
        let mut msg = outgoing();
        msg.subject = "Grüße 🦀".into();
        let raw = msg.build_raw().unwrap();
        assert!(raw.contains("Subject: =?UTF-8?B?"), "{raw}");
    }

    #[test]
    fn offline_queue_drain_backoff_and_persistence() {
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@crabby.local");
        let entry = QueuedMessage::new("q1", &acc, "draft-1", &outgoing(), 1000).unwrap();
        store.outbox_queue.push(entry);
        // Persistence round-trip; no secret exists to leak.
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.outbox_queue, store.outbox_queue);

        // Failing drain: stays queued with backoff, error recorded.
        let report = drain_queue(&mut store.outbox_queue, &acc, 1000, |_| {
            Err(MailError::Io(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "offline",
            )))
        });
        assert_eq!(report.failed_ids, vec!["q1"]);
        assert_eq!(store.outbox_queue.len(), 1);
        assert_eq!(store.outbox_queue[0].attempts, 1);
        assert_eq!(store.outbox_queue[0].next_attempt_unix, 1030);
        assert_eq!(store.outbox_queue[0].state, QueueState::Queued);

        // Not yet due: deferred, sender not called.
        let report = drain_queue(&mut store.outbox_queue, &acc, 1010, |_| {
            panic!("must not send before backoff expires")
        });
        assert_eq!(report.deferred, 1);

        // Due again and succeeding: removed from queue.
        let report = drain_queue(&mut store.outbox_queue, &acc, 1030, |entry| {
            assert_eq!(entry.envelope_from, "demo@crabby.local");
            Ok(SmtpReceipt {
                accepted: entry.recipients.clone(),
                rejected: vec![],
                server_reply: "queued".into(),
                enhanced_code: None,
                body_transport: SmtpBodyTransport::Data,
                pipelined_envelope: false,
                dsn_requested: false,
                smtputf8_used: false,
                requiretls_requested: false,
                future_release_param: None,
                deliver_by_param: None,
                mt_priority: None,
            })
        });
        assert_eq!(report.sent_ids, vec!["q1"]);
        assert!(store.outbox_queue.is_empty());

        // Exhaustion -> Failed, retained; requeue resets.
        let mut q = QueuedMessage::new("q2", &acc, "d2", &outgoing(), 0).unwrap();
        for i in 0..MAX_QUEUE_ATTEMPTS {
            q.record_failure(i as i64 * 10_000, &MailError::Protocol("x".into()));
        }
        assert_eq!(q.state, QueueState::Failed);
        q.requeue(5000);
        assert_eq!(q.state, QueueState::Queued);
        assert_eq!(q.attempts, 0);
        // Crash-recovery: persisted Sending loads as Queued.
        assert_eq!(QueueState::from_str("sending"), Some(QueueState::Queued));
        assert_eq!(QueuedMessage::backoff_secs(1), 30);
        assert_eq!(QueuedMessage::backoff_secs(20), 3600);
    }

    #[test]
    fn queued_send_through_mock_smtp_moves_outbox_to_sent() {
        let (port, _t, server) = mock_server(smtp_handler(true));
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@crabby.local");
        let outbox_id = store
            .system_folder(&acc, FolderKind::Outbox)
            .unwrap()
            .id
            .clone();
        let draft = ComposeDraft::new("draft-9", &acc, 1000);
        let mut msg = draft.to_message(
            &outbox_id,
            Address::new(Some("Demo User"), "demo@crabby.local"),
            1000,
        );
        msg.id = "outbox-draft-9".into();
        store.add_message(msg);
        store
            .outbox_queue
            .push(QueuedMessage::new("q9", &acc, "draft-9", &outgoing(), 1000).unwrap());
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        client
            .authenticate("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        let report = send_queued_with_client(&mut store, &acc, &mut client, 1000);
        assert_eq!(report.sent_ids, vec!["q9"]);
        assert!(store.outbox_queue.is_empty());
        let sent_id = store
            .system_folder(&acc, FolderKind::Sent)
            .unwrap()
            .id
            .clone();
        assert_eq!(store.message("outbox-draft-9").unwrap().folder_id, sent_id);
        client.quit();
        server.join().unwrap();
    }

    #[test]
    fn real_transport_plaintext_login_refused() {
        // Production transport (not the mock) against a loopback
        // server with TlsMode::None: greeting works, LOGIN refuses.
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1 LOGINDISABLED] mock\r\n");
            let _ = recv(r, t);
        });
        let config = ServerConfig {
            host: "127.0.0.1".into(),
            port,
            tls: TlsMode::None,
            username: "demo@crabby.local".into(),
        };
        let mut client = ImapClient::connect(&config).unwrap();
        assert!(!client.is_encrypted());
        let err = client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap_err();
        assert!(matches!(err, MailError::InsecureTransport(_)));
        drop(client);
        server.join().unwrap();
        assert!(transcript.lock().unwrap().iter().all(|l| l.is_empty()));
    }

    #[test]
    fn imap_append_idle_and_xoauth2() {
        let (port, transcript, server) = mock_server(imap_handler(true));
        let mut client = ImapClient::new(connect_mock(port, false)).unwrap();
        client.start_tls("imap.example.com").unwrap();
        client
            .authenticate_xoauth2("demo@gmail.com", &Secret::new("token-abc"))
            .unwrap();
        assert!(client.supports_idle());
        client.select("INBOX").unwrap();
        let events = client.idle_wait(Duration::from_secs(2)).unwrap();
        assert_eq!(events, vec![IdleEvent::Exists(3)]);
        let raw = "From: demo@gmail.com\r\nSubject: Filed\r\n\r\nBody\r\n";
        let appended = client
            .append(
                "Sent",
                &Flags {
                    read: true,
                    ..Flags::default()
                },
                None,
                raw.as_bytes(),
            )
            .unwrap();
        assert_eq!(appended.uid_validity, Some(777));
        assert_eq!(appended.uid, Some(99));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("AUTHENTICATE XOAUTH2 "), "{sent}");
        assert!(
            !sent.contains("token-abc"),
            "token only base64 SASL: {sent}"
        );
        assert!(sent.contains("APPEND> From: demo@gmail.com"), "{sent}");
        assert!(sent.contains("DONE"), "{sent}");
    }

    /// Scripted IMAP server for SASL tests: fixed capability
    /// string, AUTHENTICATE handled per mechanism, CAPABILITY /
    /// ENABLE / APPEND / LOGOUT answered minimally.
    fn sasl_imap_handler(
        caps: &'static str,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] mock ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains("AUTHENTICATE PLAIN") {
                    // No SASL-IR in these caps: expect the bare
                    // command, then the initial response after
                    // our continuation.
                    assert_eq!(
                        upper,
                        format!("{tag} AUTHENTICATE PLAIN").to_ascii_uppercase()
                    );
                    send(w, "+ \r\n");
                    let initial = recv(r, t);
                    let decoded = crate::base64_decode(&initial).unwrap();
                    assert_eq!(decoded, b"\0ada@example.com\0pw-123");
                    send(w, &format!("{tag} OK authenticated\r\n"));
                } else if upper.contains("AUTHENTICATE CRAM-MD5") {
                    let challenge = crate::base64_encode(b"<12345.678@mock.example>");
                    send(w, &format!("+ {challenge}\r\n"));
                    let response = recv(r, t);
                    let decoded =
                        String::from_utf8(crate::base64_decode(&response).unwrap()).unwrap();
                    assert_eq!(
                        decoded,
                        crate::sasl::cram_md5_response(
                            "ada@example.com",
                            "pw-123",
                            b"<12345.678@mock.example>"
                        )
                    );
                    send(w, &format!("{tag} OK authenticated\r\n"));
                } else if upper.contains("AUTHENTICATE OAUTHBEARER") {
                    let initial = line.rsplit(' ').next().unwrap_or("");
                    let decoded =
                        String::from_utf8(crate::base64_decode(initial).unwrap()).unwrap();
                    assert!(
                        decoded.starts_with("n,a=ada@example.com,\x01"),
                        "{decoded:?}"
                    );
                    assert!(decoded.contains("auth=Bearer token-abc\x01\x01"));
                    send(w, &format!("{tag} OK authenticated\r\n"));
                } else if upper.contains(" ENABLE ") {
                    send(w, "* ENABLED UTF8=ACCEPT\r\n");
                    send(w, &format!("{tag} OK enabled\r\n"));
                } else if upper.contains(" APPEND ") {
                    let n: usize = line
                        .rsplit('{')
                        .next()
                        .and_then(|x| x.trim_end_matches(['}', '+']).parse().ok())
                        .unwrap_or(0);
                    if !line.contains("+") {
                        send(w, "+ ready for literal\r\n");
                    }
                    // literal bytes + closing paren + CRLF
                    let mut buf = vec![0u8; n + 3];
                    use std::io::Read as _;
                    r.read_exact(&mut buf).unwrap();
                    t.lock()
                        .unwrap()
                        .push(format!("APPEND> {}", String::from_utf8_lossy(&buf)));
                    send(w, &format!("{tag} OK [APPENDUID 777 100] appended\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    #[test]
    fn imap_logindisabled_negotiates_plain_and_cram_md5() {
        // LOGINDISABLED + AUTH=PLAIN, no SASL-IR: password
        // sign-in must speak AUTHENTICATE PLAIN with the
        // challenge round-trip, not LOGIN.
        let (port, transcript, server) =
            mock_server(sasl_imap_handler("IMAP4rev1 LOGINDISABLED AUTH=PLAIN"));
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .authenticate_password("ada@example.com", &Secret::new("pw-123"))
            .unwrap();
        assert_eq!(
            client.last_auth_mechanism(),
            Some(crate::sasl::SaslMechanism::Plain)
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains(" LOGIN"), "{sent}");
        assert!(!sent.contains("pw-123"), "password only base64: {sent}");

        // CRAM-MD5-only server.
        let (port, _t, server) =
            mock_server(sasl_imap_handler("IMAP4rev1 LOGINDISABLED AUTH=CRAM-MD5"));
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .authenticate_password("ada@example.com", &Secret::new("pw-123"))
            .unwrap();
        assert_eq!(
            client.last_auth_mechanism(),
            Some(crate::sasl::SaslMechanism::CramMd5)
        );
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn imap_oauthbearer_preferred_then_utf8_accept_append() {
        let (port, transcript, server) = mock_server(sasl_imap_handler(
            "IMAP4rev1 AUTH=XOAUTH2 AUTH=OAUTHBEARER SASL-IR ENABLE UTF8=ACCEPT LITERAL+",
        ));
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.set_peer("imap.example.com", 993);
        client
            .authenticate_token("ada@example.com", &Secret::new("token-abc"))
            .unwrap();
        assert_eq!(
            client.last_auth_mechanism(),
            Some(crate::sasl::SaslMechanism::OAuthBearer),
            "OAUTHBEARER wins over XOAUTH2 when both offered"
        );
        assert!(
            client.utf8_accept_enabled(),
            "ENABLE UTF8=ACCEPT after auth"
        );
        let raw = "From: ada@example.com\r\nSubject: Grüße\r\n\r\nBody ü\r\n";
        let appended = client
            .append("Sent", &Flags::default(), None, raw.as_bytes())
            .unwrap();
        assert_eq!(appended.uid, Some(100));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("AUTHENTICATE OAUTHBEARER "), "{sent}");
        assert!(sent.contains("ENABLE UTF8=ACCEPT"), "{sent}");
        assert!(sent.contains("UTF8 (~{"), "literal8 APPEND form: {sent}");
        assert!(sent.contains("Grüße"), "{sent}");
    }

    #[test]
    fn smtp_cram_md5_only_and_oauthbearer_negotiation() {
        // Submission server offering only CRAM-MD5.
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    send(w, "250-mock.example.com greets you\r\n");
                    send(w, "250 AUTH CRAM-MD5\r\n");
                } else if upper == "AUTH CRAM-MD5" {
                    let challenge = crate::base64_encode(b"<999@mock.example>");
                    send(w, &format!("334 {challenge}\r\n"));
                    let response = recv(r, t);
                    let decoded =
                        String::from_utf8(crate::base64_decode(&response).unwrap()).unwrap();
                    assert_eq!(
                        decoded,
                        crate::sasl::cram_md5_response(
                            "ada@example.com",
                            "pw-123",
                            b"<999@mock.example>"
                        )
                    );
                    send(w, "235 authentication successful\r\n");
                } else if upper == "QUIT" {
                    send(w, "221 bye\r\n");
                    return;
                } else {
                    send(w, "502 command not implemented\r\n");
                }
            }
        });
        let mut smtp = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        smtp.authenticate("ada@example.com", &Secret::new("pw-123"))
            .unwrap();
        assert_eq!(
            smtp.last_auth_mechanism(),
            Some(crate::sasl::SaslMechanism::CramMd5)
        );
        smtp.quit();
        server.join().unwrap();
        assert!(!transcript.lock().unwrap().join("\n").contains("pw-123"));

        // Token: OAUTHBEARER preferred; error challenge status
        // surfaced without the token.
        let (port, _t, server) = mock_server(|r, w, t| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    send(w, "250-mock.example.com greets you\r\n");
                    send(w, "250 AUTH XOAUTH2 OAUTHBEARER\r\n");
                } else if upper.starts_with("AUTH OAUTHBEARER") {
                    let initial = line.rsplit(' ').next().unwrap_or("");
                    let decoded =
                        String::from_utf8(crate::base64_decode(initial).unwrap()).unwrap();
                    assert!(decoded.contains("auth=Bearer bad-token"));
                    let challenge =
                        crate::base64_encode(br#"{"status":"invalid_token","schemes":"bearer"}"#);
                    send(w, &format!("334 {challenge}\r\n"));
                    let _empty = recv(r, t);
                    send(w, "535 authentication failed\r\n");
                } else if upper == "QUIT" {
                    send(w, "221 bye\r\n");
                    return;
                } else {
                    send(w, "502 command not implemented\r\n");
                }
            }
        });
        let mut smtp = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        let err = smtp
            .authenticate_token("ada@example.com", &Secret::new("bad-token"))
            .unwrap_err();
        assert!(err.to_string().contains("invalid_token"), "{err}");
        assert!(!err.to_string().contains("bad-token"), "{err}");
        drop(smtp);
        server.join().unwrap();
    }

    /// Server side of one SCRAM-SHA-256 exchange for mocks:
    /// given the decoded client-first, produce server-first;
    /// given client-final, verify the proof against
    /// `password` and produce server-final. Computed from
    /// foundation primitives, independent of `sasl` client
    /// code, so a client bug cannot agree with itself.
    fn scram256_server(
        client_first: &str,
        password: &str,
    ) -> (String, impl FnOnce(&str) -> String) {
        let bare = client_first.strip_prefix("n,,").expect("GS2 n,,");
        let client_nonce = bare
            .split(',')
            .find_map(|a| a.strip_prefix("r="))
            .expect("client nonce")
            .to_string();
        let server_nonce = format!("{client_nonce}serverNonce42");
        let salt = b"mock-salt-123456";
        let server_first = format!("r={server_nonce},s={},i=4096", crate::base64_encode(salt));
        let bare = bare.to_string();
        let password = password.to_string();
        let server_first_clone = server_first.clone();
        (server_first, move |client_final: &str| {
            // PBKDF2-HMAC-SHA256, one block.
            let mut msg = salt.to_vec();
            msg.extend_from_slice(&1u32.to_be_bytes());
            let mut u = foundation::crypto::hmac_sha256(password.as_bytes(), &msg);
            let mut salted = u;
            for _ in 1..4096 {
                u = foundation::crypto::hmac_sha256(password.as_bytes(), &u);
                for i in 0..32 {
                    salted[i] ^= u[i];
                }
            }
            let client_key = foundation::crypto::hmac_sha256(&salted, b"Client Key");
            let stored_key = foundation::crypto::sha256(&client_key);
            let without_proof = client_final
                .rsplit_once(",p=")
                .map(|(head, _)| head)
                .expect("proof attribute");
            let auth_message = format!("{bare},{server_first_clone},{without_proof}");
            let client_signature =
                foundation::crypto::hmac_sha256(&stored_key, auth_message.as_bytes());
            let proof: Vec<u8> = client_key
                .iter()
                .zip(&client_signature)
                .map(|(k, s)| k ^ s)
                .collect();
            assert_eq!(
                client_final,
                format!("{without_proof},p={}", crate::base64_encode(&proof)),
                "client proof must verify server-side"
            );
            let server_key = foundation::crypto::hmac_sha256(&salted, b"Server Key");
            let signature = foundation::crypto::hmac_sha256(&server_key, auth_message.as_bytes());
            format!("v={}", crate::base64_encode(&signature))
        })
    }

    #[test]
    fn imap_and_smtp_scram_sha256_negotiation() {
        // IMAP: SCRAM offered alongside PLAIN, no LOGINDISABLED:
        // SCRAM still wins and LOGIN is never sent.
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(
                w,
                "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=SCRAM-SHA-256 SASL-IR] mock\r\n",
            );
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(
                        w,
                        "* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=SCRAM-SHA-256 SASL-IR\r\n",
                    );
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains("AUTHENTICATE SCRAM-SHA-256") {
                    let initial = line.rsplit(' ').next().unwrap_or("");
                    let client_first =
                        String::from_utf8(crate::base64_decode(initial).unwrap()).unwrap();
                    assert!(
                        client_first.starts_with("n,,n=ada@example.com,r="),
                        "{client_first}"
                    );
                    let (server_first, finish) = scram256_server(&client_first, "pw-123");
                    send(
                        w,
                        &format!("+ {}\r\n", crate::base64_encode(server_first.as_bytes())),
                    );
                    let client_final_b64 = recv(r, t);
                    let client_final =
                        String::from_utf8(crate::base64_decode(&client_final_b64).unwrap())
                            .unwrap();
                    let server_final = finish(&client_final);
                    send(
                        w,
                        &format!("+ {}\r\n", crate::base64_encode(server_final.as_bytes())),
                    );
                    let empty = recv(r, t);
                    assert!(empty.is_empty(), "empty response collects tagged OK");
                    send(w, &format!("{tag} OK authenticated\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .authenticate_password("ada@example.com", &Secret::new("pw-123"))
            .unwrap();
        assert_eq!(
            client.last_auth_mechanism(),
            Some(crate::sasl::SaslMechanism::ScramSha256)
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("pw-123"), "password never on wire: {sent}");
        assert!(!sent.contains(" LOGIN"), "{sent}");

        // SMTP: same negotiation, 334/334/235 shape.
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    send(w, "250-mock.example.com greets you\r\n");
                    send(w, "250 AUTH PLAIN SCRAM-SHA-256\r\n");
                } else if upper.starts_with("AUTH SCRAM-SHA-256") {
                    let initial = line.rsplit(' ').next().unwrap_or("");
                    let client_first =
                        String::from_utf8(crate::base64_decode(initial).unwrap()).unwrap();
                    let (server_first, finish) = scram256_server(&client_first, "pw-123");
                    send(
                        w,
                        &format!("334 {}\r\n", crate::base64_encode(server_first.as_bytes())),
                    );
                    let client_final_b64 = recv(r, t);
                    let client_final =
                        String::from_utf8(crate::base64_decode(&client_final_b64).unwrap())
                            .unwrap();
                    let server_final = finish(&client_final);
                    send(
                        w,
                        &format!("334 {}\r\n", crate::base64_encode(server_final.as_bytes())),
                    );
                    let empty = recv(r, t);
                    assert!(empty.is_empty());
                    send(w, "235 authentication successful\r\n");
                } else if upper == "QUIT" {
                    send(w, "221 bye\r\n");
                    return;
                } else {
                    send(w, "502 command not implemented\r\n");
                }
            }
        });
        let mut smtp = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        smtp.authenticate("ada@example.com", &Secret::new("pw-123"))
            .unwrap();
        assert_eq!(
            smtp.last_auth_mechanism(),
            Some(crate::sasl::SaslMechanism::ScramSha256)
        );
        smtp.quit();
        server.join().unwrap();
        assert!(!transcript.lock().unwrap().join("\n").contains("pw-123"));
    }

    #[test]
    fn scram_forged_server_signature_is_refused() {
        // Server that cannot prove itself: client must fail
        // the sign-in even though the server would say OK.
        let (port, _t, server) = mock_server(|r, w, t| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    send(w, "250 AUTH SCRAM-SHA-256\r\n");
                } else if upper.starts_with("AUTH SCRAM-SHA-256") {
                    let initial = line.rsplit(' ').next().unwrap_or("");
                    let client_first =
                        String::from_utf8(crate::base64_decode(initial).unwrap()).unwrap();
                    let (server_first, _finish) = scram256_server(&client_first, "pw-123");
                    send(
                        w,
                        &format!("334 {}\r\n", crate::base64_encode(server_first.as_bytes())),
                    );
                    let _client_final = recv(r, t);
                    let forged =
                        crate::base64_encode(b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
                    send(w, &format!("334 {forged}\r\n"));
                    // Client refuses; connection drops.
                    return;
                } else {
                    return;
                }
            }
        });
        let mut smtp = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        let err = smtp
            .authenticate("ada@example.com", &Secret::new("pw-123"))
            .unwrap_err();
        assert!(err.to_string().contains("server signature"), "{err}");
        assert!(!err.to_string().contains("pw-123"), "{err}");
        drop(smtp);
        server.join().unwrap();
    }

    #[test]
    fn xoauth2_failure_scrubs_token() {
        let (port, _t, server) = mock_server(imap_handler(true));
        let mut client = ImapClient::new(connect_mock(port, false)).unwrap();
        client.start_tls("imap.example.com").unwrap();
        // "badtoken" base64 fragment triggers mock rejection; the
        // error must not echo the token itself.
        let err = client
            .authenticate_xoauth2("reject@example.com", &Secret::new("badtoken"))
            .unwrap_err();
        assert!(!err.to_string().contains("badtoken"), "{err}");
        drop(client);
        server.join().unwrap();

        let (port, _t, server) = mock_server(smtp_handler(true));
        let mut smtp = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        smtp.authenticate_xoauth2("demo@gmail.com", &Secret::new("token-abc"))
            .unwrap();
        smtp.quit();
        server.join().unwrap();
    }

    #[test]
    fn idle_timeout_returns_no_updates() {
        let (port, _t, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1 IDLE] mock\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IDLE\r\n");
                    send(w, &format!("{tag} OK cap\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n");
                    send(w, &format!("{tag} OK selected\r\n"));
                } else if upper.contains(" IDLE") {
                    send(w, "+ idling\r\n");
                    // Stay silent; client times out and sends DONE.
                    let done = recv(r, t);
                    assert_eq!(done, "DONE");
                    send(w, &format!("{tag} OK idle done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, &format!("{tag} OK bye\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        client.select("INBOX").unwrap();
        let events = client.idle_wait(Duration::from_millis(300)).unwrap();
        assert!(events.is_empty(), "timeout yields no updates: {events:?}");
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn date_format_and_flag_round_trip() {
        assert_eq!(format_rfc2822_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        // Round-trip through the existing parser.
        let parsed = crate::parse_rfc2822_date(&format_rfc2822_date(1_765_000_000));
        assert_eq!(parsed, Some(1_765_000_000));
        let flags = Flags {
            read: true,
            flagged: true,
            ..Flags::default()
        };
        assert_eq!(flags_to_imap(&flags), "(\\Seen \\Flagged)");
        assert_eq!(parse_imap_flags("\\Seen \\Flagged \\Recent"), flags);
        assert_eq!(
            ConnectionState::Selected("INBOX".into()).label(),
            "Connected - INBOX"
        );
    }

    /// Mock server advertising IDLE/UIDPLUS/CONDSTORE, for the
    /// push/append/expunge tests. APPEND to a folder containing
    /// "Missing" is refused with [TRYCREATE] until CREATE.
    fn push_handler() -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(
                w,
                "* OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS CONDSTORE] mock ready\r\n",
            );
            let mut created = false;
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IDLE UIDPLUS CONDSTORE\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(
                        w,
                        &format!(
                            "{tag} OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS CONDSTORE] logged in\r\n"
                        ),
                    );
                } else if upper.contains(" SELECT") || upper.contains(" EXAMINE") {
                    send(w, "* 2 EXISTS\r\n* 0 RECENT\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, "* OK [UIDNEXT 45] next\r\n");
                    send(w, "* OK [HIGHESTMODSEQ 900] modseq\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains(" IDLE") {
                    send(w, "+ idling\r\n");
                    send(w, "* 3 EXISTS\r\n");
                    send(
                        w,
                        "* 2 FETCH (UID 42 FLAGS (\\Seen \\Flagged) MODSEQ (901))\r\n",
                    );
                    send(w, "* 1 EXPUNGE\r\n");
                    let done = recv(r, t);
                    assert_eq!(done, "DONE");
                    send(w, "* 3 EXISTS\r\n");
                    send(w, &format!("{tag} OK idle done\r\n"));
                } else if upper.contains(" APPEND") {
                    if upper.contains("MISSING") && !created {
                        send(w, &format!("{tag} NO [TRYCREATE] no such folder\r\n"));
                        continue;
                    }
                    let open = line.rfind('{').unwrap();
                    let n: usize = line[open + 1..line.len() - 1].parse().unwrap();
                    send(w, "+ ready for literal\r\n");
                    let mut body = vec![0u8; n + 2]; // literal + CRLF
                    r.read_exact(&mut body).unwrap();
                    t.lock()
                        .unwrap()
                        .push(format!("APPEND-BODY:{}", String::from_utf8_lossy(&body)));
                    send(w, &format!("{tag} OK [APPENDUID 777 44] append done\r\n"));
                } else if upper.contains(" CREATE") {
                    created = true;
                    send(w, &format!("{tag} OK created\r\n"));
                } else if upper.contains("UID EXPUNGE") {
                    send(w, "* 2 EXPUNGE\r\n");
                    send(w, &format!("{tag} OK uid expunge done\r\n"));
                } else if upper.contains(" EXPUNGE") {
                    send(w, "* 1 EXPUNGE\r\n* 1 EXPUNGE\r\n");
                    send(w, &format!("{tag} OK expunge done\r\n"));
                } else if upper.contains("CHANGEDSINCE") {
                    send(
                        w,
                        "* 2 FETCH (UID 42 FLAGS (\\Seen \\Flagged) MODSEQ (901))\r\n",
                    );
                    send(w, "* 3 FETCH (UID 43 FLAGS (\\Deleted) MODSEQ (902))\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" NOOP") {
                    send(w, "* 5 EXISTS\r\n");
                    send(w, &format!("{tag} OK noop\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    fn push_client(port: u16) -> ImapClient<MockTransport> {
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        client
    }

    #[test]
    fn idle_collects_events_sends_done_and_keeps_raced_events() {
        let (port, transcript, server) = mock_server(push_handler());
        let mut client = push_client(port);
        assert!(client.supports_idle());
        assert!(client.supports_uidplus());
        assert!(client.supports_condstore());
        client.select("INBOX").unwrap();
        let _ = client.take_events(); // SELECT EXISTS/RECENT
        let mut seen = Vec::new();
        let events = client
            .idle(2, |event| {
                seen.push(event.clone());
                true
            })
            .unwrap();
        // Handler saw the first two; the EXPUNGE already in flight
        // and the post-DONE EXISTS are kept, not dropped.
        assert_eq!(seen.len(), 2);
        assert_eq!(events[0], MailboxEvent::Exists { count: 3 });
        assert!(matches!(
            events[1],
            MailboxEvent::FlagsChanged {
                uid: Some(42),
                modseq: Some(901),
                ..
            }
        ));
        assert!(events.contains(&MailboxEvent::Expunge { seq: 1 }));
        assert_eq!(events.len(), 4);
        // IDLE events are returned, not double-queued.
        assert!(client.take_events().is_empty());
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert!(sent.iter().any(|l| l.ends_with(" IDLE")));
        assert!(sent.iter().any(|l| l == "DONE"));
    }

    #[test]
    fn idle_refused_without_selection_or_capability() {
        // No IDLE in capabilities.
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1] mock\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 0 EXISTS\r\n");
                    send(w, &format!("{tag} OK selected\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, &format!("{tag} OK bye\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        // Before SELECT: refused locally, nothing sent.
        let err = client.idle(1, |_| true).unwrap_err();
        assert!(matches!(err, MailError::InvalidInput(_)));
        client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        client.select("INBOX").unwrap();
        let err = client.idle(1, |_| true).unwrap_err();
        assert!(matches!(err, MailError::NotConfigured(_)), "{err}");
        client.logout().unwrap();
        server.join().unwrap();
        assert!(!transcript
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.to_ascii_uppercase().contains(" IDLE")));
    }

    #[test]
    fn append_sent_copy_uses_synchronizing_literal_and_appenduid() {
        let (port, transcript, server) = mock_server(push_handler());
        let mut client = push_client(port);
        let flags = Flags {
            read: true,
            ..Flags::default()
        };
        let result = client.append_outgoing("Sent", &flags, &outgoing()).unwrap();
        assert_eq!(
            result,
            AppendResult {
                uid_validity: Some(777),
                uid: Some(44)
            }
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        let append_line = sent.iter().find(|l| l.contains(" APPEND ")).unwrap();
        assert!(
            append_line.contains("APPEND \"Sent\" (\\Seen) \""),
            "{append_line}"
        );
        assert!(append_line.ends_with('}'), "{append_line}");
        let body = sent.iter().find(|l| l.starts_with("APPEND-BODY:")).unwrap();
        assert!(body.contains("Subject: Report ready"), "{body}");
        assert!(body.contains(".hidden dot line"), "{body}");
        // Bcc is envelope-only, also in the filed copy.
        assert!(!body.to_ascii_lowercase().contains("bcc:"), "{body}");
        assert!(!body.contains("hidden@example.com"), "{body}");
    }

    #[test]
    fn append_trycreate_sends_no_body_then_create_and_retry() {
        let (port, transcript, server) = mock_server(push_handler());
        let mut client = push_client(port);
        let err = client
            .append("Missing", &Flags::default(), None, FULL_MSG.as_bytes())
            .unwrap_err();
        assert!(err.to_string().contains("TRYCREATE"), "{err}");
        // The literal was never sent after the refusal.
        assert!(!transcript
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("APPEND-BODY:")));
        client.create_folder("Missing").unwrap();
        let draft_flags = Flags {
            draft: true,
            ..Flags::default()
        };
        let result = client
            .append(
                "Missing",
                &draft_flags,
                Some(1_797_328_800),
                FULL_MSG.as_bytes(),
            )
            .unwrap();
        assert_eq!(result.uid, Some(44));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert!(sent.iter().any(|l| l.contains("CREATE \"Missing\"")));
        assert!(sent
            .iter()
            .any(|l| l.contains("APPEND \"Missing\" (\\Draft) \"15-Dec-2026 10:00:00 +0000\"")));
    }

    #[test]
    fn append_rejects_empty_nul_and_oversized_before_sending() {
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1] mock\r\n");
            let _ = recv(r, t);
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        assert!(matches!(
            client.append("Sent", &Flags::default(), None, b""),
            Err(MailError::InvalidInput(_))
        ));
        assert!(matches!(
            client.append("Sent", &Flags::default(), None, b"Subject: x\r\n\r\n\0"),
            Err(MailError::InvalidInput(_))
        ));
        drop(client);
        server.join().unwrap();
        assert!(transcript.lock().unwrap().iter().all(|l| l.is_empty()));
        assert_eq!(format_imap_internal_date(0), "1-Jan-1970 00:00:00 +0000");
        assert_eq!(
            format_imap_internal_date(1_797_328_800),
            "15-Dec-2026 10:00:00 +0000"
        );
    }

    /// Mock server advertising one RFC 7888 capability (`cap`,
    /// e.g. "LITERAL+"). APPEND honours the literal form the
    /// client chose: a synchronizing `{n}` gets a continuation
    /// first, a non-synchronizing `{n+}` is read immediately.
    /// APPEND to a "Missing" folder is refused [TRYCREATE]
    /// until CREATE -- consuming and discarding the body first
    /// when it arrived non-synchronizing, as a real server
    /// must. `stray_continuation` makes the server wrongly
    /// send `+` after a non-synchronizing literal;
    /// `truncate` closes the connection mid-APPEND with no
    /// tagged reply.
    fn literal_handler(
        cap: &'static str,
        stray_continuation: bool,
        truncate: bool,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            let caps = format!("IMAP4rev1 UIDPLUS {cap}");
            send(w, &format!("* OK [CAPABILITY {caps}] mock ready\r\n"));
            let mut created = false;
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK [CAPABILITY {caps}] logged in\r\n"));
                } else if upper.contains(" CREATE") {
                    created = true;
                    send(w, &format!("{tag} OK created\r\n"));
                } else if upper.contains(" APPEND") {
                    let open = line.rfind('{').unwrap();
                    let inner = &line[open + 1..line.len() - 1];
                    let non_sync = inner.ends_with('+');
                    let n: usize = inner.trim_end_matches('+').parse().unwrap();
                    if truncate {
                        // Die without a tagged reply; the client
                        // must surface an error, never a success.
                        return;
                    }
                    if upper.contains("MISSING") && !created {
                        if non_sync {
                            let mut body = vec![0u8; n + 2];
                            r.read_exact(&mut body).unwrap();
                            t.lock().unwrap().push(format!(
                                "APPEND-DISCARDED:{}",
                                String::from_utf8_lossy(&body)
                            ));
                        }
                        send(w, &format!("{tag} NO [TRYCREATE] no such folder\r\n"));
                        continue;
                    }
                    if !non_sync {
                        send(w, "+ ready for literal\r\n");
                    }
                    let mut body = vec![0u8; n + 2]; // literal + CRLF
                    r.read_exact(&mut body).unwrap();
                    t.lock()
                        .unwrap()
                        .push(format!("APPEND-BODY:{}", String::from_utf8_lossy(&body)));
                    if stray_continuation && non_sync {
                        send(w, "+ stray continuation\r\n");
                    }
                    send(w, "* 5 EXISTS\r\n");
                    send(w, &format!("{tag} OK [APPENDUID 777 44] append done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    fn literal_client(port: u16) -> ImapClient<MockTransport> {
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        client
    }

    #[test]
    fn non_synchronizing_literal_decision_boundaries() {
        let caps = |v: &[&str]| v.iter().map(|c| c.to_string()).collect::<Vec<_>>();
        // LITERAL+: any size, including past the LITERAL- cap.
        assert!(use_non_synchronizing_literal(&caps(&["LITERAL+"]), 1));
        assert!(use_non_synchronizing_literal(
            &caps(&["LITERAL+"]),
            LITERAL_MINUS_MAX + 1
        ));
        assert!(use_non_synchronizing_literal(
            &caps(&["IMAP4REV1", "LITERAL+"]),
            MAX_LITERAL
        ));
        // LITERAL-: exactly at the cap yes, one octet over no.
        assert!(use_non_synchronizing_literal(
            &caps(&["LITERAL-"]),
            LITERAL_MINUS_MAX
        ));
        assert!(!use_non_synchronizing_literal(
            &caps(&["LITERAL-"]),
            LITERAL_MINUS_MAX + 1
        ));
        // Both advertised (should not happen): LITERAL+ wins.
        assert!(use_non_synchronizing_literal(
            &caps(&["LITERAL-", "LITERAL+"]),
            LITERAL_MINUS_MAX + 1
        ));
        // Unknown / absent / lookalike tokens never guess.
        assert!(!use_non_synchronizing_literal(&caps(&[]), 1));
        assert!(!use_non_synchronizing_literal(&caps(&["IMAP4REV1"]), 1));
        assert!(!use_non_synchronizing_literal(&caps(&["LITERAL"]), 1));
        assert!(!use_non_synchronizing_literal(&caps(&["LITERAL++"]), 1));
        assert!(!use_non_synchronizing_literal(&caps(&["LITERAL+-"]), 1));
        // Exact token, any casing (caps are stored uppercased,
        // but the decision must not hinge on that).
        assert!(use_non_synchronizing_literal(&caps(&["literal+"]), 1));
    }

    #[test]
    fn append_literal_plus_sends_body_without_continuation() {
        // Stray continuation + untagged EXISTS before the tagged
        // OK must both be absorbed, not mistaken for the result.
        let (port, transcript, server) = mock_server(literal_handler("LITERAL+", true, false));
        let mut client = literal_client(port);
        assert!(client.supports_literal_plus());
        assert!(!client.supports_literal_minus());
        // Past the LITERAL- cap: only LITERAL+ may do this.
        let mut raw = String::from("Subject: big\r\n\r\n");
        raw.push_str(&"x".repeat(LITERAL_MINUS_MAX + 500));
        raw.push_str("\r\n");
        let result = client
            .append("Sent", &Flags::default(), None, raw.as_bytes())
            .unwrap();
        assert_eq!(result.uid, Some(44));
        assert_eq!(
            client.take_events(),
            vec![MailboxEvent::Exists { count: 5 }]
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        let append_line = sent.iter().find(|l| l.contains(" APPEND ")).unwrap();
        assert!(
            append_line.ends_with(&format!("{{{}+}}", raw.len())),
            "{append_line}"
        );
        let body = sent.iter().find(|l| l.starts_with("APPEND-BODY:")).unwrap();
        assert!(body.contains("Subject: big"), "body truncated");
        assert_eq!(body.len(), "APPEND-BODY:".len() + raw.len() + 2);
    }

    #[test]
    fn append_literal_minus_syncs_over_the_cap() {
        let (port, transcript, server) = mock_server(literal_handler("LITERAL-", false, false));
        let mut client = literal_client(port);
        assert!(client.supports_literal_minus());
        assert!(!client.supports_literal_plus());
        // Small payload: non-synchronizing.
        let small = client
            .append("Sent", &Flags::default(), None, FULL_MSG.as_bytes())
            .unwrap();
        assert_eq!(small.uid, Some(44));
        // Payload over 4096 octets: must synchronize.
        let mut raw = String::from("Subject: big\r\n\r\n");
        raw.push_str(&"y".repeat(LITERAL_MINUS_MAX + 500));
        raw.push_str("\r\n");
        let big = client
            .append("Sent", &Flags::default(), None, raw.as_bytes())
            .unwrap();
        assert_eq!(big.uid, Some(44));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        let appends: Vec<&String> = sent.iter().filter(|l| l.contains(" APPEND ")).collect();
        assert_eq!(appends.len(), 2);
        assert!(appends[0].ends_with("+}"), "{}", appends[0]);
        assert!(
            appends[1].ends_with(&format!("{{{}}}", raw.len())),
            "{}",
            appends[1]
        );
        assert!(!appends[1].ends_with("+}"), "{}", appends[1]);
    }

    #[test]
    fn append_literal_plus_trycreate_discards_body_then_retry() {
        let (port, transcript, server) = mock_server(literal_handler("LITERAL+", false, false));
        let mut client = literal_client(port);
        // The body crosses the wire before the refusal (that is
        // the RFC 7888 trade), but CREATE + retry still works
        // and the connection stays in sync.
        let err = client
            .append("Missing", &Flags::default(), None, FULL_MSG.as_bytes())
            .unwrap_err();
        assert!(err.to_string().contains("TRYCREATE"), "{err}");
        client.create_folder("Missing").unwrap();
        let result = client
            .append("Missing", &Flags::default(), None, FULL_MSG.as_bytes())
            .unwrap();
        assert_eq!(result.uid, Some(44));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert!(sent.iter().any(|l| l.starts_with("APPEND-DISCARDED:")));
        assert!(sent.iter().any(|l| l.starts_with("APPEND-BODY:")));
        assert!(sent
            .iter()
            .filter(|l| l.contains(" APPEND "))
            .all(|l| l.ends_with("+}")));
    }

    #[test]
    fn append_literal_plus_truncated_reply_is_an_error() {
        let (port, _transcript, server) = mock_server(literal_handler("LITERAL+", false, true));
        let mut client = literal_client(port);
        let err = client
            .append("Sent", &Flags::default(), None, FULL_MSG.as_bytes())
            .unwrap_err();
        assert!(matches!(err, MailError::Io(_)), "{err}");
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn imap_access_extensions_wire() {
        // BINARY/CATENATE/MULTIAPPEND/APPENDLIMIT/UNSELECT/
        // SAVEDATE/PREVIEW/OBJECTID/STATUS=SIZE over a mock
        // server, plus local refusal when unadvertised.
        let caps = "IMAP4rev1 UIDPLUS BINARY CATENATE MULTIAPPEND APPENDLIMIT=100000 \
                    UNSELECT SAVEDATE PREVIEW OBJECTID STATUS=SIZE";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] mock ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK [CAPABILITY {caps}] logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 2 EXISTS\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, "* OK [UIDNEXT 60] next\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UID FETCH") && upper.contains("BINARY") {
                    send(w, "* 2 FETCH (UID 9 BINARY.SIZE[2] 5 BINARY[2]<0> {5}\r\n");
                    w.write_all(&[0, 1, 2, 255, 10]).unwrap();
                    send(w, ")\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains("UID FETCH") {
                    send(
                        w,
                        "* 2 FETCH (UID 9 SAVEDATE \"15-Dec-2026 10:00:00 +0000\" \
                         PREVIEW (FUZZY \"Hello\") EMAILID (M9) THREADID (T9))\r\n",
                    );
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" STATUS ") {
                    send(
                        w,
                        "* STATUS \"INBOX\" (MESSAGES 2 RECENT 0 UNSEEN 1 UIDNEXT 60 \
                         UIDVALIDITY 777 SIZE 4096 MAILBOXID (F1-abc))\r\n",
                    );
                    send(w, &format!("{tag} OK status done\r\n"));
                } else if upper.contains(" APPEND") {
                    // Consume every synchronizing literal in the
                    // command, recording bodies and remainders.
                    let mut current = line.clone();
                    let mut bodies = 0;
                    loop {
                        let Some(open) = current.rfind('{') else {
                            break;
                        };
                        if !current.ends_with('}') {
                            break;
                        }
                        let inner = &current[open + 1..current.len() - 1];
                        let n: usize = inner.trim_end_matches('+').parse().unwrap();
                        if !inner.ends_with('+') {
                            send(w, "+ ready for literal\r\n");
                        }
                        let mut body = vec![0u8; n];
                        r.read_exact(&mut body).unwrap();
                        bodies += 1;
                        t.lock().unwrap().push(format!(
                            "ACCESS-BODY:{bodies}:{}",
                            String::from_utf8_lossy(&body)
                        ));
                        current = recv(r, t);
                    }
                    if upper.contains("CATENATE") {
                        send(w, &format!("{tag} OK [APPENDUID 777 52] catenated\r\n"));
                    } else if bodies > 1 {
                        send(w, &format!("{tag} OK [APPENDUID 777 50:51] multi\r\n"));
                    } else {
                        send(w, &format!("{tag} OK [APPENDUID 777 49] appended\r\n"));
                    }
                } else if upper.contains(" UNSELECT") {
                    send(w, &format!("{tag} OK unselected\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unexpected\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        assert!(client.supports_binary() && client.supports_catenate());
        assert_eq!(client.append_limit().limit, Some(100_000));
        client.select("INBOX").unwrap();

        let section = client.fetch_binary_section(9, "2", 1024).unwrap().unwrap();
        assert_eq!(section.data, Some(vec![0, 1, 2, 255, 10]));
        assert_eq!(section.binary_size, Some(5));

        let meta = client
            .fetch_message_meta("9", true, Some((Some(100), true)), true)
            .unwrap();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].preview.as_deref(), Some("Hello"));
        assert!(meta[0].preview_fuzzy);
        assert_eq!(meta[0].email_id.as_deref(), Some("M9"));
        assert!(meta[0].save_date_unix.is_some());

        let status = client.status_extended("INBOX").unwrap();
        assert_eq!(status.size_bytes, Some(4096));
        assert_eq!(status.mailbox_id.as_deref(), Some("F1-abc"));

        let raw: &[u8] = b"Subject: bin\r\n\r\n\x00\xff\r\n";
        let appended = client
            .append_binary("INBOX", &Flags::default(), None, raw)
            .unwrap();
        assert_eq!(appended.uid, Some(49));

        let catenated = client
            .append_catenate(
                "INBOX",
                &Flags::default(),
                None,
                &[
                    crate::imap_access::CatenatePart::Text(b"Subject: fwd\r\n\r\n".to_vec()),
                    crate::imap_access::CatenatePart::Url(
                        "imap://mail.example.org/INBOX;UID=9".into(),
                    ),
                ],
            )
            .unwrap();
        assert_eq!(catenated.uid, Some(52));

        let multi = client
            .append_multi(
                "INBOX",
                &[
                    (
                        Flags::default(),
                        None,
                        b"Subject: one\r\n\r\na\r\n".to_vec(),
                    ),
                    (
                        Flags::default(),
                        None,
                        b"Subject: two\r\n\r\nb\r\n".to_vec(),
                    ),
                ],
            )
            .unwrap();
        assert_eq!(multi.uids, vec![50, 51]);
        assert_eq!(multi.uid_validity, Some(777));

        // APPENDLIMIT pre-flight: refused locally, nothing sent.
        let big = vec![b'x'; 100_001];
        let err = client
            .append_binary("INBOX", &Flags::default(), None, &big)
            .unwrap_err();
        assert!(err.to_string().contains("APPENDLIMIT"), "{err}");

        client.unselect().unwrap();
        assert!(client.selected_folder().is_none());
        assert!(matches!(client.unselect(), Err(MailError::InvalidInput(_))));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        let appends: Vec<&String> = sent.iter().filter(|l| l.contains(" APPEND ")).collect();
        assert_eq!(appends.len(), 3, "{sent:?}");
        assert!(appends[0].contains(" BINARY ~{"), "{}", appends[0]);
        assert!(appends[1].contains("CATENATE (TEXT {"), "{}", appends[1]);
        assert!(
            sent.iter()
                .any(|l| l.contains("URL \"imap://mail.example.org/INBOX;UID=9\"")),
            "{sent:?}"
        );
        assert!(sent.iter().any(|l| l.contains("UNSELECT")), "{sent:?}");
        assert!(
            sent.iter().any(|l| l.contains("PREVIEW (100 FUZZY)")),
            "{sent:?}"
        );
        assert!(
            sent.iter().any(|l| l.contains("SIZE MAILBOXID")),
            "{sent:?}"
        );

        // Unadvertised: refused locally, only LOGIN crosses.
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1] mock ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK [CAPABILITY IMAP4rev1] logged in\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unexpected\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        assert!(matches!(
            client.fetch_binary_section(9, "2", 1024),
            Err(MailError::Unsupported(_))
        ));
        assert!(matches!(
            client.status_extended("INBOX"),
            Err(MailError::Unsupported(_))
        ));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        // LOGIN + one CAPABILITY refresh + LOGOUT; no FETCH,
        // STATUS or APPEND for the unadvertised extensions.
        assert_eq!(sent.len(), 3, "{sent:?}");
        assert!(
            !sent
                .iter()
                .any(|l| l.contains("FETCH") || l.contains("STATUS") || l.contains("APPEND")),
            "{sent:?}"
        );
    }

    #[test]
    fn imap_urlauth_wire_gen_urlfetch_resetkey_catenate() {
        // RFC 4467 GENURLAUTH/URLFETCH/RESETKEY over a mock
        // server, CATENATE minting, mismatched-ticket refusal,
        // and local refusal when URLAUTH is unadvertised.
        let caps = "IMAP4rev1 URLAUTH CATENATE";
        let token = "91354a473744909de610943775f92038";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] mock ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK [CAPABILITY {caps}] logged in\r\n"));
                } else if upper.contains(" GENURLAUTH") {
                    // Mint by appending :internal:<token> to each
                    // quoted rump; UID 99 gets a mismatched ticket
                    // (different UID) to prove refusal.
                    let mut minted = Vec::new();
                    let mut rest = line.as_str();
                    while let Some(open) = rest.find('"') {
                        let (rump, remainder) = parse_quoted(&rest[open..]).unwrap();
                        let rump = if rump.contains("UID=99") {
                            rump.replace("UID=99", "UID=100")
                        } else {
                            rump
                        };
                        minted.push(format!("\"{rump}:internal:{token}\""));
                        rest = remainder;
                    }
                    send(w, &format!("* GENURLAUTH {}\r\n", minted.join(" ")));
                    send(w, &format!("{tag} OK GENURLAUTH completed\r\n"));
                } else if upper.contains(" URLFETCH") {
                    // Echo the first URL with a literal, NIL the rest.
                    let open = line.find('"').unwrap();
                    let (url, remainder) = parse_quoted(&line[open..]).unwrap();
                    let mut reply = format!("* URLFETCH \"{url}\" {{4}}\r\npart");
                    let mut rest = remainder;
                    while let Some(open) = rest.find('"') {
                        let (url, remainder) = parse_quoted(&rest[open..]).unwrap();
                        reply.push_str(&format!(" \"{url}\" NIL"));
                        rest = remainder;
                    }
                    reply.push_str("\r\n");
                    send(w, &reply);
                    send(w, &format!("{tag} OK URLFETCH completed\r\n"));
                } else if upper.contains(" RESETKEY") {
                    if upper.contains("INBOX") {
                        send(w, &format!("{tag} OK [URLMECH INTERNAL] key reset\r\n"));
                    } else {
                        send(w, &format!("{tag} OK all keys removed\r\n"));
                    }
                } else if upper.contains(" APPEND") {
                    let mut current = line.clone();
                    loop {
                        let Some(open) = current.rfind('{') else {
                            break;
                        };
                        if !current.ends_with('}') {
                            break;
                        }
                        let inner = &current[open + 1..current.len() - 1];
                        let n: usize = inner.trim_end_matches('+').parse().unwrap();
                        if !inner.ends_with('+') {
                            send(w, "+ ready for literal\r\n");
                        }
                        let mut body = vec![0u8; n];
                        r.read_exact(&mut body).unwrap();
                        current = recv(r, t);
                    }
                    send(w, &format!("{tag} OK [APPENDUID 777 61] catenated\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unexpected\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("joe@example.com", &Secret::new("fake-password-123"))
            .unwrap();
        assert!(client.supports_urlauth());
        let now = 1_700_000_000i64;

        // Batch mint, order preserved.
        let minted = client
            .gen_urlauth(
                &[
                    (
                        "imap://joe@example.com/INBOX/;UID=20/;SECTION=1.2;URLAUTH=submit+fred",
                        "INTERNAL",
                    ),
                    (
                        "imap://joe@example.com/INBOX/;UID=21;URLAUTH=authuser",
                        "internal",
                    ),
                ],
                now,
            )
            .unwrap();
        assert_eq!(minted.len(), 2);
        assert!(minted.iter().all(|u| u.is_authorized()));
        assert_eq!(minted[0].uid, Some(20));

        // Mismatched ticket (server minted UID=100 for UID=99)
        // is refused, token not echoed.
        let err = client
            .gen_urlauth_one(
                "imap://joe@example.com/INBOX/;UID=99;URLAUTH=authuser",
                "INTERNAL",
                now,
            )
            .unwrap_err();
        assert!(matches!(err, MailError::Protocol(_)), "{err}");
        assert!(!err.to_string().contains(token));

        // Local validation: no owner / no access / already full.
        for bad in [
            "imap://example.com/INBOX/;UID=20;URLAUTH=authuser",
            "imap://joe@example.com/INBOX/;UID=20",
        ] {
            assert!(matches!(
                client.gen_urlauth_one(bad, "INTERNAL", now),
                Err(MailError::InvalidInput(_))
            ));
        }

        // URLFETCH: data for the first, NIL for the second.
        let urls: Vec<String> = minted.iter().map(|u| u.to_url()).collect();
        let results = client
            .urlfetch(&[urls[0].as_str(), urls[1].as_str()], now)
            .unwrap();
        assert_eq!(results[0].data.as_deref(), Some(b"part".as_slice()));
        assert_eq!(results[1].data, None);

        // CATENATE minting: plain URL part gains owner+access,
        // is minted, then redeemed in the APPEND.
        let appended = client
            .append_catenate_authorized(
                "INBOX",
                &Flags::default(),
                None,
                &[
                    crate::imap_access::CatenatePart::Text(b"Subject: fwd\r\n\r\n".to_vec()),
                    crate::imap_access::CatenatePart::Url(
                        "imap://example.com/INBOX;UID=20/;SECTION=2".into(),
                    ),
                ],
                "joe",
                &crate::imap_urlauth::UrlAuthAccess::User("joe".into()),
                None,
                now,
            )
            .unwrap();
        assert_eq!(appended.uid, Some(61));

        // RESETKEY both forms.
        let mechs = client.resetkey(Some("INBOX"), &[]).unwrap();
        assert_eq!(mechs.len(), 1);
        assert_eq!(mechs[0].name, "INTERNAL");
        assert!(client.resetkey(None, &[]).unwrap().is_empty());
        assert!(matches!(
            client.resetkey(None, &["INTERNAL"]),
            Err(MailError::InvalidInput(_))
        ));

        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert!(
            sent.iter().any(|l| l.contains(
                "GENURLAUTH \"imap://joe@example.com/INBOX/;UID=20/;SECTION=1.2;URLAUTH=submit+fred\" INTERNAL"
            )),
            "{sent:?}"
        );
        assert!(
            sent.iter().any(|l| l.contains(&format!(
                "URL \"imap://joe@example.com/INBOX/;UID=20/;SECTION=2;URLAUTH=user+joe:internal:{token}\""
            ))),
            "{sent:?}"
        );
        assert!(
            sent.iter().any(|l| l.contains("RESETKEY \"INBOX\"")),
            "{sent:?}"
        );

        // Unadvertised: refused locally, nothing but LOGIN/LOGOUT.
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1] mock ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK [CAPABILITY IMAP4rev1] logged in\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unexpected\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("joe@example.com", &Secret::new("fake-password-123"))
            .unwrap();
        assert!(matches!(
            client.gen_urlauth_one(
                "imap://joe@example.com/INBOX/;UID=20;URLAUTH=authuser",
                "INTERNAL",
                now,
            ),
            Err(MailError::Unsupported(_))
        ));
        assert!(matches!(
            client.resetkey(Some("INBOX"), &[]),
            Err(MailError::Unsupported(_))
        ));
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert!(
            !sent
                .iter()
                .any(|l| l.contains("GENURLAUTH") || l.contains("RESETKEY")),
            "{sent:?}"
        );
    }

    #[test]
    fn expunge_uid_expunge_and_noop_event_collection() {
        let (port, _transcript, server) = mock_server(push_handler());
        let mut client = push_client(port);
        client.select("INBOX").unwrap();
        let _ = client.take_events();
        client.noop().unwrap();
        assert_eq!(
            client.take_events(),
            vec![MailboxEvent::Exists { count: 5 }]
        );
        assert_eq!(client.expunge().unwrap(), vec![1, 1]);
        assert_eq!(client.uid_expunge("41:42").unwrap(), vec![2]);
        // Bad UID sets are refused before any bytes are sent.
        assert!(matches!(
            client.uid_expunge("1,,2"),
            Err(MailError::InvalidInput(_))
        ));
        assert!(matches!(
            client.uid_expunge(""),
            Err(MailError::InvalidInput(_))
        ));
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn condstore_select_and_changed_since_flag_sync() {
        let (port, transcript, server) = mock_server(push_handler());
        let mut client = push_client(port);
        let info = client.select_condstore("INBOX").unwrap();
        assert_eq!(info.highest_modseq, Some(900));
        assert_eq!(info.uid_validity, Some(777));
        let changed = client.fetch_changed_since("1:*", 900).unwrap();
        assert_eq!(changed.len(), 2);
        assert_eq!(changed[0].0, 42);
        assert!(changed[0].1.read && changed[0].1.flagged);
        assert_eq!(changed[0].2, Some(901));
        assert_eq!(changed[1].0, 43);
        assert!(changed[1].1.deleted);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert!(sent
            .iter()
            .any(|l| l.contains("SELECT \"INBOX\" (CONDSTORE)")));
        assert!(sent
            .iter()
            .any(|l| l.contains("UID FETCH 1:* (UID FLAGS MODSEQ) (CHANGEDSINCE 900)")));
    }

    /// Mock advertising CONDSTORE + ENABLE (no QRESYNC).
    /// `enable_mode`: 0 confirm, 1 tagged NO, 2 OK but
    /// `* ENABLED` omits CONDSTORE. Folder "Nomodseq" answers
    /// `[NOMODSEQ]`; conditional STORE of 42:43 conflicts on
    /// 43 (`[MODIFIED 43]`), other conditional stores apply.
    fn condstore_handler(
        enable_mode: u8,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(
                w,
                "* OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS CONDSTORE ENABLE] mock\r\n",
            );
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(
                        w,
                        "* CAPABILITY IMAP4rev1 IDLE UIDPLUS CONDSTORE ENABLE\r\n",
                    );
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" ENABLE") {
                    match enable_mode {
                        1 => send(w, &format!("{tag} NO enable refused\r\n")),
                        2 => {
                            send(w, "* ENABLED\r\n");
                            send(w, &format!("{tag} OK enabled\r\n"));
                        }
                        _ => {
                            send(w, "* ENABLED CONDSTORE\r\n");
                            send(w, &format!("{tag} OK enabled\r\n"));
                        }
                    }
                } else if upper.contains(" SELECT") || upper.contains(" EXAMINE") {
                    send(w, "* 2 EXISTS\r\n* 0 RECENT\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    if upper.contains("NOMODSEQ") {
                        send(w, "* OK [NOMODSEQ] no permanent modseqs\r\n");
                    } else {
                        send(w, "* OK [HIGHESTMODSEQ 900] modseq\r\n");
                    }
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UNCHANGEDSINCE") {
                    if upper.contains("STORE 42:43") {
                        // 42 applied (new modseq 901); 43 was
                        // touched by another client at 905, so
                        // the store skipped it: FETCH shows its
                        // current state, tagged OK names it.
                        send(w, "* 1 FETCH (UID 42 FLAGS (\\Seen) MODSEQ (901))\r\n");
                        send(w, "* 2 FETCH (UID 43 FLAGS (\\Flagged) MODSEQ (905))\r\n");
                        send(
                            w,
                            &format!("{tag} OK [MODIFIED 43] conditional store failed\r\n"),
                        );
                    } else {
                        send(
                            w,
                            "* 1 FETCH (UID 42 FLAGS (\\Seen \\Flagged) MODSEQ (902))\r\n",
                        );
                        send(w, &format!("{tag} OK store done\r\n"));
                    }
                } else if upper.contains("CHANGEDSINCE") {
                    send(w, "* 1 FETCH (UID 42 FLAGS (\\Seen) MODSEQ (901))\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    #[test]
    fn condstore_enable_then_conditional_store_conflict() {
        let (port, transcript, server) = mock_server(condstore_handler(0));
        let mut client = push_client(port);
        assert!(client.supports_condstore() && client.supports_enable());
        assert!(!client.condstore_enabled() && !client.condstore_active());
        // Plain SELECT first: CONDSTORE not active, so both
        // CHANGEDSINCE and UNCHANGEDSINCE are refused locally
        // instead of drawing a server BAD.
        let seen = Flags {
            read: true,
            ..Flags::default()
        };
        client.select("INBOX").unwrap();
        assert!(matches!(
            client.fetch_changed_since("42", 900),
            Err(MailError::Unsupported(_))
        ));
        assert!(matches!(
            client.store_flags_unchanged_since("42", FlagStoreMode::Add, &seen, 900),
            Err(MailError::Unsupported(_))
        ));
        // ENABLE CONDSTORE is confirmed and idempotent; a plain
        // SELECT now reports HIGHESTMODSEQ.
        client.enable_condstore().unwrap();
        client.enable_condstore().unwrap();
        assert!(client.condstore_enabled());
        let info = client.select("INBOX").unwrap();
        assert_eq!(info.highest_modseq, Some(900));
        assert!(!info.nomodseq);
        assert!(client.condstore_active());
        // Bad inputs are refused before any bytes are sent.
        assert!(matches!(
            client.store_flags_unchanged_since("42", FlagStoreMode::Add, &seen, 0),
            Err(MailError::InvalidInput(_))
        ));
        assert!(matches!(
            client.store_flags_unchanged_since("42", FlagStoreMode::Add, &Flags::default(), 900),
            Err(MailError::InvalidInput(_))
        ));
        assert!(matches!(
            client.fetch_changed_since("42", 0),
            Err(MailError::InvalidInput(_))
        ));
        // Conflict: 42 applies, 43 was modified since 900 and
        // must be reported, not overwritten.
        let result = client
            .store_flags_unchanged_since("42:43", FlagStoreMode::Add, &seen, 900)
            .unwrap();
        assert!(!result.all_applied());
        assert_eq!(result.modified, vec![43]);
        assert_eq!(result.updated.len(), 1);
        assert_eq!(result.updated[0].0, 42);
        assert!(result.updated[0].1.read);
        assert_eq!(result.updated[0].2, Some(901));
        assert_eq!(result.conflict_state.len(), 1);
        assert_eq!(result.conflict_state[0].0, 43);
        assert!(result.conflict_state[0].1.flagged && !result.conflict_state[0].1.read);
        assert_eq!(result.conflict_state[0].2, Some(905));
        // Returned, not double-queued as mailbox events.
        assert!(client
            .take_events()
            .iter()
            .all(|e| !matches!(e, MailboxEvent::FlagsChanged { .. })));
        // Clean conditional store: no MODIFIED, all applied.
        let flagged = Flags {
            flagged: true,
            ..Flags::default()
        };
        let result = client
            .store_flags_unchanged_since("42", FlagStoreMode::Add, &flagged, 901)
            .unwrap();
        assert!(result.all_applied());
        assert_eq!(result.updated[0].2, Some(902));
        // CHANGEDSINCE works under ENABLE (no SELECT parameter).
        let changed = client.fetch_changed_since("42:43", 900).unwrap();
        assert_eq!(changed.len(), 1);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert_eq!(
            sent.iter().filter(|l| l.contains(" ENABLE ")).count(),
            1,
            "{sent:?}"
        );
        assert!(sent.iter().any(|l| l.contains(" ENABLE CONDSTORE")));
        assert!(sent
            .iter()
            .any(|l| { l.contains("UID STORE 42:43 (UNCHANGEDSINCE 900) +FLAGS (\\Seen)") }));
        assert!(sent
            .iter()
            .any(|l| { l.contains("UID STORE 42 (UNCHANGEDSINCE 901) +FLAGS (\\Flagged)") }));
    }

    #[test]
    fn condstore_enable_refusal_and_nomodseq_fallback() {
        // Tagged NO refusal: error, not assumed on, and a retry
        // on the same connection does not re-ask.
        let (port, transcript, server) = mock_server(condstore_handler(1));
        let mut client = push_client(port);
        assert!(matches!(
            client.enable_condstore(),
            Err(MailError::Server(_))
        ));
        assert!(!client.condstore_enabled());
        assert!(matches!(
            client.enable_condstore(),
            Err(MailError::Unsupported(_))
        ));
        // Fallback: SELECT (CONDSTORE) still activates it for
        // the folder, and NOMODSEQ is reported distinctly.
        let info = client.select_condstore("Nomodseq").unwrap();
        assert!(info.nomodseq);
        assert_eq!(info.highest_modseq, None);
        assert!(client.condstore_active());
        // No permanent modseqs: both modifiers refused locally
        // so the caller falls back knowingly.
        let seen = Flags {
            read: true,
            ..Flags::default()
        };
        assert!(matches!(
            client.fetch_changed_since("42", 900),
            Err(MailError::Unsupported(_))
        ));
        assert!(matches!(
            client.store_flags_unchanged_since("42", FlagStoreMode::Add, &seen, 900),
            Err(MailError::Unsupported(_))
        ));
        // A folder with modseqs on the same connection works.
        let info = client.select_condstore("INBOX").unwrap();
        assert_eq!(info.highest_modseq, Some(900));
        assert!(!info.nomodseq);
        assert_eq!(client.fetch_changed_since("42", 900).unwrap().len(), 1);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert_eq!(
            sent.iter().filter(|l| l.contains(" ENABLE ")).count(),
            1,
            "refusal is sticky per connection: {sent:?}"
        );
        assert!(!sent.iter().any(|l| l.contains("UNCHANGEDSINCE")));
        assert_eq!(
            sent.iter().filter(|l| l.contains("CHANGEDSINCE")).count(),
            1,
            "only the INBOX fetch was sent: {sent:?}"
        );

        // Tagged OK whose * ENABLED omits CONDSTORE: also a
        // refusal, never silently assumed on.
        let (port, _t, server) = mock_server(condstore_handler(2));
        let mut client = push_client(port);
        assert!(matches!(
            client.enable_condstore(),
            Err(MailError::Unsupported(_))
        ));
        assert!(!client.condstore_enabled());
        client.logout().unwrap();
        server.join().unwrap();

        // No ENABLE advertised (push_handler): refused locally,
        // nothing sent; SELECT (CONDSTORE) remains available.
        let (port, transcript, server) = mock_server(push_handler());
        let mut client = push_client(port);
        assert!(matches!(
            client.enable_condstore(),
            Err(MailError::NotConfigured(_))
        ));
        assert_eq!(
            client.select_condstore("INBOX").unwrap().highest_modseq,
            Some(900)
        );
        client.logout().unwrap();
        server.join().unwrap();
        assert!(!transcript
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains(" ENABLE ")));
    }

    #[test]
    fn parse_untagged_event_shapes() {
        assert_eq!(
            parse_untagged_event("* 3 EXISTS"),
            Some(MailboxEvent::Exists { count: 3 })
        );
        assert_eq!(
            parse_untagged_event("* 1 RECENT"),
            Some(MailboxEvent::Recent { count: 1 })
        );
        assert_eq!(
            parse_untagged_event("* 2 EXPUNGE"),
            Some(MailboxEvent::Expunge { seq: 2 })
        );
        assert_eq!(
            parse_untagged_event("* VANISHED (EARLIER) 41:43,45"),
            Some(MailboxEvent::Vanished {
                uid_set: "41:43,45".into(),
                earlier: true
            })
        );
        assert_eq!(parse_uid_set("41:43,45"), vec![41, 42, 43, 45]);
        // Body fetches and other untagged lines are not events.
        assert_eq!(
            parse_untagged_event("* 2 FETCH (UID 42 FLAGS (\\Seen) BODY[] {10}"),
            None
        );
        assert_eq!(parse_untagged_event("* OK still here"), None);
        assert_eq!(parse_untagged_event("* SEARCH 41 42"), None);
        assert_eq!(parse_untagged_event("garbage"), None);
        assert_eq!(parse_untagged_event("* x EXISTS"), None);
        assert!(matches!(
            parse_untagged_event("* BYE server going away"),
            Some(MailboxEvent::Bye(_))
        ));
    }

    #[test]
    fn apply_mailbox_events_flags_vanished_and_resync_hints() {
        let mut store = crate::demo_mailbox(1_700_000_000);
        let account = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&account, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut ids = Vec::new();
        for (i, msg) in store
            .messages
            .iter_mut()
            .filter(|m| m.folder_id == inbox)
            .take(2)
            .enumerate()
        {
            msg.labels = vec![format!("imap:777:{}", 42 + i)];
            ids.push(msg.id.clone());
        }
        assert_eq!(ids.len(), 2);
        let events = vec![
            MailboxEvent::Exists { count: 9 },
            MailboxEvent::FlagsChanged {
                seq: 2,
                uid: Some(42),
                flags: Flags {
                    read: true,
                    flagged: true,
                    ..Flags::default()
                },
                modseq: Some(901),
            },
            MailboxEvent::Vanished {
                uid_set: "43".into(),
                earlier: false,
            },
            MailboxEvent::Expunge { seq: 1 },
        ];
        let report = apply_mailbox_events(&mut store, &account, &inbox, &events);
        assert_eq!(report.flags_updated, 1);
        assert_eq!(report.removed, 1);
        assert_eq!(report.expunges_seen, 1);
        assert_eq!(report.exists, Some(9));
        // EXPUNGE by sequence cannot be mapped locally.
        assert!(report.needs_resync);
        let kept = store.message(&ids[0]).unwrap();
        assert!(kept.flags.read && kept.flags.flagged);
        assert!(store.message(&ids[1]).is_none());
        // Unknown-UID flag change also asks for a re-sync and
        // touches nothing.
        let report = apply_mailbox_events(
            &mut store,
            &account,
            &inbox,
            &[MailboxEvent::FlagsChanged {
                seq: 7,
                uid: Some(999),
                flags: Flags::default(),
                modseq: None,
            }],
        );
        assert_eq!(report.flags_updated, 0);
        assert!(report.needs_resync);
    }

    /// Mock advertising ENABLE/QRESYNC: QRESYNC SELECT answers
    /// VANISHED (EARLIER) + a flag FETCH, CHANGEDSINCE VANISHED
    /// answers VANISHED + FETCH, IDLE delivers VANISHED.
    fn qresync_handler() -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(
                w,
                "* OK [CAPABILITY IMAP4rev1 IDLE UIDPLUS CONDSTORE ENABLE QRESYNC] mock\r\n",
            );
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(
                        w,
                        "* CAPABILITY IMAP4rev1 IDLE UIDPLUS CONDSTORE ENABLE QRESYNC\r\n",
                    );
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" ENABLE") {
                    send(w, "* ENABLED QRESYNC\r\n");
                    send(w, &format!("{tag} OK enabled\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 2 EXISTS\r\n* 0 RECENT\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, "* OK [UIDNEXT 45] next\r\n");
                    send(w, "* OK [HIGHESTMODSEQ 902] modseq\r\n");
                    if upper.contains("QRESYNC") {
                        send(w, "* VANISHED (EARLIER) 41\r\n");
                        send(
                            w,
                            "* 2 FETCH (UID 42 FLAGS (\\Seen \\Flagged) MODSEQ (901))\r\n",
                        );
                    }
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("CHANGEDSINCE") && upper.contains("VANISHED") {
                    send(w, "* VANISHED 43\r\n");
                    send(w, "* 2 FETCH (UID 42 FLAGS (\\Seen) MODSEQ (902))\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" IDLE") {
                    send(w, "+ idling\r\n");
                    send(w, "* VANISHED 44\r\n");
                    let done = recv(r, t);
                    assert_eq!(done, "DONE");
                    send(w, &format!("{tag} OK idle done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    #[test]
    fn qresync_enable_select_changed_since_vanished_and_idle() {
        let (port, transcript, server) = mock_server(qresync_handler());
        let mut client = push_client(port);
        assert!(client.supports_qresync());
        assert!(client.supports_enable());
        assert!(!client.qresync_enabled());
        // VANISHED fetch before ENABLE is refused locally.
        assert!(matches!(
            client.fetch_changed_since_vanished("41:44", 900),
            Err(MailError::Unsupported(_))
        ));
        let selected = client
            .select_qresync(
                "INBOX",
                &QresyncParams {
                    uid_validity: 777,
                    modseq: 900,
                    known_uids: Some("41:43".into()),
                },
            )
            .unwrap();
        assert!(client.qresync_enabled());
        assert_eq!(selected.info.uid_validity, Some(777));
        assert_eq!(selected.info.highest_modseq, Some(902));
        assert_eq!(selected.vanished_earlier, vec![41]);
        assert_eq!(selected.flag_changes.len(), 1);
        assert_eq!(selected.flag_changes[0].0, 42);
        assert!(selected.flag_changes[0].1.read && selected.flag_changes[0].1.flagged);
        assert_eq!(selected.flag_changes[0].2, Some(901));
        // Returned in QresyncSelect, not double-queued as events
        // (only the SELECT EXISTS/RECENT remain queued).
        assert!(client
            .take_events()
            .iter()
            .all(|e| !matches!(e, MailboxEvent::Vanished { .. })));
        // ENABLE is idempotent: a second select sends no ENABLE.
        client.enable_qresync().unwrap();
        let changed = client.fetch_changed_since_vanished("41:44", 900).unwrap();
        assert_eq!(changed.vanished, vec![43]);
        assert_eq!(changed.changed.len(), 1);
        assert_eq!(changed.changed[0].0, 42);
        assert!(changed.changed[0].1.read);
        // IDLE on a QRESYNC connection delivers VANISHED, which
        // must count as a resync-worthy update, not Other.
        let events = client.idle_wait(Duration::from_secs(5)).unwrap();
        assert_eq!(events, vec![IdleEvent::Vanished("44".into())]);
        assert!(events[0].needs_resync());
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        assert_eq!(
            sent.iter().filter(|l| l.contains(" ENABLE ")).count(),
            1,
            "{sent:?}"
        );
        assert!(sent
            .iter()
            .any(|l| l.contains("SELECT \"INBOX\" (QRESYNC (777 900 41:43))")));
        assert!(sent.iter().any(|l| {
            l.contains("UID FETCH 41:44 (UID FLAGS MODSEQ) (CHANGEDSINCE 900 VANISHED)")
        }));
    }

    #[test]
    fn qresync_refused_without_capability_or_bad_params() {
        // push_handler advertises no QRESYNC/ENABLE.
        let (port, transcript, server) = mock_server(push_handler());
        let mut client = push_client(port);
        assert!(!client.supports_qresync());
        assert!(matches!(
            client.enable_qresync(),
            Err(MailError::NotConfigured(_))
        ));
        assert!(matches!(
            client.select_qresync(
                "INBOX",
                &QresyncParams {
                    uid_validity: 777,
                    modseq: 900,
                    known_uids: None,
                },
            ),
            Err(MailError::NotConfigured(_))
        ));
        // Bad params are refused before any bytes are sent.
        for params in [
            QresyncParams {
                uid_validity: 0,
                modseq: 900,
                known_uids: None,
            },
            QresyncParams {
                uid_validity: 777,
                modseq: 0,
                known_uids: None,
            },
            QresyncParams {
                uid_validity: 777,
                modseq: 900,
                known_uids: Some("41:*".into()),
            },
            QresyncParams {
                uid_validity: 777,
                modseq: 900,
                known_uids: Some("41,,42".into()),
            },
        ] {
            assert!(matches!(
                client.select_qresync("INBOX", &params),
                Err(MailError::InvalidInput(_))
            ));
        }
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("ENABLE"), "{sent}");
        assert!(!sent.contains("QRESYNC"), "{sent}");
        // compact_uid_set: ranges, dedupe, empty, over-cap.
        assert_eq!(compact_uid_set(&[5, 1, 2, 3, 3]).as_deref(), Some("1:3,5"));
        assert_eq!(compact_uid_set(&[]), None);
        assert_eq!(compact_uid_set(&[0]), None);
        let sparse: Vec<u64> = (0..3000).map(|i| i * 2 + 1).collect();
        assert_eq!(compact_uid_set(&sparse), None, "over the UID-set cap");
    }

    // ---------------- incremental sync mock ----------------

    #[derive(Clone)]
    struct FolderState {
        uids: Vec<u64>,
        uid_validity: u64,
        modseq: u64,
        /// UID whose flags flipped to \Seen via CHANGEDSINCE.
        seen_uid: Option<u64>,
        /// Advertise ENABLE/QRESYNC and answer QRESYNC SELECTs.
        qresync: bool,
        /// Refuse ENABLE with NO (fallback test).
        enable_fails: bool,
        /// UIDs reported as VANISHED (EARLIER) on QRESYNC SELECT.
        vanished: Vec<u64>,
        /// Answer `[NOMODSEQ]` instead of HIGHESTMODSEQ.
        nomodseq: bool,
    }

    /// Stateful single-folder IMAP mock with CONDSTORE, so a
    /// test can mutate the "server" between sync cycles.
    fn stateful_imap_handler(
        state: std::sync::Arc<std::sync::Mutex<FolderState>>,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "* OK mock ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                let snapshot = state.lock().unwrap().clone();
                if upper.contains(" CAPABILITY") {
                    let caps = if snapshot.qresync {
                        "* CAPABILITY IMAP4rev1 AUTH=XOAUTH2 IDLE UIDPLUS CONDSTORE ENABLE QRESYNC\r\n"
                    } else {
                        "* CAPABILITY IMAP4rev1 AUTH=XOAUTH2 IDLE UIDPLUS CONDSTORE\r\n"
                    };
                    send(w, caps);
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" ENABLE") {
                    if snapshot.enable_fails {
                        send(w, &format!("{tag} NO enable refused\r\n"));
                    } else if upper.contains("CONDSTORE") {
                        send(w, "* ENABLED CONDSTORE\r\n");
                        send(w, &format!("{tag} OK enabled\r\n"));
                    } else {
                        send(w, "* ENABLED QRESYNC\r\n");
                        send(w, &format!("{tag} OK enabled\r\n"));
                    }
                } else if upper.contains(" LOGIN") || upper.contains("AUTHENTICATE XOAUTH2") {
                    send(w, &format!("{tag} OK authenticated\r\n"));
                } else if upper.contains(" LIST ") {
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, &format!("* {} EXISTS\r\n", snapshot.uids.len()));
                    send(
                        w,
                        &format!("* OK [UIDVALIDITY {}] validity\r\n", snapshot.uid_validity),
                    );
                    if snapshot.nomodseq {
                        send(w, "* OK [NOMODSEQ] no permanent modseqs\r\n");
                    } else {
                        send(
                            w,
                            &format!("* OK [HIGHESTMODSEQ {}] modseq\r\n", snapshot.modseq),
                        );
                    }
                    if upper.contains("QRESYNC") {
                        if !snapshot.vanished.is_empty() {
                            let set = snapshot
                                .vanished
                                .iter()
                                .map(|u| u.to_string())
                                .collect::<Vec<_>>()
                                .join(",");
                            send(w, &format!("* VANISHED (EARLIER) {set}\r\n"));
                        }
                        if let Some(uid) = snapshot.seen_uid {
                            send(
                                w,
                                &format!(
                                    "* 1 FETCH (UID {uid} FLAGS (\\Seen) MODSEQ {})\r\n",
                                    snapshot.modseq
                                ),
                            );
                        }
                    }
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UID SEARCH") {
                    let list = snapshot
                        .uids
                        .iter()
                        .map(|u| u.to_string())
                        .collect::<Vec<_>>()
                        .join(" ");
                    send(w, &format!("* SEARCH {list}\r\n"));
                    send(w, &format!("{tag} OK search done\r\n"));
                } else if upper.contains("CHANGEDSINCE") {
                    if let Some(uid) = snapshot.seen_uid {
                        send(
                            w,
                            &format!(
                                "* 1 FETCH (UID {uid} FLAGS (\\Seen) MODSEQ {})\r\n",
                                snapshot.modseq
                            ),
                        );
                    }
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains("UID FETCH") && upper.contains("HEADER.FIELDS") {
                    // Batched header fetch: report flags per UID,
                    // with the Message-ID that UID was imported
                    // under (a real server does not change it).
                    for uid in &snapshot.uids {
                        let flags = if snapshot.seen_uid == Some(*uid) {
                            "(\\Seen)"
                        } else {
                            "()"
                        };
                        let header = format!(
                            "From: Maya Chen <maya@example.com>\r\n\
                             To: demo@crabby.local\r\n\
                             Subject: Message {uid}\r\n\
                             Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
                             Message-ID: <msg-{uid}@example.com>\r\n"
                        );
                        send(
                            w,
                            &format!(
                                "* 1 FETCH (UID {uid} FLAGS {flags} RFC822.SIZE {} \
                                 BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID \
                                 IN-REPLY-TO REFERENCES)] {{{}}}\r\n",
                                FULL_MSG.len(),
                                header.len()
                            ),
                        );
                        send(w, &header);
                        send(w, ")\r\n");
                    }
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains("UID FETCH") {
                    // UID FETCH <uid> (BODY.PEEK[] ...)
                    let uid: u64 = line
                        .split_whitespace()
                        .nth(3)
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0);
                    let raw = format!(
                        "From: Maya Chen <maya@example.com>\r\n\
                         To: demo@crabby.local\r\n\
                         Subject: Message {uid}\r\n\
                         Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
                         Message-ID: <msg-{uid}@example.com>\r\n\
                         \r\nBody {uid}\r\n"
                    );
                    send(
                        w,
                        &format!("* 1 FETCH (UID {uid} FLAGS () BODY[] {{{}}}\r\n", raw.len()),
                    );
                    send(w, &raw);
                    send(w, ")\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    fn incremental_store() -> (MailStore, String) {
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@crabby.local");
        store.accounts[0].imap = Some(ServerConfig {
            host: "imap.example.com".into(),
            port: 993,
            tls: TlsMode::ImplicitTls,
            username: "demo@crabby.local".into(),
        });
        (store, acc)
    }

    #[test]
    fn incremental_sync_reconciles_expunge_flags_and_new_mail() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, transcript, server) = mock_server(stateful_imap_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.removed, 0);
        assert_eq!(store.folder_sync.len(), 1);
        assert_eq!(store.folder_sync[0].highest_modseq, Some(10));
        assert_eq!(store.folder_sync[0].last_uid, 2);

        // Another client expunges UID 1, marks UID 2 read, and
        // UID 3 arrives. CONDSTORE reports the flag change.
        {
            let mut s = state.lock().unwrap();
            s.uids = vec![2, 3];
            s.modseq = 11;
            s.seen_uid = Some(2);
        }
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.imported, 1, "only UID 3 is new");
        assert_eq!(report.removed, 1, "UID 1 was expunged elsewhere");
        assert_eq!(report.flags_refreshed, 1, "UID 2 marked read via CONDSTORE");
        assert_eq!(store.folder_sync[0].highest_modseq, Some(11));
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let subjects: Vec<&str> = store
            .folder_messages(&inbox)
            .iter()
            .map(|m| m.subject.as_str())
            .collect();
        assert_eq!(subjects.len(), 2);
        assert!(subjects.contains(&"Message 2") && subjects.contains(&"Message 3"));
        let msg2 = store
            .folder_messages(&inbox)
            .into_iter()
            .find(|m| m.subject == "Message 2")
            .unwrap();
        assert!(msg2.flags.read);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("SELECT \"INBOX\" (CONDSTORE)"), "{sent}");
        assert!(sent.contains("CHANGEDSINCE 10"), "{sent}");
    }

    #[test]
    fn incremental_sync_uses_qresync_vanished_and_flags() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: true,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, transcript, server) = mock_server(stateful_imap_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        // First cycle has no prior modseq: plain CONDSTORE sync.
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.qresync_folders, 0);
        // Another client expunges UID 1, marks UID 2 read, UID 3
        // arrives. QRESYNC SELECT must report both changes.
        {
            let mut s = state.lock().unwrap();
            s.uids = vec![2, 3];
            s.modseq = 11;
            s.seen_uid = Some(2);
            s.vanished = vec![1];
        }
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.qresync_folders, 1);
        assert_eq!(report.imported, 1, "only UID 3 is new");
        assert_eq!(
            report.removed, 1,
            "UID 1 via VANISHED (EARLIER), not double-counted"
        );
        assert_eq!(
            report.flags_refreshed, 1,
            "UID 2 read via QRESYNC flag FETCH"
        );
        assert_eq!(store.folder_sync[0].highest_modseq, Some(11));
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let msgs = store.folder_messages(&inbox);
        assert_eq!(msgs.len(), 2);
        assert!(msgs.iter().any(|m| m.subject == "Message 3"));
        assert!(
            msgs.iter()
                .find(|m| m.subject == "Message 2")
                .unwrap()
                .flags
                .read
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains(" ENABLE QRESYNC"), "{sent}");
        assert!(
            sent.contains("SELECT \"INBOX\" (QRESYNC (777 10 1:2))"),
            "{sent}"
        );
        // QRESYNC replaced the CHANGEDSINCE flag fetch.
        assert!(!sent.contains("CHANGEDSINCE"), "{sent}");
    }

    #[test]
    fn incremental_sync_falls_back_when_enable_refused() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: true,
            enable_fails: true,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, transcript, server) = mock_server(stateful_imap_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        {
            let mut s = state.lock().unwrap();
            s.uids = vec![2, 3];
            s.modseq = 11;
            s.seen_uid = Some(2);
            s.vanished = vec![1];
        }
        // ENABLE is refused: sync must still succeed via the
        // CONDSTORE + SEARCH-diff path, honestly reporting no
        // QRESYNC folder.
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.qresync_folders, 0);
        assert_eq!(report.imported, 1);
        assert_eq!(report.removed, 1);
        assert_eq!(report.flags_refreshed, 1);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains(" ENABLE QRESYNC"), "{sent}");
        assert!(sent.contains("SELECT \"INBOX\" (CONDSTORE)"), "{sent}");
        assert!(sent.contains("CHANGEDSINCE 10"), "{sent}");
    }

    #[test]
    fn incremental_sync_nomodseq_clears_stale_modseq_and_falls_back() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, transcript, server) = mock_server(stateful_imap_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        assert_eq!(report.condstore_folders, 1);
        assert_eq!(report.nomodseq_folders, 0);
        assert_eq!(store.folder_sync[0].highest_modseq, Some(10));
        // Server drops permanent modseqs and UID 2 is marked
        // read elsewhere: flag sync must fall back to batched
        // headers (no CHANGEDSINCE), and the stale modseq must
        // be cleared rather than reused next cycle.
        {
            let mut s = state.lock().unwrap();
            s.nomodseq = true;
            s.seen_uid = Some(2);
        }
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.condstore_folders, 0);
        assert_eq!(report.nomodseq_folders, 1);
        assert_eq!(report.flags_refreshed, 1, "UID 2 read via header FETCH");
        assert_eq!(store.folder_sync[0].highest_modseq, None);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("CHANGEDSINCE"), "{sent}");
        assert!(sent.contains("HEADER.FIELDS"), "{sent}");
    }

    #[test]
    fn uidvalidity_change_relabels_without_duplicates_or_deletes() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, _t, server) = mock_server(stateful_imap_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        // Server rebuilt the mailbox: new UIDVALIDITY, same
        // messages under the same UIDs.
        state.lock().unwrap().uid_validity = 888;
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.validity_changed_folders, 1);
        assert_eq!(report.imported, 0, "Message-ID dedupe, no duplicates");
        assert_eq!(report.removed, 0, "validity change alone deletes nothing");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let msgs = store.folder_messages(&inbox);
        assert_eq!(msgs.len(), 2);
        assert!(msgs
            .iter()
            .all(|m| m.labels.iter().any(|l| l.starts_with("imap:888:"))));
        assert!(msgs
            .iter()
            .all(|m| !m.labels.iter().any(|l| l.starts_with("imap:777:"))));
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn mailbox_events_never_act_on_another_folders_uid_or_stale_modseq() {
        let mut store = crate::demo_mailbox(1_700_000_000);
        let account = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&account, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let trash = store
            .system_folder(&account, FolderKind::Trash)
            .unwrap()
            .id
            .clone();
        // Filed locally into Trash, still carrying its Inbox
        // sync label (pending offline move), UID 42.
        let filed_id = {
            let msg = store
                .messages
                .iter_mut()
                .find(|m| m.folder_id == inbox)
                .unwrap();
            msg.folder_id = trash.clone();
            msg.labels = vec!["imap:777:42".into()];
            msg.modseq = Some(901);
            msg.flags = Flags {
                read: true,
                ..Flags::default()
            };
            msg.id.clone()
        };
        // Trash events for UID 42 (a different mailbox's UID 42)
        // must neither reflag nor delete the filed copy.
        let report = apply_mailbox_events(
            &mut store,
            &account,
            &trash,
            &[
                MailboxEvent::FlagsChanged {
                    seq: 1,
                    uid: Some(42),
                    flags: Flags::default(),
                    modseq: Some(999),
                },
                MailboxEvent::Vanished {
                    uid_set: "42".into(),
                    earlier: false,
                },
            ],
        );
        assert_eq!(report.flags_updated, 0);
        assert_eq!(report.removed, 0);
        assert!(report.needs_resync, "ambiguous identity asks for resync");
        let kept = store.message(&filed_id).unwrap();
        assert!(kept.flags.read, "flags untouched by another folder");
        assert_eq!(kept.modseq, Some(901));

        // In its own folder, a stale (lower modseq) and an
        // equal-modseq conflicting record are both ignored; a
        // newer record applies.
        store.message_mut(&filed_id).unwrap().folder_id = inbox.clone();
        for (modseq, read) in [(900, false), (901, false)] {
            apply_mailbox_events(
                &mut store,
                &account,
                &inbox,
                &[MailboxEvent::FlagsChanged {
                    seq: 1,
                    uid: Some(42),
                    flags: Flags {
                        read,
                        flagged: true,
                        ..Flags::default()
                    },
                    modseq: Some(modseq),
                }],
            );
            let kept = store.message(&filed_id).unwrap();
            assert!(kept.flags.read && !kept.flags.flagged, "modseq {modseq}");
            assert_eq!(kept.modseq, Some(901));
        }
        apply_mailbox_events(
            &mut store,
            &account,
            &inbox,
            &[MailboxEvent::FlagsChanged {
                seq: 1,
                uid: Some(42),
                flags: Flags {
                    flagged: true,
                    ..Flags::default()
                },
                modseq: Some(902),
            }],
        );
        let kept = store.message(&filed_id).unwrap();
        assert!(!kept.flags.read && kept.flags.flagged);
        assert_eq!(kept.modseq, Some(902));
    }

    #[test]
    fn uidvalidity_change_unblocks_pending_move_without_duplicate() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, _t, server) = mock_server(stateful_imap_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        // Offline: file Message 1 into Trash (pending move).
        let trash = store
            .system_folder(&acc, FolderKind::Trash)
            .unwrap()
            .id
            .clone();
        let filed_id = store
            .messages
            .iter()
            .find(|m| m.subject == "Message 1")
            .unwrap()
            .id
            .clone();
        store.message_mut(&filed_id).unwrap().folder_id = trash.clone();
        // Server rebuilds the mailbox: new validity, new (lower)
        // modseq epoch, same messages/UIDs.
        {
            let mut s = state.lock().unwrap();
            s.uid_validity = 888;
            s.modseq = 5;
        }
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.validity_changed_folders, 1);
        assert_eq!(report.imported, 0, "filed copy re-matched, no duplicate");
        assert_eq!(report.removed, 0);
        assert_eq!(store.messages.len(), 2);
        let filed = store.message(&filed_id).unwrap();
        assert_eq!(filed.folder_id, trash, "still filed where the user put it");
        assert!(
            filed.labels.iter().any(|l| l == "imap:888:1"),
            "re-labelled under the new validity: {:?}",
            filed.labels
        );
        assert_eq!(filed.modseq, None, "old-epoch modseq cleared");
        // New modseq epoch stored as reported, not maxed with
        // the old epoch's higher value.
        assert_eq!(store.folder_sync[0].highest_modseq, Some(5));
        assert_eq!(store.folder_sync[0].uid_validity, Some(888));
        // The pending move now names the new identity, so the
        // next push can proceed instead of failing forever.
        let remote = vec![
            RemoteFolder {
                name: "INBOX".into(),
                delimiter: None,
                attributes: Vec::new(),
                kind: FolderKind::Inbox,
                status: None,
            },
            RemoteFolder {
                name: "Trash".into(),
                delimiter: None,
                attributes: Vec::new(),
                kind: FolderKind::Trash,
                status: None,
            },
        ];
        let pending = pending_moves(&store, &acc, &remote);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].source_uid_validity, Some(888));
        assert_eq!(pending[0].source_uid, 1);
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn duplicate_local_copies_all_reconcile_on_expunge() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, _t, server) = mock_server(stateful_imap_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        // Duplicate delivery / restored backup: a second local
        // copy of UID 1 under a different local id.
        let mut dup = store
            .messages
            .iter()
            .find(|m| m.subject == "Message 1")
            .unwrap()
            .clone();
        dup.id = "duplicate-copy".into();
        store.messages.push(dup);
        assert_eq!(store.messages.len(), 3);
        // Another client expunges UID 1; HIGHESTMODSEQ also
        // regresses (stale/hostile) and must not be stored.
        {
            let mut s = state.lock().unwrap();
            s.uids = vec![2];
            s.modseq = 3;
        }
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.removed, 2, "both copies of UID 1 reconciled");
        assert_eq!(store.messages.len(), 1);
        assert_eq!(store.messages[0].subject, "Message 2");
        assert_eq!(
            store.folder_sync[0].highest_modseq,
            Some(10),
            "modseq never regresses within one validity"
        );
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn vanished_mailbox_is_reported_and_local_mail_kept() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, _t, server) = mock_server(stateful_imap_handler(state));
        let (mut store, acc) = incremental_store();
        // Previously synced Projects folder with local mail;
        // the mock LIST no longer lists it.
        let projects = store.add_custom_folder(&acc, "Projects", None).unwrap();
        store.folder_sync.push(crate::FolderSyncState {
            account_id: acc.clone(),
            remote_folder: "Projects".into(),
            uid_validity: Some(555),
            highest_modseq: Some(9),
            last_uid: 7,
        });
        let mut kept = crate::parse_mime_message(
            "From: Maya <maya@example.com>\r\nSubject: Kept\r\n\r\nbody\r\n",
        )
        .into_message(&acc, &projects, 1_700_000_000);
        kept.labels = vec!["imap:projects:555:7".into()];
        let kept_id = store.add_message(kept);
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.vanished_folders, vec!["Projects".to_string()]);
        assert!(store.message(&kept_id).is_some(), "local mail kept");
        assert!(
            store
                .folder_sync
                .iter()
                .any(|f| f.remote_folder == "Projects"),
            "sync state kept for a later re-listing"
        );
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn uid_reuse_inside_validity_replaces_local_copy_on_header_cycle() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1, 2],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, _t, server) = mock_server(stateful_imap_handler(state));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        // The server reassigned UID 1 to a different message:
        // from the client's view the held copy's Message-ID no
        // longer matches the header now reported for UID 1.
        // Clear the stored modseq so this cycle takes the
        // batched-header path that can see Message-IDs.
        let old_id = store
            .messages
            .iter()
            .find(|m| m.subject == "Message 1")
            .unwrap()
            .id
            .clone();
        store.message_mut(&old_id).unwrap().message_id_header = Some("replaced@example.com".into());
        store.folder_sync[0].highest_modseq = None;
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_100, 100).unwrap();
        assert_eq!(report.removed, 1, "reused UID's old copy removed");
        assert_eq!(report.imported, 1, "message now holding UID 1 imported");
        assert!(store.message(&old_id).is_none());
        assert!(store
            .messages
            .iter()
            .any(|m| m.message_id_header.as_deref() == Some("msg-1@example.com")));
        assert_eq!(store.messages.len(), 2);
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn sync_authenticates_with_xoauth2_not_login() {
        let state = std::sync::Arc::new(std::sync::Mutex::new(FolderState {
            uids: vec![1],
            uid_validity: 777,
            modseq: 10,
            seen_uid: None,
            qresync: false,
            enable_fails: false,
            vanished: Vec::new(),
            nomodseq: false,
        }));
        let (port, transcript, server) = mock_server(stateful_imap_handler(state));
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let auth = AuthCredential::xoauth2("fake-access-token");
        assert_eq!(
            format!("{auth:?}"),
            "AuthCredential::OAuth token (<redacted>)"
        );
        let report =
            sync_with_client_auth(&mut store, &acc, &mut client, &auth, 1_700_000_000, 100)
                .unwrap();
        assert_eq!(report.imported, 1);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("AUTHENTICATE XOAUTH2"), "{sent}");
        assert!(!sent.contains(" LOGIN"), "{sent}");
        assert!(
            !sent.contains("fake-access-token"),
            "token only base64 on the wire"
        );
    }

    /// Store with one IMAP-imported Inbox message (UID 42,
    /// UIDVALIDITY 777) carrying `att` as its only attachment.
    fn refetch_store(att: Attachment) -> (MailStore, String, String) {
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@crabby.local");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut msg = crate::parse_mime_message(
            "From: Maya <maya@example.com>\r\nSubject: Big file\r\n\r\nsee attached\r\n",
        )
        .into_message(&acc, &inbox, 1_700_000_000);
        msg.labels.push("imap:777:42".into());
        msg.attachments = vec![att];
        let id = store.add_message(msg);
        (store, acc, id)
    }

    /// Scripted IMAP server for attachment re-fetch: LOGIN,
    /// EXAMINE (with `validity`), optional full-message fetch
    /// (`full_msg`), and partial `BODY.PEEK[<section>]` fetches
    /// serving slices of `encoded_part`. `fetch_mode` is "ok",
    /// "nil" (no such part) or "no" (server refusal).
    fn refetch_handler(
        validity: u64,
        encoded_part: String,
        full_msg: Option<String>,
        fetch_mode: &'static str,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1] mock ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 UIDPLUS\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" EXAMINE") || upper.contains(" SELECT") {
                    send(w, "* 2 EXISTS\r\n");
                    send(w, &format!("* OK [UIDVALIDITY {validity}] validity\r\n"));
                    send(w, &format!("{tag} OK [READ-ONLY] examined\r\n"));
                } else if upper.contains("UID FETCH") && upper.contains("BODY.PEEK[]") {
                    let full = full_msg.clone().unwrap_or_default();
                    send(
                        w,
                        &format!("* 2 FETCH (UID 42 BODY[] {{{}}}\r\n", full.len()),
                    );
                    send(w, &full);
                    send(w, ")\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains("UID FETCH") && upper.contains("BODY.PEEK[") {
                    if fetch_mode == "no" {
                        send(w, &format!("{tag} NO no such part\r\n"));
                        continue;
                    }
                    // Section between BODY.PEEK[ and ].
                    let section = upper
                        .split("BODY.PEEK[")
                        .nth(1)
                        .and_then(|rest| rest.split(']').next())
                        .unwrap_or("")
                        .to_string();
                    if fetch_mode == "nil" {
                        send(w, &format!("* 2 FETCH (UID 42 BODY[{section}] NIL)\r\n"));
                        send(w, &format!("{tag} OK fetch done\r\n"));
                        continue;
                    }
                    // Partial range <offset.length> after the section.
                    let (offset, len) = upper
                        .rsplit('<')
                        .next()
                        .and_then(|rest| rest.strip_suffix(">)"))
                        .and_then(|range| range.split_once('.'))
                        .and_then(|(o, l)| {
                            Some((o.parse::<usize>().ok()?, l.parse::<usize>().ok()?))
                        })
                        .unwrap_or((0, encoded_part.len()));
                    let slice = encoded_part
                        .get(offset..(offset + len).min(encoded_part.len()))
                        .unwrap_or("");
                    send(
                        w,
                        &format!(
                            "* 2 FETCH (UID 42 BODY[{section}]<{offset}> {{{}}}\r\n",
                            slice.len()
                        ),
                    );
                    send(w, slice);
                    send(w, ")\r\n");
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    fn refetch_login(port: u16) -> ImapClient<MockTransport> {
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("demo@crabby.local", &Secret::new("fake-password-123"))
            .unwrap();
        client
    }

    #[test]
    fn refetch_attachment_fetches_single_part_in_chunks() {
        let payload: Vec<u8> = (0u8..=255).cycle().take(100).collect();
        let encoded = crate::base64_encode(&payload);
        let att = Attachment::metadata("big.bin", "application/octet-stream", payload.len() as u64)
            .with_remote_part("2", Some("base64"));
        let (mut store, acc, id) = refetch_store(att);
        let (port, transcript, server) = mock_server(refetch_handler(777, encoded, None, "ok"));
        let mut client = refetch_login(port);
        // 16-byte chunks force the partial-fetch loop.
        let fetched =
            refetch_attachment_chunked(&mut store, &acc, &id, 0, &mut client, 16).unwrap();
        assert_eq!(fetched.data, payload);
        assert_eq!(fetched.mime_section, "2");
        assert_eq!(fetched.uid, 42);
        // Small enough to keep locally after the fetch.
        assert_eq!(store.message(&id).unwrap().attachments[0].data, payload);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("EXAMINE \"INBOX\""), "{sent}");
        assert!(
            sent.contains("UID FETCH 42 (UID BODY.PEEK[2]<0.16>)"),
            "{sent}"
        );
        assert!(sent.contains("BODY.PEEK[2]<16.16>"), "{sent}");
        assert!(!sent.contains("BODY.PEEK[]"), "single part only: {sent}");
    }

    #[test]
    fn refetch_attachment_discovers_section_for_legacy_import() {
        let payload = b"legacy attachment bytes".to_vec();
        let encoded = crate::base64_encode(&payload);
        let full = format!(
            "From: Maya <maya@example.com>\r\n\
             Subject: Big file\r\n\
             Content-Type: multipart/mixed; boundary=\"B\"\r\n\
             \r\n\
             --B\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             see attached\r\n\
             --B\r\n\
             Content-Type: application/octet-stream; name=\"big.bin\"\r\n\
             Content-Disposition: attachment; filename=\"big.bin\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {encoded}\r\n\
             --B--\r\n"
        );
        // No section recorded (imported before sections existed).
        let att = Attachment::metadata("big.bin", "application/octet-stream", payload.len() as u64);
        let (mut store, acc, id) = refetch_store(att);
        let (port, transcript, server) =
            mock_server(refetch_handler(777, encoded, Some(full), "ok"));
        let mut client = refetch_login(port);
        let fetched =
            refetch_attachment_with_client(&mut store, &acc, &id, 0, &mut client).unwrap();
        assert_eq!(fetched.data, payload);
        assert_eq!(fetched.mime_section, "2");
        // Backfilled for the next fetch.
        assert_eq!(
            store.message(&id).unwrap().attachments[0]
                .mime_section
                .as_deref(),
            Some("2")
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("BODY.PEEK[]"), "discovery fetch: {sent}");
        assert!(sent.contains("BODY.PEEK[2]"), "then single part: {sent}");
    }

    #[test]
    fn refetch_attachment_refuses_on_uidvalidity_change_and_missing_part() {
        let att = Attachment::metadata("big.bin", "application/octet-stream", 5)
            .with_remote_part("2", Some("base64"));
        let (mut store, acc, id) = refetch_store(att.clone());
        let (port, transcript, server) =
            mock_server(refetch_handler(888, "aGVsbG8=".into(), None, "ok"));
        let mut client = refetch_login(port);
        let err =
            refetch_attachment_with_client(&mut store, &acc, &id, 0, &mut client).unwrap_err();
        assert!(err.to_string().contains("UIDVALIDITY"), "{err}");
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("UID FETCH"), "no fetch on stale UID: {sent}");

        // Server says the part is gone (NIL): honest error, and
        // the attachment stays metadata-only.
        let (mut store, acc, id) = refetch_store(att);
        let (port, _t, server) = mock_server(refetch_handler(777, String::new(), None, "nil"));
        let mut client = refetch_login(port);
        let err =
            refetch_attachment_with_client(&mut store, &acc, &id, 0, &mut client).unwrap_err();
        assert!(err.to_string().contains("no part 2"), "{err}");
        assert!(!store.message(&id).unwrap().attachments[0].has_data());
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn refetch_attachment_caps_and_blockers() {
        // Over the re-fetch cap: refused before any fetch.
        let att = Attachment::metadata(
            "huge.bin",
            "application/octet-stream",
            (MAX_REFETCH_ATTACHMENT_BYTES + 1) as u64,
        )
        .with_remote_part("2", Some("base64"));
        let (mut store, acc, id) = refetch_store(att);
        let msg = store.message(&id).unwrap().clone();
        let blocker = attachment_refetch_blocker(&store, &msg, &msg.attachments[0]).unwrap();
        assert!(blocker.contains("64 MiB"), "{blocker}");
        let (port, transcript, server) =
            mock_server(refetch_handler(777, "aGVsbG8=".into(), None, "ok"));
        let mut client = refetch_login(port);
        let err =
            refetch_attachment_with_client(&mut store, &acc, &id, 0, &mut client).unwrap_err();
        assert!(err.to_string().contains("64 MiB"), "{err}");
        client.logout().unwrap();
        server.join().unwrap();
        assert!(
            !transcript.lock().unwrap().join("\n").contains("FETCH"),
            "cap check precedes the network fetch"
        );

        // Local/demo mail has no server copy to fetch from.
        let (mut store, _acc, id) =
            refetch_store(Attachment::metadata("demo.pdf", "application/pdf", 100));
        store.message_mut(&id).unwrap().labels.clear();
        let msg = store.message(&id).unwrap().clone();
        let blocker = attachment_refetch_blocker(&store, &msg, &msg.attachments[0]).unwrap();
        assert!(blocker.contains("no server copy"), "{blocker}");
        assert!(remote_attachment_ref(&store, &msg).is_none());

        // Declared size does not match the fetched part: refuse
        // to save, stay metadata-only.
        let att = Attachment::metadata("big.bin", "application/octet-stream", 6)
            .with_remote_part("2", Some("base64"));
        let (mut store, acc, id) = refetch_store(att);
        let (port, _t, server) = mock_server(refetch_handler(777, "aGVsbG8=".into(), None, "ok"));
        let mut client = refetch_login(port);
        let err =
            refetch_attachment_with_client(&mut store, &acc, &id, 0, &mut client).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
        assert!(!store.message(&id).unwrap().attachments[0].has_data());
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn outgoing_attachments_build_multipart_that_parses_back() {
        let mut msg = outgoing();
        msg.attachments = vec![Attachment::with_data(
            "notes.txt",
            "text/plain",
            b"attachment body".to_vec(),
        )];
        let raw = msg.build_raw().unwrap();
        assert!(raw.contains("multipart/mixed"), "{raw}");
        assert!(raw.contains("Content-Disposition: attachment; filename=\"notes.txt\""));
        let parsed = crate::parse_mime_message(&raw);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "notes.txt");
        assert_eq!(parsed.attachments[0].data, b"attachment body".to_vec());
        assert!(parsed.body_text.contains(&msg.body) || !parsed.body_text.is_empty());
        // Metadata-only attachments are refused, never dropped.
        msg.attachments = vec![Attachment::metadata(
            "big.bin",
            "application/octet-stream",
            99,
        )];
        assert!(msg.build_raw().is_err());
    }
    #[test]
    fn outgoing_pgp_mime_and_autocrypt_header_build_raw() {
        // Leap-16: prebuilt PGP/MIME body emitted verbatim
        // under its Content-Type; attachments outside the
        // envelope are refused; Autocrypt header folds within
        // line limits and parses back.
        let own = crate::generate_key("Me", "maya@example.com", 1_700_000_000, 0).unwrap();
        let mut msg = outgoing();
        let (ctype, body) =
            crate::build_compose_pgp_mime("protected hello", &[], Some(&own), None, 1_700_000_000)
                .unwrap();
        msg.body = body;
        msg.pgp_mime_content_type = Some(ctype);
        msg.autocrypt_header =
            Some(crate::build_autocrypt_header(&own, "maya@example.com", false).unwrap());
        let raw = msg.build_raw().unwrap();
        assert!(raw.contains("multipart/signed"), "{raw}");
        assert!(raw.contains("Autocrypt: addr=maya@example.com"), "{raw}");
        for line in raw.lines() {
            assert!(line.len() <= 998, "line too long: {}", line.len());
        }
        // The emitted message verifies and the Autocrypt
        // header field is captured on receipt parse.
        let parsed = crate::parse_mime_message(&raw);
        assert!(parsed.autocrypt.is_some());
        let mut ring = crate::Keyring::new();
        ring.import(crate::export_public_key(&own).as_bytes())
            .unwrap();
        let verdict = crate::verify_signed_mime(&raw, &ring, 1_700_000_100).unwrap();
        assert_eq!(
            verdict.kind,
            crate::SigVerdictKind::Valid,
            "{}",
            verdict.detail
        );
        // Attachment outside the envelope: refused.
        msg.attachments = vec![Attachment::with_data("x.txt", "text/plain", b"x".to_vec())];
        assert!(msg.build_raw().is_err());
        // Spoofed extra Autocrypt header: refused.
        let mut msg2 = outgoing();
        msg2.extra_headers = vec![("Autocrypt".into(), "addr=evil@example.com".into())];
        assert!(msg2.build_raw().is_err());
    }
    // ---------------- SMTP PIPELINING/CHUNKING/SIZE mock ----------------

    /// SMTP responder advertising PIPELINING, CHUNKING,
    /// 8BITMIME, DSN, SMTPUTF8 and SIZE. `require_pipeline` withholds every
    /// envelope reply until MAIL + both RCPT lines have been
    /// read, so only a client that truly pipelines (RFC 2920)
    /// completes. `mail_fail_once` refuses the first MAIL FROM
    /// (553) and its RCPTs (503). `bdat_fail_chunk` refuses
    /// that 1-based BDAT chunk once with 552. BDAT payloads are
    /// recorded as `BDAT> len=.. last=.. sum=..` plus, when
    /// small, an escaped `BDATDATA> ..` content line.
    fn smtp_ext_handler(
        size_limit: u64,
        require_pipeline: bool,
        mail_fail_once: bool,
        bdat_fail_chunk: Option<u32>,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            let mut mail_failed = false;
            let mut mail_fail_pending = mail_fail_once;
            let mut bdat_chunk = 0u32;
            let mut bdat_fail_pending = bdat_fail_chunk;
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    send(
                        w,
                        &format!(
                            "250-mock.example.com greets you\r\n250-PIPELINING\r\n250-CHUNKING\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 SIZE {size_limit}\r\n"
                        ),
                    );
                } else if upper.starts_with("MAIL FROM") {
                    if require_pipeline {
                        // Read both RCPT lines before replying to
                        // anything: a stop-and-wait client hangs.
                        let rcpt1 = recv(r, t);
                        let rcpt2 = recv(r, t);
                        send(w, "250 2.1.0 sender ok\r\n");
                        for rcpt in [rcpt1, rcpt2] {
                            if rcpt.to_ascii_uppercase().contains("REJECT@") {
                                send(w, "550 5.1.1 mailbox unavailable\r\n");
                            } else {
                                send(w, "250 2.1.5 recipient ok\r\n");
                            }
                        }
                    } else if mail_fail_pending {
                        mail_fail_pending = false;
                        mail_failed = true;
                        send(w, "553 5.7.1 sender refused\r\n");
                    } else {
                        mail_failed = false;
                        send(w, "250 2.1.0 sender ok\r\n");
                    }
                } else if upper.starts_with("RCPT TO") {
                    if mail_failed {
                        send(w, "503 5.5.1 need MAIL first\r\n");
                    } else if upper.contains("REJECT@") {
                        send(w, "550 5.1.1 mailbox unavailable\r\n");
                    } else {
                        send(w, "250 2.1.5 recipient ok\r\n");
                    }
                } else if upper == "DATA" {
                    send(w, "354 end with <CR><LF>.<CR><LF>\r\n");
                    loop {
                        let data_line = recv(r, t);
                        t.lock().unwrap().push(format!("DATA> {data_line}"));
                        if data_line == "." {
                            break;
                        }
                    }
                    send(w, "250 2.0.0 queued as XYZ789\r\n");
                } else if upper.starts_with("BDAT ") {
                    let mut parts = upper.split_whitespace();
                    let _ = parts.next();
                    let n: usize = parts.next().unwrap().parse().unwrap();
                    let last = parts.next() == Some("LAST");
                    let mut buf = vec![0u8; n];
                    r.read_exact(&mut buf).unwrap();
                    bdat_chunk += 1;
                    let sum: u64 = buf.iter().map(|b| *b as u64).sum();
                    t.lock()
                        .unwrap()
                        .push(format!("BDAT> len={n} last={last} sum={sum}"));
                    if n <= 4096 {
                        let escaped = String::from_utf8_lossy(&buf).replace("\r\n", "\\r\\n");
                        t.lock().unwrap().push(format!("BDATDATA> {escaped}"));
                    }
                    if bdat_fail_pending == Some(bdat_chunk) {
                        bdat_fail_pending = None;
                        send(w, "552 5.2.3 chunk refused\r\n");
                    } else if last {
                        bdat_chunk = 0;
                        send(w, "250 2.0.0 queued as XYZ789\r\n");
                    } else {
                        send(w, "250 2.0.0 chunk ok\r\n");
                    }
                } else if upper == "RSET" {
                    mail_failed = false;
                    bdat_chunk = 0;
                    send(w, "250 2.0.0 reset ok\r\n");
                } else if upper == "QUIT" {
                    send(w, "221 bye\r\n");
                    return;
                } else {
                    send(w, "502 command not implemented\r\n");
                }
            }
        }
    }

    #[test]
    fn smtp_pipelined_envelope_size_8bitmime_enhanced_code() {
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, true, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert!(client.supports_pipelining());
        assert!(client.supports_chunking());
        assert!(client.supports_8bitmime());
        assert_eq!(client.max_message_size(), Some(10_485_760));
        // Non-ASCII body, small: DATA transport, pipelined envelope.
        let raw = "Subject: Grüße\r\n\r\n.hidden line\r\nBye\r\n";
        let receipt = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into(), "reject@example.com".into()],
                raw,
            )
            .unwrap();
        assert_eq!(receipt.accepted, vec!["maya@example.com"]);
        assert_eq!(receipt.rejected.len(), 1);
        assert!(receipt.rejected[0].1.contains("5.1.1"), "{receipt:?}");
        assert_eq!(receipt.enhanced_code.as_deref(), Some("2.0.0"));
        assert_eq!(receipt.body_transport, SmtpBodyTransport::Data);
        assert!(receipt.pipelined_envelope);
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        let mail_at = sent.find("MAIL FROM:<demo@crabby.local>").unwrap();
        let mail_line = sent[mail_at..].lines().next().unwrap();
        assert!(
            mail_line.contains(&format!("SIZE={}", raw.len())),
            "{mail_line}"
        );
        assert!(mail_line.contains("BODY=8BITMIME"), "{mail_line}");
        // Envelope order, then DATA; dot-stuffing still applied.
        assert!(sent.find("RCPT TO:<maya@example.com>").unwrap() > mail_at);
        assert!(sent.contains("DATA> ..hidden line"), "{sent}");
    }

    #[test]
    fn smtp_pipelined_mail_rejection_drains_and_session_reusable() {
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, false, true, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        let err = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into(), "hidden@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
            )
            .unwrap_err();
        assert!(err.to_string().contains("553"), "{err}");
        // Drained 503s + RSET left the session in sync: a second
        // send on the same connection succeeds.
        let receipt = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
            )
            .unwrap();
        assert_eq!(receipt.accepted, vec!["maya@example.com"]);
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert_eq!(sent.matches("RSET").count(), 1, "{sent}");
    }

    #[test]
    fn smtp_bdat_exact_bytes_no_dotstuffing() {
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, false, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        // Dot-leading line and no trailing newline: BDAT must
        // carry the CRLF-normalized bytes verbatim.
        let raw = "Subject: hi\n\n.first\n..second";
        let receipt = client
            .send_bdat("demo@crabby.local", &["maya@example.com".into()], raw)
            .unwrap();
        let normalized = "Subject: hi\r\n\r\n.first\r\n..second";
        assert_eq!(
            receipt.body_transport,
            SmtpBodyTransport::Bdat { chunks: 1 }
        );
        assert_eq!(receipt.enhanced_code.as_deref(), Some("2.0.0"));
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(
            sent.contains(&format!("BDAT {} LAST", normalized.len())),
            "{sent}"
        );
        assert!(
            sent.contains("BDATDATA> Subject: hi\\r\\n\\r\\n.first\\r\\n..second"),
            "{sent}"
        );
        assert!(!sent.contains("\nDATA"), "{sent}");
    }

    #[test]
    fn smtp_bdat_auto_threshold_multichunk() {
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, false, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        // Small message on a CHUNKING server still uses DATA.
        let small = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
            )
            .unwrap();
        assert_eq!(small.body_transport, SmtpBodyTransport::Data);
        // Over the auto threshold: BDAT in 64 KiB chunks.
        let mut raw = String::from("Subject: big\r\n\r\n");
        while raw.len() < BDAT_AUTO_THRESHOLD_BYTES + 1000 {
            raw.push_str("0123456789abcdef0123456789abcdef\r\n");
        }
        let expected_chunks = (raw.len() as u32).div_ceil(BDAT_CHUNK_BYTES as u32);
        let receipt = client
            .send("demo@crabby.local", &["maya@example.com".into()], &raw)
            .unwrap();
        assert_eq!(
            receipt.body_transport,
            SmtpBodyTransport::Bdat {
                chunks: expected_chunks
            }
        );
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        let bdat_lines: Vec<&str> = sent.lines().filter(|l| l.starts_with("BDAT> ")).collect();
        assert_eq!(bdat_lines.len(), expected_chunks as usize, "{sent:.200}");
        assert!(bdat_lines[..bdat_lines.len() - 1]
            .iter()
            .all(|l| l.contains("last=false")));
        assert!(bdat_lines.last().unwrap().contains("last=true"));
        // Byte-exact reassembly: chunk lengths and sums add up.
        let total_len: usize = bdat_lines
            .iter()
            .map(|l| {
                l.split("len=")
                    .nth(1)
                    .unwrap()
                    .split(' ')
                    .next()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap()
            })
            .sum();
        let total_sum: u64 = bdat_lines
            .iter()
            .map(|l| l.split("sum=").nth(1).unwrap().parse::<u64>().unwrap())
            .sum();
        assert_eq!(total_len, raw.len());
        assert_eq!(total_sum, raw.bytes().map(|b| b as u64).sum::<u64>());
    }

    #[test]
    fn smtp_bdat_chunk_refusal_rsets_and_session_reusable() {
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, false, false, Some(2)));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        let raw = "x".repeat(BDAT_CHUNK_BYTES + 10);
        let err = client
            .send_bdat("demo@crabby.local", &["maya@example.com".into()], &raw)
            .unwrap_err();
        assert!(err.to_string().contains("552"), "{err}");
        assert!(err.to_string().contains("chunk 2"), "{err}");
        // RSET aborted the partial transaction; session reusable.
        let receipt = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
            )
            .unwrap();
        assert_eq!(receipt.accepted, vec!["maya@example.com"]);
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert_eq!(sent.matches("RSET").count(), 1, "{sent}");
    }

    #[test]
    fn smtp_size_preflight_bdat_unsupported_and_enhanced_parse() {
        // Over the advertised SIZE limit: refused before MAIL.
        let (port, transcript, server) = mock_server(smtp_ext_handler(100, false, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert_eq!(client.max_message_size(), Some(100));
        let err = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into()],
                &"x".repeat(101),
            )
            .unwrap_err();
        assert!(err.to_string().contains("SIZE limit of 100"), "{err}");
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("MAIL FROM"), "{sent}");

        // SIZE 0 means no fixed limit (RFC 1870).
        let (port, _t, server) = mock_server(smtp_ext_handler(0, false, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert_eq!(client.max_message_size(), None);
        client.quit();
        server.join().unwrap();

        // send_bdat on a server without CHUNKING: Unsupported,
        // nothing sent (existing handler advertises neither
        // PIPELINING nor CHUNKING).
        let (port, transcript, server) = mock_server(smtp_handler(true));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert!(!client.supports_chunking());
        assert!(!client.supports_pipelining());
        let err = client
            .send_bdat(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
            )
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("MAIL FROM"), "{sent}");

        // Enhanced-code parsing: real codes only.
        assert_eq!(
            parse_enhanced_code(250, "2.0.0 queued").as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            parse_enhanced_code(550, "5.7.26 blocked").as_deref(),
            Some("5.7.26")
        );
        assert_eq!(parse_enhanced_code(250, "queued as ABC123"), None);
        assert_eq!(parse_enhanced_code(250, "5.7.26 wrong class"), None);
        assert_eq!(parse_enhanced_code(250, "2.0.0abc queue id"), None);
        assert_eq!(parse_enhanced_code(250, "2.0.0.1 too many parts"), None);
    }
    // ---------------- SMTP DSN / SMTPUTF8 mock ----------------

    #[test]
    fn smtp_dsn_smtputf8_params_pipelined() {
        // require_pipeline: replies withheld until MAIL + both
        // RCPT lines arrive, so the DSN parameters must ride
        // the pipelined envelope group, not a second round.
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, true, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert!(client.supports_dsn());
        assert!(client.supports_smtputf8());
        let options = SmtpSendOptions {
            dsn_notify: Some(DsnNotify {
                success: true,
                failure: true,
                delay: true,
                never: false,
            }),
            dsn_ret: Some(DsnRet::Headers),
            dsn_envid: Some("order 42+ü".into()),
            dsn_orcpt: true,
            ..Default::default()
        };
        let receipt = client
            .send_with_options(
                "jürgen@crabby.local",
                &[
                    "dörte@sörensen.example.com".into(),
                    "maya@example.com".into(),
                ],
                "Subject: hi\r\n\r\nbody\r\n",
                &options,
            )
            .unwrap();
        assert_eq!(receipt.accepted.len(), 2);
        assert!(receipt.dsn_requested);
        assert!(receipt.smtputf8_used);
        assert!(receipt.pipelined_envelope);
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        let mail_at = sent.find("MAIL FROM:<jürgen@crabby.local>").unwrap();
        let mail_line = sent[mail_at..].lines().next().unwrap();
        assert!(mail_line.contains("RET=HDRS"), "{mail_line}");
        // ENVID xtext: space +20, '+' +2B, ü as +C3+BC.
        assert!(
            mail_line.contains("ENVID=order+2042+2B+C3+BC"),
            "{mail_line}"
        );
        assert!(mail_line.contains("SMTPUTF8"), "{mail_line}");
        assert!(
            sent.contains(
                "RCPT TO:<dörte@sörensen.example.com> NOTIFY=SUCCESS,FAILURE,DELAY \
                 ORCPT=utf-8;d+C3+B6rte@s+C3+B6rensen.example.com"
            ),
            "{sent}"
        );
        assert!(
            sent.contains(
                "RCPT TO:<maya@example.com> NOTIFY=SUCCESS,FAILURE,DELAY \
                 ORCPT=rfc822;maya@example.com"
            ),
            "{sent}"
        );
    }

    #[test]
    fn smtp_dsn_never_and_bdat_options() {
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, false, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        let options = SmtpSendOptions {
            dsn_notify: Some(DsnNotify::never()),
            dsn_ret: Some(DsnRet::Full),
            ..Default::default()
        };
        let receipt = client
            .send_bdat_with_options(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
                &options,
            )
            .unwrap();
        assert!(receipt.dsn_requested);
        assert!(!receipt.smtputf8_used);
        assert_eq!(
            receipt.body_transport,
            SmtpBodyTransport::Bdat { chunks: 1 }
        );
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("MAIL FROM:<demo@crabby.local>"), "{sent}");
        assert!(sent.contains("RET=FULL"), "{sent}");
        assert!(
            sent.contains("RCPT TO:<maya@example.com> NOTIFY=NEVER"),
            "{sent}"
        );
        assert!(!sent.contains("SMTPUTF8"), "{sent}");
        assert!(!sent.contains("ORCPT="), "{sent}");
    }

    #[test]
    fn smtp_dsn_smtputf8_unsupported_refused_before_mail() {
        // Plain handler advertises neither DSN nor SMTPUTF8.
        let (port, transcript, server) = mock_server(smtp_handler(true));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert!(!client.supports_dsn());
        assert!(!client.supports_smtputf8());
        let options = SmtpSendOptions {
            dsn_notify: Some(DsnNotify::success_and_failure()),
            ..Default::default()
        };
        let err = client
            .send_with_options(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
                &options,
            )
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("DSN"), "{err}");
        // UTF-8 recipient, no DSN: SMTPUTF8 gate.
        let err = client
            .send(
                "demo@crabby.local",
                &["dörte@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
            )
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("SMTPUTF8"), "{err}");
        // UTF-8 header field with ASCII envelope: same gate.
        let err = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: Grüße\r\n\r\nbody\r\n",
            )
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        // Nothing was sent for any refusal; the session is in
        // sync and a plain ASCII send still succeeds. A UTF-8
        // body alone is 8BITMIME territory, not SMTPUTF8.
        let receipt = client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nGrüße!\r\n",
            )
            .unwrap();
        assert!(!receipt.dsn_requested);
        assert!(!receipt.smtputf8_used);
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert_eq!(sent.matches("MAIL FROM").count(), 1, "{sent}");
    }

    #[test]
    fn smtp_dsn_option_validation_and_address_rules() {
        // NOTIFY=NEVER combined with SUCCESS: client error.
        let bad = SmtpSendOptions {
            dsn_notify: Some(DsnNotify {
                success: true,
                never: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let empty = SmtpSendOptions {
            dsn_notify: Some(DsnNotify::default()),
            ..Default::default()
        };
        assert!(empty.validate().is_err());
        // ENVID: empty, control characters, and >100 chars
        // once xtext-encoded are all refused.
        for envid in ["", "a\r\nBcc: x@y.example.com", &"ü".repeat(30)] {
            let opts = SmtpSendOptions {
                dsn_envid: Some(envid.to_string()),
                ..Default::default()
            };
            assert!(opts.validate().is_err(), "{envid:?}");
        }
        assert_eq!(
            DsnNotify::success_and_failure().as_param(),
            "SUCCESS,FAILURE"
        );
        assert_eq!(DsnNotify::never().as_param(), "NEVER");
        assert_eq!(xtext_encode("a b+c=d@e"), "a+20b+2Bc+3Dd@e");
        assert_eq!(xtext_encode("plain-._~"), "plain-._~");
        // UTF-8 envelope addresses pass; wire-hostile shapes
        // do not.
        for ok in [
            "maya@example.com",
            "dörte@sörensen.example.com",
            "first.last+tag@sub.example.co.uk",
            "\"maya\"@example.com",
            "\"a b\"@example.com",
            "maya@[127.0.0.1]",
            "maya@[IPv6:2001:db8::1]",
        ] {
            assert!(is_valid_smtp_address(ok), "{ok}");
        }
        for bad in [
            "no-at.example.com",
            "two@@example.com",
            ".maya@example.com",
            "ma..ya@example.com",
            "maya@-example.com",
            "maya@example-.com",
            "maya@example",
            "ma ya@example.com",
            "maya@exam ple.com",
        ] {
            assert!(!is_valid_smtp_address(bad), "{bad}");
        }
        // needs_smtputf8: envelope or headers, not body.
        let rcpts = vec!["maya@example.com".to_string()];
        assert!(!needs_smtputf8(
            "demo@crabby.local",
            &rcpts,
            "Subject: hi\r\n\r\nGrüße\r\n"
        ));
        assert!(needs_smtputf8(
            "demo@crabby.local",
            &rcpts,
            "Subject: Grüße\r\n\r\nbody\r\n"
        ));
        assert!(needs_smtputf8(
            "jürgen@crabby.local",
            &rcpts,
            "Subject: hi\r\n\r\nbody\r\n"
        ));
    }

    #[test]
    fn send_options_serialize_parse_round_trip_and_hostile() {
        let full = SmtpSendOptions {
            dsn_notify: Some(DsnNotify {
                success: true,
                delay: true,
                ..Default::default()
            }),
            dsn_ret: Some(DsnRet::Full),
            dsn_envid: Some("order 42;eu+west".into()),
            dsn_orcpt: true,
            require_tls: true,
            future_release: Some(FutureRelease::HoldUntil("2030-01-01T00:00:00Z".into())),
            deliver_by: Some(DeliverBy {
                seconds: -60,
                mode: DeliverByMode::Notify,
                trace: true,
            }),
            mt_priority: Some(-9),
        };
        let text = full.serialize();
        assert_eq!(SmtpSendOptions::parse(&text).unwrap(), full);
        assert_eq!(
            SmtpSendOptions::parse("v1").unwrap(),
            SmtpSendOptions::default()
        );
        // Hostile / corrupt records are refused by name,
        // never clamped or partially applied.
        for bad in [
            "",
            "v2;requiretls=1",
            "v1;bogus=1",
            "v1;requiretls=1;requiretls=1",
            "v1;requiretls=yes",
            "v1;priority=99",
            "v1;priority=high",
            "v1;notify=success,never",
            "v1;notify=maybe",
            "v1;ret=everything",
            "v1;envid=a+2",
            "v1;envid=a b",
            "v1;holdfor=-5",
            "v1;holdfor=60;holduntil=2030-01-01T00:00:00Z",
            "v1;holduntil=2030-13-01T00:00:00Z",
            "v1;by=60,x",
            "v1;by=999999999,r",
            "v1;by=60,r,t,extra",
            "v1;",
            "v1;requiretls",
        ] {
            assert!(SmtpSendOptions::parse(bad).is_err(), "{bad:?}");
        }
        assert!(SmtpSendOptions::parse(&format!("v1;envid={}", "a".repeat(600))).is_err());
        // Mutation sweep: no truncation of a valid record
        // panics, and any that still parses re-serializes
        // to a record that parses to the same value.
        for cut in 0..text.len() {
            if let Ok(parsed) = SmtpSendOptions::parse(&text[..cut]) {
                assert_eq!(SmtpSendOptions::parse(&parsed.serialize()).unwrap(), parsed);
            }
        }
    }

    #[test]
    fn queued_message_carries_options_and_priority_header() {
        let options = SmtpSendOptions {
            require_tls: true,
            mt_priority: Some(5),
            ..Default::default()
        };
        let queued =
            QueuedMessage::new_with_options("q1", "acc", "d1", &outgoing(), 1000, options.clone())
                .unwrap();
        assert_eq!(queued.send_options, options);
        assert!(
            queued.raw_message.contains("MT-PRIORITY: 5"),
            "{}",
            queued.raw_message
        );
        assert!(queued.validate().is_ok());
        // An explicit caller header wins; no duplicate added.
        let raw = "Subject: x\nMT-PRIORITY: -3\n\nbody\n";
        assert_eq!(with_mt_priority_header(raw, 5), raw);
        // Invalid options fail at queue time.
        let bad = SmtpSendOptions {
            mt_priority: Some(42),
            ..Default::default()
        };
        assert!(
            QueuedMessage::new_with_options("q2", "acc", "d2", &outgoing(), 1000, bad).is_err()
        );
    }

    // ---------------- SMTP submission extensions ----------------

    /// Minimal SMTP mock advertising caller-chosen EHLO
    /// extension lines (after the greeting line), accepting
    /// every envelope. Sequential replies work with the
    /// pipelined client too (TCP buffers the group).
    fn smtp_submit_ext_handler(
        extensions: &'static str,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "220 mock.example.com ESMTP ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    send(
                        w,
                        &format!("250-mock.example.com greets you\r\n{extensions}"),
                    );
                } else if upper.starts_with("MAIL FROM")
                    || upper.starts_with("RCPT TO")
                    || upper == "RSET"
                {
                    send(w, "250 2.0.0 ok\r\n");
                } else if upper == "DATA" {
                    send(w, "354 end with <CR><LF>.<CR><LF>\r\n");
                    loop {
                        let data_line = recv(r, t);
                        if data_line == "." {
                            break;
                        }
                    }
                    send(w, "250 2.0.0 queued as EXT1\r\n");
                } else if upper == "QUIT" {
                    send(w, "221 2.0.0 bye\r\n");
                    return;
                } else {
                    send(w, "502 command not implemented\r\n");
                }
            }
        }
    }

    const SUBMIT_EXT_EHLO: &str = "250-PIPELINING\r\n250-REQUIRETLS\r\n\
        250-FUTURERELEASE 86400\r\n250-DELIVERBY 60\r\n250 MT-PRIORITY\r\n";

    #[test]
    fn smtp_submit_extensions_params_and_receipt() {
        let (port, transcript, server) = mock_server(smtp_submit_ext_handler(SUBMIT_EXT_EHLO));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert!(client.supports_requiretls());
        assert!(client.supports_future_release());
        assert_eq!(client.future_release_max_seconds(), Some(86_400));
        assert!(client.supports_deliverby());
        assert_eq!(client.deliverby_min_seconds(), Some(60));
        assert!(client.supports_mt_priority());
        let options = SmtpSendOptions {
            require_tls: true,
            future_release: Some(FutureRelease::HoldFor(3600)),
            deliver_by: Some(DeliverBy {
                seconds: 7200,
                mode: DeliverByMode::Return,
                trace: true,
            }),
            mt_priority: Some(5),
            ..Default::default()
        };
        let receipt = client
            .send_with_options(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
                &options,
            )
            .unwrap();
        assert!(receipt.requiretls_requested);
        assert_eq!(
            receipt.future_release_param.as_deref(),
            Some("HOLDFOR=3600")
        );
        assert_eq!(receipt.deliver_by_param.as_deref(), Some("7200;R;T"));
        assert_eq!(receipt.mt_priority, Some(5));
        // Second send: HOLDUNTIL form, notify mode with a
        // negative (already-past) deadline, lowest priority.
        let options = SmtpSendOptions {
            future_release: Some(FutureRelease::HoldUntil("2028-02-29T15:04:05Z".into())),
            deliver_by: Some(DeliverBy {
                seconds: -30,
                mode: DeliverByMode::Notify,
                trace: false,
            }),
            mt_priority: Some(-9),
            ..Default::default()
        };
        let receipt = client
            .send_with_options(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
                &options,
            )
            .unwrap();
        assert!(!receipt.requiretls_requested);
        assert_eq!(
            receipt.future_release_param.as_deref(),
            Some("HOLDUNTIL=2028-02-29T15:04:05Z")
        );
        assert_eq!(receipt.deliver_by_param.as_deref(), Some("-30;N"));
        assert_eq!(receipt.mt_priority, Some(-9));
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        let mail_lines: Vec<&str> = sent
            .lines()
            .filter(|l| l.starts_with("MAIL FROM"))
            .collect();
        assert_eq!(mail_lines.len(), 2, "{sent}");
        for param in ["REQUIRETLS", "HOLDFOR=3600", "BY=7200;R;T", "MT-PRIORITY=5"] {
            assert!(
                mail_lines[0].contains(param),
                "{} missing {param}",
                mail_lines[0]
            );
        }
        for param in [
            "HOLDUNTIL=2028-02-29T15:04:05Z",
            "BY=-30;N",
            "MT-PRIORITY=-9",
        ] {
            assert!(
                mail_lines[1].contains(param),
                "{} missing {param}",
                mail_lines[1]
            );
        }
        assert!(!mail_lines[1].contains("REQUIRETLS"), "{}", mail_lines[1]);
    }

    #[test]
    fn smtp_submit_extensions_refused_before_mail() {
        // No extensions advertised: every option refused by
        // name before MAIL FROM, session stays in sync.
        let (port, transcript, server) = mock_server(smtp_submit_ext_handler("250 PIPELINING\r\n"));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert!(!client.supports_requiretls());
        assert_eq!(client.future_release_max_seconds(), None);
        assert_eq!(client.deliverby_min_seconds(), None);
        let cases: Vec<(SmtpSendOptions, &str)> = vec![
            (
                SmtpSendOptions {
                    require_tls: true,
                    ..Default::default()
                },
                "REQUIRETLS",
            ),
            (
                SmtpSendOptions {
                    future_release: Some(FutureRelease::HoldFor(60)),
                    ..Default::default()
                },
                "FUTURERELEASE",
            ),
            (
                SmtpSendOptions {
                    deliver_by: Some(DeliverBy {
                        seconds: 3600,
                        mode: DeliverByMode::Notify,
                        trace: false,
                    }),
                    ..Default::default()
                },
                "DELIVERBY",
            ),
            (
                SmtpSendOptions {
                    mt_priority: Some(1),
                    ..Default::default()
                },
                "MT-PRIORITY",
            ),
        ];
        for (options, name) in &cases {
            let err = client
                .send_with_options(
                    "demo@crabby.local",
                    &["maya@example.com".into()],
                    "Subject: hi\r\n\r\nbody\r\n",
                    options,
                )
                .unwrap_err();
            assert!(matches!(err, MailError::Unsupported(_)), "{err}");
            assert!(err.to_string().contains(name), "{err}");
        }
        // Plain send still succeeds after the refusals.
        client
            .send(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
            )
            .unwrap();
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert_eq!(sent.matches("MAIL FROM").count(), 1, "{sent}");

        // Advertised but over the limits / plaintext:
        // HOLDFOR past the advertised max, return-mode BY
        // below the advertised minimum, and REQUIRETLS on a
        // plaintext connection all refuse before MAIL FROM.
        // Notify-mode BY below the minimum is allowed (the
        // minimum governs return mode).
        let (port, transcript, server) = mock_server(smtp_submit_ext_handler(SUBMIT_EXT_EHLO));
        let mut client = SmtpClient::new(connect_mock(port, false), "crabby.local").unwrap();
        for (options, needle) in [
            (
                SmtpSendOptions {
                    require_tls: true,
                    ..Default::default()
                },
                "plaintext",
            ),
            (
                SmtpSendOptions {
                    future_release: Some(FutureRelease::HoldFor(86_401)),
                    ..Default::default()
                },
                "86400",
            ),
            (
                SmtpSendOptions {
                    deliver_by: Some(DeliverBy {
                        seconds: 59,
                        mode: DeliverByMode::Return,
                        trace: false,
                    }),
                    ..Default::default()
                },
                "60",
            ),
        ] {
            let err = client
                .send_with_options(
                    "demo@crabby.local",
                    &["maya@example.com".into()],
                    "Subject: hi\r\n\r\nbody\r\n",
                    &options,
                )
                .unwrap_err();
            assert!(matches!(err, MailError::Unsupported(_)), "{err}");
            assert!(err.to_string().contains(needle), "{err}");
        }
        let receipt = client
            .send_with_options(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
                &SmtpSendOptions {
                    deliver_by: Some(DeliverBy {
                        seconds: 59,
                        mode: DeliverByMode::Notify,
                        trace: false,
                    }),
                    future_release: Some(FutureRelease::HoldFor(86_400)),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(receipt.deliver_by_param.as_deref(), Some("59;N"));
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert_eq!(sent.matches("MAIL FROM").count(), 1, "{sent}");
        assert!(sent.contains("HOLDFOR=86400"), "{sent}");
    }

    #[test]
    fn smtp_submit_extension_validation_and_hostile_ehlo() {
        // Intrinsic validation, before any server contact.
        for options in [
            SmtpSendOptions {
                future_release: Some(FutureRelease::HoldFor(0)),
                ..Default::default()
            },
            SmtpSendOptions {
                future_release: Some(FutureRelease::HoldFor(MAX_HOLD_SECONDS + 1)),
                ..Default::default()
            },
            SmtpSendOptions {
                deliver_by: Some(DeliverBy {
                    seconds: MAX_DELIVER_BY_SECONDS + 1,
                    mode: DeliverByMode::Return,
                    trace: false,
                }),
                ..Default::default()
            },
            SmtpSendOptions {
                mt_priority: Some(10),
                ..Default::default()
            },
            SmtpSendOptions {
                mt_priority: Some(-10),
                ..Default::default()
            },
        ] {
            assert!(options.validate().is_err(), "{options:?}");
        }
        // HOLDUNTIL: real dates only, UTC Z form only.
        for ok in ["2028-02-29T00:00:00Z", "2026-12-22T23:59:60Z"] {
            assert!(is_valid_hold_until(ok), "{ok}");
        }
        for bad in [
            "2027-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-22T24:00:00Z",
            "2026-12-22 10:00:00Z",
            "2026-12-22T10:00:00+01:00",
            "2026-12-22T10:00:00z",
            "2026-12-22T10:00:00Z\r\nRCPT TO:<x@y.example.com>",
            "",
        ] {
            assert!(!is_valid_hold_until(bad), "{bad:?}");
        }
        assert_eq!(FutureRelease::HoldFor(60).as_param(), "HOLDFOR=60");
        assert_eq!(
            DeliverBy {
                seconds: 0,
                mode: DeliverByMode::Return,
                trace: false,
            }
            .as_param(),
            "0;R"
        );

        // Hostile/garbled EHLO parameters: extension still
        // counts as advertised, numeric limit is unknown
        // (never guessed), send proceeds and server decides.
        let (port, transcript, server) = mock_server(smtp_submit_ext_handler(
            "250-FUTURERELEASE 99999999999999999999\r\n250-DELIVERBY soon\r\n250 MT-PRIORITY\r\n",
        ));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        assert!(client.supports_future_release());
        assert_eq!(client.future_release_max_seconds(), None);
        assert!(client.supports_deliverby());
        assert_eq!(client.deliverby_min_seconds(), None);
        let receipt = client
            .send_with_options(
                "demo@crabby.local",
                &["maya@example.com".into()],
                "Subject: hi\r\n\r\nbody\r\n",
                &SmtpSendOptions {
                    future_release: Some(FutureRelease::HoldFor(999_999)),
                    deliver_by: Some(DeliverBy {
                        seconds: 5,
                        mode: DeliverByMode::Return,
                        trace: false,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            receipt.future_release_param.as_deref(),
            Some("HOLDFOR=999999")
        );
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("BY=5;R"), "{sent}");
    }

    #[test]
    fn smtp_outgoing_utf8_address_builds_rfc6532_headers() {
        let (port, transcript, server) =
            mock_server(smtp_ext_handler(10_485_760, false, false, None));
        let mut client = SmtpClient::new(connect_mock(port, true), "crabby.local").unwrap();
        let msg = OutgoingMessage {
            from: Address {
                name: Some("Jürgen Müller".into()),
                email: "jürgen@crabby.local".into(),
            },
            to: vec![Address {
                name: Some("Dörte, S.".into()),
                email: "dörte@sörensen.example.com".into(),
            }],
            cc: vec![],
            bcc: vec![],
            subject: "Grüße".into(),
            body: "Hallo!\n".into(),
            in_reply_to: None,
            references: Vec::new(),
            extra_headers: Vec::new(),
            message_id: None,
            date_unix: 1_700_000_000,
            attachments: vec![],
            pgp_mime_content_type: None,
            imip_content_type: None,
            autocrypt_header: None,
        };
        let raw = msg.build_raw().unwrap();
        // Raw UTF-8 display names (quoted where specials
        // require), no encoded-words in address fields.
        assert!(
            raw.contains("From: Jürgen Müller <jürgen@crabby.local>"),
            "{raw}"
        );
        assert!(
            raw.contains("To: \"Dörte, S.\" <dörte@sörensen.example.com>"),
            "{raw}"
        );
        let options = SmtpSendOptions {
            dsn_notify: Some(DsnNotify::success_and_failure()),
            ..Default::default()
        };
        let receipt = client.send_outgoing_with_options(&msg, &options).unwrap();
        assert!(receipt.smtputf8_used);
        assert!(receipt.dsn_requested);
        assert_eq!(receipt.accepted, vec!["dörte@sörensen.example.com"]);
        client.quit();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("SMTPUTF8"), "{sent}");
        assert!(sent.contains("NOTIFY=SUCCESS,FAILURE"), "{sent}");
    }
    // ---------------- MOVE / pending local moves ----------------

    /// Stateful multi-folder IMAP mock for MOVE tests. Each
    /// folder holds (uid, message-id-number) pairs so a moved
    /// copy keeps its original Message-ID under its new UID,
    /// like a real server. Destination UIDs are 500 + source.
    #[derive(Clone)]
    struct MoveState {
        caps: &'static str,
        folders: std::collections::HashMap<String, Vec<(u64, u64)>>,
        expunge_fails: bool,
    }

    fn move_state(caps: &'static str) -> std::sync::Arc<std::sync::Mutex<MoveState>> {
        let mut folders = std::collections::HashMap::new();
        folders.insert("INBOX".to_string(), vec![(41, 41), (42, 42)]);
        folders.insert("Trash".to_string(), Vec::new());
        folders.insert("Projects".to_string(), Vec::new());
        std::sync::Arc::new(std::sync::Mutex::new(MoveState {
            caps,
            folders,
            expunge_fails: false,
        }))
    }

    fn move_handler(
        state: std::sync::Arc<std::sync::Mutex<MoveState>>,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "* OK mock ready\r\n");
            let mut selected: Option<String> = None;
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                let mut st = state.lock().unwrap();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {}\r\n", st.caps));
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" LIST ") {
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                    if st.folders.contains_key("Trash") {
                        send(w, "* LIST (\\HasNoChildren \\Trash) \"/\" \"Trash\"\r\n");
                    }
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"Projects\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" CREATE") {
                    let name = line.split('"').nth(1).unwrap_or_default().to_string();
                    st.folders.entry(name).or_default();
                    send(w, &format!("{tag} OK created\r\n"));
                } else if upper.contains(" SELECT") || upper.contains(" EXAMINE") {
                    let name = line.split('"').nth(1).unwrap_or_default().to_string();
                    match st.folders.get(&name) {
                        Some(msgs) => {
                            let validity = if name == "Trash" { 888 } else { 777 };
                            send(w, &format!("* {} EXISTS\r\n", msgs.len()));
                            send(w, &format!("* OK [UIDVALIDITY {validity}] validity\r\n"));
                            send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                            selected = Some(name);
                        }
                        None => send(w, &format!("{tag} NO no such folder\r\n")),
                    }
                } else if upper.contains("UID MOVE") || upper.contains("UID COPY") {
                    let is_move = upper.contains("UID MOVE");
                    if is_move && !st.caps.contains("MOVE") {
                        send(w, &format!("{tag} BAD unknown command\r\n"));
                        continue;
                    }
                    let dest = line.split('"').nth(1).unwrap_or_default().to_string();
                    if !st.folders.contains_key(&dest) {
                        send(
                            w,
                            &format!("{tag} NO [TRYCREATE] destination does not exist\r\n"),
                        );
                        continue;
                    }
                    let set = line.split_whitespace().nth(3).unwrap_or_default();
                    let wanted = parse_uid_set(set);
                    let source = selected.clone().unwrap_or_default();
                    let present: Vec<(u64, u64)> = st
                        .folders
                        .get(&source)
                        .map(|msgs| {
                            msgs.iter()
                                .copied()
                                .filter(|(uid, _)| wanted.contains(uid))
                                .collect()
                        })
                        .unwrap_or_default();
                    let dest_validity = if dest == "Trash" { 888 } else { 777 };
                    let mut copyuid = String::new();
                    if st.caps.contains("UIDPLUS") && !present.is_empty() {
                        let srcs = present
                            .iter()
                            .map(|(uid, _)| uid.to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        let dsts = present
                            .iter()
                            .map(|(uid, _)| (500 + uid).to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        copyuid = format!("[COPYUID {dest_validity} {srcs} {dsts}] ");
                    }
                    for (uid, mid) in &present {
                        st.folders.get_mut(&dest).unwrap().push((500 + uid, *mid));
                    }
                    if is_move {
                        if let Some(msgs) = st.folders.get_mut(&source) {
                            msgs.retain(|(uid, _)| !wanted.contains(uid));
                        }
                        for (i, _) in present.iter().enumerate() {
                            send(w, &format!("* {} EXPUNGE\r\n", i + 1));
                        }
                    }
                    send(w, &format!("{tag} OK {copyuid}done\r\n"));
                } else if upper.contains(" ENABLE") {
                    send(w, "* ENABLED CONDSTORE\r\n");
                    send(w, &format!("{tag} OK enabled\r\n"));
                } else if upper.contains("UID STORE")
                    && upper.contains("UNCHANGEDSINCE 900")
                    && upper.contains("+FLAGS")
                    && upper.contains("\\FLAGGED")
                {
                    // Combined-delta test: the add applies and
                    // bumps UID 41 to modseq 950.
                    send(
                        w,
                        "* 1 FETCH (UID 41 FLAGS (\\Seen \\Flagged) MODSEQ (950))\r\n",
                    );
                    send(w, &format!("{tag} OK conditional store done\r\n"));
                } else if upper.contains("UID STORE")
                    && upper.contains("UNCHANGEDSINCE 950")
                    && upper.contains("-FLAGS")
                {
                    // ...so the remove must condition on 950,
                    // not the original 900.
                    send(w, "* 1 FETCH (UID 41 FLAGS (\\Flagged) MODSEQ (960))\r\n");
                    send(w, &format!("{tag} OK conditional store done\r\n"));
                } else if upper.contains("UID STORE") && upper.contains("UNCHANGEDSINCE") {
                    // Another client touched UID 41 first:
                    // conflict record + [MODIFIED 41].
                    send(w, "* 1 FETCH (UID 41 FLAGS (\\Flagged) MODSEQ (950))\r\n");
                    send(
                        w,
                        &format!("{tag} OK [MODIFIED 41] conditional store done\r\n"),
                    );
                } else if upper.contains("UID STORE") {
                    send(w, &format!("{tag} OK store done\r\n"));
                } else if upper.contains("UID EXPUNGE") {
                    if st.expunge_fails {
                        send(w, &format!("{tag} NO expunge refused\r\n"));
                        continue;
                    }
                    let set = line.split_whitespace().nth(3).unwrap_or_default();
                    let wanted = parse_uid_set(set);
                    if let Some(source) = &selected {
                        if let Some(msgs) = st.folders.get_mut(source) {
                            msgs.retain(|(uid, _)| !wanted.contains(uid));
                        }
                    }
                    send(w, "* 1 EXPUNGE\r\n");
                    send(w, &format!("{tag} OK expunge done\r\n"));
                } else if upper.contains("UID SEARCH") {
                    let list = selected
                        .as_ref()
                        .and_then(|s| st.folders.get(s))
                        .map(|msgs| {
                            msgs.iter()
                                .map(|(uid, _)| uid.to_string())
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default();
                    send(w, &format!("* SEARCH {list}\r\n"));
                    send(w, &format!("{tag} OK search done\r\n"));
                } else if upper.contains("UID FETCH") {
                    // UID FETCH <set> (...): serve each present UID.
                    let set = line.split_whitespace().nth(3).unwrap_or_default();
                    let wanted = parse_uid_set(set);
                    let msgs: Vec<(u64, u64)> = selected
                        .as_ref()
                        .and_then(|s| st.folders.get(s))
                        .map(|msgs| {
                            msgs.iter()
                                .copied()
                                .filter(|(uid, _)| wanted.contains(uid))
                                .collect()
                        })
                        .unwrap_or_default();
                    let headers_only = upper.contains("HEADER.FIELDS");
                    for (uid, mid) in msgs {
                        let raw = format!(
                            "From: Maya Chen <maya@example.com>\r\n\
                             To: demo@crabby.local\r\n\
                             Subject: Message {mid}\r\n\
                             Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
                             Message-ID: <msg-{mid}@example.com>\r\n\
                             \r\nBody {mid}\r\n"
                        );
                        let body = if headers_only {
                            raw.split("\r\n\r\n").next().unwrap().to_string() + "\r\n"
                        } else {
                            raw
                        };
                        let item = if headers_only {
                            "BODY[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID \
                             IN-REPLY-TO REFERENCES)]"
                        } else {
                            "BODY[]"
                        };
                        send(
                            w,
                            &format!(
                                "* 1 FETCH (UID {uid} FLAGS () {item} {{{}}}\r\n",
                                body.len()
                            ),
                        );
                        send(w, &body);
                        send(w, ")\r\n");
                    }
                    send(w, &format!("{tag} OK fetch done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    fn seeded_message(
        store: &mut MailStore,
        acc: &str,
        folder_id: &str,
        mid: u64,
        label: &str,
    ) -> String {
        store.add_message(Message {
            id: format!("local-{mid}"),
            account_id: acc.to_string(),
            folder_id: folder_id.to_string(),
            message_id_header: Some(format!("msg-{mid}@example.com")),
            in_reply_to: None,
            references: Vec::new(),
            from: Address::new(Some("Maya Chen"), "maya@example.com"),
            to: vec![Address::new(None, "demo@crabby.local")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: format!("Message {mid}"),
            date_unix: 1_700_000_000,
            body_text: format!("Body {mid}"),
            body_html: None,
            flags: Flags::default(),
            attachments: Vec::new(),
            labels: vec![label.to_string()],
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        })
    }

    /// Store with UID 42 already trashed locally (label still
    /// names INBOX) plus INBOX folder-sync state.
    fn trashed_store() -> (MailStore, String, String) {
        let (mut store, acc) = incremental_store();
        let trash = store
            .system_folder(&acc, FolderKind::Trash)
            .unwrap()
            .id
            .clone();
        let id = seeded_message(&mut store, &acc, &trash, 42, "imap:777:42");
        store.folder_sync.push(crate::FolderSyncState {
            account_id: acc.clone(),
            remote_folder: "INBOX".into(),
            uid_validity: Some(777),
            highest_modseq: None,
            last_uid: 42,
        });
        (store, acc, id)
    }

    #[test]
    fn sync_pushes_flag_edits_and_permanent_deletion_before_import() {
        let state = move_state("IMAP4rev1 UIDPLUS MOVE");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let keep = seeded_message(&mut store, &acc, &inbox, 41, "imap:777:41");
        let gone = seeded_message(&mut store, &acc, &inbox, 42, "imap:777:42");
        store.folder_sync.push(crate::FolderSyncState {
            account_id: acc.clone(),
            remote_folder: "INBOX".into(),
            uid_validity: Some(777),
            highest_modseq: None,
            last_uid: 42,
        });
        assert!(store.mark_read(&keep, true));
        assert_eq!(store.toggle_flag(&keep), Some(true));
        assert!(store.delete_permanently(&gone));
        assert_eq!(store.pending_flag_changes.len(), 1);
        assert_eq!(store.pending_expunges.len(), 1);

        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        assert_eq!(report.flags_pushed, 1, "{report:?}");
        assert_eq!(report.expunges_pushed, 1, "{report:?}");
        assert!(report.server_change_errors.is_empty(), "{report:?}");
        assert_eq!(report.imported, 0, "{report:?}");
        assert!(store.pending_flag_changes.is_empty());
        assert!(store.pending_expunges.is_empty());
        assert_eq!(store.messages.len(), 1);
        assert_eq!(store.messages[0].id, keep);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        let joined = sent.join("\n");
        assert!(
            joined.contains("UID STORE 41 +FLAGS (\\Seen \\Flagged)"),
            "{joined}"
        );
        assert!(
            joined.contains("UID STORE 42 +FLAGS (\\Deleted)"),
            "{joined}"
        );
        assert!(joined.contains("UID EXPUNGE 42"), "{joined}");
        // Both pushes land before the import SEARCH.
        let store_at = sent.iter().position(|l| l.contains("UID STORE")).unwrap();
        let search_at = sent.iter().position(|l| l.contains("UID SEARCH")).unwrap();
        assert!(store_at < search_at, "{joined}");
        let st = state.lock().unwrap();
        assert_eq!(st.folders["INBOX"], vec![(41, 41)]);
    }

    #[test]
    fn sync_without_uidplus_keeps_expunge_pending_and_blocks_resurrection() {
        let state = move_state("IMAP4rev1 MOVE");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let keep = seeded_message(&mut store, &acc, &inbox, 41, "imap:777:41");
        let gone = seeded_message(&mut store, &acc, &inbox, 42, "imap:777:42");
        store.folder_sync.push(crate::FolderSyncState {
            account_id: acc.clone(),
            remote_folder: "INBOX".into(),
            uid_validity: Some(777),
            highest_modseq: None,
            last_uid: 42,
        });
        assert!(store.mark_read(&keep, true));
        assert!(store.delete_permanently(&gone));

        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        // Flags still push; the deletion is refused honestly
        // (no plain EXPUNGE) and stays pending.
        assert_eq!(report.flags_pushed, 1, "{report:?}");
        assert_eq!(report.expunges_pushed, 0, "{report:?}");
        assert_eq!(report.server_change_errors.len(), 1, "{report:?}");
        assert!(
            report.server_change_errors[0].contains("UIDPLUS"),
            "{report:?}"
        );
        assert_eq!(store.pending_expunges.len(), 1);
        // The still-on-server copy does not resurrect locally.
        assert_eq!(report.imported, 0, "{report:?}");
        assert_eq!(store.messages.len(), 1);
        assert_eq!(store.messages[0].id, keep);
        client.logout().unwrap();
        server.join().unwrap();
        let joined = transcript.lock().unwrap().join("\n");
        assert!(!joined.contains("UID EXPUNGE"), "{joined}");
        assert!(!joined.contains("\\Deleted"), "{joined}");
        let st = state.lock().unwrap();
        assert_eq!(st.folders["INBOX"], vec![(41, 41), (42, 42)]);
    }

    #[test]
    fn pending_server_changes_drop_on_uidvalidity_mismatch() {
        let state = move_state("IMAP4rev1 UIDPLUS MOVE");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc) = incremental_store();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        // Labels from validity 999; the mock server reports 777.
        let keep = seeded_message(&mut store, &acc, &inbox, 41, "imap:999:41");
        let gone = seeded_message(&mut store, &acc, &inbox, 42, "imap:999:42");
        assert!(store.mark_read(&keep, true));
        assert!(store.delete_permanently(&gone));

        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        // A bare \Deleted flag delta is refused locally.
        client.select("INBOX").unwrap();
        let deleted = Flags {
            deleted: true,
            ..Flags::default()
        };
        assert!(matches!(
            client.store_flags_set("41", &deleted, &Flags::default()),
            Err(MailError::InvalidInput(_))
        ));
        let remote = vec![RemoteFolder {
            name: "INBOX".into(),
            delimiter: Some("/".into()),
            attributes: Vec::new(),
            kind: FolderKind::Inbox,
            status: None,
        }];
        let report =
            push_pending_server_changes_with_client(&mut store, &acc, &mut client, &remote);
        assert_eq!(report.flags_pushed, 0, "{report:?}");
        assert_eq!(report.expunges_pushed, 0, "{report:?}");
        assert_eq!(report.dropped, 2, "{report:?}");
        assert_eq!(report.errors.len(), 2, "{report:?}");
        assert!(store.pending_flag_changes.is_empty());
        assert!(store.pending_expunges.is_empty());
        client.logout().unwrap();
        server.join().unwrap();
        let joined = transcript.lock().unwrap().join("\n");
        assert!(!joined.contains("UID STORE"), "{joined}");
        assert!(!joined.contains("UID EXPUNGE"), "{joined}");
        let st = state.lock().unwrap();
        assert_eq!(st.folders["INBOX"], vec![(41, 41), (42, 42)]);
    }

    #[test]
    fn conditional_flag_push_conflict_adopts_server_and_keeps_delta_pending() {
        let state = move_state("IMAP4rev1 UIDPLUS CONDSTORE ENABLE");
        let (port, transcript, server) = mock_server(move_handler(state));
        let (mut store, acc) = incremental_store();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let keep = seeded_message(&mut store, &acc, &inbox, 41, "imap:777:41");
        store.message_mut(&keep).unwrap().modseq = Some(900);
        assert!(store.mark_read(&keep, true));
        assert_eq!(store.pending_flag_changes.len(), 1);

        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        client.capability().unwrap();
        let remote = vec![RemoteFolder {
            name: "INBOX".into(),
            delimiter: Some("/".into()),
            attributes: Vec::new(),
            kind: FolderKind::Inbox,
            status: None,
        }];
        let report =
            push_pending_server_changes_with_client(&mut store, &acc, &mut client, &remote);
        assert_eq!(report.conflicts, 1, "{report:?}");
        assert_eq!(report.flags_pushed, 0, "{report:?}");
        // Delta stays pending against the newer modseq; server
        // flag (Flagged) adopted, local read delta reapplied.
        assert_eq!(store.pending_flag_changes.len(), 1);
        let msg = store.message(&keep).unwrap();
        assert_eq!(msg.modseq, Some(950));
        assert!(msg.flags.flagged && msg.flags.read, "{:?}", msg.flags);
        client.logout().unwrap();
        server.join().unwrap();
        let joined = transcript.lock().unwrap().join("\n");
        assert!(
            joined.contains("UID STORE 41 (UNCHANGEDSINCE 900) +FLAGS (\\Seen)"),
            "{joined}"
        );
    }

    #[test]
    fn conditional_flag_push_combined_delta_uses_bumped_modseq() {
        let state = move_state("IMAP4rev1 UIDPLUS CONDSTORE ENABLE");
        let (port, transcript, server) = mock_server(move_handler(state));
        let (mut store, acc) = incremental_store();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let keep = seeded_message(&mut store, &acc, &inbox, 41, "imap:777:41");
        {
            let msg = store.message_mut(&keep).unwrap();
            msg.modseq = Some(900);
            msg.flags.read = true;
        }
        // One pending delta with both halves: +Flagged -Seen.
        assert!(store.set_flagged(&keep, true));
        assert!(store.mark_read(&keep, false));
        assert_eq!(store.pending_flag_changes.len(), 1);

        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        client.capability().unwrap();
        let remote = vec![RemoteFolder {
            name: "INBOX".into(),
            delimiter: Some("/".into()),
            attributes: Vec::new(),
            kind: FolderKind::Inbox,
            status: None,
        }];
        let report =
            push_pending_server_changes_with_client(&mut store, &acc, &mut client, &remote);
        assert_eq!(report.conflicts, 0, "{report:?}");
        assert_eq!(report.flags_pushed, 1, "{report:?}");
        assert!(store.pending_flag_changes.is_empty());
        let msg = store.message(&keep).unwrap();
        assert_eq!(msg.modseq, Some(960));
        assert!(msg.flags.flagged && !msg.flags.read, "{:?}", msg.flags);
        client.logout().unwrap();
        server.join().unwrap();
        let joined = transcript.lock().unwrap().join("\n");
        assert!(
            joined.contains("UID STORE 41 (UNCHANGEDSINCE 900) +FLAGS (\\Flagged)"),
            "{joined}"
        );
        assert!(
            joined.contains("UID STORE 41 (UNCHANGEDSINCE 950) -FLAGS (\\Seen)"),
            "{joined}"
        );
    }

    #[test]
    fn pending_moves_derived_from_labels_and_folder_kinds() {
        let (mut store, acc, id) = trashed_store();
        let remote = vec![
            RemoteFolder {
                name: "INBOX".into(),
                delimiter: Some("/".into()),
                attributes: Vec::new(),
                kind: FolderKind::Inbox,
                status: None,
            },
            RemoteFolder {
                name: "[Gmail]/Trash".into(),
                delimiter: Some("/".into()),
                attributes: vec!["\\Trash".into()],
                kind: FolderKind::Trash,
                status: None,
            },
        ];
        let pending = pending_moves(&store, &acc, &remote);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].message_id, id);
        assert_eq!(pending[0].source_remote_folder, "INBOX");
        assert_eq!(pending[0].source_uid, 42);
        assert_eq!(pending[0].source_uid_validity, Some(777));
        // System kind maps to the server's actual Trash name.
        assert_eq!(pending[0].dest_remote_folder, "[Gmail]/Trash");
        assert_eq!(pending[0].dest_kind, FolderKind::Trash);

        // Back in the Inbox it is no longer pending; filed
        // into the local-only Outbox it never pushes.
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        assert!(store.move_message(&id, &inbox));
        assert!(pending_moves(&store, &acc, &remote).is_empty());
        let outbox = store
            .system_folder(&acc, FolderKind::Outbox)
            .unwrap()
            .id
            .clone();
        assert!(store.move_message(&id, &outbox));
        assert!(pending_moves(&store, &acc, &remote).is_empty());
    }

    #[test]
    fn uid_move_copyuid_and_refusals() {
        // Malformed COPYUID never yields a partial mapping.
        assert!(!parse_copyuid("a001 OK [COPYUID 888 41:42 541] done").has_copyuid());
        assert!(!parse_copyuid("a001 OK [COPYUID x 41 541] done").has_copyuid());
        assert!(!parse_copyuid("a001 OK done").has_copyuid());
        let parsed = parse_copyuid("a001 OK [COPYUID 888 41:42 541:542] done");
        assert_eq!(parsed.dest_uid_for(42), Some(542));
        assert_eq!(parsed.dest_uid_for(99), None);

        let state = move_state("IMAP4rev1 UIDPLUS MOVE");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        assert!(client.supports_move());
        // No selected folder / open-ended set / same-folder dest
        // are refused before anything is sent.
        assert!(matches!(
            client.uid_move("42", "Trash"),
            Err(MailError::InvalidInput(_))
        ));
        client.select("INBOX").unwrap();
        assert!(matches!(
            client.uid_move("42:*", "Trash"),
            Err(MailError::InvalidInput(_))
        ));
        assert!(matches!(
            client.uid_move("42", "inbox"),
            Err(MailError::InvalidInput(_))
        ));
        let _ = client.take_events();
        let result = client.uid_move("41:42", "Trash").unwrap();
        assert!(result.used_move);
        assert!(result.source_removed);
        assert_eq!(result.dest_uid_validity, Some(888));
        assert_eq!(result.dest_uid_for(41), Some(541));
        assert_eq!(result.expunged.len(), 2);
        // Own EXPUNGE records are returned, not re-queued.
        assert!(client.take_events().is_empty());
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("UID MOVE 41:42 \"Trash\""), "{sent}");
        let st = state.lock().unwrap();
        assert!(st.folders["INBOX"].is_empty());
        assert_eq!(st.folders["Trash"], vec![(541, 41), (542, 42)]);
    }

    #[test]
    fn sync_pushes_trashed_move_before_import_no_resurrection() {
        let state = move_state("IMAP4rev1 UIDPLUS MOVE");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc, id) = trashed_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        assert_eq!(report.moves_pushed, 1);
        assert!(report.move_errors.is_empty(), "{:?}", report.move_errors);
        // Only UID 41 imports into Inbox; the trashed copy is
        // recognised in Trash by its COPYUID label, not
        // duplicated in either folder.
        assert_eq!(report.imported, 1, "{report:?}");
        assert_eq!(store.messages.len(), 2);
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let inbox_subjects: Vec<&str> = store
            .folder_messages(&inbox)
            .iter()
            .map(|m| m.subject.as_str())
            .collect();
        assert_eq!(inbox_subjects, vec!["Message 41"]);
        let trashed = store.message(&id).unwrap();
        assert_eq!(trashed.labels, vec!["imap:trash:888:542".to_string()]);
        // No longer pending after the push.
        assert!(pending_moves(&store, &acc, &[]).is_empty());
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap();
        let move_at = sent.iter().position(|l| l.contains("UID MOVE")).unwrap();
        let search_at = sent.iter().position(|l| l.contains("UID SEARCH")).unwrap();
        assert!(move_at < search_at, "push precedes import: {sent:?}");
        let st = state.lock().unwrap();
        assert_eq!(st.folders["INBOX"], vec![(41, 41)]);
        assert_eq!(st.folders["Trash"], vec![(542, 42)]);
    }

    #[test]
    fn sync_move_fallback_copy_delete_expunge_without_move_cap() {
        let state = move_state("IMAP4rev1 UIDPLUS");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc, id) = trashed_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        assert_eq!(report.moves_pushed, 1);
        assert!(report.move_errors.is_empty(), "{:?}", report.move_errors);
        assert_eq!(store.messages.len(), 2);
        assert_eq!(
            store.message(&id).unwrap().labels,
            vec!["imap:trash:888:542".to_string()]
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("UID MOVE"), "{sent}");
        assert!(sent.contains("UID COPY 42 \"Trash\""), "{sent}");
        assert!(sent.contains("UID STORE 42 +FLAGS (\\Deleted)"), "{sent}");
        assert!(sent.contains("UID EXPUNGE 42"), "{sent}");
        let st = state.lock().unwrap();
        assert_eq!(st.folders["INBOX"], vec![(41, 41)]);
        assert_eq!(st.folders["Trash"], vec![(542, 42)]);
    }

    #[test]
    fn sync_without_move_or_uidplus_refuses_and_guard_blocks_resurrection() {
        let state = move_state("IMAP4rev1");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc, id) = trashed_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        let report =
            sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        assert_eq!(report.moves_pushed, 0);
        assert_eq!(report.move_errors.len(), 1, "{:?}", report.move_errors);
        assert!(
            report.move_errors[0].contains("neither MOVE nor UIDPLUS"),
            "{:?}",
            report.move_errors
        );
        // UID 41 imports; UID 42's server copy is not
        // resurrected in Inbox beside the trashed local copy.
        assert_eq!(report.imported, 1, "{report:?}");
        assert_eq!(store.messages.len(), 2);
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        assert_eq!(store.folder_messages(&inbox).len(), 1);
        // Still pending (label untouched) for a later cycle.
        assert_eq!(store.message(&id).unwrap().labels, vec!["imap:777:42"]);
        assert_eq!(pending_moves(&store, &acc, &[]).len(), 1);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("UID COPY"), "{sent}");
        assert!(!sent.contains("EXPUNGE"), "{sent}");
    }

    #[test]
    fn move_push_trycreate_creates_destination_and_retries() {
        let state = move_state("IMAP4rev1 UIDPLUS MOVE");
        state.lock().unwrap().folders.remove("Trash");
        let (port, transcript, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc, id) = trashed_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        let remote = client.list_folders().unwrap();
        let report = push_pending_moves_with_client(&mut store, &acc, &mut client, &remote);
        assert_eq!(report.moved, 1, "{report:?}");
        assert!(report.errors.is_empty(), "{report:?}");
        assert_eq!(
            store.message(&id).unwrap().labels,
            vec!["imap:trash:888:542".to_string()]
        );
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert_eq!(sent.matches("UID MOVE").count(), 2, "{sent}");
        assert!(sent.contains("CREATE \"Trash\""), "{sent}");
    }

    #[test]
    fn move_push_already_gone_and_validity_mismatch() {
        // UID 42 already expunged by another client: COPYUID
        // omits it, the stale label drops, local copy stays.
        let state = move_state("IMAP4rev1 UIDPLUS MOVE");
        state
            .lock()
            .unwrap()
            .folders
            .insert("INBOX".into(), vec![(41, 41)]);
        let (port, _t, server) = mock_server(move_handler(state));
        let (mut store, acc) = incremental_store();
        let trash = store
            .system_folder(&acc, FolderKind::Trash)
            .unwrap()
            .id
            .clone();
        let gone = seeded_message(&mut store, &acc, &trash, 42, "imap:777:42");
        let kept = seeded_message(&mut store, &acc, &trash, 41, "imap:777:41");
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        let remote = client.list_folders().unwrap();
        let report = push_pending_moves_with_client(&mut store, &acc, &mut client, &remote);
        assert_eq!(report.moved, 1, "{report:?}");
        assert_eq!(report.already_gone, 1, "{report:?}");
        assert!(store.message(&gone).unwrap().labels.is_empty());
        assert_eq!(
            store.message(&kept).unwrap().labels,
            vec!["imap:trash:888:541".to_string()]
        );
        client.logout().unwrap();
        server.join().unwrap();

        // UIDVALIDITY changed since sync: never move what may
        // be a different message; stays pending with an error.
        let state = move_state("IMAP4rev1 UIDPLUS MOVE");
        let (port, transcript, server) = mock_server(move_handler(state));
        let (mut store, acc, id) = trashed_store();
        store.messages[0].labels = vec!["imap:999:42".to_string()];
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.login("demo@crabby.local", &secret).unwrap();
        let remote = client.list_folders().unwrap();
        let report = push_pending_moves_with_client(&mut store, &acc, &mut client, &remote);
        assert_eq!(report.moved, 0);
        assert_eq!(report.failed, 1);
        assert!(report.errors[0].contains("UIDVALIDITY"), "{report:?}");
        assert_eq!(store.message(&id).unwrap().labels, vec!["imap:999:42"]);
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("UID MOVE"), "{sent}");
    }

    #[test]
    fn move_fallback_copy_landed_expunge_failed_relabels_and_warns() {
        let state = move_state("IMAP4rev1 UIDPLUS");
        state.lock().unwrap().expunge_fails = true;
        let (port, _t, server) = mock_server(move_handler(state.clone()));
        let (mut store, acc, id) = trashed_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        let remote = client.list_folders().unwrap();
        let report = push_pending_moves_with_client(&mut store, &acc, &mut client, &remote);
        // Copy landed: counted moved + relabelled (no retry
        // into a duplicate), source-removal failure reported.
        assert_eq!(report.moved, 1, "{report:?}");
        assert_eq!(report.failed, 0);
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(
            report.errors[0].contains("source copy could not be removed"),
            "{report:?}"
        );
        assert_eq!(
            store.message(&id).unwrap().labels,
            vec!["imap:trash:888:542".to_string()]
        );
        client.logout().unwrap();
        server.join().unwrap();
        let st = state.lock().unwrap();
        assert_eq!(st.folders["Trash"], vec![(542, 42)]);
    }

    /// Mock whose plain LIST carries no special-use attributes
    /// and whose system folders have localized names, so kinds
    /// can only come from RFC 6154 attributes. `reject_return`
    /// makes the RETURN form fail BAD despite being advertised.
    fn special_use_handler(
        caps: &'static str,
        reject_return: bool,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "* OK mock ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains("RETURN (SPECIAL-USE)") {
                    if reject_return {
                        send(w, &format!("{tag} BAD return not supported\r\n"));
                    } else {
                        send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                        send(
                            w,
                            "* LIST (\\HasNoChildren \\Sent) \"/\" \"[Gmail]/Gesendet\"\r\n",
                        );
                        send(
                            w,
                            "* LIST (\\HasNoChildren \\Trash) \"/\" \"Papierkorb\"\r\n",
                        );
                        send(w, "* LIST (\\HasChildren) \"/\" \"Projekte\"\r\n");
                        send(w, &format!("{tag} OK list done\r\n"));
                    }
                } else if upper.contains("LIST (SPECIAL-USE)") {
                    // Selection form: only special folders.
                    send(
                        w,
                        "* LIST (\\HasNoChildren \\Sent) \"/\" \"[Gmail]/Gesendet\"\r\n",
                    );
                    send(
                        w,
                        "* LIST (\\HasNoChildren \\Trash) \"/\" \"Papierkorb\"\r\n",
                    );
                    send(
                        w,
                        "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Nur Spezial\"\r\n",
                    );
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" LIST ") {
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"[Gmail]/Gesendet\"\r\n");
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"Papierkorb\"\r\n");
                    send(w, "* LIST (\\HasChildren) \"/\" \"Projekte\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    fn special_use_folders(caps: &'static str, reject_return: bool) -> (Vec<RemoteFolder>, String) {
        let (port, transcript, server) = mock_server(special_use_handler(caps, reject_return));
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        let folders = client.list_folders().unwrap();
        client.logout().unwrap();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        (folders, sent)
    }

    #[test]
    fn list_folders_return_special_use_maps_localized_names() {
        let (folders, sent) = special_use_folders("IMAP4rev1 SPECIAL-USE LIST-EXTENDED", false);
        assert!(
            sent.contains("LIST \"\" \"*\" RETURN (SPECIAL-USE)"),
            "{sent}"
        );
        // One listing only: no plain/selection second round-trip.
        assert_eq!(sent.matches(" LIST").count(), 1, "{sent}");
        let kinds: Vec<FolderKind> = folders.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            vec![
                FolderKind::Inbox,
                FolderKind::Sent,
                FolderKind::Trash,
                FolderKind::Custom,
            ]
        );
    }

    #[test]
    fn list_folders_special_use_selection_merges_into_plain() {
        // No LIST-EXTENDED: selection form alone would drop
        // INBOX/Projekte, so it must merge into the plain list.
        let (folders, sent) = special_use_folders("IMAP4rev1 SPECIAL-USE", false);
        assert!(sent.contains("LIST (SPECIAL-USE) \"\" \"*\""), "{sent}");
        assert!(!sent.contains("RETURN"), "{sent}");
        let kinds: Vec<(&str, FolderKind)> =
            folders.iter().map(|f| (f.name.as_str(), f.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                ("INBOX", FolderKind::Inbox),
                ("[Gmail]/Gesendet", FolderKind::Sent),
                ("Papierkorb", FolderKind::Trash),
                ("Projekte", FolderKind::Custom),
                // Present only in the selection listing: appended.
                ("Nur Spezial", FolderKind::Drafts),
            ]
        );
        // Attributes unioned, not duplicated.
        let sent_folder = &folders[1];
        assert_eq!(
            sent_folder
                .attributes
                .iter()
                .filter(|a| a.eq_ignore_ascii_case("\\HasNoChildren"))
                .count(),
            1
        );
    }

    #[test]
    fn list_folders_falls_back_when_special_use_refused() {
        // Advertised but BAD on RETURN and (here) selection
        // still works via merge; with no SPECIAL-USE cap at
        // all, only the plain form is ever sent.
        let (folders, sent) = special_use_folders("IMAP4rev1 SPECIAL-USE LIST-EXTENDED", true);
        assert!(sent.contains("RETURN (SPECIAL-USE)"), "{sent}");
        assert!(sent.contains("LIST (SPECIAL-USE)"), "{sent}");
        assert_eq!(folders[1].kind, FolderKind::Sent);
        assert_eq!(folders[2].kind, FolderKind::Trash);

        let (folders, sent) = special_use_folders("IMAP4rev1", false);
        assert!(!sent.contains("SPECIAL-USE"), "{sent}");
        assert_eq!(sent.matches(" LIST").count(), 1, "{sent}");
        // Honest limit without the extension: localized names
        // stay Custom rather than being guessed.
        assert_eq!(folders[1].kind, FolderKind::Custom);
        assert_eq!(folders[2].kind, FolderKind::Custom);
    }

    /// Mock for RFC 5819 LIST-STATUS: LIST+STATUS returns
    /// interleaved `* STATUS` lines (lowercase `inbox` name,
    /// a `\Noselect` parent with no STATUS, and a STATUS for
    /// a folder the LIST never named). `reject_status_return`
    /// BADs any LIST asking for STATUS despite advertising
    /// LIST-STATUS. Special-use attributes are only sent
    /// when the advertised caps include SPECIAL-USE.
    fn list_status_handler(
        caps: &'static str,
        reject_status_return: bool,
    ) -> impl FnOnce(&mut BufReader<TcpStream>, &mut TcpStream, &Transcript) {
        move |r, w, t| {
            send(w, "* OK mock ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                let sent_attr = if caps.contains("SPECIAL-USE") {
                    "\\Sent "
                } else {
                    ""
                };
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" LIST ") && upper.contains("STATUS (") {
                    if reject_status_return {
                        send(w, &format!("{tag} BAD status return not supported\r\n"));
                    } else {
                        send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                        send(
                            w,
                            "* STATUS \"inbox\" (MESSAGES 17 RECENT 2 UNSEEN 3 UIDNEXT 18 UIDVALIDITY 777 HIGHESTMODSEQ 45)\r\n",
                        );
                        send(
                            w,
                            &format!(
                                "* LIST (\\HasNoChildren {sent_attr}) \"/\" \"[Gmail]/Gesendet\"\r\n"
                            ),
                        );
                        send(
                            w,
                            "* STATUS \"[Gmail]/Gesendet\" (MESSAGES 5 UNSEEN 0 UIDNEXT 9 UIDVALIDITY 888)\r\n",
                        );
                        send(
                            w,
                            "* LIST (\\HasChildren \\Noselect) \"/\" \"Projekte\"\r\n",
                        );
                        send(w, "* LIST (\\HasNoChildren) \"/\" \"Projekte/Alpha\"\r\n");
                        send(
                            w,
                            "* STATUS \"Projekte/Alpha\" (MESSAGES 2 UNSEEN 2 UIDNEXT 3 UIDVALIDITY 555)\r\n",
                        );
                        send(
                            w,
                            "* STATUS \"Ghost\" (MESSAGES 99 UNSEEN 99 UIDNEXT 100 UIDVALIDITY 1)\r\n",
                        );
                        send(w, &format!("{tag} OK list done\r\n"));
                    }
                } else if upper.contains(" LIST ") {
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                    send(
                        w,
                        &format!(
                            "* LIST (\\HasNoChildren {sent_attr}) \"/\" \"[Gmail]/Gesendet\"\r\n"
                        ),
                    );
                    send(
                        w,
                        "* LIST (\\HasChildren \\Noselect) \"/\" \"Projekte\"\r\n",
                    );
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"Projekte/Alpha\"\r\n");
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" STATUS ") {
                    send(
                        w,
                        "* STATUS \"Papierkorb\" (MESSAGES 4 UNSEEN 1 UIDNEXT 12 UIDVALIDITY 999 HIGHESTMODSEQ 7)\r\n",
                    );
                    send(w, &format!("{tag} OK status done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown command\r\n"));
                }
            }
        }
    }

    fn with_list_status(
        caps: &'static str,
        reject_status_return: bool,
        f: impl FnOnce(&mut ImapClient<MockTransport>, &Transcript),
    ) {
        let (port, transcript, server) =
            mock_server(list_status_handler(caps, reject_status_return));
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        client.login("demo@crabby.local", &secret).unwrap();
        f(&mut client, &transcript);
        client.logout().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn list_status_attaches_counts_with_special_use() {
        with_list_status(
            "IMAP4rev1 SPECIAL-USE LIST-EXTENDED LIST-STATUS CONDSTORE",
            false,
            |client, transcript| {
                let folders = client.list_folders().unwrap();
                let sent = transcript.lock().unwrap().join("\n");
                assert!(
                    sent.contains(
                        "LIST \"\" \"*\" RETURN (SPECIAL-USE STATUS (MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY HIGHESTMODSEQ))"
                    ),
                    "{sent}"
                );
                assert_eq!(sent.matches(" LIST").count(), 1, "{sent}");
                // Ghost STATUS dropped, no folder invented.
                assert_eq!(folders.len(), 4, "{folders:?}");
                let inbox = &folders[0];
                assert_eq!(inbox.kind, FolderKind::Inbox);
                // STATUS named it lowercase "inbox": still attached.
                assert_eq!(
                    inbox.status,
                    Some(FolderStatus {
                        messages: Some(17),
                        recent: Some(2),
                        unseen: Some(3),
                        uid_next: Some(18),
                        uid_validity: Some(777),
                        highest_modseq: Some(45),
                        deleted: None,
                    })
                );
                let sent_folder = &folders[1];
                assert_eq!(sent_folder.kind, FolderKind::Sent);
                assert_eq!(sent_folder.status.unwrap().unseen, Some(0));
                assert_eq!(sent_folder.status.unwrap().highest_modseq, None);
                // \Noselect parent: no STATUS, stays None.
                assert_eq!(folders[2].name, "Projekte");
                assert_eq!(folders[2].status, None);
                assert_eq!(folders[3].status.unwrap().messages, Some(2));
            },
        );
    }

    #[test]
    fn list_status_without_special_use_or_condstore() {
        with_list_status(
            "IMAP4rev1 LIST-EXTENDED LIST-STATUS",
            false,
            |client, transcript| {
                let folders = client.list_folders().unwrap();
                let sent = transcript.lock().unwrap().join("\n");
                assert!(
                    sent.contains("RETURN (STATUS (MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY))"),
                    "{sent}"
                );
                // HIGHESTMODSEQ is a CONDSTORE item: never asked
                // of a server that did not advertise it.
                assert!(!sent.contains("HIGHESTMODSEQ"), "{sent}");
                assert!(!sent.contains("SPECIAL-USE"), "{sent}");
                assert_eq!(folders[0].status.unwrap().unseen, Some(3));
                // No attribute, localized name: honestly Custom.
                assert_eq!(folders[1].kind, FolderKind::Custom);
                assert_eq!(folders[1].status.unwrap().messages, Some(5));
            },
        );
    }

    #[test]
    fn list_status_refused_degrades_to_special_use() {
        with_list_status(
            "IMAP4rev1 SPECIAL-USE LIST-EXTENDED LIST-STATUS CONDSTORE",
            true,
            |client, transcript| {
                let folders = client.list_folders().unwrap();
                let sent = transcript.lock().unwrap().join("\n");
                // Richest form BADs, SPECIAL-USE-only succeeds:
                // listing survives, counts honestly unknown.
                assert_eq!(sent.matches(" LIST").count(), 2, "{sent}");
                assert!(sent.contains("RETURN (SPECIAL-USE STATUS ("), "{sent}");
                assert!(sent.contains("RETURN (SPECIAL-USE)"), "{sent}");
                assert_eq!(folders.len(), 4);
                assert_eq!(folders[1].kind, FolderKind::Sent);
                assert!(folders.iter().all(|f| f.status.is_none()), "{folders:?}");
            },
        );
    }

    #[test]
    fn standalone_status_command() {
        with_list_status(
            "IMAP4rev1 LIST-EXTENDED LIST-STATUS CONDSTORE",
            false,
            |client, transcript| {
                let status = client.status("Papierkorb").unwrap();
                assert_eq!(status.messages, Some(4));
                assert_eq!(status.unseen, Some(1));
                assert_eq!(status.uid_next, Some(12));
                assert_eq!(status.uid_validity, Some(999));
                assert_eq!(status.highest_modseq, Some(7));
                let sent = transcript.lock().unwrap().join("\n");
                assert!(
                    sent.contains(
                        "STATUS \"Papierkorb\" (MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY HIGHESTMODSEQ)"
                    ),
                    "{sent}"
                );
            },
        );
    }

    #[test]
    fn sync_records_list_status_counts_on_local_folders() {
        // Full sync against a LIST-STATUS server: counts land on
        // the matching local folders (Inbox by kind, Archive by
        // SPECIAL-USE kind) for the sidebar badges, and persist.
        let handler = |r: &mut BufReader<TcpStream>, w: &mut TcpStream, t: &Transcript| {
            send(w, "* OK mock ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(
                        w,
                        "* CAPABILITY IMAP4rev1 SPECIAL-USE LIST-EXTENDED LIST-STATUS\r\n",
                    );
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" LIST ") {
                    send(w, "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n");
                    send(
                        w,
                        "* STATUS \"INBOX\" (MESSAGES 17 RECENT 2 UNSEEN 3 UIDNEXT 18 UIDVALIDITY 777)\r\n",
                    );
                    send(
                        w,
                        "* LIST (\\HasNoChildren \\Archive) \"/\" \"Archive\"\r\n",
                    );
                    send(
                        w,
                        "* STATUS \"Archive\" (MESSAGES 2048 UNSEEN 12 UIDNEXT 3000 UIDVALIDITY 888)\r\n",
                    );
                    send(w, &format!("{tag} OK list done\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 0 EXISTS\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UID SEARCH") {
                    send(w, "* SEARCH\r\n");
                    send(w, &format!("{tag} OK search done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE mock closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} OK done\r\n"));
                }
            }
        };
        let (port, _transcript, server) = mock_server(handler);
        let (mut store, acc) = incremental_store();
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        let secret = Secret::new("fake-password-123");
        sync_with_client(&mut store, &acc, &mut client, &secret, 1_700_000_000, 100).unwrap();
        client.logout().unwrap();
        server.join().unwrap();
        let inbox = store.system_folder(&acc, FolderKind::Inbox).unwrap();
        assert_eq!(
            inbox.remote_status,
            Some(FolderStatus {
                messages: Some(17),
                recent: Some(2),
                unseen: Some(3),
                uid_next: Some(18),
                uid_validity: Some(777),
                highest_modseq: None,
                deleted: None,
            })
        );
        let archive = store.system_folder(&acc, FolderKind::Archive).unwrap();
        assert_eq!(archive.remote_status.unwrap().messages, Some(2048));
        assert_eq!(archive.remote_status.unwrap().unseen, Some(12));
        // Folders the server did not list keep no counts.
        let trash = store.system_folder(&acc, FolderKind::Trash).unwrap();
        assert_eq!(trash.remote_status, None);
        // Counts survive the JSON store round-trip.
        let restored = MailStore::deserialize(&store.serialize()).unwrap();
        let inbox = restored.system_folder(&acc, FolderKind::Inbox).unwrap();
        assert_eq!(inbox.remote_status.unwrap().unseen, Some(3));
    }

    #[test]
    fn parse_status_line_shapes() {
        // Escaped quote in the mailbox name, unknown SIZE
        // item (RFC 8438, not requested) skipped.
        let (name, status) =
            parse_status_line("* STATUS \"Weird \\\"Q\\\"\" (MESSAGES 1 SIZE 4096 UNSEEN 1)")
                .unwrap();
        assert_eq!(name, "Weird \"Q\"");
        assert_eq!(status.messages, Some(1));
        assert_eq!(status.unseen, Some(1));
        // Bare-atom name; malformed value skipped per item.
        let (name, status) = parse_status_line("* STATUS INBOX (MESSAGES many UNSEEN 2)").unwrap();
        assert_eq!(name, "INBOX");
        assert_eq!(status.messages, None);
        assert_eq!(status.unseen, Some(2));
        // Right shape, no items: all-None, not a parse failure.
        let (_, status) = parse_status_line("* STATUS \"INBOX\" ()").unwrap();
        assert_eq!(status, FolderStatus::default());
        // Not STATUS lines.
        assert_eq!(parse_status_line("* LIST (\\Sent) \"/\" \"Sent\""), None);
        assert_eq!(parse_status_line("* OK [UIDVALIDITY 777] ok"), None);
        assert_eq!(parse_status_line("* STATUS \"INBOX\""), None);
    }
    #[test]
    fn leap2_uid_set_and_flags_and_search_validation() {
        assert!(validate_uid_set("1:*").is_ok());
        assert!(validate_uid_set("4,9:11").is_ok());
        for bad in ["0", "01", "*:*", "1,,2", "1:", ":2", "1:0", "a", ""] {
            assert!(validate_uid_set(bad).is_err(), "{bad}");
        }
        // Token-exact flags: lookalikes do not set state.
        let flags = parse_imap_flags(r"\SeenXYZ \Flagged");
        assert!(!flags.read && flags.flagged);
        // Huge range truncates at the cap instead of vanishing.
        let uids = parse_uid_set("1:999999999");
        assert_eq!(uids.len(), 100_000);
        assert_eq!(uids[0], 1);
        let bad_date = ImapSearch {
            since: Some("99-Foo-2026".into()),
            ..ImapSearch::default()
        };
        assert!(bad_date.to_criteria().is_err());
        let good_date = ImapSearch {
            since: Some("1-Dec-2026".into()),
            ..ImapSearch::default()
        };
        assert_eq!(good_date.to_criteria().unwrap(), "SINCE 1-Dec-2026");
        let caps =
            sanitize_capabilities(["idle", "IDLE", "x".repeat(100).as_str(), "MOVE"].into_iter());
        assert_eq!(caps, vec!["IDLE".to_string(), "MOVE".to_string()]);
    }

    #[test]
    fn leap2_outgoing_folding_encoded_words_and_params() {
        let long_subject = "\u{00e9}".repeat(120);
        let mut msg = OutgoingMessage {
            from: Address::new(Some("Maya Chen"), "maya@example.com"),
            to: vec![Address::new(None, "sam@example.com")],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: long_subject.clone(),
            body: "hello".into(),
            in_reply_to: Some("<abc@example.com>".into()),
            references: Vec::new(),
            extra_headers: Vec::new(),
            message_id: Some("xyz@example.com".into()),
            date_unix: 1_700_000_000,
            attachments: vec![Attachment::with_data(
                "\u{20ac} rates.pdf",
                "application/pdf",
                b"%PDF".to_vec(),
            )],
            pgp_mime_content_type: None,
            imip_content_type: None,
            autocrypt_header: None,
        };
        let raw = msg.build_raw().unwrap();
        for line in raw.lines() {
            assert!(line.len() <= 998, "line too long: {}", line.len());
            if line.contains("=?UTF-8?B?") {
                for word in line.split_whitespace() {
                    assert!(word.len() <= 75, "encoded-word too long: {word}");
                }
            }
        }
        assert!(
            raw.contains("filename*=utf-8''%E2%82%AC%20rates.pdf"),
            "{raw}"
        );
        // Round-trip: our own parser recovers subject + filename.
        let parsed = crate::parse_mime_message(&raw);
        assert_eq!(parsed.subject, long_subject);
        assert_eq!(parsed.attachments[0].filename, "\u{20ac} rates.pdf");
        // Bad content type / message-id are honest errors.
        msg.attachments[0].content_type = "text/plain; x=y".into();
        assert!(msg.build_raw().is_err());
        msg.attachments.clear();
        msg.message_id = Some("bad id with spaces".into());
        assert!(msg.build_raw().is_err());
    }

    #[test]
    fn leap2_queue_validation_parks_corrupt_entries() {
        let mut queue = vec![QueuedMessage {
            id: "q1".into(),
            account_id: "acc".into(),
            draft_id: "d1".into(),
            envelope_from: "not an address".into(),
            recipients: vec!["sam@example.com".into()],
            raw_message: "Subject: x\r\n\r\nbody\r\n".into(),
            queued_unix: 0,
            attempts: 999,
            next_attempt_unix: 0,
            state: QueueState::Queued,
            last_error: None,
            jmap_email_id: None,
            send_options: Default::default(),
        }];
        let report = drain_queue(&mut queue, "acc", 100, |_| {
            panic!("corrupt entry must never reach the sender")
        });
        assert_eq!(report.failed_ids, vec!["q1".to_string()]);
        assert_eq!(queue[0].state, QueueState::Failed);
        assert!(queue[0].last_error.is_some());
    }
    #[test]
    fn leap6_outgoing_references_and_extra_headers() {
        let mut msg = outgoing();
        msg.references = vec!["a@example.com".into(), "msg-42@example.com".into()];
        msg.extra_headers = vec![("Auto-Submitted".into(), "auto-replied".into())];
        let raw = msg.build_raw().unwrap();
        assert!(
            raw.contains("References: <a@example.com> <msg-42@example.com>\r\n"),
            "{raw}"
        );
        assert!(raw.contains("Auto-Submitted: auto-replied\r\n"), "{raw}");
        // Reserved / injection extra headers refused, never emitted.
        for bad in [
            ("From", "evil@example.com"),
            ("Content-Type", "text/html"),
            ("X-Test", "ok\r\nBcc: evil@example.com"),
            ("Bad Name", "x"),
        ] {
            let mut m = outgoing();
            m.extra_headers = vec![(bad.0.into(), bad.1.into())];
            assert!(m.build_raw().is_err(), "{bad:?} must be refused");
        }
        let mut m = outgoing();
        m.references = vec!["not a valid id".into()];
        assert!(m.build_raw().is_err());
    }
    #[test]
    fn leap15_quota_commands_over_mock_server() {
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(
                w,
                "* OK [CAPABILITY IMAP4rev1 QUOTA=RES-STORAGE QUOTA=RES-MESSAGE] ready\r\n",
            );
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(
                        w,
                        "* CAPABILITY IMAP4rev1 QUOTA=RES-STORAGE QUOTA=RES-MESSAGE\r\n",
                    );
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" GETQUOTAROOT") {
                    send(w, "* QUOTAROOT INBOX \"#user/alice\"\r\n");
                    send(
                        w,
                        "* QUOTA \"#user/alice\" (STORAGE 950 1000 MESSAGE 9 10)\r\n",
                    );
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" GETQUOTA") {
                    send(w, "* QUOTA \"#user/alice\" (STORAGE 950 1000)\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" SETQUOTA") {
                    send(w, &format!("{tag} NO permission denied\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(client.supports_quota());
        assert_eq!(
            client.quota_resource_names(),
            vec!["STORAGE".to_string(), "MESSAGE".to_string()]
        );
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        let (roots, quotas) = client.get_quota_root("INBOX").unwrap();
        assert_eq!(roots[0].roots, vec!["#user/alice".to_string()]);
        assert_eq!(quotas[0].pressure(), crate::quota::QuotaPressure::Critical);
        let quota = client.get_quota("#user/alice").unwrap().unwrap();
        assert_eq!(quota.resource("STORAGE").unwrap().usage, 950);
        // SETQUOTA refusal surfaces, never hidden.
        assert!(client
            .set_quota("#user/alice", &[("STORAGE".into(), 2048)])
            .is_err());
        // Local validation refuses before the wire.
        let before = transcript.lock().unwrap().len();
        assert!(client.set_quota("#user/alice", &[]).is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn leap15_quota_refused_when_not_advertised() {
        let (port, _transcript, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1 IDLE] ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IDLE\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(!client.supports_quota());
        assert!(client.get_quota_root("INBOX").is_err());
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn esearch_esort_thread_searchres_over_mock_server() {
        use crate::imap_esearch::{EsearchReturn, SortCriterion, SortKey, ThreadAlgorithm};
        let caps = "IMAP4rev1 ESEARCH ESORT SORT THREAD=REFERENCES SEARCHRES MOVE";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 3 EXISTS\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UID SORT RETURN") {
                    send(w, "* ESEARCH UID COUNT 2 ALL 9,4\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID SORT") {
                    send(w, "* SORT 9 4\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID THREAD") {
                    send(w, "* THREAD (4)(9)\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID SEARCH RETURN") {
                    send(w, "* ESEARCH UID MIN 4 MAX 9 COUNT 2\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID STORE $") {
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID COPY $") {
                    send(w, &format!("{tag} OK [COPYUID 888 4,9 1,2] copied\r\n"));
                } else if upper.contains("UID MOVE $") {
                    send(w, "* 1 EXPUNGE\r\n");
                    send(w, &format!("{tag} OK [COPYUID 888 4,9 3,4] moved\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(client.supports_esearch() && client.supports_esort());
        assert!(client.supports_sort() && client.supports_searchres());
        assert!(client.supports_thread(ThreadAlgorithm::References));
        assert!(!client.supports_thread(ThreadAlgorithm::OrderedSubject));
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        client.select("INBOX").unwrap();
        let criteria = ImapSearch {
            unseen_only: true,
            ..Default::default()
        };
        let result = client
            .esearch(
                &criteria,
                EsearchReturn {
                    min: true,
                    max: true,
                    count: true,
                    save: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            (result.min, result.max, result.count),
            (Some(4), Some(9), Some(2))
        );
        let keys = [SortCriterion::reversed(SortKey::Date)];
        assert_eq!(
            client.sort_search(&criteria, &keys, "UTF-8").unwrap(),
            vec![9, 4]
        );
        let sorted = client
            .esort_search(&criteria, &keys, "UTF-8", EsearchReturn::all_only())
            .unwrap();
        assert_eq!(
            sorted.expand_all(10).unwrap(),
            vec![9, 4],
            "sort order kept"
        );
        let roots = client
            .thread_search(&criteria, ThreadAlgorithm::References, "UTF-8")
            .unwrap();
        assert_eq!(roots.len(), 2);
        // ORDEREDSUBJECT not advertised: refused locally, no wire.
        let before = transcript.lock().unwrap().len();
        assert!(client
            .thread_search(&criteria, ThreadAlgorithm::OrderedSubject, "UTF-8")
            .is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        let flagged = Flags {
            flagged: true,
            ..Default::default()
        };
        client
            .store_saved_flags(&flagged, &Flags::default())
            .unwrap();
        let copied = client.copy_saved("Archive").unwrap();
        assert!(!copied.used_move);
        let moved = client.move_saved("Archive").unwrap();
        assert!(moved.used_move && moved.source_removed);
        let sent = transcript.lock().unwrap().join("\n");
        assert!(
            sent.contains("UID SEARCH RETURN (MIN MAX COUNT SAVE) UNSEEN"),
            "{sent}"
        );
        assert!(
            sent.contains("UID SORT (REVERSE DATE) UTF-8 UNSEEN"),
            "{sent}"
        );
        assert!(
            sent.contains("UID SORT RETURN (ALL) (REVERSE DATE) UTF-8 UNSEEN"),
            "{sent}"
        );
        assert!(
            sent.contains("UID THREAD REFERENCES UTF-8 UNSEEN"),
            "{sent}"
        );
        assert!(sent.contains("UID STORE $ +FLAGS (\\Flagged)"), "{sent}");
        assert!(sent.contains("UID COPY $ \"Archive\""), "{sent}");
        assert!(sent.contains("UID MOVE $ \"Archive\""), "{sent}");
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn multisearch_over_mock_server() {
        use crate::imap_esearch::EsearchReturn;
        use crate::imap_multisearch::{MultiSearchRequest, MultiSearchSource};
        let caps = "IMAP4rev1 ESEARCH MULTISEARCH SEARCHRES";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 3 EXISTS\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("ESEARCH IN (PERSONAL)") {
                    // No matches anywhere: tagged OK only.
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("ESEARCH IN") {
                    send(
                        w,
                        &format!(
                            "* ESEARCH (TAG \"{tag}\" MAILBOX \"INBOX\" UIDVALIDITY 777) UID ALL 4,9\r\n"
                        ),
                    );
                    send(
                        w,
                        &format!(
                            "* ESEARCH (TAG \"{tag}\" MAILBOX \"Archive\" UIDVALIDITY 42) UID ALL 12\r\n"
                        ),
                    );
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(client.supports_multisearch());
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        let criteria = ImapSearch {
            unseen_only: true,
            ..Default::default()
        };
        // No selected folder yet: named sources still work,
        // and the selected mailbox is not disturbed.
        let request = MultiSearchRequest::mailboxes(["INBOX", "Archive"]).unwrap();
        let results = client.multisearch(&request, &criteria, None).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].mailbox, "INBOX");
        assert_eq!(results[0].uidvalidity, 777);
        assert_eq!(results[0].result.expand_all(10).unwrap(), vec![4, 9]);
        assert_eq!(results[1].match_count(), Some(1));
        // Empty overall result is an empty vec, not an error.
        let empty = client
            .multisearch(
                &MultiSearchRequest::personal(),
                &criteria,
                Some(EsearchReturn::count_only()),
            )
            .unwrap();
        assert!(empty.is_empty());
        // SAVE with a non-selected source: refused locally.
        let before = transcript.lock().unwrap().len();
        let save = EsearchReturn {
            save: true,
            ..Default::default()
        };
        assert!(client.multisearch(&request, &criteria, Some(save)).is_err());
        // selected source without a selected folder: refused.
        let selected = MultiSearchRequest::new(vec![MultiSearchSource::Selected]).unwrap();
        assert!(client.multisearch(&selected, &criteria, None).is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        // After SELECT, sole-selected SAVE is legal.
        client.select("INBOX").unwrap();
        let results = client
            .multisearch(&selected, &criteria, Some(save))
            .unwrap();
        assert_eq!(results.len(), 2);
        let sent = transcript.lock().unwrap().join("\n");
        assert!(
            sent.contains("ESEARCH IN (mailboxes \"INBOX\" \"Archive\") UNSEEN"),
            "{sent}"
        );
        assert!(
            sent.contains("ESEARCH IN (personal) RETURN (COUNT) UNSEEN"),
            "{sent}"
        );
        assert!(
            sent.contains("ESEARCH IN (selected) RETURN (SAVE) UNSEEN"),
            "{sent}"
        );
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn multisearch_unadvertised_refused_locally() {
        use crate::imap_multisearch::MultiSearchRequest;
        let caps = "IMAP4rev1 ESEARCH";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(!client.supports_multisearch());
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        let before = transcript.lock().unwrap().len();
        let criteria = ImapSearch {
            unseen_only: true,
            ..Default::default()
        };
        assert!(client
            .multisearch(&MultiSearchRequest::personal(), &criteria, None)
            .is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn partial_and_fuzzy_over_mock_server() {
        use crate::imap_esearch::{EsearchReturn, PartialRange, SortCriterion, SortKey};
        let caps = "IMAP4rev1 ESEARCH ESORT SORT PARTIAL SEARCH=FUZZY";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 5 EXISTS\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains("UID SORT RETURN") {
                    send(w, "* ESEARCH UID PARTIAL (1:2 9,4) RELEVANCY (99 42)\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID SEARCH RETURN") {
                    send(
                        w,
                        "* ESEARCH UID COUNT 5 PARTIAL (-1:-2 4,9) RELEVANCY (42 99)\r\n",
                    );
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID SEARCH") {
                    send(w, "* SEARCH 9 4\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID FETCH") {
                    send(w, "* 4 FETCH (UID 4 FLAGS (\\Seen))\r\n");
                    send(w, "* 5 FETCH (UID 9 FLAGS ())\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(client.supports_partial() && client.supports_fuzzy());
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        client.select("INBOX").unwrap();
        let fuzzy = ImapSearch {
            subject_contains: Some("helo".into()),
            fuzzy: true,
            ..Default::default()
        };
        // Paged fuzzy ESEARCH: newest page plus scores.
        let page = client
            .esearch(
                &fuzzy,
                EsearchReturn {
                    count: true,
                    partial: Some(PartialRange::last_page(2).unwrap()),
                    relevancy: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(page.count, Some(5));
        assert_eq!(
            page.partial.as_ref().unwrap().expand(2).unwrap(),
            vec![4, 9]
        );
        assert_eq!(page.relevancy, Some(vec![42, 99]));
        assert!(page.warnings.is_empty(), "{:?}", page.warnings);
        // Top-2 by relevancy via ESORT PARTIAL (RFC 6203 ex. C3).
        let top = client
            .esort_search(
                &fuzzy,
                &[SortCriterion::new(SortKey::Relevancy)],
                "UTF-8",
                EsearchReturn {
                    partial: Some(PartialRange::first_page(2).unwrap()),
                    relevancy: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            top.partial.as_ref().unwrap().expand(2).unwrap(),
            vec![9, 4],
            "relevancy order kept"
        );
        assert_eq!(client.search(&fuzzy).unwrap(), vec![9, 4]);
        // Paged FETCH of an unknown-size set.
        let headers = client
            .fetch_headers_partial("1:*", PartialRange::last_page(2).unwrap(), None)
            .unwrap();
        assert_eq!(
            headers.iter().map(|m| m.uid).collect::<Vec<_>>(),
            vec![Some(4), Some(9)]
        );
        // Local refusals send nothing: RELEVANCY return/sort
        // without FUZZY, bare FUZZY, CHANGEDSINCE without
        // CONDSTORE active.
        let plain = ImapSearch {
            unseen_only: true,
            ..Default::default()
        };
        let before = transcript.lock().unwrap().len();
        assert!(client
            .esearch(
                &plain,
                EsearchReturn {
                    relevancy: true,
                    ..Default::default()
                }
            )
            .is_err());
        assert!(client
            .sort_search(&plain, &[SortCriterion::new(SortKey::Relevancy)], "UTF-8")
            .is_err());
        assert!(client
            .search(&ImapSearch {
                fuzzy: true,
                ..Default::default()
            })
            .is_err());
        assert!(client
            .fetch_headers_partial("1:*", PartialRange::last_page(2).unwrap(), Some(10))
            .is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        let sent = transcript.lock().unwrap().join("\n");
        assert!(
            sent.contains(
                "UID SEARCH RETURN (COUNT PARTIAL -1:-2 RELEVANCY) FUZZY (SUBJECT \"helo\")"
            ),
            "{sent}"
        );
        assert!(
            sent.contains(
                "UID SORT RETURN (PARTIAL 1:2 RELEVANCY) (RELEVANCY) UTF-8 FUZZY (SUBJECT \"helo\")"
            ),
            "{sent}"
        );
        assert!(
            sent.contains("UID SEARCH FUZZY (SUBJECT \"helo\")"),
            "{sent}"
        );
        assert!(
            sent.contains("UID FETCH 1:* (UID FLAGS INTERNALDATE")
                && sent.contains(") (PARTIAL -1:-2)"),
            "{sent}"
        );
        let _ = client.logout();
        server.join().unwrap();

        // Unadvertised: PARTIAL/FUZZY refused locally, no wire.
        let caps = "IMAP4rev1 ESEARCH SORT";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(!client.supports_partial() && !client.supports_fuzzy());
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        client.select("INBOX").unwrap();
        let before = transcript.lock().unwrap().len();
        assert!(client.search(&fuzzy).is_err());
        assert!(client
            .esearch(
                &plain,
                EsearchReturn::partial_only(PartialRange::first_page(10).unwrap())
            )
            .is_err());
        assert!(client
            .fetch_headers_partial("1:*", PartialRange::first_page(10).unwrap(), None)
            .is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn gmail_within_id_over_mock_server() {
        let caps = "IMAP4rev1 ID WITHIN X-GM-EXT-1";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 2 EXISTS\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains(" ID (") || upper.contains(" ID NIL") {
                    send(
                        w,
                        "* ID (\"name\" \"GImap\" \"vendor\" \"Google, Inc.\" \"remote-host\" NIL)\r\n",
                    );
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID FETCH") && upper.contains("X-GM-MSGID") {
                    send(
                        w,
                        "* 1 FETCH (UID 41 X-GM-MSGID 1278455344230334865 \
                         X-GM-THRID 1266894439832287888 \
                         X-GM-LABELS (\\Inbox Important \"Muy Importante\"))\r\n",
                    );
                    send(
                        w,
                        "* 2 FETCH (UID 42 X-GM-MSGID 1278455344230334866 \
                         X-GM-THRID 1266894439832287888 X-GM-LABELS ())\r\n",
                    );
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID STORE") && upper.contains("X-GM-LABELS") {
                    if !upper.contains(".SILENT") {
                        send(w, "* 1 FETCH (UID 41 X-GM-LABELS (\\Inbox Work))\r\n");
                    }
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains("UID SEARCH") {
                    send(w, "* SEARCH 41 42\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(client.supports_gmail_ext() && client.supports_within());
        assert!(client.supports_imap_id());
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        let server_id = client
            .identify(&crate::imap_gmail::crabby_id_fields())
            .unwrap();
        assert_eq!(
            server_id[0],
            ("name".to_string(), Some("GImap".to_string()))
        );
        assert_eq!(server_id[2], ("remote-host".to_string(), None));
        client.select("INBOX").unwrap();
        let meta = client.fetch_gmail_meta("41:42").unwrap();
        assert_eq!(meta.len(), 2);
        assert_eq!(meta[0].msgid, Some(1278455344230334865));
        assert_eq!(meta[0].thrid, meta[1].thrid);
        assert_eq!(
            meta[0]
                .labels
                .as_ref()
                .unwrap()
                .iter()
                .map(|l| l.name())
                .collect::<Vec<_>>(),
            vec!["\\Inbox", "Important", "Muy Importante"]
        );
        assert_eq!(meta[1].labels, Some(vec![]));
        let stored = client
            .store_gmail_labels("41", FlagStoreMode::Add, &["Work".to_string()], false)
            .unwrap();
        assert_eq!(stored.len(), 1);
        let silent = client
            .store_gmail_labels("41", FlagStoreMode::Remove, &["Work".to_string()], true)
            .unwrap();
        assert!(silent.is_empty());
        // Empty add is refused locally, nothing sent.
        let before = transcript.lock().unwrap().len();
        assert!(client
            .store_gmail_labels("41", FlagStoreMode::Add, &[], false)
            .is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        let raw = ImapSearch {
            gmail_raw: Some("has:attachment in:unread".to_string()),
            younger_secs: Some(86_400),
            ..Default::default()
        };
        assert_eq!(client.search(&raw).unwrap(), vec![41, 42]);
        let by_thread = ImapSearch {
            gmail_thrid: Some(1266894439832287888),
            gmail_label: Some("Muy Importante".to_string()),
            older_secs: Some(3600),
            ..Default::default()
        };
        assert_eq!(client.search(&by_thread).unwrap(), vec![41, 42]);
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("ID (\"name\" \"CrabbyFiles Mail\""), "{sent}");
        assert!(
            sent.contains("UID FETCH 41:42 (UID X-GM-MSGID X-GM-THRID X-GM-LABELS)"),
            "{sent}"
        );
        assert!(sent.contains("UID STORE 41 +X-GM-LABELS (Work)"), "{sent}");
        assert!(
            sent.contains("UID STORE 41 -X-GM-LABELS.SILENT (Work)"),
            "{sent}"
        );
        assert!(
            sent.contains("UID SEARCH YOUNGER 86400 X-GM-RAW \"has:attachment in:unread\""),
            "{sent}"
        );
        assert!(
            sent.contains(
                "UID SEARCH OLDER 3600 X-GM-THRID 1266894439832287888 \
                 X-GM-LABELS \"Muy Importante\""
            ),
            "{sent}"
        );
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn gmail_within_id_refused_without_capability() {
        // No X-GM-EXT-1 / WITHIN / ID advertised: every entry
        // point refuses locally and sends nothing.
        let caps = "IMAP4rev1 IDLE";
        let (port, transcript, server) = mock_server(move |r, w, t| {
            send(w, &format!("* OK [CAPABILITY {caps}] ready\r\n"));
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" CAPABILITY") {
                    send(w, &format!("* CAPABILITY {caps}\r\n"));
                    send(w, &format!("{tag} OK done\r\n"));
                } else if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n");
                    send(w, "* OK [UIDVALIDITY 777] validity\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE bye\r\n");
                    send(w, &format!("{tag} OK done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client.capability().unwrap();
        assert!(!client.supports_gmail_ext() && !client.supports_within());
        assert!(!client.supports_imap_id());
        client
            .login("alice@example.com", &Secret::new("fake-password"))
            .unwrap();
        client.select("INBOX").unwrap();
        let before = transcript.lock().unwrap().len();
        assert!(client.fetch_gmail_meta("41").is_err());
        assert!(client
            .store_gmail_labels("41", FlagStoreMode::Add, &["Work".to_string()], false)
            .is_err());
        assert!(client.identify(&[]).is_err());
        assert!(client
            .search(&ImapSearch {
                gmail_raw: Some("in:unread".to_string()),
                ..Default::default()
            })
            .is_err());
        assert!(client
            .search(&ImapSearch {
                older_secs: Some(3600),
                ..Default::default()
            })
            .is_err());
        assert_eq!(transcript.lock().unwrap().len(), before);
        let _ = client.logout();
        server.join().unwrap();
    }

    #[test]
    fn imap4rev2_enable_replace_and_limits_mock() {
        // Rev2 server that omits folded-in tokens by name:
        // implied caps must still gate open, ENABLE IMAP4rev2
        // runs post-login, STATUS asks DELETED not RECENT, and
        // UID REPLACE captures the untagged APPENDUID form.
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1 IMAP4rev2 REPLACE MULTIAPPEND MESSAGELIMIT=1000 SAVELIMIT=2] ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 IMAP4rev2 REPLACE MULTIAPPEND MESSAGELIMIT=1000 SAVELIMIT=2\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" ENABLE") {
                    send(w, "* ENABLED IMAP4rev2\r\n");
                    send(w, &format!("{tag} OK enabled\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n* OK [UIDVALIDITY 55] v\r\n");
                    send(w, &format!("{tag} OK [READ-WRITE] selected\r\n"));
                } else if upper.contains(" STATUS") {
                    send(w, "* STATUS \"Drafts\" (MESSAGES 1 UNSEEN 0 DELETED 0 UIDNEXT 43 UIDVALIDITY 55)\r\n");
                    send(w, &format!("{tag} OK status done\r\n"));
                } else if upper.contains("UID REPLACE") {
                    // LITERAL- is rev2-implied: small literal is
                    // non-synchronizing ({n+}), body follows at once.
                    let n: usize = line
                        .rsplit('{')
                        .next()
                        .and_then(|x| x.trim_end_matches(['}', '+']).parse().ok())
                        .unwrap_or(0);
                    let mut buf = vec![0u8; n + 2];
                    use std::io::Read as _;
                    let _ = r.read_exact(&mut buf);
                    assert!(String::from_utf8_lossy(&buf).contains("Edited draft"));
                    send(w, "* OK [APPENDUID 55 42] Replacement Message ready\r\n");
                    send(w, "* 2 EXISTS\r\n* 1 EXPUNGE\r\n");
                    send(w, &format!("{tag} OK Replace completed\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        // Folded-in extensions count before ENABLE too.
        assert!(client.supports_uidplus());
        assert!(client.supports_move());
        assert!(client.supports_unselect());
        assert!(client.supports_replace());
        assert_eq!(client.message_limits().save_limit, Some(2));
        client
            .login("demo@example.com", &Secret::new("fake-password-123"))
            .unwrap();
        assert!(client.imap4rev2_enabled(), "ENABLE IMAP4rev2 post-login");
        assert!(client.utf8_accept_enabled());
        assert!(client
            .session_profile()
            .summary()
            .starts_with("IMAP4rev2 session"));
        client.select("Drafts").unwrap();
        let status = client.status("Drafts").unwrap();
        assert_eq!(status.deleted, Some(0));
        assert_eq!(status.recent, None);
        let flags = Flags {
            draft: true,
            ..Flags::default()
        };
        let result = client
            .replace_message(
                41,
                true,
                "Drafts",
                &flags,
                None,
                b"Subject: Edited draft\r\n\r\nbody\r\n",
            )
            .unwrap();
        assert_eq!(result.uid, Some(42));
        assert_eq!(result.uid_validity, Some(55));
        assert_eq!(result.expunged_seq, Some(1));
        // SAVELIMIT=2 refuses a 3-message MULTIAPPEND locally:
        // nothing is sent for it (checked via transcript below).
        let msgs: Vec<(Flags, Option<i64>, Vec<u8>)> = (0..3)
            .map(|_| (Flags::default(), None, b"Subject: x\r\n\r\ny\r\n".to_vec()))
            .collect();
        let err = client.append_multi("Drafts", &msgs).unwrap_err();
        assert!(format!("{err}").contains("SAVELIMIT"), "{err}");
        let _ = client.logout();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(sent.contains("ENABLE IMAP4REV2"), "{sent}");
        assert!(
            sent.contains("STATUS \"Drafts\" (MESSAGES UNSEEN DELETED"),
            "{sent}"
        );
        assert!(!sent.contains("RECENT"), "{sent}");
        assert!(sent.contains("UID REPLACE 41 \"Drafts\""), "{sent}");
        assert!(!sent.contains("APPEND"), "{sent}");
    }

    #[test]
    fn replace_refused_without_advertisement_or_selection() {
        let (port, transcript, server) = mock_server(|r, w, t| {
            send(w, "* OK [CAPABILITY IMAP4rev1 UIDPLUS] ready\r\n");
            loop {
                let line = recv(r, t);
                if line.is_empty() {
                    return;
                }
                let tag = tag_of(&line).to_string();
                let upper = line.to_ascii_uppercase();
                if upper.contains(" LOGIN") {
                    send(w, &format!("{tag} OK logged in\r\n"));
                } else if upper.contains(" CAPABILITY") {
                    send(w, "* CAPABILITY IMAP4rev1 UIDPLUS\r\n");
                    send(w, &format!("{tag} OK capability done\r\n"));
                } else if upper.contains(" SELECT") {
                    send(w, "* 1 EXISTS\r\n* OK [UIDVALIDITY 55] v\r\n");
                    send(w, &format!("{tag} OK selected\r\n"));
                } else if upper.contains(" LOGOUT") {
                    send(w, "* BYE closing\r\n");
                    send(w, &format!("{tag} OK logout done\r\n"));
                    return;
                } else {
                    send(w, &format!("{tag} BAD unknown\r\n"));
                }
            }
        });
        let mut client = ImapClient::new(connect_mock(port, true)).unwrap();
        client
            .login("demo@example.com", &Secret::new("fake-password-123"))
            .unwrap();
        // No selection yet: refused before anything is sent.
        assert!(client
            .replace_message(
                41,
                true,
                "Drafts",
                &Flags::default(),
                None,
                b"Subject: x\r\n\r\ny\r\n"
            )
            .is_err());
        client.select("Drafts").unwrap();
        // Selected but REPLACE not advertised: refused locally.
        let err = client
            .replace_message(
                41,
                true,
                "Drafts",
                &Flags::default(),
                None,
                b"Subject: x\r\n\r\ny\r\n",
            )
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        let _ = client.logout();
        server.join().unwrap();
        let sent = transcript.lock().unwrap().join("\n");
        assert!(!sent.contains("REPLACE"), "{sent}");
    }
}

#[cfg(test)]
mod chief0025_tests {
    use super::*;

    #[test]
    fn chief0025_untagged_event_exact_grammar() {
        assert_eq!(parse_untagged_event("* BYEXYZ going away"), None);
        assert_eq!(parse_untagged_event("* VANISHED(EARLIER) 41"), None);
        assert_eq!(parse_untagged_event("* 0 EXPUNGE"), None);
        assert_eq!(parse_untagged_event("* 1 EXISTS trailing"), None);
        assert_eq!(parse_untagged_event("* 01 EXISTS"), None);
        assert_eq!(parse_untagged_event("* +1 EXISTS"), None);
        assert_eq!(
            parse_untagged_event("* 0 EXISTS"),
            Some(MailboxEvent::Exists { count: 0 })
        );
        // UID values are exact nz-numbers: no trim-repair of
        // glued junk, no leading zero, no duplicate last-wins.
        for bad in [
            "* 2 FETCH (UID 42abc FLAGS (\\Seen))",
            "* 2 FETCH (UID abc42 FLAGS (\\Seen))",
            "* 2 FETCH (UID 042 FLAGS (\\Seen))",
            "* 2 FETCH (UID 0 FLAGS (\\Seen))",
            "* 2 FETCH (UID 42 UID 43 FLAGS (\\Seen))",
        ] {
            assert_eq!(parse_untagged_event(bad), None, "{bad}");
        }
        // Malformed MODSEQ vouches for no modseq; the exact
        // UID/FLAGS update still applies.
        for bare in [
            "* 2 FETCH (UID 42 FLAGS (\\Seen) MODSEQ (0))",
            "* 2 FETCH (UID 42 FLAGS (\\Seen) MODSEQ (07))",
            "* 2 FETCH (UID 42 FLAGS (\\Seen) MODSEQ 7)",
        ] {
            match parse_untagged_event(bare) {
                Some(MailboxEvent::FlagsChanged { uid, modseq, .. }) => {
                    assert_eq!(uid, Some(42), "{bare}");
                    assert_eq!(modseq, None, "{bare}");
                }
                other => panic!("expected FlagsChanged for {bare}, got {other:?}"),
            }
        }
        match parse_untagged_event("* 2 FETCH (UID 42 FLAGS (\\Seen) MODSEQ (7))") {
            Some(MailboxEvent::FlagsChanged {
                uid, modseq, flags, ..
            }) => {
                assert_eq!(uid, Some(42));
                assert_eq!(modseq, Some(7));
                assert!(flags.read);
            }
            other => panic!("expected FlagsChanged, got {other:?}"),
        }
        // NBSP is not an IMAP flag separator.
        assert!(!parse_imap_flags("\\Seen\u{a0}\\Flagged").read);
    }

    #[test]
    fn chief0025_uid_set_exact_and_max() {
        assert_eq!(parse_uid_set("0"), Vec::<u64>::new());
        assert_eq!(parse_uid_set("01"), Vec::<u64>::new());
        assert_eq!(parse_uid_set("+1"), Vec::<u64>::new());
        assert_eq!(parse_uid_set(" 1"), Vec::<u64>::new());
        assert_eq!(parse_uid_set("1, 2"), vec![1]);
        assert_eq!(parse_uid_set("0:2"), Vec::<u64>::new());
        assert_eq!(
            parse_uid_set("18446744073709551615:18446744073709551615"),
            vec![u64::MAX]
        );
        assert_eq!(parse_uid_set("41:43,45"), vec![41, 42, 43, 45]);
        assert!(parse_uid_set("1:999999999").len() <= 100_000);
    }

    #[test]
    fn chief0025_response_codes_exact() {
        // Lookalike code names, zero/oversized nz-numbers, extra
        // fields and a missing closing bracket vouch for nothing.
        for bad in [
            "tag OK [APPENDUIDX 10 42] done",
            "tag OK [APPENDUID 0 42] done",
            "tag OK [APPENDUID 10 0] done",
            "tag OK [APPENDUID 10 42 43] done",
            "tag OK [APPENDUID 10 42 done",
            "tag OK [APPENDUID 4294967296 42] done",
        ] {
            assert_eq!(parse_appenduid(bad), AppendResult::default(), "{bad}");
        }
        assert_eq!(
            parse_appenduid("tag OK [APPENDUID 10 42] done"),
            AppendResult {
                uid_validity: Some(10),
                uid: Some(42)
            }
        );
        for bad in [
            "tag OK [COPYUIDX 10 1 2] done",
            "tag OK [COPYUID 0 1 2] done",
            "tag OK [COPYUID 10 1 2 3] done",
            "tag OK [COPYUID 10 1 2 done",
        ] {
            assert_eq!(parse_copyuid(bad), MoveResult::default(), "{bad}");
        }
        assert_eq!(
            parse_copyuid("tag OK [COPYUID 10 1 2] done").dest_uids,
            vec![2]
        );
        // Bracket numbers need a real key boundary and an exact
        // value terminator; a later stray number is not the value.
        assert_eq!(
            bracket_number("* OK [UIDVALIDITYX 10] x", "UIDVALIDITY"),
            None
        );
        assert_eq!(
            bracket_number("* OK [UIDVALIDITY abc 10] x", "UIDVALIDITY"),
            None
        );
        assert_eq!(
            bracket_number("* OK [UIDVALIDITY 10abc] x", "UIDVALIDITY"),
            None
        );
        assert_eq!(
            bracket_number("* OK [UIDVALIDITY 0] x", "UIDVALIDITY"),
            None
        );
        assert_eq!(
            bracket_number("* OK [UIDVALIDITY 10] x", "UIDVALIDITY"),
            Some(10)
        );
        assert_eq!(
            bracket_number("* 2 FETCH (RFC822.SIZE 0)", "RFC822.SIZE"),
            Some(0)
        );
    }

    #[test]
    fn chief0025_enhanced_code_exact() {
        assert_eq!(parse_enhanced_code(250, "+2.0.0 queued"), None);
        assert_eq!(parse_enhanced_code(250, "02.0.0 queued"), None);
        assert_eq!(parse_enhanced_code(250, "2.00.0 queued"), None);
        assert_eq!(parse_enhanced_code(250, "2.0.0\u{a0}queued"), None);
        assert_eq!(
            parse_enhanced_code(250, "2.0.0 queued").as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            parse_enhanced_code(550, "5.7.26").as_deref(),
            Some("5.7.26")
        );
    }
}
