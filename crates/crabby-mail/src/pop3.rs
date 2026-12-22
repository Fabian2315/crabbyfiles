//! POP3 client (RFC 1939) with CAPA (RFC 2449), STLS
//! (RFC 2595), APOP, SASL `AUTH` (RFC 5034: PLAIN,
//! XOAUTH2/OAUTHBEARER), response codes (RFC 2449
//! `RESP-CODES` / RFC 3206 `AUTH-RESP-CODE`), and a
//! UIDL-based download executor.
//!
//! Before this module Crabby had no POP3 client at all:
//! autodiscovery recorded POP3 servers only to name them
//! unsupported. POP3-only mailboxes (many ISP/corporate
//! hosts, and the "download and keep a local archive"
//! workflow POP3 exists for) were unreachable however
//! correct the credentials were.
//!
//! Safety rules, matching the IMAP/SMTP clients:
//! - Credentials never cross a plaintext connection. Every
//!   authentication entry point refuses unless the
//!   transport is encrypted (implicit TLS or after STLS);
//!   APOP is no exception (the mailbox contents that follow
//!   are just as private as the password).
//! - Server text that reaches an error is secret-scrubbed
//!   and length-capped; a hostile server echoing the
//!   password back in `-ERR` cannot leak it into the UI.
//! - Replies are strictly parsed and bounded: status lines,
//!   CAPA/LIST/UIDL listings, message line length and total
//!   message size all have caps. A reply that desynchronises
//!   the session (oversized message past the drain cap,
//!   malformed multiline terminator) poisons the client
//!   instead of letting later commands read stale bytes.
//! - Deletions are only marked with `DELE` and commit on a
//!   successful `QUIT` (RFC 1939 UPDATE state); dropping
//!   the client without `quit()` deletes nothing, and
//!   [`Pop3Client::pending_deletes`] says what is marked.
//! - The download executor dedupes on UIDL and refuses to
//!   run without it: without stable unique-ids a
//!   "download new mail" pass cannot tell new from seen,
//!   and guessing would either re-download the whole
//!   mailbox every cycle or, with delete-after-download,
//!   lose mail. A message is recorded as seen only after
//!   its bytes arrived complete; `DELE` is issued only
//!   after a successful download and only when the caller
//!   explicitly opted in (leave-on-server is the default).
//!
//! Honest limits: this is the protocol + sync-executor
//! layer over any [`Transport`] (mock-tested offline).
//! The POP3/SMTP account kind, setup GUI wiring, and
//! seen-uidl persistence live in `crate::wiring` / the
//! store; real-server proof is still owed (see
//! `GAPS.md`).

use std::collections::{BTreeSet, HashSet};
use std::io::{self, Read, Write};

use crate::protocol::{
    connect_transport, scrub, AuthCredential, MailError, MailResult, RealTransport, Secret,
    Transport,
};
use crate::sasl::{hex, md5, oauthbearer_initial_response, plain_initial_response};
use crate::{base64_encode, ServerConfig, TlsMode};

/// Cap on one status/CAPA/LIST/UIDL line. RFC 1939 bounds
/// command lines at 255 octets; replies in the wild carry
/// longer banners, so this is generous but finite.
pub const MAX_POP3_LINE: usize = 8 * 1024;
/// Cap on one line inside a `RETR`/`TOP` multiline body.
/// Real messages occasionally carry very long base64 or
/// minified-HTML lines; 4 MiB is far past legitimate use.
pub const MAX_POP3_MESSAGE_LINE: usize = 4 * 1024 * 1024;
/// Default cap on one downloaded message.
pub const MAX_POP3_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
/// When a message exceeds the caller's cap the client
/// drains to the multiline terminator so the session stays
/// usable, but only this far; past it the session is
/// poisoned rather than drained forever.
const MAX_POP3_DRAIN_BYTES: usize = 256 * 1024 * 1024;
/// Cap on entries in one LIST/UIDL/CAPA listing.
pub const MAX_POP3_LISTING: usize = 1_000_000;

/// Session state (RFC 1939 section 3). `Update` is entered
/// by a successful `QUIT` from `Transaction` (deletions
/// commit there); `Closed` is terminal (quit from
/// `Authorization`, or a poisoned/desynchronised session).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pop3State {
    Authorization,
    Transaction,
    Update,
    Closed,
}

/// Capabilities from a `CAPA` reply (RFC 2449). `known` is
/// false when the server refused `CAPA` (pre-RFC-2449
/// server): absence of a capability then means "unknown",
/// not "unsupported", and callers must not refuse features
/// (UIDL/TOP) on that basis alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pop3Capabilities {
    pub known: bool,
    pub top: bool,
    pub uidl: bool,
    pub user: bool,
    pub apop: bool,
    pub stls: bool,
    pub pipelining: bool,
    pub resp_codes: bool,
    pub auth_resp_code: bool,
    /// SASL mechanisms from the `SASL` capability line.
    pub sasl_mechanisms: Vec<String>,
    /// `EXPIRE` value as written (`NEVER`, days, or
    /// `USER` forms); informational only.
    pub expire: Option<String>,
    /// `LOGIN-DELAY` seconds, when advertised.
    pub login_delay_secs: Option<u64>,
    /// `IMPLEMENTATION` string, capped.
    pub implementation: Option<String>,
    /// Every capability name seen, upper-cased, for
    /// diagnostics (including ones not modelled above).
    pub names: Vec<String>,
}

impl Pop3Capabilities {
    fn parse(lines: &[String]) -> Pop3Capabilities {
        let mut caps = Pop3Capabilities {
            known: true,
            ..Default::default()
        };
        for line in lines {
            let mut parts = line.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or("").to_ascii_uppercase();
            let rest = parts.next().unwrap_or("").trim();
            if name.is_empty() {
                continue;
            }
            match name.as_str() {
                "TOP" => caps.top = true,
                "UIDL" => caps.uidl = true,
                "USER" => caps.user = true,
                "APOP" => caps.apop = true,
                "STLS" => caps.stls = true,
                "PIPELINING" => caps.pipelining = true,
                "RESP-CODES" => caps.resp_codes = true,
                "AUTH-RESP-CODE" => caps.auth_resp_code = true,
                "SASL" => {
                    caps.sasl_mechanisms = rest
                        .split_whitespace()
                        .map(|m| m.to_ascii_uppercase())
                        .take(32)
                        .collect();
                }
                "EXPIRE" => caps.expire = Some(rest.chars().take(64).collect()),
                "LOGIN-DELAY" => caps.login_delay_secs = rest.parse().ok(),
                "IMPLEMENTATION" => caps.implementation = Some(rest.chars().take(128).collect()),
                _ => {}
            }
            if caps.names.len() < 128 {
                caps.names.push(name);
            }
        }
        caps
    }

    pub fn supports_sasl(&self, mechanism: &str) -> bool {
        self.sasl_mechanisms
            .iter()
            .any(|m| m.eq_ignore_ascii_case(mechanism))
    }
}

/// One `LIST` entry: message number and size in octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pop3Listing {
    pub number: u32,
    pub octets: u64,
}

/// One `UIDL` entry: message number and its stable
/// unique-id (1-70 printable octets, no spaces).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pop3Uid {
    pub number: u32,
    pub uidl: String,
}

/// How a session authenticated, for status reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pop3AuthMethod {
    UserPass,
    Apop,
    SaslPlain,
    SaslXOAuth2,
    SaslOAuthBearer,
}

impl Pop3AuthMethod {
    pub fn label(self) -> &'static str {
        match self {
            Pop3AuthMethod::UserPass => "USER/PASS",
            Pop3AuthMethod::Apop => "APOP",
            Pop3AuthMethod::SaslPlain => "SASL PLAIN",
            Pop3AuthMethod::SaslXOAuth2 => "SASL XOAUTH2",
            Pop3AuthMethod::SaslOAuthBearer => "SASL OAUTHBEARER",
        }
    }
}

/// Options for [`Pop3Client::fetch_new`].
#[derive(Clone, Debug)]
pub struct Pop3FetchOptions {
    /// Delete each message on the server after it has been
    /// downloaded complete (commits on `quit()`). Default
    /// false: leave on server.
    pub delete_after_download: bool,
    /// Stop after this many new messages (0 = no limit).
    pub max_messages: usize,
    /// Refuse (and do not mark seen) messages larger than
    /// this; the session stays usable via draining.
    pub max_message_bytes: usize,
}

impl Default for Pop3FetchOptions {
    fn default() -> Self {
        Pop3FetchOptions {
            delete_after_download: false,
            max_messages: 0,
            max_message_bytes: MAX_POP3_MESSAGE_BYTES,
        }
    }
}

/// One message downloaded by [`Pop3Client::fetch_new`]:
/// raw RFC 5322 bytes exactly as the server sent them
/// (dot-unstuffed, CRLF line endings preserved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pop3Downloaded {
    pub number: u32,
    pub uidl: String,
    pub raw: Vec<u8>,
}

/// Outcome of one [`Pop3Client::fetch_new`] pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pop3FetchReport {
    pub downloaded: Vec<Pop3Downloaded>,
    /// Messages already in the seen set, skipped.
    pub skipped_seen: usize,
    /// New messages left for a later pass because
    /// `max_messages` was reached.
    pub deferred: usize,
    /// Per-message failures (uidl, reason): the message was
    /// not marked seen and will be retried next pass.
    pub failures: Vec<(String, String)>,
    /// Uidls whose post-download `DELE` was refused. The
    /// message is downloaded and seen; it simply remains on
    /// the server.
    pub delete_failures: Vec<String>,
    /// Messages marked for deletion this pass (commit on
    /// `quit()`).
    pub marked_deleted: usize,
}

/// Pure download plan: which `(number, uidl)` pairs are new
/// given the seen set, in message-number order, capped at
/// `max_messages` (0 = no cap). Returns the plan and how
/// many new messages were deferred by the cap.
pub fn plan_pop3_download(
    uids: &[Pop3Uid],
    seen: &HashSet<String>,
    max_messages: usize,
) -> (Vec<Pop3Uid>, usize) {
    let mut sorted: Vec<Pop3Uid> = uids
        .iter()
        .filter(|u| !seen.contains(&u.uidl))
        .cloned()
        .collect();
    sorted.sort_by_key(|u| u.number);
    if max_messages > 0 && sorted.len() > max_messages {
        let deferred = sorted.len() - max_messages;
        sorted.truncate(max_messages);
        (sorted, deferred)
    } else {
        (sorted, 0)
    }
}

fn proto<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::Protocol(msg.into()))
}
fn invalid<T>(msg: impl Into<String>) -> MailResult<T> {
    Err(MailError::InvalidInput(msg.into()))
}

/// A POP3 session over any transport.
pub struct Pop3Client<T: Transport> {
    t: T,
    buf: Vec<u8>,
    pos: usize,
    state: Pop3State,
    caps: Pop3Capabilities,
    /// APOP timestamp from the greeting (`<...>`), if any.
    /// Invalidated by STLS (RFC 2595: pre-TLS greeting
    /// state must be discarded).
    apop_timestamp: Option<String>,
    greeting: String,
    pending_deletes: BTreeSet<u32>,
    /// Last `[RESP-CODE]` seen on a `-ERR` reply.
    last_resp_code: Option<String>,
    auth_method: Option<Pop3AuthMethod>,
}

impl Pop3Client<RealTransport> {
    /// Connect with the production transport, honouring the
    /// config's TLS mode: implicit TLS handshakes at once;
    /// `StartTls` upgrades via STLS before returning (and
    /// refuses if the server does not offer it); `None`
    /// returns a plaintext session that will refuse every
    /// authentication attempt.
    pub fn connect(config: &ServerConfig) -> MailResult<Self> {
        let transport = connect_transport(config)?;
        let mut client = Pop3Client::new(transport)?;
        if config.tls == TlsMode::StartTls {
            client.start_tls(&config.host)?;
        }
        Ok(client)
    }
}

impl<T: Transport> Pop3Client<T> {
    /// Wrap a transport and read the greeting. A `-ERR`
    /// greeting (mailbox locked, `[IN-USE]`, ...) is an
    /// error carrying the scrubbed server text.
    pub fn new(transport: T) -> MailResult<Self> {
        let mut client = Pop3Client {
            t: transport,
            buf: Vec::new(),
            pos: 0,
            state: Pop3State::Authorization,
            caps: Pop3Capabilities::default(),
            apop_timestamp: None,
            greeting: String::new(),
            pending_deletes: BTreeSet::new(),
            last_resp_code: None,
            auth_method: None,
        };
        let line = client.read_line(MAX_POP3_LINE)?;
        let text = match parse_status(&line) {
            Some((true, text)) => text.to_string(),
            Some((false, text)) => {
                client.last_resp_code = extract_resp_code(text);
                return Err(MailError::Server(format!(
                    "POP3 greeting refused: {}",
                    scrub(text, None)
                )));
            }
            None => return proto("POP3 greeting is not +OK/-ERR"),
        };
        client.apop_timestamp = extract_apop_timestamp(&text);
        client.greeting = scrub(&text, None);
        // Best-effort CAPA: a refusal just means unknown
        // capabilities (pre-RFC-2449 server), not an error.
        let _ = client.refresh_capabilities();
        Ok(client)
    }

    pub fn state(&self) -> Pop3State {
        self.state
    }
    pub fn capabilities(&self) -> &Pop3Capabilities {
        &self.caps
    }
    pub fn greeting(&self) -> &str {
        &self.greeting
    }
    pub fn is_encrypted(&self) -> bool {
        self.t.is_encrypted()
    }
    pub fn auth_method(&self) -> Option<Pop3AuthMethod> {
        self.auth_method
    }
    pub fn last_resp_code(&self) -> Option<&str> {
        self.last_resp_code.as_deref()
    }
    /// Message numbers marked with `DELE` but not yet
    /// committed by `quit()`.
    pub fn pending_deletes(&self) -> Vec<u32> {
        self.pending_deletes.iter().copied().collect()
    }

    // ------------------------------------------------------------ IO

    fn fill(&mut self) -> MailResult<bool> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 8192];
        loop {
            match self.t.read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(MailError::Io(e)),
            }
        }
    }

    /// Read one CRLF (or bare LF) terminated line without
    /// the terminator. Lines past `cap` poison the session:
    /// there is no safe resync point inside a line.
    fn read_line(&mut self, cap: usize) -> MailResult<Vec<u8>> {
        loop {
            if let Some(idx) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + idx;
                let mut line = self.buf[self.pos..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.pos = end + 1;
                if line.len() > cap {
                    self.state = Pop3State::Closed;
                    return proto("POP3 reply line exceeds size cap; session closed");
                }
                return Ok(line);
            }
            if self.buf.len() - self.pos > cap {
                self.state = Pop3State::Closed;
                return proto("POP3 reply line exceeds size cap; session closed");
            }
            if !self.fill()? {
                self.state = Pop3State::Closed;
                return proto("POP3 server closed the connection mid-reply");
            }
        }
    }

    fn send_line(&mut self, line: &str) -> MailResult<()> {
        if self.state == Pop3State::Closed || self.state == Pop3State::Update {
            return proto("POP3 session is closed");
        }
        self.t.write_all(line.as_bytes())?;
        self.t.write_all(b"\r\n")?;
        self.t.flush()?;
        Ok(())
    }

    /// Read a status line; `Ok(text)` on `+OK`, a scrubbed
    /// error on `-ERR` (with the response code recorded).
    fn expect_ok(&mut self, secret: Option<&Secret>) -> MailResult<String> {
        let line = self.read_line(MAX_POP3_LINE)?;
        match parse_status(&line) {
            Some((true, text)) => Ok(text.to_string()),
            Some((false, text)) => {
                self.last_resp_code = extract_resp_code(text);
                Err(MailError::Server(scrub(text, secret)))
            }
            None => {
                self.state = Pop3State::Closed;
                proto("POP3 reply is not +OK/-ERR; session closed")
            }
        }
    }

    /// Read a multiline body up to the lone `.` terminator,
    /// dot-unstuffing each line and re-joining with CRLF
    /// (plus a trailing CRLF, as sent). Past `cap` bytes
    /// the body is drained (bounded) and an error returned
    /// with the session still usable; past the drain cap
    /// the session is poisoned.
    fn read_multiline(&mut self, cap: usize) -> MailResult<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut total: usize = 0;
        let mut over_cap = false;
        loop {
            let line = self.read_line(MAX_POP3_MESSAGE_LINE)?;
            if line == b"." {
                break;
            }
            let body: &[u8] = if line.first() == Some(&b'.') {
                &line[1..]
            } else {
                &line[..]
            };
            total = total.saturating_add(body.len() + 2);
            if total > MAX_POP3_DRAIN_BYTES {
                self.state = Pop3State::Closed;
                return proto("POP3 multiline reply exceeds drain cap; session closed");
            }
            if total > cap {
                over_cap = true;
            }
            if !over_cap {
                out.extend_from_slice(body);
                out.extend_from_slice(b"\r\n");
            }
        }
        if over_cap {
            return Err(MailError::Protocol(format!(
                "POP3 message exceeds {cap}-byte cap (drained {total} bytes)"
            )));
        }
        Ok(out)
    }

    /// Read a multiline listing (CAPA/LIST/UIDL) as text
    /// lines. Non-UTF8 or over-long listings are protocol
    /// errors; the session is poisoned because the
    /// terminator position can no longer be trusted... in
    /// fact the terminator was consumed, so only the
    /// listing content is refused and the session stays
    /// usable. (The drain in `read_multiline` already
    /// bounded the bytes.)
    fn read_listing(&mut self) -> MailResult<Vec<String>> {
        let raw = self.read_multiline(MAX_POP3_LISTING * 128)?;
        let text = String::from_utf8(raw)
            .map_err(|_| MailError::Protocol("POP3 listing is not UTF-8".into()))?;
        let lines: Vec<String> = text
            .split("\r\n")
            .filter(|l| !l.is_empty())
            .map(|l| l.to_string())
            .collect();
        if lines.len() > MAX_POP3_LISTING {
            return proto("POP3 listing exceeds entry cap");
        }
        Ok(lines)
    }

    // ------------------------------------------------------------ session

    /// Re-read `CAPA`. A `-ERR` reply leaves capabilities
    /// unknown (`known == false`) and is not an error.
    pub fn refresh_capabilities(&mut self) -> MailResult<&Pop3Capabilities> {
        if self.state != Pop3State::Authorization && self.state != Pop3State::Transaction {
            return proto("POP3 CAPA outside an open session");
        }
        self.send_line("CAPA")?;
        let line = self.read_line(MAX_POP3_LINE)?;
        match parse_status(&line) {
            Some((true, _)) => {
                let lines = self.read_listing()?;
                self.caps = Pop3Capabilities::parse(&lines);
            }
            Some((false, text)) => {
                self.last_resp_code = extract_resp_code(text);
                self.caps = Pop3Capabilities::default();
            }
            None => {
                self.state = Pop3State::Closed;
                return proto("POP3 CAPA reply is not +OK/-ERR; session closed");
            }
        }
        Ok(&self.caps)
    }

    /// Upgrade a plaintext session with STLS (RFC 2595).
    /// Refused when already encrypted, when CAPA is known
    /// and does not offer STLS, or after authentication.
    /// Pre-TLS state (capabilities, APOP timestamp) is
    /// discarded and CAPA re-read, per RFC 2595 section 4.
    pub fn start_tls(&mut self, host: &str) -> MailResult<()> {
        if self.state != Pop3State::Authorization {
            return proto("POP3 STLS only before authentication");
        }
        if self.t.is_encrypted() {
            return proto("POP3 STLS on an already-encrypted connection");
        }
        if self.caps.known && !self.caps.stls {
            return Err(MailError::Unsupported(
                "POP3 server does not offer STLS".into(),
            ));
        }
        if !self.buf[self.pos..].is_empty() {
            // Bytes already read past the greeting/CAPA reply
            // would be plaintext injected into the TLS stream.
            self.state = Pop3State::Closed;
            return proto("POP3 server sent unexpected plaintext before STLS; session closed");
        }
        self.send_line("STLS")?;
        self.expect_ok(None)?;
        self.t.start_tls(host)?;
        self.apop_timestamp = None;
        self.caps = Pop3Capabilities::default();
        let _ = self.refresh_capabilities();
        Ok(())
    }

    fn require_encrypted(&self, what: &str) -> MailResult<()> {
        if self.t.is_encrypted() {
            Ok(())
        } else {
            Err(MailError::InsecureTransport(match what {
                "apop" => "POP3 APOP requires TLS",
                "sasl" => "POP3 SASL AUTH requires TLS",
                _ => "POP3 USER/PASS requires TLS",
            }))
        }
    }

    fn require_authorization(&self) -> MailResult<()> {
        if self.state == Pop3State::Authorization {
            Ok(())
        } else {
            proto("POP3 authentication outside the authorization state")
        }
    }

    fn require_transaction(&self) -> MailResult<()> {
        if self.state == Pop3State::Transaction {
            Ok(())
        } else {
            proto("POP3 command requires an authenticated session")
        }
    }

    /// Authenticate with whatever credential the account
    /// holds: OAuth tokens go through SASL XOAUTH2 /
    /// OAUTHBEARER (never USER/PASS, which would put a
    /// bearer token in a password field); passwords use
    /// SASL PLAIN when advertised, else USER/PASS. APOP is
    /// available explicitly via [`Self::authenticate_apop`]
    /// but never chosen implicitly (several large providers
    /// print a greeting timestamp yet refuse APOP).
    pub fn authenticate(
        &mut self,
        username: &str,
        credential: &AuthCredential,
        host: &str,
        port: u16,
    ) -> MailResult<Pop3AuthMethod> {
        match credential {
            AuthCredential::Password(secret) => {
                if self.caps.supports_sasl("PLAIN") {
                    self.authenticate_sasl_plain(username, secret)
                } else {
                    self.authenticate_password(username, secret)
                }
            }
            AuthCredential::XOAuth2(token) => self.authenticate_token(username, token, host, port),
        }
    }

    /// `USER`/`PASS`. Both are refused on plaintext, and
    /// CR/LF/control injection in either is refused before
    /// anything is sent.
    pub fn authenticate_password(
        &mut self,
        username: &str,
        secret: &Secret,
    ) -> MailResult<Pop3AuthMethod> {
        self.require_authorization()?;
        self.require_encrypted("userpass")?;
        validate_username(username)?;
        validate_password(secret.expose())?;
        if self.caps.known && !self.caps.user && !self.caps.sasl_mechanisms.is_empty() {
            return Err(MailError::Unsupported(
                "POP3 server offers SASL only, not USER/PASS".into(),
            ));
        }
        self.send_line(&format!("USER {username}"))?;
        self.expect_ok(Some(secret)).map_err(auth_error)?;
        self.send_line(&format!("PASS {}", secret.expose()))?;
        self.expect_ok(Some(secret)).map_err(auth_error)?;
        self.state = Pop3State::Transaction;
        self.auth_method = Some(Pop3AuthMethod::UserPass);
        Ok(Pop3AuthMethod::UserPass)
    }

    /// `APOP name digest` (RFC 1939 section 7): MD5 of the
    /// greeting timestamp concatenated with the password.
    /// Requires a timestamp in the greeting; still requires
    /// TLS (see module docs).
    pub fn authenticate_apop(
        &mut self,
        username: &str,
        secret: &Secret,
    ) -> MailResult<Pop3AuthMethod> {
        self.require_authorization()?;
        self.require_encrypted("apop")?;
        validate_username(username)?;
        validate_password(secret.expose())?;
        let timestamp = self.apop_timestamp.clone().ok_or_else(|| {
            MailError::Unsupported("POP3 greeting carries no APOP timestamp".into())
        })?;
        let mut material = timestamp.into_bytes();
        material.extend_from_slice(secret.expose().as_bytes());
        let digest = hex(&md5(&material));
        self.send_line(&format!("APOP {username} {digest}"))?;
        self.expect_ok(Some(secret)).map_err(auth_error)?;
        self.state = Pop3State::Transaction;
        self.auth_method = Some(Pop3AuthMethod::Apop);
        Ok(Pop3AuthMethod::Apop)
    }

    /// SASL PLAIN via `AUTH PLAIN <initial-response>`
    /// (RFC 5034). Servers that reject the initial response
    /// form with a bare `+` continuation get it resent as
    /// the response line.
    pub fn authenticate_sasl_plain(
        &mut self,
        username: &str,
        secret: &Secret,
    ) -> MailResult<Pop3AuthMethod> {
        self.require_authorization()?;
        self.require_encrypted("sasl")?;
        validate_username(username)?;
        validate_password(secret.expose())?;
        let initial = plain_initial_response(username, secret.expose());
        self.send_line(&format!("AUTH PLAIN {initial}"))?;
        let line = self.read_line(MAX_POP3_LINE)?;
        if line == b"+" || line.starts_with(b"+ ") {
            self.send_line(&initial)?;
            self.expect_ok(Some(secret)).map_err(auth_error)?;
        } else {
            match parse_status(&line) {
                Some((true, _)) => {}
                Some((false, text)) => {
                    self.last_resp_code = extract_resp_code(text);
                    return Err(auth_error(MailError::Server(scrub(text, Some(secret)))));
                }
                None => {
                    self.state = Pop3State::Closed;
                    return proto("POP3 AUTH reply is not +OK/-ERR/+; session closed");
                }
            }
        }
        self.state = Pop3State::Transaction;
        self.auth_method = Some(Pop3AuthMethod::SaslPlain);
        Ok(Pop3AuthMethod::SaslPlain)
    }

    /// SASL XOAUTH2 / OAUTHBEARER with an OAuth2 access
    /// token. OAUTHBEARER (the standard) wins when both are
    /// advertised; with unknown capabilities XOAUTH2 is
    /// tried (the dialect POP3 providers actually speak).
    /// A JSON error challenge is answered with the empty
    /// response RFC 7628 requires, and only its `status`
    /// field is surfaced.
    pub fn authenticate_token(
        &mut self,
        username: &str,
        token: &Secret,
        host: &str,
        port: u16,
    ) -> MailResult<Pop3AuthMethod> {
        self.require_authorization()?;
        self.require_encrypted("sasl")?;
        validate_username(username)?;
        validate_password(token.expose())?;
        let (mechanism, method) = if self.caps.supports_sasl("OAUTHBEARER") {
            ("OAUTHBEARER", Pop3AuthMethod::SaslOAuthBearer)
        } else if self.caps.known
            && !self.caps.sasl_mechanisms.is_empty()
            && !self.caps.supports_sasl("XOAUTH2")
        {
            return Err(MailError::Unsupported(format!(
                "POP3 server SASL mechanisms {:?} include neither XOAUTH2 nor OAUTHBEARER",
                self.caps.sasl_mechanisms
            )));
        } else {
            ("XOAUTH2", Pop3AuthMethod::SaslXOAuth2)
        };
        let initial = if mechanism == "OAUTHBEARER" {
            oauthbearer_initial_response(username, token.expose(), Some(host), Some(port))
        } else {
            base64_encode(
                format!("user={username}\x01auth=Bearer {}\x01\x01", token.expose()).as_bytes(),
            )
        };
        self.send_line(&format!("AUTH {mechanism} {initial}"))?;
        let line = self.read_line(MAX_POP3_LINE)?;
        if line == b"+" || line.starts_with(b"+ ") {
            // Error challenge (base64 JSON) or empty
            // continuation: answer with an empty line, then
            // read the verdict.
            let challenge = String::from_utf8_lossy(&line[1..]).trim().to_string();
            self.send_line("")?;
            match self.expect_ok(Some(token)) {
                Ok(_) => {}
                Err(e) => {
                    let status = crate::sasl::oauth_error_status(&challenge);
                    return Err(MailError::AuthFailed(match status {
                        Some(s) => format!("{mechanism} refused: {s}"),
                        None => scrub(&e.to_string(), Some(token)),
                    }));
                }
            }
        } else {
            match parse_status(&line) {
                Some((true, _)) => {}
                Some((false, text)) => {
                    self.last_resp_code = extract_resp_code(text);
                    return Err(auth_error(MailError::Server(scrub(text, Some(token)))));
                }
                None => {
                    self.state = Pop3State::Closed;
                    return proto("POP3 AUTH reply is not +OK/-ERR/+; session closed");
                }
            }
        }
        self.state = Pop3State::Transaction;
        self.auth_method = Some(method);
        Ok(method)
    }

    // ------------------------------------------------------------ transaction

    /// `STAT`: (message count, total octets).
    pub fn stat(&mut self) -> MailResult<(u32, u64)> {
        self.require_transaction()?;
        self.send_line("STAT")?;
        let text = self.expect_ok(None)?;
        parse_two_numbers(&text)
            .ok_or_else(|| MailError::Protocol(format!("malformed POP3 STAT reply {text:?}")))
    }

    /// `LIST`: every message's number and size. Duplicate
    /// message numbers are a protocol error (the listing
    /// cannot be trusted for download/delete decisions).
    pub fn list(&mut self) -> MailResult<Vec<Pop3Listing>> {
        self.require_transaction()?;
        self.send_line("LIST")?;
        self.expect_ok(None)?;
        let lines = self.read_listing()?;
        let mut out = Vec::with_capacity(lines.len());
        let mut seen = HashSet::new();
        for line in &lines {
            let (number, octets) = parse_two_numbers(line)
                .ok_or_else(|| MailError::Protocol(format!("malformed POP3 LIST line {line:?}")))?;
            if number == 0 || !seen.insert(number) {
                return proto(format!(
                    "POP3 LIST repeats or zeroes message number {number}"
                ));
            }
            out.push(Pop3Listing { number, octets });
        }
        out.sort_by_key(|l| l.number);
        Ok(out)
    }

    /// `LIST n`: one message's size.
    pub fn list_one(&mut self, number: u32) -> MailResult<Pop3Listing> {
        self.require_transaction()?;
        validate_number(number)?;
        self.send_line(&format!("LIST {number}"))?;
        let text = self.expect_ok(None)?;
        let (n, octets) = parse_two_numbers(&text)
            .ok_or_else(|| MailError::Protocol(format!("malformed POP3 LIST reply {text:?}")))?;
        if n != number {
            return proto(format!(
                "POP3 LIST reply names message {n}, asked for {number}"
            ));
        }
        Ok(Pop3Listing { number, octets })
    }

    /// `UIDL`: every message's stable unique-id. Duplicate
    /// numbers or duplicate uidls are protocol errors:
    /// dedupe/delete decisions rest on this listing.
    pub fn uidl(&mut self) -> MailResult<Vec<Pop3Uid>> {
        self.require_transaction()?;
        self.send_line("UIDL")?;
        self.expect_ok(None)?;
        let lines = self.read_listing()?;
        let mut out = Vec::with_capacity(lines.len());
        let mut numbers = HashSet::new();
        let mut uidls = HashSet::new();
        for line in &lines {
            let entry = parse_uidl_line(line)?;
            if !numbers.insert(entry.number) {
                return proto(format!("POP3 UIDL repeats message number {}", entry.number));
            }
            if !uidls.insert(entry.uidl.clone()) {
                return proto(format!("POP3 UIDL repeats unique-id {:?}", entry.uidl));
            }
            out.push(entry);
        }
        out.sort_by_key(|u| u.number);
        Ok(out)
    }

    /// `UIDL n`: one message's unique-id.
    pub fn uidl_one(&mut self, number: u32) -> MailResult<Pop3Uid> {
        self.require_transaction()?;
        validate_number(number)?;
        self.send_line(&format!("UIDL {number}"))?;
        let text = self.expect_ok(None)?;
        let entry = parse_uidl_line(&text)?;
        if entry.number != number {
            return proto(format!(
                "POP3 UIDL reply names message {}, asked for {number}",
                entry.number
            ));
        }
        Ok(entry)
    }

    /// `RETR n`: the whole message, dot-unstuffed, CRLF
    /// preserved, bounded by `max_bytes`.
    pub fn retrieve(&mut self, number: u32, max_bytes: usize) -> MailResult<Vec<u8>> {
        self.require_transaction()?;
        validate_number(number)?;
        self.send_line(&format!("RETR {number}"))?;
        self.expect_ok(None)?;
        self.read_multiline(max_bytes)
    }

    /// `TOP n lines`: headers plus the first `lines` body
    /// lines (RFC 1939 optional command; a `-ERR` refusal
    /// is surfaced, never silently turned into a RETR).
    pub fn top(&mut self, number: u32, lines: u32) -> MailResult<Vec<u8>> {
        self.require_transaction()?;
        validate_number(number)?;
        if self.caps.known && !self.caps.top {
            return Err(MailError::Unsupported(
                "POP3 server does not offer TOP".into(),
            ));
        }
        self.send_line(&format!("TOP {number} {lines}"))?;
        self.expect_ok(None)?;
        self.read_multiline(MAX_POP3_MESSAGE_BYTES)
    }

    /// `DELE n`: mark for deletion. Commits only on a
    /// successful `quit()`; `reset()` unmarks everything.
    pub fn delete(&mut self, number: u32) -> MailResult<()> {
        self.require_transaction()?;
        validate_number(number)?;
        self.send_line(&format!("DELE {number}"))?;
        self.expect_ok(None)?;
        self.pending_deletes.insert(number);
        Ok(())
    }

    /// `RSET`: unmark all deletions.
    pub fn reset(&mut self) -> MailResult<()> {
        self.require_transaction()?;
        self.send_line("RSET")?;
        self.expect_ok(None)?;
        self.pending_deletes.clear();
        Ok(())
    }

    /// `NOOP`: keepalive / liveness probe.
    pub fn noop(&mut self) -> MailResult<()> {
        self.require_transaction()?;
        self.send_line("NOOP")?;
        self.expect_ok(None)?;
        Ok(())
    }

    /// Download every message whose UIDL is not in `seen`,
    /// recording each uidl in `seen` only after its bytes
    /// arrived complete. See module docs for the dedupe /
    /// delete policy. Per-message `-ERR` refusals are
    /// recorded and the pass continues; transport/protocol
    /// failures abort the pass (already-downloaded messages
    /// stay downloaded and seen).
    pub fn fetch_new(
        &mut self,
        seen: &mut HashSet<String>,
        options: &Pop3FetchOptions,
    ) -> MailResult<Pop3FetchReport> {
        self.require_transaction()?;
        if self.caps.known && !self.caps.uidl {
            return Err(MailError::Unsupported(
                "POP3 server does not offer UIDL; refusing to download without stable unique-ids"
                    .into(),
            ));
        }
        let uids = self.uidl()?;
        let skipped_seen = uids.iter().filter(|u| seen.contains(&u.uidl)).count();
        let (plan, deferred) = plan_pop3_download(&uids, seen, options.max_messages);
        let mut report = Pop3FetchReport {
            skipped_seen,
            deferred,
            ..Default::default()
        };
        for entry in plan {
            match self.retrieve(entry.number, options.max_message_bytes) {
                Ok(raw) => {
                    seen.insert(entry.uidl.clone());
                    let uidl = entry.uidl.clone();
                    report.downloaded.push(Pop3Downloaded {
                        number: entry.number,
                        uidl: entry.uidl,
                        raw,
                    });
                    if options.delete_after_download {
                        match self.delete(entry.number) {
                            Ok(()) => report.marked_deleted += 1,
                            // A server refusal leaves the
                            // message on the server, recorded;
                            // transport/protocol failure aborts
                            // the pass (download stays seen).
                            Err(MailError::Server(_)) => report.delete_failures.push(uidl),
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(MailError::Server(text)) => {
                    report.failures.push((entry.uidl, text));
                }
                Err(MailError::Protocol(text))
                    if text.contains("exceeds") && self.state == Pop3State::Transaction =>
                {
                    // Oversized message, drained; session
                    // usable, message left unseen for a
                    // later pass with a higher cap.
                    report.failures.push((entry.uidl, text));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(report)
    }

    /// `QUIT`: from `Transaction` this enters UPDATE and
    /// commits marked deletions; returns how many were
    /// committed. From `Authorization` it simply closes.
    /// A `-ERR` on QUIT (deletions not committed) is an
    /// error and the marks stay recorded in
    /// `pending_deletes` for the caller to report.
    pub fn quit(&mut self) -> MailResult<usize> {
        match self.state {
            Pop3State::Closed | Pop3State::Update => Ok(0),
            Pop3State::Authorization => {
                self.send_line("QUIT")?;
                let _ = self.expect_ok(None);
                self.state = Pop3State::Closed;
                Ok(0)
            }
            Pop3State::Transaction => {
                self.send_line("QUIT")?;
                self.expect_ok(None)?;
                let committed = self.pending_deletes.len();
                self.pending_deletes.clear();
                self.state = Pop3State::Update;
                Ok(committed)
            }
        }
    }
}

fn auth_error(e: MailError) -> MailError {
    match e {
        MailError::Server(text) => MailError::AuthFailed(text),
        other => other,
    }
}

/// Split a status line into (is_ok, rest). `+OK`/`-ERR`
/// must be followed by end-of-line or whitespace, so a
/// body line like `+OKAY` is never a status.
fn parse_status(line: &[u8]) -> Option<(bool, &str)> {
    let text = std::str::from_utf8(line).ok()?;
    for (prefix, ok) in [("+OK", true), ("-ERR", false)] {
        if text.len() >= prefix.len()
            && text[..prefix.len()].eq_ignore_ascii_case(prefix)
            && (text.len() == prefix.len() || text.as_bytes()[prefix.len()].is_ascii_whitespace())
        {
            return Some((ok, text[prefix.len()..].trim_start()));
        }
    }
    None
}

/// Extract a leading `[RESP-CODE]` (RFC 2449) from `-ERR`
/// text, e.g. `[AUTH]`, `[SYS/TEMP]`, `[LOGIN-DELAY 60]`.
fn extract_resp_code(text: &str) -> Option<String> {
    let rest = text.strip_prefix('[')?;
    let end = rest.find(']')?;
    let code = &rest[..end];
    if code.is_empty()
        || code.len() > 64
        || !code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | ' '))
    {
        return None;
    }
    Some(code.to_string())
}

/// Extract the APOP timestamp: the last `<...>` in the
/// greeting, with no spaces or controls inside.
fn extract_apop_timestamp(greeting: &str) -> Option<String> {
    let start = greeting.rfind('<')?;
    let end = greeting[start..].find('>')? + start;
    let stamp = &greeting[start..=end];
    if stamp.len() < 3
        || stamp.len() > 255
        || stamp.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(stamp.to_string())
}

fn parse_two_numbers(text: &str) -> Option<(u32, u64)> {
    let mut parts = text.split_whitespace();
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u64 = parts.next()?.parse().ok()?;
    Some((a, b))
}

fn parse_uidl_line(line: &str) -> MailResult<Pop3Uid> {
    let mut parts = line.splitn(2, char::is_whitespace);
    let number: u32 = parts
        .next()
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| MailError::Protocol(format!("malformed POP3 UIDL line {line:?}")))?;
    let uidl = parts.next().unwrap_or("").trim();
    if number == 0
        || uidl.is_empty()
        || uidl.len() > 70
        || !uidl.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return proto(format!("malformed POP3 UIDL line {line:?}"));
    }
    Ok(Pop3Uid {
        number,
        uidl: uidl.to_string(),
    })
}

fn validate_number(number: u32) -> MailResult<()> {
    if number == 0 {
        invalid("POP3 message number is 0")
    } else {
        Ok(())
    }
}

fn validate_username(username: &str) -> MailResult<()> {
    if username.is_empty()
        || username.len() > 255
        || username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return invalid("POP3 username is empty or contains whitespace/controls");
    }
    Ok(())
}

fn validate_password(password: &str) -> MailResult<()> {
    if password.len() > 1024 || password.chars().any(|c| c.is_control()) {
        return invalid("POP3 password contains controls or is implausibly long");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Scripted in-memory transport: `incoming` is the
    /// server's byte stream, `sent` records the client's.
    /// `start_tls` flips the encrypted flag, simulating a
    /// completed upgrade (real handshake needs a TLS
    /// fixture; the foundation client is tested elsewhere).
    struct ScriptTransport {
        incoming: Cursor<Vec<u8>>,
        sent: Vec<u8>,
        encrypted: bool,
        /// Deliver the whole script in as few reads as
        /// possible (pipelined/hostile server) instead of
        /// one line per read (normal request/response).
        pipelined: bool,
    }
    impl Read for ScriptTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pipelined {
                return self.incoming.read(buf);
            }
            let pos = self.incoming.position() as usize;
            let data = self.incoming.get_ref();
            if pos >= data.len() {
                return Ok(0);
            }
            let end = data[pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| pos + i + 1)
                .unwrap_or(data.len());
            let n = (end - pos).min(buf.len());
            buf[..n].copy_from_slice(&data[pos..pos + n]);
            self.incoming.set_position((pos + n) as u64);
            Ok(n)
        }
    }
    impl Write for ScriptTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Transport for ScriptTransport {
        fn is_encrypted(&self) -> bool {
            self.encrypted
        }
        fn start_tls(&mut self, _host: &str) -> MailResult<()> {
            self.encrypted = true;
            Ok(())
        }
    }

    fn client(script: &str, encrypted: bool) -> Pop3Client<ScriptTransport> {
        Pop3Client::new(ScriptTransport {
            incoming: Cursor::new(script.as_bytes().to_vec()),
            sent: Vec::new(),
            encrypted,
            pipelined: false,
        })
        .unwrap()
    }

    fn sent(c: &Pop3Client<ScriptTransport>) -> String {
        String::from_utf8_lossy(&c.t.sent).to_string()
    }

    const GREETING: &str = "+OK POP3 ready <1896.697170952@dbc.mtview.ca.us>\r\n";
    const CAPA: &str = "+OK Capability list follows\r\nTOP\r\nUIDL\r\nUSER\r\nAPOP\r\nSTLS\r\nRESP-CODES\r\nAUTH-RESP-CODE\r\nSASL PLAIN XOAUTH2\r\nEXPIRE NEVER\r\nLOGIN-DELAY 60\r\nIMPLEMENTATION CrabbyTest\r\n.\r\n";

    #[test]
    fn greeting_capa_and_user_pass_flow() {
        let script = format!(
            "{GREETING}{CAPA}+OK user accepted\r\n+OK mailbox locked and ready\r\n+OK 2 320\r\n+OK bye\r\n"
        );
        let mut c = client(&script, true);
        assert!(c.capabilities().known);
        assert!(c.capabilities().uidl && c.capabilities().top);
        assert_eq!(c.capabilities().login_delay_secs, Some(60));
        assert_eq!(c.capabilities().expire.as_deref(), Some("NEVER"));
        assert!(c.capabilities().supports_sasl("plain"));
        let method = c
            .authenticate_password("maya@example.com", &Secret::new("hunter2"))
            .unwrap();
        assert_eq!(method, Pop3AuthMethod::UserPass);
        assert_eq!(c.stat().unwrap(), (2, 320));
        assert_eq!(c.quit().unwrap(), 0);
        assert_eq!(c.state(), Pop3State::Update);
        assert_eq!(
            sent(&c),
            "CAPA\r\nUSER maya@example.com\r\nPASS hunter2\r\nSTAT\r\nQUIT\r\n"
        );
    }

    #[test]
    fn plaintext_auth_refused_before_any_credential_sent() {
        let script = format!("{GREETING}{CAPA}");
        let mut c = client(&script, false);
        let err = c
            .authenticate_password("maya", &Secret::new("hunter2"))
            .unwrap_err();
        assert!(matches!(err, MailError::InsecureTransport(_)), "{err}");
        assert_eq!(sent(&c), "CAPA\r\n");
        let err = c
            .authenticate_apop("maya", &Secret::new("hunter2"))
            .unwrap_err();
        assert!(matches!(err, MailError::InsecureTransport(_)), "{err}");
        let err = c
            .authenticate(
                "maya",
                &AuthCredential::xoauth2("token123"),
                "pop.example.com",
                995,
            )
            .unwrap_err();
        assert!(matches!(err, MailError::InsecureTransport(_)), "{err}");
        assert!(!sent(&c).contains("hunter2") && !sent(&c).contains("token123"));
    }

    #[test]
    fn stls_upgrade_discards_pre_tls_state() {
        // Plaintext greeting has an APOP timestamp and STLS;
        // after upgrade CAPA no longer offers APOP/STLS.
        let post_capa = "+OK\r\nTOP\r\nUIDL\r\nUSER\r\n.\r\n";
        let script = format!(
            "{GREETING}{CAPA}+OK Begin TLS negotiation\r\n{post_capa}+OK user\r\n+OK ready\r\n"
        );
        let mut c = client(&script, false);
        c.start_tls("pop.example.com").unwrap();
        assert!(c.is_encrypted());
        assert!(!c.capabilities().apop && !c.capabilities().stls);
        // Pre-TLS APOP timestamp must not be usable now.
        let err = c
            .authenticate_apop("maya", &Secret::new("hunter2"))
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        c.authenticate_password("maya", &Secret::new("hunter2"))
            .unwrap();
        assert!(sent(&c).contains("STLS\r\nCAPA\r\nUSER maya\r\n"));
    }

    #[test]
    fn stls_refused_when_not_offered_or_already_encrypted() {
        let script = "+OK ready\r\n+OK\r\nTOP\r\nUIDL\r\nUSER\r\n.\r\n";
        let mut c = client(script, false);
        let err = c.start_tls("pop.example.com").unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        assert_eq!(sent(&c), "CAPA\r\n");
        let script2 = format!("{GREETING}{CAPA}");
        let mut c2 = client(&script2, true);
        assert!(c2.start_tls("pop.example.com").is_err());
        // Plaintext pipelined past the CAPA reply must not be
        // reinterpreted as post-TLS replies.
        let script3 = format!("{GREETING}{CAPA}+OK injected\r\n");
        let mut c3 = Pop3Client::new(ScriptTransport {
            incoming: Cursor::new(script3.as_bytes().to_vec()),
            sent: Vec::new(),
            encrypted: false,
            pipelined: true,
        })
        .unwrap();
        let err = c3.start_tls("pop.example.com").unwrap_err();
        assert!(err.to_string().contains("unexpected plaintext"), "{err}");
        assert_eq!(c3.state(), Pop3State::Closed);
    }

    #[test]
    fn apop_digest_matches_rfc1939_example() {
        // RFC 1939 section 7 worked example: timestamp
        // <1896.697170952@dbc.mtview.ca.us>, password
        // "tanstaaf", digest c4c9334bac560ecc979e58001b3e22fb.
        let script = format!("{GREETING}{CAPA}+OK maildrop has 1 message\r\n");
        let mut c = client(&script, true);
        let method = c
            .authenticate_apop("mrose", &Secret::new("tanstaaf"))
            .unwrap();
        assert_eq!(method, Pop3AuthMethod::Apop);
        assert!(
            sent(&c).contains("APOP mrose c4c9334bac560ecc979e58001b3e22fb\r\n"),
            "{}",
            sent(&c)
        );
    }

    #[test]
    fn auth_failure_scrubs_echoed_password_and_records_resp_code() {
        let script =
            format!("{GREETING}{CAPA}+OK user\r\n-ERR [AUTH] bad password hunter2 try again\r\n");
        let mut c = client(&script, true);
        let err = c
            .authenticate_password("maya", &Secret::new("hunter2"))
            .unwrap_err();
        assert!(matches!(err, MailError::AuthFailed(_)), "{err}");
        assert!(!err.to_string().contains("hunter2"), "{err}");
        assert_eq!(c.last_resp_code(), Some("AUTH"));
        assert_eq!(c.state(), Pop3State::Authorization);
    }

    #[test]
    fn greeting_refusal_and_garbage_are_errors() {
        let err = Pop3Client::new(ScriptTransport {
            incoming: Cursor::new(b"-ERR [IN-USE] mailbox locked\r\n".to_vec()),
            sent: Vec::new(),
            encrypted: true,
            pipelined: false,
        })
        .err()
        .unwrap();
        assert!(err.to_string().contains("IN-USE"), "{err}");
        let err = Pop3Client::new(ScriptTransport {
            incoming: Cursor::new(b"HELLO THERE\r\n".to_vec()),
            sent: Vec::new(),
            encrypted: true,
            pipelined: false,
        })
        .err()
        .unwrap();
        assert!(matches!(err, MailError::Protocol(_)), "{err}");
        // +OKAY is not +OK.
        let err = Pop3Client::new(ScriptTransport {
            incoming: Cursor::new(b"+OKAY then\r\n".to_vec()),
            sent: Vec::new(),
            encrypted: true,
            pipelined: false,
        })
        .err()
        .unwrap();
        assert!(matches!(err, MailError::Protocol(_)), "{err}");
    }

    #[test]
    fn capa_refusal_means_unknown_not_unsupported() {
        let script = "+OK ready\r\n-ERR unknown command\r\n+OK user\r\n+OK ready\r\n+OK 1 10\r\n1 abc\r\n.\r\n";
        let mut c = client(script, true);
        assert!(!c.capabilities().known);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        // UIDL still attempted despite unknown CAPA.
        let uids = c.uidl().unwrap();
        assert_eq!(uids.len(), 1);
        assert_eq!(uids[0].uidl, "abc");
    }

    #[test]
    fn list_uidl_stat_top_retr_delete_reset_quit() {
        let script = format!(
            "{GREETING}{CAPA}+OK user\r\n+OK ready\r\n\
             +OK 2 messages (320 octets)\r\n1 120\r\n2 200\r\n.\r\n\
             +OK\r\n1 uid-one\r\n2 uid-two\r\n.\r\n\
             +OK 200 octets\r\nSubject: hi\r\n\r\n..dot line\r\nlast\r\n.\r\n\
             +OK\r\nSubject: hi\r\n\r\n.\r\n\
             +OK message 2 deleted\r\n+OK reset\r\n+OK noop\r\n+OK bye\r\n"
        );
        let mut c = client(&script, true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        assert_eq!(
            c.list().unwrap(),
            vec![
                Pop3Listing {
                    number: 1,
                    octets: 120
                },
                Pop3Listing {
                    number: 2,
                    octets: 200
                },
            ]
        );
        assert_eq!(c.uidl().unwrap()[1].uidl, "uid-two");
        let raw = c.retrieve(2, MAX_POP3_MESSAGE_BYTES).unwrap();
        assert_eq!(
            String::from_utf8(raw).unwrap(),
            "Subject: hi\r\n\r\n.dot line\r\nlast\r\n"
        );
        let top = c.top(2, 0).unwrap();
        assert_eq!(String::from_utf8(top).unwrap(), "Subject: hi\r\n\r\n");
        c.delete(2).unwrap();
        assert_eq!(c.pending_deletes(), vec![2]);
        c.reset().unwrap();
        assert!(c.pending_deletes().is_empty());
        c.noop().unwrap();
        assert_eq!(c.quit().unwrap(), 0);
    }

    #[test]
    fn duplicate_or_malformed_listings_refused() {
        let base = format!("{GREETING}{CAPA}+OK user\r\n+OK ready\r\n");
        let mut c = client(&format!("{base}+OK\r\n1 aaa\r\n2 aaa\r\n.\r\n"), true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        assert!(c.uidl().is_err(), "duplicate uidl must refuse");
        let mut c = client(&format!("{base}+OK\r\n1 10\r\n1 20\r\n.\r\n"), true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        assert!(c.list().is_err(), "duplicate number must refuse");
        let mut c = client(&format!("{base}+OK\r\n1 has space\r\n.\r\n"), true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        assert!(c.uidl().is_err(), "uidl with space must refuse");
        let mut c = client(&format!("{base}+OK\r\n0 aaa\r\n.\r\n"), true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        assert!(c.uidl().is_err(), "message 0 must refuse");
    }

    #[test]
    fn oversized_retrieve_drains_and_session_survives() {
        let big = "x".repeat(500);
        let script = format!(
            "{GREETING}{CAPA}+OK user\r\n+OK ready\r\n+OK 510 octets\r\n{big}\r\n.\r\n+OK 1 510\r\n"
        );
        let mut c = client(&script, true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        let err = c.retrieve(1, 100).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        assert_eq!(c.state(), Pop3State::Transaction);
        assert_eq!(c.stat().unwrap(), (1, 510));
    }

    #[test]
    fn fetch_new_dedupes_deletes_only_when_asked_and_records_failures() {
        let script = format!(
            "{GREETING}{CAPA}+OK user\r\n+OK ready\r\n\
             +OK\r\n1 old\r\n2 new-one\r\n3 gone\r\n4 new-two\r\n.\r\n\
             +OK 20 octets\r\nSubject: one\r\n\r\nbody\r\n.\r\n\
             +OK deleted\r\n\
             -ERR no such message\r\n\
             +OK 20 octets\r\nSubject: two\r\n\r\nbody\r\n.\r\n\
             -ERR cannot delete\r\n+OK bye\r\n"
        );
        let mut c = client(&script, true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        let mut seen: HashSet<String> = ["old".to_string()].into_iter().collect();
        let options = Pop3FetchOptions {
            delete_after_download: true,
            ..Default::default()
        };
        let report = c.fetch_new(&mut seen, &options).unwrap();
        assert_eq!(report.skipped_seen, 1);
        assert_eq!(report.downloaded.len(), 2);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].0, "gone");
        assert_eq!(report.marked_deleted, 1);
        assert_eq!(report.delete_failures, vec!["new-two".to_string()]);
        assert!(seen.contains("new-one") && seen.contains("new-two"));
        assert!(!seen.contains("gone"), "failed download must stay unseen");
        assert_eq!(c.quit().unwrap(), 1);
        // DELE only ever followed a successful RETR.
        let s = sent(&c);
        assert!(s.contains("RETR 2\r\nDELE 2\r\n"), "{s}");
        assert!(!s.contains("DELE 3"), "{s}");
    }

    #[test]
    fn fetch_new_refuses_without_uidl_capability() {
        let script = "+OK ready\r\n+OK\r\nTOP\r\nUSER\r\n.\r\n+OK user\r\n+OK ready\r\n";
        let mut c = client(script, true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        let mut seen = HashSet::new();
        let err = c
            .fetch_new(&mut seen, &Pop3FetchOptions::default())
            .unwrap_err();
        assert!(matches!(err, MailError::Unsupported(_)), "{err}");
        assert!(!sent(&c).contains("UIDL\r\n"), "{}", sent(&c));
    }

    #[test]
    fn plan_pop3_download_orders_and_caps() {
        let uids = vec![
            Pop3Uid {
                number: 3,
                uidl: "c".into(),
            },
            Pop3Uid {
                number: 1,
                uidl: "a".into(),
            },
            Pop3Uid {
                number: 2,
                uidl: "b".into(),
            },
        ];
        let seen: HashSet<String> = ["a".to_string()].into_iter().collect();
        let (plan, deferred) = plan_pop3_download(&uids, &seen, 1);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].uidl, "b");
        assert_eq!(deferred, 1);
        let (plan, deferred) = plan_pop3_download(&uids, &seen, 0);
        assert_eq!(plan.len(), 2);
        assert_eq!(deferred, 0);
    }

    #[test]
    fn sasl_plain_and_xoauth2_flows() {
        // PLAIN advertised: dispatcher picks it over USER/PASS.
        let script = format!("{GREETING}{CAPA}+OK welcome\r\n");
        let mut c = client(&script, true);
        let method = c
            .authenticate(
                "maya",
                &AuthCredential::password("hunter2"),
                "pop.example.com",
                995,
            )
            .unwrap();
        assert_eq!(method, Pop3AuthMethod::SaslPlain);
        let expected = plain_initial_response("maya", "hunter2");
        assert!(sent(&c).contains(&format!("AUTH PLAIN {expected}\r\n")));
        assert!(!sent(&c).contains("USER "));

        // XOAUTH2 with JSON error challenge: empty response
        // sent, only status surfaced, token never echoed.
        let challenge = base64_encode(br#"{"status":"401","schemes":"bearer","scope":"mail"}"#);
        let script = format!("{GREETING}{CAPA}+ {challenge}\r\n-ERR [AUTH] token123 rejected\r\n");
        let mut c = client(&script, true);
        let err = c
            .authenticate(
                "maya",
                &AuthCredential::xoauth2("token123"),
                "pop.example.com",
                995,
            )
            .unwrap_err();
        assert!(err.to_string().contains("401"), "{err}");
        assert!(!err.to_string().contains("token123"), "{err}");
        assert!(sent(&c).contains("AUTH XOAUTH2 "));
        assert!(sent(&c).ends_with("\r\n\r\n"), "{:?}", sent(&c));
    }

    #[test]
    fn injection_and_wrong_state_refused_locally() {
        let script = format!("{GREETING}{CAPA}");
        let mut c = client(&script, true);
        assert!(c.stat().is_err(), "STAT before auth refused");
        assert!(c
            .authenticate_password("maya\r\nDELE 1", &Secret::new("pw"))
            .is_err());
        assert!(c
            .authenticate_password("maya", &Secret::new("pw\r\nDELE 1"))
            .is_err());
        assert_eq!(sent(&c), "CAPA\r\n");
    }

    #[test]
    fn quit_from_authorization_and_delete_commit_count() {
        let script = format!("{GREETING}{CAPA}+OK bye\r\n");
        let mut c = client(&script, true);
        assert_eq!(c.quit().unwrap(), 0);
        assert_eq!(c.state(), Pop3State::Closed);

        let script = format!(
            "{GREETING}{CAPA}+OK user\r\n+OK ready\r\n+OK deleted\r\n+OK deleted\r\n+OK bye, 2 deleted\r\n"
        );
        let mut c = client(&script, true);
        c.authenticate_password("maya", &Secret::new("pw")).unwrap();
        c.delete(1).unwrap();
        c.delete(2).unwrap();
        assert_eq!(c.quit().unwrap(), 2);
        assert!(c.pending_deletes().is_empty());
    }
}
