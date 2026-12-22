//! CardDAV live transport + sync-round executor (swoop).
//!
//! `carddav` was planning-only: request builders, a multistatus
//! parser, persisted state and a three-way planner, with the
//! host owning sockets/TLS/credentials and no executor. This
//! module is that executor over any `Read + Write` stream (the
//! ManageSieve session pattern): the host hands in an already
//! connected stream — TLS for `https://` endpoints, plain only
//! for loopback test servers — and this module speaks bounded
//! HTTP/1.1, runs the discovery chain, and executes one sync
//! round end to end:
//!
//! 1. RFC 6578 `sync-collection` with the persisted token
//!    (initial round = full listing); an invalid-token or
//!    unsupported-report reply falls back to a full
//!    `addressbook-query` listing, never to guessing deletions.
//! 2. `addressbook-multiget` (batched) for members whose vCard
//!    body the listing did not carry.
//! 3. The three-way planner decides per contact; uploads are
//!    conditional (`If-None-Match: *` / `If-Match`), downloads
//!    apply through the address book's duplicate rules, deletes
//!    only happen when the caller allowed them, conflicts are
//!    reported and never auto-resolved.
//! 4. The sync token advances only on a clean round (no
//!    conflicts, failures, skips or truncation), so the next
//!    round replays idempotently instead of losing changes.
//!
//! Credentials: Basic, Digest (RFC 7616, see
//! [`crate::dav_digest`]) or Bearer, held in memory only,
//! sent only over HTTPS or to a loopback endpoint, redacted
//! from `Debug` and from every error. A Basic session
//! upgrades to Digest when a 401 offers it (Digest-only
//! Radicale/DAViCal/Baikal servers); a Digest session never
//! sends the password at all; a Bearer token is never
//! downgraded into a Digest password hash. Redirects are followed only
//! same-origin (a redirect cannot move credentials or card
//! data to another host). Responses are bounded (header cap,
//! body cap, chunked decoding with a total cap) and a reply
//! without length/chunked framing is refused rather than
//! read-to-EOF on a keep-alive stream.
//!
//! Honest limits: no socket/TLS dialing here (host owns it, as
//! with ManageSieve; the Mail GUI dials since Chunk 3), no
//! OAuth flow (Bearer takes a host-obtained token), no
//! SHA-512-256 Digest, and no real-server proof —
//! mock-stream tested only.

use std::io::{Read, Write};

use crate::base64_encode;
use crate::carddav::{
    addressbook_home_request, apply_remote_cards, collection_list_request, delete_request,
    multiget_request, parse_card_listing, parse_discovery, plan_carddav_sync,
    principal_discovery_request, put_new_request, put_update_request, query_request,
    sync_collection_request, CardDavActionKind, CardDavPlan, CardDavPlanOptions, CardDavState,
    DavRequest, Discovery, RemoteCard, MAX_CARDDAV_BYTES,
};
use crate::contacts::{write_vcards, AddressBook};
use crate::dav_digest::{best_digest_challenge, parse_www_authenticate, DigestResponder};

pub const MAX_DAV_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_DAV_REDIRECTS: usize = 5;
/// Most Digest challenges answered for one request (initial
/// answer plus `stale=true` re-challenges). A non-stale
/// re-challenge after an answer means wrong password and is
/// never retried.
pub const MAX_DIGEST_ANSWERS: usize = 3;
pub const MULTIGET_BATCH: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DavTransportError {
    InvalidEndpoint(String),
    PlaintextRefused(String),
    Io(String),
    MalformedResponse(String),
    TooLarge,
    Http { status: u16, method: String },
    AuthRejected { schemes: Vec<String> },
    CrossOriginRedirect(String),
    CardDav(String),
}

impl std::fmt::Display for DavTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DavTransportError::InvalidEndpoint(m) => write!(f, "invalid CardDAV endpoint: {m}"),
            DavTransportError::PlaintextRefused(m) => {
                write!(f, "refusing plaintext CardDAV: {m}")
            }
            DavTransportError::Io(m) => write!(f, "CardDAV transport I/O: {m}"),
            DavTransportError::MalformedResponse(m) => {
                write!(f, "malformed CardDAV response: {m}")
            }
            DavTransportError::TooLarge => write!(f, "CardDAV response over size cap"),
            DavTransportError::Http { status, method } => {
                write!(f, "CardDAV {method} failed with HTTP {status}")
            }
            DavTransportError::AuthRejected { schemes } => write!(
                f,
                "CardDAV authentication rejected (server offered: {})",
                if schemes.is_empty() {
                    "none named".into()
                } else {
                    schemes.join(", ")
                }
            ),
            DavTransportError::CrossOriginRedirect(m) => {
                write!(f, "refusing cross-origin CardDAV redirect: {m}")
            }
            DavTransportError::CardDav(m) => write!(f, "CardDAV: {m}"),
        }
    }
}
impl std::error::Error for DavTransportError {}
pub type DavResult<T> = Result<T, DavTransportError>;

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    h.eq_ignore_ascii_case("localhost")
        || h == "::1"
        || h.strip_prefix("127.").is_some_and(|rest| {
            rest.split('.').count() == 3 && rest.split('.').all(|p| p.parse::<u8>().is_ok())
        })
}

/// A validated CardDAV endpoint. `https` anywhere; `http`
/// only to loopback (test servers). Credentials in the URL,
/// queries and fragments are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavEndpoint {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

impl DavEndpoint {
    pub fn parse(url: &str) -> DavResult<DavEndpoint> {
        let url = url.trim();
        let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(DavTransportError::InvalidEndpoint(
                "URL must start with https:// (http:// only for loopback)".into(),
            ));
        };
        if rest.contains('@') {
            return Err(DavTransportError::InvalidEndpoint(
                "credentials in the URL are refused; use the sign-in fields".into(),
            ));
        }
        if rest.contains('?')
            || rest.contains('#')
            || rest.chars().any(|c| c.is_control() || c == ' ')
        {
            return Err(DavTransportError::InvalidEndpoint(
                "query/fragment/space in endpoint URL".into(),
            ));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let end = stripped.find(']').ok_or_else(|| {
                DavTransportError::InvalidEndpoint("unterminated IPv6 host".into())
            })?;
            let host = &stripped[..end];
            let port = match &stripped[end + 1..] {
                "" => None,
                p => Some(
                    p.strip_prefix(':')
                        .and_then(|v| v.parse::<u16>().ok())
                        .ok_or_else(|| DavTransportError::InvalidEndpoint("bad port".into()))?,
                ),
            };
            (format!("[{host}]"), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (
                    h.to_string(),
                    Some(
                        p.parse::<u16>()
                            .map_err(|_| DavTransportError::InvalidEndpoint("bad port".into()))?,
                    ),
                ),
                _ => (authority.to_string(), None),
            }
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '[' | ']' | ':'))
        {
            return Err(DavTransportError::InvalidEndpoint("bad host".into()));
        }
        if !secure && !is_loopback_host(&host) {
            return Err(DavTransportError::PlaintextRefused(format!(
                "http://{host} would expose credentials and contacts; use https://"
            )));
        }
        Ok(DavEndpoint {
            secure,
            host,
            port: port.unwrap_or(if secure { 443 } else { 80 }),
            base_path: if path.is_empty() {
                "/".into()
            } else {
                path.into()
            },
        })
    }

    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }
    /// Credentials may be sent only over TLS or to loopback.
    pub fn may_send_credentials(&self) -> bool {
        self.secure || self.is_loopback()
    }
    fn host_header(&self) -> String {
        let default = if self.secure { 443 } else { 80 };
        if self.port == default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    /// Normalise an href (path or same-origin absolute URL) to
    /// a request path; anything cross-origin is refused.
    pub fn resolve_href(&self, href: &str) -> DavResult<String> {
        let href = href.trim();
        if href.is_empty()
            || href
                .chars()
                .any(|c| c.is_control() || c == ' ' || c == '\\')
        {
            return Err(DavTransportError::InvalidEndpoint(format!(
                "bad href {href:?}"
            )));
        }
        if let Some(rest) = href
            .strip_prefix("https://")
            .map(|r| (true, r))
            .or_else(|| href.strip_prefix("http://").map(|r| (false, r)))
        {
            let (secure, rest) = rest;
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            if secure != self.secure
                || !authority.eq_ignore_ascii_case(&self.host_header())
                    && !(authority.eq_ignore_ascii_case(&self.host)
                        && self.port == if self.secure { 443 } else { 80 })
            {
                return Err(DavTransportError::CrossOriginRedirect(href.into()));
            }
            return Ok(path.to_string());
        }
        if href.starts_with('/') {
            return Ok(href.to_string());
        }
        // Relative to the base path's directory.
        let dir = match self.base_path.rfind('/') {
            Some(i) => &self.base_path[..=i],
            None => "/",
        };
        Ok(format!("{dir}{href}"))
    }
}

/// Authentication for a session. Secrets are memory-only and
/// redacted from `Debug`/errors.
#[derive(Clone, PartialEq, Eq)]
pub enum DavAuth {
    None,
    /// Preemptive Basic; upgrades to Digest for the rest of
    /// the session when a 401 offers a usable Digest
    /// challenge.
    Basic {
        username: String,
        password: String,
    },
    /// Digest only: no preemptive header, the password
    /// itself never crosses the wire.
    Digest {
        username: String,
        password: String,
    },
    Bearer {
        token: String,
    },
}

impl std::fmt::Debug for DavAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DavAuth::None => write!(f, "DavAuth::None"),
            DavAuth::Basic { username, .. } => {
                write!(
                    f,
                    "DavAuth::Basic {{ username: {username:?}, password: <redacted> }}"
                )
            }
            DavAuth::Digest { username, .. } => {
                write!(
                    f,
                    "DavAuth::Digest {{ username: {username:?}, password: <redacted> }}"
                )
            }
            DavAuth::Bearer { .. } => write!(f, "DavAuth::Bearer {{ token: <redacted> }}"),
        }
    }
}

impl DavAuth {
    fn header_value(&self) -> Option<String> {
        match self {
            DavAuth::None => None,
            DavAuth::Basic { username, password } => Some(format!(
                "Basic {}",
                base64_encode(format!("{username}:{password}").as_bytes())
            )),
            // Digest waits for the server's challenge.
            DavAuth::Digest { .. } => None,
            DavAuth::Bearer { token } => Some(format!("Bearer {token}")),
        }
    }
    fn has_secret(&self) -> bool {
        !matches!(self, DavAuth::None)
    }
    /// Username/password when this auth can answer a Digest
    /// challenge. Bearer deliberately returns `None`: an
    /// OAuth token must never be hashed as a password.
    fn password_credentials(&self) -> Option<(&str, &str)> {
        match self {
            DavAuth::Basic { username, password } | DavAuth::Digest { username, password } => {
                Some((username, password))
            }
            DavAuth::None | DavAuth::Bearer { .. } => None,
        }
    }
    fn preemptive_scheme(&self) -> Option<&'static str> {
        match self {
            DavAuth::Basic { .. } => Some("Basic"),
            DavAuth::Bearer { .. } => Some("Bearer"),
            DavAuth::None | DavAuth::Digest { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl DavResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// One CardDAV session over a host-provided stream.
pub struct CardDavSession<S: Read + Write> {
    stream: S,
    endpoint: DavEndpoint,
    auth: DavAuth,
    buffered: Vec<u8>,
    /// Live Digest responder once a challenge has been
    /// answered; reused (nonce-count incrementing) for
    /// later requests in this session.
    digest: Option<DigestResponder>,
    /// Scheme the server last accepted (`Basic` / `Digest`
    /// / `Bearer`), for honest status reporting.
    auth_scheme: Option<&'static str>,
}

impl<S: Read + Write> std::fmt::Debug for CardDavSession<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardDavSession")
            .field("endpoint", &self.endpoint)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl<S: Read + Write> CardDavSession<S> {
    pub fn new(stream: S, endpoint: DavEndpoint, auth: DavAuth) -> DavResult<Self> {
        if auth.has_secret() && !endpoint.may_send_credentials() {
            return Err(DavTransportError::PlaintextRefused(
                "credentials require https (or a loopback test server)".into(),
            ));
        }
        Ok(CardDavSession {
            stream,
            endpoint,
            auth,
            buffered: Vec::new(),
            digest: None,
            auth_scheme: None,
        })
    }

    pub fn endpoint(&self) -> &DavEndpoint {
        &self.endpoint
    }

    /// Authentication scheme the server last accepted, once
    /// a request has succeeded: `Basic`, `Digest`, or
    /// `Bearer`. `None` before any success (or for
    /// unauthenticated sessions).
    pub fn auth_scheme(&self) -> Option<&'static str> {
        self.auth_scheme
    }

    fn fill(&mut self) -> DavResult<usize> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self
            .stream
            .read(&mut chunk)
            .map_err(|e| DavTransportError::Io(e.to_string()))?;
        self.buffered.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    fn read_until(&mut self, needle: &[u8], cap: usize) -> DavResult<Vec<u8>> {
        loop {
            if let Some(pos) = self
                .buffered
                .windows(needle.len())
                .position(|w| w == needle)
            {
                let end = pos + needle.len();
                let out: Vec<u8> = self.buffered.drain(..end).collect();
                return Ok(out);
            }
            if self.buffered.len() > cap {
                return Err(DavTransportError::TooLarge);
            }
            if self.fill()? == 0 {
                return Err(DavTransportError::MalformedResponse(
                    "connection closed mid-response".into(),
                ));
            }
        }
    }

    fn read_exact(&mut self, n: usize) -> DavResult<Vec<u8>> {
        while self.buffered.len() < n {
            if self.fill()? == 0 {
                return Err(DavTransportError::MalformedResponse(
                    "connection closed mid-body".into(),
                ));
            }
        }
        Ok(self.buffered.drain(..n).collect())
    }

    fn read_response(&mut self) -> DavResult<DavResponse> {
        let head = self.read_until(b"\r\n\r\n", MAX_DAV_HEADER_BYTES)?;
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or_default();
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or_default();
        if !version.starts_with("HTTP/1.") {
            return Err(DavTransportError::MalformedResponse(format!(
                "bad status line {status_line:?}"
            )));
        }
        let status: u16 = parts
            .next()
            .and_then(|v| v.parse().ok())
            .filter(|v| (100..=599).contains(v))
            .ok_or_else(|| {
                DavTransportError::MalformedResponse(format!("bad status code in {status_line:?}"))
            })?;
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                return Err(DavTransportError::MalformedResponse(
                    "folded response header refused".into(),
                ));
            }
            let (name, value) = line.split_once(':').ok_or_else(|| {
                DavTransportError::MalformedResponse(format!("bad header {line:?}"))
            })?;
            if headers.len() >= 256 {
                return Err(DavTransportError::TooLarge);
            }
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        // 1xx/204/304 carry no body regardless of length headers.
        if (100..200).contains(&status) || status == 204 || status == 304 {
            return Ok(DavResponse {
                status,
                headers,
                body: String::new(),
            });
        }
        let body_bytes = if header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            let mut body = Vec::new();
            loop {
                let size_line = self.read_until(b"\r\n", 1024)?;
                let size_text = String::from_utf8_lossy(&size_line);
                let size = usize::from_str_radix(
                    size_text.trim().split(';').next().unwrap_or("").trim(),
                    16,
                )
                .map_err(|_| DavTransportError::MalformedResponse("bad chunk size".into()))?;
                if size == 0 {
                    // Trailer part ends with an empty line.
                    loop {
                        let trailer = self.read_until(b"\r\n", MAX_DAV_HEADER_BYTES)?;
                        if trailer == b"\r\n" {
                            break;
                        }
                    }
                    break;
                }
                if body.len() + size > MAX_CARDDAV_BYTES {
                    return Err(DavTransportError::TooLarge);
                }
                body.extend_from_slice(&self.read_exact(size)?);
                if self.read_exact(2)? != b"\r\n" {
                    return Err(DavTransportError::MalformedResponse(
                        "chunk not CRLF-terminated".into(),
                    ));
                }
            }
            body
        } else if let Some(length) = header("content-length") {
            let length: usize = length
                .trim()
                .parse()
                .map_err(|_| DavTransportError::MalformedResponse("bad content-length".into()))?;
            if length > MAX_CARDDAV_BYTES {
                return Err(DavTransportError::TooLarge);
            }
            self.read_exact(length)?
        } else {
            return Err(DavTransportError::MalformedResponse(
                "response without content-length or chunked framing refused".into(),
            ));
        };
        Ok(DavResponse {
            status,
            headers,
            body: String::from_utf8_lossy(&body_bytes).into_owned(),
        })
    }

    /// Execute one DAV request, following same-origin redirects
    /// (method and body preserved, as DAV requires) and
    /// answering Digest challenges (bounded; see
    /// [`MAX_DIGEST_ANSWERS`]).
    pub fn execute(&mut self, request: &DavRequest) -> DavResult<DavResponse> {
        let mut path = self.endpoint.resolve_href(&request.href)?;
        let mut redirects = 0usize;
        let mut digest_answers = 0usize;
        loop {
            // Authorization for this attempt: a live Digest
            // responder wins over the preemptive header, and
            // its response is recomputed for the exact
            // method/uri/body being sent (redirects included).
            let (authorization, sent_scheme) = match &mut self.digest {
                Some(responder) => (
                    Some(
                        responder
                            .authorization(&request.method, &path, &request.body)
                            .map_err(DavTransportError::CardDav)?,
                    ),
                    Some("Digest"),
                ),
                None => (self.auth.header_value(), self.auth.preemptive_scheme()),
            };
            let mut wire = format!("{} {} HTTP/1.1\r\n", request.method, path);
            wire.push_str(&format!("Host: {}\r\n", self.endpoint.host_header()));
            wire.push_str("User-Agent: CrabbyMail CardDAV\r\n");
            wire.push_str("Accept: application/xml, text/vcard, text/xml\r\n");
            if let Some(value) = authorization {
                wire.push_str(&format!("Authorization: {value}\r\n"));
            }
            for (name, value) in &request.headers {
                if name.eq_ignore_ascii_case("authorization")
                    || name.eq_ignore_ascii_case("host")
                    || name.eq_ignore_ascii_case("content-length")
                    || name.chars().any(|c| c.is_control() || c == ':')
                    || value.chars().any(|c| c.is_control())
                {
                    return Err(DavTransportError::CardDav(format!(
                        "refusing request header {name:?}"
                    )));
                }
                wire.push_str(&format!("{name}: {value}\r\n"));
            }
            wire.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
            wire.push_str("Connection: keep-alive\r\n\r\n");
            wire.push_str(&request.body);
            self.stream
                .write_all(wire.as_bytes())
                .and_then(|_| self.stream.flush())
                .map_err(|e| DavTransportError::Io(e.to_string()))?;
            let response = self.read_response()?;
            match response.status {
                301 | 302 | 307 | 308 => {
                    redirects += 1;
                    if redirects > MAX_DAV_REDIRECTS {
                        return Err(DavTransportError::MalformedResponse(format!(
                            "more than {MAX_DAV_REDIRECTS} redirects"
                        )));
                    }
                    let location = response.header("location").ok_or_else(|| {
                        DavTransportError::MalformedResponse("redirect without Location".into())
                    })?;
                    // resolve_href refuses cross-origin targets,
                    // so credentials never follow a redirect away.
                    path = self.endpoint.resolve_href(location)?;
                    continue;
                }
                401 => {
                    let header_values: Vec<&str> = response
                        .headers
                        .iter()
                        .filter(|(n, _)| n.eq_ignore_ascii_case("www-authenticate"))
                        .map(|(_, v)| v.as_str())
                        .collect();
                    let challenges = parse_www_authenticate(&header_values);
                    let schemes: Vec<String> =
                        challenges.iter().map(|c| c.scheme.clone()).collect();
                    // Only password credentials may answer
                    // Digest; Bearer/None never downgrade.
                    let Some((username, password)) = self.auth.password_credentials() else {
                        return Err(DavTransportError::AuthRejected { schemes });
                    };
                    let (username, password) = (username.to_string(), password.to_string());
                    match best_digest_challenge(&challenges) {
                        Some(Ok(challenge)) => {
                            // A re-challenge after we already
                            // answered Digest for this request
                            // is a wrong password unless the
                            // server marks the nonce stale.
                            if digest_answers > 0 && !challenge.stale {
                                return Err(DavTransportError::AuthRejected { schemes });
                            }
                            if digest_answers >= MAX_DIGEST_ANSWERS {
                                return Err(DavTransportError::AuthRejected { schemes });
                            }
                            self.digest = Some(
                                DigestResponder::new(challenge, &username, &password)
                                    .map_err(DavTransportError::CardDav)?,
                            );
                            digest_answers += 1;
                            continue;
                        }
                        Some(Err(reason)) => {
                            return Err(DavTransportError::CardDav(format!(
                                "server requires Digest authentication we cannot answer: {reason}"
                            )));
                        }
                        None => {
                            return Err(DavTransportError::AuthRejected { schemes });
                        }
                    }
                }
                _ => {
                    if sent_scheme.is_some() {
                        self.auth_scheme = sent_scheme;
                    }
                    return Ok(response);
                }
            }
        }
    }

    fn execute_ok(&mut self, request: &DavRequest) -> DavResult<DavResponse> {
        let response = self.execute(request)?;
        if response.is_success() || response.status == 207 {
            Ok(response)
        } else {
            Err(DavTransportError::Http {
                status: response.status,
                method: request.method.clone(),
            })
        }
    }

    /// Discovery chain: principal -> addressbook home ->
    /// collections. Returned hrefs are normalised to paths.
    pub fn discover(&mut self, start_href: &str) -> DavResult<Discovery> {
        let start = if start_href.trim().is_empty() {
            self.endpoint.base_path.clone()
        } else {
            start_href.to_string()
        };
        let reply = self.execute_ok(
            &principal_discovery_request(&start)
                .map_err(|e| DavTransportError::CardDav(e.to_string()))?,
        )?;
        let mut discovery =
            parse_discovery(&reply.body).map_err(|e| DavTransportError::CardDav(e.to_string()))?;
        if discovery.principal_href.is_empty() {
            return Err(DavTransportError::CardDav(
                "server did not report a current-user-principal".into(),
            ));
        }
        discovery.principal_href = self.endpoint.resolve_href(&discovery.principal_href)?;
        let reply = self.execute_ok(
            &addressbook_home_request(&discovery.principal_href)
                .map_err(|e| DavTransportError::CardDav(e.to_string()))?,
        )?;
        let home =
            parse_discovery(&reply.body).map_err(|e| DavTransportError::CardDav(e.to_string()))?;
        if home.home_href.is_empty() {
            return Err(DavTransportError::CardDav(
                "server did not report an addressbook-home-set".into(),
            ));
        }
        discovery.home_href = self.endpoint.resolve_href(&home.home_href)?;
        let reply = self.execute_ok(
            &collection_list_request(&discovery.home_href)
                .map_err(|e| DavTransportError::CardDav(e.to_string()))?,
        )?;
        let listed =
            parse_discovery(&reply.body).map_err(|e| DavTransportError::CardDav(e.to_string()))?;
        discovery.collections = listed
            .collections
            .into_iter()
            .filter_map(|mut c| {
                c.href = self.endpoint.resolve_href(&c.href).ok()?;
                Some(c)
            })
            .collect();
        Ok(discovery)
    }

    fn multiget_bodies(
        &mut self,
        collection: &str,
        cards: &mut [RemoteCard],
        warnings: &mut Vec<String>,
    ) {
        let missing: Vec<String> = cards
            .iter()
            .filter(|c| !c.deleted && c.vcard.is_none())
            .map(|c| c.href.clone())
            .collect();
        for batch in missing.chunks(MULTIGET_BATCH) {
            let request = match multiget_request(collection, batch) {
                Ok(r) => r,
                Err(e) => {
                    warnings.push(format!("multiget not sent: {e}"));
                    continue;
                }
            };
            match self.execute_ok(&request) {
                Ok(reply) => match parse_card_listing(&reply.body) {
                    Ok(listing) => {
                        for fetched in listing.cards {
                            if let Some(card) = cards.iter_mut().find(|c| c.href == fetched.href) {
                                if fetched.vcard.is_some() {
                                    card.vcard = fetched.vcard;
                                }
                                if !fetched.etag.is_empty() {
                                    card.etag = fetched.etag;
                                }
                            }
                        }
                    }
                    Err(e) => warnings.push(format!("multiget reply unreadable: {e}")),
                },
                Err(e) => warnings.push(format!("multiget failed: {e}")),
            }
        }
    }

    /// Execute one full sync round against `state.collection_href`,
    /// mutating the book and state only for completed actions.
    pub fn sync_round(
        &mut self,
        book: &mut AddressBook,
        state: &mut CardDavState,
        options: CardDavPlanOptions,
        now_unix: i64,
    ) -> DavResult<SyncRoundReport> {
        let collection = state.collection_href.clone();
        if collection.trim().is_empty() {
            return Err(DavTransportError::CardDav(
                "no CardDAV collection configured; run discovery first".into(),
            ));
        }
        let mut report = SyncRoundReport::default();
        let had_token = !state.sync_token.is_empty();
        let request = sync_collection_request(&collection, &state.sync_token, 0)
            .map_err(|e| DavTransportError::CardDav(e.to_string()))?;
        let reply = self.execute(&request)?;
        let (mut listing, full_listing) = if reply.is_success() || reply.status == 207 {
            let listing = parse_card_listing(&reply.body)
                .map_err(|e| DavTransportError::CardDav(e.to_string()))?;
            (listing, !had_token)
        } else if matches!(reply.status, 400 | 403 | 405 | 409 | 501) {
            // Invalid/expired token or no sync-collection support:
            // fall back to a full query listing. Absence in that
            // listing is meaningful; nothing is guessed.
            report.fell_back_to_full_listing = true;
            report.warnings.push(format!(
                "sync-collection refused (HTTP {}); used a full listing instead",
                reply.status
            ));
            let request = query_request(&collection, None)
                .map_err(|e| DavTransportError::CardDav(e.to_string()))?;
            let reply = self.execute_ok(&request)?;
            let listing = parse_card_listing(&reply.body)
                .map_err(|e| DavTransportError::CardDav(e.to_string()))?;
            (listing, true)
        } else {
            return Err(DavTransportError::Http {
                status: reply.status,
                method: "REPORT".into(),
            });
        };
        report.incremental = had_token && !report.fell_back_to_full_listing;
        report.truncated = listing.truncated;
        self.multiget_bodies(&collection, &mut listing.cards, &mut report.warnings);

        let plan = plan_carddav_sync(
            book,
            state,
            &listing.cards,
            CardDavPlanOptions {
                allow_deletes: options.allow_deletes,
                full_listing,
            },
        );
        report.plan_summary = plan.summary();
        for action in &plan.actions {
            match action.kind {
                CardDavActionKind::UploadNew | CardDavActionKind::UploadUpdate => {
                    let Some(contact) = book.contact(&action.uid).cloned() else {
                        report
                            .failures
                            .push(format!("{}: local contact vanished", action.uid));
                        continue;
                    };
                    let request = if action.kind == CardDavActionKind::UploadNew {
                        put_new_request(&collection, &contact)
                    } else {
                        put_update_request(&action.href, &action.etag, &contact)
                    };
                    let request = match request {
                        Ok(r) => r,
                        Err(e) => {
                            report.failures.push(format!("{}: {e}", action.uid));
                            continue;
                        }
                    };
                    match self.execute(&request) {
                        Ok(reply) if reply.is_success() => {
                            let mut etag = reply.header("etag").unwrap_or_default().to_string();
                            if etag.is_empty() {
                                // Learn the ETag so the next round
                                // can tell server edits from ours.
                                let mut probe = vec![RemoteCard {
                                    href: request.href.clone(),
                                    ..RemoteCard::default()
                                }];
                                self.multiget_bodies(&collection, &mut probe, &mut report.warnings);
                                etag = probe[0].etag.clone();
                            }
                            state.record_synced(
                                &action.uid,
                                &request.href,
                                &etag,
                                &write_vcards(std::slice::from_ref(&contact)),
                            );
                            report.uploaded += 1;
                        }
                        Ok(reply) => report.failures.push(format!(
                            "{}: upload refused (HTTP {})",
                            action.uid, reply.status
                        )),
                        Err(e) => report.failures.push(format!("{}: {e}", action.uid)),
                    }
                }
                CardDavActionKind::DownloadNew | CardDavActionKind::DownloadUpdate => {
                    let Some(card) = listing
                        .cards
                        .iter()
                        .find(|c| c.href == action.href && !c.deleted)
                        .cloned()
                    else {
                        report
                            .failures
                            .push(format!("{}: server card missing from listing", action.uid));
                        continue;
                    };
                    let applied = apply_remote_cards(book, std::slice::from_ref(&card), now_unix);
                    if applied.added + applied.updated > 0 {
                        if let Some(vcard) = &card.vcard {
                            state.record_synced(&action.uid, &card.href, &card.etag, vcard);
                        }
                        report.downloaded += 1;
                    } else {
                        report.failures.push(format!(
                            "{}: download not applied ({})",
                            action.uid,
                            applied.warnings.join("; ")
                        ));
                    }
                }
                CardDavActionKind::DeleteRemote => {
                    let request = match delete_request(
                        &action.href,
                        (!action.etag.is_empty()).then_some(action.etag.as_str()),
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            report.failures.push(format!("{}: {e}", action.uid));
                            continue;
                        }
                    };
                    match self.execute(&request) {
                        Ok(reply) if reply.is_success() || reply.status == 404 => {
                            state.forget(&action.uid);
                            report.deleted_remote += 1;
                        }
                        Ok(reply) => report.failures.push(format!(
                            "{}: delete refused (HTTP {})",
                            action.uid, reply.status
                        )),
                        Err(e) => report.failures.push(format!("{}: {e}", action.uid)),
                    }
                }
                CardDavActionKind::DeleteLocal => {
                    if book.remove(&action.uid) {
                        report.deleted_local += 1;
                    }
                    state.forget(&action.uid);
                }
                CardDavActionKind::Unchanged => {
                    report.unchanged += 1;
                    // Adopt identical both-sides cards as the base;
                    // forget entries gone from both sides.
                    if let Some(card) = listing
                        .cards
                        .iter()
                        .find(|c| c.href == action.href && !c.deleted)
                    {
                        if state.entry_by_uid(&action.uid).is_none() {
                            if let Some(vcard) = &card.vcard {
                                state.record_synced(&action.uid, &card.href, &card.etag, vcard);
                            }
                        }
                    } else if book.contact(&action.uid).is_none() {
                        state.forget(&action.uid);
                    }
                }
                CardDavActionKind::Conflict => {
                    report
                        .conflicts
                        .push(format!("{}: {}", action.uid, action.reason));
                }
                CardDavActionKind::Skip => {
                    report
                        .skipped
                        .push(format!("{}: {}", action.uid, action.reason));
                }
            }
        }
        // Token discipline: advance only on a clean round.
        let clean = report.conflicts.is_empty()
            && report.failures.is_empty()
            && report.skipped.is_empty()
            && !report.truncated;
        if clean && !listing.sync_token.is_empty() {
            state.sync_token = listing.sync_token.clone();
            report.token_advanced = true;
        } else if clean && report.fell_back_to_full_listing {
            // Full listing carried no token; next round starts
            // with an initial sync-collection again.
            state.sync_token.clear();
            report.token_advanced = true;
        }
        Ok(report)
    }
}

/// Outcome of one executed sync round.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncRoundReport {
    pub uploaded: usize,
    pub downloaded: usize,
    pub deleted_remote: usize,
    pub deleted_local: usize,
    pub unchanged: usize,
    pub conflicts: Vec<String>,
    pub skipped: Vec<String>,
    pub failures: Vec<String>,
    pub warnings: Vec<String>,
    pub plan_summary: String,
    pub incremental: bool,
    pub fell_back_to_full_listing: bool,
    pub truncated: bool,
    pub token_advanced: bool,
}

impl SyncRoundReport {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty() && self.failures.is_empty() && self.skipped.is_empty()
    }
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} uploaded, {} downloaded, {} deleted on server, {} deleted locally, {} unchanged",
            self.uploaded, self.downloaded, self.deleted_remote, self.deleted_local, self.unchanged
        );
        if !self.conflicts.is_empty() {
            out.push_str(&format!(
                ", {} conflict(s) need review",
                self.conflicts.len()
            ));
        }
        if !self.failures.is_empty() {
            out.push_str(&format!(", {} failure(s)", self.failures.len()));
        }
        if self.truncated {
            out.push_str("; server listing was truncated, will retry");
        }
        out
    }
}

/// UI model for a CardDAV sync surface: status line plus one
/// row per conflict/failure/skip needing attention. The GUI
/// paints it; tests assert on it (scheduling-assistant pattern).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardDavSyncModel {
    pub status: String,
    pub rows: Vec<CardDavSyncRow>,
    pub selected: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardDavSyncRow {
    pub label: String,
    pub detail: String,
    pub a11y_label: String,
    pub needs_review: bool,
}

impl CardDavSyncModel {
    pub fn from_report(report: &SyncRoundReport) -> CardDavSyncModel {
        let mut rows = Vec::new();
        for (kind, items) in [
            ("Conflict", &report.conflicts),
            ("Failed", &report.failures),
            ("Skipped", &report.skipped),
            ("Note", &report.warnings),
        ] {
            for item in items {
                rows.push(CardDavSyncRow {
                    label: kind.to_string(),
                    detail: item.clone(),
                    a11y_label: format!("{kind}: {item}"),
                    needs_review: kind == "Conflict",
                });
            }
        }
        CardDavSyncModel {
            status: report.summary(),
            rows,
            selected: 0,
        }
    }
    pub fn from_plan(plan: &CardDavPlan) -> CardDavSyncModel {
        let rows = plan
            .actions
            .iter()
            .filter(|a| !matches!(a.kind, CardDavActionKind::Unchanged))
            .map(|a| CardDavSyncRow {
                label: format!("{:?}", a.kind),
                detail: format!("{}: {}", a.uid, a.reason),
                a11y_label: format!("{:?} {}: {}", a.kind, a.uid, a.reason),
                needs_review: a.kind == CardDavActionKind::Conflict,
            })
            .collect();
        CardDavSyncModel {
            status: plan.summary(),
            rows,
            selected: 0,
        }
    }
    pub fn move_selection(&mut self, delta: i64) {
        if self.rows.is_empty() {
            self.selected = 0;
            return;
        }
        let next = self.selected as i64 + delta;
        self.selected = next.clamp(0, self.rows.len() as i64 - 1) as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contacts::{Contact, ContactEmail, EmailKind};
    use std::collections::VecDeque;
    use std::io::Cursor;

    /// Scripted mock stream: queued response bytes, captured
    /// request bytes.
    struct MockStream {
        responses: VecDeque<Vec<u8>>,
        current: Cursor<Vec<u8>>,
        pub sent: Vec<u8>,
    }
    impl MockStream {
        fn new(responses: Vec<String>) -> MockStream {
            MockStream {
                responses: responses.into_iter().map(String::into_bytes).collect(),
                current: Cursor::new(Vec::new()),
                sent: Vec::new(),
            }
        }
    }
    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.current.position() as usize >= self.current.get_ref().len() {
                match self.responses.pop_front() {
                    Some(next) => self.current = Cursor::new(next),
                    None => return Ok(0),
                }
            }
            self.current.read(buf)
        }
    }
    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        // The generic write_all default calls write repeatedly;
        // one call per request is fine for capture purposes.
        fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
            self.sent.extend_from_slice(buf);
            Ok(())
        }
    }

    fn http(status: u16, headers: &[(&str, &str)], body: &str) -> String {
        let mut out = format!("HTTP/1.1 {status} X\r\n");
        for (n, v) in headers {
            out.push_str(&format!("{n}: {v}\r\n"));
        }
        out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        out
    }
    fn multistatus(inner: &str, token: &str) -> String {
        let token_xml = if token.is_empty() {
            String::new()
        } else {
            format!("<D:sync-token>{token}</D:sync-token>")
        };
        http(
            207,
            &[("Content-Type", "application/xml")],
            &format!(
                "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\" \
                 xmlns:C=\"urn:ietf:params:xml:ns:carddav\">{inner}{token_xml}</D:multistatus>"
            ),
        )
    }
    fn card_response(href: &str, etag: &str, vcard: Option<&str>) -> String {
        let data = vcard
            .map(|v| format!("<C:address-data>{v}</C:address-data>"))
            .unwrap_or_default();
        format!(
            "<D:response><D:href>{href}</D:href><D:propstat><D:prop>\
             <D:getetag>{etag}</D:getetag>{data}</D:prop>\
             <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        )
    }
    fn contact(id: &str, name: &str, email: &str) -> Contact {
        let mut c = Contact::new(id, name);
        c.emails.push(ContactEmail {
            address: email.into(),
            kind: EmailKind::Home,
            preferred: true,
        });
        c
    }
    fn session(responses: Vec<String>) -> CardDavSession<MockStream> {
        CardDavSession::new(
            MockStream::new(responses),
            DavEndpoint::parse("https://dav.example.com/dav/").unwrap(),
            DavAuth::Basic {
                username: "ada".into(),
                password: "secret-value".into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn endpoint_rules_and_credential_safety() {
        assert!(DavEndpoint::parse("https://dav.example.com/dav/").is_ok());
        assert!(DavEndpoint::parse("http://127.0.0.1:8080/dav/").is_ok());
        assert!(matches!(
            DavEndpoint::parse("http://dav.example.com/"),
            Err(DavTransportError::PlaintextRefused(_))
        ));
        assert!(DavEndpoint::parse("https://user:pass@dav.example.com/").is_err());
        assert!(DavEndpoint::parse("https://dav.example.com/?x=1").is_err());
        assert!(DavEndpoint::parse("ftp://dav.example.com/").is_err());
        let ep = DavEndpoint::parse("https://dav.example.com/dav/").unwrap();
        assert_eq!(
            ep.resolve_href("/books/personal/").unwrap(),
            "/books/personal/"
        );
        assert_eq!(
            ep.resolve_href("https://dav.example.com/books/personal/")
                .unwrap(),
            "/books/personal/"
        );
        assert!(ep.resolve_href("https://evil.example.com/books/").is_err());
        assert!(ep.resolve_href("http://dav.example.com/books/").is_err());
        // Debug never carries the secret.
        let auth = DavAuth::Basic {
            username: "ada".into(),
            password: "secret-value".into(),
        };
        assert!(!format!("{auth:?}").contains("secret-value"));
    }

    #[test]
    fn execute_chunked_redirect_and_auth_rejection() {
        // Chunked body.
        let chunked = "HTTP/1.1 207 Multi\r\nTransfer-Encoding: chunked\r\n\r\n\
                       5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            .to_string();
        let mut s = session(vec![chunked]);
        let reply = s
            .execute(&DavRequest {
                method: "REPORT".into(),
                href: "/books/".into(),
                headers: vec![],
                body: String::new(),
            })
            .unwrap();
        assert_eq!(reply.body, "hello world");
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        assert!(sent.contains("Authorization: Basic "), "{sent}");
        assert!(
            !sent.contains("secret-value"),
            "password is base64, not raw"
        );
        // Same-origin redirect followed; cross-origin refused.
        let mut s = session(vec![
            http(301, &[("Location", "/books/personal/")], ""),
            http(207, &[], "ok"),
        ]);
        let reply = s
            .execute(&DavRequest {
                method: "PROPFIND".into(),
                href: "/books".into(),
                headers: vec![],
                body: String::new(),
            })
            .unwrap();
        assert_eq!(reply.body, "ok");
        let mut s = session(vec![http(
            302,
            &[("Location", "https://evil.example.com/books/")],
            "",
        )]);
        assert!(matches!(
            s.execute(&DavRequest {
                method: "PROPFIND".into(),
                href: "/books".into(),
                headers: vec![],
                body: String::new(),
            }),
            Err(DavTransportError::CrossOriginRedirect(_))
        ));
        // A Basic session upgrades to Digest on a 401 that
        // offers it; the password stops crossing the wire.
        let mut s = session(vec![
            http(
                401,
                &[(
                    "WWW-Authenticate",
                    "Digest realm=\"dav\", nonce=\"x\", qop=\"auth\", algorithm=SHA-256",
                )],
                "",
            ),
            http(207, &[], "ok"),
        ]);
        let reply = s
            .execute(&DavRequest {
                method: "PROPFIND".into(),
                href: "/books".into(),
                headers: vec![],
                body: String::new(),
            })
            .unwrap();
        assert_eq!(reply.body, "ok");
        assert_eq!(s.auth_scheme(), Some("Digest"));
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        assert!(sent.contains("Authorization: Basic "), "{sent}");
        assert!(
            sent.contains("Authorization: Digest username=\"ada\""),
            "{sent}"
        );
        assert!(sent.contains("algorithm=SHA-256"), "{sent}");
        assert!(!sent.contains("secret-value"), "{sent}");
        // 401 with no Digest offer names schemes, never
        // echoes credentials.
        let mut s = session(vec![http(401, &[("WWW-Authenticate", "Negotiate")], "")]);
        let err = s
            .execute(&DavRequest {
                method: "PROPFIND".into(),
                href: "/books".into(),
                headers: vec![],
                body: String::new(),
            })
            .unwrap_err();
        assert!(err.to_string().contains("negotiate"), "{err}");
        assert!(!err.to_string().contains("secret-value"));
    }

    fn dav_request() -> DavRequest {
        DavRequest {
            method: "PROPFIND".into(),
            href: "/books".into(),
            headers: vec![],
            body: String::new(),
        }
    }

    fn digest_challenge_header(stale: bool) -> String {
        format!(
            "Digest realm=\"dav\", nonce=\"nonce-{}-\", qop=\"auth\", algorithm=SHA-256{}",
            if stale { "fresh" } else { "one" },
            if stale { ", stale=true" } else { "" }
        )
    }

    #[test]
    fn digest_session_never_sends_password_and_counts_nonce() {
        let mut s = CardDavSession::new(
            MockStream::new(vec![
                http(
                    401,
                    &[("WWW-Authenticate", &digest_challenge_header(false))],
                    "",
                ),
                http(207, &[], "ok"),
                http(207, &[], "ok2"),
            ]),
            DavEndpoint::parse("https://dav.example.com/dav/").unwrap(),
            DavAuth::Digest {
                username: "ada".into(),
                password: "secret-value".into(),
            },
        )
        .unwrap();
        assert_eq!(s.execute(&dav_request()).unwrap().body, "ok");
        assert_eq!(s.auth_scheme(), Some("Digest"));
        // Second request reuses the responder: nc increments,
        // no fresh 401 round trip.
        assert_eq!(s.execute(&dav_request()).unwrap().body, "ok2");
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        assert!(!sent.contains("secret-value"), "{sent}");
        assert!(!sent.contains("Authorization: Basic"), "{sent}");
        assert!(sent.contains("nc=00000001"), "{sent}");
        assert!(sent.contains("nc=00000002"), "{sent}");
        assert_eq!(sent.matches("PROPFIND /books").count(), 3, "{sent}");
    }

    #[test]
    fn digest_stale_retry_and_wrong_password_no_loop() {
        // stale=true re-challenge is retried with the fresh
        // nonce, then succeeds.
        let mut s = CardDavSession::new(
            MockStream::new(vec![
                http(
                    401,
                    &[("WWW-Authenticate", &digest_challenge_header(false))],
                    "",
                ),
                http(
                    401,
                    &[("WWW-Authenticate", &digest_challenge_header(true))],
                    "",
                ),
                http(207, &[], "ok"),
            ]),
            DavEndpoint::parse("https://dav.example.com/dav/").unwrap(),
            DavAuth::Digest {
                username: "ada".into(),
                password: "secret-value".into(),
            },
        )
        .unwrap();
        assert_eq!(s.execute(&dav_request()).unwrap().body, "ok");
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        assert!(sent.contains("nonce=\"nonce-fresh-\""), "{sent}");

        // Wrong password: non-stale re-challenge after the
        // answer is rejected, exactly two requests sent.
        let mut s = CardDavSession::new(
            MockStream::new(vec![
                http(
                    401,
                    &[("WWW-Authenticate", &digest_challenge_header(false))],
                    "",
                ),
                http(
                    401,
                    &[("WWW-Authenticate", &digest_challenge_header(false))],
                    "",
                ),
                http(207, &[], "must not be reached"),
            ]),
            DavEndpoint::parse("https://dav.example.com/dav/").unwrap(),
            DavAuth::Digest {
                username: "ada".into(),
                password: "wrong".into(),
            },
        )
        .unwrap();
        let err = s.execute(&dav_request()).unwrap_err();
        assert!(
            matches!(err, DavTransportError::AuthRejected { .. }),
            "{err}"
        );
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        assert_eq!(sent.matches("PROPFIND /books").count(), 2, "{sent}");
        assert!(!err.to_string().contains("wrong"), "{err}");
    }

    #[test]
    fn bearer_never_downgrades_and_unsupported_digest_is_named() {
        // Bearer token is not a password: Digest challenge
        // is an honest rejection, token never hashed/sent
        // as Digest.
        let mut s = CardDavSession::new(
            MockStream::new(vec![http(
                401,
                &[("WWW-Authenticate", &digest_challenge_header(false))],
                "",
            )]),
            DavEndpoint::parse("https://dav.example.com/dav/").unwrap(),
            DavAuth::Bearer {
                token: "token-value".into(),
            },
        )
        .unwrap();
        let err = s.execute(&dav_request()).unwrap_err();
        assert!(
            matches!(err, DavTransportError::AuthRejected { .. }),
            "{err}"
        );
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        assert!(sent.contains("Authorization: Bearer token-value"), "{sent}");
        assert!(!sent.contains("Authorization: Digest"), "{sent}");

        // Digest offered but unusable (SHA-512-256): the
        // error names the algorithm instead of a bare 401.
        let mut s = session(vec![http(
            401,
            &[(
                "WWW-Authenticate",
                "Digest realm=\"dav\", nonce=\"x\", algorithm=SHA-512-256",
            )],
            "",
        )]);
        let err = s.execute(&dav_request()).unwrap_err();
        assert!(err.to_string().contains("SHA-512-256"), "{err}");
        assert!(!err.to_string().contains("secret-value"), "{err}");
    }

    #[test]
    fn digest_response_recomputed_after_redirect() {
        let mut s = CardDavSession::new(
            MockStream::new(vec![
                http(
                    401,
                    &[("WWW-Authenticate", &digest_challenge_header(false))],
                    "",
                ),
                http(301, &[("Location", "/books/personal/")], ""),
                http(207, &[], "ok"),
            ]),
            DavEndpoint::parse("https://dav.example.com/dav/").unwrap(),
            DavAuth::Digest {
                username: "ada".into(),
                password: "secret-value".into(),
            },
        )
        .unwrap();
        assert_eq!(s.execute(&dav_request()).unwrap().body, "ok");
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        // uri= must name the redirected target on the retry,
        // with nc advanced.
        assert!(sent.contains("uri=\"/books\""), "{sent}");
        assert!(sent.contains("uri=\"/books/personal/\""), "{sent}");
        assert!(sent.contains("nc=00000002"), "{sent}");
    }

    #[test]
    fn discovery_chain_normalises_hrefs() {
        let principal = multistatus(
            "<D:response><D:href>/dav/</D:href><D:propstat><D:prop>\
             <D:current-user-principal><D:href>https://dav.example.com/principals/ada/</D:href>\
             </D:current-user-principal></D:prop>\
             <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
            "",
        );
        let home = multistatus(
            "<D:response><D:href>/principals/ada/</D:href><D:propstat><D:prop>\
             <C:addressbook-home-set><D:href>/books/ada/</D:href></C:addressbook-home-set>\
             </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
            "",
        );
        let collections = multistatus(
            "<D:response><D:href>/books/ada/personal/</D:href><D:propstat><D:prop>\
             <D:resourcetype><D:collection/><C:addressbook/></D:resourcetype>\
             <D:displayname>Personal</D:displayname></D:prop>\
             <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
            "",
        );
        let mut s = session(vec![principal, home, collections]);
        let found = s.discover("").unwrap();
        assert_eq!(found.principal_href, "/principals/ada/");
        assert_eq!(found.home_href, "/books/ada/");
        assert_eq!(found.collections.len(), 1);
        assert!(found.collections[0].is_addressbook);
        assert_eq!(found.collections[0].display_name, "Personal");
    }

    #[test]
    fn sync_round_uploads_downloads_and_advances_token() {
        // Local: one new contact to upload. Server: one new
        // contact to download (etag-only listing, body via
        // multiget). Clean round advances the token.
        let mut book = AddressBook::new();
        book.add(contact("local-1", "Local One", "local@example.com"), 100)
            .unwrap();
        let mut state = CardDavState::new("/books/personal/");
        let remote_vcard = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:remote-1\r\n\
                            FN:Remote One\r\nEMAIL:remote@example.com\r\nEND:VCARD";
        let listing = multistatus(
            &card_response("/books/personal/remote-1.vcf", "\"e1\"", None),
            "token-2",
        );
        let multiget = multistatus(
            &card_response("/books/personal/remote-1.vcf", "\"e1\"", Some(remote_vcard)),
            "",
        );
        let put = http(201, &[("ETag", "\"e9\"")], "");
        let mut s = session(vec![listing, multiget, put]);
        let report = s
            .sync_round(&mut book, &mut state, CardDavPlanOptions::default(), 200)
            .unwrap();
        assert_eq!(report.uploaded, 1, "{report:?}");
        assert_eq!(report.downloaded, 1, "{report:?}");
        assert!(report.is_clean(), "{report:?}");
        assert!(report.token_advanced);
        assert_eq!(state.sync_token, "token-2");
        assert!(book.contact("remote-1").is_some());
        assert_eq!(state.entry_by_uid("local-1").unwrap().etag, "\"e9\"");
        assert_eq!(state.entry_by_uid("remote-1").unwrap().etag, "\"e1\"");
        let sent = String::from_utf8_lossy(&s.stream.sent).into_owned();
        assert!(sent.contains("PUT /books/personal/local-1.vcf"), "{sent}");
        assert!(sent.contains("If-None-Match: *"), "{sent}");
        // UI model surfaces the clean status.
        let model = CardDavSyncModel::from_report(&report);
        assert!(model.status.contains("1 uploaded"), "{}", model.status);
        assert!(model.rows.is_empty());
    }

    #[test]
    fn sync_round_conflict_blocks_token_and_invalid_token_falls_back() {
        // Both sides edited since base -> conflict, token held.
        let mut book = AddressBook::new();
        let local = contact("c1", "Local Edit", "c1@example.com");
        book.add(local.clone(), 100).unwrap();
        let mut state = CardDavState::new("/books/personal/");
        state.sync_token = "token-1".into();
        let base_vcard = write_vcards(&[contact("c1", "Base", "c1@example.com")]);
        state.record_synced("c1", "/books/personal/c1.vcf", "\"e1\"", &base_vcard);
        let remote_vcard = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c1\r\n\
                            FN:Remote Edit\r\nEMAIL:c1@example.com\r\nEND:VCARD";
        let listing = multistatus(
            &card_response("/books/personal/c1.vcf", "\"e2\"", Some(remote_vcard)),
            "token-2",
        );
        let mut s = session(vec![listing]);
        let report = s
            .sync_round(&mut book, &mut state, CardDavPlanOptions::default(), 200)
            .unwrap();
        assert_eq!(report.conflicts.len(), 1, "{report:?}");
        assert!(!report.token_advanced);
        assert_eq!(state.sync_token, "token-1", "token held for replay");
        assert_eq!(book.contact("c1").unwrap().display_name, "Local Edit");
        let model = CardDavSyncModel::from_report(&report);
        assert_eq!(model.rows.len(), 1);
        assert!(model.rows[0].needs_review);

        // Invalid token (403) -> full query fallback, clean
        // round clears the token for a fresh initial sync.
        let mut book = AddressBook::new();
        let mut state = CardDavState::new("/books/personal/");
        state.sync_token = "stale".into();
        let refused = http(403, &[], "invalid sync token");
        let full = multistatus("", "");
        let mut s = session(vec![refused, full]);
        let report = s
            .sync_round(&mut book, &mut state, CardDavPlanOptions::default(), 200)
            .unwrap();
        assert!(report.fell_back_to_full_listing);
        assert!(report.token_advanced);
        assert_eq!(state.sync_token, "");
    }
}
