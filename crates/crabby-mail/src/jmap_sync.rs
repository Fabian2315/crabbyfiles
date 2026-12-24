//! Live JMAP sync + submission (Leap-23): the host wiring
//! between the [`crate::jmap`] planning layer and the local
//! store.
//!
//! Honest scope: session discovery (RFC 8620 section 2,
//! well-known URL, HTTPS redirects only), Bearer token or
//! HTTP Basic app-password auth, `Mailbox/get`, initial
//! `Email/query` + `Email/get` sync into the local store,
//! incremental `Email/changes` rounds against the persisted
//! state string (full resync when the server cannot
//! calculate changes), and outbox submission via blob upload
//! + `Email/import` + `EmailSubmission/set` with
//! `onSuccessUpdateEmail` filing into Sent. Sending refuses
//! by name when the session offers no submission capability
//! or no identity/mailbox to file into; it never fakes a
//! sent state.
//!
//! Safety rules:
//! - HTTPS only, everywhere: discovery, redirects, and every
//!   session endpoint. A plaintext or credential-bearing URL
//!   is refused before any bytes move.
//! - After discovery, requests are pinned to the session
//!   object's own endpoints (api/upload/download templates);
//!   a method call can only ever POST to `apiUrl`.
//! - The credential is supplied per cycle by the caller, sent
//!   only as an Authorization header, never persisted, and
//!   scrubbed from every error string. `Debug` is redacted.
//! - Response bodies are capped; a hostile server cannot
//!   exhaust memory. Attachment bodies are not downloaded
//!   during sync (metadata only, like oversized IMAP parts);
//!   blob download is available on the client for the GUI
//!   fetch path.
//! - Real-server proof (a live JMAP provider account) is
//!   owed and not claimed; tests use a scripted transport
//!   with hand-built RFC-shaped fixtures.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};

use crate::jmap::{
    build_request, expand_download_url, expand_event_source_url, expand_upload_url,
    local_folder_for_role, negotiate, parse_changes, parse_email_summary, parse_identity,
    parse_mailbox, parse_quota, parse_response, parse_session, parse_set_result,
    parse_state_change, parse_vacation, plan_email_query, plan_get, plan_set, plan_submission,
    plan_vacation_update, MethodCall, Session, StateChange, CAP_CORE, CAP_MAIL, CAP_QUOTA,
    CAP_SUBMISSION, CAP_VACATION,
};
use crate::protocol::{drain_queue, DrainReport, MailError, SmtpReceipt, SyncReport};
use crate::quota::{MailboxQuota, QuotaResource, QuotaSnapshot};
use crate::{
    base64_encode, jmap_email_id_from_labels, Address, Attachment, Folder, FolderKind,
    FolderStatus, JmapAuthMode, JmapVacation, Json, MailStore, Message, PendingJmapEdit,
};

pub const MAX_JMAP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Initial-sync page size per mailbox (newest first,
/// Leap-24 paging: pages are fetched until the mailbox is
/// exhausted, the per-mailbox cap below is hit, or the
/// caller cancels).
pub const JMAP_SYNC_LIMIT_PER_MAILBOX: u64 = 200;
/// Leap-24: initial-sync cap per mailbox across all pages
/// in one cycle. Hitting it (or cancelling) leaves the
/// Email state unadvanced and reports
/// `initial_sync_incomplete`, so the next cycle continues
/// the initial sync instead of claiming completeness.
pub const JMAP_SYNC_MAX_PER_MAILBOX: u64 = 2000;

/// Leap-24: initial-sync progress, reported after each
/// page. The callback returns `false` to cancel paging
/// (already-imported mail stays; the Email state does not
/// advance past unfetched mail).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JmapSyncProgress {
    pub mailbox_name: String,
    /// Email ids collected for this mailbox so far.
    pub fetched: u64,
    /// Server-reported mailbox total, when it sent one.
    pub total: Option<u64>,
}
const MAX_REDIRECTS: usize = 5;
const MAX_CHANGES_ROUNDS: usize = 20;

// ---------------------------------------------------------------- auth

/// Per-cycle JMAP credential. Never persisted; `Debug`
/// redacted; scrubbed from errors via [`JmapAuth::scrub`].
#[derive(Clone)]
pub enum JmapAuth {
    Bearer(String),
    Basic { username: String, password: String },
}

impl fmt::Debug for JmapAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JmapAuth::Bearer(_) => write!(f, "JmapAuth::Bearer(<redacted>)"),
            JmapAuth::Basic { username, .. } => {
                write!(
                    f,
                    "JmapAuth::Basic {{ username: {username:?}, password: <redacted> }}"
                )
            }
        }
    }
}

impl JmapAuth {
    /// Build from the account's configured mode and the vault
    /// secret (token or app password). An OAuth access token
    /// is always a Bearer token, whatever the mode says.
    pub fn from_secret(
        mode: JmapAuthMode,
        username: &str,
        secret: &str,
        is_oauth: bool,
    ) -> JmapAuth {
        if is_oauth || mode == JmapAuthMode::Bearer {
            JmapAuth::Bearer(secret.to_string())
        } else {
            JmapAuth::Basic {
                username: username.to_string(),
                password: secret.to_string(),
            }
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            JmapAuth::Bearer(_) => "Bearer token",
            JmapAuth::Basic { .. } => "Basic (app password)",
        }
    }

    fn authorization_header(&self) -> Result<String, String> {
        let value = match self {
            JmapAuth::Bearer(token) => {
                if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(
                        "JMAP Bearer token is empty or contains whitespace; refusing to send it"
                            .into(),
                    );
                }
                format!("Bearer {token}")
            }
            JmapAuth::Basic { username, password } => {
                if username.contains(':')
                    || username.chars().any(|c| c.is_control())
                    || password.chars().any(|c| c.is_control())
                {
                    return Err(
                        "JMAP Basic username/password contains control characters; refusing".into(),
                    );
                }
                format!(
                    "Basic {}",
                    base64_encode(format!("{username}:{password}").as_bytes())
                )
            }
        };
        Ok(value)
    }

    /// Remove the secret (and its Basic base64 form) from
    /// server/transport error text before it is shown or
    /// stored.
    pub fn scrub(&self, text: &str) -> String {
        let mut out = text.to_string();
        let secrets: Vec<String> = match self {
            JmapAuth::Bearer(token) => vec![token.clone()],
            JmapAuth::Basic { username, password } => vec![
                password.clone(),
                base64_encode(format!("{username}:{password}").as_bytes()),
            ],
        };
        for secret in secrets {
            if secret.len() >= 4 {
                out = out.replace(&secret, "<redacted>");
            }
        }
        out
    }
}

// ---------------------------------------------------------------- transport

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JmapHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JmapHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl JmapHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Transport seam: production is [`HttpsJmapTransport`];
/// tests use a scripted mock. Implementations must not log
/// the Authorization header.
pub trait JmapTransport {
    fn send(&self, request: &JmapHttpRequest) -> Result<JmapHttpResponse, String>;
}

/// Production transport over the foundation TLS 1.3 client.
/// HTTPS only; there is no plaintext or loopback exception
/// for JMAP (credentials and mail never cross cleartext).
pub struct HttpsJmapTransport;

impl JmapTransport for HttpsJmapTransport {
    fn send(&self, request: &JmapHttpRequest) -> Result<JmapHttpResponse, String> {
        let url = parse_https_url(&request.url)?;
        let host_header = match url.port {
            Some(p) => format!("{}:{p}", url.host),
            None => url.host.clone(),
        };
        let mut raw = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
            request.method, url.path_and_query, host_header
        );
        for (k, v) in &request.headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("refusing header with CR/LF".into());
            }
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str(&format!("Content-Length: {}\r\n\r\n", request.body.len()));
        let mut bytes = raw.into_bytes();
        bytes.extend_from_slice(&request.body);

        let roots = foundation::tls_client::RootStore::system_cached()
            .map_err(|e| format!("loading system trust roots: {e}"))?;
        let mut cfg = foundation::tls_client::TlsConnectConfig::new(roots);
        cfg.alpn = Vec::new();
        cfg.timeout = Some(std::time::Duration::from_secs(30));
        let host = url.host.trim_matches(['[', ']']);
        let mut stream =
            foundation::tls_client::TlsStream::connect(host, url.port.unwrap_or(443), &cfg)
                .map_err(|e| format!("connecting to {}: {e}", url.host))?;
        stream
            .write_all(&bytes)
            .map_err(|e| format!("sending JMAP request: {e}"))?;
        stream.flush().ok();
        let mut response_bytes = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    response_bytes.extend_from_slice(&chunk[..n]);
                    if response_bytes.len() > MAX_JMAP_RESPONSE_BYTES + 65536 {
                        return Err(format!(
                            "JMAP response exceeds the {} MiB cap",
                            MAX_JMAP_RESPONSE_BYTES / (1024 * 1024)
                        ));
                    }
                }
                Err(e) => return Err(format!("reading JMAP response: {e}")),
            }
        }
        parse_http_response(&response_bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsUrl {
    pub host: String,
    pub port: Option<u16>,
    pub path_and_query: String,
}

impl HttpsUrl {
    /// Origin for pinning comparisons (host lowercased,
    /// default port normalized away).
    pub fn origin(&self) -> String {
        match self.port {
            Some(p) if p != 443 => format!("https://{}:{p}", self.host.to_ascii_lowercase()),
            _ => format!("https://{}", self.host.to_ascii_lowercase()),
        }
    }
}

/// Strict HTTPS URL parse: no userinfo, no fragment, no
/// whitespace/control characters, explicit host.
pub fn parse_https_url(url: &str) -> Result<HttpsUrl, String> {
    if url.len() > 8192 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("JMAP URL is too long or contains whitespace".into());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "JMAP URL must start with https:// - plaintext is refused".to_string())?;
    if rest.contains('#') {
        return Err("JMAP URL must not carry a fragment".into());
    }
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("JMAP URL must name a host without embedded credentials".into());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal.
        let end = stripped
            .find(']')
            .ok_or_else(|| "JMAP URL has a malformed IPv6 host".to_string())?;
        let host = format!("[{}]", &stripped[..end]);
        let tail = &stripped[end + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(
                p.parse::<u16>()
                    .map_err(|_| "JMAP URL port is invalid".to_string())?,
            )
        } else {
            return Err("JMAP URL authority is malformed".into());
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (
                h.to_string(),
                Some(
                    p.parse::<u16>()
                        .map_err(|_| "JMAP URL port is invalid".to_string())?,
                ),
            ),
            _ => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err("JMAP URL must name a host".into());
    }
    let path_and_query = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    Ok(HttpsUrl {
        host,
        port,
        path_and_query,
    })
}

/// Resolve a redirect Location against the current URL.
/// HTTPS only: a downgrade or credential-bearing target is
/// refused by name.
fn resolve_redirect(current: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.starts_with("https://") {
        parse_https_url(location)?;
        return Ok(location.to_string());
    }
    if location.contains("://") {
        return Err(format!(
            "JMAP redirect to a non-HTTPS URL refused: {}",
            location.chars().take(80).collect::<String>()
        ));
    }
    let base = parse_https_url(current)?;
    let origin = base.origin();
    if let Some(path) = location.strip_prefix('/') {
        return Ok(format!("{origin}/{path}"));
    }
    // Relative to the current path's directory.
    let dir = match base.path_and_query.rfind('/') {
        Some(i) => &base.path_and_query[..=i],
        None => "/",
    };
    Ok(format!("{origin}{dir}{location}"))
}

fn parse_http_response(raw: &[u8]) -> Result<JmapHttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from JMAP server".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut body = raw[split + 4..].to_vec();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status line {status_line:?}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    if chunked {
        body = decode_chunked(&body)?;
    } else if let Some(len) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        body.truncate(len);
    }
    if body.len() > MAX_JMAP_RESPONSE_BYTES {
        return Err(format!(
            "JMAP response exceeds the {} MiB cap",
            MAX_JMAP_RESPONSE_BYTES / (1024 * 1024)
        ));
    }
    Ok(JmapHttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "malformed chunked JMAP response".to_string())?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "malformed chunk size in JMAP response".to_string())?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("truncated chunked JMAP response".into());
        }
        out.extend_from_slice(&rest[..size]);
        if out.len() > MAX_JMAP_RESPONSE_BYTES {
            return Err("JMAP response exceeds the size cap".into());
        }
        rest = &rest[size + 2..];
    }
}

// ---------------------------------------------------------------- client

/// Authenticated JMAP client over a transport seam. The
/// session object is fetched once per cycle; every later
/// request is pinned to its endpoints.
pub struct JmapClient<'a> {
    transport: &'a dyn JmapTransport,
    auth: JmapAuth,
    session_url: String,
    session: Option<Session>,
}

impl<'a> JmapClient<'a> {
    pub fn new(
        transport: &'a dyn JmapTransport,
        auth: JmapAuth,
        session_url: &str,
    ) -> Result<JmapClient<'a>, String> {
        parse_https_url(session_url)?;
        Ok(JmapClient {
            transport,
            auth,
            session_url: session_url.to_string(),
            session: None,
        })
    }

    fn scrub(&self, text: &str) -> String {
        self.auth.scrub(text)
    }

    fn send_authed(
        &self,
        method: &str,
        url: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<JmapHttpResponse, String> {
        parse_https_url(url)?;
        let mut headers = vec![(
            "Authorization".to_string(),
            self.auth.authorization_header()?,
        )];
        if let Some(ct) = content_type {
            headers.push(("Content-Type".to_string(), ct.to_string()));
        }
        let request = JmapHttpRequest {
            method: method.to_string(),
            url: url.to_string(),
            headers,
            body,
        };
        self.transport.send(&request).map_err(|e| self.scrub(&e))
    }

    /// Fetch and validate the session object, following
    /// HTTPS redirects (the well-known URL commonly redirects
    /// to the provider's real session endpoint; the
    /// credential is re-applied at each hop because the user
    /// pointed discovery at their provider, and a downgrade
    /// is refused). After this, requests pin to the session
    /// endpoints.
    pub fn discover(&mut self) -> Result<&Session, String> {
        let mut url = self.session_url.clone();
        for _ in 0..=MAX_REDIRECTS {
            let response = self.send_authed("GET", &url, None, Vec::new())?;
            match response.status {
                200 => {
                    let session = parse_session(&response.body_text())
                        .map_err(|e| self.scrub(&format!("JMAP session object: {e}")))?;
                    // parse_session already enforces https +
                    // credential-free endpoints; re-check with
                    // the strict parser for pinning.
                    for endpoint in [&session.api_url, &session.upload_url, &session.download_url] {
                        let probe = endpoint
                            .replace("{accountId}", "probe")
                            .replace("{blobId}", "probe")
                            .replace("{name}", "probe")
                            .replace("{type}", "text/plain");
                        parse_https_url(&probe)
                            .map_err(|e| format!("JMAP session endpoint refused: {e}"))?;
                    }
                    self.session = Some(session);
                    return Ok(self.session.as_ref().unwrap());
                }
                301 | 302 | 303 | 307 | 308 => {
                    let location = response
                        .header("location")
                        .ok_or_else(|| "JMAP discovery redirect without Location".to_string())?
                        .to_string();
                    url = resolve_redirect(&url, &location)?;
                }
                401 | 403 => {
                    return Err(format!(
                        "JMAP authentication failed (HTTP {}): the {} was refused; check the token/app password in Account setup",
                        response.status,
                        self.auth.kind_label()
                    ));
                }
                status => {
                    return Err(self.scrub(&format!(
                        "JMAP session discovery failed (HTTP {status}): {}",
                        response.body_text().chars().take(200).collect::<String>()
                    )));
                }
            }
        }
        Err("JMAP session discovery redirected too many times".into())
    }

    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    /// One method-call request, POSTed only to the session
    /// `apiUrl`. Method-level errors surface by type.
    pub fn call(
        &self,
        using: &[&str],
        calls: &[MethodCall],
    ) -> Result<crate::jmap::Response, String> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| "JMAP session not discovered yet".to_string())?;
        let body = build_request(session, using, calls).map_err(|e| e.to_string())?;
        let response = self.send_authed(
            "POST",
            &session.api_url.clone(),
            Some("application/json"),
            body.into_bytes(),
        )?;
        match response.status {
            200 => parse_response(&response.body_text())
                .map_err(|e| self.scrub(&format!("JMAP response: {e}"))),
            401 | 403 => Err(format!(
                "JMAP authentication failed (HTTP {}): the {} was refused",
                response.status,
                self.auth.kind_label()
            )),
            status => Err(self.scrub(&format!(
                "JMAP request failed (HTTP {status}): {}",
                response.body_text().chars().take(200).collect::<String>()
            ))),
        }
    }

    fn call_one(&self, using: &[&str], name: &str, args: Json) -> Result<Json, String> {
        let response = self.call(
            using,
            &[MethodCall {
                name: name.to_string(),
                args,
                call_id: "c0".into(),
            }],
        )?;
        if let Some(kind) = response.error_for("c0") {
            let detail = response
                .for_call("c0")
                .first()
                .and_then(|r| r.args.get("description"))
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            return Err(self.scrub(&format!(
                "JMAP {name} refused ({kind}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            )));
        }
        response
            .for_call("c0")
            .first()
            .map(|r| r.args.clone())
            .ok_or_else(|| format!("JMAP {name} returned no result"))
    }

    /// Upload a blob (raw message for submission) to the
    /// session upload endpoint; returns the blob id.
    pub fn upload_blob(
        &self,
        account_id: &str,
        content_type: &str,
        bytes: &[u8],
    ) -> Result<String, String> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| "JMAP session not discovered yet".to_string())?;
        if session.limits.max_size_upload > 0 && bytes.len() as u64 > session.limits.max_size_upload
        {
            return Err(format!(
                "message is {} bytes, over the server maxSizeUpload {}",
                bytes.len(),
                session.limits.max_size_upload
            ));
        }
        let url = expand_upload_url(&session.upload_url, account_id).map_err(|e| e.to_string())?;
        let response = self.send_authed("POST", &url, Some(content_type), bytes.to_vec())?;
        if response.status != 201 && response.status != 200 {
            return Err(self.scrub(&format!(
                "JMAP blob upload failed (HTTP {}): {}",
                response.status,
                response.body_text().chars().take(200).collect::<String>()
            )));
        }
        let parsed = crate::parse_json(&response.body_text())
            .map_err(|e| format!("JMAP upload response: {e}"))?;
        parsed
            .get("blobId")
            .and_then(Json::as_str)
            .map(str::to_string)
            .ok_or_else(|| "JMAP upload response carried no blobId".to_string())
    }

    /// Download a blob from the session download endpoint
    /// (attachment fetch path).
    pub fn download_blob(
        &self,
        account_id: &str,
        blob_id: &str,
        name: &str,
        mime: &str,
    ) -> Result<Vec<u8>, String> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| "JMAP session not discovered yet".to_string())?;
        let url = expand_download_url(&session.download_url, account_id, blob_id, name, mime)
            .map_err(|e| e.to_string())?;
        let response = self.send_authed("GET", &url, None, Vec::new())?;
        if response.status != 200 {
            return Err(self.scrub(&format!(
                "JMAP blob download failed (HTTP {})",
                response.status
            )));
        }
        Ok(response.body)
    }
}

// ---------------------------------------------------------------- sync

fn label_for_email(email_id: &str) -> String {
    format!("jmap:{email_id}")
}

fn email_id_from_labels(labels: &[String]) -> Option<&str> {
    labels.iter().find_map(|l| l.strip_prefix("jmap:"))
}

/// RFC 3339 UTCDate -> unix seconds, bounded and strict
/// enough for `receivedAt`/`sentAt` (offset forms accepted).
pub fn parse_jmap_date(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes.get(4) != Some(&b'-') || bytes.get(10) != Some(&b'T') {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<i64> { text.get(from..from + len)?.parse().ok() };
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, min, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    // Days since epoch (civil calendar algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let mut unix = days * 86400 + hour * 3600 + min * 60 + sec;
    // Offset suffix: Z or +HH:MM / -HH:MM (fractional seconds
    // may precede it).
    let tail = &text[19..];
    let tail = tail.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if tail == "Z" || tail.is_empty() {
        return Some(unix);
    }
    let sign = match tail.as_bytes().first() {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return None,
    };
    let oh: i64 = tail.get(1..3)?.parse().ok()?;
    let om: i64 = tail.get(4..6)?.parse().ok()?;
    unix -= sign * (oh * 3600 + om * 60);
    Some(unix)
}

const EMAIL_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "preview",
    "hasAttachment",
    "attachments",
    "textBody",
    "htmlBody",
    "bodyValues",
];

/// Map one Email object (summary + body values) into a local
/// message in `folder_id`.
fn message_from_jmap(
    account_id: &str,
    folder_id: &str,
    obj: &Json,
    now_unix: i64,
) -> Result<Message, String> {
    let summary = parse_email_summary(obj).map_err(|e| e.to_string())?;
    let body_values = obj.get("bodyValues").cloned().unwrap_or(Json::Null);
    let body_part = |key: &str| -> String {
        let mut out = String::new();
        if let Some(parts) = obj.get(key).and_then(Json::as_arr) {
            for part in parts {
                if let Some(part_id) = part.get("partId").and_then(Json::as_str) {
                    if let Some(value) = body_values
                        .get(part_id)
                        .and_then(|v| v.get("value"))
                        .and_then(Json::as_str)
                    {
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(value);
                    }
                }
            }
        }
        out
    };
    let body_text = body_part("textBody");
    let html = body_part("htmlBody");
    let attachments = obj
        .get("attachments")
        .and_then(Json::as_arr)
        .map(|items| {
            items
                .iter()
                .map(|a| {
                    Attachment::metadata(
                        a.get("name").and_then(Json::as_str).unwrap_or("attachment"),
                        a.get("type")
                            .and_then(Json::as_str)
                            .unwrap_or("application/octet-stream"),
                        a.get("size").and_then(Json::as_u64).unwrap_or(0),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut labels = vec![label_for_email(&summary.id)];
    // Unknown keywords survive as labels so a later push or
    // filter can still see them; system keywords became flags.
    for kw in &summary.unknown_keywords {
        labels.push(format!("kw:{kw}"));
    }
    // Attachment blob ids ride as labels for the fetch path.
    for blob in &summary.attachment_blob_ids {
        labels.push(format!("jmap-blob:{blob}"));
    }
    Ok(Message {
        id: String::new(),
        account_id: account_id.to_string(),
        folder_id: folder_id.to_string(),
        message_id_header: summary.message_id.first().cloned(),
        in_reply_to: summary.in_reply_to.first().cloned(),
        references: summary.references.clone(),
        from: summary
            .from
            .first()
            .cloned()
            .unwrap_or_else(|| Address::new(Some("Unknown sender"), "unknown@invalid")),
        to: summary.to.clone(),
        cc: summary.cc.clone(),
        bcc: summary.bcc.clone(),
        subject: summary.subject.clone(),
        date_unix: parse_jmap_date(&summary.received_at).unwrap_or(now_unix),
        body_text: if body_text.is_empty() && !summary.preview.is_empty() && html.is_empty() {
            // Preview-only honesty: the server gave no body
            // part; show the preview rather than blank.
            summary.preview.clone()
        } else {
            body_text
        },
        body_html: if html.is_empty() { None } else { Some(html) },
        flags: summary.flags,
        attachments,
        labels,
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

/// Role priority when an email sits in several mailboxes:
/// the local model files a message in exactly one folder.
fn role_priority(role: Option<&str>) -> u8 {
    match role {
        Some("inbox") => 0,
        Some("sent") => 1,
        Some("drafts") => 2,
        Some("archive") => 3,
        Some("spam") | Some("junk") => 4,
        Some("trash") => 5,
        _ => 6,
    }
}

/// One JMAP sync round into the local store. Returns the
/// same report shape as IMAP sync so the GUI session/status
/// surfaces stay transport-agnostic.
pub fn sync_jmap_account(
    store: &mut MailStore,
    account_id: &str,
    transport: &dyn JmapTransport,
    auth: JmapAuth,
    now_unix: i64,
) -> Result<SyncReport, String> {
    sync_jmap_account_with_progress(store, account_id, transport, auth, now_unix, &mut |_| true)
}

/// [`sync_jmap_account`] with initial-sync paging progress
/// and cancellation (Leap-24). The callback runs after
/// each initial-sync page; returning `false` cancels
/// further paging honestly (see [`JmapSyncProgress`]).
pub fn sync_jmap_account_with_progress(
    store: &mut MailStore,
    account_id: &str,
    transport: &dyn JmapTransport,
    auth: JmapAuth,
    now_unix: i64,
    progress: &mut dyn FnMut(&JmapSyncProgress) -> bool,
) -> Result<SyncReport, String> {
    let config = store
        .account(account_id)
        .and_then(|a| a.jmap.clone())
        .ok_or_else(|| format!("account {account_id} has no JMAP configuration"))?;
    let mut client = JmapClient::new(transport, auth, &config.session_url)?;
    let session = client.discover()?.clone();
    let negotiation = negotiate(&session, &[CAP_CORE, CAP_MAIL, CAP_SUBMISSION]);
    if !negotiation.can_read_mail {
        return Err(format!(
            "JMAP server does not offer mail for this account ({}); nothing synced",
            if negotiation.missing.is_empty() {
                "no primary mail account".to_string()
            } else {
                format!("missing {}", negotiation.missing.join(", "))
            }
        ));
    }
    let remote_account = session
        .primary_account(CAP_MAIL)
        .map(|a| a.id.clone())
        .unwrap();
    let mut report = SyncReport::default();

    // --- Mailboxes ---
    let mailbox_args = client.call_one(
        &[CAP_CORE, CAP_MAIL],
        "Mailbox/get",
        plan_get(
            &session,
            &remote_account,
            None,
            Some(&[
                "id",
                "name",
                "parentId",
                "role",
                "sortOrder",
                "totalEmails",
                "unreadEmails",
                "isSubscribed",
            ]),
        )
        .map_err(|e| e.to_string())?,
    )?;
    let mailbox_state = mailbox_args
        .get("state")
        .and_then(Json::as_str)
        .map(str::to_string);
    let mut mailboxes = Vec::new();
    for item in mailbox_args
        .get("list")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
    {
        match parse_mailbox(item) {
            Ok(mb) => mailboxes.push(mb),
            Err(e) => report.folder_errors.push(format!("skipped a mailbox: {e}")),
        }
    }
    report.folders_seen = mailboxes.len();

    // Map remote mailboxes to local folders (role -> system
    // folder; otherwise a custom folder matched by remote id,
    // created on first sight; parent links resolved after).
    let mut folder_by_mailbox: BTreeMap<String, String> = BTreeMap::new();
    let mut role_by_mailbox: BTreeMap<String, Option<String>> = BTreeMap::new();
    for mb in &mailboxes {
        role_by_mailbox.insert(mb.id.clone(), mb.role.clone());
        let kind = mb
            .role
            .as_deref()
            .and_then(local_folder_for_role)
            .and_then(FolderKind::from_str);
        let local_id = if let Some(kind) = kind {
            match store.system_folder(account_id, kind) {
                Some(folder) => folder.id.clone(),
                None => continue,
            }
        } else if let Some(existing) = store
            .folders
            .iter()
            .find(|f| f.account_id == account_id && f.remote_id.as_deref() == Some(&mb.id))
        {
            existing.id.clone()
        } else {
            let id = format!("{account_id}-jmap-{}", mb.id);
            if store.folder(&id).is_none() {
                store.folders.push(Folder {
                    id: id.clone(),
                    account_id: account_id.to_string(),
                    name: if mb.name.is_empty() {
                        "Mailbox".into()
                    } else {
                        mb.name.clone()
                    },
                    kind: FolderKind::Custom,
                    parent_id: None,
                    remote_status: None,
                    remote_id: Some(mb.id.clone()),
                });
                report.folders_created += 1;
            }
            id
        };
        // Refresh name/counts from the server listing.
        if let Some(folder) = store.folders.iter_mut().find(|f| f.id == local_id) {
            folder.remote_id = Some(mb.id.clone());
            if folder.kind == FolderKind::Custom && !mb.name.is_empty() {
                folder.name = mb.name.clone();
            }
            folder.remote_status = Some(FolderStatus {
                messages: Some(mb.total_emails),
                unseen: Some(mb.unread_emails),
                ..FolderStatus::default()
            });
        }
        folder_by_mailbox.insert(mb.id.clone(), local_id);
    }
    // Parent links for custom folders.
    for mb in &mailboxes {
        if let (Some(local), Some(parent_remote)) =
            (folder_by_mailbox.get(&mb.id), mb.parent_id.as_ref())
        {
            if let Some(parent_local) = folder_by_mailbox.get(parent_remote) {
                let (local, parent_local) = (local.clone(), parent_local.clone());
                if local != parent_local {
                    if let Some(folder) = store.folders.iter_mut().find(|f| f.id == local) {
                        if folder.kind == FolderKind::Custom {
                            folder.parent_id = Some(parent_local);
                        }
                    }
                }
            }
        }
    }
    report.folders_synced = folder_by_mailbox.len();
    if let Some(inbox) = mailboxes
        .iter()
        .find(|m| m.role.as_deref() == Some("inbox"))
    {
        report.inbox_exists = inbox.total_emails.min(u64::from(u32::MAX)) as u32;
    }

    // --- Leap-24: mailbox-deletion pruning ---
    // A custom local folder whose remote mailbox the server
    // no longer lists is pruned (the mailbox was deleted on
    // another client). Its messages are reconciled after
    // the Email pull below: copies the pull refiled survive
    // in their new folder, copies with a pending local edit
    // are kept visible in Inbox with the edit still queued,
    // and the rest are removed with the mailbox. A system
    // folder whose role mailbox vanished keeps its local
    // mail and loses only the stale remote mapping.
    let server_mailbox_ids: Vec<String> = mailboxes.iter().map(|m| m.id.clone()).collect();
    let mut pruned_folder_ids: Vec<String> = Vec::new();
    for folder in store
        .folders
        .iter_mut()
        .filter(|f| f.account_id == account_id)
    {
        let Some(remote_id) = folder.remote_id.clone() else {
            continue;
        };
        if server_mailbox_ids.contains(&remote_id) {
            continue;
        }
        if folder.kind == FolderKind::Custom {
            pruned_folder_ids.push(folder.id.clone());
        } else {
            folder.remote_id = None;
            folder.remote_status = None;
        }
    }
    if !pruned_folder_ids.is_empty() {
        report.folders_pruned = pruned_folder_ids.len();
        for folder in store.folders.iter_mut() {
            if folder
                .parent_id
                .as_ref()
                .is_some_and(|parent| pruned_folder_ids.contains(parent))
            {
                folder.parent_id = None;
            }
        }
        store.folders.retain(|f| !pruned_folder_ids.contains(&f.id));
    }

    // --- Leap-24: push local flag/move/delete edits ---
    // Before the pull, so the pull reconciles against the
    // server state that already includes our edits (and a
    // pending destroy cannot resurrect from the pull).
    push_jmap_edits(
        store,
        account_id,
        &client,
        &session,
        &remote_account,
        &mut report,
    );

    // --- Leap-24: VacationResponse fetch + queued push ---
    // Best-effort like quota: a failure is named in the
    // report and a queued update stays queued; mail sync
    // itself does not fail over it.
    sync_jmap_vacation(
        store,
        account_id,
        &client,
        &session,
        &remote_account,
        now_unix,
        &mut report,
    );

    // --- Leap-24: JMAP quota fetch (RFC 9425) ---
    // Best-effort, feeding the same snapshot book the IMAP
    // quota refresh writes, so the accounts quota strip and
    // the mailbox_quota agent verb show server truth for
    // JMAP accounts too.
    match fetch_jmap_quota(
        store,
        account_id,
        &client,
        &session,
        &remote_account,
        now_unix,
    ) {
        Ok(roots) => {
            report.quota_roots_seen = roots;
            report.quota_pressure = store
                .quota
                .worst_pressure(account_id)
                .map(|pressure| pressure.label());
        }
        Err(e) => report.quota_error = Some(e),
    }

    let pick_folder = |mailbox_ids: &[String]| -> Option<String> {
        mailbox_ids
            .iter()
            .filter_map(|id| {
                folder_by_mailbox.get(id).map(|f| {
                    (
                        role_priority(role_by_mailbox.get(id).and_then(|r| r.as_deref())),
                        f.clone(),
                    )
                })
            })
            .min_by_key(|(prio, _)| *prio)
            .map(|(_, f)| f)
    };

    let fetch_emails = |client: &JmapClient, ids: &[String]| -> Result<Vec<Json>, String> {
        let mut out = Vec::new();
        for chunk in ids.chunks(100) {
            let mut args = plan_get(
                &session,
                &remote_account,
                Some(chunk),
                Some(EMAIL_PROPERTIES),
            )
            .map_err(|e| e.to_string())?;
            if let Json::Obj(pairs) = &mut args {
                pairs.push(("fetchTextBodyValues".into(), Json::Bool(true)));
                pairs.push(("fetchHTMLBodyValues".into(), Json::Bool(true)));
                pairs.push(("maxBodyValueBytes".into(), Json::Num(1_048_576.0)));
            }
            let result = client.call_one(&[CAP_CORE, CAP_MAIL], "Email/get", args)?;
            if let Some(list) = result.get("list").and_then(Json::as_arr) {
                out.extend(list.iter().cloned());
            }
        }
        Ok(out)
    };

    let apply_email =
        |store: &mut MailStore, report: &mut SyncReport, obj: &Json| -> Result<(), String> {
            let summary = parse_email_summary(obj).map_err(|e| e.to_string())?;
            // Leap-24: a pending local destroy must not
            // resurrect from the pull while its push is
            // still queued (offline/conflict).
            if store
                .pending_jmap_edits
                .iter()
                .any(|e| e.account_id == account_id && e.destroy && e.email_id == summary.id)
            {
                return Ok(());
            }
            let Some(folder_id) = pick_folder(&summary.mailbox_ids) else {
                return Ok(()); // in no mapped mailbox; not filed locally
            };
            let existing = store.messages.iter().position(|m| {
                m.account_id == account_id
                    && email_id_from_labels(&m.labels) == Some(summary.id.as_str())
            });
            let mut message = message_from_jmap(account_id, &folder_id, obj, now_unix)?;
            match existing {
                Some(index) => {
                    let old = &store.messages[index];
                    let flags_changed = old.flags != message.flags;
                    message.id = old.id.clone();
                    // Preserve local-only labels the server does
                    // not know about (user labels, imap identity
                    // from a previous account type).
                    for label in &old.labels {
                        if !label.starts_with("jmap:")
                            && !label.starts_with("jmap-blob:")
                            && !label.starts_with("kw:")
                            && !message.labels.contains(label)
                        {
                            message.labels.push(label.clone());
                        }
                    }
                    store.messages[index] = message;
                    if flags_changed {
                        report.flags_refreshed += 1;
                    }
                    report.already_present += 1;
                }
                None => {
                    store.add_message(message);
                    report.imported += 1;
                }
            }
            Ok(())
        };

    // --- Emails: incremental changes or initial query ---
    let stored_state = config
        .email_state
        .clone()
        .filter(|_| config.remote_account_id.as_deref() == Some(&remote_account));
    let mut new_email_state: Option<String> = None;
    let mut did_incremental = false;
    if let Some(since) = &stored_state {
        let mut since = since.clone();
        for _ in 0..MAX_CHANGES_ROUNDS {
            let args = crate::jmap::plan_changes(&remote_account, &since, Some(500))
                .map_err(|e| e.to_string())?;
            let result = client.call_one(&[CAP_CORE, CAP_MAIL], "Email/changes", args)?;
            let changes = parse_changes(&result);
            if changes.cannot_calculate {
                break;
            }
            did_incremental = true;
            let mut fetch_ids = changes.created.clone();
            fetch_ids.extend(changes.updated.iter().cloned());
            for obj in fetch_emails(&client, &fetch_ids)? {
                apply_email(store, &mut report, &obj)?;
            }
            for destroyed in &changes.destroyed {
                let before = store.messages.len();
                store.messages.retain(|m| {
                    !(m.account_id == account_id
                        && email_id_from_labels(&m.labels) == Some(destroyed.as_str()))
                });
                report.removed += before - store.messages.len();
            }
            since = changes.new_state.clone();
            new_email_state = Some(changes.new_state);
            if !changes.has_more {
                break;
            }
        }
    }
    if !did_incremental {
        // Initial sync (or cannotCalculateChanges): page
        // newest-first through each mailbox (Leap-24, past
        // the old 200-per-mailbox cap) until it is exhausted,
        // the per-mailbox cap is hit, or the caller cancels.
        // Only a complete initial sync records the Email
        // state; an incomplete one reports so and the next
        // cycle continues paging (already-imported mail is
        // de-duplicated by remote id).
        let mut seen_ids: Vec<String> = Vec::new();
        let mut cancelled = false;
        for mb in &mailboxes {
            if cancelled {
                break;
            }
            if !folder_by_mailbox.contains_key(&mb.id) {
                continue;
            }
            let mut position: i64 = 0;
            let mut fetched: u64 = 0;
            loop {
                let filter = Json::Obj(vec![("inMailbox".into(), Json::Str(mb.id.clone()))]);
                let args = plan_email_query(
                    &session,
                    &remote_account,
                    Some(filter),
                    "receivedAt",
                    false,
                    position,
                    JMAP_SYNC_LIMIT_PER_MAILBOX,
                    false,
                )
                .map_err(|e| e.to_string())?;
                let result = client.call_one(&[CAP_CORE, CAP_MAIL], "Email/query", args)?;
                let total = result.get("total").and_then(Json::as_u64);
                let page: Vec<String> = result
                    .get("ids")
                    .and_then(Json::as_arr)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(Json::as_str)
                    .map(str::to_string)
                    .collect();
                let page_len = page.len() as u64;
                for id in page {
                    if !seen_ids.contains(&id) {
                        seen_ids.push(id);
                    }
                }
                fetched += page_len;
                position += page_len as i64;
                let exhausted =
                    page_len < JMAP_SYNC_LIMIT_PER_MAILBOX || total.is_some_and(|t| fetched >= t);
                if !progress(&JmapSyncProgress {
                    mailbox_name: mb.name.clone(),
                    fetched,
                    total,
                }) && !exhausted
                {
                    cancelled = true;
                    report.initial_sync_incomplete = true;
                    report.folder_errors.push(format!(
                        "initial sync of {:?} cancelled at {fetched} message(s); older mail not fetched yet, sync again to continue",
                        mb.name
                    ));
                    break;
                }
                if exhausted {
                    break;
                }
                if fetched >= JMAP_SYNC_MAX_PER_MAILBOX {
                    report.initial_sync_incomplete = true;
                    report.folder_errors.push(format!(
                        "initial sync of {:?} stopped at the {JMAP_SYNC_MAX_PER_MAILBOX}-per-mailbox cap with more mail on the server; sync again to continue",
                        mb.name
                    ));
                    break;
                }
            }
        }
        if !report.initial_sync_incomplete {
            // Email state via a zero-id get (state is
            // returned on every /get response), recorded
            // only when every mailbox was fully paged.
            let state_args = plan_get(&session, &remote_account, Some(&[]), Some(&["id"]))
                .map_err(|e| e.to_string())?;
            let state_result = client.call_one(&[CAP_CORE, CAP_MAIL], "Email/get", state_args)?;
            new_email_state = state_result
                .get("state")
                .and_then(Json::as_str)
                .map(str::to_string);
        }
        for obj in fetch_emails(&client, &seen_ids)? {
            apply_email(store, &mut report, &obj)?;
        }
    }

    // Leap-24: reconcile messages left in pruned folders
    // (see mailbox-deletion pruning above), then re-apply
    // still-pending local edits over the pulled state.
    if !pruned_folder_ids.is_empty() {
        let inbox_id = store
            .system_folder(account_id, FolderKind::Inbox)
            .map(|f| f.id.clone());
        let protected: Vec<String> = store
            .pending_jmap_edits
            .iter()
            .filter(|e| e.account_id == account_id)
            .map(|e| e.email_id.clone())
            .collect();
        let before = store.messages.len();
        let mut kept_visible = 0usize;
        store.messages.retain_mut(|m| {
            if m.account_id != account_id || !pruned_folder_ids.contains(&m.folder_id) {
                return true;
            }
            let has_pending_edit =
                email_id_from_labels(&m.labels).is_some_and(|id| protected.iter().any(|p| p == id));
            if has_pending_edit {
                if let Some(inbox) = &inbox_id {
                    m.folder_id = inbox.clone();
                    kept_visible += 1;
                    return true;
                }
            }
            false
        });
        report.removed += before - store.messages.len();
        if kept_visible > 0 {
            report.folder_errors.push(format!(
                "{kept_visible} message(s) from a deleted server mailbox kept in Inbox: a local edit for them is still queued"
            ));
        }
    }
    store.reapply_pending_jmap_edits();
    report.jmap_edits_pending = store.pending_jmap_edits_for(account_id).len();

    // Record session facts for the next round + dialog.
    if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
        if let Some(jmap) = &mut acc.jmap {
            jmap.api_url = Some(session.api_url.clone());
            jmap.remote_account_id = Some(remote_account);
            if new_email_state.is_some() {
                jmap.email_state = new_email_state;
            }
            if mailbox_state.is_some() {
                jmap.mailbox_state = mailbox_state;
            }
        }
        acc.sync_state = crate::SyncState::Connected;
    }
    Ok(report)
}

// ---------------------------------------------------------------- push (Leap-24)

/// Outcome classification for one pending edit against the
/// server's current Email object.
enum EditVerdict {
    /// Server already satisfies the edit (or the email is
    /// gone for a destroy): clear it, counted honestly.
    AlreadyApplied(String),
    /// Patch to send in `Email/set` update.
    Patch(Json),
    /// Destroy to send in `Email/set`.
    Destroy,
    /// Keep queued with this named reason.
    Conflict(String),
}

fn classify_edit(store: &MailStore, edit: &PendingJmapEdit, server: Option<&Json>) -> EditVerdict {
    let Some(server) = server else {
        // Email/get notFound: another client destroyed it.
        return if edit.destroy {
            EditVerdict::AlreadyApplied(format!(
                "{} was already deleted on the server",
                edit.email_id
            ))
        } else {
            EditVerdict::AlreadyApplied(format!(
                "{} no longer exists on the server; local edit dropped, the local copy reconciles on pull",
                edit.email_id
            ))
        };
    };
    if edit.destroy {
        return EditVerdict::Destroy;
    }
    let server_keywords: Vec<String> = server
        .get("keywords")
        .and_then(|k| match k {
            Json::Obj(pairs) => Some(
                pairs
                    .iter()
                    .filter(|(_, v)| v.as_bool() == Some(true))
                    .map(|(k, _)| k.clone())
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    let server_mailboxes: Vec<String> = server
        .get("mailboxIds")
        .and_then(|k| match k {
            Json::Obj(pairs) => Some(
                pairs
                    .iter()
                    .filter(|(_, v)| v.as_bool() == Some(true))
                    .map(|(k, _)| k.clone())
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();

    let mut add_keywords: Vec<String> = Vec::new();
    let mut remove_keywords: Vec<String> = Vec::new();
    for kw in &edit.add_keywords {
        if !server_keywords.contains(kw) {
            add_keywords.push(kw.clone());
        }
    }
    for kw in &edit.remove_keywords {
        if server_keywords.contains(kw) {
            remove_keywords.push(kw.clone());
        }
    }

    let mut add_mailboxes: Vec<String> = Vec::new();
    let mut remove_mailboxes: Vec<String> = Vec::new();
    if let Some(dest_folder_id) = &edit.move_to_folder_id {
        let dest_remote = store
            .folder(dest_folder_id)
            .and_then(|f| f.remote_id.clone());
        let Some(dest_remote) = dest_remote else {
            return EditVerdict::Conflict(format!(
                "destination folder {dest_folder_id} has no server mailbox yet; move of {} stays queued",
                edit.email_id
            ));
        };
        let source_remote = edit
            .move_from_folder_id
            .as_deref()
            .and_then(|id| store.folder(id))
            .and_then(|f| f.remote_id.clone());
        let in_dest = server_mailboxes.contains(&dest_remote);
        let in_source = source_remote
            .as_ref()
            .is_some_and(|src| server_mailboxes.contains(src));
        if !in_dest && source_remote.is_some() && !in_source {
            // Another client filed it somewhere else entirely:
            // overwriting that move silently would lose their
            // filing, so the edit stays queued and named.
            return EditVerdict::Conflict(format!(
                "{} was moved to another mailbox on the server; local move stays queued (file it again to override)",
                edit.email_id
            ));
        }
        if !in_dest {
            add_mailboxes.push(dest_remote.clone());
        }
        for mb in &server_mailboxes {
            if *mb != dest_remote {
                remove_mailboxes.push(mb.clone());
            }
        }
    }

    if add_keywords.is_empty()
        && remove_keywords.is_empty()
        && add_mailboxes.is_empty()
        && remove_mailboxes.is_empty()
    {
        return EditVerdict::AlreadyApplied(format!(
            "{} already matches the local edit on the server",
            edit.email_id
        ));
    }
    match crate::jmap::plan_email_patch(
        &add_keywords,
        &remove_keywords,
        &add_mailboxes,
        &remove_mailboxes,
    ) {
        Ok(patch) => EditVerdict::Patch(patch),
        Err(e) => EditVerdict::Conflict(format!("{}: {e}; edit stays queued", edit.email_id)),
    }
}

/// Push queued local flag/move/delete edits via
/// `Email/set` (Leap-24). The server's current objects are
/// fetched first and each edit is classified against them
/// (already-applied, patch, destroy, or named conflict);
/// the set itself carries `ifInState` from that fetch, and
/// a `stateMismatch` race re-fetches and retries once.
/// Per-object refusals and conflicts stay queued with
/// `last_error` set; nothing is reported applied that the
/// server did not accept.
fn push_jmap_edits(
    store: &mut MailStore,
    account_id: &str,
    client: &JmapClient,
    session: &Session,
    remote_account: &str,
    report: &mut SyncReport,
) {
    let edits: Vec<PendingJmapEdit> = store
        .pending_jmap_edits
        .iter()
        .filter(|e| e.account_id == account_id)
        .cloned()
        .collect();
    if edits.is_empty() {
        return;
    }
    let keep_all = |store: &mut MailStore, report: &mut SyncReport, reason: String| {
        for edit in store
            .pending_jmap_edits
            .iter_mut()
            .filter(|e| e.account_id == account_id)
        {
            edit.attempts += 1;
            edit.last_error = Some(reason.clone());
        }
        report.jmap_edit_errors.push(reason);
    };
    if session
        .account(remote_account)
        .is_some_and(|a| a.is_read_only)
    {
        keep_all(
            store,
            report,
            format!(
                "JMAP account is read-only; {} local edit(s) stay queued, not applied",
                edits.len()
            ),
        );
        return;
    }

    let mut remaining: Vec<PendingJmapEdit> = edits;
    for attempt in 0..2 {
        // Fetch current server objects + state.
        let ids: Vec<String> = remaining.iter().map(|e| e.email_id.clone()).collect();
        let mut server_by_id: BTreeMap<String, Json> = BTreeMap::new();
        let mut state: Option<String> = None;
        let mut fetch_error: Option<String> = None;
        for chunk in ids.chunks(100) {
            let args = match plan_get(
                session,
                remote_account,
                Some(chunk),
                Some(&["id", "mailboxIds", "keywords"]),
            ) {
                Ok(args) => args,
                Err(e) => {
                    fetch_error = Some(e.to_string());
                    break;
                }
            };
            match client.call_one(&[CAP_CORE, CAP_MAIL], "Email/get", args) {
                Ok(result) => {
                    state = result
                        .get("state")
                        .and_then(Json::as_str)
                        .map(str::to_string);
                    if let Some(list) = result.get("list").and_then(Json::as_arr) {
                        for obj in list {
                            if let Some(id) = obj.get("id").and_then(Json::as_str) {
                                server_by_id.insert(id.to_string(), obj.clone());
                            }
                        }
                    }
                }
                Err(e) => {
                    fetch_error = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = fetch_error {
            keep_all(
                store,
                report,
                format!("JMAP edit push could not read server state ({e}); edits stay queued"),
            );
            return;
        }

        let mut updates: Vec<(String, Json)> = Vec::new();
        let mut destroys: Vec<String> = Vec::new();
        let mut settled: Vec<String> = Vec::new();
        let mut conflicted: Vec<(String, String)> = Vec::new();
        for edit in &remaining {
            match classify_edit(store, edit, server_by_id.get(&edit.email_id)) {
                EditVerdict::AlreadyApplied(note) => {
                    report.jmap_edits_already_applied += 1;
                    report.jmap_edit_errors.push(note);
                    settled.push(edit.email_id.clone());
                }
                EditVerdict::Patch(patch) => updates.push((edit.email_id.clone(), patch)),
                EditVerdict::Destroy => destroys.push(edit.email_id.clone()),
                EditVerdict::Conflict(reason) => {
                    conflicted.push((edit.email_id.clone(), reason));
                }
            }
        }
        // Conflicts stay queued; settled edits clear now.
        for (email_id, reason) in &conflicted {
            report.jmap_edit_conflicts += 1;
            report.jmap_edit_errors.push(reason.clone());
            if let Some(edit) = store
                .pending_jmap_edits
                .iter_mut()
                .find(|e| e.account_id == account_id && &e.email_id == email_id)
            {
                edit.attempts += 1;
                edit.last_error = Some(reason.clone());
            }
        }
        store
            .pending_jmap_edits
            .retain(|e| !(e.account_id == account_id && settled.contains(&e.email_id)));
        remaining.retain(|e| {
            !settled.contains(&e.email_id) && !conflicted.iter().any(|(id, _)| id == &e.email_id)
        });
        if updates.is_empty() && destroys.is_empty() {
            return;
        }

        // Email/set in bounded chunks, ifInState-guarded.
        let chunk_size = if session.limits.max_objects_in_set > 0 {
            (session.limits.max_objects_in_set as usize).clamp(1, 100)
        } else {
            100
        };
        let mut work: Vec<(Option<(String, Json)>, Option<String>)> = updates
            .into_iter()
            .map(|u| (Some(u), None))
            .chain(destroys.into_iter().map(|d| (None, Some(d))))
            .collect();
        let mut state_mismatch = false;
        while !work.is_empty() {
            let take = chunk_size.min(work.len());
            let chunk: Vec<_> = work.drain(..take).collect();
            let chunk_updates: Vec<(String, Json)> =
                chunk.iter().filter_map(|(u, _)| u.clone()).collect();
            let chunk_destroys: Vec<String> = chunk.iter().filter_map(|(_, d)| d.clone()).collect();
            let args = match plan_set(
                session,
                remote_account,
                state.as_deref(),
                Vec::new(),
                chunk_updates.clone(),
                chunk_destroys.clone(),
            ) {
                Ok(args) => args,
                Err(e) => {
                    keep_all(
                        store,
                        report,
                        format!("JMAP Email/set could not be planned ({e}); edits stay queued"),
                    );
                    return;
                }
            };
            match client.call_one(&[CAP_CORE, CAP_MAIL], "Email/set", args) {
                Ok(result) => {
                    let set = parse_set_result(&result);
                    for (email_id, _) in &chunk_updates {
                        if set.updated.contains(email_id) {
                            report.jmap_edits_pushed += 1;
                            store.pending_jmap_edits.retain(|e| {
                                !(e.account_id == account_id && &e.email_id == email_id)
                            });
                            remaining.retain(|e| &e.email_id != email_id);
                        } else {
                            let kind = set
                                .not_updated
                                .get(email_id)
                                .cloned()
                                .unwrap_or_else(|| "unknown".into());
                            let reason = format!(
                                "JMAP Email/set refused the edit to {email_id} ({kind}); it stays queued"
                            );
                            report.jmap_edit_errors.push(reason.clone());
                            if let Some(edit) = store
                                .pending_jmap_edits
                                .iter_mut()
                                .find(|e| e.account_id == account_id && &e.email_id == email_id)
                            {
                                edit.attempts += 1;
                                edit.last_error = Some(reason);
                            }
                            remaining.retain(|e| &e.email_id != email_id);
                        }
                    }
                    for email_id in &chunk_destroys {
                        if set.destroyed.contains(email_id) {
                            report.jmap_destroys_pushed += 1;
                            store.pending_jmap_edits.retain(|e| {
                                !(e.account_id == account_id && &e.email_id == email_id)
                            });
                            remaining.retain(|e| &e.email_id != email_id);
                        } else {
                            let kind = set
                                .not_destroyed
                                .get(email_id)
                                .cloned()
                                .unwrap_or_else(|| "unknown".into());
                            let reason = format!(
                                "JMAP Email/set refused deleting {email_id} ({kind}); it stays queued"
                            );
                            report.jmap_edit_errors.push(reason.clone());
                            if let Some(edit) = store
                                .pending_jmap_edits
                                .iter_mut()
                                .find(|e| e.account_id == account_id && &e.email_id == email_id)
                            {
                                edit.attempts += 1;
                                edit.last_error = Some(reason);
                            }
                            remaining.retain(|e| &e.email_id != email_id);
                        }
                    }
                }
                Err(e) if e.contains("stateMismatch") && attempt == 0 => {
                    // A concurrent change landed between the
                    // fetch and the set: re-fetch, re-classify
                    // and retry once with the fresh state.
                    state_mismatch = true;
                    break;
                }
                Err(e) => {
                    keep_all(
                        store,
                        report,
                        format!("JMAP Email/set failed ({e}); edits stay queued"),
                    );
                    return;
                }
            }
        }
        if !state_mismatch {
            return;
        }
        if remaining.is_empty() {
            return;
        }
    }
    // Second stateMismatch in a row: named conflict, queued.
    let reason = "JMAP Email/set kept hitting stateMismatch (another client is changing this mailbox); edits stay queued".to_string();
    for edit in store.pending_jmap_edits.iter_mut().filter(|e| {
        e.account_id == account_id && remaining.iter().any(|r| r.email_id == e.email_id)
    }) {
        edit.attempts += 1;
        edit.last_error = Some(reason.clone());
    }
    report.jmap_edit_conflicts += remaining.len();
    report.jmap_edit_errors.push(reason);
}

// ---------------------------------------------------------------- vacation (Leap-24)

/// Fetch the VacationResponse singleton and cache it on
/// the account config. Refuses by name when the session
/// offers no vacation capability.
fn fetch_vacation_with_client(
    store: &mut MailStore,
    account_id: &str,
    client: &JmapClient,
    session: &Session,
    remote_account: &str,
    now_unix: i64,
) -> Result<(JmapVacation, Option<String>), String> {
    if !session.has_capability(CAP_VACATION) {
        return Err(
            "JMAP server offers no VacationResponse capability; vacation reply is unavailable for this account"
                .into(),
        );
    }
    let args = plan_get(
        session,
        remote_account,
        Some(&["singleton".to_string()]),
        None,
    )
    .map_err(|e| e.to_string())?;
    let result = client.call_one(&[CAP_CORE, CAP_VACATION], "VacationResponse/get", args)?;
    let state = result
        .get("state")
        .and_then(Json::as_str)
        .map(str::to_string);
    let vacation = result
        .get("list")
        .and_then(Json::as_arr)
        .and_then(|list| list.first())
        .map(parse_vacation)
        .ok_or_else(|| "JMAP VacationResponse/get returned no singleton".to_string())?;
    if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
        if let Some(jmap) = &mut acc.jmap {
            jmap.vacation = Some(vacation.clone());
            jmap.vacation_state = state.clone();
            jmap.vacation_fetched_unix = Some(now_unix);
        }
    }
    Ok((vacation, state))
}

/// Standalone VacationResponse refresh (GUI dialog open):
/// discovers the session, fetches the singleton and caches
/// it. A queued update is not pushed here; the sync cycle
/// owns pushing, and the dialog shows the queue honestly.
pub fn refresh_jmap_vacation(
    store: &mut MailStore,
    account_id: &str,
    transport: &dyn JmapTransport,
    auth: JmapAuth,
    now_unix: i64,
) -> Result<JmapVacation, String> {
    let config = store
        .account(account_id)
        .and_then(|a| a.jmap.clone())
        .ok_or_else(|| format!("account {account_id} has no JMAP configuration"))?;
    let mut client = JmapClient::new(transport, auth, &config.session_url)?;
    let session = client.discover()?.clone();
    let remote_account = session
        .primary_account(CAP_MAIL)
        .map(|a| a.id.clone())
        .ok_or_else(|| "JMAP session has no primary mail account".to_string())?;
    let (vacation, _) = fetch_vacation_with_client(
        store,
        account_id,
        &client,
        &session,
        &remote_account,
        now_unix,
    )?;
    Ok(vacation)
}

/// Vacation leg of the sync cycle: refresh the cached
/// singleton, then push a queued update with `ifInState`
/// (one re-fetch/retry on `stateMismatch`; already-equal
/// server state clears the queue honestly). Failures are
/// named in the report; the queue is never dropped on a
/// refusal.
fn sync_jmap_vacation(
    store: &mut MailStore,
    account_id: &str,
    client: &JmapClient,
    session: &Session,
    remote_account: &str,
    now_unix: i64,
    report: &mut SyncReport,
) {
    let has_pending = store
        .pending_vacation
        .iter()
        .any(|p| p.account_id == account_id);
    if !session.has_capability(CAP_VACATION) {
        if has_pending {
            let reason = "JMAP server offers no VacationResponse capability; queued vacation reply stays queued, not applied".to_string();
            if let Some(pending) = store
                .pending_vacation
                .iter_mut()
                .find(|p| p.account_id == account_id)
            {
                pending.attempts += 1;
                pending.last_error = Some(reason.clone());
            }
            report.vacation_error = Some(reason);
        }
        return;
    }
    let (server_vacation, mut state) = match fetch_vacation_with_client(
        store,
        account_id,
        client,
        session,
        remote_account,
        now_unix,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            report.vacation_error = Some(e);
            return;
        }
    };
    let Some(pending) = store
        .pending_vacation
        .iter()
        .find(|p| p.account_id == account_id)
        .cloned()
    else {
        return;
    };
    if pending.vacation == server_vacation {
        // Another client (or an earlier cycle whose response
        // was lost) already applied exactly this value.
        store.cancel_pending_vacation(account_id);
        report.vacation_pushed = true;
        return;
    }
    for attempt in 0..2 {
        let args = match plan_vacation_update(
            session,
            remote_account,
            state.as_deref(),
            &pending.vacation,
        ) {
            Ok(args) => args,
            Err(e) => {
                let reason = format!("queued vacation reply refused locally: {e}");
                if let Some(p) = store
                    .pending_vacation
                    .iter_mut()
                    .find(|p| p.account_id == account_id)
                {
                    p.attempts += 1;
                    p.last_error = Some(reason.clone());
                }
                report.vacation_error = Some(reason);
                return;
            }
        };
        match client.call_one(&[CAP_CORE, CAP_VACATION], "VacationResponse/set", args) {
            Ok(result) => {
                let set = parse_set_result(&result);
                if set.updated.contains(&"singleton".to_string()) {
                    store.cancel_pending_vacation(account_id);
                    if let Some(acc) = store.accounts.iter_mut().find(|a| a.id == account_id) {
                        if let Some(jmap) = &mut acc.jmap {
                            jmap.vacation = Some(pending.vacation.clone());
                            jmap.vacation_state = Some(set.new_state.clone());
                            jmap.vacation_fetched_unix = Some(now_unix);
                        }
                    }
                    report.vacation_pushed = true;
                } else {
                    let kind = set
                        .not_updated
                        .get("singleton")
                        .cloned()
                        .unwrap_or_else(|| "unknown".into());
                    let reason = format!(
                        "JMAP VacationResponse/set refused ({kind}); queued vacation reply stays queued"
                    );
                    if let Some(p) = store
                        .pending_vacation
                        .iter_mut()
                        .find(|p| p.account_id == account_id)
                    {
                        p.attempts += 1;
                        p.last_error = Some(reason.clone());
                    }
                    report.vacation_error = Some(reason);
                }
                return;
            }
            Err(e) if e.contains("stateMismatch") && attempt == 0 => {
                match fetch_vacation_with_client(
                    store,
                    account_id,
                    client,
                    session,
                    remote_account,
                    now_unix,
                ) {
                    Ok((fresh, fresh_state)) => {
                        if fresh == pending.vacation {
                            store.cancel_pending_vacation(account_id);
                            report.vacation_pushed = true;
                            return;
                        }
                        state = fresh_state;
                    }
                    Err(e) => {
                        report.vacation_error = Some(e);
                        return;
                    }
                }
            }
            Err(e) => {
                let reason = format!(
                    "JMAP VacationResponse/set failed ({e}); queued vacation reply stays queued"
                );
                if let Some(p) = store
                    .pending_vacation
                    .iter_mut()
                    .find(|p| p.account_id == account_id)
                {
                    p.attempts += 1;
                    p.last_error = Some(reason.clone());
                }
                report.vacation_error = Some(reason);
                return;
            }
        }
    }
}

// ---------------------------------------------------------------- quota (Leap-24)

/// Fetch JMAP quotas (RFC 9425 `Quota/get`) into the
/// shared snapshot book. Returns the number of quota roots
/// recorded; `Ok(0)` when the session offers no quota
/// capability (quota stays unknown, never assumed ok).
/// Unlimited quotas (no hard or soft limit) and quotas for
/// non-Email data types are skipped, not shown as zero.
fn fetch_jmap_quota(
    store: &mut MailStore,
    account_id: &str,
    client: &JmapClient,
    session: &Session,
    remote_account: &str,
    now_unix: i64,
) -> Result<usize, String> {
    if !session.has_capability(CAP_QUOTA) {
        return Ok(0);
    }
    let args = plan_get(session, remote_account, None, None).map_err(|e| e.to_string())?;
    let result = client.call_one(&[CAP_CORE, CAP_QUOTA], "Quota/get", args)?;
    let mut roots: BTreeMap<String, Vec<QuotaResource>> = BTreeMap::new();
    for item in result.get("list").and_then(Json::as_arr).unwrap_or(&[]) {
        let Ok(quota) = parse_quota(item) else {
            continue;
        };
        if !quota.applies_to_email() {
            continue;
        }
        let Some(limit) = quota.limit() else {
            continue; // unlimited: not a zero limit
        };
        let resource_name = match quota.resource_type.as_str() {
            "octets" => "OCTETS".to_string(),
            "count" => "COUNT".to_string(),
            other => other
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(32)
                .collect::<String>()
                .to_ascii_uppercase(),
        };
        if resource_name.is_empty() {
            continue;
        }
        let root = format!(
            "jmap:{}:{}",
            if quota.scope.is_empty() {
                "account"
            } else {
                &quota.scope
            },
            if quota.name.is_empty() {
                &quota.id
            } else {
                &quota.name
            }
        );
        roots.entry(root).or_default().push(QuotaResource {
            name: resource_name,
            usage: quota.used,
            limit,
        });
    }
    let count = roots.len();
    for (root, resources) in roots {
        store.quota.upsert(QuotaSnapshot {
            account_id: account_id.to_string(),
            mailbox: "JMAP".into(),
            quota: MailboxQuota { root, resources },
            fetched_at_unix: now_unix,
        });
    }
    Ok(count)
}

/// Fetch one metadata-only JMAP attachment blob on demand
/// (the GUI click-to-fetch path). The blob id recorded at
/// sync time selects the attachment; size is verified
/// against the stored metadata and the refetch cap, and
/// bytes that fit the local store cap are backfilled.
pub fn fetch_jmap_attachment(
    store: &mut MailStore,
    account_id: &str,
    message_id: &str,
    attachment_index: usize,
    transport: &dyn JmapTransport,
    auth: JmapAuth,
) -> Result<crate::protocol::AttachmentRefetch, String> {
    let config = store
        .account(account_id)
        .and_then(|a| a.jmap.clone())
        .ok_or_else(|| format!("account {account_id} has no JMAP configuration"))?;
    let msg = store
        .message(message_id)
        .filter(|m| m.account_id == account_id)
        .cloned()
        .ok_or_else(|| format!("unknown message {message_id}"))?;
    let att = msg
        .attachments
        .get(attachment_index)
        .cloned()
        .ok_or_else(|| format!("message has no attachment #{attachment_index}"))?;
    if att.has_data() {
        return Err("attachment bytes are already stored locally".into());
    }
    if att.size_bytes > crate::MAX_REFETCH_ATTACHMENT_BYTES as u64 {
        return Err(format!(
            "{} is {} - over the on-demand fetch cap, so it stays metadata only",
            att.filename,
            att.size_label()
        ));
    }
    let blob_id = msg
        .labels
        .iter()
        .filter_map(|l| l.strip_prefix("jmap-blob:"))
        .nth(attachment_index)
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "{} is metadata only and no JMAP blob is recorded for it; sync again, then click to fetch",
                att.filename
            )
        })?;
    let mut client = JmapClient::new(transport, auth, &config.session_url)?;
    let session = client.discover()?.clone();
    let remote_account = session
        .primary_account(CAP_MAIL)
        .map(|a| a.id.clone())
        .ok_or_else(|| "JMAP session has no primary mail account".to_string())?;
    let data = client.download_blob(&remote_account, &blob_id, &att.filename, &att.content_type)?;
    if att.size_bytes > 0 && data.len() as u64 != att.size_bytes {
        return Err(format!(
            "JMAP blob size mismatch for {}: metadata says {} bytes, server sent {}",
            att.filename,
            att.size_bytes,
            data.len()
        ));
    }
    if data.len() <= crate::MAX_STORED_ATTACHMENT_BYTES {
        if let Some(stored) = store
            .message_mut(message_id)
            .and_then(|m| m.attachments.get_mut(attachment_index))
        {
            stored.data = data.clone();
        }
    }
    Ok(crate::protocol::AttachmentRefetch {
        filename: att.filename.clone(),
        content_type: att.content_type.clone(),
        data,
        mime_section: "jmap-blob".into(),
        remote_folder: "JMAP".into(),
        uid: 0,
    })
}

// ---------------------------------------------------------------- submission

/// Drain due outbox entries for a JMAP account via blob
/// upload + `Email/import` + `EmailSubmission/set`.
/// Refuses by name (entries stay queued) when the session
/// offers no submission capability, the account is
/// read-only, or no identity/mailbox can file the sent copy.
pub fn submit_jmap_queued(
    store: &mut MailStore,
    account_id: &str,
    transport: &dyn JmapTransport,
    auth: JmapAuth,
    now_unix: i64,
) -> Result<DrainReport, String> {
    let config = store
        .account(account_id)
        .and_then(|a| a.jmap.clone())
        .ok_or_else(|| format!("account {account_id} has no JMAP configuration"))?;
    let email = store
        .account(account_id)
        .map(|a| a.email.clone())
        .unwrap_or_default();
    let mut client = JmapClient::new(transport, auth, &config.session_url)?;
    let session = client.discover()?.clone();
    if !session.has_capability(CAP_SUBMISSION) {
        return Err(
            "JMAP server offers no EmailSubmission capability; mail stays queued, not sent".into(),
        );
    }
    let remote_account = session
        .primary_account(CAP_MAIL)
        .map(|a| a.id.clone())
        .ok_or_else(|| "JMAP session has no primary mail account; mail stays queued".to_string())?;
    if session
        .account(&remote_account)
        .is_some_and(|a| a.is_read_only)
    {
        return Err("JMAP account is read-only; mail stays queued, not sent".into());
    }

    // Identity + filing mailboxes.
    let identity_args = client.call_one(
        &[CAP_CORE, CAP_SUBMISSION],
        "Identity/get",
        plan_get(&session, &remote_account, None, None).map_err(|e| e.to_string())?,
    )?;
    let identities: Vec<_> = identity_args
        .get("list")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
        .iter()
        .filter_map(|i| parse_identity(i).ok())
        .collect();
    let mailbox_args = client.call_one(
        &[CAP_CORE, CAP_MAIL],
        "Mailbox/get",
        plan_get(&session, &remote_account, None, Some(&["id", "role"]))
            .map_err(|e| e.to_string())?,
    )?;
    let mut drafts_id: Option<String> = None;
    let mut sent_id: Option<String> = None;
    for item in mailbox_args
        .get("list")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
    {
        if let Ok(mb) = parse_mailbox(item) {
            match mb.role.as_deref() {
                Some("drafts") => drafts_id = Some(mb.id),
                Some("sent") => sent_id = Some(mb.id),
                _ => {}
            }
        }
    }
    let import_mailbox = drafts_id
        .clone()
        .or_else(|| sent_id.clone())
        .ok_or_else(|| {
            "JMAP account has no Drafts or Sent mailbox to file into; mail stays queued".to_string()
        })?;

    let client_ref = &client;
    // Leap-24: imported-draft ids learned during the drain,
    // written back onto still-queued entries afterwards so
    // a retry reuses the same server draft.
    let learned_drafts: std::cell::RefCell<Vec<(String, String)>> =
        std::cell::RefCell::new(Vec::new());
    let learned_ref = &learned_drafts;
    let report = drain_queue(&mut store.outbox_queue, account_id, now_unix, |queued| {
        // JMAP EmailSubmission has no DSN/REQUIRETLS/
        // FUTURERELEASE/DELIVERBY/MT-PRIORITY envelope here:
        // refuse by name and keep the mail queued rather
        // than silently dropping requested options.
        if !queued.send_options.is_default() {
            return Err(MailError::Unsupported(format!(
                "JMAP submission cannot honour the requested delivery options ({}); mail stays queued - send via an SMTP account or clear the options",
                queued.send_options.describe()
            )));
        }
        let identity = identities
            .iter()
            .find(|i| i.email.eq_ignore_ascii_case(&queued.envelope_from))
            .or_else(|| {
                identities
                    .iter()
                    .find(|i| i.email.eq_ignore_ascii_case(&email))
            })
            .or_else(|| identities.first())
            .ok_or_else(|| {
                MailError::Unsupported(
                    "JMAP account has no Identity to send as; mail stays queued".into(),
                )
            })?;
        // Leap-24 duplicate-draft mitigation: reuse the
        // server draft from an earlier attempt instead of
        // importing a second copy. Order: the recorded
        // imported id (verified to still exist), then a
        // Drafts search by Message-ID (covers a crash after
        // import but before the id was recorded), then a
        // fresh upload + import.
        let message_id_header = raw_message_id_header(&queued.raw_message);
        let mut email_id: Option<String> = None;
        if let Some(recorded) = &queued.jmap_email_id {
            if jmap_email_exists(client_ref, &session, &remote_account, recorded)
                .map_err(MailError::Protocol)?
            {
                email_id = Some(recorded.clone());
            }
        }
        if email_id.is_none() {
            if let (Some(drafts), Some(mid)) = (&drafts_id, &message_id_header) {
                email_id =
                    find_draft_by_message_id(client_ref, &session, &remote_account, drafts, mid)
                        .map_err(MailError::Protocol)?;
            }
        }
        let email_id = match email_id {
            Some(id) => id,
            None => {
                let blob_id = client_ref
                    .upload_blob(
                        &remote_account,
                        "message/rfc822",
                        queued.raw_message.as_bytes(),
                    )
                    .map_err(MailError::Protocol)?;
                // Import into Drafts (or Sent) as a draft,
                // then submit; onSuccessUpdateEmail files it
                // into Sent and clears $draft.
                let import_obj = Json::Obj(vec![
                    ("blobId".into(), Json::Str(blob_id)),
                    (
                        "mailboxIds".into(),
                        Json::Obj(vec![(import_mailbox.clone(), Json::Bool(true))]),
                    ),
                    (
                        "keywords".into(),
                        Json::Obj(vec![
                            ("$draft".into(), Json::Bool(true)),
                            ("$seen".into(), Json::Bool(true)),
                        ]),
                    ),
                ]);
                // Email/import has its own argument shape
                // (not a /set), built directly.
                let import_result = client_ref
                    .call_one(
                        &[CAP_CORE, CAP_MAIL],
                        "Email/import",
                        Json::Obj(vec![
                            ("accountId".into(), Json::Str(remote_account.clone())),
                            (
                                "emails".into(),
                                Json::Obj(vec![("imported".into(), import_obj)]),
                            ),
                        ]),
                    )
                    .map_err(MailError::Protocol)?;
                let import_set = parse_set_result(&import_result);
                import_set.created.get("imported").cloned().ok_or_else(|| {
                    let kind = import_set
                        .not_created
                        .get("imported")
                        .cloned()
                        .unwrap_or_else(|| "unknown".into());
                    MailError::Server(format!("JMAP Email/import refused ({kind})"))
                })?
            }
        };
        learned_ref
            .borrow_mut()
            .push((queued.id.clone(), email_id.clone()));
        // Leap-24: if this draft was already submitted (an
        // earlier attempt whose response was lost), do not
        // submit it again.
        if jmap_already_submitted(client_ref, &session, &remote_account, &email_id)
            .map_err(MailError::Protocol)?
        {
            return Ok(SmtpReceipt {
                accepted: queued.recipients.clone(),
                rejected: Vec::new(),
                server_reply:
                    "JMAP EmailSubmission already existed for this draft; duplicate submission suppressed"
                        .into(),
                enhanced_code: None,
                body_transport: crate::protocol::SmtpBodyTransport::Data,
                pipelined_envelope: false,
                dsn_requested: false,
                smtputf8_used: false,
                requiretls_requested: false,
                future_release_param: None,
                deliver_by_param: None,
                mt_priority: None,
            });
        }
        let mut submission_args = plan_submission(
            &session,
            &remote_account,
            &identity.id,
            &email_id,
            &queued.envelope_from,
            &queued.recipients,
            None,
        )
        .map_err(|e| MailError::Protocol(e.to_string()))?;
        if let (Json::Obj(pairs), Some(sent)) = (&mut submission_args, &sent_id) {
            let mut patch = vec![
                (format!("mailboxIds/{sent}"), Json::Bool(true)),
                ("keywords/$draft".into(), Json::Null),
            ];
            if let Some(drafts) = &drafts_id {
                if drafts != sent {
                    patch.push((format!("mailboxIds/{drafts}"), Json::Null));
                }
            }
            pairs.push((
                "onSuccessUpdateEmail".into(),
                Json::Obj(vec![("#submission".into(), Json::Obj(patch))]),
            ));
        }
        let submission_result = client_ref
            .call_one(
                &[CAP_CORE, CAP_SUBMISSION],
                "EmailSubmission/set",
                submission_args,
            )
            .map_err(MailError::Protocol)?;
        let submission_set = parse_set_result(&submission_result);
        if submission_set.created.contains_key("submission") {
            Ok(SmtpReceipt {
                accepted: queued.recipients.clone(),
                rejected: Vec::new(),
                server_reply: "JMAP EmailSubmission accepted".into(),
                enhanced_code: None,
                body_transport: crate::protocol::SmtpBodyTransport::Data,
                pipelined_envelope: false,
                dsn_requested: false,
                smtputf8_used: false,
                requiretls_requested: false,
                future_release_param: None,
                deliver_by_param: None,
                mt_priority: None,
            })
        } else {
            let kind = submission_set
                .not_created
                .get("submission")
                .cloned()
                .unwrap_or_else(|| "unknown".into());
            Err(MailError::Server(format!(
                "JMAP EmailSubmission refused ({kind}); mail stays queued"
            )))
        }
    });
    for (queue_id, email_id) in learned_drafts.into_inner() {
        if let Some(entry) = store.outbox_queue.iter_mut().find(|q| q.id == queue_id) {
            entry.jmap_email_id = Some(email_id);
        }
    }
    Ok(report)
}

/// Message-ID header value (without angle brackets) from a
/// raw RFC 5322 message, unfolding continuation lines.
fn raw_message_id_header(raw: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in raw.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(value) = &mut current {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if current.is_some() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("message-id") {
            current = Some(value.trim().to_string());
        }
    }
    let value = current?;
    let value = value
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_string();
    (!value.is_empty() && value.len() <= 998 && !value.chars().any(|c| c.is_control()))
        .then_some(value)
}

/// True when the Email id still exists on the server.
fn jmap_email_exists(
    client: &JmapClient,
    session: &Session,
    remote_account: &str,
    email_id: &str,
) -> Result<bool, String> {
    let args = plan_get(
        session,
        remote_account,
        Some(&[email_id.to_string()]),
        Some(&["id"]),
    )
    .map_err(|e| e.to_string())?;
    let result = client.call_one(&[CAP_CORE, CAP_MAIL], "Email/get", args)?;
    Ok(result
        .get("list")
        .and_then(Json::as_arr)
        .is_some_and(|list| !list.is_empty()))
}

/// Find an existing Drafts copy by Message-ID (Leap-24
/// duplicate-draft mitigation). The header filter is a
/// substring match server-side, so candidates are verified
/// against their exact `messageId` before reuse.
fn find_draft_by_message_id(
    client: &JmapClient,
    session: &Session,
    remote_account: &str,
    drafts_mailbox: &str,
    message_id: &str,
) -> Result<Option<String>, String> {
    let filter = Json::Obj(vec![
        ("inMailbox".into(), Json::Str(drafts_mailbox.to_string())),
        (
            "header".into(),
            Json::Arr(vec![
                Json::Str("Message-ID".into()),
                Json::Str(message_id.to_string()),
            ]),
        ),
    ]);
    let args = plan_email_query(
        session,
        remote_account,
        Some(filter),
        "receivedAt",
        false,
        0,
        10,
        false,
    )
    .map_err(|e| e.to_string())?;
    let result = client.call_one(&[CAP_CORE, CAP_MAIL], "Email/query", args)?;
    let ids: Vec<String> = result
        .get("ids")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect();
    if ids.is_empty() {
        return Ok(None);
    }
    let args = plan_get(
        session,
        remote_account,
        Some(&ids),
        Some(&["id", "messageId"]),
    )
    .map_err(|e| e.to_string())?;
    let result = client.call_one(&[CAP_CORE, CAP_MAIL], "Email/get", args)?;
    for obj in result.get("list").and_then(Json::as_arr).unwrap_or(&[]) {
        let matches = obj
            .get("messageId")
            .and_then(Json::as_arr)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Json::as_str)
                    .any(|mid| mid.trim_matches(['<', '>']) == message_id)
            });
        if matches {
            if let Some(id) = obj.get("id").and_then(Json::as_str) {
                return Ok(Some(id.to_string()));
            }
        }
    }
    Ok(None)
}

/// True when a non-canceled EmailSubmission already exists
/// for this draft (Leap-24: never submit the same draft
/// twice after a lost response).
fn jmap_already_submitted(
    client: &JmapClient,
    session: &Session,
    remote_account: &str,
    email_id: &str,
) -> Result<bool, String> {
    let query_args = Json::Obj(vec![
        ("accountId".into(), Json::Str(remote_account.to_string())),
        (
            "filter".into(),
            Json::Obj(vec![(
                "emailIds".into(),
                Json::Arr(vec![Json::Str(email_id.to_string())]),
            )]),
        ),
        ("limit".into(), Json::Num(10.0)),
    ]);
    let result = client.call_one(
        &[CAP_CORE, CAP_SUBMISSION],
        "EmailSubmission/query",
        query_args,
    )?;
    let ids: Vec<String> = result
        .get("ids")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect();
    if ids.is_empty() {
        return Ok(false);
    }
    let args = plan_get(
        session,
        remote_account,
        Some(&ids),
        Some(&["id", "undoStatus"]),
    )
    .map_err(|e| e.to_string())?;
    let result = client.call_one(&[CAP_CORE, CAP_SUBMISSION], "EmailSubmission/get", args)?;
    Ok(result
        .get("list")
        .and_then(Json::as_arr)
        .unwrap_or(&[])
        .iter()
        .any(|obj| {
            obj.get("undoStatus")
                .and_then(Json::as_str)
                .is_some_and(|status| status != "canceled")
        }))
}

// ---------------------------------------------------------------- push / EventSource (Leap-24)

/// One Server-Sent Events frame from the JMAP event
/// source (RFC 8620 section 7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
}

/// Incremental SSE parser: drains complete frames from
/// `buffer`, leaving a partial frame for the next chunk.
/// Comment lines (`: ping`) and unknown fields are
/// ignored; multi-line `data:` joins with newlines.
pub fn parse_sse_chunk(buffer: &mut String) -> Vec<SseEvent> {
    let mut events = Vec::new();
    loop {
        // Frame boundary: blank line, LF or CRLF.
        let boundary = buffer
            .find("\n\n")
            .map(|i| (i, 2))
            .into_iter()
            .chain(buffer.find("\r\n\r\n").map(|i| (i, 4)))
            .min_by_key(|(i, _)| *i);
        let Some((index, len)) = boundary else {
            break;
        };
        let frame: String = buffer.drain(..index + len).collect();
        let mut event = "message".to_string();
        let mut data_lines: Vec<String> = Vec::new();
        for line in frame.lines() {
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            let (field, value) = match line.split_once(':') {
                Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
                None => (line, ""),
            };
            match field {
                "event" => event = value.to_string(),
                "data" => data_lines.push(value.to_string()),
                _ => {}
            }
        }
        if !data_lines.is_empty() {
            events.push(SseEvent {
                event,
                data: data_lines.join("\n"),
            });
        }
    }
    events
}

/// Streaming transport seam for the event source: opens a
/// long-lived HTTPS GET and returns the response body as a
/// reader. Implementations must not log the Authorization
/// header and must refuse non-HTTPS URLs.
pub trait JmapEventTransport {
    fn open(&self, url: &str, auth: &JmapAuth) -> Result<Box<dyn Read + Send>, String>;
}

/// Production event transport over the foundation TLS 1.3
/// client. The read timeout (45s) exceeds the requested
/// 30s server ping, so a silent dead connection surfaces
/// as a failure instead of hanging forever, and a stop
/// request is honoured within one timeout at worst.
pub struct HttpsJmapEventTransport;

struct EventStreamReader {
    stream: foundation::tls_client::TlsStream,
    buffered: std::io::Cursor<Vec<u8>>,
}

impl Read for EventStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.buffered.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        self.stream.read(buf)
    }
}

impl JmapEventTransport for HttpsJmapEventTransport {
    fn open(&self, url: &str, auth: &JmapAuth) -> Result<Box<dyn Read + Send>, String> {
        let parsed = parse_https_url(url)?;
        let host_header = match parsed.port {
            Some(p) => format!("{}:{p}", parsed.host),
            None => parsed.host.clone(),
        };
        let raw = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: text/event-stream\r\nAuthorization: {}\r\nConnection: close\r\n\r\n",
            parsed.path_and_query,
            host_header,
            auth.authorization_header()?
        );
        let roots = foundation::tls_client::RootStore::system_cached()
            .map_err(|e| format!("loading system trust roots: {e}"))?;
        let mut cfg = foundation::tls_client::TlsConnectConfig::new(roots);
        cfg.alpn = Vec::new();
        cfg.timeout = Some(std::time::Duration::from_secs(45));
        let host = parsed.host.trim_matches(['[', ']']);
        let mut stream =
            foundation::tls_client::TlsStream::connect(host, parsed.port.unwrap_or(443), &cfg)
                .map_err(|e| auth.scrub(&format!("connecting to {}: {e}", parsed.host)))?;
        stream
            .write_all(raw.as_bytes())
            .map_err(|e| format!("sending JMAP event-source request: {e}"))?;
        stream.flush().ok();
        // Read headers (bounded) before handing the body to
        // the watch loop.
        let mut head = Vec::new();
        let mut chunk = [0u8; 4096];
        let split = loop {
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if head.len() > 65536 {
                return Err("JMAP event-source headers exceed the size cap".into());
            }
            match stream.read(&mut chunk) {
                Ok(0) => return Err("JMAP event source closed before headers".into()),
                Ok(n) => head.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(format!("reading JMAP event-source headers: {e}")),
            }
        };
        let head_text = String::from_utf8_lossy(&head[..split]).into_owned();
        let status: u16 = head_text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "malformed HTTP response from JMAP event source".to_string())?;
        if status != 200 {
            return Err(auth.scrub(&format!("JMAP event source refused (HTTP {status})")));
        }
        let is_event_stream = head_text.lines().any(|line| {
            line.to_ascii_lowercase().starts_with("content-type:")
                && line.to_ascii_lowercase().contains("text/event-stream")
        });
        if !is_event_stream {
            return Err(
                "JMAP event source did not answer text/event-stream; refusing to watch it".into(),
            );
        }
        Ok(Box::new(EventStreamReader {
            stream,
            buffered: std::io::Cursor::new(head[split + 4..].to_vec()),
        }))
    }
}

/// How one JMAP event-watch round ended (mirrors the IMAP
/// IDLE session outcomes so the GUI can label both).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JmapWatchOutcome {
    /// A StateChange for Email/Mailbox arrived: resync.
    Resync,
    /// Push is not honestly supportable for this account
    /// (named reason); the caller polls instead.
    Unsupported(String),
    /// The caller asked to stop.
    Stopped,
    /// Connection/stream failure (secret-scrubbed); the
    /// caller backs off and reconnects, polling meanwhile.
    Failed(String),
}

/// One JMAP push round (Leap-24): discover the session,
/// open its declared `eventSourceUrl` (HTTPS only, pinned
/// to the session object like every other endpoint), and
/// wait for a StateChange touching Email/Mailbox.
/// `on_watching` fires once the stream is open. A session
/// without a usable event source is `Unsupported` by name
/// so the GUI can fall back to labelled polling instead of
/// pretending push works.
pub fn run_jmap_event_watch(
    http: &dyn JmapTransport,
    events: &dyn JmapEventTransport,
    auth: JmapAuth,
    session_url: &str,
    stop: &std::sync::atomic::AtomicBool,
    on_watching: &mut dyn FnMut(),
) -> JmapWatchOutcome {
    use std::sync::atomic::Ordering;
    let mut client = match JmapClient::new(http, auth.clone(), session_url) {
        Ok(client) => client,
        Err(e) => return JmapWatchOutcome::Unsupported(e),
    };
    let session = match client.discover() {
        Ok(session) => session.clone(),
        Err(e) => return JmapWatchOutcome::Failed(e),
    };
    if session.event_source_url.trim().is_empty() {
        return JmapWatchOutcome::Unsupported(
            "JMAP session offers no eventSourceUrl; polling instead of push".into(),
        );
    }
    let url =
        match expand_event_source_url(&session.event_source_url, &["Email", "Mailbox"], "no", 30) {
            Ok(url) => url,
            Err(e) => {
                return JmapWatchOutcome::Unsupported(format!(
                    "JMAP eventSourceUrl is unusable ({e}); polling instead of push"
                ))
            }
        };
    if let Err(e) = parse_https_url(&url) {
        return JmapWatchOutcome::Unsupported(format!(
            "JMAP eventSourceUrl refused ({e}); polling instead of push"
        ));
    }
    let remote_account = session
        .primary_account(CAP_MAIL)
        .map(|a| a.id.clone())
        .unwrap_or_default();
    let mut reader = match events.open(&url, &auth) {
        Ok(reader) => reader,
        Err(e) => return JmapWatchOutcome::Failed(auth.scrub(&e)),
    };
    on_watching();
    let mut buffer = String::new();
    let mut chunk = [0u8; 8192];
    loop {
        if stop.load(Ordering::Relaxed) {
            return JmapWatchOutcome::Stopped;
        }
        match reader.read(&mut chunk) {
            Ok(0) => return JmapWatchOutcome::Failed("JMAP event source closed the stream".into()),
            Ok(n) => {
                buffer.push_str(&String::from_utf8_lossy(&chunk[..n]));
                if buffer.len() > MAX_JMAP_RESPONSE_BYTES {
                    return JmapWatchOutcome::Failed(
                        "JMAP event source sent an oversized frame; disconnecting".into(),
                    );
                }
                for event in parse_sse_chunk(&mut buffer) {
                    if event.event == "state" || event.data.contains("\"StateChange\"") {
                        if let Ok(change) = parse_state_change(&event.data) {
                            if remote_account.is_empty() || change.needs_mail_sync(&remote_account)
                            {
                                return JmapWatchOutcome::Resync;
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    return JmapWatchOutcome::Stopped;
                }
                return JmapWatchOutcome::Failed(
                    auth.scrub(&format!("JMAP event source read failed: {e}")),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const SESSION_JSON: &str = r#"{
      "capabilities": {
        "urn:ietf:params:jmap:core": {"maxSizeUpload": 50000000, "maxConcurrentUpload": 4,
          "maxSizeRequest": 10000000, "maxConcurrentRequests": 4, "maxCallsInRequest": 16,
          "maxObjectsInGet": 500, "maxObjectsInSet": 500,
          "collationAlgorithms": ["i;ascii-numeric"]},
        "urn:ietf:params:jmap:mail": {},
        "urn:ietf:params:jmap:submission": {}
      },
      "accounts": {"A1": {"name": "demo@example.com", "isPersonal": true, "isReadOnly": false,
        "accountCapabilities": {
          "urn:ietf:params:jmap:mail": {"emailQuerySortOptions": ["receivedAt"]},
          "urn:ietf:params:jmap:submission": {}}}},
      "primaryAccounts": {"urn:ietf:params:jmap:mail": "A1", "urn:ietf:params:jmap:submission": "A1"},
      "username": "demo@example.com",
      "apiUrl": "https://jmap.example.com/api/",
      "downloadUrl": "https://jmap.example.com/download/{accountId}/{blobId}/{name}?type={type}",
      "uploadUrl": "https://jmap.example.com/upload/{accountId}/",
      "eventSourceUrl": "https://jmap.example.com/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
      "state": "sess1"
    }"#;

    fn response(status: u16, body: &str) -> JmapHttpResponse {
        JmapHttpResponse {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    fn method_response(name: &str, args: &str) -> String {
        format!(r#"{{"methodResponses":[["{name}",{args},"c0"]],"sessionState":"sess1"}}"#)
    }

    /// Scripted transport: routes by URL + method name in the
    /// request body, records every request for pinning/auth
    /// assertions.
    struct Scripted {
        routes: Vec<(String, JmapHttpResponse)>,
        seen: RefCell<Vec<JmapHttpRequest>>,
    }
    impl Scripted {
        fn new(routes: Vec<(&str, JmapHttpResponse)>) -> Scripted {
            Scripted {
                routes: routes
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
                seen: RefCell::new(Vec::new()),
            }
        }
    }
    impl JmapTransport for Scripted {
        fn send(&self, request: &JmapHttpRequest) -> Result<JmapHttpResponse, String> {
            self.seen.borrow_mut().push(request.clone());
            let body = String::from_utf8_lossy(&request.body).into_owned();
            for (key, resp) in &self.routes {
                if request.url.contains(key) || body.contains(key) {
                    return Ok(resp.clone());
                }
            }
            Err(format!(
                "no scripted route for {} {}",
                request.method, request.url
            ))
        }
    }

    fn store_with_jmap() -> (MailStore, String) {
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@example.com");
        store.accounts[0].jmap = Some(crate::JmapAccountConfig::new(
            "https://example.com/.well-known/jmap",
            "demo@example.com",
            JmapAuthMode::Bearer,
        ));
        (store, acc)
    }

    const MAILBOXES: &str = r#"{"accountId":"A1","state":"mb1","list":[
      {"id":"mb-inbox","name":"Inbox","parentId":null,"role":"inbox","sortOrder":1,"totalEmails":2,"unreadEmails":1,"isSubscribed":true},
      {"id":"mb-sent","name":"Sent","parentId":null,"role":"sent","sortOrder":2,"totalEmails":0,"unreadEmails":0,"isSubscribed":true},
      {"id":"mb-drafts","name":"Drafts","parentId":null,"role":"drafts","sortOrder":3,"totalEmails":0,"unreadEmails":0,"isSubscribed":true},
      {"id":"mb-proj","name":"Projects","parentId":null,"role":null,"sortOrder":9,"totalEmails":1,"unreadEmails":0,"isSubscribed":true}
    ],"notFound":[]}"#;

    const EMAIL_1: &str = r#"{"id":"e1","blobId":"b1","threadId":"t1",
      "mailboxIds":{"mb-inbox":true},"keywords":{"$seen":true,"custom-kw":true},
      "size":1234,"receivedAt":"2026-12-18T10:00:00Z",
      "messageId":["m1@example.com"],"inReplyTo":[],"references":[],
      "from":[{"name":"Alice","email":"alice@example.com"}],
      "to":[{"name":null,"email":"demo@example.com"}],"cc":[],"bcc":[],
      "subject":"Hello JMAP","preview":"hi there","hasAttachment":true,
      "attachments":[{"blobId":"att1","name":"spec.pdf","type":"application/pdf","size":42}],
      "textBody":[{"partId":"1","type":"text/plain"}],
      "htmlBody":[{"partId":"2","type":"text/html"}],
      "bodyValues":{"1":{"value":"hi there\nbody","isTruncated":false},
                    "2":{"value":"<p>hi there</p>","isTruncated":false}}}"#;

    #[test]
    fn discovery_redirects_https_only_and_pins_api() {
        let transport = Scripted::new(vec![
            (
                "example.com/.well-known/jmap",
                JmapHttpResponse {
                    status: 308,
                    headers: vec![("location".into(), "https://jmap.example.com/session".into())],
                    body: Vec::new(),
                },
            ),
            ("jmap.example.com/session", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "Email/query",
                response(
                    200,
                    &method_response(
                        "Email/query",
                        r#"{"accountId":"A1","queryState":"q1","ids":["e1"],"total":1}"#,
                    ),
                ),
            ),
            (
                "Email/get",
                response(
                    200,
                    &method_response(
                        "Email/get",
                        &format!(
                            r#"{{"accountId":"A1","state":"es1","list":[{EMAIL_1}],"notFound":[]}}"#
                        ),
                    ),
                ),
            ),
        ]);
        let (mut store, acc) = store_with_jmap();
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok-secret-123".into()),
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(report.imported, 1);
        assert_eq!(report.folders_seen, 4);
        let msg = store
            .messages
            .iter()
            .find(|m| m.subject == "Hello JMAP")
            .expect("synced message");
        assert!(msg.flags.read);
        assert!(msg.labels.iter().any(|l| l == "jmap:e1"));
        assert!(msg.labels.iter().any(|l| l == "kw:custom-kw"));
        assert!(msg.labels.iter().any(|l| l == "jmap-blob:att1"));
        assert_eq!(msg.body_text, "hi there\nbody");
        assert_eq!(msg.attachments.len(), 1);
        assert!(!msg.attachments[0].has_data());
        // Custom mailbox became a local folder with remote id.
        assert!(store
            .folders
            .iter()
            .any(|f| f.name == "Projects" && f.remote_id.as_deref() == Some("mb-proj")));
        // State recorded for incremental rounds.
        let cfg = store.accounts[0].jmap.as_ref().unwrap();
        assert_eq!(cfg.email_state.as_deref(), Some("es1"));
        assert_eq!(cfg.remote_account_id.as_deref(), Some("A1"));
        // Every request carried the Bearer header and stayed
        // on https; method calls pinned to apiUrl.
        for req in transport.seen.borrow().iter() {
            assert!(req.url.starts_with("https://"), "{}", req.url);
            assert!(req
                .headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Bearer tok-secret-123"));
            if req.method == "POST" {
                assert_eq!(req.url, "https://jmap.example.com/api/");
            }
        }
    }

    #[test]
    fn incremental_changes_update_and_destroy() {
        let (mut store, acc) = store_with_jmap();
        store.accounts[0].jmap.as_mut().unwrap().remote_account_id = Some("A1".into());
        store.accounts[0].jmap.as_mut().unwrap().email_state = Some("es1".into());
        // Seed a local copy of e1 and a doomed e2.
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        for (id, subject) in [("e1", "old"), ("e2", "doomed")] {
            let mut msg =
                crate::parse_mime_message("From: a@example.com\r\nSubject: x\r\n\r\nbody\r\n")
                    .into_message(&acc, &inbox, 1_700_000_000);
            msg.subject = subject.into();
            msg.labels = vec![label_for_email(id)];
            store.add_message(msg);
        }
        let updated = EMAIL_1.replace("Hello JMAP", "Hello updated");
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "Email/changes",
                response(
                    200,
                    &method_response(
                        "Email/changes",
                        r#"{"accountId":"A1","oldState":"es1","newState":"es2","hasMoreChanges":false,"created":[],"updated":["e1"],"destroyed":["e2"]}"#,
                    ),
                ),
            ),
            (
                "Email/get",
                response(
                    200,
                    &method_response(
                        "Email/get",
                        &format!(
                            r#"{{"accountId":"A1","state":"es2","list":[{updated}],"notFound":[]}}"#
                        ),
                    ),
                ),
            ),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.removed, 1);
        assert!(store.messages.iter().all(|m| m.subject != "doomed"));
        assert!(store.messages.iter().any(|m| m.subject == "Hello updated"));
        assert_eq!(
            store.accounts[0]
                .jmap
                .as_ref()
                .unwrap()
                .email_state
                .as_deref(),
            Some("es2")
        );
    }

    #[test]
    fn auth_failure_and_downgrade_refused_without_leaking_secret() {
        // 401 with the secret echoed by a hostile server.
        let transport = Scripted::new(vec![(
            "example.com/.well-known/jmap",
            response(401, "bad token tok-secret-123"),
        )]);
        let (mut store, acc) = store_with_jmap();
        let err = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok-secret-123".into()),
            1_700_000_000,
        )
        .unwrap_err();
        assert!(err.contains("authentication failed"), "{err}");
        assert!(!err.contains("tok-secret-123"), "{err}");

        // Redirect downgrade to http is refused by name.
        let transport = Scripted::new(vec![(
            "example.com/.well-known/jmap",
            JmapHttpResponse {
                status: 302,
                headers: vec![("location".into(), "http://jmap.example.com/session".into())],
                body: Vec::new(),
            },
        )]);
        let err = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok-secret-123".into()),
            1_700_000_000,
        )
        .unwrap_err();
        assert!(err.contains("non-HTTPS"), "{err}");

        // Basic auth header shape + scrub of base64 form.
        let auth = JmapAuth::Basic {
            username: "demo@example.com".into(),
            password: "app-pw-456".into(),
        };
        let header = auth.authorization_header().unwrap();
        assert!(header.starts_with("Basic "));
        let scrubbed = auth.scrub(&format!("echo {header} app-pw-456"));
        assert!(!scrubbed.contains("app-pw-456"), "{scrubbed}");
        assert!(!format!("{auth:?}").contains("app-pw-456"));
    }

    #[test]
    fn submission_uploads_imports_and_submits() {
        let (mut store, acc) = store_with_jmap();
        store.outbox_queue.push(crate::QueuedMessage {
            id: "q1".into(),
            account_id: acc.clone(),
            draft_id: "d1".into(),
            envelope_from: "demo@example.com".into(),
            recipients: vec!["alice@example.com".into()],
            raw_message:
                "From: demo@example.com\r\nTo: alice@example.com\r\nSubject: Hi\r\n\r\nbody\r\n"
                    .into(),
            queued_unix: 1_700_000_000,
            attempts: 0,
            next_attempt_unix: 1_700_000_000,
            state: crate::QueueState::Queued,
            last_error: None,
            jmap_email_id: None,
            send_options: Default::default(),
        });
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Identity/get",
                response(
                    200,
                    &method_response(
                        "Identity/get",
                        r#"{"accountId":"A1","state":"i1","list":[{"id":"id1","name":"Demo","email":"demo@example.com"}],"notFound":[]}"#,
                    ),
                ),
            ),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "/upload/",
                response(
                    201,
                    r#"{"accountId":"A1","blobId":"blob9","type":"message/rfc822","size":10}"#,
                ),
            ),
            (
                "Email/import",
                response(
                    200,
                    &method_response(
                        "Email/import",
                        r#"{"accountId":"A1","oldState":"es1","newState":"es2","created":{"imported":{"id":"e9","blobId":"blob9","threadId":"t9","size":10}},"notCreated":{}}"#,
                    ),
                ),
            ),
            (
                "EmailSubmission/query",
                response(
                    200,
                    &method_response(
                        "EmailSubmission/query",
                        r#"{"accountId":"A1","queryState":"qs1","ids":[],"total":0}"#,
                    ),
                ),
            ),
            (
                "EmailSubmission/set",
                response(
                    200,
                    &method_response(
                        "EmailSubmission/set",
                        r#"{"accountId":"A1","oldState":"ss1","newState":"ss2","created":{"submission":{"id":"sub1"}},"notCreated":{}}"#,
                    ),
                ),
            ),
        ]);
        let report = submit_jmap_queued(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.sent_ids, vec!["q1".to_string()]);
        assert!(store.outbox_queue.is_empty());
        // Submission carried onSuccessUpdateEmail filing.
        let submission = transport
            .seen
            .borrow()
            .iter()
            .find(|r| String::from_utf8_lossy(&r.body).contains("EmailSubmission/set"))
            .expect("submission request")
            .clone();
        let body = String::from_utf8_lossy(&submission.body).into_owned();
        assert!(body.contains("onSuccessUpdateEmail"), "{body}");
        assert!(body.contains("mailboxIds/mb-sent"), "{body}");
        assert!(body.contains("alice@example.com"), "{body}");
    }

    #[test]
    fn submission_refuses_by_name_without_capability() {
        let no_submission = SESSION_JSON.replace(
            r#""urn:ietf:params:jmap:submission": {}"#,
            r#""urn:example:other": {}"#,
        );
        let (mut store, acc) = store_with_jmap();
        store.outbox_queue.push(crate::QueuedMessage {
            id: "q1".into(),
            account_id: acc.clone(),
            draft_id: "d1".into(),
            envelope_from: "demo@example.com".into(),
            recipients: vec!["alice@example.com".into()],
            raw_message: "From: demo@example.com\r\n\r\nbody\r\n".into(),
            queued_unix: 1_700_000_000,
            attempts: 0,
            next_attempt_unix: 1_700_000_000,
            state: crate::QueueState::Queued,
            last_error: None,
            jmap_email_id: None,
            send_options: Default::default(),
        });
        let transport = Scripted::new(vec![(
            "example.com/.well-known/jmap",
            response(200, &no_submission),
        )]);
        let err = submit_jmap_queued(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap_err();
        assert!(err.contains("no EmailSubmission capability"), "{err}");
        assert_eq!(store.outbox_queue.len(), 1, "entry stays queued");
    }

    #[test]
    fn date_and_url_parsing() {
        assert_eq!(parse_jmap_date("2026-12-18T10:00:00Z"), Some(1_797_588_000));
        assert_eq!(
            parse_jmap_date("2026-12-18T12:00:00+02:00"),
            parse_jmap_date("2026-12-18T10:00:00Z")
        );
        assert_eq!(parse_jmap_date("not a date"), None);
        assert!(parse_https_url("http://example.com/").is_err());
        assert!(parse_https_url("https://user:pw@example.com/").is_err());
        assert_eq!(
            parse_https_url("https://jmap.example.com/api/")
                .unwrap()
                .origin(),
            "https://jmap.example.com"
        );
        assert_eq!(
            resolve_redirect("https://example.com/.well-known/jmap", "/session").unwrap(),
            "https://example.com/session"
        );
    }

    /// Leap-24 seed: incremental-ready account (state es1),
    /// Inbox mapped to mb-inbox, Projects to mb-proj, one
    /// unread server message e1 in Inbox. Returns
    /// (store, account_id, message_id, projects_folder_id).
    fn seed_synced() -> (MailStore, String, String, String) {
        let (mut store, acc) = store_with_jmap();
        {
            let cfg = store.accounts[0].jmap.as_mut().unwrap();
            cfg.remote_account_id = Some("A1".into());
            cfg.email_state = Some("es1".into());
        }
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        for folder in store.folders.iter_mut().filter(|f| f.account_id == acc) {
            folder.remote_id = Some(match folder.kind {
                FolderKind::Inbox => "mb-inbox".into(),
                FolderKind::Sent => "mb-sent".into(),
                FolderKind::Drafts => "mb-drafts".into(),
                _ => continue,
            });
        }
        let projects = format!("{acc}-jmap-mb-proj");
        store.folders.push(Folder {
            id: projects.clone(),
            account_id: acc.clone(),
            name: "Projects".into(),
            kind: FolderKind::Custom,
            parent_id: None,
            remote_status: None,
            remote_id: Some("mb-proj".into()),
        });
        let mut msg =
            crate::parse_mime_message("From: a@example.com\r\nSubject: Hello\r\n\r\nbody\r\n")
                .into_message(&acc, &inbox, 1_700_000_000);
        msg.labels = vec![label_for_email("e1")];
        msg.flags.read = false;
        // add_message assigns the id (into_message leaves it
        // empty); capture the returned id, not the pre-add one.
        let msg_id = store.add_message(msg);
        (store, acc, msg_id, projects)
    }

    fn changes_empty() -> (&'static str, JmapHttpResponse) {
        (
            "Email/changes",
            response(
                200,
                &method_response(
                    "Email/changes",
                    r#"{"accountId":"A1","oldState":"es1","newState":"es2","hasMoreChanges":false,"created":[],"updated":[],"destroyed":[]}"#,
                ),
            ),
        )
    }

    fn email_get_state(list: &str) -> (&'static str, JmapHttpResponse) {
        (
            "Email/get",
            response(
                200,
                &method_response(
                    "Email/get",
                    &format!(r#"{{"accountId":"A1","state":"es1","list":[{list}],"notFound":[]}}"#),
                ),
            ),
        )
    }

    #[test]
    fn flag_edit_pushes_keyword_patch_and_clears_queue() {
        let (mut store, acc, msg_id, _projects) = seed_synced();
        assert!(store.mark_read(&msg_id, true));
        assert_eq!(store.pending_jmap_edits.len(), 1);
        // Toggling back before sync cancels the queued edit.
        assert!(store.mark_read(&msg_id, false));
        assert!(store.pending_jmap_edits.is_empty());
        assert!(store.mark_read(&msg_id, true));
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "Email/set",
                response(
                    200,
                    &method_response(
                        "Email/set",
                        r#"{"accountId":"A1","oldState":"es1","newState":"es2","updated":{"e1":null},"notUpdated":{}}"#,
                    ),
                ),
            ),
            email_get_state(r#"{"id":"e1","mailboxIds":{"mb-inbox":true},"keywords":{}}"#),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.jmap_edits_pushed, 1);
        assert!(store.pending_jmap_edits.is_empty());
        let set_body = transport
            .seen
            .borrow()
            .iter()
            .find(|r| String::from_utf8_lossy(&r.body).contains("Email/set"))
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .expect("Email/set sent");
        assert!(set_body.contains("keywords/$seen"), "{set_body}");
        assert!(set_body.contains("ifInState"), "{set_body}");
    }

    #[test]
    fn move_edit_pushes_mailbox_patch_removing_other_mailboxes() {
        let (mut store, acc, msg_id, projects) = seed_synced();
        assert!(store.move_message(&msg_id, &projects));
        assert_eq!(store.pending_jmap_edits.len(), 1);
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "Email/set",
                response(
                    200,
                    &method_response(
                        "Email/set",
                        r#"{"accountId":"A1","oldState":"es1","newState":"es2","updated":{"e1":null},"notUpdated":{}}"#,
                    ),
                ),
            ),
            email_get_state(
                r#"{"id":"e1","mailboxIds":{"mb-inbox":true,"mb-sent":true},"keywords":{"$seen":true}}"#,
            ),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.jmap_edits_pushed, 1);
        assert!(store.pending_jmap_edits.is_empty());
        let set_body = transport
            .seen
            .borrow()
            .iter()
            .find(|r| String::from_utf8_lossy(&r.body).contains("Email/set"))
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .expect("Email/set sent");
        assert!(set_body.contains("mailboxIds/mb-proj"), "{set_body}");
        assert!(set_body.contains("mailboxIds/mb-inbox"), "{set_body}");
        assert!(set_body.contains("mailboxIds/mb-sent"), "{set_body}");
    }

    #[test]
    fn move_conflict_stays_queued_and_named() {
        let (mut store, acc, msg_id, projects) = seed_synced();
        assert!(store.move_message(&msg_id, &projects));
        // Server copy was filed to Sent by another client:
        // neither source (Inbox) nor destination (Projects).
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            email_get_state(
                r#"{"id":"e1","mailboxIds":{"mb-sent":true},"keywords":{"$seen":true}}"#,
            ),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.jmap_edits_pushed, 0);
        assert_eq!(report.jmap_edit_conflicts, 1);
        assert_eq!(store.pending_jmap_edits.len(), 1);
        assert!(store.pending_jmap_edits[0]
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("another mailbox")));
        // No Email/set was sent for the conflicted edit.
        assert!(transport
            .seen
            .borrow()
            .iter()
            .all(|r| !String::from_utf8_lossy(&r.body).contains("Email/set")));
    }

    #[test]
    fn destroy_edit_pushes_and_pull_does_not_resurrect() {
        let (mut store, acc, msg_id, _projects) = seed_synced();
        assert!(store.delete_permanently(&msg_id));
        assert_eq!(store.pending_jmap_edits.len(), 1);
        assert!(store.pending_jmap_edits[0].destroy);
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "Email/set",
                response(
                    200,
                    &method_response(
                        "Email/set",
                        r#"{"accountId":"A1","oldState":"es1","newState":"es2","destroyed":["e1"],"notDestroyed":{}}"#,
                    ),
                ),
            ),
            email_get_state(r#"{"id":"e1","mailboxIds":{"mb-inbox":true},"keywords":{}}"#),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.jmap_destroys_pushed, 1);
        assert!(store.pending_jmap_edits.is_empty());
        assert!(store.messages.is_empty());
    }

    #[test]
    fn refused_edit_stays_queued_with_error() {
        let (mut store, acc, msg_id, _projects) = seed_synced();
        assert!(store.mark_read(&msg_id, true));
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "Email/set",
                response(
                    200,
                    &method_response(
                        "Email/set",
                        r#"{"accountId":"A1","oldState":"es1","newState":"es1","updated":{},"notUpdated":{"e1":{"type":"forbidden"}}}"#,
                    ),
                ),
            ),
            email_get_state(r#"{"id":"e1","mailboxIds":{"mb-inbox":true},"keywords":{}}"#),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.jmap_edits_pushed, 0);
        assert_eq!(store.pending_jmap_edits.len(), 1);
        assert!(store.pending_jmap_edits[0]
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("forbidden")));
    }

    #[test]
    fn already_applied_edit_clears_without_set() {
        let (mut store, acc, msg_id, _projects) = seed_synced();
        assert!(store.mark_read(&msg_id, true));
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            email_get_state(
                r#"{"id":"e1","mailboxIds":{"mb-inbox":true},"keywords":{"$seen":true}}"#,
            ),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.jmap_edits_already_applied, 1);
        assert!(store.pending_jmap_edits.is_empty());
        assert!(transport
            .seen
            .borrow()
            .iter()
            .all(|r| !String::from_utf8_lossy(&r.body).contains("Email/set")));
    }

    #[test]
    fn deleted_mailbox_is_pruned_with_its_mail() {
        let (mut store, acc, msg_id, projects) = seed_synced();
        // File e1 into Projects locally without queueing a
        // server move (simulate a copy synced earlier).
        store.messages[0].folder_id = projects.clone();
        let _ = msg_id;
        // Server no longer lists Projects.
        let mailboxes = r#"{"accountId":"A1","state":"mb2","list":[
          {"id":"mb-inbox","name":"Inbox","parentId":null,"role":"inbox","sortOrder":1,"totalEmails":0,"unreadEmails":0,"isSubscribed":true},
          {"id":"mb-sent","name":"Sent","parentId":null,"role":"sent","sortOrder":2,"totalEmails":0,"unreadEmails":0,"isSubscribed":true},
          {"id":"mb-drafts","name":"Drafts","parentId":null,"role":"drafts","sortOrder":3,"totalEmails":0,"unreadEmails":0,"isSubscribed":true}
        ],"notFound":[]}"#;
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", mailboxes)),
            ),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.folders_pruned, 1);
        assert!(store.folder(&projects).is_none());
        assert!(store.messages.is_empty(), "mail removed with mailbox");
        assert!(report.removed >= 1);
    }

    #[test]
    fn sse_parser_frames_comments_and_multiline() {
        let mut buffer = String::from(
            ": ping\r\n\r\nevent: state\r\ndata: {\"@type\":\"StateChange\",\r\ndata: \"changed\":{}}\r\n\r\npartial",
        );
        let events = parse_sse_chunk(&mut buffer);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "state");
        assert!(events[0].data.contains("StateChange"));
        assert!(events[0].data.contains("changed"));
        assert_eq!(buffer, "partial");
    }

    struct ScriptedEvents {
        body: Vec<u8>,
    }
    impl JmapEventTransport for ScriptedEvents {
        fn open(
            &self,
            _url: &str,
            _auth: &JmapAuth,
        ) -> Result<Box<dyn std::io::Read + Send>, String> {
            Ok(Box::new(std::io::Cursor::new(self.body.clone())))
        }
    }

    #[test]
    fn event_watch_resyncs_on_email_state_change() {
        let transport = Scripted::new(vec![(
            "example.com/.well-known/jmap",
            response(200, SESSION_JSON),
        )]);
        let events = ScriptedEvents {
            body: b"event: state\ndata: {\"@type\":\"StateChange\",\"changed\":{\"A1\":{\"Email\":\"es9\"}}}\n\n"
                .to_vec(),
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_jmap_event_watch(
            &transport,
            &events,
            JmapAuth::Bearer("tok".into()),
            "https://example.com/.well-known/jmap",
            &stop,
            &mut || {},
        );
        assert_eq!(outcome, JmapWatchOutcome::Resync);
    }

    #[test]
    fn event_watch_unsupported_without_event_source_url() {
        let no_events = SESSION_JSON.replace(
            r#""eventSourceUrl": "https://jmap.example.com/eventsource/?types={types}&closeafter={closeafter}&ping={ping}","#,
            "",
        );
        let transport = Scripted::new(vec![(
            "example.com/.well-known/jmap",
            response(200, &no_events),
        )]);
        let events = ScriptedEvents { body: Vec::new() };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let outcome = run_jmap_event_watch(
            &transport,
            &events,
            JmapAuth::Bearer("tok".into()),
            "https://example.com/.well-known/jmap",
            &stop,
            &mut || {},
        );
        match outcome {
            JmapWatchOutcome::Unsupported(reason) => {
                assert!(reason.contains("eventSourceUrl"), "{reason}")
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    fn session_with(extra_caps: &str) -> String {
        SESSION_JSON.replace(
            r#""urn:ietf:params:jmap:submission": {}"#,
            &format!(r#""urn:ietf:params:jmap:submission": {{}}, {extra_caps}"#),
        )
    }

    #[test]
    fn quota_fetch_records_octets_and_count_skips_unlimited() {
        let (mut store, acc, _msg, _projects) = seed_synced();
        let session = session_with(r#""urn:ietf:params:jmap:quota": {}"#);
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, &session)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "Quota/get",
                response(
                    200,
                    &method_response(
                        "Quota/get",
                        r#"{"accountId":"A1","state":"q1","list":[
                          {"id":"q-oct","resourceType":"octets","used":500,"softLimit":900,"hardLimit":1000,"scope":"account","name":"Storage","types":["Email"]},
                          {"id":"q-cnt","resourceType":"count","used":10,"hardLimit":100,"scope":"account","name":"Storage"},
                          {"id":"q-unl","resourceType":"octets","used":5,"scope":"account","name":"Unlimited"},
                          {"id":"q-cal","resourceType":"octets","used":5,"hardLimit":50,"scope":"account","name":"Calendar","types":["Calendar"]}
                        ],"notFound":[]}"#,
                    ),
                ),
            ),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.quota_roots_seen, 1);
        let snapshots = store.quota.for_account(&acc);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].mailbox, "JMAP");
        let resources = &snapshots[0].quota.resources;
        assert_eq!(resources.len(), 2);
        assert!(resources
            .iter()
            .any(|r| r.name == "OCTETS" && r.usage == 500 && r.limit == 1000));
        assert!(resources
            .iter()
            .any(|r| r.name == "COUNT" && r.usage == 10 && r.limit == 100));
    }

    #[test]
    fn vacation_fetch_cache_and_queued_push() {
        let (mut store, acc, _msg, _projects) = seed_synced();
        store.queue_vacation_response(
            &acc,
            crate::JmapVacation {
                enabled: true,
                from_date: Some("2026-12-20T00:00:00Z".into()),
                to_date: Some("2027-01-03T00:00:00Z".into()),
                subject: Some("Out of office".into()),
                text_body: Some("Away until January 3.".into()),
                html_body: None,
            },
            1_700_000_050,
        );
        let session = session_with(r#""urn:ietf:params:jmap:vacationresponse": {}"#);
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, &session)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "VacationResponse/set",
                response(
                    200,
                    &method_response(
                        "VacationResponse/set",
                        r#"{"accountId":"A1","oldState":"v1","newState":"v2","updated":{"singleton":null},"notUpdated":{}}"#,
                    ),
                ),
            ),
            (
                "VacationResponse/get",
                response(
                    200,
                    &method_response(
                        "VacationResponse/get",
                        r#"{"accountId":"A1","state":"v1","list":[{"id":"singleton","isEnabled":false,"fromDate":null,"toDate":null,"subject":null,"textBody":null,"htmlBody":null}],"notFound":[]}"#,
                    ),
                ),
            ),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert!(report.vacation_pushed);
        assert!(store.pending_vacation.is_empty());
        let cfg = store.accounts[0].jmap.as_ref().unwrap();
        assert!(cfg.vacation.as_ref().is_some_and(|v| v.enabled));
        let set_body = transport
            .seen
            .borrow()
            .iter()
            .find(|r| String::from_utf8_lossy(&r.body).contains("VacationResponse/set"))
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .expect("VacationResponse/set sent");
        assert!(set_body.contains("ifInState"), "{set_body}");
        assert!(set_body.contains("isEnabled"), "{set_body}");
    }

    #[test]
    fn vacation_queued_without_capability_stays_queued_named() {
        let (mut store, acc, _msg, _projects) = seed_synced();
        store.queue_vacation_response(
            &acc,
            crate::JmapVacation {
                enabled: true,
                text_body: Some("Away.".into()),
                ..Default::default()
            },
            1_700_000_050,
        );
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            changes_empty(),
        ]);
        let report = sync_jmap_account(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert!(!report.vacation_pushed);
        assert_eq!(store.pending_vacation.len(), 1);
        assert!(report
            .vacation_error
            .as_deref()
            .is_some_and(|e| e.contains("no VacationResponse capability")));
    }

    /// Stateful paging transport: one Inbox mailbox with
    /// 250 messages; Email/query pages 200 + 50.
    struct Paging {
        queries: RefCell<usize>,
    }
    impl JmapTransport for Paging {
        fn send(&self, request: &JmapHttpRequest) -> Result<JmapHttpResponse, String> {
            let body = String::from_utf8_lossy(&request.body).into_owned();
            if request.url.contains(".well-known") {
                return Ok(response(200, SESSION_JSON));
            }
            if body.contains("Mailbox/get") {
                return Ok(response(
                    200,
                    &method_response(
                        "Mailbox/get",
                        r#"{"accountId":"A1","state":"mb1","list":[{"id":"mb-inbox","name":"Inbox","parentId":null,"role":"inbox","sortOrder":1,"totalEmails":250,"unreadEmails":0,"isSubscribed":true}],"notFound":[]}"#,
                    ),
                ));
            }
            if body.contains("Email/query") {
                let mut n = self.queries.borrow_mut();
                *n += 1;
                let (start, count) = if *n == 1 { (0, 200) } else { (200, 50) };
                let ids: Vec<String> = (start..start + count)
                    .map(|i| format!("\"e{i}\""))
                    .collect();
                return Ok(response(
                    200,
                    &method_response(
                        "Email/query",
                        &format!(
                            r#"{{"accountId":"A1","queryState":"q1","ids":[{}],"total":250}}"#,
                            ids.join(",")
                        ),
                    ),
                ));
            }
            if body.contains("Email/get") {
                // Echo minimal objects for the requested ids.
                let mut list = Vec::new();
                for token in body.split('"') {
                    if token.len() > 1
                        && token.starts_with('e')
                        && token[1..].bytes().all(|b| b.is_ascii_digit())
                    {
                        list.push(format!(
                            r#"{{"id":"{token}","mailboxIds":{{"mb-inbox":true}},"keywords":{{"$seen":true}},"subject":"m{token}","from":[{{"email":"a@example.com"}}],"receivedAt":"2026-12-18T10:00:00Z"}}"#
                        ));
                    }
                }
                return Ok(response(
                    200,
                    &method_response(
                        "Email/get",
                        &format!(
                            r#"{{"accountId":"A1","state":"es9","list":[{}],"notFound":[]}}"#,
                            list.join(",")
                        ),
                    ),
                ));
            }
            Err(format!("no paging route for {}", request.url))
        }
    }

    #[test]
    fn initial_sync_pages_beyond_200_with_progress() {
        let (mut store, acc) = store_with_jmap();
        let transport = Paging {
            queries: RefCell::new(0),
        };
        let mut progress_seen: Vec<(u64, Option<u64>)> = Vec::new();
        let report = sync_jmap_account_with_progress(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
            &mut |p| {
                progress_seen.push((p.fetched, p.total));
                true
            },
        )
        .unwrap();
        assert_eq!(report.imported, 250);
        assert!(!report.initial_sync_incomplete);
        assert_eq!(progress_seen, vec![(200, Some(250)), (250, Some(250))]);
        assert_eq!(
            store.accounts[0]
                .jmap
                .as_ref()
                .unwrap()
                .email_state
                .as_deref(),
            Some("es9")
        );
    }

    #[test]
    fn initial_sync_cancel_is_honest_and_state_unadvanced() {
        let (mut store, acc) = store_with_jmap();
        let transport = Paging {
            queries: RefCell::new(0),
        };
        let report = sync_jmap_account_with_progress(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
            &mut |_p| false,
        )
        .unwrap();
        assert!(report.initial_sync_incomplete);
        assert_eq!(report.imported, 200, "collected page still applied");
        assert!(store.accounts[0]
            .jmap
            .as_ref()
            .unwrap()
            .email_state
            .is_none());
        assert!(report.folder_errors.iter().any(|e| e.contains("cancelled")));
    }

    #[test]
    fn submission_reuses_recorded_draft_and_suppresses_duplicate() {
        let (mut store, acc) = store_with_jmap();
        store.outbox_queue.push(crate::QueuedMessage {
            id: "q1".into(),
            account_id: acc.clone(),
            draft_id: "d1".into(),
            envelope_from: "demo@example.com".into(),
            recipients: vec!["alice@example.com".into()],
            raw_message:
                "From: demo@example.com\r\nMessage-ID: <abc@example.com>\r\nSubject: Hi\r\n\r\nbody\r\n"
                    .into(),
            queued_unix: 1_700_000_000,
            attempts: 1,
            next_attempt_unix: 1_700_000_000,
            state: crate::QueueState::Queued,
            last_error: None,
            jmap_email_id: Some("e9".into()),
            send_options: Default::default(),
        });
        let transport = Scripted::new(vec![
            ("example.com/.well-known/jmap", response(200, SESSION_JSON)),
            (
                "Identity/get",
                response(
                    200,
                    &method_response(
                        "Identity/get",
                        r#"{"accountId":"A1","state":"i1","list":[{"id":"id1","name":"Demo","email":"demo@example.com"}],"notFound":[]}"#,
                    ),
                ),
            ),
            (
                "Mailbox/get",
                response(200, &method_response("Mailbox/get", MAILBOXES)),
            ),
            (
                "EmailSubmission/query",
                response(
                    200,
                    &method_response(
                        "EmailSubmission/query",
                        r#"{"accountId":"A1","queryState":"qs1","ids":["sub1"],"total":1}"#,
                    ),
                ),
            ),
            (
                "EmailSubmission/get",
                response(
                    200,
                    &method_response(
                        "EmailSubmission/get",
                        r#"{"accountId":"A1","state":"ss1","list":[{"id":"sub1","emailId":"e9","undoStatus":"final"}],"notFound":[]}"#,
                    ),
                ),
            ),
            (
                "Email/get",
                response(
                    200,
                    &method_response(
                        "Email/get",
                        r#"{"accountId":"A1","state":"es1","list":[{"id":"e9"}],"notFound":[]}"#,
                    ),
                ),
            ),
        ]);
        let report = submit_jmap_queued(
            &mut store,
            &acc,
            &transport,
            JmapAuth::Bearer("tok".into()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(report.sent_ids, vec!["q1".to_string()]);
        assert!(store.outbox_queue.is_empty());
        // No second import, no second submission.
        for req in transport.seen.borrow().iter() {
            let body = String::from_utf8_lossy(&req.body);
            assert!(!body.contains("Email/import"), "{body}");
            assert!(!body.contains("EmailSubmission/set"), "{body}");
            assert!(!req.url.contains("/upload/"), "{}", req.url);
        }
    }
}
