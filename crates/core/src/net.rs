//! Network file access, std only: a minimal HTTP/1.1 client (redirects,
//! chunked transfer decoding, Basic auth), a WebDAV client built on it
//! (PROPFIND/GET/PUT/DELETE/MKCOL plus OPTIONS/HEAD/range/conditional
//! PUT/MOVE/COPY/PROPPATCH/LOCK/UNLOCK and bounded recursive listing),
//! and an FTP client (extended passive mode per RFC 2428 with
//! classic PASV fallback, incl. recursive folder
//! upload/download/delete; FEAT discovery with RFC 3659 MLSD
//! machine-readable listings preferred over locale-shaped LIST
//! when the server advertises MLST, LIST as the fallback; RFC 3659
//! MDTM/MFMT timestamps, with modification times preserved across
//! recursive upload/download instead of resetting to "now").
//!
//! `https://` URLs run over our own TLS 1.3 client
//! ([`foundation::tls_client`]: ChaCha20-Poly1305 + X25519, chain
//! validation against the system root bundle) rather than downgrading;
//! a server that cannot do TLS 1.3 with that suite fails with
//! [`NetError::Tls`].

use foundation::tls_client::{RootStore, TlsConnectConfig, TlsStream};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

#[derive(Debug)]
pub enum NetError {
    Io(io::Error),
    Invalid(String),
    Unsupported(&'static str),
    /// TLS handshake / certificate validation failure.
    Tls(String),
    Http {
        status: u16,
        reason: String,
    },
    Ftp {
        code: u16,
        message: String,
    },
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Io(e) => write!(f, "network io error: {e}"),
            NetError::Invalid(m) => write!(f, "invalid: {m}"),
            NetError::Unsupported(m) => write!(f, "unsupported: {m}"),
            NetError::Tls(m) => write!(f, "tls: {m}"),
            NetError::Http { status, reason } => write!(f, "http {status} {reason}"),
            NetError::Ftp { code, message } => write!(f, "ftp {code} {message}"),
        }
    }
}
impl std::error::Error for NetError {}
impl From<io::Error> for NetError {
    fn from(e: io::Error) -> Self {
        NetError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, NetError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(NetError::Invalid(msg.into()))
}

// ---------- URL ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Path including leading `/`, plus `?query` when present.
    pub path: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Url {
    pub fn parse(raw: &str) -> Result<Url> {
        // The parsed fields are interpolated into the HTTP request
        // line and Host header, so spaces/controls anywhere in the
        // raw URL are request-splitting material, never a URL.
        if raw.is_empty() || raw.chars().any(|c| c.is_control() || c == ' ') {
            return invalid(format!("control or space character in url: {raw:?}"));
        }
        // A literal '#' starts the fragment, which is never sent.
        let raw = raw.split('#').next().unwrap_or(raw);
        let Some((scheme, rest)) = raw.split_once("://") else {
            return invalid(format!("missing scheme in url: {raw}"));
        };
        if scheme.is_empty()
            || !scheme
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return invalid(format!("bad scheme in url: {raw}"));
        }
        let scheme = scheme.to_ascii_lowercase();
        let (authority, path) = match rest.find(['/', '?']) {
            Some(idx) if rest.as_bytes()[idx] == b'?' => {
                (&rest[..idx], format!("/{}", &rest[idx..]))
            }
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((user, hp)) => (Some(user), hp),
            None => (None, authority),
        };
        // Userinfo percent-escapes must be well-formed and must not
        // decode to controls (they end up in an Authorization header).
        let decode_userinfo = |u: &str| -> Result<String> {
            let bytes = u.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    let hex = u.get(i + 1..i + 3).unwrap_or("");
                    if hex.len() != 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return invalid(format!("bad percent-escape in url: {raw}"));
                    }
                    i += 3;
                } else {
                    i += 1;
                }
            }
            let decoded = percent_decode(u);
            if decoded.chars().any(|c| c.is_control()) {
                return invalid(format!("control character in url userinfo: {raw}"));
            }
            Ok(decoded)
        };
        let (username, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((name, pass)) => (Some(decode_userinfo(name)?), Some(decode_userinfo(pass)?)),
                None => (Some(decode_userinfo(u)?), None),
            },
            None => (None, None),
        };
        // Canonical port: decimal digits, no sign, no leading zero,
        // 1..=65535 (port 0 is not a connectable destination).
        let parse_port = |p: &str| -> Result<u16> {
            if p.is_empty()
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return invalid(format!("bad port in url: {raw}"));
            }
            match p.parse::<u16>() {
                Ok(0) | Err(_) => invalid(format!("bad port in url: {raw}")),
                Ok(port) => Ok(port),
            }
        };
        let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
            // IPv6 literal [::1]:8080 — nothing may follow the ']'
            // except an optional canonical :port.
            let Some((host, tail)) = stripped.split_once(']') else {
                return invalid(format!("bad ipv6 host in url: {raw}"));
            };
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return invalid(format!("bad ipv6 host in url: {raw}"));
            }
            let port = if tail.is_empty() {
                None
            } else if let Some(p) = tail.strip_prefix(':') {
                Some(parse_port(p)?)
            } else {
                return invalid(format!("trailing junk after ipv6 host in url: {raw}"));
            };
            (host.to_string(), port)
        } else {
            let (host, port) = match hostport.split_once(':') {
                Some((host, port)) => (host, Some(parse_port(port)?)),
                None => (hostport, None),
            };
            // Host names / IPv4 only: a second ':' (or '%', '_'-only
            // tricks aside) means the authority was malformed.
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                || host.starts_with(['.', '-'])
                || host.ends_with('-')
                || host.contains("..")
            {
                return invalid(format!("bad host in url: {raw}"));
            }
            (host.to_string(), port)
        };
        let port = port.unwrap_or(match scheme.as_str() {
            "https" => 443,
            "ftp" => 21,
            "sftp" | "ssh" => 22,
            _ => 80,
        });
        Ok(Url {
            scheme,
            host,
            port,
            path: if path.is_empty() { "/".into() } else { path },
            username,
            password,
        })
    }

    /// Resolve a possibly-relative redirect `Location` against this URL.
    pub fn resolve(&self, location: &str) -> Result<Url> {
        if location.chars().any(|c| c.is_control() || c == ' ') {
            return invalid(format!(
                "control or space character in redirect: {location:?}"
            ));
        }
        let location = location.split('#').next().unwrap_or(location);
        if location.contains("://") {
            return Url::parse(location);
        }
        let mut url = self.clone();
        if let Some(rest) = location.strip_prefix("//") {
            return Url::parse(&format!("{}://{rest}", self.scheme));
        }
        if location.starts_with('/') {
            url.path = location.to_string();
        } else {
            // Relative to the current directory.
            let base = self.path.split('?').next().unwrap_or("/");
            let dir = match base.rfind('/') {
                Some(idx) => &base[..=idx],
                None => "/",
            };
            url.path = format!("{dir}{location}");
        }
        Ok(url)
    }

    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = match self.scheme.as_str() {
            "https" => 443,
            "ftp" => 21,
            "sftp" | "ssh" => 22,
            _ => 80,
        };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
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
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn basic_auth_header(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64_encode(format!("{username}:{password}").as_bytes())
    )
}

fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let mut last_err: Option<io::Error> = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(NetError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "host did not resolve")
    })))
}

// ---------- HTTP/1.1 ----------

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Final URL after redirects.
    pub url: Url,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[derive(Clone, Debug)]
pub struct HttpClient {
    pub timeout: Duration,
    pub user_agent: String,
    pub max_redirects: usize,
    /// When false, redirect responses are returned to the caller
    /// unfollowed. Update/store fetchers use this to validate each
    /// redirect hop (e.g. refuse an https -> http downgrade)
    /// *before* requesting it.
    pub follow_redirects: bool,
    /// Trust roots for `https://`; `None` loads the system bundle
    /// (cached per process). Set this to pin a private CA.
    pub tls_roots: Option<RootStore>,
}

impl Default for HttpClient {
    fn default() -> Self {
        HttpClient {
            timeout: Duration::from_secs(30),
            user_agent: "CrabbyFiles/0.1".to_string(),
            max_redirects: 10,
            follow_redirects: true,
            tls_roots: None,
        }
    }
}

/// Plain TCP and TLS streams behind one interface for request handling.
trait ReadWrite: Read + Write {}
impl ReadWrite for TcpStream {}
impl ReadWrite for TlsStream {}

/// Build a raw HTTP request. Pure, so request shape is unit-testable.
pub fn build_http_request(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    user_agent: &str,
) -> Vec<u8> {
    let mut out = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nConnection: close\r\n",
        url.path,
        url.host_header()
    );
    if let (Some(user), pass) = (&url.username, &url.password) {
        out.push_str(&format!(
            "Authorization: {}\r\n",
            basic_auth_header(user, pass.as_deref().unwrap_or(""))
        ));
    }
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if let Some(body) = body {
        bytes.extend_from_slice(body);
    }
    bytes
}

/// Decode a `Transfer-Encoding: chunked` body.
pub fn decode_chunked(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_end) = find_crlf(&data[pos..]) else {
            return invalid("truncated chunk header");
        };
        let line = &data[pos..pos + line_end];
        if !line.is_ascii() || line.iter().any(|b| b.is_ascii_control()) {
            return invalid("bad chunk header");
        }
        let line = std::str::from_utf8(line).unwrap_or("");
        let mut parts = line.split(';');
        let size_str = parts.next().unwrap_or("");
        // Canonical hex size: digits only (no sign/space padding),
        // no leading zero unless the size is exactly "0".
        if size_str.is_empty()
            || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
            || (size_str.len() > 1 && size_str.starts_with('0'))
            || parts.any(|ext| ext.trim().is_empty())
        {
            return invalid(format!("bad chunk size: {size_str}"));
        }
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| NetError::Invalid(format!("bad chunk size: {size_str}")))?;
        pos += line_end + 2;
        if size == 0 {
            // Trailer section: field lines ended by an empty line,
            // and nothing may follow it.
            loop {
                let Some(end) = find_crlf(&data[pos..]) else {
                    return invalid("truncated chunk trailer");
                };
                if end == 0 {
                    pos += 2;
                    if pos != data.len() {
                        return invalid("trailing data after chunked body");
                    }
                    return Ok(out);
                }
                let trailer = &data[pos..pos + end];
                let Some(colon) = trailer.iter().position(|b| *b == b':') else {
                    return invalid("bad chunk trailer");
                };
                if colon == 0
                    || !trailer[..colon]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                    || trailer.iter().any(|b| b.is_ascii_control() && *b != b'\t')
                {
                    return invalid("bad chunk trailer");
                }
                pos += end + 2;
            }
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| NetError::Invalid("chunk size overflow".into()))?;
        if end > data.len() {
            return invalid("truncated chunk body");
        }
        out.extend_from_slice(&data[pos..end]);
        pos = end;
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else {
            return invalid("chunk not terminated by CRLF");
        }
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

impl HttpClient {
    pub fn get(&self, url: &str) -> Result<HttpResponse> {
        self.request("GET", url, &[], None)
    }

    /// One request, following redirects for GET/HEAD (303 switches to GET).
    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let mut current = Url::parse(url)?;
        let mut method = method.to_string();
        let mut body: Option<Vec<u8>> = body.map(<[u8]>::to_vec);
        for _ in 0..=self.max_redirects {
            let response = self.request_once(&method, &current, headers, body.as_deref())?;
            let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
            if !redirect || !self.follow_redirects {
                return Ok(response);
            }
            let Some(location) = response.header("Location") else {
                return Ok(response);
            };
            current = current.resolve(location)?;
            if response.status == 303 && method != "HEAD" {
                method = "GET".to_string();
                body = None;
            }
        }
        invalid("too many redirects")
    }

    fn request_once(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        if url.scheme != "http" && url.scheme != "https" {
            return Err(NetError::Unsupported("only http:// and https:// urls"));
        }
        let tcp = connect(&url.host, url.port, self.timeout)?;
        let mut stream: Box<dyn ReadWrite> = if url.scheme == "https" {
            let roots = match &self.tls_roots {
                Some(roots) => roots.clone(),
                None => RootStore::system_cached().map_err(|e| NetError::Tls(e.to_string()))?,
            };
            let mut config = TlsConnectConfig::new(roots);
            config.timeout = Some(self.timeout);
            let tls = TlsStream::connect_over(tcp, &url.host, &config)
                .map_err(|e| NetError::Tls(e.to_string()))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        stream.write_all(&build_http_request(
            method,
            url,
            headers,
            body,
            &self.user_agent,
        ))?;
        let mut reader = BufReader::new(stream);

        let mut status_line = String::new();
        reader.read_line(&mut status_line)?;
        let mut parts = status_line.trim_end().splitn(3, ' ');
        let _version = parts.next().unwrap_or("");
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| NetError::Invalid(format!("bad status line: {status_line:?}")))?;
        let reason = parts.next().unwrap_or("").to_string();

        let mut response_headers = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                response_headers.push((name.trim().to_string(), value.trim().to_string()));
            }
        }

        let header = |name: &str| {
            response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let no_body = method == "HEAD" || status == 204 || status == 304 || status < 200;
        let mut raw = Vec::new();
        if !no_body {
            if let Some(len) = header("Content-Length").and_then(|v| v.parse::<u64>().ok()) {
                reader.take(len).read_to_end(&mut raw)?;
            } else {
                reader.read_to_end(&mut raw)?;
            }
        }
        let body = if header("Transfer-Encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            decode_chunked(&raw)?
        } else {
            raw
        };
        Ok(HttpResponse {
            status,
            reason,
            headers: response_headers,
            body,
            url: url.clone(),
        })
    }
}

// ---------- WebDAV ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavEntry {
    pub href: String,
    pub display_name: String,
    pub is_collection: bool,
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
    pub last_modified: Option<String>,
    pub etag: Option<String>,
    pub creation_date: Option<String>,
    /// HTTP status from the response/propstat (200 when props are
    /// present; e.g. 404 for a per-resource error inside a 207).
    pub status: u16,
}

#[derive(Clone, Debug)]
pub struct DavClient {
    pub http: HttpClient,
    pub base: Url,
}

const PROPFIND_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<D:propfind xmlns:D=\"DAV:\"><D:prop><D:displayname/><D:resourcetype/>\
<D:getcontentlength/><D:getcontenttype/><D:getlastmodified/><D:getetag/><D:creationdate/>\
</D:prop></D:propfind>";

/// Server capabilities from `OPTIONS` (RFC 4918 §10.1): the `DAV`
/// compliance classes and the `Allow` method list, verbatim.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DavCapabilities {
    pub dav_classes: Vec<String>,
    pub allow: Vec<String>,
}

impl DavCapabilities {
    pub fn supports(&self, method: &str) -> bool {
        self.allow.iter().any(|m| m.eq_ignore_ascii_case(method))
    }
    /// Class 2 = locking support.
    pub fn supports_locking(&self) -> bool {
        self.dav_classes.iter().any(|c| c == "2")
    }
}

/// `HEAD` result: metadata without a body transfer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DavHead {
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub accept_ranges: bool,
}

/// A `GET` with `Range`: `partial` is false when the server ignored
/// the range and returned the whole resource (200 instead of 206) —
/// callers doing resumable reads must check it, not assume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavRange {
    pub data: Vec<u8>,
    pub partial: bool,
    pub content_range: Option<String>,
}

/// An exclusive write lock granted by `LOCK` (RFC 4918 §9.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavLock {
    /// Opaque lock token URI (`opaquelocktoken:...`).
    pub token: String,
    pub timeout: Option<String>,
}

pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

impl DavClient {
    pub fn new(base_url: &str) -> Result<DavClient> {
        Ok(DavClient {
            http: HttpClient::default(),
            base: Url::parse(base_url)?,
        })
    }

    fn url_for(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        if path.starts_with("http://") || path.starts_with("https://") {
            if let Ok(parsed) = Url::parse(path) {
                return parsed;
            }
        }
        let base_path = self.base.path.trim_end_matches('/');
        let rel = path.trim_start_matches('/');
        url.path = if rel.is_empty() {
            format!("{base_path}/")
        } else {
            format!("{base_path}/{}", percent_encode(rel))
        };
        url
    }

    fn url_string(&self, path: &str) -> String {
        let url = self.url_for(path);
        let auth = match (&url.username, &url.password) {
            (Some(u), Some(p)) => format!("{}:{}@", percent_encode(u), percent_encode(p)),
            (Some(u), None) => format!("{}@", percent_encode(u)),
            _ => String::new(),
        };
        format!("{}://{}{}{}", url.scheme, auth, url.host_header(), url.path)
    }

    /// List a collection (`depth` 0 = itself, 1 = itself + children).
    pub fn propfind(&self, path: &str, depth: u8) -> Result<Vec<DavEntry>> {
        let headers = vec![
            ("Depth".to_string(), depth.to_string()),
            (
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            ),
        ];
        let response = self.http.request(
            "PROPFIND",
            &self.url_string(path),
            &headers,
            Some(PROPFIND_BODY.as_bytes()),
        )?;
        if response.status != 207 {
            return Err(NetError::Http {
                status: response.status,
                reason: response.reason,
            });
        }
        parse_multistatus(&response.text())
    }

    pub fn get(&self, path: &str) -> Result<Vec<u8>> {
        let response = self.http.get(&self.url_string(path))?;
        if !response.is_success() {
            return Err(NetError::Http {
                status: response.status,
                reason: response.reason,
            });
        }
        Ok(response.body)
    }

    pub fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        let response = self
            .http
            .request("PUT", &self.url_string(path), &[], Some(data))?;
        expect_success(&response)
    }

    pub fn delete(&self, path: &str) -> Result<()> {
        let response = self
            .http
            .request("DELETE", &self.url_string(path), &[], None)?;
        expect_success(&response)
    }

    pub fn mkcol(&self, path: &str) -> Result<()> {
        let response = self
            .http
            .request("MKCOL", &self.url_string(path), &[], None)?;
        expect_success(&response)
    }

    /// Absolute URL for `path` with no userinfo: `Destination` headers
    /// must never carry the password to the server (or its logs).
    fn destination_string(&self, path: &str) -> String {
        let url = self.url_for(path);
        format!("{}://{}{}", url.scheme, url.host_header(), url.path)
    }

    /// `OPTIONS`: DAV compliance classes + allowed methods.
    pub fn options(&self, path: &str) -> Result<DavCapabilities> {
        let response = self
            .http
            .request("OPTIONS", &self.url_string(path), &[], None)?;
        expect_success(&response)?;
        let split = |value: Option<&str>| -> Vec<String> {
            value
                .unwrap_or("")
                .split(',')
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect()
        };
        Ok(DavCapabilities {
            dav_classes: split(response.header("DAV")),
            allow: split(response.header("Allow")),
        })
    }

    /// `HEAD`: metadata only.
    pub fn head(&self, path: &str) -> Result<DavHead> {
        let response = self
            .http
            .request("HEAD", &self.url_string(path), &[], None)?;
        expect_success(&response)?;
        Ok(DavHead {
            content_length: response
                .header("Content-Length")
                .and_then(|v| v.trim().parse().ok()),
            content_type: response.header("Content-Type").map(str::to_string),
            etag: response.header("ETag").map(str::to_string),
            last_modified: response.header("Last-Modified").map(str::to_string),
            accept_ranges: response
                .header("Accept-Ranges")
                .is_some_and(|v| v.to_ascii_lowercase().contains("bytes")),
        })
    }

    /// `PROPFIND` depth 0 for one resource.
    pub fn stat(&self, path: &str) -> Result<DavEntry> {
        self.propfind(path, 0)?
            .into_iter()
            .next()
            .ok_or_else(|| NetError::Invalid("empty PROPFIND response".into()))
    }

    /// `GET` a byte range (`end` inclusive; `None` = to EOF).
    pub fn get_range(&self, path: &str, start: u64, end: Option<u64>) -> Result<DavRange> {
        if let Some(end) = end {
            if end < start {
                return invalid("range end before start");
            }
        }
        let range = match end {
            Some(end) => format!("bytes={start}-{end}"),
            None => format!("bytes={start}-"),
        };
        let headers = vec![("Range".to_string(), range)];
        let response = self
            .http
            .request("GET", &self.url_string(path), &headers, None)?;
        if response.status != 206 && response.status != 200 {
            return Err(NetError::Http {
                status: response.status,
                reason: response.reason,
            });
        }
        Ok(DavRange {
            partial: response.status == 206,
            content_range: response.header("Content-Range").map(str::to_string),
            data: response.body,
        })
    }

    /// Conditional `PUT`: `If-Match: etag` when `etag` is given
    /// (lost-update protection), `If-None-Match: *` when
    /// `create_only` (fail if the resource exists). A precondition
    /// failure surfaces as `Http { status: 412, .. }`.
    pub fn put_conditional(
        &self,
        path: &str,
        data: &[u8],
        etag: Option<&str>,
        create_only: bool,
    ) -> Result<()> {
        let mut headers = Vec::new();
        if let Some(etag) = etag {
            headers.push(("If-Match".to_string(), etag.to_string()));
        }
        if create_only {
            headers.push(("If-None-Match".to_string(), "*".to_string()));
        }
        let response = self
            .http
            .request("PUT", &self.url_string(path), &headers, Some(data))?;
        expect_success(&response)
    }

    fn move_copy(
        &self,
        method: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        depth: Option<&str>,
    ) -> Result<()> {
        let mut headers = vec![
            ("Destination".to_string(), self.destination_string(to)),
            (
                "Overwrite".to_string(),
                if overwrite { "T" } else { "F" }.to_string(),
            ),
        ];
        if let Some(depth) = depth {
            headers.push(("Depth".to_string(), depth.to_string()));
        }
        let response = self
            .http
            .request(method, &self.url_string(from), &headers, None)?;
        // 207 here means some members failed (partial MOVE/COPY of a
        // collection): surface it instead of claiming success.
        if response.status == 207 {
            let failed: Vec<String> = parse_multistatus(&response.text())
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.status >= 400)
                .map(|e| format!("{} ({})", e.href, e.status))
                .collect();
            if !failed.is_empty() {
                return Err(NetError::Invalid(format!(
                    "{method} partially failed: {}",
                    failed.join(", ")
                )));
            }
            return Ok(());
        }
        expect_success(&response)
    }

    /// `MOVE` (rename) within the server. `overwrite=false` sends
    /// `Overwrite: F`, so an existing destination fails with 412.
    pub fn move_to(&self, from: &str, to: &str, overwrite: bool) -> Result<()> {
        self.move_copy("MOVE", from, to, overwrite, None)
    }

    /// `COPY` within the server; collections copy recursively
    /// (`Depth: infinity`, the RFC default made explicit).
    pub fn copy_to(&self, from: &str, to: &str, overwrite: bool) -> Result<()> {
        self.move_copy("COPY", from, to, overwrite, Some("infinity"))
    }

    /// `PROPPATCH` the `displayname` property.
    pub fn set_display_name(&self, path: &str, name: &str) -> Result<()> {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop>\
             <D:displayname>{}</D:displayname>\
             </D:prop></D:set></D:propertyupdate>",
            xml_escape(name)
        );
        let headers = vec![(
            "Content-Type".to_string(),
            "application/xml; charset=utf-8".to_string(),
        )];
        let response = self.http.request(
            "PROPPATCH",
            &self.url_string(path),
            &headers,
            Some(body.as_bytes()),
        )?;
        if response.status == 207 {
            let failed = parse_multistatus(&response.text())
                .unwrap_or_default()
                .into_iter()
                .any(|e| e.status >= 400);
            if failed {
                return Err(NetError::Invalid("PROPPATCH rejected by server".into()));
            }
            return Ok(());
        }
        expect_success(&response)
    }

    /// `LOCK` an exclusive write lock. Servers without class-2 DAV
    /// answer 405/501, surfaced as `Http`.
    pub fn lock(&self, path: &str, owner: &str, timeout_secs: u32) -> Result<DavLock> {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>\
             <D:locktype><D:write/></D:locktype>\
             <D:owner>{}</D:owner></D:lockinfo>",
            xml_escape(owner)
        );
        let headers = vec![
            (
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            ),
            ("Timeout".to_string(), format!("Second-{timeout_secs}")),
            ("Depth".to_string(), "0".to_string()),
        ];
        let response = self.http.request(
            "LOCK",
            &self.url_string(path),
            &headers,
            Some(body.as_bytes()),
        )?;
        expect_success(&response)?;
        let xml = response.text();
        // <D:locktoken><D:href>opaquelocktoken:...</D:href></D:locktoken>
        let token = split_elements(&xml, "locktoken")
            .into_iter()
            .next()
            .and_then(|inner| element_text(&inner, "href"))
            .or_else(|| {
                response
                    .header("Lock-Token")
                    .map(|v| v.trim_matches(['<', '>']).to_string())
            })
            .ok_or_else(|| NetError::Invalid("LOCK response has no lock token".into()))?;
        Ok(DavLock {
            token,
            timeout: element_text(&xml, "timeout"),
        })
    }

    /// `UNLOCK` a lock taken with [`DavClient::lock`].
    pub fn unlock(&self, path: &str, token: &str) -> Result<()> {
        let headers = vec![("Lock-Token".to_string(), format!("<{token}>"))];
        let response = self
            .http
            .request("UNLOCK", &self.url_string(path), &headers, None)?;
        expect_success(&response)
    }

    /// Bounded recursive listing: breadth-first `PROPFIND` depth 1
    /// (many servers reject `Depth: infinity`), revisiting no
    /// collection twice, stopping at `max_depth`/`max_entries`.
    /// Returned hrefs are server paths, suitable for `get`/`stat`
    /// only when they are under the base path; display names and
    /// collection flags are always usable.
    pub fn list_recursive(
        &self,
        path: &str,
        max_depth: usize,
        max_entries: usize,
    ) -> Result<Vec<DavEntry>> {
        let mut out: Vec<DavEntry> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let mut queue: Vec<(String, usize)> = vec![(path.to_string(), 0)];
        while let Some((dir, depth)) = queue.first().cloned() {
            queue.remove(0);
            let entries = self.propfind(&dir, 1)?;
            for entry in entries {
                // Skip the collection itself (first/self entry).
                let href_norm = entry.href.trim_end_matches('/').to_string();
                if entry.is_collection && seen.contains(&href_norm) {
                    continue;
                }
                if entry.is_collection {
                    seen.push(href_norm);
                    if depth < max_depth {
                        // Child path relative to the base for the next
                        // PROPFIND: strip the base path prefix.
                        let base_path = self.base.path.trim_end_matches('/');
                        let rel = entry
                            .href
                            .strip_prefix(base_path)
                            .unwrap_or(&entry.href)
                            .trim_matches('/')
                            .to_string();
                        if rel != dir.trim_matches('/') {
                            queue.push((rel, depth + 1));
                        }
                    }
                }
                if !(entry.is_collection && depth == 0 && out.is_empty()) {
                    out.push(entry);
                    if out.len() >= max_entries {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }
}

fn expect_success(response: &HttpResponse) -> Result<()> {
    if response.is_success() {
        Ok(())
    } else {
        Err(NetError::Http {
            status: response.status,
            reason: response.reason.clone(),
        })
    }
}

/// Parse a DAV `207 Multi-Status` XML body. Namespace-agnostic: tags are
/// matched by local name, so `D:response`, `d:response` and `response`
/// all work.
pub fn parse_multistatus(xml: &str) -> Result<Vec<DavEntry>> {
    let mut entries = Vec::new();
    for response_xml in split_elements(xml, "response") {
        let href = element_text(&response_xml, "href").unwrap_or_default();
        if href.is_empty() {
            continue;
        }
        // Props live in propstat blocks, each with its own status:
        // a 404 propstat (unknown props) must not shadow the 200 one,
        // and a bare <status> marks a per-resource error (partial
        // MOVE/COPY/DELETE inside a 207).
        let propstats = split_elements(&response_xml, "propstat");
        let mut status = 200u16;
        let mut props_xml = response_xml.clone();
        if propstats.is_empty() {
            if let Some(st) = element_text(&response_xml, "status") {
                status = parse_http_status(&st).unwrap_or(status);
            }
        } else {
            let mut chosen: Option<String> = None;
            for block in &propstats {
                let block_status = element_text(block, "status")
                    .and_then(|st| parse_http_status(&st))
                    .unwrap_or(200);
                if (200..300).contains(&block_status) {
                    chosen = Some(block.clone());
                    status = block_status;
                    break;
                }
                status = block_status;
            }
            if let Some(block) = chosen {
                props_xml = block;
            }
        }
        let decoded_href = percent_decode(&href);
        let display_name = element_text(&props_xml, "displayname")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                decoded_href
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string()
            });
        let is_collection = split_elements(&props_xml, "collection")
            .into_iter()
            .next()
            .is_some()
            || props_xml.contains(":collection")
            || href.ends_with('/');
        entries.push(DavEntry {
            href: decoded_href,
            display_name,
            is_collection,
            content_length: element_text(&props_xml, "getcontentlength")
                .and_then(|s| s.trim().parse().ok()),
            content_type: element_text(&props_xml, "getcontenttype"),
            last_modified: element_text(&props_xml, "getlastmodified"),
            etag: element_text(&props_xml, "getetag"),
            creation_date: element_text(&props_xml, "creationdate"),
            status,
        });
    }
    if entries.is_empty() && !xml.contains("multistatus") {
        return invalid("not a DAV multistatus document");
    }
    Ok(entries)
}

/// `HTTP/1.1 404 Not Found` -> 404.
fn parse_http_status(text: &str) -> Option<u16> {
    text.split_whitespace().nth(1)?.parse().ok()
}

/// Inner XML of every `<...:name>...</...:name>` element (non-nested use).
fn split_elements(xml: &str, local_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(open) = find_open_tag(rest, local_name) {
        let after_open = &rest[open.end..];
        if open.self_closing {
            out.push(String::new());
            rest = after_open;
            continue;
        }
        match find_close_tag(after_open, local_name) {
            Some((start, end)) => {
                out.push(after_open[..start].to_string());
                rest = &after_open[end..];
            }
            None => break,
        }
    }
    out
}

struct TagMatch {
    end: usize,
    self_closing: bool,
}

fn tag_local_name(tag: &str) -> &str {
    tag.rsplit(':').next().unwrap_or(tag)
}

/// Find `<prefix:name ...>` or `<name ...>`; returns offset just past `>`.
fn find_open_tag(xml: &str, local_name: &str) -> Option<TagMatch> {
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find('<') {
        let lt = search_from + rel;
        let rest = &xml[lt + 1..];
        if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('!') {
            search_from = lt + 1;
            continue;
        }
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        if tag_local_name(&rest[..name_end]) == local_name {
            let gt = rest.find('>')?;
            return Some(TagMatch {
                end: lt + 1 + gt + 1,
                self_closing: rest[..gt].trim_end().ends_with('/'),
            });
        }
        search_from = lt + 1;
    }
    None
}

/// Find `</prefix:name>`; returns (start, end) offsets.
fn find_close_tag(xml: &str, local_name: &str) -> Option<(usize, usize)> {
    let mut search_from = 0;
    while let Some(rel) = xml[search_from..].find("</") {
        let lt = search_from + rel;
        let rest = &xml[lt + 2..];
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == '>')
            .unwrap_or(rest.len());
        if tag_local_name(&rest[..name_end]) == local_name {
            let gt = rest.find('>')?;
            return Some((lt, lt + 2 + gt + 1));
        }
        search_from = lt + 2;
    }
    None
}

fn element_text(xml: &str, local_name: &str) -> Option<String> {
    split_elements(xml, local_name)
        .into_iter()
        .next()
        .map(|inner| xml_unescape(inner.trim()))
}

pub fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let Some(semi) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

// ---------- FTP ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtpEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    /// Raw permission string (Unix listings), e.g. `drwxr-xr-x`.
    /// For MLSD entries this is synthesized from the `UNIX.mode`
    /// fact when the server sends one, else empty.
    pub permissions: String,
    /// Raw date/time text as the server sent it. MLSD entries
    /// carry the normalized `YYYY-MM-DD HH:MM:SS UTC` form of
    /// the `modify` fact.
    pub modified: String,
    /// Modification time as Unix seconds, when the server gave a
    /// machine-readable UTC timestamp (MLSD `modify`/`create`
    /// facts). `None` for LIST entries: their dates are
    /// locale-shaped text with no year/timezone guarantee, so no
    /// instant is invented from them.
    pub modified_unix: Option<i64>,
}

pub struct FtpClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    timeout: Duration,
    /// FEAT probe cache: `None` = not probed yet, `Some(lines)` =
    /// feature lines the server advertised (empty when FEAT was
    /// refused or unparseable, so it is never probed twice).
    features: Option<Vec<String>>,
    /// True once MLSD was refused as unimplemented (500/502/504)
    /// despite FEAT advertising MLST; listings then use LIST for
    /// the rest of the session instead of re-trying MLSD.
    mlsd_refused: bool,
    /// True once `OPTS MLST ...` fact selection was attempted.
    mlsd_facts_selected: bool,
    /// True once EPSV was refused as unimplemented/unsupported
    /// (500/501/502/504/522); data connections then use classic
    /// PASV for the rest of the session instead of re-trying EPSV
    /// before every transfer.
    epsv_refused: bool,
    /// True once MFMT was refused as unimplemented (500/502/504)
    /// despite FEAT advertising it; uploads then stop trying to
    /// preserve timestamps for the rest of the session.
    mfmt_refused: bool,
}

impl FtpClient {
    pub fn connect(host: &str, port: u16) -> Result<FtpClient> {
        Self::connect_with_timeout(host, port, Duration::from_secs(30))
    }

    pub fn connect_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<FtpClient> {
        let stream = connect(host, port, timeout)?;
        let writer = stream.try_clone()?;
        let mut client = FtpClient {
            reader: BufReader::new(stream),
            writer,
            timeout,
            features: None,
            mlsd_refused: false,
            mlsd_facts_selected: false,
            epsv_refused: false,
            mfmt_refused: false,
        };
        let (code, message) = client.read_reply()?;
        if code != 220 {
            return Err(NetError::Ftp { code, message });
        }
        Ok(client)
    }

    /// Read a (possibly multi-line) FTP reply: `230-...` continues until
    /// a line starting `230 `. The returned message joins every line's
    /// text with `\n` (continuation lines kept verbatim): FEAT and
    /// MLST carry their payload in the continuation lines, so dropping
    /// them would make those replies unreadable.
    fn read_reply(&mut self) -> Result<(u16, String)> {
        let mut code: Option<u16> = None;
        let mut message = String::new();
        loop {
            let mut line = String::new();
            if self.reader.read_line(&mut line)? == 0 {
                return invalid("ftp server closed connection");
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.len() >= 3 && line[..3].chars().all(|c| c.is_ascii_digit()) {
                let this_code: u16 = line[..3].parse().unwrap_or(0);
                let separator = line.as_bytes().get(3).copied();
                match code {
                    None => {
                        code = Some(this_code);
                        message = line[3..].trim_start_matches([' ', '-']).to_string();
                        if separator != Some(b'-') {
                            return Ok((this_code, message));
                        }
                        continue;
                    }
                    Some(first) if this_code == first && separator == Some(b' ') => {
                        let tail = line[3..].trim_start_matches(' ');
                        if !tail.is_empty() {
                            message.push('\n');
                            message.push_str(tail);
                        }
                        return Ok((first, message));
                    }
                    _ => {}
                }
            }
            // Continuation line of a multi-line reply.
            if code.is_none() {
                return invalid(format!("bad ftp reply: {line:?}"));
            }
            message.push('\n');
            message.push_str(line);
        }
    }

    fn command(&mut self, command: &str) -> Result<(u16, String)> {
        self.writer.write_all(command.as_bytes())?;
        self.writer.write_all(b"\r\n")?;
        self.read_reply()
    }

    fn expect(&mut self, command: &str, ok: &[u16]) -> Result<(u16, String)> {
        let (code, message) = self.command(command)?;
        if ok.contains(&code) {
            Ok((code, message))
        } else {
            Err(NetError::Ftp { code, message })
        }
    }

    pub fn login(&mut self, username: &str, password: &str) -> Result<()> {
        let (code, message) = self.command(&format!("USER {username}"))?;
        match code {
            230 => Ok(()),
            331 => {
                self.expect(&format!("PASS {password}"), &[230])?;
                Ok(())
            }
            _ => Err(NetError::Ftp { code, message }),
        }
    }

    pub fn pwd(&mut self) -> Result<String> {
        let (_, message) = self.expect("PWD", &[257])?;
        // 257 "/path" is the current directory; quotes inside are doubled.
        let Some(start) = message.find('"') else {
            return Ok(message);
        };
        let rest = &message[start + 1..];
        let mut path = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    path.push('"');
                } else {
                    break;
                }
            } else {
                path.push(c);
            }
        }
        Ok(path)
    }

    pub fn cwd(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("CWD {path}"), &[250])?;
        Ok(())
    }

    pub fn cdup(&mut self) -> Result<()> {
        self.expect("CDUP", &[200, 250])?;
        Ok(())
    }

    /// Open a passive data connection. EPSV (RFC 2428) is tried
    /// first: its reply carries only a port, so the data
    /// connection goes to the control connection's peer address —
    /// the only form that works over IPv6, and immune to the
    /// bogus/private IPv4 address a NATted server often puts in a
    /// PASV tuple. A server that refuses EPSV as unimplemented or
    /// unsupported (500/501/502/504, or 522 network protocol not
    /// supported) is remembered and classic PASV serves this and
    /// every later transfer on the session; any other EPSV error
    /// (421 closing, a malformed 229, a refused data connect) is
    /// surfaced, not masked by a PASV retry.
    fn passive_connect(&mut self) -> Result<TcpStream> {
        if !self.epsv_refused {
            let (code, message) = self.command("EPSV")?;
            match code {
                229 => {
                    let port = parse_epsv_response(&message)?;
                    let peer = self.writer.peer_addr()?;
                    return connect(&peer.ip().to_string(), port, self.timeout);
                }
                500 | 501 | 502 | 504 | 522 => {
                    self.epsv_refused = true;
                }
                _ => return Err(NetError::Ftp { code, message }),
            }
        }
        let (_, message) = self.expect("PASV", &[227])?;
        let (host, port) = parse_pasv_response(&message)?;
        connect(&host, port, self.timeout)
    }

    /// Run a transfer command over a fresh passive data connection.
    fn transfer(&mut self, command: &str) -> Result<Vec<u8>> {
        let mut data = self.passive_connect()?;
        let (code, message) = self.command(command)?;
        if code != 150 && code != 125 {
            return Err(NetError::Ftp { code, message });
        }
        let mut bytes = Vec::new();
        data.read_to_end(&mut bytes)?;
        drop(data);
        let (code, message) = self.read_reply()?;
        if code != 226 && code != 250 {
            return Err(NetError::Ftp { code, message });
        }
        Ok(bytes)
    }

    /// Probe FEAT once (RFC 2389) and cache the advertised feature
    /// lines (trimmed, e.g. `MLST type*;size*;modify*;`). A refused
    /// or malformed FEAT caches an empty list: feature probing is
    /// best-effort and must never break a session that plain LIST
    /// would have served. Transport errors still surface.
    pub fn features(&mut self) -> Result<&[String]> {
        if self.features.is_none() {
            let (code, message) = self.command("FEAT")?;
            self.features = Some(if code == 211 {
                parse_feat_reply(&message)
            } else {
                Vec::new()
            });
        }
        Ok(self.features.as_deref().unwrap_or(&[]))
    }

    /// Facts the server advertised for MLST/MLSD (from the FEAT
    /// `MLST` line, `*` selection markers stripped), or `None`
    /// when MLST is not advertised.
    fn advertised_mlst_facts(&mut self) -> Result<Option<Vec<String>>> {
        let features = self.features()?.to_vec();
        Ok(features.iter().find_map(|line| {
            let (name, rest) = line.split_once(char::is_whitespace)?;
            if !name.eq_ignore_ascii_case("MLST") {
                return None;
            }
            Some(
                rest.split(';')
                    .map(|fact| fact.trim().trim_end_matches('*').to_string())
                    .filter(|fact| !fact.is_empty())
                    .collect(),
            )
        }))
    }

    /// Ask the server to include the facts we consume (RFC 3659
    /// `OPTS MLST`), intersected with what FEAT advertised so we
    /// never request a fact the server does not know. Attempted
    /// once per session; a refusal is ignored (the server's
    /// default fact set still parses).
    fn select_mlsd_facts(&mut self, advertised: &[String]) -> Result<()> {
        if self.mlsd_facts_selected {
            return Ok(());
        }
        self.mlsd_facts_selected = true;
        const WANTED: [&str; 6] = ["type", "size", "modify", "create", "perm", "UNIX.mode"];
        let chosen: Vec<&str> = advertised
            .iter()
            .map(String::as_str)
            .filter(|fact| WANTED.iter().any(|w| w.eq_ignore_ascii_case(fact)))
            .collect();
        if !chosen.is_empty() {
            let _ = self.command(&format!("OPTS MLST {};", chosen.join(";")));
        }
        Ok(())
    }

    /// List a directory. When the server advertises MLST in FEAT,
    /// this uses RFC 3659 MLSD machine-readable listings (exact
    /// type/size and UTC `modify` timestamps, names with spaces
    /// unambiguous); otherwise — and when MLSD is refused as
    /// unimplemented despite the advertisement — it falls back to
    /// LIST parsing. A 550-style refusal (no such directory) is
    /// surfaced, not masked by a LIST retry.
    pub fn list(&mut self, path: Option<&str>) -> Result<Vec<FtpEntry>> {
        self.expect("TYPE I", &[200])?;
        if !self.mlsd_refused {
            if let Some(facts) = self.advertised_mlst_facts()? {
                self.select_mlsd_facts(&facts)?;
                let command = match path {
                    Some(p) => format!("MLSD {p}"),
                    None => "MLSD".to_string(),
                };
                match self.transfer(&command) {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes);
                        return Ok(text.lines().filter_map(parse_mlsd_line).collect());
                    }
                    Err(NetError::Ftp { code, .. }) if matches!(code, 500 | 502 | 504) => {
                        // Advertised but not implemented: remember
                        // and fall through to LIST for this and
                        // every later listing on the session.
                        self.mlsd_refused = true;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let command = match path {
            Some(p) => format!("LIST {p}"),
            None => "LIST".to_string(),
        };
        let bytes = self.transfer(&command)?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(text.lines().filter_map(parse_list_line).collect())
    }

    /// Stat one path with RFC 3659 MLST. Unlike [`Self::list`]
    /// there is no LIST fallback (a LIST of a file path is not a
    /// stat), so a server without MLST surfaces its refusal.
    pub fn mlst(&mut self, path: &str) -> Result<FtpEntry> {
        if path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        if let Some(facts) = self.advertised_mlst_facts()? {
            self.select_mlsd_facts(&facts)?;
        }
        let (_, message) = self.expect(&format!("MLST {path}"), &[250])?;
        // 250-Listing <path>\n <facts>; <name>\n250 End: the entry
        // is the continuation line starting with a space.
        message
            .lines()
            .find_map(|line| line.strip_prefix(' ').and_then(parse_mlsd_line))
            .ok_or_else(|| NetError::Invalid(format!("no MLST entry in reply: {message:?}")))
    }

    pub fn retr(&mut self, path: &str) -> Result<Vec<u8>> {
        self.retr_from(path, 0)
    }

    /// Download `path` starting at byte `offset` (RFC 959 `REST`,
    /// the resume mechanism): `TYPE I`, then `REST offset` must be
    /// accepted with 350 before the `RETR`. A server that refuses
    /// `REST` (502/504/550...) surfaces that refusal as an error —
    /// the transfer is never silently restarted from zero, which
    /// would corrupt a caller appending to a partial file.
    /// `offset == 0` is a plain [`FtpClient::retr`] and sends no
    /// `REST`. The returned bytes are only the tail from `offset`;
    /// verifying the total against [`FtpClient::size`] (or the
    /// listing size) is the caller's job, as in
    /// [`FtpClient::download_dir`].
    pub fn retr_from(&mut self, path: &str, offset: u64) -> Result<Vec<u8>> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        self.expect("TYPE I", &[200])?;
        if offset > 0 {
            self.expect(&format!("REST {offset}"), &[350])?;
        }
        self.transfer(&format!("RETR {path}"))
    }

    /// Size of `path` in bytes via RFC 3659 `SIZE` (`213 <bytes>`),
    /// measured in binary mode (`TYPE I` first, since the RFC makes
    /// the answer type-dependent) so it matches what
    /// [`FtpClient::retr`] would transfer. A 213 reply whose size
    /// does not parse as a non-negative integer is an error, never
    /// a guessed size; a server without `SIZE` surfaces its
    /// refusal code.
    pub fn size(&mut self, path: &str) -> Result<u64> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        self.expect("TYPE I", &[200])?;
        let (_, message) = self.expect(&format!("SIZE {path}"), &[213])?;
        message
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| NetError::Invalid(format!("bad SIZE reply: {message:?}")))
    }

    pub fn stor(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.expect("TYPE I", &[200])?;
        let mut stream = self.passive_connect()?;
        let (code, message) = self.command(&format!("STOR {path}"))?;
        if code != 150 && code != 125 {
            return Err(NetError::Ftp { code, message });
        }
        stream.write_all(data)?;
        drop(stream);
        let (code, message) = self.read_reply()?;
        if code != 226 && code != 250 {
            return Err(NetError::Ftp { code, message });
        }
        Ok(())
    }

    pub fn delete(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("DELE {path}"), &[250])?;
        Ok(())
    }

    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("MKD {path}"), &[257])?;
        Ok(())
    }

    /// Remove a directory with RMD. Servers refuse non-empty
    /// directories (typically 550); that error is surfaced as-is,
    /// no recursive delete is attempted.
    pub fn remove_dir(&mut self, path: &str) -> Result<()> {
        self.expect(&format!("RMD {path}"), &[250])?;
        Ok(())
    }

    /// Rename (or move) `from` to `to` with the RNFR/RNTO pair.
    /// RNTO is only sent after the server accepts RNFR with 350;
    /// a refused RNFR surfaces its error and leaves the session
    /// usable for the next command.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.expect(&format!("RNFR {from}"), &[350])?;
        self.expect(&format!("RNTO {to}"), &[250])?;
        Ok(())
    }

    /// Whether FEAT advertised `name` (case-insensitive first word
    /// of a feature line, e.g. `MFMT` in `MFMT` or `MLST` in
    /// `MLST type*;size*;`). Probes FEAT once, like
    /// [`FtpClient::features`].
    fn advertises(&mut self, name: &str) -> Result<bool> {
        Ok(self.features()?.iter().any(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|word| word.eq_ignore_ascii_case(name))
        }))
    }

    /// Modification time of `path` as Unix seconds, via RFC 3659
    /// MDTM (`213 YYYYMMDDHHMMSS[.fraction]`, UTC). A 213 reply
    /// whose timestamp does not parse is an error, never a guessed
    /// instant; a server without MDTM surfaces its refusal code.
    pub fn mdtm(&mut self, path: &str) -> Result<i64> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        let (_, message) = self.expect(&format!("MDTM {path}"), &[213])?;
        let stamp = message.split_whitespace().next().unwrap_or("");
        parse_mlsd_time(stamp)
            .map(|(unix, _)| unix)
            .ok_or_else(|| NetError::Invalid(format!("bad MDTM reply: {message:?}")))
    }

    /// Set the modification time of `path` via RFC 3659 MFMT.
    /// `unix` must fall in years 0000-9999 (the wire format's
    /// range); anything outside is refused before sending. The
    /// RFC reply is 213; 200/250 are accepted too because some
    /// servers answer MFMT with a plain success code. Callers who
    /// only want this when supported should check FEAT first, as
    /// [`FtpClient::upload_dir`] does.
    pub fn set_modified(&mut self, path: &str, unix: i64) -> Result<()> {
        if path.is_empty() || path.contains(['\r', '\n']) {
            return invalid(format!("bad ftp path: {path:?}"));
        }
        let Some(stamp) = format_mlsd_time(unix) else {
            return invalid(format!("modification time out of range: {unix}"));
        };
        self.expect(&format!("MFMT {stamp} {path}"), &[213, 200, 250])?;
        Ok(())
    }

    /// Recursively upload a local directory tree to `remote`
    /// (created with MKD, files sent with STOR, parents before
    /// children, entries in name order). A remote directory that
    /// already exists is merged into: MKD answering 550 is only
    /// accepted after CWD proves the directory is there (the
    /// session's working directory is restored afterwards), so a
    /// permission refusal is never mistaken for "already exists".
    ///
    /// Partial failure is reported, not hidden: a refused STOR,
    /// unreadable local file, symlink (never followed, so cycles
    /// cannot loop), non-UTF-8 name, or name containing CR/LF
    /// (which would inject FTP commands) lands in
    /// [`FtpUploadReport::errors`] and siblings still upload. A
    /// transport-level failure aborts the rest of the walk, since
    /// the session can no longer be trusted. Only upfront
    /// validation (missing/non-directory local path, empty or
    /// CR/LF remote path) returns `Err`. Files are read whole
    /// into memory, like [`FtpClient::stor`]. When FEAT
    /// advertises MFMT, each uploaded file's local modification
    /// time is restored on the server (counted in
    /// [`FtpUploadReport::mtimes_preserved`]); without the
    /// advertisement no MFMT is sent and the server stamps the
    /// upload moment, as before.
    pub fn upload_dir(&mut self, local: &Path, remote: &str) -> Result<FtpUploadReport> {
        self.upload_dir_progress(local, remote, &mut |_, _| true)
    }

    /// [`FtpClient::upload_dir`] with progress and cooperative
    /// cancellation between entries: `progress(items_done, 0)`
    /// (the total is not known before the walk) returning
    /// `false` stops the walk and sets
    /// [`FtpUploadReport::cancelled`]. A single file's STOR is
    /// not interrupted mid-transfer.
    pub fn upload_dir_progress(
        &mut self,
        local: &Path,
        remote: &str,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<FtpUploadReport> {
        if remote.is_empty() || remote.contains(['\r', '\n']) {
            return invalid(format!("bad remote upload path: {remote:?}"));
        }
        let metadata = std::fs::metadata(local)?;
        if !metadata.is_dir() {
            return invalid(format!("not a directory: {}", local.display()));
        }
        let remote = remote.trim_end_matches('/');
        let remote = if remote.is_empty() { "/" } else { remote };
        let mut report = FtpUploadReport::default();
        self.upload_dir_inner(local, remote, &mut report, progress);
        Ok(report)
    }

    /// Returns false when the walk must stop (broken session).
    fn upload_dir_inner(
        &mut self,
        local: &Path,
        remote: &str,
        report: &mut FtpUploadReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        match self.ensure_remote_dir(remote, report) {
            DirOutcome::Usable => {}
            DirOutcome::Skip => return true,
            DirOutcome::Abort => return false,
        }
        let entries = match std::fs::read_dir(local) {
            Ok(entries) => entries,
            Err(e) => {
                report.errors.push(format!("{}: {e}", local.display()));
                return true;
            }
        };
        let mut entries: Vec<_> = entries.collect();
        entries.sort_by_key(|e| e.as_ref().map(|e| e.file_name()).unwrap_or_default());
        for entry in entries {
            if !progress(
                (report.files_uploaded + report.dirs_created + report.dirs_existing) as u64,
                0,
            ) {
                report.cancelled = true;
                return false;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    report.errors.push(format!("{}: {e}", local.display()));
                    continue;
                }
            };
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                report.errors.push(format!(
                    "{}: skipped, name is not valid UTF-8",
                    entry.path().display()
                ));
                continue;
            };
            if name.contains(['\r', '\n']) {
                report.errors.push(format!(
                    "{}: skipped, name contains a line break",
                    entry.path().display()
                ));
                continue;
            }
            let child_remote = if remote == "/" {
                format!("/{name}")
            } else {
                format!("{remote}/{name}")
            };
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e) => {
                    report.errors.push(format!("{child_remote}: {e}"));
                    continue;
                }
            };
            if file_type.is_symlink() {
                report
                    .errors
                    .push(format!("{child_remote}: skipped, symlink not followed"));
            } else if file_type.is_dir() {
                if !self.upload_dir_inner(&entry.path(), &child_remote, report, progress) {
                    return false;
                }
            } else if file_type.is_file() {
                match std::fs::read(entry.path()) {
                    Ok(data) => match self.stor(&child_remote, &data) {
                        Ok(()) => {
                            report.files_uploaded += 1;
                            report.bytes_uploaded += data.len() as u64;
                            if !self.preserve_upload_mtime(&entry.path(), &child_remote, report) {
                                return false;
                            }
                        }
                        Err(e @ NetError::Ftp { .. }) => {
                            // Server refused this file; the session
                            // is still usable for its siblings.
                            report.errors.push(format!("{child_remote}: {e}"));
                        }
                        Err(e) => {
                            report.errors.push(format!("{child_remote}: {e}"));
                            return false;
                        }
                    },
                    Err(e) => report.errors.push(format!("{child_remote}: {e}")),
                }
            } else {
                report
                    .errors
                    .push(format!("{child_remote}: skipped, not a regular file"));
            }
        }
        true
    }

    /// After a successful STOR, restore the local file's
    /// modification time on the server with MFMT — but only when
    /// FEAT advertises MFMT, so servers without it are never sent
    /// a command they would refuse per file. A refusal despite
    /// the advertisement (500/502/504) is remembered for the
    /// session; any MFMT failure lands in the report's errors
    /// (the file itself uploaded fine) and siblings continue.
    /// Returns false only on a transport failure, when the
    /// session can no longer be trusted.
    fn preserve_upload_mtime(
        &mut self,
        local: &Path,
        remote: &str,
        report: &mut FtpUploadReport,
    ) -> bool {
        if self.mfmt_refused {
            return true;
        }
        match self.advertises("MFMT") {
            Ok(false) => return true,
            Ok(true) => {}
            Err(e) => {
                report
                    .errors
                    .push(format!("{remote}: uploaded, timestamp not preserved: {e}"));
                return false;
            }
        }
        let unix = std::fs::metadata(local)
            .and_then(|m| m.modified())
            .ok()
            .and_then(system_time_unix);
        let Some(unix) = unix else {
            report.errors.push(format!(
                "{remote}: uploaded, local modification time unreadable"
            ));
            return true;
        };
        match self.set_modified(remote, unix) {
            Ok(()) => report.mtimes_preserved += 1,
            Err(NetError::Ftp { code, message }) => {
                if matches!(code, 500 | 502 | 504) {
                    self.mfmt_refused = true;
                }
                report.errors.push(format!(
                    "{remote}: uploaded, timestamp not preserved: ftp {code} {message}"
                ));
            }
            Err(e @ NetError::Invalid(_)) => {
                report
                    .errors
                    .push(format!("{remote}: uploaded, timestamp not preserved: {e}"));
            }
            Err(e) => {
                report
                    .errors
                    .push(format!("{remote}: uploaded, timestamp not preserved: {e}"));
                return false;
            }
        }
        true
    }

    fn ensure_remote_dir(&mut self, remote: &str, report: &mut FtpUploadReport) -> DirOutcome {
        if remote == "/" {
            report.dirs_existing += 1;
            return DirOutcome::Usable;
        }
        match self.command(&format!("MKD {remote}")) {
            Ok((257, _)) => {
                report.dirs_created += 1;
                DirOutcome::Usable
            }
            Ok((550, message)) => {
                // 550 covers both "already exists" and "permission
                // denied"; only a successful CWD distinguishes them.
                let saved = match self.pwd() {
                    Ok(saved) => saved,
                    Err(e) => {
                        report.errors.push(format!(
                            "{remote}: ftp 550 {message} (could not verify: {e})"
                        ));
                        return DirOutcome::Skip;
                    }
                };
                if self.cwd(remote).is_err() {
                    report.errors.push(format!("{remote}: ftp 550 {message}"));
                    return DirOutcome::Skip;
                }
                if let Err(e) = self.cwd(&saved) {
                    report.errors.push(format!(
                        "{remote}: could not restore working directory {saved}: {e}; upload stopped"
                    ));
                    return DirOutcome::Abort;
                }
                report.dirs_existing += 1;
                DirOutcome::Usable
            }
            Ok((code, message)) => {
                report
                    .errors
                    .push(format!("{remote}: ftp {code} {message}"));
                DirOutcome::Skip
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                DirOutcome::Abort
            }
        }
    }

    /// Recursively download the remote directory `remote` into the
    /// local directory `local` (created if needed, merged into if it
    /// already exists; parents before children, entries in name
    /// order). The mirror of [`FtpClient::upload_dir`].
    ///
    /// Server-supplied names are untrusted: an entry whose name is
    /// empty or contains a path separator, CR/LF, or NUL is skipped
    /// with an error rather than allowed to escape `local` or inject
    /// FTP commands, `.`/`..` listing rows are ignored, symlinks are
    /// never followed (skipped with an error, so cycles cannot
    /// loop), and a duplicate name within one listing is skipped
    /// after the first. Existing local files are never overwritten:
    /// they land in [`FtpDownloadReport::errors`] and siblings still
    /// download. A server-refused LIST/RETR is likewise per-item; a
    /// transport-level failure aborts the rest of the walk, since
    /// the session can no longer be trusted. Depth is capped at 64
    /// and the walk at 100,000 entries. Only upfront validation
    /// (empty or CR/LF remote path, local path is an existing file)
    /// returns `Err`. Files are held whole in memory, like
    /// [`FtpClient::retr`]. A file whose MLSD listing carried a
    /// `modify` timestamp gets that instant restored locally
    /// (counted in [`FtpDownloadReport::mtimes_preserved`]);
    /// LIST-only entries keep the download moment, since their
    /// dates carry no trustworthy instant.
    pub fn download_dir(&mut self, remote: &str, local: &Path) -> Result<FtpDownloadReport> {
        self.download_dir_progress(remote, local, &mut |_, _| true)
    }

    /// [`FtpClient::download_dir`] with progress and cooperative
    /// cancellation between entries (see
    /// [`FtpClient::upload_dir_progress`]).
    pub fn download_dir_progress(
        &mut self,
        remote: &str,
        local: &Path,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<FtpDownloadReport> {
        if remote.is_empty() || remote.contains(['\r', '\n']) {
            return invalid(format!("bad remote download path: {remote:?}"));
        }
        if let Ok(metadata) = std::fs::metadata(local) {
            if !metadata.is_dir() {
                return invalid(format!("not a directory: {}", local.display()));
            }
        }
        let remote = remote.trim_end_matches('/');
        let remote = if remote.is_empty() { "/" } else { remote };
        let mut report = FtpDownloadReport::default();
        let mut budget = FtpWalkBudget::default();
        self.download_dir_inner(remote, local, 0, &mut budget, &mut report, progress);
        Ok(report)
    }

    /// Returns false when the walk must stop (broken session).
    fn download_dir_inner(
        &mut self,
        remote: &str,
        local: &Path,
        depth: usize,
        budget: &mut FtpWalkBudget,
        report: &mut FtpDownloadReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        if depth > FTP_WALK_MAX_DEPTH {
            report.errors.push(format!(
                "{remote}: skipped, deeper than {FTP_WALK_MAX_DEPTH} levels"
            ));
            return true;
        }
        let existed = local.is_dir();
        if let Err(e) = std::fs::create_dir_all(local) {
            report.errors.push(format!("{}: {e}", local.display()));
            return true;
        }
        if existed {
            report.dirs_existing += 1;
        } else {
            report.dirs_created += 1;
        }
        let mut entries = match self.list(Some(remote)) {
            Ok(entries) => entries,
            Err(e @ NetError::Ftp { .. }) => {
                report.errors.push(format!("{remote}: {e}"));
                return true;
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                return false;
            }
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut seen: Vec<String> = Vec::new();
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if !progress(
                (report.files_downloaded + report.dirs_created + report.dirs_existing) as u64,
                0,
            ) {
                report.cancelled = true;
                return false;
            }
            if !budget.take() {
                report.errors.push(format!(
                    "{remote}: stopped, more than {FTP_WALK_MAX_ENTRIES} entries"
                ));
                return false;
            }
            if !ftp_child_name_ok(&entry.name) {
                report.errors.push(format!(
                    "{remote}: skipped entry with unsafe name {:?}",
                    entry.name
                ));
                continue;
            }
            if seen.contains(&entry.name) {
                report.errors.push(format!(
                    "{remote}/{}: skipped, duplicate name in listing",
                    entry.name
                ));
                continue;
            }
            seen.push(entry.name.clone());
            let child_remote = ftp_join(remote, &entry.name);
            let child_local = local.join(&entry.name);
            if entry.is_symlink {
                report
                    .errors
                    .push(format!("{child_remote}: skipped, symlink not followed"));
            } else if entry.is_dir {
                if !self.download_dir_inner(
                    &child_remote,
                    &child_local,
                    depth + 1,
                    budget,
                    report,
                    progress,
                ) {
                    return false;
                }
            } else if child_local.exists() {
                // Resume, never overwrite: a local regular file
                // strictly smaller than the listed remote size is
                // treated as a partial download of this file (the
                // standard FTP resume assumption — the prefix cannot
                // be verified without a hash the protocol does not
                // offer) and completed with REST + append. Anything
                // else (same size, larger, not a regular file, or a
                // listing with no usable size) is left untouched and
                // reported, exactly as before.
                let local_len = std::fs::metadata(&child_local)
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len());
                match local_len {
                    Some(len) if len > 0 && len < entry.size => {
                        if !self.resume_download(&child_remote, &child_local, len, &entry, report) {
                            return false;
                        }
                    }
                    _ => {
                        report.errors.push(format!(
                            "{}: skipped, local file already exists",
                            child_local.display()
                        ));
                    }
                }
            } else {
                match self.retr(&child_remote) {
                    Ok(data) => match std::fs::write(&child_local, &data) {
                        Ok(()) => {
                            report.files_downloaded += 1;
                            report.bytes_downloaded += data.len() as u64;
                            // Keep the server's modification time
                            // (MLSD `modify`) instead of stamping
                            // the download moment. LIST entries
                            // carry no trustworthy instant, so
                            // their files keep the write time.
                            if let Some(unix) = entry.modified_unix {
                                match set_local_mtime(&child_local, unix) {
                                    Ok(()) => report.mtimes_preserved += 1,
                                    Err(e) => report.errors.push(format!(
                                        "{}: downloaded, timestamp not preserved: {e}",
                                        child_local.display()
                                    )),
                                }
                            }
                        }
                        Err(e) => {
                            // Never leave a partial file claiming
                            // to be the download.
                            let _ = std::fs::remove_file(&child_local);
                            report
                                .errors
                                .push(format!("{}: {e}", child_local.display()));
                        }
                    },
                    Err(e @ NetError::Ftp { .. }) => {
                        report.errors.push(format!("{child_remote}: {e}"));
                    }
                    Err(e) => {
                        report.errors.push(format!("{child_remote}: {e}"));
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Complete a partial local file (`local_len` bytes already on
    /// disk) from `remote` with `REST` + append. Returns false only
    /// on a transport failure, where the session can no longer be
    /// trusted and the walk must stop. The completed length is
    /// verified against the listed remote size: a short or overlong
    /// tail is a per-item error and the file is left as-is (still
    /// resumable), never counted as downloaded. A refused `REST`
    /// likewise leaves the partial file untouched.
    fn resume_download(
        &mut self,
        remote: &str,
        local: &Path,
        local_len: u64,
        entry: &FtpEntry,
        report: &mut FtpDownloadReport,
    ) -> bool {
        use std::io::Write as _;
        let tail = match self.retr_from(remote, local_len) {
            Ok(tail) => tail,
            Err(e @ NetError::Ftp { .. }) => {
                report
                    .errors
                    .push(format!("{remote}: resume refused, partial file kept: {e}"));
                return true;
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                return false;
            }
        };
        if local_len + tail.len() as u64 != entry.size {
            report.errors.push(format!(
                "{remote}: resume sent {} bytes for a {}-byte file with {local_len} already present; partial file kept",
                tail.len(),
                entry.size
            ));
            return true;
        }
        let appended = std::fs::OpenOptions::new()
            .append(true)
            .open(local)
            .and_then(|mut f| f.write_all(&tail));
        match appended {
            Ok(()) => {
                report.files_downloaded += 1;
                report.files_resumed += 1;
                report.bytes_downloaded += tail.len() as u64;
                if let Some(unix) = entry.modified_unix {
                    match set_local_mtime(local, unix) {
                        Ok(()) => report.mtimes_preserved += 1,
                        Err(e) => report.errors.push(format!(
                            "{}: downloaded, timestamp not preserved: {e}",
                            local.display()
                        )),
                    }
                }
            }
            Err(e) => {
                report
                    .errors
                    .push(format!("{}: resume append failed: {e}", local.display()));
            }
        }
        true
    }

    /// Recursively delete the remote directory `remote`: children
    /// first (DELE for files and symlinks — a link itself is
    /// removed, never followed — then RMD for each emptied
    /// sub-directory), and `remote` itself last. A directory whose
    /// contents could not all be removed is left in place and
    /// reported, never claimed deleted; siblings of a failed item
    /// still proceed. Unsafe server-supplied names (separator,
    /// CR/LF, NUL) are skipped with an error instead of being sent
    /// back as commands, `.`/`..` rows are ignored, and depth /
    /// entry caps match [`FtpClient::download_dir`]. Only upfront
    /// validation returns `Err`: empty, CR/LF, `.`/`..`, or the
    /// server root `/` (refused outright — recursive delete must
    /// name a real folder).
    pub fn remove_dir_recursive(&mut self, remote: &str) -> Result<FtpDeleteReport> {
        self.remove_dir_recursive_progress(remote, &mut |_, _| true)
    }

    /// [`FtpClient::remove_dir_recursive`] with progress and
    /// cooperative cancellation between entries (see
    /// [`FtpClient::upload_dir_progress`]). Cancellation never
    /// removes a parent whose contents remain.
    pub fn remove_dir_recursive_progress(
        &mut self,
        remote: &str,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<FtpDeleteReport> {
        let trimmed = remote.trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." || remote.contains(['\r', '\n'])
        {
            return invalid(format!("bad remote delete path: {remote:?}"));
        }
        let mut report = FtpDeleteReport::default();
        let mut budget = FtpWalkBudget::default();
        self.remove_dir_recursive_inner(trimmed, 0, &mut budget, &mut report, progress);
        Ok(report)
    }

    /// Returns false when the walk must stop (broken session).
    /// Whether this directory itself was removed is visible in the
    /// report counts/errors, so callers do not need a second flag.
    fn remove_dir_recursive_inner(
        &mut self,
        remote: &str,
        depth: usize,
        budget: &mut FtpWalkBudget,
        report: &mut FtpDeleteReport,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> bool {
        if depth > FTP_WALK_MAX_DEPTH {
            report.errors.push(format!(
                "{remote}: skipped, deeper than {FTP_WALK_MAX_DEPTH} levels"
            ));
            return true;
        }
        let errors_before = report.errors.len();
        let mut entries = match self.list(Some(remote)) {
            Ok(entries) => entries,
            Err(e @ NetError::Ftp { .. }) => {
                report.errors.push(format!("{remote}: {e}"));
                return true;
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                return false;
            }
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut seen: Vec<String> = Vec::new();
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if !budget.take() {
                report.errors.push(format!(
                    "{remote}: stopped, more than {FTP_WALK_MAX_ENTRIES} entries"
                ));
                return false;
            }
            if !ftp_child_name_ok(&entry.name) {
                report.errors.push(format!(
                    "{remote}: skipped entry with unsafe name {:?}",
                    entry.name
                ));
                continue;
            }
            if seen.contains(&entry.name) {
                report.errors.push(format!(
                    "{remote}/{}: skipped, duplicate name in listing",
                    entry.name
                ));
                continue;
            }
            if !progress((report.files_deleted + report.dirs_deleted) as u64, 0) {
                report.cancelled = true;
                return false;
            }
            seen.push(entry.name.clone());
            let child = ftp_join(remote, &entry.name);
            if entry.is_dir && !entry.is_symlink {
                if !self.remove_dir_recursive_inner(&child, depth + 1, budget, report, progress) {
                    return false;
                }
            } else {
                match self.delete(&child) {
                    Ok(()) => report.files_deleted += 1,
                    Err(e @ NetError::Ftp { .. }) => {
                        report.errors.push(format!("{child}: {e}"));
                    }
                    Err(e) => {
                        report.errors.push(format!("{child}: {e}"));
                        return false;
                    }
                }
            }
        }
        if report.cancelled {
            return false;
        }
        if report.errors.len() > errors_before {
            report
                .errors
                .push(format!("{remote}: not removed, contents remain"));
            return true;
        }
        match self.remove_dir(remote) {
            Ok(()) => {
                report.dirs_deleted += 1;
                true
            }
            Err(e @ NetError::Ftp { .. }) => {
                report.errors.push(format!("{remote}: {e}"));
                true
            }
            Err(e) => {
                report.errors.push(format!("{remote}: {e}"));
                false
            }
        }
    }

    pub fn quit(mut self) {
        let _ = self.command("QUIT");
    }
}

/// Outcome of a recursive FTP folder upload; see
/// [`FtpClient::upload_dir`]. `errors` holds one entry per
/// skipped/failed item (`remote/path: reason`), so a non-empty
/// list means the upload was partial even when counts are > 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FtpUploadReport {
    pub files_uploaded: usize,
    pub dirs_created: usize,
    /// Remote directories that already existed and were merged into.
    pub dirs_existing: usize,
    pub bytes_uploaded: u64,
    /// Files whose local modification time was restored on the
    /// server with MFMT (only attempted when FEAT advertises it).
    pub mtimes_preserved: usize,
    pub errors: Vec<String>,
    /// The progress callback requested cancellation; the walk
    /// stopped between entries and counts describe what was
    /// already transferred, never a completed tree.
    pub cancelled: bool,
}

/// Outcome of a recursive FTP folder download; see
/// [`FtpClient::download_dir`]. `errors` holds one entry per
/// skipped/failed item, so a non-empty list means the download
/// was partial even when counts are > 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FtpDownloadReport {
    pub files_downloaded: usize,
    /// Subset of `files_downloaded` completed by resuming a
    /// partial local file with `REST` instead of downloading
    /// from byte zero.
    pub files_resumed: usize,
    pub dirs_created: usize,
    /// Local directories that already existed and were merged into.
    pub dirs_existing: usize,
    pub bytes_downloaded: u64,
    /// Files whose server modification time (MLSD `modify`) was
    /// restored on the local copy.
    pub mtimes_preserved: usize,
    pub errors: Vec<String>,
    /// See [`FtpUploadReport::cancelled`].
    pub cancelled: bool,
}

/// Outcome of a recursive FTP folder delete; see
/// [`FtpClient::remove_dir_recursive`]. `errors` holds one entry
/// per item left behind, so a non-empty list means the folder
/// (or part of it) is still on the server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FtpDeleteReport {
    pub files_deleted: usize,
    pub dirs_deleted: usize,
    pub errors: Vec<String>,
    /// See [`FtpUploadReport::cancelled`]. A cancelled delete
    /// leaves every not-yet-removed item (and its parents) in
    /// place.
    pub cancelled: bool,
}

const FTP_WALK_MAX_DEPTH: usize = 64;
const FTP_WALK_MAX_ENTRIES: usize = 100_000;

/// Entry budget shared across one recursive walk, so a hostile or
/// looping listing cannot keep the client busy forever.
#[derive(Default)]
struct FtpWalkBudget {
    taken: usize,
}

impl FtpWalkBudget {
    fn take(&mut self) -> bool {
        self.taken += 1;
        self.taken <= FTP_WALK_MAX_ENTRIES
    }
}

/// A server-supplied child name is safe to join onto a remote path
/// and a local path only when it is a single plain component.
fn ftp_child_name_ok(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\r', '\n', '\0'])
}

fn ftp_join(remote: &str, name: &str) -> String {
    if remote == "/" {
        format!("/{name}")
    } else {
        format!("{remote}/{name}")
    }
}

enum DirOutcome {
    Usable,
    /// This subtree is skipped; siblings may continue.
    Skip,
    /// Session state is untrustworthy; stop the whole walk.
    Abort,
}

/// Parse `227 Entering Passive Mode (127,0,0,1,195,80).`
pub fn parse_pasv_response(message: &str) -> Result<(String, u16)> {
    let start = message
        .find('(')
        .ok_or_else(|| NetError::Invalid(format!("no pasv tuple in: {message}")))?;
    let end = message
        .find(')')
        .ok_or_else(|| NetError::Invalid(format!("no pasv tuple in: {message}")))?;
    let parts: Vec<u16> = message[start + 1..end]
        .split(',')
        .map(|p| p.trim().parse::<u16>())
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| NetError::Invalid(format!("bad pasv tuple in: {message}")))?;
    if parts.len() != 6 || parts.iter().any(|p| *p > 255) {
        return invalid(format!("bad pasv tuple in: {message}"));
    }
    Ok((
        format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]),
        parts[4] * 256 + parts[5],
    ))
}

/// Parse `229 Entering Extended Passive Mode (|||6446|).`
/// (RFC 2428 §3): inside the parentheses the first character is
/// the delimiter, the next two fields (network protocol and
/// address) must be empty, and the last field is the TCP port.
/// Anything else — a non-empty protocol/address field, a missing
/// or mismatched delimiter, port 0 or above 65535 — is refused
/// rather than guessed at.
pub fn parse_epsv_response(message: &str) -> Result<u16> {
    let bad = || NetError::Invalid(format!("bad epsv reply: {message}"));
    let start = message.find('(').ok_or_else(bad)?;
    let end = message[start..]
        .find(')')
        .map(|i| start + i)
        .ok_or_else(bad)?;
    let inner = &message[start + 1..end];
    let mut chars = inner.chars();
    let delim = chars.next().ok_or_else(bad)?;
    if delim.is_ascii_digit() || !delim.is_ascii_graphic() {
        return Err(bad());
    }
    // Exactly: delim delim delim <digits> delim, nothing else.
    let rest = chars.as_str();
    let port_text = rest
        .strip_prefix(delim)
        .and_then(|r| r.strip_prefix(delim))
        .and_then(|r| r.strip_suffix(delim))
        .ok_or_else(bad)?;
    if port_text.is_empty() || !port_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match port_text.parse::<u32>() {
        Ok(port) if (1..=65535).contains(&port) => Ok(port as u16),
        _ => Err(bad()),
    }
}

/// Parse one `LIST` line, Unix (`-rw-r--r-- 1 user group 123 Jan 1 2020
/// name`) or DOS (`01-01-20  10:00AM <DIR> name`) style.
pub fn parse_list_line(line: &str) -> Option<FtpEntry> {
    let line = line.trim_end();
    if line.is_empty() || line.starts_with("total ") {
        return None;
    }
    // DOS style: MM-DD-YY hh:mmAM <DIR>|size name
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() >= 4
        && fields[0].len() == 8
        && fields[0].as_bytes().get(2) == Some(&b'-')
        && (fields[1].ends_with("AM") || fields[1].ends_with("PM"))
    {
        let is_dir = fields[2] == "<DIR>";
        let size = if is_dir {
            0
        } else {
            fields[2].parse().unwrap_or(0)
        };
        let name = fields[3..].join(" ");
        return Some(FtpEntry {
            name,
            is_dir,
            is_symlink: false,
            size,
            permissions: String::new(),
            modified: format!("{} {}", fields[0], fields[1]),
            modified_unix: None,
        });
    }
    // Unix style: perms links owner group size Mon day time/year name...
    if fields.len() < 9 {
        return None;
    }
    let permissions = fields[0];
    if permissions.len() < 10
        || !matches!(
            permissions.as_bytes()[0],
            b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's'
        )
    {
        return None;
    }
    let is_dir = permissions.starts_with('d');
    let is_symlink = permissions.starts_with('l');
    let size = fields[4].parse().unwrap_or(0);
    let modified = format!("{} {} {}", fields[5], fields[6], fields[7]);
    let mut name = fields[8..].join(" ");
    if is_symlink {
        if let Some((target, _)) = name.split_once(" -> ") {
            name = target.to_string();
        }
    }
    Some(FtpEntry {
        name,
        is_dir,
        is_symlink,
        size,
        permissions: permissions.to_string(),
        modified,
        modified_unix: None,
    })
}

/// Parse a FEAT reply message (continuation lines joined with
/// `\n`, see `read_reply`) into feature lines: indented lines
/// between the `211-...` header and the `211 ...` terminator,
/// trimmed. Header/terminator text is not a feature.
pub fn parse_feat_reply(message: &str) -> Vec<String> {
    message
        .lines()
        .skip(1)
        .filter(|line| line.starts_with(char::is_whitespace))
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

/// Parse one RFC 3659 MLSD/MLST entry line:
/// `type=file;size=123;modify=20261213120000;UNIX.mode=0644; name`.
/// Fact names are case-insensitive; unknown facts are ignored.
/// `cdir`/`pdir` rows (the directory itself and its parent) yield
/// `None`, matching how LIST callers already skip `.`/`..`.
/// The pathname may contain spaces; a leading path prefix some
/// servers echo (`/pub/name`) is reduced to the final component,
/// which is what listing consumers join onto the listed folder.
pub fn parse_mlsd_line(line: &str) -> Option<FtpEntry> {
    let line = line.trim_end_matches(['\r', '\n']);
    let (facts, pathname) = line.split_once("; ")?;
    let pathname = pathname.trim_end_matches('/');
    let name = pathname.rsplit('/').next().unwrap_or(pathname);
    if name.is_empty() {
        return None;
    }
    let mut entry = FtpEntry {
        name: name.to_string(),
        is_dir: false,
        is_symlink: false,
        size: 0,
        permissions: String::new(),
        modified: String::new(),
        modified_unix: None,
    };
    let mut mode: Option<u32> = None;
    let mut created_unix: Option<i64> = None;
    for fact in facts.split(';') {
        let Some((key, value)) = fact.split_once('=') else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "type" => {
                let value = value.trim().to_ascii_lowercase();
                match value.as_str() {
                    "cdir" | "pdir" => return None,
                    "dir" => entry.is_dir = true,
                    // vsftpd/Pure-FTPd spell links OS.unix=symlink
                    // (the value itself contains '='); some use
                    // plain "symlink"/"slink".
                    v if v.ends_with("symlink") || v.ends_with("slink") => {
                        entry.is_symlink = true;
                    }
                    _ => {}
                }
            }
            "size" => entry.size = value.trim().parse().unwrap_or(0),
            "modify" => {
                if let Some((unix, text)) = parse_mlsd_time(value.trim()) {
                    entry.modified_unix = Some(unix);
                    entry.modified = text;
                }
            }
            "create" => {
                created_unix = parse_mlsd_time(value.trim()).map(|(unix, _)| unix);
            }
            "unix.mode" => {
                mode = u32::from_str_radix(value.trim(), 8).ok();
            }
            _ => {}
        }
    }
    if entry.modified_unix.is_none() {
        entry.modified_unix = created_unix;
    }
    if let Some(mode) = mode {
        entry.permissions = unix_mode_string(mode, entry.is_dir, entry.is_symlink);
    }
    Some(entry)
}

/// Parse an RFC 3659 timestamp `YYYYMMDDHHMMSS[.fraction]` (UTC)
/// into Unix seconds plus a normalized display string. Out-of-range
/// fields (month 13, Feb 30, hour 24, leap second 60) yield `None`
/// rather than a silently rolled-over instant.
pub fn parse_mlsd_time(value: &str) -> Option<(i64, String)> {
    let digits = value.split('.').next()?;
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = |range: std::ops::Range<usize>| digits[range].parse::<i64>().ok();
    let (year, month, day) = (num(0..4)?, num(4..6)?, num(6..8)?);
    let (hour, minute, second) = (num(8..10)?, num(10..12)?, num(12..14)?);
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    if day < 1 || day > days_in_month {
        return None;
    }
    // Days from civil date (Howard Hinnant's algorithm), relative
    // to 1970-01-01.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let unix = days * 86400 + hour * 3600 + minute * 60 + second;
    Some((
        unix,
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC"),
    ))
}

/// Format Unix seconds as an RFC 3659 timestamp
/// `YYYYMMDDHHMMSS` (UTC), the inverse of [`parse_mlsd_time`]
/// and the argument form MFMT/MDTM use. Instants outside years
/// 0000-9999 yield `None` rather than a truncated year.
pub fn format_mlsd_time(unix: i64) -> Option<String> {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's
    // algorithm, inverse of the one in parse_mlsd_time).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    Some(format!(
        "{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}"
    ))
}

/// Unix seconds for a filesystem timestamp, including pre-1970
/// instants (negative). Sub-second precision is dropped: the
/// FTP wire format is second-granular without a fraction here.
fn system_time_unix(time: std::time::SystemTime) -> Option<i64> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => {
            let d = e.duration();
            // duration_since rounds the sub-second part up in
            // magnitude; step to the containing second.
            let secs = i64::try_from(d.as_secs()).ok()?;
            Some(if d.subsec_nanos() == 0 {
                -secs
            } else {
                -secs - 1
            })
        }
    }
}

/// Stamp `path` with modification time `unix` (seconds).
fn set_local_mtime(path: &Path, unix: i64) -> io::Result<()> {
    let time = if unix >= 0 {
        std::time::UNIX_EPOCH + Duration::from_secs(unix as u64)
    } else {
        std::time::UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs())
    };
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .set_modified(time)
}

/// Synthesize a Unix `ls`-style permission string (`drwxr-sr-t`)
/// from an MLSD `UNIX.mode` octal mode, including setuid/setgid/
/// sticky markers.
fn unix_mode_string(mode: u32, is_dir: bool, is_symlink: bool) -> String {
    let mut out = String::with_capacity(10);
    out.push(if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    });
    // (read, write, execute, special-bit, special-on, special-off)
    let triples = [
        (0o400, 0o200, 0o100, 0o4000, 's', 'S'),
        (0o040, 0o020, 0o010, 0o2000, 's', 'S'),
        (0o004, 0o002, 0o001, 0o1000, 't', 'T'),
    ];
    for (read, write, exec, special, on, off) in triples {
        out.push(if mode & read != 0 { 'r' } else { '-' });
        out.push(if mode & write != 0 { 'w' } else { '-' });
        out.push(match (mode & exec != 0, mode & special != 0) {
            (true, true) => on,
            (false, true) => off,
            (true, false) => 'x',
            (false, false) => '-',
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// Spawn a one-shot mock HTTP server; `handler` maps request text to
    /// raw response bytes. Returns base URL and captured requests.
    fn mock_http<F>(handler: F) -> (String, Arc<Mutex<Vec<String>>>)
    where
        F: Fn(&str) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                    request.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                if content_length > 0 {
                    let mut body = vec![0u8; content_length];
                    let _ = reader.read_exact(&mut body);
                    request.push_str(&String::from_utf8_lossy(&body));
                }
                let response = handler(&request);
                captured_clone.lock().unwrap().push(request);
                let _ = stream.write_all(&response);
            }
        });
        (format!("http://127.0.0.1:{port}"), captured)
    }

    #[test]
    fn url_parse_and_resolve() {
        let url = Url::parse("http://user:pass@example.com:8080/a/b?x=1").unwrap();
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 8080);
        assert_eq!(url.path, "/a/b?x=1");
        assert_eq!(url.username.as_deref(), Some("user"));
        assert_eq!(url.host_header(), "example.com:8080");
        assert_eq!(Url::parse("ftp://ftp.example.com").unwrap().port, 21);
        assert_eq!(url.resolve("/other").unwrap().path, "/other");
        assert_eq!(url.resolve("c.txt").unwrap().path, "/a/c.txt");
        assert_eq!(
            url.resolve("http://other.test/x").unwrap().host,
            "other.test"
        );
        assert!(Url::parse("no-scheme").is_err());
    }

    #[test]
    fn proof68_url_and_chunked_hostile() {
        // CRLF / space / control in any component is request-line or
        // header injection once build_http_request interpolates it.
        for bad in [
            "http://example.com/\r\nInjected: 1",
            "http://exa mple.com/",
            "http://example.com\r\nInjected:1/",
            "ht tp://example.com/",
            "http://[::1]junk/",
            "http://[::1]:+80/",
            "http://[::1]:080/",
            "http://example.com:80:90/",
            "http://example.com:+80/",
            "http://example.com:080/",
            "http://example.com:0/",
            "http://:80/",
            "http://user%00name@example.com/",
            "http://user%zz@example.com/",
            "http://example.com/\u{7f}",
        ] {
            assert!(Url::parse(bad).is_err(), "accepted {bad:?}");
        }
        assert!(Url::parse("http://[::1]:8080/x").is_ok());
        // Chunked: overflow size must not panic/wrap; terminal chunk
        // must be properly terminated, no trailing junk; no signed
        // or space-padded size.
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"0\r\nGARBAGE").is_err());
        assert!(decode_chunked(b"0\r\n").is_err());
        assert!(decode_chunked(b"1\r\na\r\n0\r\n\r\nJUNK").is_err());
        assert!(decode_chunked(b"+1\r\na\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b" 1\r\na\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked(b"01\r\na\r\n0\r\n\r\n").is_err());
    }

    #[test]
    fn chunked_decode() {
        let data = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\n";
        assert_eq!(decode_chunked(data).unwrap(), b"Wikipedia");
        assert!(decode_chunked(b"zz\r\nabc\r\n").is_err());
        assert!(decode_chunked(b"5\r\nab").is_err());
    }

    #[test]
    fn http_get_redirect_and_chunked() {
        let (base, captured) = mock_http(|request| {
            if request.starts_with("GET /old ") {
                b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec()
            }
        });
        let client = HttpClient::default();
        let response = client.get(&format!("{base}/old")).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.text(), "hello world");
        assert_eq!(response.url.path, "/new");
        assert_eq!(captured.lock().unwrap().len(), 2);
    }

    #[test]
    fn http_no_follow_redirects_returns_redirect_unfetched() {
        let (base, captured) = mock_http(|_| {
            b"HTTP/1.1 302 Found\r\nLocation: http://example.invalid/evil\r\nContent-Length: 0\r\n\r\n"
                .to_vec()
        });
        let mut client = HttpClient::default();
        client.follow_redirects = false;
        let response = client.get(&format!("{base}/old")).unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(
            response.header("Location"),
            Some("http://example.invalid/evil")
        );
        // The redirect target was never requested.
        assert_eq!(captured.lock().unwrap().len(), 1);
    }

    #[test]
    fn http_basic_auth_and_content_length() {
        let (base, captured) =
            mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let authed = base.replacen("http://", "http://alice:secret@", 1);
        let response = HttpClient::default().get(&format!("{authed}/x")).unwrap();
        assert_eq!(response.text(), "ok");
        let request = captured.lock().unwrap()[0].clone();
        assert!(request.contains(&format!(
            "Authorization: Basic {}",
            base64_encode(b"alice:secret")
        )));
    }

    #[test]
    fn https_to_plain_http_server_fails_tls_not_downgraded() {
        // A plaintext HTTP server must not satisfy an https:// URL.
        let (base, _captured) =
            mock_http(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let https = base.replacen("http://", "https://", 1);
        let mut client = HttpClient::default();
        client.timeout = Duration::from_secs(5);
        let err = client.get(&format!("{https}/")).unwrap_err();
        assert!(matches!(err, NetError::Tls(_)), "{err}");
    }

    #[test]
    fn https_get_against_openssl_server() {
        // Full stack: our TLS 1.3 client + HTTP over it, against
        // `openssl s_server` with a throwaway self-signed CA leaf
        // pinned via tls_roots. Skips when openssl is absent.
        if std::process::Command::new("openssl")
            .arg("version")
            .stdout(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("openssl not available; skipping");
            return;
        }
        let dir = std::env::temp_dir().join(format!("crabby-https-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("ext.cnf"),
            "[leaf]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )
        .unwrap();
        let status = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                "leaf.key",
                "-out",
                "leaf.crt",
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-extensions",
                "leaf",
                "-config",
                "ext.cnf",
            ])
            .current_dir(&dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());

        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut server = std::process::Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                &port.to_string(),
                "-cert",
                "leaf.crt",
                "-key",
                "leaf.key",
                "-tls1_3",
                "-ciphersuites",
                "TLS_CHACHA20_POLY1305_SHA256",
                "-alpn",
                "http/1.1",
                "-www",
                "-naccept",
                "1",
            ])
            .current_dir(&dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let (roots, skipped) =
            RootStore::from_pem_bundle(&std::fs::read(dir.join("leaf.crt")).unwrap());
        assert_eq!(skipped, 0);
        let mut client = HttpClient::default();
        client.timeout = Duration::from_secs(10);
        client.tls_roots = Some(roots);

        let mut response = None;
        for _ in 0..50 {
            match client.get(&format!("https://localhost:{port}/")) {
                Ok(r) => {
                    response = Some(r);
                    break;
                }
                Err(NetError::Io(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("https get failed: {e}"),
            }
        }
        let response = response.expect("server never accepted");
        assert_eq!(response.status, 200);
        let _ = server.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    const MULTISTATUS: &str = r#"<?xml version="1.0"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/</D:href>
    <D:propstat><D:prop>
      <D:displayname>dav</D:displayname>
      <D:resourcetype><D:collection/></D:resourcetype>
    </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/report%20final.pdf</D:href>
    <D:propstat><D:prop>
      <D:displayname>report final.pdf</D:displayname>
      <D:resourcetype/>
      <D:getcontentlength>12345</D:getcontentlength>
      <D:getcontenttype>application/pdf</D:getcontenttype>
      <D:getlastmodified>Sat, 13 Dec 2026 00:00:00 GMT</D:getlastmodified>
      <D:getetag>"abc123"</D:getetag>
    </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/a&amp;b.txt</D:href>
    <D:propstat><D:prop><D:resourcetype/></D:prop></D:propstat>
  </D:response>
</D:multistatus>"#;

    #[test]
    fn multistatus_parse() {
        let entries = parse_multistatus(MULTISTATUS).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is_collection);
        assert_eq!(entries[1].display_name, "report final.pdf");
        assert_eq!(entries[1].content_length, Some(12345));
        assert_eq!(entries[1].etag.as_deref(), Some("\"abc123\""));
        assert!(!entries[1].is_collection);
        // No displayname: derived from href, entities unescaped.
        assert_eq!(entries[2].display_name, "a&b.txt");
        assert!(parse_multistatus("<html>nope</html>").is_err());
    }

    #[test]
    fn webdav_against_mock() {
        let (base, captured) = mock_http(|request| {
            if request.starts_with("PROPFIND ") {
                format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{}",
                    MULTISTATUS.len(),
                    MULTISTATUS
                )
                .into_bytes()
            } else if request.starts_with("PUT ") || request.starts_with("MKCOL ") {
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else if request.starts_with("DELETE ") {
                b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()
            } else if request.starts_with("GET ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata".to_vec()
            } else {
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        let entries = dav.propfind("", 1).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(dav.get("report final.pdf").unwrap(), b"data");
        dav.put("new file.txt", b"hello").unwrap();
        dav.mkcol("folder").unwrap();
        dav.delete("old.txt").unwrap();

        let requests = captured.lock().unwrap();
        assert!(requests[0].starts_with("PROPFIND /dav/ HTTP/1.1"));
        assert!(requests[0].contains("Depth: 1"));
        assert!(requests[0].contains("propfind"));
        assert!(requests[1].starts_with("GET /dav/report%20final.pdf "));
        assert!(requests[2].starts_with("PUT /dav/new%20file.txt "));
        assert!(requests[2].ends_with("hello"));
        assert!(requests[3].starts_with("MKCOL /dav/folder "));
        assert!(requests[4].starts_with("DELETE /dav/old.txt "));
    }

    #[test]
    fn pasv_and_list_parsing() {
        let (host, port) =
            parse_pasv_response("Entering Passive Mode (127,0,0,1,195,80).").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 195 * 256 + 80);
        assert!(parse_pasv_response("no tuple").is_err());

        // EPSV (RFC 2428): port-only reply, delimiter is the first
        // character inside the parentheses.
        assert_eq!(
            parse_epsv_response("Entering Extended Passive Mode (|||6446|).").unwrap(),
            6446
        );
        assert_eq!(parse_epsv_response("(!!!21!)").unwrap(), 21);
        for bad in [
            "no tuple",
            "(|||0|)",     // port 0
            "(|||65536|)", // port too large
            "(||6446|)",   // missing a field
            "(|2||6446|)", // protocol field must be empty
            "(|||6446)",   // missing closing delimiter
            "(|||64x6|)",  // non-digit port
            "(|||6446|extra)",
            "(1|||6446|)", // digit delimiter
            "()",
        ] {
            assert!(parse_epsv_response(bad).is_err(), "{bad}");
        }

        let file =
            parse_list_line("-rw-r--r--    1 roshan   staff        1234 Dec 13  2026 my file.txt")
                .unwrap();
        assert_eq!(file.name, "my file.txt");
        assert_eq!(file.size, 1234);
        assert!(!file.is_dir);
        let dir = parse_list_line("drwxr-xr-x 2 roshan staff 4096 Dec 13 00:01 Photos").unwrap();
        assert!(dir.is_dir);
        let link = parse_list_line("lrwxrwxrwx 1 a b 11 Jan  1  2020 link -> /target").unwrap();
        assert!(link.is_symlink);
        assert_eq!(link.name, "link");
        let dos = parse_list_line("12-13-26  12:01AM       <DIR>          Documents").unwrap();
        assert!(dos.is_dir);
        assert_eq!(dos.name, "Documents");
        assert!(parse_list_line("total 42").is_none());
        assert!(parse_list_line("garbage").is_none());
    }

    #[test]
    fn mlsd_line_and_time_parsing() {
        // File with spaces in the name, UTC modify, UNIX.mode.
        let file = parse_mlsd_line(
            "type=file;size=12345;modify=20261213120000;UNIX.mode=0644;perm=adfrw; report final.pdf",
        )
        .unwrap();
        assert_eq!(file.name, "report final.pdf");
        assert_eq!(file.size, 12345);
        assert!(!file.is_dir && !file.is_symlink);
        assert_eq!(file.modified_unix, Some(1797163200));
        assert_eq!(file.modified, "2026-12-13 12:00:00 UTC");
        assert_eq!(file.permissions, "-rw-r--r--");

        // Directory, symlink (vsftpd spelling), cdir/pdir skipped.
        let dir = parse_mlsd_line("type=dir;modify=20261213000102;UNIX.mode=2755; Photos").unwrap();
        assert!(dir.is_dir);
        assert_eq!(dir.permissions, "drwxr-sr-x");
        assert_eq!(dir.modified_unix, Some(1797120062));
        let link = parse_mlsd_line("type=OS.unix=symlink;size=11;UNIX.mode=0777; link").unwrap();
        assert!(link.is_symlink && !link.is_dir);
        assert_eq!(link.permissions, "lrwxrwxrwx");
        assert!(parse_mlsd_line("type=cdir;modify=20261213120000; /pub").is_none());
        assert!(parse_mlsd_line("type=pdir;modify=20261213120000; /").is_none());

        // Path prefix echoed by some servers reduces to the name;
        // create is the fallback timestamp; fractional seconds ok.
        let prefixed =
            parse_mlsd_line("type=file;size=1;create=20240229235959.5; /pub/a b.txt").unwrap();
        assert_eq!(prefixed.name, "a b.txt");
        assert_eq!(prefixed.modified_unix, Some(1709251199));

        // Case-insensitive facts, unknown facts ignored, sticky bit.
        let sticky = parse_mlsd_line("Type=dir;UNIX.MODE=1777;X.custom=1; tmp").unwrap();
        assert!(sticky.is_dir);
        assert_eq!(sticky.permissions, "drwxrwxrwt");

        // Malformed lines and out-of-range timestamps never invent
        // an instant.
        assert!(parse_mlsd_line("garbage").is_none());
        assert!(parse_mlsd_line("type=file; ").is_none());
        assert_eq!(parse_mlsd_time("19700101000000").unwrap().0, 0);
        for bad in [
            "20261301120000", // month 13
            "20260230120000", // Feb 30
            "20230229120000", // Feb 29, not a leap year
            "20261213240000", // hour 24
            "20261213120060", // leap second: refused, not rolled
            "2026121312000",  // too short
            "2026121312000x", // non-digit
        ] {
            assert!(parse_mlsd_time(bad).is_none(), "{bad}");
        }
        let no_time = parse_mlsd_line("type=file;modify=20261301120000; x.txt").unwrap();
        assert_eq!(no_time.modified_unix, None);
        assert_eq!(no_time.modified, "");

        // FEAT reply: only indented feature lines survive.
        let features = parse_feat_reply("Features:\n MLST type*;size*;modify*;\n UTF8\nEnd");
        assert_eq!(features, ["MLST type*;size*;modify*;", "UTF8"]);
    }

    /// In-process mock FTP server speaking just enough protocol.
    fn mock_ftp() -> (u16, Arc<Mutex<Vec<String>>>, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let uploaded = Arc::new(Mutex::new(Vec::new()));
        let (commands_c, uploaded_c) = (commands.clone(), uploaded.clone());
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220-mock ftp\r\n220 ready\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "PWD" {
                    reply("257 \"/home/roshan\" is current\r\n");
                } else if line.starts_with("CWD ") {
                    reply("250 ok\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("LIST") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(
                        b"drwxr-xr-x 2 a b 4096 Dec 13 2026 Photos\r\n-rw-r--r-- 1 a b 5 Dec 13 2026 hello.txt\r\n",
                    );
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("RETR ") {
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"hello");
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("STOR ") {
                    reply("150 receiving\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let mut buf = Vec::new();
                    let _ = data.read_to_end(&mut buf);
                    *uploaded_c.lock().unwrap() = buf;
                    reply("226 done\r\n");
                } else if line.starts_with("RMD ") {
                    reply("250 directory removed\r\n");
                } else if line.starts_with("RNFR ") {
                    if line.contains("missing") {
                        reply("550 no such file\r\n");
                    } else {
                        reply("350 ready for RNTO\r\n");
                    }
                } else if line.starts_with("RNTO ") {
                    reply("250 renamed\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands, uploaded)
    }

    #[test]
    fn ftp_against_mock() {
        let (port, commands, uploaded) = mock_ftp();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        assert_eq!(ftp.pwd().unwrap(), "/home/roshan");
        ftp.cwd("Photos").unwrap();
        let entries = ftp.list(None).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir);
        assert_eq!(entries[1].name, "hello.txt");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        ftp.stor("upload.bin", b"\x00\x01\x02").unwrap();
        assert_eq!(*uploaded.lock().unwrap(), vec![0, 1, 2]);
        ftp.remove_dir("Photos").unwrap();
        ftp.rename("hello.txt", "hello-renamed.txt").unwrap();
        // A refused RNFR surfaces the server error and must not be
        // followed by RNTO; the session stays usable afterwards.
        let err = ftp.rename("missing.txt", "whatever.txt").unwrap_err();
        assert!(err.to_string().contains("550"), "{err}");
        ftp.remove_dir("Empty").unwrap();
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert!(commands.iter().any(|c| c == "USER roshan"));
        assert!(commands.iter().any(|c| c == "PASV"));
        // This mock refuses EPSV (502): it is tried once, before
        // the first PASV, then remembered for the whole session
        // (list + retr + stor above all used PASV after that).
        assert_eq!(commands.iter().filter(|c| *c == "EPSV").count(), 1);
        let epsv = commands.iter().position(|c| c == "EPSV").unwrap();
        let pasv = commands.iter().position(|c| c == "PASV").unwrap();
        assert!(epsv < pasv);
        assert!(commands.iter().any(|c| c == "STOR upload.bin"));
        assert!(commands.iter().any(|c| c == "RMD Photos"));
        // Rename success: RNTO immediately follows its RNFR.
        let rnfr = commands
            .iter()
            .position(|c| c == "RNFR hello.txt")
            .expect("RNFR sent");
        assert_eq!(commands[rnfr + 1], "RNTO hello-renamed.txt");
        // Rename refused: no RNTO for the missing source, and the
        // next command on the session is the later RMD.
        let refused = commands
            .iter()
            .position(|c| c == "RNFR missing.txt")
            .expect("refused RNFR sent");
        assert_eq!(commands[refused + 1], "RMD Empty");
        assert!(!commands.iter().any(|c| c == "RNTO whatever.txt"));
    }

    /// Mock FTP server whose data connections are EPSV-only:
    /// PASV is refused 502, so a client that falls back to it
    /// fails visibly. `epsv_code` other than 229 makes EPSV
    /// itself answer that code (e.g. 421 closing). Binds IPv6
    /// loopback when available — the case PASV cannot serve at
    /// all — and returns the host to connect to.
    fn mock_ftp_epsv(epsv_code: u16) -> (String, u16, Arc<Mutex<Vec<String>>>) {
        let (listener, host) = match TcpListener::bind("[::1]:0") {
            Ok(l) => (l, "::1"),
            Err(_) => (TcpListener::bind("127.0.0.1:0").unwrap(), "127.0.0.1"),
        };
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let bind_host = stream.local_addr().unwrap().ip();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "EPSV" {
                    if epsv_code == 229 {
                        let dl = TcpListener::bind((bind_host, 0)).unwrap();
                        let p = dl.local_addr().unwrap().port();
                        reply(&format!(
                            "229 Entering Extended Passive Mode (|||{p}|).\r\n"
                        ));
                        data_listener = Some(dl);
                    } else {
                        reply(&format!("{epsv_code} closing\r\n"));
                    }
                } else if line.starts_with("LIST") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"-rw-r--r-- 1 a b 5 Dec 13 2026 hello.txt\r\n");
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("RETR ") {
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"hello");
                    drop(data);
                    reply("226 done\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    // PASV included: EPSV-only server.
                    reply("502 not implemented\r\n");
                }
            }
        });
        (host.to_string(), port, commands)
    }

    #[test]
    fn ftp_epsv_preferred_and_pasv_never_sent() {
        let (host, port, commands) = mock_ftp_epsv(229);
        let mut ftp = FtpClient::connect(&host, port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let entries = ftp.list(None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(ftp.retr("hello.txt").unwrap(), b"hello");
        ftp.quit();
        let commands = commands.lock().unwrap();
        // One EPSV per transfer, no PASV at all.
        assert_eq!(commands.iter().filter(|c| *c == "EPSV").count(), 2);
        assert!(!commands.iter().any(|c| c == "PASV"));
    }

    #[test]
    fn ftp_epsv_fatal_error_not_masked_by_pasv() {
        // 421 (service closing) is not an unimplemented-EPSV
        // refusal: it surfaces as-is and PASV is never attempted.
        let (host, port, commands) = mock_ftp_epsv(421);
        let mut ftp = FtpClient::connect(&host, port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let err = ftp.list(None).unwrap_err();
        assert!(err.to_string().contains("421"), "{err}");
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert!(!commands.iter().any(|c| c == "PASV"));
    }

    /// Mock FTP server advertising MLST in FEAT. With
    /// `mlsd_works` it serves MLSD/MLST; without, MLSD is refused
    /// 502 (advertised-but-unimplemented) and LIST must take over.
    fn mock_ftp_mlsd(mlsd_works: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "FEAT" {
                    reply(
                        "211-Features:\r\n MLST type*;size*;modify*;create*;perm*;UNIX.mode*;\r\n UTF8\r\n211 End\r\n",
                    );
                } else if line.starts_with("OPTS MLST") {
                    reply("200 MLST OPTS ok\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("MLSD") {
                    if mlsd_works {
                        reply("150 listing\r\n");
                        let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                        let _ = data.write_all(concat!(
                            "type=cdir;modify=20261213120000;UNIX.mode=0755; /pub\r\n",
                            "type=dir;modify=20261213000102;UNIX.mode=0755; Photos\r\n",
                            "type=file;size=12345;modify=20261213120000;UNIX.mode=0644; report final.pdf\r\n",
                        ).as_bytes());
                        drop(data);
                        reply("226 done\r\n");
                    } else {
                        reply("502 MLSD not implemented\r\n");
                    }
                } else if line.starts_with("MLST") {
                    reply(concat!(
                        "250-Listing report final.pdf\r\n",
                        " type=file;size=12345;modify=20261213120000;UNIX.mode=0644; report final.pdf\r\n",
                        "250 End\r\n",
                    ));
                } else if line.starts_with("LIST") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(b"-rw-r--r-- 1 a b 5 Dec 13 2026 hello.txt\r\n");
                    drop(data);
                    reply("226 done\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_mlsd_preferred_when_advertised() {
        let (port, commands) = mock_ftp_mlsd(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let entries = ftp.list(Some("/pub")).unwrap();
        // cdir row skipped; exact size + UTC timestamp + mode.
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir && entries[0].name == "Photos");
        assert_eq!(entries[1].name, "report final.pdf");
        assert_eq!(entries[1].size, 12345);
        assert_eq!(entries[1].modified_unix, Some(1797163200));
        assert_eq!(entries[1].permissions, "-rw-r--r--");
        // Second listing reuses the FEAT cache and fact selection.
        let again = ftp.list(Some("/pub")).unwrap();
        assert_eq!(again.len(), 2);
        // MLST stat of one path.
        let stat = ftp.mlst("/pub/report final.pdf").unwrap();
        assert_eq!(stat.name, "report final.pdf");
        assert_eq!(stat.modified_unix, Some(1797163200));
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert_eq!(commands.iter().filter(|c| *c == "FEAT").count(), 1);
        assert_eq!(
            commands
                .iter()
                .filter(|c| c.starts_with("OPTS MLST"))
                .count(),
            1
        );
        assert!(commands
            .iter()
            .any(|c| c == "OPTS MLST type;size;modify;create;perm;UNIX.mode;"));
        assert_eq!(commands.iter().filter(|c| c.starts_with("MLSD")).count(), 2);
        assert!(!commands.iter().any(|c| c.starts_with("LIST")));
    }

    #[test]
    fn ftp_mlsd_refused_falls_back_to_list_once() {
        let (port, commands) = mock_ftp_mlsd(false);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let entries = ftp.list(Some("/pub")).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        assert_eq!(entries[0].modified_unix, None);
        // Refusal is remembered: the next listing goes straight
        // to LIST without re-trying MLSD.
        let again = ftp.list(Some("/pub")).unwrap();
        assert_eq!(again.len(), 1);
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert_eq!(commands.iter().filter(|c| c.starts_with("MLSD")).count(), 1);
        assert_eq!(commands.iter().filter(|c| c.starts_with("LIST")).count(), 2);
    }

    /// Mock FTP server for folder upload: MKD succeeds except for
    /// paths containing "existing" (550, but CWD works) or "denied"
    /// (550 and CWD also 550); STOR is refused for paths containing
    /// "refused". Records commands and (path, bytes) per STOR.
    fn mock_ftp_upload() -> (
        u16,
        Arc<Mutex<Vec<String>>>,
        Arc<Mutex<Vec<(String, Vec<u8>)>>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let stored = Arc::new(Mutex::new(Vec::new()));
        let (commands_c, stored_c) = (commands.clone(), stored.clone());
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "PWD" {
                    reply("257 \"/home/roshan\" is current\r\n");
                } else if line.starts_with("CWD ") {
                    if line.contains("denied") {
                        reply("550 permission denied\r\n");
                    } else {
                        reply("250 ok\r\n");
                    }
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("MKD ") {
                    if line.contains("existing") || line.contains("denied") {
                        reply("550 cannot create\r\n");
                    } else {
                        reply("257 created\r\n");
                    }
                } else if line.starts_with("STOR ") {
                    if line.contains("refused") {
                        reply("550 permission denied\r\n");
                    } else {
                        reply("150 receiving\r\n");
                        let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                        let mut buf = Vec::new();
                        let _ = data.read_to_end(&mut buf);
                        stored_c
                            .lock()
                            .unwrap()
                            .push((line["STOR ".len()..].to_string(), buf));
                        reply("226 done\r\n");
                    }
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands, stored)
    }

    #[test]
    fn ftp_upload_dir_against_mock() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-upload");
        let root = local.mkdir("Photos");
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::create_dir_all(root.join("sub/deep")).unwrap();
        std::fs::write(root.join("sub/b.bin"), [0u8, 1, 2]).unwrap();
        std::fs::write(root.join("sub/deep/c.txt"), b"deep").unwrap();
        std::fs::create_dir(root.join("empty")).unwrap();
        // Existing remote dir: merged into, contents still upload.
        std::fs::create_dir(root.join("existing")).unwrap();
        std::fs::write(root.join("existing/kept.txt"), b"kept").unwrap();
        // Denied remote dir: subtree skipped, siblings continue.
        std::fs::create_dir(root.join("denied")).unwrap();
        std::fs::write(root.join("denied/never.txt"), b"never").unwrap();
        // Refused file: per-file error, later siblings still upload.
        std::fs::write(root.join("refused.txt"), b"no").unwrap();
        std::fs::write(root.join("z-after.txt"), b"after").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("link.txt")).unwrap();

        let (port, commands, stored) = mock_ftp_upload();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.upload_dir(&root, "/pub/Photos").unwrap();
        ftp.quit();

        // a.txt, sub/b.bin, sub/deep/c.txt, existing/kept.txt, z-after.txt
        assert_eq!(report.files_uploaded, 5, "{report:?}");
        assert_eq!(report.bytes_uploaded, 5 + 3 + 4 + 4 + 5);
        // Photos, empty, sub, sub/deep created; existing merged.
        assert_eq!(report.dirs_created, 4, "{report:?}");
        assert_eq!(report.dirs_existing, 1, "{report:?}");
        // denied dir, refused file (+ symlink on Unix): partial, honest.
        #[cfg(unix)]
        assert_eq!(report.errors.len(), 3, "{report:?}");
        #[cfg(not(unix))]
        assert_eq!(report.errors.len(), 2, "{report:?}");
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("/pub/Photos/denied")),
            "{report:?}"
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("refused.txt") && e.contains("550")),
            "{report:?}"
        );

        let stored = stored.lock().unwrap();
        let paths: Vec<&str> = stored.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/pub/Photos/a.txt",
                "/pub/Photos/existing/kept.txt",
                "/pub/Photos/sub/b.bin",
                "/pub/Photos/sub/deep/c.txt",
                "/pub/Photos/z-after.txt",
            ]
        );
        assert_eq!(stored[2].1, vec![0, 1, 2]);

        let commands = commands.lock().unwrap();
        // Parents are created before children upload into them.
        let mkd_sub = commands
            .iter()
            .position(|c| c == "MKD /pub/Photos/sub")
            .expect("MKD sub");
        let stor_b = commands
            .iter()
            .position(|c| c == "STOR /pub/Photos/sub/b.bin")
            .expect("STOR b.bin");
        assert!(mkd_sub < stor_b, "{commands:?}");
        assert!(commands.iter().any(|c| c == "MKD /pub/Photos/empty"));
        // Existing dir: 550 verified by CWD, working directory restored.
        let cwd_existing = commands
            .iter()
            .position(|c| c == "CWD /pub/Photos/existing")
            .expect("CWD existing");
        assert_eq!(commands[cwd_existing + 1], "CWD /home/roshan");
        // Denied subtree never reaches STOR.
        assert!(!commands.iter().any(|c| c.contains("never.txt")));
    }

    #[test]
    fn ftp_upload_dir_validation() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-upload-validation");
        let file = local.write("plain.txt", b"x");
        let (port, _commands, _stored) = mock_ftp_upload();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        assert!(ftp.upload_dir(&file, "/pub/plain.txt").is_err());
        assert!(ftp
            .upload_dir(&local.path().join("missing"), "/pub/x")
            .is_err());
        assert!(ftp.upload_dir(local.path(), "").is_err());
        assert!(ftp.upload_dir(local.path(), "/pub/x\r\nDELE y").is_err());
        // Empty local folder: just the remote MKD, no errors.
        let empty = local.mkdir("empty");
        let report = ftp.upload_dir(&empty, "/pub/empty/").unwrap();
        assert_eq!(report.dirs_created, 1);
        assert_eq!(report.files_uploaded, 0);
        assert!(report.errors.is_empty(), "{report:?}");
        ftp.quit();
    }

    /// Mock FTP server with a fixed two-tree filesystem for the
    /// recursive download/delete walks. `/pub/Photos` is the messy
    /// tree (duplicate + unsafe names, a symlink, a file the server
    /// refuses to RETR/DELE); `/pub/Clean` deletes cleanly. RMD of
    /// a path still holding the refused file answers 550 like a
    /// real server, so a walk that wrongly attempts it is visible.
    fn mock_ftp_tree() -> (u16, Arc<Mutex<Vec<String>>>) {
        fn listing(path: &str) -> Option<&'static str> {
            Some(match path {
                "/pub/Photos" => concat!(
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 .\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 ..\r\n",
                    "-rw-r--r-- 1 a b 5 Dec 13 2026 a.txt\r\n",
                    "-rw-r--r-- 1 a b 5 Dec 13 2026 a.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 empty\r\n",
                    "-rw-r--r-- 1 a b 4 Dec 13 2026 evil/name.txt\r\n",
                    "lrwxrwxrwx 1 a b 11 Dec 13 2026 link -> /etc/passwd\r\n",
                    "-rw-r--r-- 1 a b 2 Dec 13 2026 refused.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 sub\r\n",
                    "-rw-r--r-- 1 a b 1 Dec 13 2026 z.txt\r\n",
                ),
                "/pub/Photos/empty" => "",
                "/pub/Photos/sub" => concat!(
                    "-rw-r--r-- 1 a b 3 Dec 13 2026 b.bin\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 deep\r\n",
                ),
                "/pub/Photos/sub/deep" => "-rw-r--r-- 1 a b 4 Dec 13 2026 c.txt\r\n",
                "/pub/Clean" => concat!(
                    "-rw-r--r-- 1 a b 1 Dec 13 2026 a.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 empty\r\n",
                    "lrwxrwxrwx 1 a b 6 Dec 13 2026 link -> a.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 sub\r\n",
                ),
                "/pub/Clean/empty" => "",
                "/pub/Clean/sub" => concat!(
                    "-rw-r--r-- 1 a b 1 Dec 13 2026 b.txt\r\n",
                    "drwxr-xr-x 2 a b 4096 Dec 13 2026 deep\r\n",
                ),
                "/pub/Clean/sub/deep" => "-rw-r--r-- 1 a b 1 Dec 13 2026 c.txt\r\n",
                _ => return None,
            })
        }
        fn content(path: &str) -> Option<&'static [u8]> {
            Some(match path {
                "/pub/Photos/a.txt" => b"alpha",
                "/pub/Photos/sub/b.bin" => &[0u8, 1, 2],
                "/pub/Photos/sub/deep/c.txt" => b"deep",
                "/pub/Photos/z.txt" => b"z",
                _ => return None,
            })
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if let Some(path) = line.strip_prefix("LIST ") {
                    match listing(path) {
                        Some(text) => {
                            reply("150 listing\r\n");
                            let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                            let _ = data.write_all(text.as_bytes());
                            drop(data);
                            reply("226 done\r\n");
                        }
                        None => reply("550 no such directory\r\n"),
                    }
                } else if let Some(path) = line.strip_prefix("RETR ") {
                    match content(path) {
                        Some(bytes) => {
                            reply("150 sending\r\n");
                            let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                            let _ = data.write_all(bytes);
                            drop(data);
                            reply("226 done\r\n");
                        }
                        None => reply("550 permission denied\r\n"),
                    }
                } else if line.starts_with("DELE ") {
                    if line.contains("refused") {
                        reply("550 permission denied\r\n");
                    } else {
                        reply("250 deleted\r\n");
                    }
                } else if line.starts_with("RMD ") {
                    if line == "RMD /pub/Photos" {
                        reply("550 directory not empty\r\n");
                    } else {
                        reply("250 directory removed\r\n");
                    }
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_download_dir_against_mock() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-download");
        // Pre-existing local file must never be overwritten.
        let target = local.mkdir("Photos");
        std::fs::write(target.join("z.txt"), b"keep me").unwrap();

        let (port, commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.download_dir("/pub/Photos", &target).unwrap();
        ftp.quit();

        assert_eq!(report.files_downloaded, 3, "{report:?}");
        assert_eq!(report.bytes_downloaded, 5 + 3 + 4);
        // empty, sub, sub/deep created; Photos itself merged into.
        assert_eq!(report.dirs_created, 3, "{report:?}");
        assert_eq!(report.dirs_existing, 1, "{report:?}");
        // duplicate a.txt, unsafe evil/name.txt, symlink, refused
        // RETR, pre-existing z.txt: partial, honest.
        assert_eq!(report.errors.len(), 5, "{report:?}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(
            std::fs::read(target.join("sub/b.bin")).unwrap(),
            vec![0, 1, 2]
        );
        assert_eq!(
            std::fs::read(target.join("sub/deep/c.txt")).unwrap(),
            b"deep"
        );
        assert!(target.join("empty").is_dir());
        assert_eq!(std::fs::read(target.join("z.txt")).unwrap(), b"keep me");
        // The unsafe name never escaped the target directory.
        assert!(!target.join("evil").exists());
        assert!(!local.path().join("evil").exists());
        assert!(!target.join("link").exists());
        assert!(!target.join("refused.txt").exists());

        let commands = commands.lock().unwrap();
        // Parents are listed before children are fetched, and the
        // symlink / unsafe / duplicate entries are never RETR'd.
        let list_sub = commands
            .iter()
            .position(|c| c == "LIST /pub/Photos/sub")
            .expect("LIST sub");
        let retr_b = commands
            .iter()
            .position(|c| c == "RETR /pub/Photos/sub/b.bin")
            .expect("RETR b.bin");
        assert!(list_sub < retr_b, "{commands:?}");
        assert_eq!(
            commands
                .iter()
                .filter(|c| *c == "RETR /pub/Photos/a.txt")
                .count(),
            1
        );
        assert!(!commands.iter().any(|c| c.contains("evil")));
        assert!(!commands.iter().any(|c| c.contains("link")));
    }

    #[test]
    fn ftp_remove_dir_recursive_against_mock() {
        let (port, commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();

        // Clean tree: everything goes, children before parents,
        // the symlink is DELE'd itself and never listed.
        let report = ftp.remove_dir_recursive("/pub/Clean").unwrap();
        assert_eq!(report.files_deleted, 4, "{report:?}"); // a, b, c, link
        assert_eq!(report.dirs_deleted, 4, "{report:?}"); // deep, sub, empty, Clean
        assert!(report.errors.is_empty(), "{report:?}");

        // Messy tree: refused/unsafe/duplicate items stay, the
        // emptied sub-directories still go, and the root folder is
        // reported left behind instead of RMD'd into a 550.
        let report = ftp.remove_dir_recursive("/pub/Photos/").unwrap();
        assert_eq!(report.files_deleted, 5, "{report:?}"); // a, link, z, b, c
        assert_eq!(report.dirs_deleted, 3, "{report:?}"); // empty, deep, sub
                                                          // duplicate, unsafe name, refused DELE, root not removed.
        assert_eq!(report.errors.len(), 4, "{report:?}");
        assert!(
            report.errors.iter().any(|e| e.contains("not removed")),
            "{report:?}"
        );
        ftp.quit();

        let commands = commands.lock().unwrap();
        let pos = |want: &str| {
            commands
                .iter()
                .position(|c| c == want)
                .unwrap_or_else(|| panic!("missing {want} in {commands:?}"))
        };
        assert!(pos("DELE /pub/Clean/sub/deep/c.txt") < pos("RMD /pub/Clean/sub/deep"));
        assert!(pos("RMD /pub/Clean/sub/deep") < pos("RMD /pub/Clean/sub"));
        assert!(pos("RMD /pub/Clean/sub") < pos("RMD /pub/Clean"));
        assert!(commands.iter().any(|c| c == "DELE /pub/Clean/link"));
        assert!(!commands.iter().any(|c| c == "LIST /pub/Clean/link"));
        assert!(!commands.iter().any(|c| c == "RMD /pub/Photos"));
        assert!(!commands.iter().any(|c| c.contains("evil")));
    }

    #[test]
    fn ftp_recursive_walks_cancel_between_entries() {
        let (port, commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Cancel immediately: nothing deleted, report says so.
        let report = ftp
            .remove_dir_recursive_progress("/pub/Clean", &mut |_, _| false)
            .unwrap();
        assert!(report.cancelled, "{report:?}");
        assert_eq!(report.files_deleted, 0);
        assert_eq!(report.dirs_deleted, 0);
        // Cancel after one entry: partial counts, parents stay.
        let mut calls = 0;
        let report = ftp
            .remove_dir_recursive_progress("/pub/Clean", &mut |_, _| {
                calls += 1;
                calls <= 1
            })
            .unwrap();
        assert!(report.cancelled, "{report:?}");
        assert!(report.files_deleted < 4, "{report:?}");
        ftp.quit();
        let commands = commands.lock().unwrap();
        assert!(
            !commands.iter().any(|c| c == "RMD /pub/Clean"),
            "parent never removed after cancel: {commands:?}"
        );
    }

    #[test]
    fn ftp_recursive_validation() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-recursive-validation");
        let file = local.write("plain.txt", b"x");
        let (port, _commands) = mock_ftp_tree();
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Recursive delete refuses the root and dot paths outright.
        for bad in ["", "/", ".", "..", "/pub/x\r\nDELE y"] {
            assert!(ftp.remove_dir_recursive(bad).is_err(), "{bad:?}");
        }
        assert!(ftp.download_dir("", local.path()).is_err());
        assert!(ftp.download_dir("/pub/x\r\nDELE y", local.path()).is_err());
        assert!(ftp.download_dir("/pub/Photos", &file).is_err());
        // A missing remote folder is a partial report, not a fake
        // success: local dir created, LIST error recorded.
        let target = local.path().join("gone");
        let report = ftp.download_dir("/pub/missing", &target).unwrap();
        assert_eq!(report.files_downloaded, 0);
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(report.errors[0].contains("550"), "{report:?}");
        ftp.quit();
    }

    #[test]
    fn multistatus_propstat_statuses() {
        // 404 propstat for unknown props must not shadow the 200 one;
        // a bare status marks a per-resource error inside the 207.
        let xml = r#"<?xml version="1.0"?>
<D:multistatus xmlns:D="DAV:">
  <D:response><D:href>/dav/a.txt</D:href>
    <D:propstat><D:prop><D:displayname>a.txt</D:displayname>
      <D:getcontentlength>5</D:getcontentlength></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status></D:propstat>
    <D:propstat><D:prop><D:creationdate/></D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
  </D:response>
  <D:response><D:href>/dav/gone.txt</D:href>
    <D:status>HTTP/1.1 423 Locked</D:status></D:response>
</D:multistatus>"#;
        let entries = parse_multistatus(xml).unwrap();
        assert_eq!(entries[0].status, 200);
        assert_eq!(entries[0].content_length, Some(5));
        assert_eq!(entries[1].status, 423);
    }

    #[test]
    fn webdav_depth_against_mock() {
        let lock_xml = r#"<?xml version="1.0"?>
<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>
<D:timeout>Second-600</D:timeout>
<D:locktoken><D:href>opaquelocktoken:abc-123</D:href></D:locktoken>
</D:activelock></D:lockdiscovery></D:prop>"#;
        let (base, captured) = mock_http(move |request| {
            if request.starts_with("OPTIONS ") {
                b"HTTP/1.1 200 OK\r\nDAV: 1, 2\r\nAllow: OPTIONS, PROPFIND, GET, PUT, MOVE, COPY, LOCK, UNLOCK\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else if request.starts_with("HEAD ") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nContent-Type: text/plain\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\n\r\n".to_vec()
            } else if request.starts_with("GET ") && request.contains("Range: bytes=2-5") {
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-5/10\r\nContent-Length: 4\r\n\r\ncdef".to_vec()
            } else if request.starts_with("LOCK ") {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{}",
                    lock_xml.len(),
                    lock_xml
                )
                .into_bytes()
            } else if request.starts_with("MOVE ")
                || request.starts_with("COPY ")
                || request.starts_with("UNLOCK ")
                || request.starts_with("PUT ")
            {
                b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".to_vec()
            } else if request.starts_with("PROPPATCH ") {
                let body = r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/a.txt</D:href><D:propstat><D:prop><D:displayname/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#;
                format!(
                    "HTTP/1.1 207 Multi-Status\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes()
            } else {
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        });
        // Credentials in the base URL must not leak into Destination.
        let authed = base.replacen("http://", "http://alice:secret@", 1);
        let dav = DavClient::new(&format!("{authed}/dav")).unwrap();

        let caps = dav.options("").unwrap();
        assert!(caps.supports("MOVE"));
        assert!(caps.supports_locking());

        let head = dav.head("a.txt").unwrap();
        assert_eq!(head.content_length, Some(42));
        assert_eq!(head.etag.as_deref(), Some("\"v1\""));
        assert!(head.accept_ranges);

        let range = dav.get_range("a.txt", 2, Some(5)).unwrap();
        assert!(range.partial);
        assert_eq!(range.data, b"cdef");
        assert!(dav.get_range("a.txt", 5, Some(2)).is_err());

        dav.put_conditional("a.txt", b"new", Some("\"v1\""), false)
            .unwrap();
        dav.move_to("a.txt", "b final.txt", false).unwrap();
        dav.copy_to("b final.txt", "c.txt", true).unwrap();
        dav.set_display_name("c.txt", "See & <C>").unwrap();
        let lock = dav.lock("c.txt", "crabby", 600).unwrap();
        assert_eq!(lock.token, "opaquelocktoken:abc-123");
        dav.unlock("c.txt", &lock.token).unwrap();

        let requests = captured.lock().unwrap();
        let joined = requests.join("\n---\n");
        assert!(joined.contains("If-Match: \"v1\""), "{joined}");
        assert!(joined.contains("MOVE /dav/a.txt "), "{joined}");
        assert!(
            joined.contains("Destination: http://127.0.0.1:"),
            "{joined}"
        );
        assert!(joined.contains("/dav/b%20final.txt"), "{joined}");
        assert!(!joined.contains("Destination: http://alice"), "{joined}");
        assert!(joined.contains("Overwrite: F"), "{joined}");
        assert!(joined.contains("Depth: infinity"), "{joined}");
        assert!(joined.contains("See &amp; &lt;C&gt;"), "{joined}");
        assert!(
            joined.contains("Lock-Token: <opaquelocktoken:abc-123>"),
            "{joined}"
        );
    }

    #[test]
    fn webdav_list_recursive_bounded() {
        let (base, _captured) = mock_http(|request| {
            let body = if request.contains("PROPFIND /dav/sub/")
                || request.contains("PROPFIND /dav/sub ")
            {
                r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">
                <D:response><D:href>/dav/sub/</D:href><D:propstat><D:prop><D:displayname>sub</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                <D:response><D:href>/dav/sub/deep.txt</D:href><D:propstat><D:prop><D:displayname>deep.txt</D:displayname><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                </D:multistatus>"#
            } else {
                r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">
                <D:response><D:href>/dav/</D:href><D:propstat><D:prop><D:displayname>dav</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                <D:response><D:href>/dav/top.txt</D:href><D:propstat><D:prop><D:displayname>top.txt</D:displayname><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                <D:response><D:href>/dav/sub/</D:href><D:propstat><D:prop><D:displayname>sub</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>
                </D:multistatus>"#
            };
            format!(
                "HTTP/1.1 207 Multi-Status\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        });
        let dav = DavClient::new(&format!("{base}/dav")).unwrap();
        let all = dav.list_recursive("", 4, 100).unwrap();
        let names: Vec<&str> = all.iter().map(|e| e.display_name.as_str()).collect();
        assert_eq!(names, vec!["top.txt", "sub", "deep.txt"]);
        // Depth cap: no descent.
        let shallow = dav.list_recursive("", 0, 100).unwrap();
        assert_eq!(shallow.len(), 2);
        // Entry cap.
        assert_eq!(dav.list_recursive("", 4, 1).unwrap().len(), 1);
    }

    #[test]
    fn mlsd_time_format_roundtrip() {
        for (unix, stamp) in [
            (0, "19700101000000"),
            (1797163200, "20261213120000"),
            (951782400, "20000229000000"), // leap day, year divisible by 400
            (-1, "19691231235959"),
            (-62167219200, "00000101000000"),
            (253402300799, "99991231235959"),
        ] {
            assert_eq!(format_mlsd_time(unix).as_deref(), Some(stamp), "{unix}");
            assert_eq!(parse_mlsd_time(stamp).unwrap().0, unix, "{stamp}");
        }
        // Outside years 0000-9999: no truncated year is invented.
        assert_eq!(format_mlsd_time(-62167219201), None);
        assert_eq!(format_mlsd_time(253402300800), None);
        // Dense sweep: format then parse is the identity.
        let mut unix = -2_000_000_000i64;
        while unix < 4_000_000_000 {
            let stamp = format_mlsd_time(unix).unwrap();
            assert_eq!(parse_mlsd_time(&stamp).unwrap().0, unix, "{stamp}");
            unix += 9_876_543;
        }
    }

    /// Mock FTP server advertising MLST + MFMT in FEAT. MLSD of
    /// `/pub/Docs` carries `modify` stamps; MFMT answers 213 (or
    /// 502 when `mfmt_works` is false, despite the advertisement);
    /// MDTM answers a fixed stamp, garbage for paths containing
    /// "bad", 550 otherwise unknown.
    fn mock_ftp_mfmt(mfmt_works: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "FEAT" {
                    reply(concat!(
                        "211-Features:\r\n",
                        " MLST type*;size*;modify*;\r\n",
                        " MFMT\r\n",
                        " MDTM\r\n",
                        "211 End\r\n",
                    ));
                } else if line.starts_with("OPTS MLST") || line == "TYPE I" {
                    reply("200 ok\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if line.starts_with("MLSD") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(
                        concat!(
                            "type=file;size=5;modify=20261213120000; a.txt\r\n",
                            "type=file;size=1;modify=20000229010203; b.txt\r\n",
                        )
                        .as_bytes(),
                    );
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("RETR ") {
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(if line.ends_with("a.txt") {
                        b"alpha".as_slice()
                    } else {
                        b"z".as_slice()
                    });
                    drop(data);
                    reply("226 done\r\n");
                } else if line.starts_with("MKD ") {
                    reply("257 created\r\n");
                } else if line.starts_with("STOR ") {
                    reply("150 receiving\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let mut buf = Vec::new();
                    let _ = data.read_to_end(&mut buf);
                    reply("226 done\r\n");
                } else if line.starts_with("MFMT ") {
                    if mfmt_works {
                        // RFC 3659: 213 echoes the new stamp.
                        let stamp = line.split_whitespace().nth(1).unwrap_or("");
                        reply(&format!("213 Modify={stamp}; ok\r\n"));
                    } else {
                        reply("502 MFMT not implemented\r\n");
                    }
                } else if line.starts_with("MDTM ") {
                    if line.contains("bad") {
                        reply("213 not-a-timestamp\r\n");
                    } else if line.ends_with("a.txt") {
                        reply("213 20261213120000\r\n");
                    } else {
                        reply("550 no such file\r\n");
                    }
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_download_preserves_mlsd_mtime_and_mdtm() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-mtime-download");
        let target = local.mkdir("Docs");
        let (port, _commands) = mock_ftp_mfmt(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.download_dir("/pub/Docs", &target).unwrap();
        assert_eq!(report.files_downloaded, 2, "{report:?}");
        assert_eq!(report.mtimes_preserved, 2, "{report:?}");
        assert!(report.errors.is_empty(), "{report:?}");
        let mtime = |name: &str| {
            system_time_unix(
                std::fs::metadata(target.join(name))
                    .unwrap()
                    .modified()
                    .unwrap(),
            )
        };
        assert_eq!(mtime("a.txt"), Some(1797163200));
        assert_eq!(
            mtime("b.txt"),
            Some(parse_mlsd_time("20000229010203").unwrap().0)
        );
        // MDTM agrees with the listing; garbage and missing files
        // surface as errors, never guessed instants.
        assert_eq!(ftp.mdtm("/pub/Docs/a.txt").unwrap(), 1797163200);
        assert!(ftp.mdtm("/pub/Docs/bad.txt").is_err());
        assert!(matches!(
            ftp.mdtm("/pub/Docs/missing.txt"),
            Err(NetError::Ftp { code: 550, .. })
        ));
        assert!(ftp.mdtm("/pub/x\r\nDELE y").is_err());
        ftp.quit();
    }

    /// Mock FTP server for SIZE/REST resume: `/pub/Docs` lists
    /// a.txt (5) and b.txt (4); RETR honours a preceding REST
    /// offset when `rest_ok`, else REST is refused with 502.
    /// SIZE answers 213 for a.txt, garbage for bad.txt, 550 else.
    fn mock_ftp_resume(rest_ok: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let commands_c = commands.clone();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let _ = writer.write_all(b"220 mock ftp\r\n");
            let mut data_listener: Option<TcpListener> = None;
            let mut rest_offset: usize = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end().to_string();
                commands_c.lock().unwrap().push(line.clone());
                let mut reply = |text: &str| {
                    let _ = writer.write_all(text.as_bytes());
                };
                if line.starts_with("USER ") {
                    reply("331 password please\r\n");
                } else if line.starts_with("PASS ") {
                    reply("230 logged in\r\n");
                } else if line == "TYPE I" {
                    reply("200 binary\r\n");
                } else if line == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = dl.local_addr().unwrap().port();
                    reply(&format!(
                        "227 Entering Passive Mode (127,0,0,1,{},{}).\r\n",
                        p / 256,
                        p % 256
                    ));
                    data_listener = Some(dl);
                } else if let Some(arg) = line.strip_prefix("REST ") {
                    if rest_ok {
                        rest_offset = arg.parse().unwrap_or(0);
                        reply("350 restart position accepted\r\n");
                    } else {
                        reply("502 REST not implemented\r\n");
                    }
                } else if line == "SIZE /pub/Docs/a.txt" {
                    reply("213 5\r\n");
                } else if line == "SIZE /pub/Docs/bad.txt" {
                    reply("213 plenty\r\n");
                } else if line.starts_with("SIZE ") {
                    reply("550 no such file\r\n");
                } else if line.starts_with("LIST ") {
                    reply("150 listing\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(
                        concat!(
                            "-rw-r--r-- 1 a b 5 Dec 13 2026 a.txt\r\n",
                            "-rw-r--r-- 1 a b 4 Dec 13 2026 b.txt\r\n",
                        )
                        .as_bytes(),
                    );
                    drop(data);
                    reply("226 done\r\n");
                } else if let Some(path) = line.strip_prefix("RETR ") {
                    let content: &[u8] = match path {
                        "/pub/Docs/a.txt" => b"alpha",
                        "/pub/Docs/b.txt" => b"beta",
                        _ => b"",
                    };
                    reply("150 sending\r\n");
                    let (mut data, _) = data_listener.take().unwrap().accept().unwrap();
                    let _ = data.write_all(&content[rest_offset.min(content.len())..]);
                    drop(data);
                    rest_offset = 0;
                    reply("226 done\r\n");
                } else if line == "QUIT" {
                    reply("221 bye\r\n");
                    break;
                } else {
                    reply("502 not implemented\r\n");
                }
            }
        });
        (port, commands)
    }

    #[test]
    fn ftp_size_and_resume_download() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-resume");
        let target = local.mkdir("Docs");
        // Partial download of a.txt; b.txt already present at the
        // full listed size (different bytes) must stay untouched.
        std::fs::write(target.join("a.txt"), b"al").unwrap();
        std::fs::write(target.join("b.txt"), b"keep").unwrap();
        let (port, commands) = mock_ftp_resume(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        assert_eq!(ftp.size("/pub/Docs/a.txt").unwrap(), 5);
        assert!(ftp.size("/pub/Docs/bad.txt").is_err());
        assert!(matches!(
            ftp.size("/pub/Docs/missing.txt"),
            Err(NetError::Ftp { code: 550, .. })
        ));
        assert!(ftp.size("/pub/x\r\nDELE y").is_err());
        assert_eq!(ftp.retr_from("/pub/Docs/a.txt", 2).unwrap(), b"pha");
        let report = ftp.download_dir("/pub/Docs", &target).unwrap();
        ftp.quit();
        assert_eq!(report.files_downloaded, 1, "{report:?}");
        assert_eq!(report.files_resumed, 1, "{report:?}");
        assert_eq!(report.bytes_downloaded, 3, "{report:?}");
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(report.errors[0].contains("b.txt"), "{report:?}");
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(target.join("b.txt")).unwrap(), b"keep");
        let commands = commands.lock().unwrap();
        assert_eq!(
            commands.iter().filter(|c| *c == "REST 2").count(),
            2,
            "direct retr_from + download resume: {commands:?}"
        );
    }

    #[test]
    fn ftp_resume_refused_keeps_partial_file() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-resume-refused");
        let target = local.mkdir("Docs");
        std::fs::write(target.join("a.txt"), b"al").unwrap();
        let (port, commands) = mock_ftp_resume(false);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        // Direct retr_from surfaces the refusal; no RETR follows it.
        assert!(matches!(
            ftp.retr_from("/pub/Docs/a.txt", 2),
            Err(NetError::Ftp { code: 502, .. })
        ));
        let report = ftp.download_dir("/pub/Docs", &target).unwrap();
        ftp.quit();
        // b.txt downloads fresh; a.txt's partial file is kept and
        // reported, never restarted from zero or appended to.
        assert_eq!(report.files_downloaded, 1, "{report:?}");
        assert_eq!(report.files_resumed, 0, "{report:?}");
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("a.txt") && e.contains("resume refused")),
            "{report:?}"
        );
        assert_eq!(std::fs::read(target.join("a.txt")).unwrap(), b"al");
        assert_eq!(std::fs::read(target.join("b.txt")).unwrap(), b"beta");
        let commands = commands.lock().unwrap();
        assert_eq!(
            commands
                .iter()
                .filter(|c| *c == "RETR /pub/Docs/a.txt")
                .count(),
            0,
            "refused REST must not fall through to RETR: {commands:?}"
        );
    }

    #[test]
    fn ftp_upload_preserves_mtime_via_mfmt() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-mtime-upload");
        let root = local.mkdir("Docs");
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("b.txt"), b"z").unwrap();
        set_local_mtime(&root.join("a.txt"), 1797163200).unwrap();
        set_local_mtime(&root.join("b.txt"), 951786123).unwrap();
        let (port, commands) = mock_ftp_mfmt(true);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.upload_dir(&root, "/pub/Docs").unwrap();
        ftp.quit();
        assert_eq!(report.files_uploaded, 2, "{report:?}");
        assert_eq!(report.mtimes_preserved, 2, "{report:?}");
        assert!(report.errors.is_empty(), "{report:?}");
        let commands = commands.lock().unwrap();
        assert!(
            commands
                .iter()
                .any(|c| c == "MFMT 20261213120000 /pub/Docs/a.txt"),
            "{commands:?}"
        );
        assert!(
            commands
                .iter()
                .any(|c| c == "MFMT 20000229010203 /pub/Docs/b.txt"),
            "{commands:?}"
        );
        // FEAT probed once for the whole walk.
        assert_eq!(commands.iter().filter(|c| *c == "FEAT").count(), 1);
    }

    #[test]
    fn ftp_upload_mfmt_refused_is_remembered() {
        use crate::entry::testutil::TempDir;
        let local = TempDir::new("ftp-mtime-refused");
        let root = local.mkdir("Docs");
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("b.txt"), b"z").unwrap();
        let (port, commands) = mock_ftp_mfmt(false);
        let mut ftp = FtpClient::connect("127.0.0.1", port).unwrap();
        ftp.login("roshan", "secret").unwrap();
        let report = ftp.upload_dir(&root, "/pub/Docs").unwrap();
        ftp.quit();
        // Both files uploaded; only the first MFMT was attempted,
        // its refusal reported once instead of per file.
        assert_eq!(report.files_uploaded, 2, "{report:?}");
        assert_eq!(report.mtimes_preserved, 0, "{report:?}");
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(
            report.errors[0].contains("timestamp not preserved")
                && report.errors[0].contains("502"),
            "{report:?}"
        );
        let commands = commands.lock().unwrap();
        assert_eq!(
            commands.iter().filter(|c| c.starts_with("MFMT ")).count(),
            1,
            "{commands:?}"
        );
    }
}
