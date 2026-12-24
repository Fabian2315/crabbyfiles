//! HTTP authentication negotiation for CalDAV (Leap-19):
//! Basic, Digest (RFC 7616, MD5, SHA-256 and SHA-512-256,
//! `-sess`,
//! `qop=auth`/`auth-int`, `stale`, `charset=UTF-8`
//! `username*`), and Bearer (RFC 6750, for OAuth2 providers
//! such as Google Calendar's CalDAV endpoint, which accepts
//! no password at all).
//!
//! Before this module CalDAV sync spoke preemptive Basic
//! only, so Digest-only servers (many DAViCal/Radicale/
//! Baïkal deployments) and Bearer-only providers were
//! unreachable however correct the password was. The sync
//! engine ([`crate::caldav_sync`]) now negotiates from the
//! server's `WWW-Authenticate` challenge according to the
//! account's [`AuthMode`]:
//!
//! - `Auto`: preemptive Basic (the common case, one round
//!   trip), upgrading to Digest when the server challenges
//!   with it; a Bearer-only challenge is an honest error
//!   telling the user to switch the account to Bearer mode
//!   with an OAuth access token, never a silent retry loop.
//! - `Basic`: Basic only; a challenge is an error.
//! - `Digest`: no preemptive credential; wait for the
//!   challenge and answer Digest (the password itself never
//!   crosses the wire).
//! - `Bearer`: the secret is an OAuth2 access token, sent
//!   preemptively as `Authorization: Bearer …`; a 401 means
//!   the token expired/was revoked and is reported as such.
//!
//! MD5 note: MD5 is broken as a general-purpose hash and is
//! used here *only* because RFC 7616 Digest still mandates
//! it on many servers; the strongest offered algorithm wins
//! (SHA-512-256 over SHA-256 over MD5). The implementation
//! is own code (pure Rust, no dependency), verified against the RFC 1321 test suite in
//! the mail crate's identical copy and the worked Digest
//! example below. Credentials only ever travel to the
//! configured HTTPS origin (loopback HTTP test servers
//! excepted, enforced by `ServerUrl::parse`).

use std::fmt;

use crate::caldav::basic_auth_header;

/// How a CalDAV account authenticates. Persisted per account
/// (`CalDavMeta::auth_mode`); the secret itself never is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthMode {
    #[default]
    Auto,
    Basic,
    Digest,
    Bearer,
}

impl AuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::Auto => "auto",
            AuthMode::Basic => "basic",
            AuthMode::Digest => "digest",
            AuthMode::Bearer => "bearer",
        }
    }
    pub fn parse(s: &str) -> AuthMode {
        match s.trim().to_ascii_lowercase().as_str() {
            "basic" => AuthMode::Basic,
            "digest" => AuthMode::Digest,
            "bearer" | "oauth" | "oauth2" => AuthMode::Bearer,
            _ => AuthMode::Auto,
        }
    }
    /// Dialog label. Scheme names are proper nouns and stay
    /// untranslated; Auto's explanation rides the hint line.
    pub fn label(self) -> &'static str {
        match self {
            AuthMode::Auto => "Auto (Basic, then Digest)",
            AuthMode::Basic => "Basic (password / app password)",
            AuthMode::Digest => "Digest (password, challenge-response)",
            AuthMode::Bearer => "Bearer (OAuth access token)",
        }
    }
    pub fn next(self) -> AuthMode {
        match self {
            AuthMode::Auto => AuthMode::Basic,
            AuthMode::Basic => AuthMode::Digest,
            AuthMode::Digest => AuthMode::Bearer,
            AuthMode::Bearer => AuthMode::Auto,
        }
    }
    /// What the secret field holds in this mode.
    pub fn secret_is_token(self) -> bool {
        matches!(self, AuthMode::Bearer)
    }
}

/// A CalDAV credential for one sync round. The secret is a
/// password/app-password, or an OAuth access token in Bearer
/// mode. Redacted `Debug`; never persisted by this crate.
#[derive(Clone)]
pub struct DavCredential {
    pub mode: AuthMode,
    pub username: String,
    secret: String,
}

impl DavCredential {
    pub fn new(mode: AuthMode, username: impl Into<String>, secret: impl Into<String>) -> Self {
        DavCredential {
            mode,
            username: username.into(),
            secret: secret.into(),
        }
    }
    pub fn password(username: impl Into<String>, password: impl Into<String>) -> Self {
        DavCredential::new(AuthMode::Auto, username, password)
    }
    pub fn secret(&self) -> &str {
        &self.secret
    }
    pub fn is_empty_secret(&self) -> bool {
        self.secret.is_empty()
    }
}

impl fmt::Debug for DavCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DavCredential {{ mode: {:?}, username: {:?}, secret: <redacted> }}",
            self.mode, self.username
        )
    }
}

/// One parsed `WWW-Authenticate` challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// Lowercased scheme (`basic`, `digest`, `bearer`, …).
    pub scheme: String,
    pub params: Vec<(String, String)>,
}

impl Challenge {
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Parse every `WWW-Authenticate` header value into
/// challenges. Handles several challenges in one header
/// (`Basic realm="a", Digest realm="b", nonce="…"`), quoted
/// commas/escapes, and token68-style params. Malformed
/// fragments are skipped, never guessed at.
pub fn parse_challenges(header_values: &[String]) -> Vec<Challenge> {
    let mut challenges: Vec<Challenge> = Vec::new();
    for value in header_values {
        for segment in split_top_level_commas(value) {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            // A segment is either "<scheme> <param>=<value>"
            // (starts a challenge), "<scheme>" alone, or a
            // bare "<param>=<value>" continuing the previous
            // challenge.
            let first_word_end = segment
                .find(|c: char| c.is_whitespace())
                .unwrap_or(segment.len());
            let first_word = &segment[..first_word_end];
            if !first_word.contains('=') && is_token(first_word) {
                let rest = segment[first_word_end..].trim();
                let mut challenge = Challenge {
                    scheme: first_word.to_ascii_lowercase(),
                    params: Vec::new(),
                };
                if let Some(param) = parse_param(rest) {
                    challenge.params.push(param);
                }
                challenges.push(challenge);
            } else if let Some(param) = parse_param(segment) {
                if let Some(current) = challenges.last_mut() {
                    current.params.push(param);
                }
            }
        }
    }
    challenges
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '!' | '#'
                        | '$'
                        | '%'
                        | '&'
                        | '\''
                        | '*'
                        | '+'
                        | '-'
                        | '.'
                        | '^'
                        | '_'
                        | '`'
                        | '|'
                        | '~'
                )
        })
}

fn split_top_level_commas(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ',' if !in_quotes => out.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    out.push(current);
    out
}

/// Parse `name=value` / `name="quoted value"` (unescaping
/// quoted-pairs). Returns lowercased name.
fn parse_param(segment: &str) -> Option<(String, String)> {
    let (name, value) = segment.split_once('=')?;
    let name = name.trim().to_ascii_lowercase();
    if !is_token(&name) {
        return None;
    }
    let value = value.trim();
    if let Some(quoted) = value.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = quoted.chars();
        loop {
            match chars.next() {
                Some('\\') => out.push(chars.next()?),
                Some('"') => break,
                Some(c) => out.push(c),
                None => return None,
            }
        }
        Some((name, out))
    } else {
        let token = value.split_whitespace().next().unwrap_or("");
        if token.is_empty() {
            None
        } else {
            Some((name, token.to_string()))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
    Sha512256,
    Sha512256Sess,
}

impl DigestAlgorithm {
    pub fn parse(s: &str) -> Option<DigestAlgorithm> {
        match s.trim().to_ascii_uppercase().as_str() {
            "MD5" => Some(DigestAlgorithm::Md5),
            "MD5-SESS" => Some(DigestAlgorithm::Md5Sess),
            "SHA-256" => Some(DigestAlgorithm::Sha256),
            "SHA-256-SESS" => Some(DigestAlgorithm::Sha256Sess),
            "SHA-512-256" => Some(DigestAlgorithm::Sha512256),
            "SHA-512-256-SESS" => Some(DigestAlgorithm::Sha512256Sess),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            DigestAlgorithm::Md5 => "MD5",
            DigestAlgorithm::Md5Sess => "MD5-sess",
            DigestAlgorithm::Sha256 => "SHA-256",
            DigestAlgorithm::Sha256Sess => "SHA-256-sess",
            DigestAlgorithm::Sha512256 => "SHA-512-256",
            DigestAlgorithm::Sha512256Sess => "SHA-512-256-sess",
        }
    }
    fn is_sess(self) -> bool {
        matches!(
            self,
            DigestAlgorithm::Md5Sess | DigestAlgorithm::Sha256Sess | DigestAlgorithm::Sha512256Sess
        )
    }
    /// Selection strength when several Digest challenges are
    /// offered: SHA-512-256 over SHA-256 over MD5; `-sess`
    /// ties with its base algorithm (first offer wins).
    fn strength(self) -> u8 {
        match self {
            DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => 0,
            DigestAlgorithm::Sha256 | DigestAlgorithm::Sha256Sess => 1,
            DigestAlgorithm::Sha512256 | DigestAlgorithm::Sha512256Sess => 2,
        }
    }
    fn hash_hex(self, data: &str) -> String {
        match self {
            DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => hex(&md5(data.as_bytes())),
            DigestAlgorithm::Sha256 | DigestAlgorithm::Sha256Sess => {
                hex(&foundation::crypto::sha256(data.as_bytes()))
            }
            DigestAlgorithm::Sha512256 | DigestAlgorithm::Sha512256Sess => {
                hex(&foundation::crypto::sha512_256(data.as_bytes()))
            }
        }
    }
}

/// A usable Digest challenge, validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: DigestAlgorithm,
    /// Offered qop values (`auth`, `auth-int`); empty means
    /// the RFC 2069 no-qop form.
    pub qops: Vec<String>,
    pub stale: bool,
    pub charset_utf8: bool,
    /// `userhash=true` (RFC 7616 §3.4.4): send
    /// `username=H(username:realm)` plus `userhash=true`
    /// instead of the clear username.
    pub userhash: bool,
}

impl DigestChallenge {
    pub fn from_challenge(challenge: &Challenge) -> Result<DigestChallenge, String> {
        if challenge.scheme != "digest" {
            return Err(format!("not a Digest challenge: {}", challenge.scheme));
        }
        let nonce = challenge
            .param("nonce")
            .filter(|n| !n.is_empty())
            .ok_or_else(|| "Digest challenge carries no nonce".to_string())?
            .to_string();
        let algorithm = match challenge.param("algorithm") {
            None => DigestAlgorithm::Md5,
            Some(name) => DigestAlgorithm::parse(name)
                .ok_or_else(|| format!("server requires unsupported Digest algorithm {name:?}"))?,
        };
        let qops = challenge
            .param("qop")
            .map(|q| {
                q.split(',')
                    .map(|v| v.trim().to_ascii_lowercase())
                    .filter(|v| !v.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Ok(DigestChallenge {
            realm: challenge.param("realm").unwrap_or("").to_string(),
            nonce,
            opaque: challenge.param("opaque").map(str::to_string),
            algorithm,
            qops,
            stale: challenge
                .param("stale")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            charset_utf8: challenge
                .param("charset")
                .map(|v| v.eq_ignore_ascii_case("UTF-8"))
                .unwrap_or(false),
            userhash: challenge
                .param("userhash")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
        })
    }

    /// The qop we will answer with: `auth` preferred,
    /// `auth-int` accepted, anything else refused honestly.
    fn chosen_qop(&self) -> Result<Option<&str>, String> {
        if self.qops.is_empty() {
            return Ok(None);
        }
        if self.qops.iter().any(|q| q == "auth") {
            Ok(Some("auth"))
        } else if self.qops.iter().any(|q| q == "auth-int") {
            Ok(Some("auth-int"))
        } else {
            Err(format!(
                "server requires unsupported Digest qop {}",
                self.qops.join(",")
            ))
        }
    }
}

/// Stateful Digest responder: one challenge, nonce-count
/// increments per request (RFC 7616 section 3.4). The
/// password is redacted from `Debug`.
#[derive(Clone)]
pub struct DigestResponder {
    challenge: DigestChallenge,
    username: String,
    password: String,
    cnonce: String,
    nc: u32,
}

impl fmt::Debug for DigestResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestResponder")
            .field("challenge", &self.challenge)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("nc", &self.nc)
            .finish_non_exhaustive()
    }
}

impl DigestResponder {
    pub fn new(
        challenge: DigestChallenge,
        username: &str,
        password: &str,
    ) -> Result<DigestResponder, String> {
        let mut random = [0u8; 16];
        foundation::tls::fill_random(&mut random)
            .map_err(|e| format!("generating Digest cnonce: {e}"))?;
        Ok(DigestResponder::with_cnonce(
            challenge,
            username,
            password,
            hex(&random),
        ))
    }

    pub fn with_cnonce(
        challenge: DigestChallenge,
        username: &str,
        password: &str,
        cnonce: String,
    ) -> DigestResponder {
        DigestResponder {
            challenge,
            username: username.to_string(),
            password: password.to_string(),
            cnonce,
            nc: 0,
        }
    }

    pub fn stale(&self) -> bool {
        self.challenge.stale
    }

    /// `Authorization: Digest …` value for one request. The
    /// URI is the request-target (path, plus query when the
    /// request carries one); `body` feeds `auth-int`.
    pub fn authorization(&mut self, method: &str, uri: &str, body: &str) -> Result<String, String> {
        let challenge = &self.challenge;
        let alg = challenge.algorithm;
        let mut ha1 = alg.hash_hex(&format!(
            "{}:{}:{}",
            self.username, challenge.realm, self.password
        ));
        if alg.is_sess() {
            ha1 = alg.hash_hex(&format!("{ha1}:{}:{}", challenge.nonce, self.cnonce));
        }
        let qop = challenge.chosen_qop()?;
        let ha2 = match qop {
            Some("auth-int") => {
                let entity = alg.hash_hex(body);
                alg.hash_hex(&format!("{method}:{uri}:{entity}"))
            }
            _ => alg.hash_hex(&format!("{method}:{uri}")),
        };
        self.nc = self.nc.saturating_add(1);
        let nc = format!("{:08x}", self.nc);
        let response = match qop {
            Some(qop) => alg.hash_hex(&format!(
                "{ha1}:{}:{nc}:{}:{qop}:{ha2}",
                challenge.nonce, self.cnonce
            )),
            None => alg.hash_hex(&format!("{ha1}:{}:{ha2}", challenge.nonce)),
        };
        let mut out = String::from("Digest ");
        if challenge.userhash {
            // RFC 7616 section 3.4.4: username carries the
            // hash, and userhash=true says so.
            let hashed = alg.hash_hex(&format!("{}:{}", self.username, challenge.realm));
            out.push_str(&format!("username={}, userhash=true, ", quoted(&hashed)));
        } else if challenge.charset_utf8 && !self.username.is_ascii() {
            // RFC 7616 section 3.4.4: with charset=UTF-8 a
            // non-ASCII username travels as RFC 5987 username*.
            out.push_str(&format!(
                "username*=UTF-8''{}, ",
                percent_encode_userinfo(&self.username)
            ));
        } else {
            out.push_str(&format!("username={}, ", quoted(&self.username)));
        }
        out.push_str(&format!(
            "realm={}, nonce={}, uri={}, algorithm={}, response=\"{response}\"",
            quoted(&challenge.realm),
            quoted(&challenge.nonce),
            quoted(uri),
            alg.as_str(),
        ));
        if let Some(qop) = qop {
            out.push_str(&format!(
                ", qop={qop}, nc={nc}, cnonce={}",
                quoted(&self.cnonce)
            ));
        }
        if let Some(opaque) = &challenge.opaque {
            out.push_str(&format!(", opaque={}", quoted(opaque)));
        }
        Ok(out)
    }
}

fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// RFC 5987 attr-char percent-encoding for `username*`.
fn percent_encode_userinfo(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        let attr_char = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            );
        if attr_char {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `Authorization: Bearer <token>` (RFC 6750). The token is
/// validated as a b64token so a pasted value with whitespace
/// or CR/LF can never smuggle extra headers.
pub fn bearer_auth_header(token: &str) -> Result<String, String> {
    let token = token.trim();
    if token.is_empty()
        || !token.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/' | '=')
        })
    {
        return Err(
            "OAuth access token contains characters that cannot go in an Authorization header"
                .into(),
        );
    }
    Ok(format!("Bearer {token}"))
}

/// Preemptive Authorization value for a credential, before
/// any challenge: Basic for Auto/Basic, Bearer for Bearer,
/// none for Digest (wait for the challenge).
pub fn preemptive_header(credential: &DavCredential) -> Result<Option<String>, String> {
    match credential.mode {
        AuthMode::Auto | AuthMode::Basic => Ok(Some(basic_auth_header(
            &credential.username,
            credential.secret(),
        ))),
        AuthMode::Bearer => Ok(Some(bearer_auth_header(credential.secret())?)),
        AuthMode::Digest => Ok(None),
    }
}

/// Pick the best Digest challenge offered (SHA-512-256
/// over SHA-256 over MD5), if any parses.
pub fn best_digest_challenge(challenges: &[Challenge]) -> Option<Result<DigestChallenge, String>> {
    let mut best: Option<DigestChallenge> = None;
    let mut first_error: Option<String> = None;
    for challenge in challenges.iter().filter(|c| c.scheme == "digest") {
        match DigestChallenge::from_challenge(challenge) {
            Ok(parsed) => {
                let better = match &best {
                    None => true,
                    Some(current) => parsed.algorithm.strength() > current.algorithm.strength(),
                };
                if better {
                    best = Some(parsed);
                }
            }
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
            }
        }
    }
    match (best, first_error) {
        (Some(parsed), _) => Some(Ok(parsed)),
        (None, Some(e)) => Some(Err(e)),
        (None, None) => None,
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// MD5 (RFC 1321). Protocol-mandated use only (HTTP Digest);
/// see the module docs. Not for signatures or storage.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder(header: &str, cnonce: &str) -> DigestResponder {
        let challenges = parse_challenges(&[header.to_string()]);
        let digest = best_digest_challenge(&challenges)
            .expect("digest offered")
            .expect("digest parses");
        DigestResponder::with_cnonce(digest, "Mufasa", "Circle Of Life", cnonce.to_string())
    }

    #[test]
    fn digest_md5_worked_example() {
        // RFC 2617/7616 worked example inputs; expected
        // response cross-checked with an independent MD5.
        let mut r = responder(
            "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", \
             nonce=\"dcd98b7102dd2f04d8b11c4f600bfb0c093\", \
             opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
            "0a4f113b",
        );
        let header = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            header.contains("response=\"cb2eb71ada8da4888f22ac46f63794e9\""),
            "{header}"
        );
        assert!(header.contains("qop=auth"), "{header}");
        assert!(header.contains("nc=00000001"), "{header}");
        assert!(header.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
        // nc increments per request on the same nonce.
        let second = r.authorization("PROPFIND", "/dav/", "<x/>").unwrap();
        assert!(second.contains("nc=00000002"), "{second}");
        assert!(!second.contains("Circle Of Life"), "password never on wire");
    }

    #[test]
    fn digest_sha256_preferred_and_correct() {
        let challenges = parse_challenges(&[
            "Digest realm=\"r\", nonce=\"abc\", algorithm=MD5, qop=\"auth\"".into(),
            "Digest realm=\"r\", nonce=\"abc\", algorithm=SHA-256, qop=\"auth\"".into(),
        ]);
        let digest = best_digest_challenge(&challenges).unwrap().unwrap();
        assert_eq!(digest.algorithm, DigestAlgorithm::Sha256);
        let mut r = responder(
            "Digest realm=\"testrealm@host.com\", qop=\"auth\", \
             nonce=\"dcd98b7102dd2f04d8b11c4f600bfb0c093\", algorithm=SHA-256",
            "0a4f113b",
        );
        let header = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            header.contains(
                "response=\"2bd569332e79cb1a2a8c79c2cc951173eaae15dd5323823725518e67d801b641\""
            ),
            "{header}"
        );
        assert!(header.contains("algorithm=SHA-256"), "{header}");
    }

    #[test]
    fn digest_no_qop_and_auth_int_and_sess() {
        // RFC 2069 form: no qop, no nc/cnonce in the reply.
        let mut r = responder("Digest realm=\"r\", nonce=\"n1\"", "cn");
        let header = r.authorization("GET", "/x", "").unwrap();
        assert!(!header.contains("qop="), "{header}");
        assert!(!header.contains("nc="), "{header}");

        // auth-int hashes the entity body: different bodies,
        // different responses; same body, deterministic.
        let mut a = responder("Digest realm=\"r\", nonce=\"n1\", qop=\"auth-int\"", "cn");
        let mut b = responder("Digest realm=\"r\", nonce=\"n1\", qop=\"auth-int\"", "cn");
        let ha = a.authorization("PUT", "/x.ics", "BEGIN:VCALENDAR").unwrap();
        let hb = b.authorization("PUT", "/x.ics", "BEGIN:VCALENDAR").unwrap();
        assert_eq!(ha, hb);
        let mut c = responder("Digest realm=\"r\", nonce=\"n1\", qop=\"auth-int\"", "cn");
        assert_ne!(ha, c.authorization("PUT", "/x.ics", "other").unwrap());

        // -sess folds nonce+cnonce into HA1.
        let mut sess = responder(
            "Digest realm=\"r\", nonce=\"n1\", qop=\"auth\", algorithm=MD5-sess",
            "cn",
        );
        let mut plain = responder(
            "Digest realm=\"r\", nonce=\"n1\", qop=\"auth\", algorithm=MD5",
            "cn",
        );
        assert_ne!(
            sess.authorization("GET", "/x", "").unwrap(),
            plain.authorization("GET", "/x", "").unwrap()
        );
    }

    #[test]
    fn challenge_parsing_multiple_schemes_and_quoted_commas() {
        let challenges = parse_challenges(&[
            "Basic realm=\"dav, private\", Digest realm=\"dav\", nonce=\"n,1\", \
             qop=\"auth,auth-int\", stale=true, charset=UTF-8"
                .into(),
            "Bearer error=\"invalid_token\", error_description=\"expired\"".into(),
        ]);
        assert_eq!(challenges.len(), 3);
        assert_eq!(challenges[0].scheme, "basic");
        assert_eq!(challenges[0].param("realm"), Some("dav, private"));
        assert_eq!(challenges[1].scheme, "digest");
        assert_eq!(challenges[1].param("nonce"), Some("n,1"));
        assert_eq!(challenges[2].scheme, "bearer");
        assert_eq!(challenges[2].param("error"), Some("invalid_token"));
        let digest = DigestChallenge::from_challenge(&challenges[1]).unwrap();
        assert!(digest.stale);
        assert!(digest.charset_utf8);
        assert_eq!(digest.qops, vec!["auth", "auth-int"]);
    }

    #[test]
    fn digest_rejects_unsupported_algorithm_and_qop_honestly() {
        // Unsupported and near-miss algorithm names are
        // refused by name, never read as a supported one.
        for alg in ["SHA-1", "SHA-512", "SHA512-256"] {
            let challenges =
                parse_challenges(&[format!("Digest realm=\"r\", nonce=\"n\", algorithm={alg}")]);
            let err = best_digest_challenge(&challenges).unwrap().unwrap_err();
            assert!(err.contains(alg), "{alg}: {err}");
        }

        let mut r = responder("Digest realm=\"r\", nonce=\"n\", qop=\"auth-conf\"", "cn");
        let err = r.authorization("GET", "/x", "").unwrap_err();
        assert!(err.contains("auth-conf"), "{err}");

        let challenges = parse_challenges(&["Digest realm=\"r\"".into()]);
        assert!(best_digest_challenge(&challenges)
            .unwrap()
            .unwrap_err()
            .contains("nonce"));
    }

    #[test]
    fn digest_sha512_256_preferred_and_correct() {
        // Strongest offer wins in either order.
        for headers in [
            vec![
                "Digest realm=\"r\", nonce=\"md5n\", algorithm=MD5, qop=\"auth\"".to_string(),
                "Digest realm=\"r\", nonce=\"sha256n\", algorithm=SHA-256, qop=\"auth\""
                    .to_string(),
                "Digest realm=\"r\", nonce=\"sha512n\", algorithm=SHA-512-256, qop=\"auth\""
                    .to_string(),
            ],
            vec![
                "Digest realm=\"r\", nonce=\"sha512n\", algorithm=SHA-512-256-sess, qop=\"auth\""
                    .to_string(),
                "Digest realm=\"r\", nonce=\"sha256n\", algorithm=SHA-256, qop=\"auth\""
                    .to_string(),
                "Digest realm=\"r\", nonce=\"md5n\", algorithm=MD5, qop=\"auth\"".to_string(),
            ],
        ] {
            let challenges = parse_challenges(&headers);
            let digest = best_digest_challenge(&challenges).unwrap().unwrap();
            assert_eq!(digest.nonce, "sha512n");
            assert_eq!(digest.algorithm.strength(), 2);
        }
        // RFC 7616 section 3.9.1 inputs under SHA-512-256;
        // expected response computed independently (Python
        // hashlib sha512_256). Same vector as the mail crate.
        let mut r = responder(
            "Digest realm=\"testrealm@host.com\", qop=\"auth\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=SHA-512-256",
            "0a4f113b",
        );
        let header = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            header.contains(
                "response=\"f23c08ec7334a881f8286e68450ddbd9f0cd91c41481f0e1433604da8113c6dc\""
            ),
            "{header}"
        );
        assert!(header.contains("algorithm=SHA-512-256"), "{header}");
        assert!(!header.contains("Circle Of Life"), "password never on wire");
        // -sess variant, independently computed.
        let mut r = responder(
            "Digest realm=\"testrealm@host.com\", qop=\"auth\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", \
             algorithm=SHA-512-256-sess",
            "0a4f113b",
        );
        let header = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            header.contains(
                "response=\"0d21f0db3ec5cda5b850c0afa3bc29b4a3c5a6191959ff1baf511d4b38eb6b1e\""
            ),
            "{header}"
        );
        assert!(header.contains("algorithm=SHA-512-256-sess"), "{header}");
        // userhash under SHA-512-256 hides the clear username.
        let mut r = responder(
            "Digest realm=\"testrealm@host.com\", nonce=\"n1\", qop=\"auth\", \
             algorithm=SHA-512-256, userhash=true",
            "0a4f113b",
        );
        let header = r.authorization("GET", "/dav/", "").unwrap();
        assert!(
            header.contains(
                "username=\"d0395562f4d77db730fe78ef53ad2b2a30504aba1ea48cb0f2139200243b20bf\", \
                 userhash=true"
            ),
            "{header}"
        );
        assert!(!header.contains("Mufasa"), "{header}");
        // Parse/as_str round-trip for every registered name.
        for alg in [
            DigestAlgorithm::Md5,
            DigestAlgorithm::Md5Sess,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha256Sess,
            DigestAlgorithm::Sha512256,
            DigestAlgorithm::Sha512256Sess,
        ] {
            assert_eq!(DigestAlgorithm::parse(alg.as_str()), Some(alg));
        }
    }

    #[test]
    fn username_star_for_utf8_charset() {
        let challenges = parse_challenges(&[
            "Digest realm=\"r\", nonce=\"n\", qop=\"auth\", charset=UTF-8".into(),
        ]);
        let digest = best_digest_challenge(&challenges).unwrap().unwrap();
        let mut r = DigestResponder::with_cnonce(digest, "björk@example.com", "pw", "cn".into());
        let header = r.authorization("GET", "/x", "").unwrap();
        assert!(
            header.contains("username*=UTF-8''bj%C3%B6rk%40example.com"),
            "{header}"
        );
    }

    #[test]
    fn bearer_header_validation() {
        assert_eq!(
            bearer_auth_header("ya29.fake-token_1").unwrap(),
            "Bearer ya29.fake-token_1"
        );
        assert!(bearer_auth_header("tok en").is_err());
        assert!(bearer_auth_header("tok\r\nInjected: x").is_err());
        assert!(bearer_auth_header("").is_err());
    }

    #[test]
    fn auth_mode_round_trip_and_preemptive() {
        for mode in [
            AuthMode::Auto,
            AuthMode::Basic,
            AuthMode::Digest,
            AuthMode::Bearer,
        ] {
            assert_eq!(AuthMode::parse(mode.as_str()), mode);
        }
        assert_eq!(AuthMode::parse("nonsense"), AuthMode::Auto);
        let auto = DavCredential::password("ada", "pw");
        assert_eq!(
            preemptive_header(&auto).unwrap().as_deref(),
            Some("Basic YWRhOnB3")
        );
        let digest = DavCredential::new(AuthMode::Digest, "ada", "pw");
        assert_eq!(preemptive_header(&digest).unwrap(), None);
        let bearer = DavCredential::new(AuthMode::Bearer, "ada", "tok123");
        assert_eq!(
            preemptive_header(&bearer).unwrap().as_deref(),
            Some("Bearer tok123")
        );
        // Debug never carries the secret.
        assert!(!format!("{auto:?}").contains("pw\""));
    }

    #[test]
    fn userhash_and_responder_debug_redaction() {
        // RFC 7616 section 3.4.4 userhash: username carries
        // H(username:realm), clear username never sent.
        let mut r = responder(
            "Digest realm=\"testrealm@host.com\", nonce=\"n1\", qop=\"auth\", userhash=true",
            "0a4f113b",
        );
        let auth = r.authorization("GET", "/dav/", "").unwrap();
        assert!(
            auth.contains("username=\"74f54fe2c8045a5ffda7d02fd97f1716\", userhash=true"),
            "{auth}"
        );
        assert!(!auth.contains("Mufasa"), "{auth}");
        // Responder Debug redacts the password.
        let debug = format!("{r:?}");
        assert!(!debug.contains("Circle Of Life"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }
}
