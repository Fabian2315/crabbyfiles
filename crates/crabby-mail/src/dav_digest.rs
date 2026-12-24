//! HTTP Digest authentication for CardDAV (RFC 7616), plus
//! the RFC 7235 `WWW-Authenticate` challenge parser it needs.
//!
//! Why this exists: the CardDAV transport spoke preemptive
//! Basic (or Bearer) only, so Digest-only servers — many
//! Radicale / DAViCal / Baikal deployments — were unreachable
//! however correct the password was, and the password itself
//! crossed the wire on every request. Calendar's CalDAV sync
//! solved this in its own crate (`dav_auth`); this is the
//! mail-crate counterpart, wired into
//! [`crate::carddav_transport`]:
//!
//! - `DavAuth::Digest` never sends the password or a Basic
//!   header; it waits for the server's challenge and answers
//!   Digest (MD5 / MD5-sess / SHA-256 / SHA-256-sess /
//!   SHA-512-256 / SHA-512-256-sess,
//!   `qop=auth` preferred, `auth-int` accepted, RFC 2069
//!   no-qop form answered, `stale` re-challenges retried a
//!   bounded number of times, `charset=UTF-8` `username*`
//!   and `userhash=true` honoured).
//! - `DavAuth::Basic` (what the GUI builds today) upgrades
//!   to Digest when a 401 offers it, so existing accounts
//!   start working against Digest-only servers with no UI
//!   change; after the upgrade the password no longer
//!   crosses the wire for that session.
//! - Bearer is never downgraded: an OAuth token is not a
//!   password, so a Digest challenge to a Bearer session is
//!   an honest `AuthRejected`, not a retry with the token
//!   hashed as a password.
//!
//! Hostile-input posture: challenge parsing is bounded
//! (header bytes, challenge count, params per challenge,
//! value length), duplicate known params are refused rather
//! than first-wins, control characters in any value we echo
//! (realm/nonce/opaque/uri/username) are refused so a server
//! cannot smuggle header lines through our Authorization
//! header, unknown algorithms and unknown qop values are
//! named errors, never silently approximated.
//! The responder's `Debug` redacts the password.
//!
//! MD5 note: MD5 is broken as a general-purpose hash and is
//! used here *only* because RFC 7616 Digest still mandates
//! it on many servers; when a server offers several
//! algorithms the strongest wins (SHA-512-256 over SHA-256
//! over MD5). The MD5 is the crate's own (`crate::sasl::md5`,
//! RFC 1321 test-suite verified); SHA-256 and SHA-512/256
//! are `foundation::crypto` (audited RustCrypto `sha2`).
//! No new dependencies.
//!
//! Honest limits: no `auth-conf`, the
//! challenge `domain` parameter is ignored (credentials are
//! already pinned to the configured origin by the transport,
//! which refuses cross-origin redirects), and there is no
//! real-server proof yet — RFC worked examples plus
//! mock-stream tests only.

/// Most `WWW-Authenticate` header bytes parsed per response
/// (all header values combined).
pub const MAX_CHALLENGE_HEADER_BYTES: usize = 16 * 1024;
/// Most challenges honoured in one response.
pub const MAX_CHALLENGES: usize = 16;
/// Most auth-params honoured per challenge.
pub const MAX_CHALLENGE_PARAMS: usize = 32;
/// Longest single auth-param value honoured (bytes).
pub const MAX_CHALLENGE_VALUE_BYTES: usize = 4 * 1024;
/// Longest nonce / opaque echoed back (bytes).
pub const MAX_NONCE_BYTES: usize = 1024;

/// One parsed `WWW-Authenticate` challenge (RFC 7235 §2.1).
/// Scheme is lower-cased; param names are lower-cased;
/// duplicate params are retained so validation can refuse
/// them instead of silently picking one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WwwChallenge {
    pub scheme: String,
    pub params: Vec<(String, String)>,
}

impl WwwChallenge {
    /// First value for `name` (case-insensitive), if any.
    /// Callers that must not tolerate duplicates check
    /// [`WwwChallenge::param_count`] first.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn param_count(&self, name: &str) -> usize {
        self.params
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    }
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Split on commas that are not inside a quoted-string.
/// Quoted-pairs (`\"`, `\\`) stay intact for the param
/// parser to unescape. An unterminated quote makes the
/// remainder one segment, which then fails param parsing —
/// malformed fragments are skipped, never guessed at.
fn split_top_level_commas(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut start = 0;
    let mut in_quotes = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_quotes => i += 1, // skip the escaped byte too
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                out.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&value[start..]);
    out
}

/// Parse one `name=value` / `name="quoted value"` auth-param
/// (RFC 7235 §2.1), unescaping quoted-pairs. The whole
/// segment must be the param: trailing junk after the value
/// is malformed, not truncated-and-accepted.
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
        if !chars.as_str().trim().is_empty() {
            return None;
        }
        Some((name, out))
    } else {
        // token form: exactly one token, nothing after it.
        if value.is_empty() || !is_token(value) {
            return None;
        }
        Some((name, value.to_string()))
    }
}

/// Parse every `WWW-Authenticate` header value into
/// challenges. Handles several challenges in one header
/// (`Basic realm="a", Digest realm="b", nonce="…"`) and
/// token68-style schemes (`Bearer` with no params).
/// Bounded; anything over a bound is dropped whole, and a
/// Digest challenge dropped that way simply is not offered
/// to the responder (the 401 surfaces as `AuthRejected`).
pub fn parse_www_authenticate(header_values: &[&str]) -> Vec<WwwChallenge> {
    let mut challenges: Vec<WwwChallenge> = Vec::new();
    let mut total_bytes = 0usize;
    for value in header_values {
        total_bytes = total_bytes.saturating_add(value.len());
        if total_bytes > MAX_CHALLENGE_HEADER_BYTES {
            break;
        }
        for segment in split_top_level_commas(value) {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            // A segment is either "<scheme> <param>=<value>"
            // (starts a challenge), "<scheme>" alone, or a
            // bare "<param>=<value>" continuing the previous
            // challenge. A scheme word never contains '='.
            let first_word_end = segment
                .find(|c: char| c == ' ' || c == '\t')
                .unwrap_or(segment.len());
            let first_word = &segment[..first_word_end];
            if !first_word.contains('=') && is_token(first_word) {
                if challenges.len() >= MAX_CHALLENGES {
                    continue;
                }
                let rest = segment[first_word_end..].trim();
                let mut challenge = WwwChallenge {
                    scheme: first_word.to_ascii_lowercase(),
                    params: Vec::new(),
                };
                if !rest.is_empty() {
                    if let Some(param) = parse_param(rest) {
                        if param.1.len() <= MAX_CHALLENGE_VALUE_BYTES {
                            challenge.params.push(param);
                        }
                    }
                }
                challenges.push(challenge);
            } else if let Some(param) = parse_param(segment) {
                if param.1.len() > MAX_CHALLENGE_VALUE_BYTES {
                    continue;
                }
                if let Some(current) = challenges.last_mut() {
                    if current.params.len() < MAX_CHALLENGE_PARAMS {
                        current.params.push(param);
                    }
                }
            }
        }
    }
    challenges
}

/// Digest hash algorithms we answer (RFC 7616 §3.3): every
/// algorithm the RFC registers, MD5 through SHA-512-256,
/// each with its `-sess` variant. Anything else a server
/// requires gets a named refusal.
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

    /// Selection strength when a server offers several
    /// Digest challenges: SHA-512-256 over SHA-256 over MD5.
    /// `-sess` ties with its base algorithm (first offer
    /// wins), so a server cannot downgrade us by ordering.
    fn strength(self) -> u8 {
        match self {
            DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => 0,
            DigestAlgorithm::Sha256 | DigestAlgorithm::Sha256Sess => 1,
            DigestAlgorithm::Sha512256 | DigestAlgorithm::Sha512256Sess => 2,
        }
    }

    fn hash_hex(self, data: &str) -> String {
        match self {
            DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => {
                hex(&crate::sasl::md5(data.as_bytes()))
            }
            DigestAlgorithm::Sha256 | DigestAlgorithm::Sha256Sess => {
                hex(&foundation::crypto::sha256(data.as_bytes()))
            }
            DigestAlgorithm::Sha512256 | DigestAlgorithm::Sha512256Sess => {
                hex(&foundation::crypto::sha512_256(data.as_bytes()))
            }
        }
    }
}

fn has_controls(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// A usable Digest challenge, validated (RFC 7616 §3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: DigestAlgorithm,
    /// Offered qop values, lower-cased; empty means the
    /// RFC 2069 no-qop form.
    pub qops: Vec<String>,
    /// Server says the previous nonce expired (retry with
    /// the new one is not a wrong-password signal).
    pub stale: bool,
    /// `charset=UTF-8`: non-ASCII usernames travel as
    /// RFC 8187 `username*` and HA1 is over UTF-8.
    pub charset_utf8: bool,
    /// `userhash=true`: send `username=H(username:realm)`
    /// plus `userhash=true` instead of the clear username.
    pub userhash: bool,
}

impl DigestChallenge {
    pub fn from_challenge(challenge: &WwwChallenge) -> Result<DigestChallenge, String> {
        if challenge.scheme != "digest" {
            return Err(format!("not a Digest challenge: {}", challenge.scheme));
        }
        // Duplicate known params are ambiguous (which nonce
        // did the server mean?); refuse instead of first-wins.
        for name in [
            "realm",
            "nonce",
            "opaque",
            "algorithm",
            "qop",
            "stale",
            "charset",
            "userhash",
        ] {
            if challenge.param_count(name) > 1 {
                return Err(format!("Digest challenge repeats the {name:?} parameter"));
            }
        }
        let nonce = challenge
            .param("nonce")
            .filter(|n| !n.is_empty())
            .ok_or_else(|| "Digest challenge carries no nonce".to_string())?
            .to_string();
        if nonce.len() > MAX_NONCE_BYTES || has_controls(&nonce) {
            return Err("Digest challenge nonce is oversized or carries controls".into());
        }
        // RFC 7616 makes realm mandatory; some servers omit
        // it. An empty realm is well-defined for HA1 and is
        // echoed explicitly as realm="", so accept-and-echo
        // rather than refuse a working server.
        let realm = challenge.param("realm").unwrap_or("").to_string();
        if realm.len() > MAX_CHALLENGE_VALUE_BYTES || has_controls(&realm) {
            return Err("Digest challenge realm is oversized or carries controls".into());
        }
        let opaque = challenge.param("opaque").map(str::to_string);
        if let Some(opaque) = &opaque {
            if opaque.len() > MAX_NONCE_BYTES || has_controls(opaque) {
                return Err("Digest challenge opaque is oversized or carries controls".into());
            }
        }
        let algorithm = match challenge.param("algorithm") {
            None => DigestAlgorithm::Md5,
            Some(name) => DigestAlgorithm::parse(name)
                .ok_or_else(|| format!("server requires unsupported Digest algorithm {name:?}"))?,
        };
        let qops: Vec<String> = challenge
            .param("qop")
            .map(|q| {
                q.split(',')
                    .map(|v| v.trim().to_ascii_lowercase())
                    .filter(|v| !v.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if qops.len() > 8 || qops.iter().any(|q| !is_token(q)) {
            return Err("Digest challenge qop list is malformed".into());
        }
        let charset_utf8 = match challenge.param("charset") {
            None => false,
            Some(v) if v.eq_ignore_ascii_case("UTF-8") => true,
            Some(v) => return Err(format!("server requires unsupported Digest charset {v:?}")),
        };
        let parse_bool = |name: &str| -> Result<bool, String> {
            match challenge.param(name) {
                None => Ok(false),
                Some(v) if v.eq_ignore_ascii_case("true") => Ok(true),
                Some(v) if v.eq_ignore_ascii_case("false") => Ok(false),
                Some(v) => Err(format!(
                    "Digest challenge {name} value {v:?} is not true/false"
                )),
            }
        };
        Ok(DigestChallenge {
            realm,
            nonce,
            opaque,
            algorithm,
            qops,
            stale: parse_bool("stale")?,
            charset_utf8,
            userhash: parse_bool("userhash")?,
        })
    }

    /// The qop we will answer with: `auth` preferred,
    /// `auth-int` accepted, anything else (e.g. `auth-conf`)
    /// refused honestly rather than approximated.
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

/// Pick the best Digest challenge offered (SHA-512-256
/// over SHA-256 over MD5), if any. `Some(Err)` when Digest was offered but
/// every offer was unusable — the error names why, so the
/// user is not told merely "authentication rejected".
pub fn best_digest_challenge(
    challenges: &[WwwChallenge],
) -> Option<Result<DigestChallenge, String>> {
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

/// Stateful Digest responder for one challenge: nonce-count
/// increments per request answered under the same nonce
/// (RFC 7616 §3.4). The password is memory-only and
/// redacted from `Debug`.
#[derive(Clone)]
pub struct DigestResponder {
    challenge: DigestChallenge,
    username: String,
    password: String,
    cnonce: String,
    nc: u32,
}

impl std::fmt::Debug for DigestResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestResponder")
            .field("challenge", &self.challenge)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("nc", &self.nc)
            .finish_non_exhaustive()
    }
}

impl DigestResponder {
    /// New responder with a fresh OS-random cnonce.
    pub fn new(
        challenge: DigestChallenge,
        username: &str,
        password: &str,
    ) -> Result<DigestResponder, String> {
        let mut random = [0u8; 16];
        foundation::tls::fill_random(&mut random)
            .map_err(|e| format!("generating Digest cnonce: {e}"))?;
        DigestResponder::with_cnonce(challenge, username, password, hex(&random))
    }

    /// New responder with a caller-supplied cnonce (tests,
    /// and hosts with their own entropy source). Validates
    /// the credentials' shape once, here, so
    /// [`DigestResponder::authorization`] cannot emit a
    /// malformed or smuggled header later.
    pub fn with_cnonce(
        challenge: DigestChallenge,
        username: &str,
        password: &str,
        cnonce: String,
    ) -> Result<DigestResponder, String> {
        if username.is_empty() || has_controls(username) {
            return Err("Digest username is empty or carries controls".into());
        }
        if username.contains(':') {
            // RFC 7616 §3.4.4: a username containing ':' cannot
            // be represented unambiguously in HA1.
            return Err("Digest username contains ':' and cannot be used".into());
        }
        if cnonce.is_empty() || cnonce.len() > 128 || has_controls(&cnonce) {
            return Err("Digest cnonce is empty, oversized, or carries controls".into());
        }
        Ok(DigestResponder {
            challenge,
            username: username.to_string(),
            password: password.to_string(),
            cnonce,
            nc: 0,
        })
    }

    pub fn challenge(&self) -> &DigestChallenge {
        &self.challenge
    }

    /// Requests answered under this nonce so far.
    pub fn nonce_count(&self) -> u32 {
        self.nc
    }

    /// `Authorization: Digest …` value for one request.
    /// `uri` is the request-target exactly as sent (path,
    /// plus query when present); `body` feeds `auth-int`.
    pub fn authorization(&mut self, method: &str, uri: &str, body: &str) -> Result<String, String> {
        if !is_token(method) {
            return Err(format!("Digest method {method:?} is not a token"));
        }
        if uri.is_empty() || has_controls(uri) || uri.contains(' ') {
            return Err("Digest uri is empty or carries controls/spaces".into());
        }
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
        if self.nc == u32::MAX {
            // Never wrap/reuse a nonce-count: the server must
            // issue a fresh nonce instead.
            return Err("Digest nonce-count exhausted; a fresh challenge is required".into());
        }
        self.nc += 1;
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
            // RFC 7616 §3.4.4: username carries the hash,
            // and userhash=true says so.
            let hashed = alg.hash_hex(&format!("{}:{}", self.username, challenge.realm));
            out.push_str(&format!("username={}, userhash=true, ", quoted(&hashed)));
        } else if challenge.charset_utf8 && !self.username.is_ascii() {
            // RFC 7616 §3.4.4: with charset=UTF-8 a non-ASCII
            // username travels as RFC 8187 username*.
            out.push_str(&format!(
                "username*=UTF-8''{}, ",
                percent_encode_attr(&self.username)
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

/// RFC 8187 attr-char percent-encoding for `username*`.
fn percent_encode_attr(value: &str) -> String {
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

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(header: &str) -> DigestChallenge {
        let challenges = parse_www_authenticate(&[header]);
        best_digest_challenge(&challenges)
            .expect("digest offered")
            .expect("digest usable")
    }

    // RFC 7616 §3.9.1 worked example (MD5, qop=auth). The
    // published response is 6629fae49393a05397450978507c4ef1.
    #[test]
    fn rfc7616_md5_worked_example() {
        let ch = challenge(
            "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", \
             opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
        );
        let mut r = DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
            .unwrap();
        let auth = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            auth.contains("response=\"6629fae49393a05397450978507c4ef1\""),
            "{auth}"
        );
        assert!(auth.contains("qop=auth, nc=00000001"), "{auth}");
        assert!(
            auth.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""),
            "{auth}"
        );
        assert!(!auth.contains("Circle Of Life"), "password leaked: {auth}");
        // Second request under the same nonce: nc increments.
        let auth2 = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(auth2.contains("nc=00000002"), "{auth2}");
        assert_eq!(r.nonce_count(), 2);
    }

    // Same inputs under SHA-256; expected value computed
    // independently (Python hashlib) from RFC 7616 §3.4.
    #[test]
    fn sha256_and_sess_and_no_qop_vectors() {
        let ch = challenge(
            "Digest realm=\"testrealm@host.com\", qop=\"auth\", algorithm=SHA-256, \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"",
        );
        let mut r = DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
            .unwrap();
        let auth = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            auth.contains(
                "response=\"5abdd07184ba512a22c53f41470e5eea7dcaa3a93a59b630c13dfe0a5dc6e38b\""
            ),
            "{auth}"
        );
        assert!(auth.contains("algorithm=SHA-256"), "{auth}");

        let ch = challenge(
            "Digest realm=\"testrealm@host.com\", qop=\"auth\", algorithm=MD5-sess, \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"",
        );
        let mut r = DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
            .unwrap();
        let auth = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            auth.contains("response=\"8e3825c57e897f5a0dec6c2d4e5059d0\""),
            "{auth}"
        );

        // RFC 2069 form: no qop, no nc/cnonce in the header.
        let ch = challenge(
            "Digest realm=\"testrealm@host.com\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"",
        );
        let mut r = DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
            .unwrap();
        let auth = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            auth.contains("response=\"670fd8c2df070c60b045671b8b24ff02\""),
            "{auth}"
        );
        assert!(!auth.contains("nc="), "{auth}");
    }

    #[test]
    fn auth_int_hashes_the_entity_body() {
        let ch = challenge(
            "Digest realm=\"testrealm@host.com\", qop=\"auth-int\", \
             nonce=\"abc123nonce\"",
        );
        let mut r = DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
            .unwrap();
        let auth = r
            .authorization("PUT", "/dav/card.vcf", "hello carddav")
            .unwrap();
        assert!(
            auth.contains("response=\"9d281651362cc243409051190475c99c\""),
            "{auth}"
        );
        assert!(auth.contains("qop=auth-int"), "{auth}");
    }

    #[test]
    fn userhash_and_charset_username_star() {
        let ch = challenge(
            "Digest realm=\"testrealm@host.com\", qop=\"auth\", nonce=\"n1\", \
             userhash=true, charset=UTF-8",
        );
        let mut r = DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
            .unwrap();
        let auth = r.authorization("GET", "/dav/", "").unwrap();
        // H("Mufasa:testrealm@host.com") under MD5.
        assert!(
            auth.contains("username=\"74f54fe2c8045a5ffda7d02fd97f1716\", userhash=true"),
            "{auth}"
        );
        assert!(!auth.contains("Mufasa"), "clear username leaked: {auth}");

        let ch = challenge("Digest realm=\"dav\", qop=\"auth\", nonce=\"n1\", charset=UTF-8");
        let mut r = DigestResponder::with_cnonce(ch, "Jäsön", "pw", "0a4f113b".into()).unwrap();
        let auth = r.authorization("GET", "/dav/", "").unwrap();
        assert!(auth.contains("username*=UTF-8''J%C3%A4s%C3%B6n"), "{auth}");
    }

    #[test]
    fn multiple_challenges_and_sha256_preference() {
        let challenges = parse_www_authenticate(&[
            "Basic realm=\"dav\", Digest realm=\"dav\", nonce=\"md5nonce\", algorithm=MD5",
            "Digest realm=\"dav\", nonce=\"sha256nonce\", algorithm=SHA-256, qop=\"auth\"",
            "Bearer realm=\"dav\", error=\"invalid_token\"",
        ]);
        let schemes: Vec<&str> = challenges.iter().map(|c| c.scheme.as_str()).collect();
        assert_eq!(schemes, ["basic", "digest", "digest", "bearer"]);
        let best = best_digest_challenge(&challenges).unwrap().unwrap();
        assert_eq!(best.algorithm, DigestAlgorithm::Sha256);
        assert_eq!(best.nonce, "sha256nonce");
    }

    #[test]
    fn hostile_challenges_are_refused_by_name() {
        // Duplicate nonce: ambiguous, never first-wins.
        let challenges =
            parse_www_authenticate(&["Digest realm=\"dav\", nonce=\"a\", nonce=\"b\""]);
        let err = best_digest_challenge(&challenges).unwrap().unwrap_err();
        assert!(err.contains("repeats"), "{err}");
        // Missing nonce.
        let challenges = parse_www_authenticate(&["Digest realm=\"dav\""]);
        let err = best_digest_challenge(&challenges).unwrap().unwrap_err();
        assert!(err.contains("no nonce"), "{err}");
        // Unsupported algorithm is named, not approximated.
        // Near-miss spellings of supported names (SHA-512
        // without the -256 truncation, SHA512-256) are not
        // silently read as SHA-512-256 either.
        for alg in ["SHA-1", "SHA-512", "SHA512-256", "SHA-512-256-SESSX"] {
            let header = format!("Digest realm=\"dav\", nonce=\"n\", algorithm={alg}");
            let challenges = parse_www_authenticate(&[&header]);
            let err = best_digest_challenge(&challenges).unwrap().unwrap_err();
            assert!(err.contains(alg), "{alg}: {err}");
        }
        // Unsupported charset / qop / boolean shapes.
        for header in [
            "Digest realm=\"dav\", nonce=\"n\", charset=ISO-8859-1",
            "Digest realm=\"dav\", nonce=\"n\", stale=maybe",
            "Digest realm=\"dav\", nonce=\"n\", userhash=yes",
        ] {
            let challenges = parse_www_authenticate(&[header]);
            assert!(
                best_digest_challenge(&challenges).unwrap().is_err(),
                "{header}"
            );
        }
        let ch = challenge("Digest realm=\"dav\", nonce=\"n\", qop=\"auth-conf\"");
        let mut r = DigestResponder::with_cnonce(ch, "u", "p", "c".into()).unwrap();
        let err = r.authorization("GET", "/dav/", "").unwrap_err();
        assert!(err.contains("auth-conf"), "{err}");
        // Oversized nonce.
        let big = format!("Digest realm=\"dav\", nonce=\"{}\"", "x".repeat(2048));
        let challenges = parse_www_authenticate(&[&big]);
        assert!(best_digest_challenge(&challenges).unwrap().is_err());
    }

    #[test]
    fn parser_bounds_and_malformed_fragments() {
        // Unterminated quote: fragment skipped, no challenge
        // is invented from it.
        let challenges = parse_www_authenticate(&["Digest realm=\"dav, nonce=\"n\""]);
        assert!(best_digest_challenge(&challenges)
            .map(|r| r.is_err())
            .unwrap_or(true));
        // Trailing junk after a quoted value is malformed.
        let challenges = parse_www_authenticate(&["Digest realm=\"dav\" junk, nonce=\"n\""]);
        let digest = challenges.iter().find(|c| c.scheme == "digest").unwrap();
        assert_eq!(digest.param("realm"), None);
        assert_eq!(digest.param("nonce"), Some("n"));
        // Quoted commas and escapes survive intact.
        let challenges =
            parse_www_authenticate(&["Digest realm=\"a,b\\\"c\", nonce=\"n\\\\1\", qop=\"auth\""]);
        let best = best_digest_challenge(&challenges).unwrap().unwrap();
        assert_eq!(best.realm, "a,b\"c");
        assert_eq!(best.nonce, "n\\1");
        // Challenge/param floods are bounded.
        let flood = (0..64)
            .map(|i| format!("Digest realm=\"r{i}\", nonce=\"n{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(parse_www_authenticate(&[&flood]).len() <= MAX_CHALLENGES);
        let huge = "x".repeat(MAX_CHALLENGE_HEADER_BYTES + 1);
        assert!(parse_www_authenticate(&[&huge]).is_empty());
    }

    // RFC 7616 §3.9.2 worked example shape (SHA-512-256,
    // qop=auth); expected response computed independently
    // (Python hashlib sha512_256) from RFC 7616 §3.4.
    #[test]
    fn sha512_256_rfc7616_example_and_variants() {
        let ch = challenge(
            "Digest realm=\"http-auth@example.org\", qop=\"auth\", \
             algorithm=SHA-512-256, \
             nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", \
             opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"",
        );
        assert_eq!(ch.algorithm, DigestAlgorithm::Sha512256);
        let mut r = DigestResponder::with_cnonce(
            ch,
            "Mufasa",
            "Circle of Life",
            "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ".into(),
        )
        .unwrap();
        let auth = r.authorization("GET", "/dir/index.html", "").unwrap();
        assert!(
            auth.contains(
                "response=\"430d05014cecc49cab6fbe03176d41a1da86cbfe24a16580e22aaad928d960d0\""
            ),
            "{auth}"
        );
        assert!(auth.contains("algorithm=SHA-512-256"), "{auth}");
        assert!(!auth.contains("Circle of Life"), "password leaked: {auth}");

        // Same §3.9.1 inputs as the MD5/SHA-256 vectors:
        // plain, -sess, RFC 2069 no-qop, auth-int, userhash.
        // All expected values computed independently.
        let cases: [(&str, &str, &str, &str, &str); 4] = [
            (
                "Digest realm=\"testrealm@host.com\", qop=\"auth\", \
                 algorithm=SHA-512-256, \
                 nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"",
                "GET",
                "/dir/index.html",
                "",
                "f23c08ec7334a881f8286e68450ddbd9f0cd91c41481f0e1433604da8113c6dc",
            ),
            (
                "Digest realm=\"testrealm@host.com\", qop=\"auth\", \
                 algorithm=SHA-512-256-sess, \
                 nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"",
                "GET",
                "/dir/index.html",
                "",
                "0d21f0db3ec5cda5b850c0afa3bc29b4a3c5a6191959ff1baf511d4b38eb6b1e",
            ),
            (
                "Digest realm=\"testrealm@host.com\", \
                 algorithm=SHA-512-256, \
                 nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\"",
                "GET",
                "/dir/index.html",
                "",
                "3deae27bad9c39b6ec8a1bc6667c6f4a1901537183578d85aee41cd72543011d",
            ),
            (
                "Digest realm=\"testrealm@host.com\", qop=\"auth-int\", \
                 algorithm=SHA-512-256, nonce=\"abc123nonce\"",
                "PUT",
                "/dav/card.vcf",
                "hello carddav",
                "84ac3ca6a4f991219d1cce46ea7d5dd1c2f8cf785309632e2e913b51238b9b61",
            ),
        ];
        for (header, method, uri, body, expected) in cases {
            let ch = challenge(header);
            let mut r =
                DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
                    .unwrap();
            let auth = r.authorization(method, uri, body).unwrap();
            assert!(
                auth.contains(&format!("response=\"{expected}\"")),
                "{header}: {auth}"
            );
        }
        // -sess spelling round-trips into the header.
        let ch = challenge(
            "Digest realm=\"dav\", qop=\"auth\", nonce=\"n\", \
             algorithm=sha-512-256-sess",
        );
        assert_eq!(ch.algorithm, DigestAlgorithm::Sha512256Sess);
        let mut r = DigestResponder::with_cnonce(ch, "u", "p", "c".into()).unwrap();
        let auth = r.authorization("GET", "/dav/", "").unwrap();
        assert!(auth.contains("algorithm=SHA-512-256-sess"), "{auth}");

        // userhash under SHA-512-256: H("Mufasa:testrealm@host.com").
        let ch = challenge(
            "Digest realm=\"testrealm@host.com\", qop=\"auth\", nonce=\"n1\", \
             algorithm=SHA-512-256, userhash=true, charset=UTF-8",
        );
        let mut r = DigestResponder::with_cnonce(ch, "Mufasa", "Circle Of Life", "0a4f113b".into())
            .unwrap();
        let auth = r.authorization("GET", "/dav/", "").unwrap();
        assert!(
            auth.contains(
                "username=\"d0395562f4d77db730fe78ef53ad2b2a30504aba1ea48cb0f2139200243b20bf\", \
                 userhash=true"
            ),
            "{auth}"
        );
        assert!(!auth.contains("Mufasa"), "clear username leaked: {auth}");
    }

    #[test]
    fn sha512_256_wins_selection_regardless_of_order() {
        // Strongest algorithm wins in either offer order; a
        // later weaker offer never downgrades, and -sess
        // ties with its base (first offer kept).
        for headers in [
            vec![
                "Digest realm=\"dav\", nonce=\"md5n\", algorithm=MD5",
                "Digest realm=\"dav\", nonce=\"sha256n\", algorithm=SHA-256",
                "Digest realm=\"dav\", nonce=\"sha512n\", algorithm=SHA-512-256",
            ],
            vec![
                "Digest realm=\"dav\", nonce=\"sha512n\", algorithm=SHA-512-256-sess",
                "Digest realm=\"dav\", nonce=\"sha256n\", algorithm=SHA-256",
                "Digest realm=\"dav\", nonce=\"md5n\", algorithm=MD5",
            ],
        ] {
            let challenges = parse_www_authenticate(&headers);
            let best = best_digest_challenge(&challenges).unwrap().unwrap();
            assert_eq!(best.nonce, "sha512n");
            assert_eq!(best.algorithm.strength(), 2);
        }
        // An unusable SHA-512-256 offer (duplicate nonce)
        // does not block a usable SHA-256 offer.
        let challenges = parse_www_authenticate(&[
            "Digest realm=\"dav\", nonce=\"a\", nonce=\"b\", algorithm=SHA-512-256",
            "Digest realm=\"dav\", nonce=\"sha256n\", algorithm=SHA-256",
        ]);
        let best = best_digest_challenge(&challenges).unwrap().unwrap();
        assert_eq!(best.algorithm, DigestAlgorithm::Sha256);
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
            assert_eq!(
                DigestAlgorithm::parse(&alg.as_str().to_ascii_lowercase()),
                Some(alg)
            );
        }
        assert_eq!(
            DigestAlgorithm::parse(" SHA-512-256 "),
            Some(DigestAlgorithm::Sha512256)
        );
    }

    #[test]
    fn responder_refuses_smuggled_shapes_and_redacts_debug() {
        let ch = challenge("Digest realm=\"dav\", nonce=\"n\", qop=\"auth\"");
        assert!(DigestResponder::with_cnonce(ch.clone(), "a:b", "p", "c".into()).is_err());
        assert!(
            DigestResponder::with_cnonce(ch.clone(), "a\r\nInjected: 1", "p", "c".into()).is_err()
        );
        assert!(DigestResponder::with_cnonce(ch.clone(), "", "p", "c".into()).is_err());
        let mut r =
            DigestResponder::with_cnonce(ch, "user", "s3cret-pw", "cnonce1".into()).unwrap();
        assert!(r.authorization("GET\r\nInjected: 1", "/dav/", "").is_err());
        assert!(r
            .authorization("GET", "/dav/ HTTP/1.1\r\nInjected: 1", "")
            .is_err());
        let debug = format!("{r:?}");
        assert!(!debug.contains("s3cret-pw"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        // Echoed values are quoted-string escaped.
        let ch = challenge("Digest realm=\"a\\\"b\", nonce=\"n\", qop=\"auth\"");
        let mut r = DigestResponder::with_cnonce(ch, "user", "pw", "c".into()).unwrap();
        let auth = r.authorization("GET", "/dav/", "").unwrap();
        assert!(auth.contains("realm=\"a\\\"b\""), "{auth}");
    }
}
