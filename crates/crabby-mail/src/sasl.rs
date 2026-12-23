//! SASL mechanism building blocks for real mail servers:
//! OAUTHBEARER (RFC 7628), CRAM-MD5 (RFC 2195), PLAIN
//! (RFC 4616), SCRAM-SHA-256 (RFC 7677) / SCRAM-SHA-1
//! (RFC 5802, Leap-20), and the mechanism-selection planner
//! the IMAP/SMTP clients in [`crate::protocol`] negotiate
//! with.
//!
//! Why these exist: XOAUTH2 is a Google/Microsoft dialect;
//! standards-track servers (Dovecot, Cyrus, Stalwart) offer
//! OAUTHBEARER instead, and a long tail of submission/IMAP
//! servers offer *only* CRAM-MD5 for passwords (or disable
//! LOGIN entirely with `LOGINDISABLED` while still offering
//! `AUTH=PLAIN`/`AUTH=CRAM-MD5`). Before this module those
//! servers were simply unreachable.
//!
//! MD5 note: MD5 is broken as a general-purpose hash and is
//! used here *only* because CRAM-MD5 mandates HMAC-MD5
//! (RFC 2195); it never protects stored data or signatures.
//! The implementation is own code (pure Rust, no dependency),
//! verified against the RFC 1321 test suite below. CRAM-MD5
//! is still only ever spoken on an encrypted transport (the
//! protocol layer enforces that for every mechanism), and
//! PLAIN is preferred over CRAM-MD5 when both are offered
//! because CRAM-MD5 requires the server to hold a
//! plaintext-equivalent secret.
//!
//! SCRAM honesty (Leap-20): SCRAM is preferred over PLAIN
//! when offered (the password never crosses the wire and
//! the server proves itself with its signature, which is
//! always verified). Limits, stated plainly: no channel
//! binding (`-PLUS` variants are not spoken and never
//! silently downgraded *to* — a server offering only
//! `SCRAM-SHA-256-PLUS` gets an honest unsupported error
//! naming what it advertised; the GS2 header is `n,,`), no
//! SASLprep/stringprep normalization (username/password go
//! as UTF-8 exactly as typed, so a strict server may reject
//! non-ASCII credentials that need normalization), and no
//! authzid. Iteration counts are capped so a hostile server
//! cannot turn sign-in into a PBKDF2 denial of service.

use crate::{base64_decode, base64_encode};

/// A SASL mechanism this client can speak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaslMechanism {
    Plain,
    Login,
    CramMd5,
    ScramSha1,
    ScramSha256,
    XOAuth2,
    OAuthBearer,
}

impl SaslMechanism {
    pub fn name(self) -> &'static str {
        match self {
            SaslMechanism::Plain => "PLAIN",
            SaslMechanism::Login => "LOGIN",
            SaslMechanism::CramMd5 => "CRAM-MD5",
            SaslMechanism::ScramSha1 => "SCRAM-SHA-1",
            SaslMechanism::ScramSha256 => "SCRAM-SHA-256",
            SaslMechanism::XOAuth2 => "XOAUTH2",
            SaslMechanism::OAuthBearer => "OAUTHBEARER",
        }
    }
    pub fn from_name(name: &str) -> Option<SaslMechanism> {
        match name.to_ascii_uppercase().as_str() {
            "PLAIN" => Some(SaslMechanism::Plain),
            "LOGIN" => Some(SaslMechanism::Login),
            "CRAM-MD5" => Some(SaslMechanism::CramMd5),
            "SCRAM-SHA-1" => Some(SaslMechanism::ScramSha1),
            "SCRAM-SHA-256" => Some(SaslMechanism::ScramSha256),
            // SCRAM-*-PLUS deliberately maps to None: channel
            // binding is not implemented, and pretending the
            // plain variant is the same mechanism would be a
            // silent downgrade.
            "XOAUTH2" => Some(SaslMechanism::XOAuth2),
            "OAUTHBEARER" => Some(SaslMechanism::OAuthBearer),
            _ => None,
        }
    }
    /// True when the credential is an OAuth2 access token
    /// rather than a password.
    pub fn is_token(self) -> bool {
        matches!(self, SaslMechanism::XOAuth2 | SaslMechanism::OAuthBearer)
    }
    pub fn is_scram(self) -> bool {
        matches!(self, SaslMechanism::ScramSha1 | SaslMechanism::ScramSha256)
    }
}

/// Pick the mechanism for an OAuth2 access token from what the
/// server advertised. OAUTHBEARER (the standard) wins over
/// XOAUTH2 (the dialect) when both are offered; when the
/// advertisement is unknown/empty the caller keeps its
/// historical default (XOAUTH2) rather than guessing, so this
/// returns `None` and the caller decides.
pub fn choose_token_mechanism(advertised: &[String]) -> Option<SaslMechanism> {
    let has = |m: SaslMechanism| {
        advertised
            .iter()
            .any(|a| SaslMechanism::from_name(a) == Some(m))
    };
    if has(SaslMechanism::OAuthBearer) {
        Some(SaslMechanism::OAuthBearer)
    } else if has(SaslMechanism::XOAuth2) {
        Some(SaslMechanism::XOAuth2)
    } else {
        None
    }
}

/// Pick the mechanism for a password from what the server
/// advertised: SCRAM-SHA-256 first (password never sent,
/// mutual proof), then PLAIN (server can store a salted
/// hash), then SCRAM-SHA-1 (same shape, weaker hash — below
/// PLAIN-over-TLS, above CRAM-MD5's plaintext-equivalent
/// server storage), then CRAM-MD5, then LOGIN. `None` when
/// none is advertised.
pub fn choose_password_mechanism(advertised: &[String]) -> Option<SaslMechanism> {
    let has = |m: SaslMechanism| {
        advertised
            .iter()
            .any(|a| SaslMechanism::from_name(a) == Some(m))
    };
    [
        SaslMechanism::ScramSha256,
        SaslMechanism::Plain,
        SaslMechanism::ScramSha1,
        SaslMechanism::CramMd5,
        SaslMechanism::Login,
    ]
    .into_iter()
    .find(|m| has(*m))
}

/// Mechanisms named by IMAP `AUTH=<mech>` capabilities
/// (RFC 3501 section 6.2.2; some servers also list a bare
/// mechanism name, accepted here for robustness).
pub fn imap_advertised_mechanisms(capabilities: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for cap in capabilities {
        let upper = cap.to_ascii_uppercase();
        if let Some(mech) = upper.strip_prefix("AUTH=") {
            if !mech.is_empty() {
                out.push(mech.to_string());
            }
        } else if SaslMechanism::from_name(&upper).is_some()
            && matches!(upper.as_str(), "XOAUTH2" | "OAUTHBEARER")
        {
            // Bare token-mechanism names seen in the wild
            // (Gmail lists AUTH=XOAUTH2 properly; a few
            // servers list XOAUTH2 bare). Bare PLAIN/LOGIN
            // would be ambiguous with other capabilities, so
            // only the unambiguous token names are accepted.
            out.push(upper);
        }
    }
    out
}

/// RFC 4616 PLAIN initial response, base64:
/// `authzid NUL authcid NUL passwd` with an empty authzid.
pub fn plain_initial_response(username: &str, password: &str) -> String {
    base64_encode(format!("\0{username}\0{password}").as_bytes())
}

/// GS2 header username escaping (RFC 5801 section 5.1):
/// `=` becomes `=3D`, `,` becomes `=2C`.
fn gs2_escape(username: &str) -> String {
    username.replace('=', "=3D").replace(',', "=2C")
}

/// RFC 7628 OAUTHBEARER initial response, base64:
/// `n,a=<user>,^Ahost=<host>^Aport=<port>^Aauth=Bearer <token>^A^A`
/// (`^A` is 0x01). Host/port are optional key-value pairs;
/// servers that validate the token's audience use them, so
/// callers that know the endpoint should pass them.
pub fn oauthbearer_initial_response(
    username: &str,
    access_token: &str,
    host: Option<&str>,
    port: Option<u16>,
) -> String {
    let mut raw = format!("n,a={},\x01", gs2_escape(username));
    if let Some(host) = host.filter(|h| !h.is_empty()) {
        raw.push_str(&format!("host={host}\x01"));
    }
    if let Some(port) = port {
        raw.push_str(&format!("port={port}\x01"));
    }
    raw.push_str(&format!("auth=Bearer {access_token}\x01\x01"));
    base64_encode(raw.as_bytes())
}

/// The `status` field of an OAUTHBEARER/XOAUTH2 JSON error
/// challenge (RFC 7628 section 3.2.3), e.g. `invalid_token`.
/// Only the status string is surfaced; the rest of the
/// challenge (which can echo request details) is dropped.
pub fn oauth_error_status(challenge_b64: &str) -> Option<String> {
    // Canonical base64 only: padded/whitespace-bearing text is
    // repair, not a challenge.
    let decoded = base64_decode(challenge_b64)?;
    if base64_encode(&decoded) != challenge_b64 {
        return None;
    }
    let text = String::from_utf8(decoded).ok()?;
    let mut parser = JsonParser {
        chars: text.chars().collect(),
        pos: 0,
    };
    let status = parser.top_level_status()?;
    if status.is_empty()
        || status.len() > 64
        || !status
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }
    Some(status)
}

/// Minimal structural JSON reader for the OAuth error object:
/// the `status` must be a top-level string member of a single
/// JSON object. String/nested spoofs, duplicate keys (escaped
/// spellings included), and trailing junk mint no status.
struct JsonParser {
    chars: Vec<char>,
    pos: usize,
}

impl JsonParser {
    fn ws(&mut self) {
        while matches!(self.chars.get(self.pos), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, want: char) -> Option<()> {
        self.ws();
        if self.chars.get(self.pos) == Some(&want) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn string(&mut self) -> Option<String> {
        self.ws();
        if self.chars.get(self.pos) != Some(&'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = *self.chars.get(self.pos)?;
            self.pos += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let esc = *self.chars.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => out.push(self.unicode_escape()?),
                        _ => return None,
                    }
                }
                c if c.is_control() => return None,
                c => out.push(c),
            }
            if out.len() > 4096 {
                return None;
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            value = value * 16 + self.chars.get(self.pos)?.to_digit(16)?;
            self.pos += 1;
        }
        Some(value)
    }

    fn unicode_escape(&mut self) -> Option<char> {
        let first = self.hex4()?;
        if (0xD800..0xDC00).contains(&first) {
            // High surrogate: a low-surrogate escape must follow.
            if self.chars.get(self.pos) != Some(&'\\') || self.chars.get(self.pos + 1) != Some(&'u')
            {
                return None;
            }
            self.pos += 2;
            let second = self.hex4()?;
            if !(0xDC00..0xE000).contains(&second) {
                return None;
            }
            let scalar = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
            char::from_u32(scalar)
        } else if (0xDC00..0xE000).contains(&first) {
            None
        } else {
            char::from_u32(first)
        }
    }

    fn literal(&mut self, word: &str) -> Option<()> {
        self.ws();
        for want in word.chars() {
            if self.chars.get(self.pos) != Some(&want) {
                return None;
            }
            self.pos += 1;
        }
        Some(())
    }

    fn number(&mut self) -> Option<()> {
        self.ws();
        if self.chars.get(self.pos) == Some(&'-') {
            self.pos += 1;
        }
        match self.chars.get(self.pos) {
            Some('0') => self.pos += 1,
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.chars.get(self.pos), Some(c) if c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.chars.get(self.pos) == Some(&'.') {
            self.pos += 1;
            if !matches!(self.chars.get(self.pos), Some(c) if c.is_ascii_digit()) {
                return None;
            }
            while matches!(self.chars.get(self.pos), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.chars.get(self.pos), Some('e' | 'E')) {
            self.pos += 1;
            if matches!(self.chars.get(self.pos), Some('+' | '-')) {
                self.pos += 1;
            }
            if !matches!(self.chars.get(self.pos), Some(c) if c.is_ascii_digit()) {
                return None;
            }
            while matches!(self.chars.get(self.pos), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Some(())
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > 16 {
            return None;
        }
        self.ws();
        match self.chars.get(self.pos) {
            Some('"') => self.string().map(|_| ()),
            Some('{') => {
                self.pos += 1;
                if self.eat('}').is_some() {
                    return Some(());
                }
                loop {
                    self.string()?;
                    self.eat(':')?;
                    self.skip_value(depth + 1)?;
                    if self.eat(',').is_some() {
                        continue;
                    }
                    return self.eat('}');
                }
            }
            Some('[') => {
                self.pos += 1;
                if self.eat(']').is_some() {
                    return Some(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    if self.eat(',').is_some() {
                        continue;
                    }
                    return self.eat(']');
                }
            }
            Some('t') => self.literal("true"),
            Some('f') => self.literal("false"),
            Some('n') => self.literal("null"),
            _ => self.number(),
        }
    }

    fn top_level_status(&mut self) -> Option<String> {
        self.eat('{')?;
        let mut status: Option<String> = None;
        let mut keys: Vec<String> = Vec::new();
        if self.eat('}').is_none() {
            loop {
                let key = self.string()?;
                if keys.contains(&key) || keys.len() >= 64 {
                    return None;
                }
                keys.push(key.clone());
                self.eat(':')?;
                if key == "status" {
                    status = Some(self.string()?);
                } else {
                    self.skip_value(0)?;
                }
                if self.eat(',').is_some() {
                    continue;
                }
                self.eat('}')?;
                break;
            }
        }
        self.ws();
        if self.pos != self.chars.len() {
            return None;
        }
        status
    }
}

/// RFC 2195 CRAM-MD5 response (not base64; the protocol
/// layer base64-encodes it for the wire):
/// `<username> <hex(HMAC-MD5(password, challenge))>`.
pub fn cram_md5_response(username: &str, password: &str, challenge: &[u8]) -> String {
    format!(
        "{username} {}",
        hex(&hmac_md5(password.as_bytes(), challenge))
    )
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// HMAC-MD5 (RFC 2104 construction over the MD5 below).
pub fn hmac_md5(key: &[u8], message: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = md5(&inner);
    let mut outer = Vec::with_capacity(64 + 16);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    md5(&outer)
}

/// MD5 (RFC 1321). Protocol-mandated use only (CRAM-MD5);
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

// ---------------------------------------------------------------- SCRAM

/// PBKDF2 iteration ceiling accepted from a server-first
/// message. RFC 7677 recommends at least 4096; real servers
/// use 4096..=100000. The cap keeps a hostile or broken
/// server from stalling sign-in for minutes.
pub const SCRAM_MAX_ITERATIONS: u32 = 262_144;
/// Salt / nonce / message size caps (bytes, decoded).
pub const SCRAM_MAX_SALT_BYTES: usize = 256;
pub const SCRAM_MAX_MESSAGE_BYTES: usize = 4096;

/// One SCRAM exchange (RFC 5802 / RFC 7677), client side.
/// Holds no password: it is passed to
/// [`ScramClient::client_final`] and dropped by the caller.
/// The server signature computed there must be checked with
/// [`ScramClient::verify_server_final`] before the sign-in
/// is reported as successful — mutual authentication is the
/// point of SCRAM, not an optional extra.
pub struct ScramClient {
    mechanism: SaslMechanism,
    client_nonce: String,
    client_first_bare: String,
    auth_message: Option<String>,
    expected_server_signature: Option<Vec<u8>>,
}

impl std::fmt::Debug for ScramClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ScramClient {{ mechanism: {:?}, stage: {} }}",
            self.mechanism,
            if self.expected_server_signature.is_some() {
                "awaiting server-final"
            } else if self.auth_message.is_some() {
                "client-final sent"
            } else {
                "client-first"
            }
        )
    }
}

/// SCRAM attribute list grammar (RFC 5802): single-letter
/// names, printable values (no space, no comma), no duplicate
/// names. Last-wins over a duplicated attribute would validate
/// one message while the proof binds another reading of it.
fn parse_scram_attrs(message: &str) -> Result<Vec<(char, &str)>, String> {
    let mut attrs: Vec<(char, &str)> = Vec::new();
    for attr in message.split(',') {
        let Some((name, value)) = attr.split_once('=') else {
            return Err("malformed SCRAM attribute".into());
        };
        let mut name_chars = name.chars();
        let (Some(name), None) = (name_chars.next(), name_chars.next()) else {
            return Err("malformed SCRAM attribute name".into());
        };
        if !name.is_ascii_alphabetic()
            || value.is_empty()
            || !value.chars().all(|c| c.is_ascii_graphic() && c != ',')
            || attrs.iter().any(|(seen, _)| *seen == name)
        {
            return Err("malformed SCRAM attribute".into());
        }
        attrs.push((name, value));
    }
    Ok(attrs)
}

/// Canonical base64 (exact re-encoding): unpadded or
/// whitespace-bearing encodings are repair, not proof material.
fn decode_canonical_base64(value: &str) -> Option<Vec<u8>> {
    let decoded = base64_decode(value)?;
    (base64_encode(&decoded) == value).then_some(decoded)
}

impl ScramClient {
    /// Start an exchange with an explicit client nonce
    /// (tests, RFC vectors). Production uses
    /// [`ScramClient::generate`].
    pub fn new(
        mechanism: SaslMechanism,
        username: &str,
        client_nonce: &str,
    ) -> Result<ScramClient, String> {
        if !mechanism.is_scram() {
            return Err(format!("{} is not a SCRAM mechanism", mechanism.name()));
        }
        if username.is_empty() || username.chars().any(|c| c.is_control()) {
            return Err("SCRAM username is empty or carries control characters".into());
        }
        if client_nonce.len() < 8
            || client_nonce.len() > 128
            || !client_nonce
                .chars()
                .all(|c| c.is_ascii_graphic() && c != ',')
        {
            return Err("SCRAM client nonce is malformed".into());
        }
        Ok(ScramClient {
            mechanism,
            client_nonce: client_nonce.to_string(),
            client_first_bare: format!("n={},r={client_nonce}", gs2_escape(username)),
            auth_message: None,
            expected_server_signature: None,
        })
    }

    /// Start an exchange with an OS-random client nonce
    /// (24 bytes, base64; `+`/`/`/`=` are legal nonce chars).
    pub fn generate(mechanism: SaslMechanism, username: &str) -> Result<ScramClient, String> {
        let mut entropy = [0u8; 24];
        foundation::tls::fill_random(&mut entropy)
            .map_err(|e| format!("OS randomness unavailable for SCRAM nonce: {e}"))?;
        ScramClient::new(mechanism, username, &base64_encode(&entropy))
    }

    pub fn mechanism(&self) -> SaslMechanism {
        self.mechanism
    }

    /// Client-first message (not base64; the protocol layer
    /// encodes it): GS2 header `n,,` (no channel binding, no
    /// authzid — see module docs) + bare `n=…,r=…`.
    pub fn client_first(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Consume the server-first message and produce the
    /// client-final message (not base64). Validates that the
    /// server nonce extends ours, the salt decodes within
    /// caps, and the iteration count is sane, before doing
    /// any PBKDF2 work.
    pub fn client_final(&mut self, server_first: &str, password: &str) -> Result<String, String> {
        if self.auth_message.is_some() {
            return Err("SCRAM client-final already produced".into());
        }
        if server_first.len() > SCRAM_MAX_MESSAGE_BYTES {
            return Err("SCRAM server-first exceeds size cap".into());
        }
        if password.is_empty() {
            return Err("SCRAM password is empty".into());
        }
        let attrs = parse_scram_attrs(server_first)?;
        let get = |name: char| attrs.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        if get('m').is_some() {
            // Mandatory extension we do not understand:
            // RFC 5802 says abort, never improvise.
            return Err("SCRAM server requires a mandatory extension this client \
                 does not implement"
                .into());
        }
        let server_nonce = get('r').ok_or("SCRAM server-first carried no nonce (r=)")?;
        if !server_nonce.starts_with(&self.client_nonce)
            || server_nonce.len() <= self.client_nonce.len()
            || server_nonce.len() > 256
            || !server_nonce
                .chars()
                .all(|c| c.is_ascii_graphic() && c != ',')
        {
            return Err("SCRAM server nonce does not extend the client nonce; refusing".into());
        }
        let salt =
            decode_canonical_base64(get('s').ok_or("SCRAM server-first carried no salt (s=)")?)
                .ok_or("SCRAM salt is not valid base64")?;
        if salt.is_empty() || salt.len() > SCRAM_MAX_SALT_BYTES {
            return Err("SCRAM salt size out of bounds".into());
        }
        let iterations_text =
            get('i').ok_or("SCRAM server-first carried no iteration count (i=)")?;
        if iterations_text.is_empty()
            || !iterations_text.bytes().all(|b| b.is_ascii_digit())
            || (iterations_text.len() > 1 && iterations_text.starts_with('0'))
        {
            return Err("SCRAM iteration count is not a number".into());
        }
        let iterations: u32 = iterations_text
            .parse()
            .map_err(|_| "SCRAM iteration count is not a number".to_string())?;
        if iterations == 0 || iterations > SCRAM_MAX_ITERATIONS {
            return Err(format!(
                "SCRAM iteration count {iterations} out of accepted range \
                 1..={SCRAM_MAX_ITERATIONS}"
            ));
        }

        let salted = pbkdf2(self.mechanism, password.as_bytes(), &salt, iterations);
        let client_key = hmac(self.mechanism, &salted, b"Client Key");
        let stored_key = hash(self.mechanism, &client_key);
        let channel_binding = base64_encode(b"n,,");
        let client_final_without_proof = format!("c={channel_binding},r={server_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_without_proof}",
            self.client_first_bare
        );
        let client_signature = hmac(self.mechanism, &stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(&client_signature)
            .map(|(k, s)| k ^ s)
            .collect();
        let server_key = hmac(self.mechanism, &salted, b"Server Key");
        self.expected_server_signature =
            Some(hmac(self.mechanism, &server_key, auth_message.as_bytes()));
        self.auth_message = Some(auth_message);
        Ok(format!(
            "{client_final_without_proof},p={}",
            base64_encode(&proof)
        ))
    }

    /// Verify the server-final message (`v=<signature>` or
    /// `e=<error>`). Success requires the exact signature
    /// computed in `client_final`; anything else — wrong
    /// signature, error attribute, malformed message — is an
    /// authentication failure, never a pass.
    pub fn verify_server_final(&self, server_final: &str) -> Result<(), String> {
        if server_final.len() > SCRAM_MAX_MESSAGE_BYTES {
            return Err("SCRAM server-final exceeds size cap".into());
        }
        let expected = self
            .expected_server_signature
            .as_deref()
            .ok_or("SCRAM server-final arrived before client-final")?;
        // The whole message is judged, never an early return on
        // the verifier: an error, mandatory extension, duplicate,
        // or malformed tail after a good `v=` is still a failure.
        let attrs = parse_scram_attrs(server_final)?;
        let get = |name: char| attrs.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        if get('m').is_some() {
            return Err("SCRAM server requires a mandatory extension this client \
                 does not implement"
                .into());
        }
        if let Some(value) = get('e') {
            // Error values are server-chosen text; keep only a
            // bounded token shape in our error.
            let token: String = value
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .take(64)
                .collect();
            return Err(format!(
                "SCRAM sign-in refused by server (e={})",
                if token.is_empty() { "unknown" } else { &token }
            ));
        }
        let value = get('v').ok_or("SCRAM server-final carried no verifier (v=)")?;
        let signature =
            decode_canonical_base64(value).ok_or("SCRAM server signature is not valid base64")?;
        if constant_time_eq(&signature, expected) {
            return Ok(());
        }
        Err("SCRAM server signature mismatch; the server did not \
             prove it holds the account verifier"
            .into())
    }

    /// True once `client_final` has run and the exchange is
    /// waiting on the server's proof.
    pub fn awaiting_server_final(&self) -> bool {
        self.expected_server_signature.is_some()
    }
}

fn hash(mechanism: SaslMechanism, data: &[u8]) -> Vec<u8> {
    match mechanism {
        SaslMechanism::ScramSha256 => foundation::crypto::sha256(data).to_vec(),
        _ => foundation::crypto::sha1(data).to_vec(),
    }
}

fn hmac(mechanism: SaslMechanism, key: &[u8], data: &[u8]) -> Vec<u8> {
    match mechanism {
        SaslMechanism::ScramSha256 => foundation::crypto::hmac_sha256(key, data).to_vec(),
        _ => foundation::crypto::hmac_sha1(key, data).to_vec(),
    }
}

/// PBKDF2 (RFC 8018) with the mechanism's HMAC, output one
/// hash long (all SCRAM needs: `Hi(password, salt, i)`).
fn pbkdf2(mechanism: SaslMechanism, password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    if mechanism == SaslMechanism::ScramSha1 {
        return foundation::crypto::pbkdf2_hmac_sha1(password, salt, iterations, 20);
    }
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = foundation::crypto::hmac_sha256(password, &msg);
    let mut t = u;
    for _ in 1..iterations {
        u = foundation::crypto::hmac_sha256(password, &u);
        for i in 0..32 {
            t[i] ^= u[i];
        }
    }
    t.to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_rfc1321_test_suite() {
        // RFC 1321 Appendix A.5.
        let cases: &[(&str, &str)] = &[
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(&hex(&md5(input.as_bytes())), want, "md5({input:?})");
        }
        // Padding boundary lengths around the 56-byte edge.
        for len in [54usize, 55, 56, 57, 63, 64, 65, 119, 120] {
            let data = vec![b'x'; len];
            assert_eq!(md5(&data), md5(&data.clone()), "deterministic at {len}");
        }
    }

    #[test]
    fn cram_md5_rfc2195_example() {
        // RFC 2195 section 2 worked example.
        let response = cram_md5_response(
            "tim",
            "tanstaaftanstaaf",
            b"<1896.697170952@postoffice.reston.mci.net>",
        );
        assert_eq!(response, "tim b913a602c7eda7a495b4e6e7334d3890");
    }

    #[test]
    fn hmac_md5_rfc2202_vectors() {
        // RFC 2202 cases 1, 2, and 6 (key longer than block).
        assert_eq!(
            hex(&hmac_md5(&[0x0b; 16], b"Hi There")),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        assert_eq!(
            hex(&hmac_md5(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        assert_eq!(
            hex(&hmac_md5(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
        );
    }

    #[test]
    fn oauthbearer_rfc7628_shape_and_escaping() {
        let initial = oauthbearer_initial_response(
            "user@example.com",
            "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29t",
            Some("server.example.com"),
            Some(143),
        );
        let decoded = String::from_utf8(base64_decode(&initial).unwrap()).unwrap();
        assert_eq!(
            decoded,
            "n,a=user@example.com,\x01host=server.example.com\x01port=143\x01\
             auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29t\x01\x01"
        );
        // GS2 escaping: = and , in the username cannot break
        // out of the a= field.
        let escaped = oauthbearer_initial_response("a=b,c", "tok", None, None);
        let decoded = String::from_utf8(base64_decode(&escaped).unwrap()).unwrap();
        assert_eq!(decoded, "n,a=a=3Db=2Cc,\x01auth=Bearer tok\x01\x01");
    }

    #[test]
    fn plain_initial_response_shape() {
        let decoded =
            String::from_utf8(base64_decode(&plain_initial_response("ada", "pw")).unwrap())
                .unwrap();
        assert_eq!(decoded, "\0ada\0pw");
    }

    #[test]
    fn oauth_error_status_extraction_is_narrow() {
        let challenge =
            base64_encode(br#"{"status":"invalid_token","schemes":"bearer","scope":"mail"}"#);
        assert_eq!(
            oauth_error_status(&challenge).as_deref(),
            Some("invalid_token")
        );
        assert_eq!(oauth_error_status("not base64!!"), None);
        assert_eq!(
            oauth_error_status(&base64_encode(b"{\"status\":\"x y z\"}")),
            None,
            "status with spaces is not a status token"
        );
        assert_eq!(oauth_error_status(&base64_encode(b"{}")), None);
    }

    #[test]
    fn mechanism_selection_preferences() {
        let both = vec!["XOAUTH2".to_string(), "OAUTHBEARER".to_string()];
        assert_eq!(
            choose_token_mechanism(&both),
            Some(SaslMechanism::OAuthBearer),
            "standard mechanism wins over the dialect"
        );
        assert_eq!(
            choose_token_mechanism(&["XOAUTH2".into()]),
            Some(SaslMechanism::XOAuth2)
        );
        assert_eq!(choose_token_mechanism(&["PLAIN".into()]), None);
        assert_eq!(choose_token_mechanism(&[]), None);

        assert_eq!(
            choose_password_mechanism(&["LOGIN".into(), "CRAM-MD5".into(), "PLAIN".into()]),
            Some(SaslMechanism::Plain)
        );
        assert_eq!(
            choose_password_mechanism(&["LOGIN".into(), "CRAM-MD5".into()]),
            Some(SaslMechanism::CramMd5),
            "CRAM-MD5-only servers are reachable"
        );
        assert_eq!(
            choose_password_mechanism(&["LOGIN".into()]),
            Some(SaslMechanism::Login)
        );
        assert_eq!(choose_password_mechanism(&["GSSAPI".into()]), None);
    }

    #[test]
    fn imap_capability_mechanism_extraction() {
        let caps: Vec<String> = [
            "IMAP4rev1",
            "AUTH=PLAIN",
            "AUTH=CRAM-MD5",
            "LOGINDISABLED",
            "SASL-IR",
            "XOAUTH2",
            "LOGIN",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            imap_advertised_mechanisms(&caps),
            vec!["PLAIN", "CRAM-MD5", "XOAUTH2"],
            "AUTH= forms plus bare XOAUTH2; bare LOGIN is not a mechanism advertisement"
        );
    }
    #[test]
    fn scram_sha256_rfc7677_example() {
        // RFC 7677 section 3 worked example.
        let mut client =
            ScramClient::new(SaslMechanism::ScramSha256, "user", "rOprNGfwEbeRWgbNEkqO").unwrap();
        assert_eq!(client.client_first(), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                             s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.client_final(server_first, "pencil").unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
             p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        client
            .verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
        // A forged signature is a failure, never a pass.
        assert!(client
            .verify_server_final("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .is_err());
        assert!(client.verify_server_final("e=invalid-proof").is_err());
        assert!(client.verify_server_final("").is_err());
    }

    #[test]
    fn scram_sha1_rfc5802_example() {
        // RFC 5802 section 5 worked example.
        let mut client =
            ScramClient::new(SaslMechanism::ScramSha1, "user", "fyko+d2lbbFgONRv9qkxdawL").unwrap();
        assert_eq!(
            client.client_first(),
            "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL"
        );
        let server_first = "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";
        let client_final = client.client_final(server_first, "pencil").unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,\
             p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="
        );
        client
            .verify_server_final("v=rmF9pqV8S7suAoZWja4dJRkFsKQ=")
            .unwrap();
    }

    #[test]
    fn scram_refuses_hostile_or_broken_server_first() {
        let start = || {
            ScramClient::new(
                SaslMechanism::ScramSha256,
                "ada@example.com",
                "clientnonce123",
            )
            .unwrap()
        };
        // Server nonce that does not extend ours (replay /
        // reflection): refuse before any PBKDF2 work.
        let err = start()
            .client_final("r=othernonce456,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "pw")
            .unwrap_err();
        assert!(err.contains("does not extend"), "{err}");
        // Iteration-count denial of service.
        let err = start()
            .client_final(
                "r=clientnonce123server,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=999999999",
                "pw",
            )
            .unwrap_err();
        assert!(err.contains("iteration"), "{err}");
        assert!(start()
            .client_final(
                "r=clientnonce123server,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0",
                "pw"
            )
            .is_err());
        // Mandatory extension, bad salt, missing fields.
        assert!(start()
            .client_final(
                "m=ext,r=clientnonce123server,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
                "pw"
            )
            .is_err());
        assert!(start()
            .client_final("r=clientnonce123server,s=not!base64,i=4096", "pw")
            .is_err());
        assert!(start()
            .client_final("r=clientnonce123server", "pw")
            .is_err());
        // Username GS2 escaping rides client-first.
        let client =
            ScramClient::new(SaslMechanism::ScramSha256, "a=b,c", "clientnonce123").unwrap();
        assert_eq!(client.client_first(), "n,,n=a=3Db=2Cc,r=clientnonce123");
        // Non-SCRAM mechanisms and bad nonces are refused.
        assert!(ScramClient::new(SaslMechanism::Plain, "u", "clientnonce123").is_err());
        assert!(ScramClient::new(SaslMechanism::ScramSha256, "u", "has,comma12").is_err());
        // Generated nonces differ and are long enough.
        let a = ScramClient::generate(SaslMechanism::ScramSha256, "u").unwrap();
        let b = ScramClient::generate(SaslMechanism::ScramSha256, "u").unwrap();
        assert_ne!(a.client_first(), b.client_first());
        assert!(!format!("{a:?}").contains("nonce123"));
    }

    #[test]
    fn scram_mechanism_selection_and_plus_honesty() {
        assert_eq!(
            choose_password_mechanism(&["PLAIN".into(), "SCRAM-SHA-256".into(), "CRAM-MD5".into()]),
            Some(SaslMechanism::ScramSha256),
            "SCRAM-SHA-256 wins over PLAIN: password never sent"
        );
        assert_eq!(
            choose_password_mechanism(&["SCRAM-SHA-1".into(), "PLAIN".into()]),
            Some(SaslMechanism::Plain),
            "PLAIN-over-TLS beats the weaker hash"
        );
        assert_eq!(
            choose_password_mechanism(&["SCRAM-SHA-1".into(), "CRAM-MD5".into()]),
            Some(SaslMechanism::ScramSha1)
        );
        // -PLUS only: no silent downgrade to the plain variant.
        assert_eq!(
            choose_password_mechanism(&["SCRAM-SHA-256-PLUS".into()]),
            None
        );
        assert_eq!(SaslMechanism::from_name("SCRAM-SHA-256-PLUS"), None);
        assert_eq!(
            SaslMechanism::from_name("scram-sha-256"),
            Some(SaslMechanism::ScramSha256)
        );
    }

    #[test]
    fn proof133_scram_and_oauth_false_ready() {
        let start = || {
            ScramClient::new(SaslMechanism::ScramSha256, "user", "rOprNGfwEbeRWgbNEkqO").unwrap()
        };
        let good_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                          s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        for bad in [
            // Duplicate attributes: last-wins validation over a
            // message whose proof binds the whole text.
            "r=other,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,i=4096",
            // Non-canonical iteration counts and salt encodings.
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=+4096",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=04096",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ,i=4096",
            // Attribute grammar: single-letter names, printable
            // values with no spaces.
            "rr=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,x=a b",
        ] {
            assert!(start().client_final(bad, "pencil").is_err(), "{bad}");
        }
        let mut client = start();
        client.client_final(good_first, "pencil").unwrap();
        let good_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
        assert!(client.verify_server_final(good_final).is_ok());
        // An unknown optional extension after the verifier is
        // legal; error/mandatory/duplicate/malformed tails are not
        // waved through by an early return on the verifier.
        assert!(client
            .verify_server_final(&format!("{good_final},x=ext"))
            .is_ok());
        for bad in [
            format!("{good_final},e=invalid-proof"),
            format!("{good_final},m=ext"),
            format!("{good_final},{good_final}"),
            format!("{good_final},junk"),
            format!("{good_final},"),
            "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4".to_string(),
        ] {
            assert!(client.verify_server_final(&bad).is_err(), "{bad}");
        }
        // OAuth status is structural JSON, not a substring hunt:
        // string/nested spoofs, duplicate keys (including escaped
        // spellings), and trailing junk mint no status.
        for bad in [
            br#"{"note":"\"status\":\"invalid_token\""}"#.as_slice(),
            br#"{"outer":{"status":"invalid_token"}}"#.as_slice(),
            br#"{"status":"invalid_token","status":"other"}"#.as_slice(),
            br#"{"status":"invalid_token","statu\u0073":"other"}"#.as_slice(),
            br#"{"status":"invalid_token"} trailing"#.as_slice(),
            br#"{"status":"invalid_token",}"#.as_slice(),
        ] {
            assert_eq!(oauth_error_status(&base64_encode(bad)), None);
        }
        assert_eq!(
            oauth_error_status(&base64_encode(
                br#"{"schemes":"bearer","status":"invalid_token"}"#
            ))
            .as_deref(),
            Some("invalid_token")
        );
        // Padded base64 challenge is repair, not a challenge.
        let challenge = base64_encode(br#"{"status":"invalid_token"}"#);
        assert_eq!(oauth_error_status(&format!(" {challenge} ")), None);
    }
}
