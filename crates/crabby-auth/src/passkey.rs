//! Passkey / WebAuthn model: ceremony options, authenticator-data
//! and client-data parsing, a credential registry, clone
//! detection via signature counters, and the backend seam.
//!
//! What is real here:
//! - `PublicKeyCredentialCreationOptions` / `...RequestOptions`
//!   builders with WebAuthn validation rules (challenge length,
//!   RP id shape, timeout bounds, algorithm preferences).
//! - A strict parser for authenticator data (WebAuthn §6.1):
//!   rpIdHash, flags (UP/UV/BE/BS/AT/ED), signCount, and the
//!   attested-credential-data prefix (AAGUID + credential id).
//! - A `clientDataJSON` builder/parser with type/challenge/origin
//!   validation (WebAuthn §7.1/§7.2 steps that do not need crypto).
//! - Base64url (RFC 4648 §5, unpadded) encode/decode, the encoding
//!   WebAuthn JSON uses for ids and challenges.
//! - A credential registry (register/list/revoke, last-used,
//!   sign-counter regression = possible cloned authenticator).
//! - A ceremony state machine with challenge expiry.
//!
//! - COSE_Key parsing (strict CBOR subset: EC2/P-256, OKP/
//!   Ed25519, RSA) and assertion signature verification
//!   ([`verify_assertion_signature`]: ES256, EdDSA and RS256
//!   over `authenticatorData || SHA-256(clientDataJSON)`, via
//!   `foundation`'s ECDSA/Ed25519/RSA verifiers). Attested
//!   credential data is split from authenticator extensions by
//!   the CBOR parser, so extension bytes can never be mistaken
//!   for key material.
//!
//! What is deliberately NOT here (honest stubs, fail closed):
//! - No CTAP2 transport, no platform authenticator integration
//!   (Windows Hello / Touch ID / Android), and no attestation
//!   statement verification (fmt/attStmt trust chains).
//!   [`UnavailablePasskeyBackend`] therefore returns
//!   `BackendUnavailable` for every ceremony. Verification of
//!   an assertion presented by a real backend is real; obtaining
//!   one still needs that backend, so nothing here can make a
//!   caller believe a passkey sign-in succeeded on its own.
//! All timestamps are caller-supplied Unix seconds so ceremony
//! expiry is deterministic in tests.

/// Minimum challenge length (WebAuthn recommends at least 16
/// bytes from a CSPRNG; the caller supplies the randomness).
pub const MIN_CHALLENGE_LEN: usize = 16;
pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;
pub const MAX_TIMEOUT_MS: u64 = 600_000;
/// Bounds for every caller/peer-supplied collection and string.
/// WebAuthn objects are small; anything larger is hostile or a bug
/// and must not drive unbounded allocation on a login surface.
pub const MAX_CHALLENGE_LEN: usize = 256;
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;
pub const MAX_CREDENTIALS: usize = 256;
pub const MAX_AUTHENTICATOR_DATA_LEN: usize = 64 * 1024;
pub const MAX_CLIENT_DATA_LEN: usize = 16 * 1024;
pub const MAX_BASE64URL_LEN: usize = 16 * 1024;
pub const MAX_NAME_LEN: usize = 256;

// ------------------------------------------------------------ base64url

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        let chars = chunk.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(B64URL[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
            }
        }
    }
    out
}

pub fn base64url_decode(text: &str) -> Result<Vec<u8>, PasskeyError> {
    if text.len() > MAX_BASE64URL_LEN {
        return Err(PasskeyError::Malformed("base64url input too long".into()));
    }
    // Padding, when present, must be exactly the canonical count:
    // accepting arbitrary trailing '=' lets two different strings
    // decode to the same credential id / challenge.
    let padding = text.len() - text.trim_end_matches('=').len();
    let cleaned = text.trim_end_matches('=');
    let canonical_padding = match cleaned.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return Err(PasskeyError::Malformed("base64url length mod 4 = 1".into())),
    };
    if padding != 0 && padding != canonical_padding {
        return Err(PasskeyError::Malformed(
            "base64url padding is not canonical".into(),
        ));
    }
    if cleaned.contains('=') {
        return Err(PasskeyError::Malformed(
            "base64url padding in middle of input".into(),
        ));
    }
    let mut values = Vec::with_capacity(cleaned.len());
    for c in cleaned.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(PasskeyError::Malformed("character is not base64url".into())),
        };
        values.push(value);
    }
    // Non-canonical trailing bits (e.g. "Zh" for "f") are refused:
    // one byte string must have exactly one accepted encoding.
    if let Some(&last) = values.last() {
        let spare_bits = match values.len() % 4 {
            2 => 4,
            3 => 2,
            _ => 0,
        };
        if spare_bits > 0 && last & ((1u8 << spare_bits) - 1) != 0 {
            return Err(PasskeyError::Malformed(
                "base64url trailing bits are not zero".into(),
            ));
        }
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let mut acc: u32 = 0;
        for &v in chunk {
            acc = (acc << 6) | v as u32;
        }
        acc <<= 6 * (4 - chunk.len());
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasskeyError {
    Validation(String),
    Malformed(String),
    /// No authenticator backend exists in this build. Fail closed:
    /// this is never a successful ceremony and never a wrong
    /// credential.
    BackendUnavailable,
    /// The step is modeled but not implemented (attestation
    /// statement verification). Never treat as success.
    NotImplemented(&'static str),
    /// Signature did not verify against the COSE public key.
    SignatureInvalid,
    Expired,
    WrongCeremonyState(String),
}

impl std::fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasskeyError::Validation(m) => write!(f, "invalid passkey options: {m}"),
            PasskeyError::Malformed(m) => write!(f, "malformed WebAuthn data: {m}"),
            PasskeyError::BackendUnavailable => {
                write!(f, "no passkey authenticator backend in this build")
            }
            PasskeyError::NotImplemented(what) => write!(f, "not implemented: {what}"),
            PasskeyError::SignatureInvalid => write!(f, "passkey signature did not verify"),
            PasskeyError::Expired => write!(f, "passkey ceremony challenge expired"),
            PasskeyError::WrongCeremonyState(m) => write!(f, "ceremony state error: {m}"),
        }
    }
}
impl std::error::Error for PasskeyError {}

pub type PasskeyResult<T> = Result<T, PasskeyError>;

// ------------------------------------------------------------ option types

/// COSE algorithm identifiers (WebAuthn §5.3 / COSE registry).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoseAlgorithm {
    /// ECDSA with P-256 and SHA-256. The passkey default.
    Es256,
    /// EdDSA (Ed25519).
    EdDsa,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (Windows Hello legacy).
    Rs256,
}

impl CoseAlgorithm {
    pub fn cose_id(self) -> i64 {
        match self {
            CoseAlgorithm::Es256 => -7,
            CoseAlgorithm::EdDsa => -8,
            CoseAlgorithm::Rs256 => -257,
        }
    }
    pub fn from_cose_id(id: i64) -> Option<Self> {
        match id {
            -7 => Some(CoseAlgorithm::Es256),
            -8 => Some(CoseAlgorithm::EdDsa),
            -257 => Some(CoseAlgorithm::Rs256),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            CoseAlgorithm::Es256 => "ES256 (P-256)",
            CoseAlgorithm::EdDsa => "EdDSA (Ed25519)",
            CoseAlgorithm::Rs256 => "RS256",
        }
    }
    /// Whether this build can verify assertion signatures for
    /// the algorithm end to end (COSE_Key parse + verify).
    /// All three modeled algorithms can; obtaining an assertion
    /// still needs a platform authenticator backend.
    pub fn verification_available(self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticatorTransport {
    Usb,
    Nfc,
    Ble,
    Internal,
    Hybrid,
}

impl AuthenticatorTransport {
    pub fn id(self) -> &'static str {
        match self {
            AuthenticatorTransport::Usb => "usb",
            AuthenticatorTransport::Nfc => "nfc",
            AuthenticatorTransport::Ble => "ble",
            AuthenticatorTransport::Internal => "internal",
            AuthenticatorTransport::Hybrid => "hybrid",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "usb" => Some(Self::Usb),
            "nfc" => Some(Self::Nfc),
            "ble" => Some(Self::Ble),
            "internal" => Some(Self::Internal),
            "hybrid" => Some(Self::Hybrid),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AuthenticatorTransport::Usb => "USB security key",
            AuthenticatorTransport::Nfc => "NFC security key",
            AuthenticatorTransport::Ble => "Bluetooth security key",
            AuthenticatorTransport::Internal => "This device",
            AuthenticatorTransport::Hybrid => "Phone (QR / hybrid)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVerification {
    Required,
    Preferred,
    Discouraged,
}

impl UserVerification {
    pub fn id(self) -> &'static str {
        match self {
            UserVerification::Required => "required",
            UserVerification::Preferred => "preferred",
            UserVerification::Discouraged => "discouraged",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationPreference {
    None,
    Indirect,
    Direct,
    Enterprise,
}

impl AttestationPreference {
    pub fn id(self) -> &'static str {
        match self {
            AttestationPreference::None => "none",
            AttestationPreference::Indirect => "indirect",
            AttestationPreference::Direct => "direct",
            AttestationPreference::Enterprise => "enterprise",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticatorAttachment {
    Platform,
    CrossPlatform,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    /// Effective domain, e.g. `example.com`. No scheme, no port,
    /// no path (WebAuthn RP ID rules).
    pub id: String,
    pub name: String,
}

impl RelyingParty {
    pub fn validate(&self) -> PasskeyResult<()> {
        let id = &self.id;
        if id.is_empty() || id.len() > 253 {
            return Err(PasskeyError::Validation("RP id length".into()));
        }
        if id.contains("://") || id.contains('/') || id.contains(':') || id.contains('@') {
            return Err(PasskeyError::Validation(
                "RP id must be a bare domain (no scheme, port or path)".into(),
            ));
        }
        if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
            return Err(PasskeyError::Validation("RP id has empty labels".into()));
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(PasskeyError::Validation(
                "RP id must be a lowercase ASCII domain (punycode for IDN)".into(),
            ));
        }
        for label in id.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
            {
                return Err(PasskeyError::Validation(
                    "RP id has an invalid DNS label".into(),
                ));
            }
        }
        // An IP literal or all-numeric name is not a registrable
        // domain and cannot be an RP id; "localhost" is the one
        // single-label exception (development secure context).
        let labels: Vec<&str> = id.split('.').collect();
        // The TLD must have a real TLD shape: at least two
        // letters, or an xn-- punycode label. A one-letter or
        // digit-bearing TLD ("example.c", "example.1a") is not
        // a registrable domain a browser would scope to.
        let tld_ok = labels.last().is_some_and(|tld| {
            tld.len() >= 2
                && (tld.bytes().all(|b| b.is_ascii_lowercase())
                    || tld.strip_prefix("xn--").is_some_and(|rest| {
                        !rest.is_empty()
                            && rest
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    }))
        });
        if id != "localhost" && (labels.len() < 2 || !tld_ok) {
            return Err(PasskeyError::Validation(
                "RP id must be a domain name, not an IP or single label".into(),
            ));
        }
        validate_display_name(&self.name, "RP name")?;
        Ok(())
    }
    /// Whether an origin (`https://login.example.com`) is within
    /// this RP id's scope: host equals the RP id or is a subdomain
    /// of it, over HTTPS (or http on localhost for development,
    /// matching WebAuthn secure-context rules).
    pub fn origin_in_scope(&self, origin: &str) -> bool {
        // An invalid RP id (bare TLD, IP, uppercase, empty name)
        // puts nothing in scope: without this, rp "com" would
        // scope-match every .com origin.
        if self.validate().is_err() {
            return false;
        }
        // A serialized origin is exactly scheme "://" host [":" port]:
        // no userinfo, path, query, fragment, backslash or percent
        // tricks. Anything else is not an origin a browser produced
        // and is refused rather than reinterpreted.
        if origin.len() > 512
            || origin
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c) || c == '\\' || c == '%')
        {
            return false;
        }
        let Some((scheme, authority)) = origin.split_once("://") else {
            return false;
        };
        if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ', '\t']) {
            return false;
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(port) = port {
            // Canonical decimal port, no leading zeros, in range;
            // the default port must be omitted in a serialized
            // origin, so an explicit one is non-canonical input.
            if port.is_empty()
                || (port.len() > 1 && port.starts_with('0'))
                || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            match port.parse::<u32>() {
                Ok(443) if scheme == "https" => return false,
                Ok(80) if scheme == "http" => return false,
                Ok(1..=65535) => {}
                _ => return false,
            }
        }
        // A serialized origin's host is lowercase canonical;
        // an uppercase host is non-canonical input, refused
        // rather than case-repaired into scope.
        if host.is_empty()
            || host.ends_with('.')
            || !host.is_ascii()
            || host.bytes().any(|b| b.is_ascii_uppercase())
        {
            return false;
        }
        let host = host.to_string();
        let rp = self.id.clone();
        if (RelyingParty {
            id: host.clone(),
            name: "x".into(),
        })
        .validate()
        .is_err()
        {
            return false;
        }
        let host_ok = host == rp || host.ends_with(&format!(".{rp}"));
        if !host_ok {
            return false;
        }
        scheme == "https" || (scheme == "http" && host == "localhost" && rp == "localhost")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialDescriptor {
    pub id: Vec<u8>,
    pub transports: Vec<AuthenticatorTransport>,
}

impl CredentialDescriptor {
    pub fn id_base64url(&self) -> String {
        base64url_encode(&self.id)
    }
}

fn validate_challenge(challenge: &[u8]) -> PasskeyResult<()> {
    if challenge.len() < MIN_CHALLENGE_LEN || challenge.len() > MAX_CHALLENGE_LEN {
        return Err(PasskeyError::Validation(format!(
            "challenge must be {MIN_CHALLENGE_LEN}..={MAX_CHALLENGE_LEN} bytes from a CSPRNG"
        )));
    }
    // A constant challenge is not a challenge: it proves the
    // caller did not use a CSPRNG (or zeroed the buffer).
    if challenge.iter().all(|b| *b == challenge[0]) {
        return Err(PasskeyError::Validation(
            "challenge is constant; it must come from a CSPRNG".into(),
        ));
    }
    Ok(())
}

fn validate_display_name(name: &str, what: &str) -> PasskeyResult<()> {
    // Canonical spacing: padded or double-spaced names are
    // not the identity the user registered.
    if name.trim() != name
        || name.contains("  ")
        || name.trim().is_empty()
        || name.len() > MAX_NAME_LEN
        || name
            .chars()
            .any(|c| c.is_control() || crate::is_format_spoof(c))
    {
        return Err(PasskeyError::Validation(format!(
            "{what} must be 1..={MAX_NAME_LEN} bytes without control/format characters"
        )));
    }
    Ok(())
}

fn validate_descriptors(list: &[CredentialDescriptor], what: &str) -> PasskeyResult<()> {
    if list.len() > MAX_CREDENTIALS {
        return Err(PasskeyError::Validation(format!(
            "{what} exceeds {MAX_CREDENTIALS} credentials"
        )));
    }
    for (i, d) in list.iter().enumerate() {
        if d.id.is_empty() || d.id.len() > MAX_CREDENTIAL_ID_LEN {
            return Err(PasskeyError::Validation(format!(
                "{what} credential id length out of range"
            )));
        }
        if list[..i].iter().any(|o| o.id == d.id) {
            return Err(PasskeyError::Validation(format!(
                "{what} contains a duplicate credential id"
            )));
        }
        if d.transports.len() > 5 {
            return Err(PasskeyError::Validation(
                "too many authenticator transports".into(),
            ));
        }
        for (j, t) in d.transports.iter().enumerate() {
            if d.transports[..j].contains(t) {
                return Err(PasskeyError::Validation(
                    "duplicate authenticator transport".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_timeout(timeout_ms: u64) -> PasskeyResult<()> {
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(PasskeyError::Validation(format!(
            "timeout must be 1..={MAX_TIMEOUT_MS} ms"
        )));
    }
    Ok(())
}

/// Registration ceremony options (WebAuthn §5.4), validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreationOptions {
    pub rp: RelyingParty,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub challenge: Vec<u8>,
    pub algorithms: Vec<CoseAlgorithm>,
    pub timeout_ms: u64,
    pub attestation: AttestationPreference,
    pub user_verification: UserVerification,
    pub attachment: Option<AuthenticatorAttachment>,
    /// Discoverable-credential (passkey) preference: true asks
    /// for a resident key so sign-in needs no username first.
    pub discoverable: bool,
    pub exclude_credentials: Vec<CredentialDescriptor>,
}

impl CreationOptions {
    pub fn new(
        rp: RelyingParty,
        user_id: Vec<u8>,
        user_name: &str,
        challenge: Vec<u8>,
    ) -> PasskeyResult<Self> {
        let opts = Self {
            rp,
            user_id,
            user_name: user_name.to_string(),
            user_display_name: user_name.to_string(),
            challenge,
            algorithms: vec![CoseAlgorithm::Es256, CoseAlgorithm::EdDsa],
            timeout_ms: DEFAULT_TIMEOUT_MS,
            attestation: AttestationPreference::None,
            user_verification: UserVerification::Preferred,
            attachment: None,
            discoverable: true,
            exclude_credentials: Vec::new(),
        };
        opts.validate()?;
        Ok(opts)
    }
    pub fn validate(&self) -> PasskeyResult<()> {
        self.rp.validate()?;
        validate_challenge(&self.challenge)?;
        validate_timeout(self.timeout_ms)?;
        if self.user_id.is_empty() || self.user_id.len() > 64 {
            return Err(PasskeyError::Validation(
                "user id must be 1..=64 bytes (opaque, not an email)".into(),
            ));
        }
        validate_display_name(&self.user_name, "user name")?;
        validate_display_name(&self.user_display_name, "user display name")?;
        if self.algorithms.is_empty() || self.algorithms.len() > 8 {
            return Err(PasskeyError::Validation(
                "1..=8 COSE algorithms are required".into(),
            ));
        }
        for (i, a) in self.algorithms.iter().enumerate() {
            if self.algorithms[..i].contains(a) {
                return Err(PasskeyError::Validation("duplicate COSE algorithm".into()));
            }
        }
        validate_descriptors(&self.exclude_credentials, "excludeCredentials")?;
        Ok(())
    }
    pub fn challenge_base64url(&self) -> String {
        base64url_encode(&self.challenge)
    }
}

/// Authentication ceremony options (WebAuthn §5.5), validated.
/// An empty `allow_credentials` means discoverable-credential
/// (usernameless) flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestOptions {
    pub rp_id: String,
    pub challenge: Vec<u8>,
    pub timeout_ms: u64,
    pub user_verification: UserVerification,
    pub allow_credentials: Vec<CredentialDescriptor>,
}

impl RequestOptions {
    pub fn new(rp_id: &str, challenge: Vec<u8>) -> PasskeyResult<Self> {
        let opts = Self {
            rp_id: rp_id.to_string(),
            challenge,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            user_verification: UserVerification::Preferred,
            allow_credentials: Vec::new(),
        };
        opts.validate()?;
        Ok(opts)
    }
    pub fn validate(&self) -> PasskeyResult<()> {
        RelyingParty {
            id: self.rp_id.clone(),
            name: "x".into(),
        }
        .validate()?;
        validate_challenge(&self.challenge)?;
        validate_timeout(self.timeout_ms)?;
        validate_descriptors(&self.allow_credentials, "allowCredentials")
    }
    pub fn is_discoverable_flow(&self) -> bool {
        self.allow_credentials.is_empty()
    }
}

// ------------------------------------------------------------ COSE keys

/// A parsed COSE_Key (RFC 9052) for the modeled algorithms.
/// Coordinates/keys are exact-length; RSA modulus is bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CosePublicKey {
    /// EC2, curve P-256 (kty 2, crv 1).
    Ec2 { x: [u8; 32], y: [u8; 32] },
    /// OKP, curve Ed25519 (kty 1, crv 6).
    Okp { x: [u8; 32] },
    /// RSA (kty 3): modulus and exponent, big-endian.
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

impl CosePublicKey {
    pub fn algorithm(&self) -> CoseAlgorithm {
        match self {
            CosePublicKey::Ec2 { .. } => CoseAlgorithm::Es256,
            CosePublicKey::Okp { .. } => CoseAlgorithm::EdDsa,
            CosePublicKey::Rsa { .. } => CoseAlgorithm::Rs256,
        }
    }
}

/// Strict CBOR reader for the COSE_Key subset: definite-length
/// maps with integer keys and integer/byte-string values only.
/// Indefinite lengths, floats, tags, text keys, duplicate keys
/// and non-canonical (overlong) integer/length encodings are
/// refused — a login surface does not accept creative encodings
/// of key material.
struct CborReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    fn byte(&mut self) -> PasskeyResult<u8> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PasskeyError::Malformed("CBOR truncated".into()))?;
        self.pos += 1;
        Ok(b)
    }
    /// Head: (major type, argument). Rejects indefinite (31),
    /// reserved (28..=30) and overlong encodings.
    fn head(&mut self) -> PasskeyResult<(u8, u64)> {
        let first = self.byte()?;
        let (major, info) = (first >> 5, first & 0x1f);
        let arg = match info {
            0..=23 => info as u64,
            24 => {
                let v = self.byte()? as u64;
                if v < 24 {
                    return Err(PasskeyError::Malformed("CBOR overlong encoding".into()));
                }
                v
            }
            25 | 26 | 27 => {
                let n = 1usize << (info - 24);
                let mut v: u64 = 0;
                for _ in 0..n {
                    v = (v << 8) | self.byte()? as u64;
                }
                let min = match info {
                    25 => 256,
                    26 => 65_536,
                    _ => 4_294_967_296,
                };
                if v < min {
                    return Err(PasskeyError::Malformed("CBOR overlong encoding".into()));
                }
                v
            }
            _ => {
                return Err(PasskeyError::Malformed(
                    "CBOR indefinite/reserved length".into(),
                ))
            }
        };
        Ok((major, arg))
    }
    fn int(&mut self) -> PasskeyResult<i64> {
        let (major, arg) = self.head()?;
        match major {
            0 => i64::try_from(arg)
                .map_err(|_| PasskeyError::Malformed("CBOR integer out of range".into())),
            1 => {
                let v = i64::try_from(arg)
                    .map_err(|_| PasskeyError::Malformed("CBOR integer out of range".into()))?;
                Ok(-1 - v)
            }
            _ => Err(PasskeyError::Malformed("CBOR expected integer".into())),
        }
    }
    fn bytes(&mut self) -> PasskeyResult<&'a [u8]> {
        let (major, len) = self.head()?;
        if major != 2 {
            return Err(PasskeyError::Malformed("CBOR expected byte string".into()));
        }
        let len = usize::try_from(len)
            .map_err(|_| PasskeyError::Malformed("CBOR byte string too long".into()))?;
        if len > 4096
            || self
                .pos
                .checked_add(len)
                .is_none_or(|end| end > self.bytes.len())
        {
            return Err(PasskeyError::Malformed(
                "CBOR byte string overruns input".into(),
            ));
        }
        let out = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }
    /// Skip one value of the subset authenticators actually emit
    /// in COSE maps / extension maps (ints, byte/text strings,
    /// arrays, maps, booleans/null), bounded in depth and size.
    fn skip(&mut self, depth: usize) -> PasskeyResult<()> {
        if depth > 8 {
            return Err(PasskeyError::Malformed("CBOR nesting too deep".into()));
        }
        let (major, arg) = self.head()?;
        match major {
            0 | 1 => Ok(()),
            2 | 3 => {
                let len = usize::try_from(arg)
                    .map_err(|_| PasskeyError::Malformed("CBOR string too long".into()))?;
                if len > 16_384
                    || self
                        .pos
                        .checked_add(len)
                        .is_none_or(|end| end > self.bytes.len())
                {
                    return Err(PasskeyError::Malformed("CBOR string overruns input".into()));
                }
                // CBOR text strings are UTF-8 by definition;
                // invalid bytes are malformed, not opaque text
                // another parser might read differently.
                if major == 3 && std::str::from_utf8(&self.bytes[self.pos..self.pos + len]).is_err()
                {
                    return Err(PasskeyError::Malformed(
                        "CBOR text string is not valid UTF-8".into(),
                    ));
                }
                self.pos += len;
                Ok(())
            }
            4 => {
                if arg > 256 {
                    return Err(PasskeyError::Malformed("CBOR array too large".into()));
                }
                for _ in 0..arg {
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                if arg > 256 {
                    return Err(PasskeyError::Malformed("CBOR map too large".into()));
                }
                // Duplicate keys are ambiguous (first-wins vs
                // last-wins parsers disagree). Encodings here
                // are canonical (overlong refused), so raw key
                // bytes identify the key exactly.
                let mut keys: Vec<&[u8]> = Vec::new();
                for _ in 0..arg {
                    let start = self.pos;
                    self.skip(depth + 1)?;
                    let key = &self.bytes[start..self.pos];
                    if keys.contains(&key) {
                        return Err(PasskeyError::Malformed("CBOR map has duplicate key".into()));
                    }
                    keys.push(key);
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            7 if arg <= 22 => Ok(()), // false/true/null/undefined/simple
            _ => Err(PasskeyError::Malformed("CBOR type not allowed here".into())),
        }
    }
}

/// Parse a COSE_Key, returning the key and bytes consumed (so
/// attested credential data can split key from extensions).
/// Unknown map entries are skipped strictly; required entries
/// must appear exactly once with exact shapes.
pub fn parse_cose_public_key(bytes: &[u8]) -> PasskeyResult<(CosePublicKey, usize)> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(PasskeyError::Malformed(
            "COSE key size out of bounds".into(),
        ));
    }
    let mut r = CborReader { bytes, pos: 0 };
    let (major, count) = r.head()?;
    if major != 5 || count == 0 || count > 16 {
        return Err(PasskeyError::Malformed(
            "COSE key is not a small CBOR map".into(),
        ));
    }
    let (mut kty, mut alg, mut crv) = (None, None, None);
    let (mut neg1, mut neg2, mut neg3): (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>) =
        (None, None, None);
    let mut seen: Vec<i64> = Vec::new();
    for _ in 0..count {
        let key = r.int()?;
        if seen.contains(&key) {
            return Err(PasskeyError::Malformed(
                "COSE key has duplicate entry".into(),
            ));
        }
        seen.push(key);
        match key {
            1 => kty = Some(r.int()?),
            3 => alg = Some(r.int()?),
            // -1 is crv (int) for EC2/OKP but n (bytes) for RSA;
            // peek the major type to decide.
            -1 => {
                let peek = *r
                    .bytes
                    .get(r.pos)
                    .ok_or_else(|| PasskeyError::Malformed("CBOR truncated".into()))?;
                if peek >> 5 == 2 {
                    neg1 = Some(r.bytes()?.to_vec());
                } else {
                    crv = Some(r.int()?);
                }
            }
            -2 => neg2 = Some(r.bytes()?.to_vec()),
            -3 => neg3 = Some(r.bytes()?.to_vec()),
            _ => r.skip(0)?,
        }
    }
    let consumed = r.pos;
    let fixed32 = |v: Option<Vec<u8>>, what: &str| -> PasskeyResult<[u8; 32]> {
        v.and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| PasskeyError::Malformed(format!("COSE {what} missing or not 32 bytes")))
    };
    let key = match kty {
        Some(2) => {
            if crv != Some(1) {
                return Err(PasskeyError::Malformed(
                    "COSE EC2 curve is not P-256".into(),
                ));
            }
            CosePublicKey::Ec2 {
                x: fixed32(neg2, "EC2 x")?,
                y: fixed32(neg3, "EC2 y")?,
            }
        }
        Some(1) => {
            if neg3.is_some() {
                return Err(PasskeyError::Malformed(
                    "COSE OKP key carries a -3 parameter".into(),
                ));
            }
            if crv != Some(6) {
                return Err(PasskeyError::Malformed(
                    "COSE OKP curve is not Ed25519".into(),
                ));
            }
            CosePublicKey::Okp {
                x: fixed32(neg2, "OKP x")?,
            }
        }
        Some(3) => {
            if neg3.is_some() {
                return Err(PasskeyError::Malformed(
                    "COSE RSA key carries a -3 parameter".into(),
                ));
            }
            let n = neg1.ok_or_else(|| PasskeyError::Malformed("COSE RSA n missing".into()))?;
            let e = neg2.ok_or_else(|| PasskeyError::Malformed("COSE RSA e missing".into()))?;
            // 2048..=4096-bit modulus, odd, small odd exponent >= 3.
            if !(256..=512).contains(&n.len()) || n[0] == 0 || n[n.len() - 1] & 1 == 0 {
                return Err(PasskeyError::Malformed(
                    "COSE RSA modulus implausible".into(),
                ));
            }
            let e_value = e.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            if e.is_empty()
                || e.len() > 4
                || e[0] == 0
                || e[e.len() - 1] & 1 == 0
                || !(3..=16_777_216).contains(&e_value)
            {
                return Err(PasskeyError::Malformed(
                    "COSE RSA exponent implausible".into(),
                ));
            }
            CosePublicKey::Rsa { n, e }
        }
        _ => {
            return Err(PasskeyError::Malformed(
                "COSE key type not supported".into(),
            ))
        }
    };
    if let Some(alg) = alg {
        if CoseAlgorithm::from_cose_id(alg) != Some(key.algorithm()) {
            return Err(PasskeyError::Malformed(
                "COSE alg does not match key type/curve".into(),
            ));
        }
    }
    Ok((key, consumed))
}

// ------------------------------------------------------------ authenticator data

/// Parsed authenticator data (WebAuthn §6.1). The COSE public key
/// (when attested credential data is present) is parsed strictly
/// during this parse and split from any extension bytes; parsing
/// is not attestation verification and must not be read as
/// "authenticator trusted".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub user_present: bool,
    pub user_verified: bool,
    /// Backup eligibility / state (synced passkeys).
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub sign_count: u32,
    pub attested: Option<AttestedCredentialData>,
    pub has_extensions: bool,
    /// Raw extension CBOR (ED flag), split from the COSE key.
    /// Empty when ED is clear. Not interpreted here.
    pub extensions: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedCredentialData {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// COSE_Key bytes (CBOR), exactly the key map; parse with
    /// [`parse_cose_public_key`].
    pub cose_public_key: Vec<u8>,
}

pub fn parse_authenticator_data(bytes: &[u8]) -> PasskeyResult<AuthenticatorData> {
    if bytes.len() > MAX_AUTHENTICATOR_DATA_LEN {
        return Err(PasskeyError::Malformed(
            "authenticator data exceeds size cap".into(),
        ));
    }
    // rpIdHash(32) + flags(1) + signCount(4) is the minimum.
    if bytes.len() < 37 {
        return Err(PasskeyError::Malformed(format!(
            "authenticator data is {} bytes, minimum is 37",
            bytes.len()
        )));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&bytes[..32]);
    let flags = bytes[32];
    let sign_count = u32::from_be_bytes(bytes[33..37].try_into().unwrap());
    let has_attested = flags & 0x40 != 0;
    let has_extensions = flags & 0x80 != 0;
    // Reserved flag bits (0x02, 0x20) must be zero; backup state
    // without backup eligibility is contradictory. Both mean the
    // blob was not produced by a conforming authenticator.
    if flags & 0x22 != 0 {
        return Err(PasskeyError::Malformed(
            "authenticator data has reserved flag bits set".into(),
        ));
    }
    if flags & 0x10 != 0 && flags & 0x08 == 0 {
        return Err(PasskeyError::Malformed(
            "backed-up flag set without backup-eligibility".into(),
        ));
    }
    if has_extensions && !has_attested && bytes.len() == 37 {
        return Err(PasskeyError::Malformed(
            "extension flag set but no extension bytes present".into(),
        ));
    }
    let mut attested = None;
    let mut extensions = Vec::new();
    if has_attested {
        // AAGUID(16) + credentialIdLength(2) + credentialId + COSE key.
        if bytes.len() < 37 + 18 {
            return Err(PasskeyError::Malformed(
                "attested credential data truncated".into(),
            ));
        }
        let mut aaguid = [0u8; 16];
        aaguid.copy_from_slice(&bytes[37..53]);
        let id_len = u16::from_be_bytes(bytes[53..55].try_into().unwrap()) as usize;
        if id_len == 0 || id_len > MAX_CREDENTIAL_ID_LEN {
            return Err(PasskeyError::Malformed(format!(
                "implausible credential id length {id_len}"
            )));
        }
        if bytes.len() < 55 + id_len {
            return Err(PasskeyError::Malformed(
                "credential id overruns authenticator data".into(),
            ));
        }
        let credential_id = bytes[55..55 + id_len].to_vec();
        // COSE key, then extension CBOR iff ED is set. The CBOR
        // parser reports consumed bytes, so the split is exact:
        // extension bytes never inflate the key, and a malformed
        // key is refused here instead of at verification time.
        let rest = &bytes[55 + id_len..];
        if rest.is_empty() {
            return Err(PasskeyError::Malformed(
                "attested data carries no COSE public key".into(),
            ));
        }
        let (_key, consumed) = parse_cose_public_key(rest)?;
        let cose_public_key = rest[..consumed].to_vec();
        let tail = &rest[consumed..];
        if has_extensions {
            if tail.is_empty() {
                return Err(PasskeyError::Malformed(
                    "extension flag set but no extension bytes present".into(),
                ));
            }
            // Extensions must be one well-formed CBOR map.
            let mut r = CborReader {
                bytes: tail,
                pos: 0,
            };
            let (major, _) = r.head()?;
            if major != 5 {
                return Err(PasskeyError::Malformed(
                    "authenticator extensions are not a CBOR map".into(),
                ));
            }
            r.pos = 0;
            r.skip(0)?;
            if r.pos != tail.len() {
                return Err(PasskeyError::Malformed(
                    "trailing bytes after authenticator extensions".into(),
                ));
            }
            extensions = tail.to_vec();
        } else if !tail.is_empty() {
            return Err(PasskeyError::Malformed(
                "trailing bytes after COSE key without ED flag".into(),
            ));
        }
        attested = Some(AttestedCredentialData {
            aaguid,
            credential_id,
            cose_public_key,
        });
    } else if bytes.len() > 37 {
        if !has_extensions {
            return Err(PasskeyError::Malformed(
                "trailing bytes without AT/ED flags".into(),
            ));
        }
        let tail = &bytes[37..];
        let mut r = CborReader {
            bytes: tail,
            pos: 0,
        };
        let (major, _) = r.head()?;
        if major != 5 {
            return Err(PasskeyError::Malformed(
                "authenticator extensions are not a CBOR map".into(),
            ));
        }
        r.pos = 0;
        r.skip(0)?;
        if r.pos != tail.len() {
            return Err(PasskeyError::Malformed(
                "trailing bytes after authenticator extensions".into(),
            ));
        }
        extensions = tail.to_vec();
    }
    Ok(AuthenticatorData {
        rp_id_hash,
        user_present: flags & 0x01 != 0,
        user_verified: flags & 0x04 != 0,
        backup_eligible: flags & 0x08 != 0,
        backed_up: flags & 0x10 != 0,
        sign_count,
        attested,
        has_extensions,
        extensions,
    })
}

/// Policy checks on parsed authenticator data that need no crypto:
/// user presence always, user verification when required. The
/// rpIdHash comparison: the caller passes the expected
/// SHA-256(rpId) hash in (see [`rp_id_hash`]).
pub fn check_authenticator_data_policy(
    data: &AuthenticatorData,
    expected_rp_id_hash: &[u8; 32],
    user_verification: UserVerification,
) -> PasskeyResult<()> {
    if expected_rp_id_hash.iter().all(|b| *b == 0) {
        return Err(PasskeyError::Validation(
            "expected rpIdHash is all zero; caller did not compute it".into(),
        ));
    }
    if &data.rp_id_hash != expected_rp_id_hash {
        return Err(PasskeyError::Validation(
            "rpIdHash does not match the relying party".into(),
        ));
    }
    if !data.user_present {
        return Err(PasskeyError::Validation(
            "user-presence flag not set".into(),
        ));
    }
    if user_verification == UserVerification::Required && !data.user_verified {
        return Err(PasskeyError::Validation(
            "user verification required but UV flag not set".into(),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ client data

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeremonyType {
    Create,
    Get,
}

impl CeremonyType {
    pub fn client_data_type(self) -> &'static str {
        match self {
            CeremonyType::Create => "webauthn.create",
            CeremonyType::Get => "webauthn.get",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientData {
    pub ceremony: CeremonyType,
    pub challenge: Vec<u8>,
    pub origin: String,
    pub cross_origin: bool,
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Build the exact `clientDataJSON` a client would hash into the
/// ceremony. Field order matches mainstream browsers.
pub fn build_client_data_json(
    ceremony: CeremonyType,
    challenge: &[u8],
    origin: &str,
    cross_origin: bool,
) -> String {
    format!(
        "{{\"type\":\"{}\",\"challenge\":\"{}\",\"origin\":\"{}\",\"crossOrigin\":{}}}",
        ceremony.client_data_type(),
        base64url_encode(challenge),
        json_escape(origin),
        cross_origin
    )
}

/// Strict parser for the one JSON shape WebAuthn defines for
/// clientDataJSON: a flat object whose values are strings, a
/// boolean (`crossOrigin`), or the nested flat `tokenBinding`
/// object. Duplicate keys, unknown value shapes, raw control
/// characters, trailing garbage and oversized input are errors,
/// never guesses. (The previous substring search let a crafted
/// origin string spoof `crossOrigin` and let duplicate
/// `challenge` fields disagree with other parsers.)
struct ClientDataParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

#[derive(Clone, Debug, PartialEq)]
enum JsonValue {
    Str(String),
    Bool(bool),
    Object(Vec<(String, JsonValue)>),
}

impl<'a> ClientDataParser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> PasskeyResult<u8> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| PasskeyError::Malformed("clientDataJSON truncated".into()))
    }
    fn expect(&mut self, b: u8) -> PasskeyResult<()> {
        if self.peek()? == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(PasskeyError::Malformed(
                "clientDataJSON structure invalid".into(),
            ))
        }
    }
    fn literal(&mut self, lit: &str) -> PasskeyResult<()> {
        self.ws();
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(PasskeyError::Malformed(
                "clientDataJSON literal invalid".into(),
            ))
        }
    }
    fn hex4(&mut self) -> PasskeyResult<u32> {
        if self.pos + 4 > self.bytes.len() {
            return Err(PasskeyError::Malformed(
                "clientDataJSON \\u truncated".into(),
            ));
        }
        let mut v = 0u32;
        for i in 0..4 {
            let d = (self.bytes[self.pos + i] as char)
                .to_digit(16)
                .ok_or_else(|| PasskeyError::Malformed("clientDataJSON \\u invalid".into()))?;
            v = v * 16 + d;
        }
        self.pos += 4;
        Ok(v)
    }
    fn string(&mut self) -> PasskeyResult<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or_else(|| {
                PasskeyError::Malformed("clientDataJSON string unterminated".into())
            })?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.bytes.get(self.pos).ok_or_else(|| {
                        PasskeyError::Malformed("clientDataJSON escape truncated".into())
                    })?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err(PasskeyError::Malformed(
                                            "clientDataJSON lone surrogate".into(),
                                        ));
                                    }
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    return Err(PasskeyError::Malformed(
                                        "clientDataJSON lone surrogate".into(),
                                    ));
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(PasskeyError::Malformed(
                                    "clientDataJSON lone surrogate".into(),
                                ));
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or_else(|| {
                                PasskeyError::Malformed("clientDataJSON bad codepoint".into())
                            })?);
                        }
                        _ => {
                            return Err(PasskeyError::Malformed(
                                "clientDataJSON escape invalid".into(),
                            ))
                        }
                    }
                }
                0x00..=0x1f => {
                    return Err(PasskeyError::Malformed(
                        "clientDataJSON raw control character in string".into(),
                    ))
                }
                _ => {
                    // Whole UTF-8 scalar (input is &str, already valid).
                    let start = self.pos - 1;
                    let len = if b < 0x80 {
                        1
                    } else if b >> 5 == 0b110 {
                        2
                    } else if b >> 4 == 0b1110 {
                        3
                    } else {
                        4
                    };
                    let end = (start + len).min(self.bytes.len());
                    let s = std::str::from_utf8(&self.bytes[start..end]).map_err(|_| {
                        PasskeyError::Malformed("clientDataJSON invalid UTF-8".into())
                    })?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
            if out.len() > 4096 {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON string too long".into(),
                ));
            }
        }
    }
    fn value(&mut self, depth: usize) -> PasskeyResult<JsonValue> {
        match self.peek()? {
            b'"' => Ok(JsonValue::Str(self.string()?)),
            b't' => {
                self.literal("true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.literal("false")?;
                Ok(JsonValue::Bool(false))
            }
            b'{' if depth == 0 => Ok(JsonValue::Object(self.object(depth + 1)?)),
            _ => Err(PasskeyError::Malformed(
                "clientDataJSON value shape not allowed".into(),
            )),
        }
    }
    fn object(&mut self, depth: usize) -> PasskeyResult<Vec<(String, JsonValue)>> {
        self.expect(b'{')?;
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Ok(fields);
        }
        loop {
            if fields.len() >= 16 {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON has too many fields".into(),
                ));
            }
            let key = self.string()?;
            if key.len() > 64 || fields.iter().any(|(k, _)| *k == key) {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON duplicate or oversized key".into(),
                ));
            }
            self.expect(b':')?;
            let value = self.value(depth)?;
            fields.push((key, value));
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Ok(fields);
                }
                _ => {
                    return Err(PasskeyError::Malformed(
                        "clientDataJSON structure invalid".into(),
                    ))
                }
            }
        }
    }
}

pub fn parse_client_data_json(json: &str) -> PasskeyResult<ClientData> {
    if json.len() > MAX_CLIENT_DATA_LEN {
        return Err(PasskeyError::Malformed("clientDataJSON too long".into()));
    }
    let mut parser = ClientDataParser {
        bytes: json.as_bytes(),
        pos: 0,
    };
    let fields = parser.object(0)?;
    parser.ws();
    if parser.pos != parser.bytes.len() {
        return Err(PasskeyError::Malformed(
            "clientDataJSON trailing bytes".into(),
        ));
    }
    let get_str = |name: &str| -> PasskeyResult<&str> {
        match fields.iter().find(|(k, _)| k == name) {
            Some((_, JsonValue::Str(s))) => Ok(s),
            Some(_) => Err(PasskeyError::Malformed(format!(
                "clientDataJSON {name} is not a string"
            ))),
            None => Err(PasskeyError::Malformed(format!(
                "clientDataJSON missing {name}"
            ))),
        }
    };
    // Only the fields WebAuthn defines; anything else means this
    // was not produced by a conforming client.
    for (key, value) in &fields {
        match (key.as_str(), value) {
            ("type" | "challenge" | "origin", JsonValue::Str(_)) => {}
            ("crossOrigin", JsonValue::Bool(_)) => {}
            ("tokenBinding", JsonValue::Object(inner)) => {
                let status = inner.iter().find(|(k, _)| k == "status");
                let id = inner.iter().find(|(k, _)| k == "id");
                let shape_ok = inner
                    .iter()
                    .all(|(k, v)| matches!((k.as_str(), v), ("status" | "id", JsonValue::Str(_))))
                    && match (status, id) {
                        (Some((_, JsonValue::Str(s))), Some((_, JsonValue::Str(id))))
                            if s == "present" && !id.is_empty() && id.len() <= 1024 =>
                        {
                            true
                        }
                        (Some((_, JsonValue::Str(s))), None)
                            if s == "supported" || s == "not-supported" =>
                        {
                            true
                        }
                        _ => false,
                    };
                if !shape_ok {
                    return Err(PasskeyError::Malformed(
                        "clientDataJSON tokenBinding shape invalid".into(),
                    ));
                }
            }
            _ => {
                return Err(PasskeyError::Malformed(
                    "clientDataJSON has an unknown field".into(),
                ))
            }
        }
    }
    let ceremony = match get_str("type")? {
        "webauthn.create" => CeremonyType::Create,
        "webauthn.get" => CeremonyType::Get,
        _ => {
            return Err(PasskeyError::Malformed(
                "clientDataJSON type is not a WebAuthn ceremony".into(),
            ))
        }
    };
    let challenge = base64url_decode(get_str("challenge")?)?;
    validate_challenge(&challenge)?;
    let origin = get_str("origin")?.to_string();
    // crossOrigin is required in CollectedClientData; a missing
    // field is not a conforming client, not an implicit false.
    let cross_origin = match fields.iter().find(|(k, _)| k == "crossOrigin") {
        Some((_, JsonValue::Bool(v))) => *v,
        _ => {
            return Err(PasskeyError::Malformed(
                "clientDataJSON missing crossOrigin".into(),
            ))
        }
    };
    Ok(ClientData {
        ceremony,
        challenge,
        origin,
        cross_origin,
    })
}

/// The non-cryptographic client-data checks from WebAuthn
/// §7.1/§7.2: ceremony type, challenge echo, origin in RP scope.
pub fn check_client_data(
    data: &ClientData,
    expected_ceremony: CeremonyType,
    expected_challenge: &[u8],
    rp: &RelyingParty,
) -> PasskeyResult<()> {
    if data.cross_origin {
        // Login-surface policy: a cross-origin (iframe)
        // ceremony is refused here rather than left for each
        // caller to notice in the parsed struct.
        return Err(PasskeyError::Validation(
            "cross-origin passkey ceremony refused".into(),
        ));
    }
    // Hand-built ClientData must meet the same challenge rules
    // as parsed data: an empty/constant challenge matching an
    // empty/constant expectation is not a ceremony.
    validate_challenge(&data.challenge)?;
    validate_challenge(expected_challenge)?;
    if data.ceremony != expected_ceremony {
        return Err(PasskeyError::Validation(
            "clientDataJSON ceremony type mismatch".into(),
        ));
    }
    // Lengths are public; content compare does not early-exit.
    let mut diff = data.challenge.len() ^ expected_challenge.len();
    for i in 0..data.challenge.len().max(expected_challenge.len()) {
        diff |= usize::from(
            data.challenge.get(i).copied().unwrap_or(0)
                ^ expected_challenge.get(i).copied().unwrap_or(0),
        );
    }
    if diff != 0 {
        return Err(PasskeyError::Validation(
            "clientDataJSON challenge does not echo the issued challenge".into(),
        ));
    }
    if !rp.origin_in_scope(&data.origin) {
        // No origin/RP interpolation: both are attacker-influenced
        // strings and this error may be logged or displayed.
        return Err(PasskeyError::Validation(
            "origin is outside the RP id scope".into(),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------ registry

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredPasskey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_name: String,
    pub algorithm: CoseAlgorithm,
    pub transports: Vec<AuthenticatorTransport>,
    pub discoverable: bool,
    pub backed_up: bool,
    pub sign_count: u32,
    pub created_unix: i64,
    pub last_used_unix: Option<i64>,
}

impl RegisteredPasskey {
    pub fn credential_id_base64url(&self) -> String {
        base64url_encode(&self.credential_id)
    }
    /// Short human-checkable form for settings UI.
    pub fn short_id(&self) -> String {
        let full = self.credential_id_base64url();
        if full.len() <= 12 {
            full
        } else {
            format!("{}…{}", &full[..8], &full[full.len() - 4..])
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignCountVerdict {
    /// Counter advanced (or authenticator does not support
    /// counters, both zero): normal.
    Ok,
    /// Counter went backwards or repeated a non-zero value:
    /// possible cloned authenticator (WebAuthn §7.2 step 21).
    /// The caller must surface this, not silently accept.
    PossibleClone { previous: u32, presented: u32 },
}

#[derive(Clone, Debug, Default)]
pub struct PasskeyRegistry {
    credentials: Vec<RegisteredPasskey>,
}

impl PasskeyRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn list(&self) -> &[RegisteredPasskey] {
        &self.credentials
    }
    pub fn for_rp<'a>(&'a self, rp_id: &str) -> Vec<&'a RegisteredPasskey> {
        self.credentials
            .iter()
            .filter(|c| c.rp_id == rp_id)
            .collect()
    }
    pub fn register(&mut self, credential: RegisteredPasskey) -> PasskeyResult<()> {
        if credential.credential_id.is_empty()
            || credential.credential_id.len() > MAX_CREDENTIAL_ID_LEN
        {
            return Err(PasskeyError::Validation(
                "credential id length out of range".into(),
            ));
        }
        if self.credentials.len() >= MAX_CREDENTIALS {
            return Err(PasskeyError::Validation("passkey registry is full".into()));
        }
        RelyingParty {
            id: credential.rp_id.clone(),
            name: "x".into(),
        }
        .validate()?;
        validate_display_name(&credential.user_name, "user name")?;
        if credential.created_unix < 0
            || credential
                .last_used_unix
                .is_some_and(|u| u < credential.created_unix)
        {
            return Err(PasskeyError::Validation(
                "credential timestamps are inconsistent".into(),
            ));
        }
        if credential.transports.len() > 5 {
            return Err(PasskeyError::Validation(
                "too many authenticator transports".into(),
            ));
        }
        for (i, tr) in credential.transports.iter().enumerate() {
            if credential.transports[..i].contains(tr) {
                return Err(PasskeyError::Validation(
                    "duplicate authenticator transport".into(),
                ));
            }
        }
        if self
            .credentials
            .iter()
            .any(|c| c.credential_id == credential.credential_id)
        {
            return Err(PasskeyError::Validation(
                "credential already registered".into(),
            ));
        }
        self.credentials.push(credential);
        Ok(())
    }
    pub fn revoke(&mut self, credential_id: &[u8]) -> bool {
        if let Some(pos) = self
            .credentials
            .iter()
            .position(|c| c.credential_id == credential_id)
        {
            self.credentials.remove(pos);
            true
        } else {
            false
        }
    }
    /// Record a successful assertion's sign counter and check for
    /// clone signals. Only call after real signature verification
    /// exists; today nothing can reach this through a ceremony.
    pub fn record_assertion(
        &mut self,
        credential_id: &[u8],
        presented_sign_count: u32,
        now_unix: i64,
    ) -> PasskeyResult<SignCountVerdict> {
        let credential = self
            .credentials
            .iter_mut()
            .find(|c| c.credential_id == credential_id)
            .ok_or_else(|| PasskeyError::Validation("unknown credential".into()))?;
        if now_unix < credential.created_unix
            || credential.last_used_unix.is_some_and(|u| now_unix < u)
        {
            // Clock rollback must not rewrite last-used history.
            return Err(PasskeyError::Validation(
                "assertion time precedes credential history".into(),
            ));
        }
        let previous = credential.sign_count;
        let verdict = if previous == 0 && presented_sign_count == 0 {
            SignCountVerdict::Ok // authenticator without counter support
        } else if presented_sign_count > previous {
            SignCountVerdict::Ok
        } else {
            SignCountVerdict::PossibleClone {
                previous,
                presented: presented_sign_count,
            }
        };
        if verdict == SignCountVerdict::Ok {
            credential.sign_count = presented_sign_count;
            credential.last_used_unix = Some(now_unix);
        }
        Ok(verdict)
    }
}

// ------------------------------------------------------------ ceremony + backend seam

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeremonyState {
    Idle,
    ChallengeIssued,
    AwaitingAuthenticator,
    Completed,
    Failed,
    Expired,
}

/// One ceremony's lifecycle. The challenge is single-use: once the
/// ceremony completes, fails or expires, the same challenge can
/// never be presented again.
// No Clone: cloning would copy the challenge and defeat
// single-use (both copies could complete) and the wipe on
// completion/failure/expiry.
pub struct Ceremony {
    pub kind: CeremonyType,
    pub rp_id: String,
    challenge: Vec<u8>,
    issued_unix: i64,
    timeout_ms: u64,
    state: CeremonyState,
}

impl std::fmt::Debug for Ceremony {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ceremony")
            .field("kind", &self.kind)
            .field("rp_id", &self.rp_id)
            .field("challenge", &"<redacted>")
            .field("state", &self.state)
            .finish()
    }
}

impl Ceremony {
    pub fn issue(
        kind: CeremonyType,
        rp_id: &str,
        challenge: Vec<u8>,
        timeout_ms: u64,
        now_unix: i64,
    ) -> PasskeyResult<Self> {
        validate_challenge(&challenge)?;
        validate_timeout(timeout_ms)?;
        RelyingParty {
            id: rp_id.to_string(),
            name: "x".into(),
        }
        .validate()?;
        if now_unix < 0 {
            return Err(PasskeyError::Validation(
                "ceremony issue time is negative".into(),
            ));
        }
        Ok(Self {
            kind,
            rp_id: rp_id.to_string(),
            challenge,
            issued_unix: now_unix,
            timeout_ms,
            state: CeremonyState::ChallengeIssued,
        })
    }
    pub fn state(&self) -> CeremonyState {
        self.state
    }
    pub fn challenge(&self) -> &[u8] {
        &self.challenge
    }
    fn check_live(&mut self, now_unix: i64) -> PasskeyResult<()> {
        // A clock set backwards must not keep a challenge alive
        // forever: time before issuance is expiry, fail closed.
        if now_unix < self.issued_unix {
            self.state = CeremonyState::Expired;
            self.wipe_challenge();
            return Err(PasskeyError::Expired);
        }
        let elapsed_ms = now_unix
            .saturating_sub(self.issued_unix)
            .saturating_mul(1000);
        if elapsed_ms > self.timeout_ms as i64 {
            self.state = CeremonyState::Expired;
            self.wipe_challenge();
            return Err(PasskeyError::Expired);
        }
        Ok(())
    }
    fn wipe_challenge(&mut self) {
        for b in self.challenge.iter_mut() {
            // SAFETY: uniquely borrowed byte.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        self.challenge.clear();
        self.challenge.shrink_to_fit();
    }
    pub fn begin_authenticator(&mut self, now_unix: i64) -> PasskeyResult<()> {
        if self.state != CeremonyState::ChallengeIssued {
            return Err(PasskeyError::WrongCeremonyState(format!(
                "cannot start authenticator from {:?}",
                self.state
            )));
        }
        self.check_live(now_unix)?;
        self.state = CeremonyState::AwaitingAuthenticator;
        Ok(())
    }
    pub fn complete(&mut self, now_unix: i64) -> PasskeyResult<()> {
        if self.state != CeremonyState::AwaitingAuthenticator {
            return Err(PasskeyError::WrongCeremonyState(format!(
                "cannot complete from {:?}",
                self.state
            )));
        }
        self.check_live(now_unix)?;
        self.state = CeremonyState::Completed;
        // Single-use: the challenge does not survive completion.
        self.wipe_challenge();
        Ok(())
    }
    pub fn fail(&mut self) {
        if matches!(
            self.state,
            CeremonyState::ChallengeIssued | CeremonyState::AwaitingAuthenticator
        ) {
            self.state = CeremonyState::Failed;
            self.wipe_challenge();
        }
    }
}

/// The seam where a real authenticator stack plugs in (CTAP2 over
/// USB/NFC/BLE, Windows Hello, Touch ID, Android Credential
/// Manager). Implementations must perform the platform ceremony;
/// this crate only models options and validates shapes.
pub trait PasskeyBackend {
    fn backend_label(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn create_credential(&mut self, options: &CreationOptions) -> PasskeyResult<RegisteredPasskey>;
    fn get_assertion(&mut self, options: &RequestOptions) -> PasskeyResult<AuthenticatorData>;
}

/// Default backend: none. Every ceremony fails closed with
/// `BackendUnavailable`, and the label says so wherever the UI
/// shows it. This is what ships until a platform backend exists.
pub struct UnavailablePasskeyBackend;

impl PasskeyBackend for UnavailablePasskeyBackend {
    fn backend_label(&self) -> &'static str {
        "Passkeys not available yet (no authenticator backend in this build)"
    }
    fn is_available(&self) -> bool {
        false
    }
    fn create_credential(&mut self, options: &CreationOptions) -> PasskeyResult<RegisteredPasskey> {
        options.validate()?;
        Err(PasskeyError::BackendUnavailable)
    }
    fn get_assertion(&mut self, options: &RequestOptions) -> PasskeyResult<AuthenticatorData> {
        options.validate()?;
        Err(PasskeyError::BackendUnavailable)
    }
}

/// SHA-256(rpId), the value authenticator data carries.
pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    foundation::crypto::sha256(rp_id.as_bytes())
}

/// SHA-256(clientDataJSON), the hash appended to authenticator
/// data in the signed message.
pub fn client_data_hash(client_data_json: &str) -> [u8; 32] {
    foundation::crypto::sha256(client_data_json.as_bytes())
}

/// Verify an assertion signature (WebAuthn §7.2 step 20):
/// ES256/RS256 are ECDSA/RSA over SHA-256 of
/// `authenticatorData || clientDataHash`; EdDSA is pure
/// Ed25519 over the same concatenation. The COSE key is parsed
/// strictly and must match `algorithm`; a key whose embedded
/// alg disagrees was already refused by the parser. Returns
/// `Ok` only when the signature actually verifies.
pub fn verify_assertion_signature(
    algorithm: CoseAlgorithm,
    cose_public_key: &[u8],
    authenticator_data: &[u8],
    client_data_hash: &[u8; 32],
    signature: &[u8],
) -> PasskeyResult<()> {
    if cose_public_key.is_empty()
        || cose_public_key.len() > 4096
        || authenticator_data.len() < 37
        || authenticator_data.len() > MAX_AUTHENTICATOR_DATA_LEN
        || signature.is_empty()
        || signature.len() > 1024
        || client_data_hash.iter().all(|b| *b == 0)
    {
        return Err(PasskeyError::Malformed(
            "assertion inputs out of bounds".into(),
        ));
    }
    // Authenticator data must itself parse (flags, attested
    // split, extensions) before its bytes are trusted as the
    // signed prefix.
    parse_authenticator_data(authenticator_data)?;
    let (key, consumed) = parse_cose_public_key(cose_public_key)?;
    if consumed != cose_public_key.len() {
        return Err(PasskeyError::Malformed(
            "trailing bytes after COSE key".into(),
        ));
    }
    if key.algorithm() != algorithm {
        return Err(PasskeyError::Validation(
            "COSE key does not match the claimed algorithm".into(),
        ));
    }
    let mut message = Vec::with_capacity(authenticator_data.len() + 32);
    message.extend_from_slice(authenticator_data);
    message.extend_from_slice(client_data_hash);
    let verified = match &key {
        CosePublicKey::Ec2 { x, y } => {
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(x);
            uncompressed[33..65].copy_from_slice(y);
            // from_uncompressed checks the point is on-curve.
            foundation::verify::P256PublicKey::from_uncompressed(&uncompressed)
                .is_some_and(|k| k.verify(foundation::verify::HashAlg::Sha256, &message, signature))
        }
        CosePublicKey::Okp { x } => foundation::verify::verify_ed25519(x, &message, signature),
        CosePublicKey::Rsa { n, e } => foundation::verify::RsaPublicKey::new(n, e)
            .verify_pkcs1_v15(foundation::verify::HashAlg::Sha256, &message, signature),
    };
    if verified {
        Ok(())
    } else {
        Err(PasskeyError::SignatureInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp() -> RelyingParty {
        RelyingParty {
            id: "example.com".into(),
            name: "Example".into(),
        }
    }

    #[test]
    fn base64url_rfc4648_vectors() {
        // RFC 4648 §10 vectors, unpadded, plus URL-safe alphabet.
        for (raw, encoded) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url_encode(raw.as_bytes()), encoded);
            assert_eq!(base64url_decode(encoded).unwrap(), raw.as_bytes());
        }
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url_decode("-_8").unwrap(), vec![0xfb, 0xff]);
        assert_eq!(base64url_decode("Zm9vYg==").unwrap(), b"foob");
        assert!(base64url_decode("Zm9v!").is_err());
        assert!(base64url_decode("Z").is_err());
    }

    #[test]
    fn rp_id_and_origin_scope_rules() {
        assert!(rp().validate().is_ok());
        for bad in [
            "https://example.com",
            "example.com:443",
            "example.com/path",
            ".example.com",
            "exa mple.com",
            "",
        ] {
            let candidate = RelyingParty {
                id: bad.into(),
                name: "X".into(),
            };
            assert!(candidate.validate().is_err(), "{bad} must be refused");
        }
        assert!(rp().origin_in_scope("https://example.com"));
        assert!(rp().origin_in_scope("https://login.example.com"));
        assert!(!rp().origin_in_scope("https://example.com.evil.com"));
        assert!(!rp().origin_in_scope("https://notexample.com"));
        assert!(!rp().origin_in_scope("http://example.com"));
        let local = RelyingParty {
            id: "localhost".into(),
            name: "Dev".into(),
        };
        assert!(local.origin_in_scope("http://localhost:8080"));
    }

    #[test]
    fn creation_and_request_options_validate() {
        let opts =
            CreationOptions::new(rp(), vec![1, 2, 3, 4], "roshan", (0..32u8).collect()).unwrap();
        assert_eq!(opts.algorithms[0], CoseAlgorithm::Es256);
        assert!(opts.discoverable);
        // Short challenge, empty user id, no algorithms: refused.
        assert!(CreationOptions::new(rp(), vec![1], "roshan", vec![7u8; 8]).is_err());
        assert!(CreationOptions::new(rp(), vec![], "roshan", (0..32u8).collect()).is_err());
        let mut no_algs = opts.clone();
        no_algs.algorithms.clear();
        assert!(no_algs.validate().is_err());
        let request = RequestOptions::new("example.com", (0..16u8).collect()).unwrap();
        assert!(request.is_discoverable_flow());
        assert!(RequestOptions::new("https://example.com", (0..16u8).collect()).is_err());
        assert_eq!(CoseAlgorithm::from_cose_id(-7), Some(CoseAlgorithm::Es256));
        assert_eq!(CoseAlgorithm::from_cose_id(-999), None);
        // Verification is real for every modeled algorithm.
        assert!(CoseAlgorithm::Es256.verification_available());
        assert!(CoseAlgorithm::EdDsa.verification_available());
        assert!(CoseAlgorithm::Rs256.verification_available());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// COSE EC2 key for the OpenSSL-generated P-256 test vector.
    fn cose_ec2() -> Vec<u8> {
        let xy = hex(
            "ff0d59715a7efbb4e54dd4088dd030c34c8fb2e2773cc0ab2ded3b604f7ae39a\
                      d4b5e02ef3442d701f3ca82c184462ac6f2a7466a220de11364a539fd74c8968",
        );
        let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        out.extend_from_slice(&xy[..32]);
        out.extend_from_slice(&[0x22, 0x58, 0x20]);
        out.extend_from_slice(&xy[32..]);
        out
    }

    fn auth_data(flags: u8, sign_count: u32, attested_id: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = vec![0xabu8; 32];
        bytes.push(flags);
        bytes.extend_from_slice(&sign_count.to_be_bytes());
        if let Some(id) = attested_id {
            bytes.extend_from_slice(&[0u8; 16]); // AAGUID
            bytes.extend_from_slice(&(id.len() as u16).to_be_bytes());
            bytes.extend_from_slice(id);
            bytes.extend_from_slice(&cose_ec2());
        }
        bytes
    }

    #[test]
    fn authenticator_data_parsing_and_policy() {
        // UP|UV, counter 41, no attestation.
        let data = parse_authenticator_data(&auth_data(0x05, 41, None)).unwrap();
        assert!(data.user_present && data.user_verified);
        assert_eq!(data.sign_count, 41);
        assert!(data.attested.is_none());
        let expected = [0xabu8; 32];
        assert!(
            check_authenticator_data_policy(&data, &expected, UserVerification::Required).is_ok()
        );
        assert!(
            check_authenticator_data_policy(&data, &[0u8; 32], UserVerification::Preferred)
                .is_err()
        );
        // UP only: UV-required policy must refuse.
        let up_only = parse_authenticator_data(&auth_data(0x01, 1, None)).unwrap();
        assert!(
            check_authenticator_data_policy(&up_only, &expected, UserVerification::Required)
                .is_err()
        );
        // AT flag with attested credential data + BE/BS flags.
        let attested = parse_authenticator_data(&auth_data(
            0x01 | 0x04 | 0x08 | 0x10 | 0x40,
            0,
            Some(b"cred-123"),
        ))
        .unwrap();
        assert!(attested.backup_eligible && attested.backed_up);
        let att = attested.attested.unwrap();
        assert_eq!(att.credential_id, b"cred-123");
        assert_eq!(att.cose_public_key, cose_ec2());
        assert!(attested.extensions.is_empty());
        // Truncation and trailing garbage are errors.
        assert!(parse_authenticator_data(&[0u8; 20]).is_err());
        let mut trailing = auth_data(0x01, 1, None);
        trailing.push(0xff);
        assert!(parse_authenticator_data(&trailing).is_err());
        assert!(parse_authenticator_data(&auth_data(0x41, 0, Some(b""))).is_err());
    }

    #[test]
    fn client_data_build_parse_and_checks() {
        let challenge: Vec<u8> = (0..32u8).collect();
        let json = build_client_data_json(
            CeremonyType::Get,
            &challenge,
            "https://login.example.com",
            false,
        );
        let parsed = parse_client_data_json(&json).unwrap();
        assert_eq!(parsed.ceremony, CeremonyType::Get);
        assert_eq!(parsed.challenge, challenge);
        assert_eq!(parsed.origin, "https://login.example.com");
        assert!(!parsed.cross_origin);
        assert!(check_client_data(&parsed, CeremonyType::Get, &challenge, &rp()).is_ok());
        // Wrong ceremony, wrong challenge, foreign origin: refused.
        assert!(check_client_data(&parsed, CeremonyType::Create, &challenge, &rp()).is_err());
        assert!(check_client_data(&parsed, CeremonyType::Get, &[4u8; 32], &rp()).is_err());
        let foreign = parse_client_data_json(&build_client_data_json(
            CeremonyType::Get,
            &challenge,
            "https://example.com.evil.com",
            false,
        ))
        .unwrap();
        assert!(check_client_data(&foreign, CeremonyType::Get, &challenge, &rp()).is_err());
        assert!(parse_client_data_json("{\"type\":\"webauthn.get\"}").is_err());
        assert!(parse_client_data_json("not json").is_err());
    }

    #[test]
    fn registry_clone_detection_and_revoke() {
        let mut registry = PasskeyRegistry::new();
        let credential = RegisteredPasskey {
            credential_id: b"cred-1234567890".to_vec(),
            rp_id: "example.com".into(),
            user_name: "roshan".into(),
            algorithm: CoseAlgorithm::Es256,
            transports: vec![AuthenticatorTransport::Internal],
            discoverable: true,
            backed_up: true,
            sign_count: 0,
            created_unix: 100,
            last_used_unix: None,
        };
        registry.register(credential.clone()).unwrap();
        assert!(registry.register(credential).is_err(), "duplicate refused");
        assert_eq!(registry.for_rp("example.com").len(), 1);
        assert_eq!(
            registry
                .record_assertion(b"cred-1234567890", 5, 200)
                .unwrap(),
            SignCountVerdict::Ok
        );
        // Repeated / regressed counter: possible clone, and the
        // stored counter must not move backwards.
        assert_eq!(
            registry
                .record_assertion(b"cred-1234567890", 5, 300)
                .unwrap(),
            SignCountVerdict::PossibleClone {
                previous: 5,
                presented: 5
            }
        );
        assert_eq!(
            registry
                .record_assertion(b"cred-1234567890", 3, 300)
                .unwrap(),
            SignCountVerdict::PossibleClone {
                previous: 5,
                presented: 3
            }
        );
        assert_eq!(registry.list()[0].sign_count, 5);
        assert!(registry.revoke(b"cred-1234567890"));
        assert!(!registry.revoke(b"cred-1234567890"));
    }

    #[test]
    fn hostile_client_data_and_origins_rejected() {
        let good = build_client_data_json(
            CeremonyType::Get,
            &(0..32u8).collect::<Vec<_>>(),
            "https://example.com",
            false,
        );
        assert!(parse_client_data_json(&good).is_ok());
        for bad in [
            // Duplicate challenge: parsers must not disagree.
            good.replace("\"origin\"", "\"challenge\":\"AA\",\"origin\""),
            format!("{good} trailing"),
            good.replace("false", "false,\"admin\":true"),
            good.replace("\"crossOrigin\":false", "\"crossOrigin\":\"false\""),
            "{\"type\":\"webauthn.get\"}".to_string(),
            good.replace("webauthn.get", "webauthn.get\\u0000"),
            "x".repeat(MAX_CLIENT_DATA_LEN + 1),
        ] {
            assert!(parse_client_data_json(&bad).is_err(), "{bad}");
        }
        // Spoofed crossOrigin inside the origin string parses as
        // JSON but the real field stays false and origin scope
        // check rejects the mangled origin.
        let spoof = good.replace(
            "https://example.com",
            "https://example.com/\\\",\\\"crossOrigin\\\":true,\\\"x\\\":\\\"",
        );
        let parsed = parse_client_data_json(&spoof).unwrap();
        assert!(!parsed.cross_origin);
        assert!(check_client_data(
            &parsed,
            CeremonyType::Get,
            &(0..32u8).collect::<Vec<_>>(),
            &rp()
        )
        .is_err());
        // tokenBinding shape from real browsers still parses.
        let tb = good.replace(
            "\"crossOrigin\":false",
            "\"crossOrigin\":false,\"tokenBinding\":{\"status\":\"present\",\"id\":\"abc\"}",
        );
        assert!(parse_client_data_json(&tb).is_ok());
        for origin in [
            "https://example.com@evil.com",
            "https://evil.com@example.com",
            "https://example.com:443",
            "https://example.com:99999",
            "https://example.com:0443",
            "https://example.com/path",
            "https://example.com?x=1",
            "https://example.com.",
            "https://127.0.0.1",
            "https://example%2ecom",
            "https:\\\\example.com",
            "HTTPS://example.com",
        ] {
            assert!(!rp().origin_in_scope(origin), "{origin}");
        }
        assert!(rp().origin_in_scope("https://login.example.com:8443"));
        for id in [
            "EXAMPLE.com",
            "-bad.example.com",
            "bad-.example.com",
            "127.0.0.1",
            "intranet",
            "a..b.com",
        ] {
            assert!(
                RelyingParty {
                    id: id.into(),
                    name: "x".into()
                }
                .validate()
                .is_err(),
                "{id}"
            );
        }
    }

    #[test]
    fn canonical_base64url_and_auth_data_flags() {
        assert!(
            base64url_decode("Zh").is_err(),
            "non-canonical trailing bits"
        );
        assert!(base64url_decode("Zg=").is_err(), "wrong padding count");
        assert!(base64url_decode("Zg===").is_err());
        assert!(base64url_decode("Z=g=").is_err());
        assert_eq!(base64url_decode("Zg==").unwrap(), b"f");
        assert!(base64url_decode(&"A".repeat(MAX_BASE64URL_LEN + 1)).is_err());
        // Reserved flags, BS without BE, ED with no bytes.
        for flags in [0x03u8, 0x21, 0x11, 0x81] {
            assert!(
                parse_authenticator_data(&auth_data(flags, 1, None)).is_err(),
                "{flags:#x}"
            );
        }
        assert!(parse_authenticator_data(&vec![0u8; MAX_AUTHENTICATOR_DATA_LEN + 1]).is_err());
        // Constant / oversized challenges refused.
        assert!(RequestOptions::new("example.com", vec![7u8; 32]).is_err());
        assert!(
            RequestOptions::new("example.com", (0..=255u8).cycle().take(300).collect()).is_err()
        );
    }

    #[test]
    fn ceremony_clock_rollback_and_single_use() {
        let mut c = Ceremony::issue(
            CeremonyType::Get,
            "example.com",
            (0..32u8).collect(),
            60_000,
            1_000,
        )
        .unwrap();
        assert!(c.begin_authenticator(999).is_err());
        assert_eq!(c.state(), CeremonyState::Expired);
        assert!(c.challenge().is_empty(), "challenge wiped on expiry");
        assert!(!format!("{c:?}").contains("0, 1, 2"));
        assert!(
            Ceremony::issue(CeremonyType::Get, "bad..id", (0..32u8).collect(), 60_000, 0).is_err()
        );
    }

    #[test]
    fn invalid_rp_and_cross_origin_fail_closed() {
        // An RP id that is itself invalid (bare TLD) must not
        // put every host under it in scope.
        let tld = RelyingParty {
            id: "com".into(),
            name: "X".into(),
        };
        assert!(!tld.origin_in_scope("https://anything.com"));
        assert!(!tld.origin_in_scope("https://com"));
        // Cross-origin ceremonies are refused by the policy
        // check, not left for callers to notice.
        let challenge: Vec<u8> = (0..32u8).collect();
        let json = build_client_data_json(
            CeremonyType::Get,
            &challenge,
            "https://login.example.com",
            true,
        );
        let parsed = parse_client_data_json(&json).unwrap();
        assert!(parsed.cross_origin);
        assert!(check_client_data(&parsed, CeremonyType::Get, &challenge, &rp()).is_err());
    }

    #[test]
    fn ceremony_lifecycle_expiry_and_backend_fail_closed() {
        let mut ceremony = Ceremony::issue(
            CeremonyType::Get,
            "example.com",
            (0..32u8).collect(),
            60_000,
            1_000,
        )
        .unwrap();
        assert_eq!(ceremony.state(), CeremonyState::ChallengeIssued);
        assert!(ceremony.complete(1_001).is_err(), "must begin first");
        ceremony.begin_authenticator(1_001).unwrap();
        ceremony.complete(1_002).unwrap();
        assert_eq!(ceremony.state(), CeremonyState::Completed);
        // Expiry: 61 seconds later with a 60s timeout.
        let mut stale = Ceremony::issue(
            CeremonyType::Create,
            "example.com",
            (0..32u8).collect(),
            60_000,
            1_000,
        )
        .unwrap();
        assert_eq!(stale.begin_authenticator(1_061), Err(PasskeyError::Expired));
        assert_eq!(stale.state(), CeremonyState::Expired);
        assert!(
            Ceremony::issue(CeremonyType::Get, "example.com", vec![1u8; 4], 60_000, 0).is_err()
        );
        // The shipped backend fails closed, with an honest label.
        let mut backend = UnavailablePasskeyBackend;
        assert!(!backend.is_available());
        assert!(backend.backend_label().contains("not available"));
        let creation = CreationOptions::new(rp(), vec![1], "roshan", (0..32u8).collect()).unwrap();
        assert_eq!(
            backend.create_credential(&creation).unwrap_err(),
            PasskeyError::BackendUnavailable
        );
        let request = RequestOptions::new("example.com", (0..32u8).collect()).unwrap();
        assert_eq!(
            backend.get_assertion(&request).unwrap_err(),
            PasskeyError::BackendUnavailable
        );
        // Garbage key material is malformed, never success.
        assert!(verify_assertion_signature(
            CoseAlgorithm::Es256,
            &[1u8; 65],
            &[2u8; 37],
            &[3u8; 32],
            &[4u8; 64]
        )
        .is_err());
    }

    #[test]
    fn cose_parse_and_assertion_verification_vectors() {
        // OpenSSL-generated vectors: authData = 0xab*32 || 0x05 ||
        // signCount 41; clientDataHash = SHA-256 of the JSON below.
        let auth = auth_data(0x05, 41, None);
        let cd_hash = client_data_hash("{\"type\":\"webauthn.get\"}");
        assert_eq!(
            cd_hash.to_vec(),
            hex("0fbcf5f3474f8296a87cc6804a0dc77a055e4a1f051f6abf2a3e3cd41f7cf597")
        );
        // ES256 (DER signature from `openssl dgst -sha256 -sign`).
        let ec_sig = hex(
            "30440220173e9714eceb73fdbe6d72ea93fa2ecf392eb5150f059c75682cc9f734f1801c\
                          02203c96a8cb3655518ca19e3888d6db17b091d05ace8d3f623cd0d4f1164ad9ab2b",
        );
        let (key, consumed) = parse_cose_public_key(&cose_ec2()).unwrap();
        assert_eq!(consumed, cose_ec2().len());
        assert_eq!(key.algorithm(), CoseAlgorithm::Es256);
        assert!(verify_assertion_signature(
            CoseAlgorithm::Es256,
            &cose_ec2(),
            &auth,
            &cd_hash,
            &ec_sig
        )
        .is_ok());
        // Tampered signature / wrong hash / wrong algorithm claim.
        let mut bad = ec_sig.clone();
        bad[10] ^= 1;
        assert_eq!(
            verify_assertion_signature(CoseAlgorithm::Es256, &cose_ec2(), &auth, &cd_hash, &bad),
            Err(PasskeyError::SignatureInvalid)
        );
        assert!(verify_assertion_signature(
            CoseAlgorithm::Es256,
            &cose_ec2(),
            &auth,
            &[9u8; 32],
            &ec_sig
        )
        .is_err());
        assert!(verify_assertion_signature(
            CoseAlgorithm::EdDsa,
            &cose_ec2(),
            &auth,
            &cd_hash,
            &ec_sig
        )
        .is_err());
        // RS256 (2048-bit OpenSSL vector, e = 65537).
        let n = hex("dc4942a03a2436fa6fa8531a54abbcc7213dcd88e1aab45f0cbc1f0b878f1cc0a9c74fb2fe49b43246aafd37563a0367664fdcad945c69c43d8c5f6852ccfab54fed1bf65f137c674f77e4153bddfc1b3e5417b9f47db182c5360ae3f9d366074545c8c951e5fb8d2e1bac6d35cf7fd414f5876fffa90ea3bc5f287c43414d294b83279bcbc92380612b7b75e2caf99d016323e45b80704b9f902f84c275f8c7de3746332faf281777e4443a08756b1cff8cded9ea01f6425d27050d9e2a117c0a439b76ba1dc92655b706e519d5429bd664209ac108eebf3ffe0facd2b62e95ff7a03a4902f91bfa2f3865788e269df882eeecedc8f1a41f3eb26c7330ecbcf");
        let mut cose_rsa = vec![
            0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, 0x01, 0x00,
        ];
        cose_rsa.extend_from_slice(&n);
        cose_rsa.extend_from_slice(&[0x21, 0x43, 0x01, 0x00, 0x01]);
        let rsa_sig = hex("1eb8711d66f1f199ffe33f7ed3e7f0d040f4b85a568c162c31ec7a833328f8ea05009b298abf69089cd615cfb257928ebd56c777d026a5e9103c7bdb6790ffb6ba431154656cff91b8de011e9854f1f36e5d5cf004ae7641727c840c260d0cc81a578738fc8ce3f9ef169a132a15432ba58079b8f5cca085b8d61da3292a22af9f44532a86e7cbd1a4e94963a03c1eedd8cf4f5118187eea6227a3c92c1bdd0ae9865e8cba6609a4e73e89f54471752f17d5847430a4212b5c17b0a750aacc150e70b4420dc3a7be8b134a201add87518c83c274066b706ad464829665e551118a9a70787cd7acf3285f451534d1a8778527948b0925fca0fa61c109bf49a0c1");
        assert!(verify_assertion_signature(
            CoseAlgorithm::Rs256,
            &cose_rsa,
            &auth,
            &cd_hash,
            &rsa_sig
        )
        .is_ok());
        let mut bad_rsa = rsa_sig.clone();
        bad_rsa[0] ^= 1;
        assert!(verify_assertion_signature(
            CoseAlgorithm::Rs256,
            &cose_rsa,
            &auth,
            &cd_hash,
            &bad_rsa
        )
        .is_err());
        // EdDSA: sign with foundation's Ed25519 (RFC 8032).
        let seed = [7u8; 32];
        let public = foundation::verify::ed25519_public_key(&seed);
        let mut cose_okp = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        cose_okp.extend_from_slice(&public);
        let mut message = auth.clone();
        message.extend_from_slice(&cd_hash);
        let ed_sig = foundation::verify::sign_ed25519(&seed, &message);
        assert!(verify_assertion_signature(
            CoseAlgorithm::EdDsa,
            &cose_okp,
            &auth,
            &cd_hash,
            &ed_sig
        )
        .is_ok());
        assert!(verify_assertion_signature(
            CoseAlgorithm::EdDsa,
            &cose_okp,
            &auth,
            &[9u8; 32],
            &ed_sig
        )
        .is_err());
    }

    #[test]
    fn cose_parser_refuses_hostile_encodings() {
        // Indefinite-length map, duplicate keys, overlong int,
        // alg/kty mismatch, truncated byte string, wrong curve.
        assert!(parse_cose_public_key(&[0xbf, 0x01, 0x02, 0xff]).is_err());
        assert!(parse_cose_public_key(&[0xa2, 0x01, 0x02, 0x01, 0x02]).is_err());
        assert!(parse_cose_public_key(&[0xa1, 0x18, 0x01, 0x02]).is_err());
        let mut mismatch = cose_ec2();
        mismatch[4] = 0x27; // alg -8 on an EC2 key
        assert!(parse_cose_public_key(&mismatch).is_err());
        let mut truncated = cose_ec2();
        truncated.truncate(20);
        assert!(parse_cose_public_key(&truncated).is_err());
        let mut wrong_crv = cose_ec2();
        wrong_crv[6] = 0x02; // P-384 crv on a 32-byte key
        assert!(parse_cose_public_key(&wrong_crv).is_err());
        // Attested data with ED: extensions split from the key.
        let mut bytes = auth_data(0x01 | 0x40 | 0x80, 0, Some(b"cred-123"));
        bytes.extend_from_slice(&[0xa1, 0x63, b'a', b'p', b'p', 0x01]); // {"app":1}
        let parsed = parse_authenticator_data(&bytes).unwrap();
        assert_eq!(parsed.attested.unwrap().cose_public_key, cose_ec2());
        assert_eq!(parsed.extensions, vec![0xa1, 0x63, b'a', b'p', b'p', 0x01]);
        // Same tail without ED is trailing garbage: refused.
        let mut no_ed = auth_data(0x01 | 0x40, 0, Some(b"cred-123"));
        no_ed.extend_from_slice(&[0xa1, 0x63, b'a', b'p', b'p', 0x01]);
        assert!(parse_authenticator_data(&no_ed).is_err());
        // rp_id_hash is plain SHA-256.
        assert_eq!(
            rp_id_hash("example.com"),
            foundation::crypto::sha256(b"example.com")
        );
    }

    #[test]
    fn proof5_client_data_check_rejects_handbuilt_empty_challenge() {
        let data = ClientData {
            ceremony: CeremonyType::Get,
            challenge: Vec::new(),
            origin: "https://example.com".into(),
            cross_origin: false,
        };
        assert!(check_client_data(&data, CeremonyType::Get, &[], &rp()).is_err());
        let constant = ClientData {
            challenge: vec![7; 32],
            ..data.clone()
        };
        assert!(check_client_data(&constant, CeremonyType::Get, &[7; 32], &rp()).is_err());
        // crossOrigin is a required CollectedClientData field.
        let challenge: Vec<u8> = (0..32u8).collect();
        let json = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://example.com\"}}",
            base64url_encode(&challenge)
        );
        assert!(
            parse_client_data_json(&json).is_err(),
            "missing crossOrigin"
        );
        let bad_binding = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://example.com\",\"crossOrigin\":false,\"tokenBinding\":{{\"status\":\"bogus\"}}}}",
            base64url_encode(&challenge)
        );
        assert!(
            parse_client_data_json(&bad_binding).is_err(),
            "bogus tokenBinding status"
        );
    }

    #[test]
    fn proof5_cose_rejects_wrong_kty_params_and_huge_rsa_exponent() {
        // OKP key carrying an EC2/RSA -3 parameter.
        let mut okp = vec![0xa4, 0x01, 0x01, 0x20, 0x06, 0x21, 0x58, 0x20];
        okp.extend_from_slice(&[7u8; 32]);
        okp.extend_from_slice(&[0x22, 0x58, 0x20]);
        okp.extend_from_slice(&[8u8; 32]);
        assert!(parse_cose_public_key(&okp).is_err(), "OKP with -3 param");
        // RSA exponent 2^64-1: verification DoS, not a real key.
        let mut rsa = vec![0xa3, 0x01, 0x03, 0x20, 0x59, 0x01, 0x00];
        rsa.extend_from_slice(&[0xffu8; 256]);
        rsa.extend_from_slice(&[0x21, 0x48]);
        rsa.extend_from_slice(&[0xffu8; 8]);
        assert!(parse_cose_public_key(&rsa).is_err(), "huge RSA exponent");
        // Transports are a 5-value enum; a huge list is quadratic work.
        let mut request = RequestOptions::new("example.com", (0..32u8).collect()).unwrap();
        request.allow_credentials.push(CredentialDescriptor {
            id: vec![1],
            transports: vec![AuthenticatorTransport::Usb; 10_000],
        });
        assert!(request.validate().is_err(), "unbounded transports");
    }
    #[test]
    fn proof140_origin_rp_and_names_are_canonical_case_and_spacing() {
        assert!(rp().origin_in_scope("https://login.example.com"));
        assert!(!rp().origin_in_scope("https://LOGIN.example.com"));
        assert!(!rp().origin_in_scope("https://Login.Example.Com"));
        for bad_name in [" Example", "Example ", "Ex  ample"] {
            let candidate = RelyingParty {
                id: "example.com".into(),
                name: bad_name.into(),
            };
            assert!(candidate.validate().is_err(), "{bad_name:?}");
        }
        let mut registry = PasskeyRegistry::new();
        registry
            .register(RegisteredPasskey {
                credential_id: vec![1, 2, 3],
                rp_id: "example.com".into(),
                user_name: "alice".into(),
                algorithm: CoseAlgorithm::Es256,
                transports: vec![],
                discoverable: true,
                backed_up: false,
                sign_count: 0,
                created_unix: 1,
                last_used_unix: None,
            })
            .unwrap();
        assert_eq!(registry.for_rp("example.com").len(), 1);
        assert!(registry.for_rp("EXAMPLE.COM").is_empty());
        assert!(registry.for_rp(" example.com").is_empty());
    }

    #[test]
    fn proof140_cbor_extensions_refuse_duplicate_keys_and_bad_utf8() {
        let mut auth = vec![0u8; 32];
        auth.push(0x81); // UP + ED
        auth.extend_from_slice(&[0, 0, 0, 1]);
        // Extension map {"a": 1, "a": 2}: duplicate keys, ambiguous.
        let mut dup = auth.clone();
        dup.extend_from_slice(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]);
        assert!(
            parse_authenticator_data(&dup).is_err(),
            "duplicate extension key"
        );
        // Extension map {"a": <text 0xff>}: invalid UTF-8 text string.
        let mut bad_utf8 = auth.clone();
        bad_utf8.extend_from_slice(&[0xa1, 0x61, b'a', 0x61, 0xff]);
        assert!(
            parse_authenticator_data(&bad_utf8).is_err(),
            "invalid UTF-8 extension text"
        );
        // Well-formed extension still parses.
        let mut good = auth;
        good.extend_from_slice(&[0xa1, 0x61, b'a', 0x01]);
        assert!(parse_authenticator_data(&good).is_ok());
    }
}

#[cfg(test)]
mod proof173_tests {
    use super::*;
    #[test]
    fn proof173_rp_tld_is_a_real_tld_shape() {
        for bad in [
            "example.c",
            "example.1a",
            "example.a1",
            "example.123abc",
            "login.example.x",
        ] {
            assert!(
                RelyingParty {
                    id: bad.into(),
                    name: "x".into()
                }
                .validate()
                .is_err(),
                "{bad} must be refused"
            );
            assert!(
                !RelyingParty {
                    id: "example.com".into(),
                    name: "x".into()
                }
                .origin_in_scope(&format!("https://{bad}")),
                "origin {bad} out of scope"
            );
        }
        for good in ["example.com", "example.co.uk", "example.xn--p1ai"] {
            assert!(
                RelyingParty {
                    id: good.into(),
                    name: "x".into()
                }
                .validate()
                .is_ok(),
                "{good} must validate"
            );
        }
    }
}
