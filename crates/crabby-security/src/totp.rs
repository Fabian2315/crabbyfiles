//! HOTP (RFC 4226) and TOTP (RFC 6238) one-time codes.
//!
//! Algorithms: HMAC-SHA-1 (the otpauth default most services
//! issue; HMAC use is not affected by SHA-1 collision attacks),
//! HMAC-SHA-256 and HMAC-SHA-512. HMAC-SHA-256 is
//! `foundation::crypto::hmac_sha256` (RustCrypto `hmac` + `sha2`,
//! ADR 0002). HMAC-SHA-512 is the standard RFC 2104 construction
//! over `foundation::crypto::sha512` (the same audited `sha2`
//! crate), verified below against RFC 4231 test cases 1 and 2.
//! Dynamic truncation and counter encoding follow RFC 4226 §5.3;
//! the generator is verified against the RFC 6238 Appendix B
//! SHA-256 and SHA-512 test vectors (8 digits).
//!
//! Verification uses constant-time comparison, a configurable
//! ±window for clock drift, and a replay guard: a counter that
//! has already been accepted is never accepted again. The
//! in-memory guard alone does **not** survive a restart, so
//! verifiers must use [`TotpAccount::verify_persistent`] with a
//! replay-state file initialized at enrollment
//! ([`TotpAccount::initialize_replay_state`]): the accepted
//! counter is persisted atomically (private temp file, fsync,
//! rename, parent fsync) *before* acceptance is reported, the
//! state is MAC-bound to the account and secret, and a missing,
//! corrupt, symlinked, oversized or foreign state file fails
//! closed instead of resetting replay protection.
//!
//! Honest limits of the replay state: it stops replay across
//! restarts and detects corruption/tampering by anyone who does
//! not know the TOTP secret, but an attacker who can snapshot
//! and roll back the whole state file (or the whole disk) can
//! restore an older counter — there is no hardware monotonic
//! counter behind it — and deleting the file denies service
//! (by design) until re-enrollment. A stale `.lock` directory
//! left by a crashed verifier also denies service until an
//! operator confirms no verifier is running and removes it.

use foundation::crypto::{hmac_sha1, hmac_sha256, sha256, sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn label(self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA-1",
            TotpAlgorithm::Sha256 => "SHA-256",
            TotpAlgorithm::Sha512 => "SHA-512",
        }
    }
    /// Name used in `otpauth://` URIs.
    pub fn otpauth_name(self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA1",
            TotpAlgorithm::Sha256 => "SHA256",
            TotpAlgorithm::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpError {
    InvalidSecret(String),
    InvalidUri(String),
    UnsupportedAlgorithm(String),
    Validation(String),
    /// Replay-state file missing/corrupt/foreign/unwritable.
    /// Verification fails closed on this; it is never treated
    /// as "no code accepted yet".
    ReplayState(String),
}

impl std::fmt::Display for TotpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TotpError::InvalidSecret(m) => write!(f, "invalid TOTP secret: {m}"),
            TotpError::InvalidUri(m) => write!(f, "invalid otpauth URI: {m}"),
            TotpError::UnsupportedAlgorithm(m) => write!(f, "unsupported TOTP algorithm: {m}"),
            TotpError::Validation(m) => write!(f, "invalid TOTP parameters: {m}"),
            TotpError::ReplayState(m) => write!(f, "TOTP replay state: {m}"),
        }
    }
}
impl std::error::Error for TotpError {}

pub type TotpResult<T> = Result<T, TotpError>;

/// HMAC-SHA-512 (RFC 2104) over the audited SHA-512. Block size
/// for SHA-512 is 128 bytes. Verified against RFC 4231 below.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..64].copy_from_slice(&sha512(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + data.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = sha512(&inner);
    let mut outer = Vec::with_capacity(BLOCK + 64);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    let result = sha512(&outer);
    // Key-derived pads must not linger in freed heap.
    for buf in [&mut key_block[..], &mut inner[..], &mut outer[..]] {
        for b in buf.iter_mut() {
            // SAFETY: uniquely borrowed byte.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
    result
}

pub const MAX_SECRET_LEN: usize = 256;
pub const MAX_VERIFY_WINDOW: u64 = 10;
pub const MAX_URI_LEN: usize = 4096;

fn validate_digits(digits: u32) -> TotpResult<()> {
    if !(6..=8).contains(&digits) {
        return Err(TotpError::Validation(format!(
            "digits must be 6..=8, got {digits}"
        )));
    }
    Ok(())
}

/// HOTP (RFC 4226): HMAC over the 8-byte big-endian counter,
/// dynamic truncation, reduced modulo 10^digits.
pub fn hotp(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> TotpResult<String> {
    validate_digits(digits)?;
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(TotpError::InvalidSecret(
            "secret length out of range".into(),
        ));
    }
    let counter_bytes = counter.to_be_bytes();
    // Dynamic truncation needs the last nibble + 4 bytes; both
    // digests are >= 32 bytes, so index math is identical.
    let truncated: u32 = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mac = hmac_sha1(secret, &counter_bytes);
            truncate(&mac)
        }
        TotpAlgorithm::Sha256 => {
            let mac = hmac_sha256(secret, &counter_bytes);
            truncate(&mac)
        }
        TotpAlgorithm::Sha512 => {
            let mac = hmac_sha512(secret, &counter_bytes);
            truncate(&mac)
        }
    };
    let modulus = 10u32.pow(digits);
    Ok(format!(
        "{:0width$}",
        truncated % modulus,
        width = digits as usize
    ))
}

fn truncate(mac: &[u8]) -> u32 {
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    ((mac[offset] as u32 & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32)
}

/// Counter for a Unix time and period (RFC 6238 §4.2, T0 = 0).
pub fn counter_at(unix_secs: u64, period_secs: u64) -> u64 {
    unix_secs / period_secs.max(1)
}

/// TOTP code for a Unix time.
pub fn totp_at(
    secret: &[u8],
    unix_secs: u64,
    period_secs: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> TotpResult<String> {
    if period_secs == 0 || period_secs > 3600 {
        return Err(TotpError::Validation(format!(
            "period must be 1..=3600 seconds, got {period_secs}"
        )));
    }
    hotp(
        secret,
        counter_at(unix_secs, period_secs),
        digits,
        algorithm,
    )
}

/// Seconds until the current code rolls over (for UI countdowns).
pub fn seconds_remaining(unix_secs: u64, period_secs: u64) -> u64 {
    let period = period_secs.max(1);
    period - (unix_secs % period)
}

// ------------------------------------------------------------ base32 (RFC 4648)

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        let chars = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..8 {
            if i < chars {
                let idx = ((n >> (35 - 5 * i)) & 0x1f) as usize;
                out.push(BASE32_ALPHABET[idx] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decode base32, accepting lowercase, embedded spaces/hyphens and
/// missing padding (the shapes services actually print). Invalid
/// characters and impossible lengths are errors, never guesses.
pub fn base32_decode(text: &str) -> TotpResult<Vec<u8>> {
    if text.len() > 1024 {
        return Err(TotpError::InvalidSecret("base32 secret too long".into()));
    }
    // Padding only as a canonical suffix: '=' in the middle (or
    // an all-padding string) must not silently decode.
    let trimmed = text.trim();
    let body = trimmed.trim_end_matches('=');
    if body.contains('=') {
        return Err(TotpError::InvalidSecret(
            "base32 padding is not canonical".into(),
        ));
    }
    // Padding, when present, must be exactly the canonical
    // count for the body length (mod 8: 2->6, 4->4, 5->3, 7->1,
    // 0->0); "MY=" is not an encoding of anything. Spaces and
    // hyphens in the body do not count toward its length.
    let pad_len = trimmed.len() - body.len();
    if pad_len > 0 {
        let body_len = body
            .bytes()
            .filter(|b| !matches!(b, b' ' | b'-' | b'\t'))
            .count();
        let expected = match body_len % 8 {
            0 => 0,
            2 => 6,
            4 => 4,
            5 => 3,
            7 => 1,
            _ => usize::MAX,
        };
        if pad_len != expected {
            return Err(TotpError::InvalidSecret(
                "base32 padding is not canonical".into(),
            ));
        }
    }
    let cleaned: Vec<u8> = body
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'-' | b'\t'))
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        // Empty input decodes to empty (callers enforce minimum
        // secret length); all-padding input is malformed.
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        return Err(TotpError::InvalidSecret("base32 secret is empty".into()));
    }
    // Valid unpadded lengths mod 8: 0, 2, 4, 5, 7.
    match cleaned.len() % 8 {
        0 | 2 | 4 | 5 | 7 => {}
        other => {
            return Err(TotpError::InvalidSecret(format!(
                "base32 length mod 8 = {other} is impossible"
            )))
        }
    }
    let mut out = Vec::with_capacity(cleaned.len() * 5 / 8);
    for chunk in cleaned.chunks(8) {
        let mut acc: u64 = 0;
        for &c in chunk {
            let value = match c {
                b'A'..=b'Z' => c - b'A',
                b'2'..=b'7' => c - b'2' + 26,
                _ => return Err(TotpError::InvalidSecret("character is not base32".into())),
            };
            acc = (acc << 5) | value as u64;
        }
        let bits = chunk.len() * 5;
        let bytes = bits / 8;
        // Left-align the meaningful bits, then take whole bytes.
        acc <<= 40 - bits;
        for i in 0..bytes {
            out.push((acc >> (32 - 8 * i)) as u8);
        }
    }
    // Re-encoding must reproduce the input (modulo case/spacing):
    // catches non-canonical trailing bits that would let two
    // printed secrets decode to the same bytes.
    let canonical: Vec<u8> = base32_encode(&out).bytes().filter(|b| *b != b'=').collect();
    if canonical != cleaned {
        return Err(TotpError::InvalidSecret(
            "base32 encoding is not canonical".into(),
        ));
    }
    Ok(out)
}

// ------------------------------------------------------------ otpauth URI

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(text: &str) -> TotpResult<String> {
    percent_decode_plus(text, true)
}

fn percent_decode_plus(text: &str, plus_is_space: bool) -> TotpResult<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(TotpError::InvalidUri("truncated % escape".into()));
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| TotpError::InvalidUri("bad % escape".into()))?;
                let value = u8::from_str_radix(hex, 16)
                    .map_err(|_| TotpError::InvalidUri("bad % escape".into()))?;
                out.push(value);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| TotpError::InvalidUri("not valid UTF-8".into()))
}

fn parse_canonical_u64(value: &str) -> Option<u64> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

/// One enrolled TOTP account. The secret is wiped on drop
/// (best-effort, same caveat as the vault) and never debugged.
pub struct TotpAccount {
    pub issuer: String,
    pub account: String,
    secret: Vec<u8>,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period_secs: u64,
    /// Highest counter ever accepted; replay guard.
    last_accepted_counter: Option<u64>,
}

impl std::fmt::Debug for TotpAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpAccount")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("secret", &"<redacted>")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period_secs", &self.period_secs)
            .finish()
    }
}

impl Drop for TotpAccount {
    fn drop(&mut self) {
        for b in self.secret.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        for slot in self.secret.spare_capacity_mut() {
            unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Code matched this counter (recorded for replay protection).
    Accepted {
        counter: u64,
    },
    /// Code matched an already-accepted counter: replay attempt.
    Replay {
        counter: u64,
    },
    Rejected,
}

impl TotpAccount {
    pub fn new(
        issuer: &str,
        account: &str,
        secret: Vec<u8>,
        algorithm: TotpAlgorithm,
        digits: u32,
        period_secs: u64,
    ) -> TotpResult<Self> {
        validate_digits(digits)?;
        for (what, value) in [("issuer", issuer), ("account", account)] {
            if value.len() > 256
                || value
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format_char(c))
            {
                return Err(TotpError::Validation(format!(
                    "{what} is oversized or contains control/format characters"
                )));
            }
        }
        if account.trim().is_empty() {
            return Err(TotpError::Validation("account must not be empty".into()));
        }
        // Issuer/account are binding identity for replay and
        // throttle state. Whitespace padding must not mint a
        // second spelling of one identity, nor be silently
        // trimmed into it later: refuse it at enrollment.
        if issuer.trim() != issuer || account.trim() != account {
            return Err(TotpError::Validation(
                "issuer/account must not have leading or trailing whitespace".into(),
            ));
        }
        if secret.len() < 10 || secret.len() > MAX_SECRET_LEN {
            return Err(TotpError::InvalidSecret(
                "secret must be 80..=2048 bits; refusing weak/oversized enrollment".into(),
            ));
        }
        if period_secs == 0 || period_secs > 3600 {
            return Err(TotpError::Validation(
                "period must be 1..=3600 seconds".into(),
            ));
        }
        Ok(Self {
            issuer: issuer.to_string(),
            account: account.to_string(),
            secret,
            algorithm,
            digits,
            period_secs,
            last_accepted_counter: None,
        })
    }

    /// Parse an `otpauth://totp/...` URI (the QR-code payload
    /// shape). `algorithm=SHA1` (the otpauth default) is supported
    /// via HMAC-SHA-1; see the module docs.
    pub fn from_otpauth_uri(uri: &str) -> TotpResult<Self> {
        if uri.len() > MAX_URI_LEN || uri.contains('#') {
            return Err(TotpError::InvalidUri(
                "URI is oversized or carries a fragment".into(),
            ));
        }
        let rest = uri
            .strip_prefix("otpauth://totp/")
            .ok_or_else(|| TotpError::InvalidUri("must start with otpauth://totp/".into()))?;
        let (label, query) = match rest.split_once('?') {
            Some((label, query)) => (label, query),
            None => (rest, ""),
        };
        // Label is a path segment: '+' is a literal plus there,
        // not a space (that rule is for query values only).
        // Split issuer/account on the RAW ':' before decoding:
        // an encoded %3A is part of a name, not a separator an
        // attacker can use to forge the displayed issuer.
        if label.starts_with(':') {
            return Err(TotpError::InvalidUri("label issuer is empty".into()));
        }
        // A label issuer that is only whitespace decodes to an
        // empty issuer below; that is the same empty-issuer
        // forgery with padding, so refuse it here too (the
        // decoded check after parsing covers %20 shapes).
        let (label_issuer, account) = match label.split_once(':') {
            // No trimming: padding is a second spelling of the
            // binding identity; `new` refuses it, and trimming
            // here would silently enroll the trimmed identity
            // the QR label did not show.
            Some((issuer, account)) => (
                Some(percent_decode_plus(issuer, false)?),
                percent_decode_plus(account, false)?,
            ),
            None => (None, percent_decode_plus(label, false)?),
        };
        let mut secret_b32: Option<String> = None;
        let mut seen_keys: Vec<String> = Vec::new();
        let mut issuer: Option<String> = None;
        // Key URI Format default is SHA1 when `algorithm` is
        // absent; defaulting to SHA256 silently enrolls a
        // different code generator than the issuer intended.
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = 6u32;
        let mut period_secs = 30u64;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            // Never echo the pair: a malformed secret parameter
            // would leak the secret into logs via this error.
            let (raw_key, value) = pair
                .split_once('=')
                .ok_or_else(|| TotpError::InvalidUri("bad parameter".into()))?;
            // Decode the name before matching: "%64igits=8" is
            // the digits parameter, not an unknown parameter to
            // ignore while defaults enroll instead.
            let key = percent_decode(raw_key)?;
            if seen_keys.contains(&key) {
                return Err(TotpError::InvalidUri("duplicate otpauth parameter".into()));
            }
            // Case variants of known keys must not be silently
            // ignored while defaults enroll instead.
            if ["secret", "issuer", "algorithm", "digits", "period"]
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&key) && *k != key)
            {
                return Err(TotpError::InvalidUri(
                    "otpauth parameter name has wrong case".into(),
                ));
            }
            seen_keys.push(key.clone());
            let value = percent_decode(value)?;
            match key.as_str() {
                "secret" => secret_b32 = Some(value),
                "issuer" => issuer = Some(value),
                "algorithm" => {
                    algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        "SHA1" => TotpAlgorithm::Sha1,
                        _ => {
                            return Err(TotpError::UnsupportedAlgorithm(
                                "not SHA1/SHA256/SHA512".into(),
                            ))
                        }
                    }
                }
                "digits" => {
                    digits = parse_canonical_u64(&value)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| TotpError::InvalidUri("digits is not a number".into()))?
                }
                "period" => {
                    period_secs = parse_canonical_u64(&value)
                        .ok_or_else(|| TotpError::InvalidUri("period is not a number".into()))?
                }
                // Unknown parameters (image, etc.) are ignored,
                // matching mainstream authenticator behavior.
                _ => {}
            }
        }
        // Label issuer and issuer parameter must agree when both
        // are present (Key URI Format): a mismatch is how a QR
        // code shows one service while enrolling another.
        // An issuer that is present but empty/whitespace (label
        // or parameter) must not blank out or bypass the other:
        // "Bank:alice&issuer=" previously enrolled with issuer
        // "" while the QR label showed Bank.
        if label_issuer.as_deref().is_some_and(|i| i.trim().is_empty())
            || issuer.as_deref().is_some_and(|i| i.trim().is_empty())
        {
            return Err(TotpError::InvalidUri("issuer is empty".into()));
        }
        if let (Some(label_iss), Some(param_iss)) = (&label_issuer, &issuer) {
            if label_iss != param_iss {
                return Err(TotpError::InvalidUri(
                    "label issuer and issuer parameter disagree".into(),
                ));
            }
        }
        let mut secret_b32 =
            secret_b32.ok_or_else(|| TotpError::InvalidUri("missing secret parameter".into()))?;
        let secret = base32_decode(&secret_b32);
        // Best-effort wipe of the printed-secret copy.
        unsafe {
            for b in secret_b32.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        let secret = secret?;
        Self::new(
            issuer.as_deref().or(label_issuer.as_deref()).unwrap_or(""),
            &account,
            secret,
            algorithm,
            digits,
            period_secs,
        )
    }

    /// Serialize back to an `otpauth://` URI (for QR display /
    /// migration). Contains the secret: treat like a password.
    pub fn to_otpauth_uri(&self) -> String {
        let label = if self.issuer.is_empty() {
            percent_encode(&self.account)
        } else {
            format!(
                "{}:{}",
                percent_encode(&self.issuer),
                percent_encode(&self.account)
            )
        };
        // Omit the issuer parameter entirely when there is no
        // issuer: "issuer=" is (rightly) rejected on parse as an
        // empty-issuer forgery shape, so emitting it would make
        // our own URI unparseable.
        let issuer_param = if self.issuer.is_empty() {
            String::new()
        } else {
            format!("&issuer={}", percent_encode(&self.issuer))
        };
        format!(
            "otpauth://totp/{label}?secret={}{issuer_param}&algorithm={}&digits={}&period={}",
            base32_encode(&self.secret).trim_end_matches('='),
            self.algorithm.otpauth_name(),
            self.digits,
            self.period_secs,
        )
    }

    /// Base32 secret for vault storage. Sensitive: store only
    /// inside the encrypted vault.
    pub fn secret_base32(&self) -> String {
        base32_encode(&self.secret)
    }

    pub fn code_at(&self, unix_secs: u64) -> TotpResult<String> {
        totp_at(
            &self.secret,
            unix_secs,
            self.period_secs,
            self.digits,
            self.algorithm,
        )
    }

    /// Verify a user-entered code with ±`window` steps of clock
    /// drift tolerance. Constant-time comparison; a counter that
    /// was already accepted yields [`VerifyOutcome::Replay`] and
    /// is never accepted twice **by this in-memory account**.
    /// Across restarts this guard resets — verifiers must use
    /// [`Self::verify_persistent`] (or persist
    /// [`Self::last_accepted_counter`] themselves).
    pub fn verify(&mut self, code: &str, unix_secs: u64, window: u64) -> VerifyOutcome {
        if code.len() > 64 {
            return VerifyOutcome::Rejected;
        }
        if validate_digits(self.digits).is_err()
            || self.period_secs == 0
            || self.period_secs > 3600
            || !(10..=MAX_SECRET_LEN).contains(&self.secret.len())
        {
            return VerifyOutcome::Rejected;
        }
        // An unbounded window is a CPU denial of service and a
        // guessing oracle; clamp counters and total drift
        // (window * period) so a long period cannot make one
        // code valid for hours.
        let window = window
            .min(MAX_VERIFY_WINDOW)
            .min(300 / self.period_secs.max(1));
        let cleaned: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if cleaned.len() != self.digits as usize || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
            return VerifyOutcome::Rejected;
        }
        let current = counter_at(unix_secs, self.period_secs);
        let start = current.saturating_sub(window);
        let end = current.saturating_add(window);
        let mut matched: Option<u64> = None;
        for counter in start..=end {
            if let Ok(expected) = hotp(&self.secret, counter, self.digits, self.algorithm) {
                if constant_time_eq(expected.as_bytes(), cleaned.as_bytes()) {
                    matched = Some(counter);
                }
            }
        }
        match matched {
            None => VerifyOutcome::Rejected,
            Some(counter) => {
                if self
                    .last_accepted_counter
                    .map_or(false, |last| counter <= last)
                {
                    VerifyOutcome::Replay { counter }
                } else {
                    self.last_accepted_counter = Some(counter);
                    VerifyOutcome::Accepted { counter }
                }
            }
        }
    }

    /// Highest counter accepted so far, if any. Persist this
    /// (or use [`Self::verify_persistent`]) or replay protection
    /// resets on restart.
    pub fn last_accepted_counter(&self) -> Option<u64> {
        self.last_accepted_counter
    }

    /// Restore a previously persisted accepted counter. The
    /// guard only ever moves forward: restoring a lower counter
    /// (or `None` over a known counter) is refused, so a stale
    /// backup cannot silently re-enable replay.
    pub fn restore_last_accepted_counter(&mut self, counter: Option<u64>) -> TotpResult<()> {
        match (self.last_accepted_counter, counter) {
            (Some(current), Some(restored)) if restored < current => Err(TotpError::ReplayState(
                "refusing to move the replay guard backwards".into(),
            )),
            (Some(_), None) => Err(TotpError::ReplayState(
                "refusing to clear the replay guard".into(),
            )),
            (_, restored) => {
                if restored.is_some() {
                    self.last_accepted_counter = restored;
                }
                Ok(())
            }
        }
    }

    /// Create the replay-state file for this account at
    /// enrollment time. Refuses to overwrite anything already
    /// at `path` (file, symlink, FIFO, …): re-initializing over
    /// existing state would reset replay protection. The file
    /// records the current guard (usually "none accepted") and
    /// is MAC-bound to this account + secret; it contains
    /// neither the secret nor any code.
    pub fn initialize_replay_state(&self, path: &std::path::Path) -> TotpResult<()> {
        let _lock = ReplayLock::acquire(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(TotpError::ReplayState(
                    "replay state already exists; refusing to reset it".into(),
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(TotpError::ReplayState(format!("cannot stat state: {e}"))),
        }
        // Stage beside the target, then hard-link into place:
        // link(2) fails if the destination appeared meanwhile,
        // so initialization can never replace existing state
        // (rename would). The staged temp is private (0600).
        let tmp = crate::stage_private_temp(path, &self.encode_replay_state())
            .map_err(TotpError::ReplayState)?;
        let linked = std::fs::hard_link(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        linked.map_err(|e| TotpError::ReplayState(format!("cannot create replay state: {e}")))?;
        crate::sync_parent_dir(path).map_err(TotpError::ReplayState)
    }

    /// Verify a code with replay protection that survives
    /// restarts. `path` must be the state file created by
    /// [`Self::initialize_replay_state`] at enrollment.
    ///
    /// Fail-closed contract: a missing, corrupt, tampered,
    /// symlinked/FIFO, oversized, group/other-writable or
    /// foreign-account state file is an `Err`, never a reset.
    /// On acceptance the new counter is persisted atomically
    /// *before* `Accepted` is returned; if persisting fails,
    /// the result is `Err` (the in-memory guard still advances,
    /// so this process will not accept the code twice).
    /// Concurrent verifiers serialize on a lock directory; a
    /// verifier that cannot get the lock fails closed.
    pub fn verify_persistent(
        &mut self,
        path: &std::path::Path,
        code: &str,
        unix_secs: u64,
        window: u64,
    ) -> TotpResult<VerifyOutcome> {
        let _lock = ReplayLock::acquire(path)?;
        let bytes = crate::read_bounded(path, MAX_REPLAY_STATE_LEN as u64)
            .map_err(TotpError::ReplayState)?
            .ok_or_else(|| {
                TotpError::ReplayState(
                    "replay state is missing; refusing to verify without it \
                     (initialize it at enrollment, or re-enroll)"
                        .into(),
                )
            })?;
        let persisted = self.decode_replay_state(&bytes)?;
        // Merge, never rewind: another process (or an earlier
        // run) may have accepted a later counter than this
        // in-memory account knows about.
        self.restore_last_accepted_counter(persisted)?;
        let outcome = self.verify(code, unix_secs, window);
        if let VerifyOutcome::Accepted { .. } = outcome {
            crate::write_atomic_private(path, &self.encode_replay_state())
                .map_err(TotpError::ReplayState)?;
        }
        Ok(outcome)
    }

    /// Binding digest over the public account parameters (not
    /// the secret): a state file copied from another account,
    /// or left over after digits/period/algorithm changed, does
    /// not validate for this account. Crate-visible so the
    /// production verifier (`crate::totp_verify`) can bind its
    /// throttle state to the same account identity.
    pub(crate) fn binding_digest(&self) -> [u8; 32] {
        self.replay_binding()
    }

    /// HMAC-SHA-256 keyed by the TOTP secret over
    /// `domain || body`, for MAC-binding sibling verifier state
    /// (throttling) without exposing the secret itself. The
    /// domain must be a distinct constant per state-file kind
    /// so a MAC from one file can never validate another.
    pub(crate) fn state_mac(&self, domain: &[u8], body: &[u8]) -> [u8; 32] {
        let mut mac_input = Vec::with_capacity(domain.len() + body.len());
        mac_input.extend_from_slice(domain);
        mac_input.extend_from_slice(body);
        hmac_sha256(&self.secret, &mac_input)
    }

    fn replay_binding(&self) -> [u8; 32] {
        let mut material = Vec::new();
        for part in [
            self.issuer.as_bytes(),
            self.account.as_bytes(),
            self.algorithm.otpauth_name().as_bytes(),
        ] {
            material.extend_from_slice(part);
            material.push(0);
        }
        material.extend_from_slice(&self.digits.to_be_bytes());
        material.extend_from_slice(&self.period_secs.to_be_bytes());
        sha256(&material)
    }

    fn encode_replay_state(&self) -> Vec<u8> {
        let counter = match self.last_accepted_counter {
            Some(c) => c.to_string(),
            None => "none".to_string(),
        };
        let body = format!(
            "CRABBY-TOTP-REPLAY-v1\nbinding={}\nlast-accepted={counter}\n",
            hex_encode(&self.replay_binding())
        );
        // Keyed by the TOTP secret: a local writer who does not
        // know the secret cannot forge a rolled-back counter,
        // and corruption is detected instead of parsed loosely.
        let mut mac_input = b"crabby-totp-replay-v1\0".to_vec();
        mac_input.extend_from_slice(body.as_bytes());
        let mac = hmac_sha256(&self.secret, &mac_input);
        format!("{body}mac={}\n", hex_encode(&mac)).into_bytes()
    }

    fn decode_replay_state(&self, bytes: &[u8]) -> TotpResult<Option<u64>> {
        let corrupt = |what: &str| {
            TotpError::ReplayState(format!(
                "replay state is corrupt or foreign ({what}); refusing to verify"
            ))
        };
        let text = std::str::from_utf8(bytes).map_err(|_| corrupt("not UTF-8"))?;
        let mut lines = text.split('\n');
        if lines.next() != Some("CRABBY-TOTP-REPLAY-v1") {
            return Err(corrupt("bad header"));
        }
        let binding_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("binding="))
            .ok_or_else(|| corrupt("missing binding"))?;
        let counter_text = lines
            .next()
            .and_then(|l| l.strip_prefix("last-accepted="))
            .ok_or_else(|| corrupt("missing counter"))?;
        let mac_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("mac="))
            .ok_or_else(|| corrupt("missing MAC"))?;
        // Exactly one trailing newline, nothing after it.
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(corrupt("trailing data"));
        }
        let binding = hex_decode_32(binding_hex).ok_or_else(|| corrupt("bad binding"))?;
        if !constant_time_eq(&binding, &self.replay_binding()) {
            return Err(corrupt("account binding mismatch"));
        }
        let counter = if counter_text == "none" {
            None
        } else {
            // Canonical decimal only: "+1", "01", " 1" and
            // overflowing values are corruption, not counters.
            match parse_canonical_u64(counter_text) {
                Some(c) => Some(c),
                None => return Err(corrupt("bad counter")),
            }
        };
        let mac = hex_decode_32(mac_hex).ok_or_else(|| corrupt("bad MAC"))?;
        let body =
            format!("CRABBY-TOTP-REPLAY-v1\nbinding={binding_hex}\nlast-accepted={counter_text}\n");
        let mut mac_input = b"crabby-totp-replay-v1\0".to_vec();
        mac_input.extend_from_slice(body.as_bytes());
        if !constant_time_eq(&mac, &hmac_sha256(&self.secret, &mac_input)) {
            return Err(corrupt("MAC mismatch"));
        }
        Ok(counter)
    }
}

/// Hard cap on the replay-state file; the real file is ~200
/// bytes. Anything larger is refused before parsing.
pub const MAX_REPLAY_STATE_LEN: usize = 512;

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Cross-process verifier lock: an atomically created
/// `<state>.lock` directory. Two verifiers racing the same
/// code must not both read the old counter and both accept;
/// the loser waits briefly, then fails closed. A lock left by
/// a crashed verifier blocks verification (fail closed) until
/// an operator removes it — deliberately not auto-expired,
/// because expiring a live verifier's lock reopens the race.
struct ReplayLock {
    dir: std::path::PathBuf,
}

impl ReplayLock {
    fn acquire(state_path: &std::path::Path) -> TotpResult<Self> {
        crate::ensure_parent_dir(state_path).map_err(TotpError::ReplayState)?;
        let mut lock_os = state_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let dir = std::path::PathBuf::from(lock_os);
        for _ in 0..100 {
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(Self { dir }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(TotpError::ReplayState(format!(
                        "cannot lock replay state: {e}"
                    )))
                }
            }
        }
        Err(TotpError::ReplayState(
            "replay state is locked by another verifier (or a stale lock remains); \
             refusing to verify"
                .into(),
        ))
    }
}

impl Drop for ReplayLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.dir);
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B secrets.
    const SECRET_SHA256: &[u8] = b"12345678901234567890123456789012";
    const SECRET_SHA512: &[u8] =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc6238_appendix_b_vectors_sha256_and_sha512() {
        // (unix time, SHA-256 code, SHA-512 code), 8 digits,
        // period 30. Cross-checked against an independent
        // implementation during development.
        let vectors: [(u64, &str, &str); 6] = [
            (59, "46119246", "90693936"),
            (1_111_111_109, "68084774", "25091201"),
            (1_111_111_111, "67062674", "99943326"),
            (1_234_567_890, "91819424", "93441116"),
            (2_000_000_000, "90698825", "38618901"),
            (20_000_000_000, "77737706", "47863826"),
        ];
        for (time, sha256_code, sha512_code) in vectors {
            assert_eq!(
                totp_at(SECRET_SHA256, time, 30, 8, TotpAlgorithm::Sha256).unwrap(),
                sha256_code,
                "SHA-256 at {time}"
            );
            assert_eq!(
                totp_at(SECRET_SHA512, time, 30, 8, TotpAlgorithm::Sha512).unwrap(),
                sha512_code,
                "SHA-512 at {time}"
            );
        }
    }

    #[test]
    fn hmac_sha512_matches_rfc4231() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        // Test case 1: key = 0x0b * 20, data = "Hi There".
        assert_eq!(
            hex(&hmac_sha512(&[0x0b; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        // Test case 2: key = "Jefe".
        assert_eq!(
            hex(&hmac_sha512(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
        // Key longer than the 128-byte block is hashed first.
        let long_key = [0xaa; 200];
        assert_eq!(hmac_sha512(&long_key, b"data").len(), 64);
    }

    #[test]
    fn hotp_counter_progression_and_digit_widths() {
        // HOTP with the RFC SHA-256 secret, 6 digits, counters
        // 0..2 (independently cross-checked).
        assert_eq!(
            hotp(SECRET_SHA256, 0, 6, TotpAlgorithm::Sha256).unwrap(),
            "920136"
        );
        assert_eq!(
            hotp(SECRET_SHA256, 1, 6, TotpAlgorithm::Sha256).unwrap(),
            "119246"
        );
        assert_eq!(
            hotp(SECRET_SHA256, 2, 6, TotpAlgorithm::Sha256).unwrap(),
            "882438"
        );
        assert_eq!(
            hotp(SECRET_SHA256, 1, 7, TotpAlgorithm::Sha256)
                .unwrap()
                .len(),
            7
        );
        assert!(hotp(SECRET_SHA256, 1, 5, TotpAlgorithm::Sha256).is_err());
        assert!(hotp(b"", 1, 6, TotpAlgorithm::Sha256).is_err());
        assert_eq!(seconds_remaining(59, 30), 1);
        assert_eq!(seconds_remaining(60, 30), 30);
    }

    #[test]
    fn base32_round_trip_and_lenient_decode() {
        assert_eq!(
            base32_encode(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(
            base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            b"12345678901234567890"
        );
        // Lowercase, spaces, missing padding.
        assert_eq!(base32_decode("gezd gnbv-gy3t qojq").unwrap(), b"1234567890");
        for len in 0..40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base32_decode(&base32_encode(&data)).unwrap(), data);
        }
        assert!(base32_decode("GEZDGNB!").is_err());
        assert!(base32_decode("A").is_err(), "impossible length");
    }

    #[test]
    fn otpauth_uri_round_trip_and_sha1_support() {
        let uri = "otpauth://totp/Example%20Bank:roshan%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&issuer=Example%20Bank&algorithm=SHA256&digits=8&period=30";
        let account = TotpAccount::from_otpauth_uri(uri).unwrap();
        assert_eq!(account.issuer, "Example Bank");
        assert_eq!(account.account, "roshan@example.com");
        assert_eq!(account.digits, 8);
        assert_eq!(account.code_at(59).unwrap(), "46119246");
        let reparsed = TotpAccount::from_otpauth_uri(&account.to_otpauth_uri()).unwrap();
        assert_eq!(reparsed.code_at(59).unwrap(), "46119246");
        // SHA1 (the otpauth default) computes the RFC 6238
        // Appendix B value: secret "12345678901234567890",
        // t=59, 8 digits -> 94287082.
        let sha1_uri =
            "otpauth://totp/Issuer:acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8";
        let sha1 = TotpAccount::from_otpauth_uri(sha1_uri).unwrap();
        assert_eq!(sha1.code_at(59).unwrap(), "94287082");
        assert_eq!(
            totp_at(
                b"12345678901234567890",
                1111111109,
                30,
                8,
                TotpAlgorithm::Sha1
            )
            .unwrap(),
            "07081804"
        );
        assert!(matches!(
            TotpAccount::from_otpauth_uri(
                "otpauth://totp/I:a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=MD5"
            ),
            Err(TotpError::UnsupportedAlgorithm(_))
        ));
        assert!(TotpAccount::from_otpauth_uri("https://example.com").is_err());
        assert!(TotpAccount::from_otpauth_uri("otpauth://totp/x?issuer=Y").is_err());
        // Weak secrets are refused at enrollment.
        assert!(TotpAccount::new("I", "a", vec![1, 2, 3], TotpAlgorithm::Sha256, 6, 30).is_err());
    }

    #[test]
    fn hostile_uri_and_base32_rejected_without_leaking_secret() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for uri in [
            format!("otpauth://totp/I:a?secret={secret}&secret={secret}"),
            format!("otpauth://totp/Evil:a?secret={secret}&issuer=Good"),
            format!("otpauth://totp/I:a?secret={secret}#fragment"),
            format!("otpauth://totp/I:a?secret={secret}&digits=06"),
            format!("otpauth://totp/I:a?secret={secret}&digits=+6"),
            format!("otpauth://totp/:a?secret={secret}"),
            format!("otpauth://totp/I:?secret={secret}"),
            "otpauth://totp/I:a?".to_string() + &"x".repeat(MAX_URI_LEN),
        ] {
            assert!(TotpAccount::from_otpauth_uri(&uri).is_err(), "{uri}");
        }
        // A malformed secret parameter must not echo the secret.
        let err = TotpAccount::from_otpauth_uri(&format!("otpauth://totp/I:a?secret{secret}"))
            .unwrap_err()
            .to_string();
        assert!(!err.contains(secret), "{err}");
        // '+' in the label is literal, in the query it is a space.
        let acct = TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/I:a+b?secret={secret}&issuer=I"
        ))
        .unwrap();
        assert_eq!(acct.account, "a+b");
        for bad in [
            "GE==ZDGN",
            "========",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ 1",
            "MY======",
        ] {
            // Last one is canonical "f"; check separately below.
            if bad != "MY======" {
                assert!(base32_decode(bad).is_err(), "{bad}");
            }
        }
        assert_eq!(base32_decode("MY======").unwrap(), b"f");
        assert!(
            base32_decode("MZ======").is_err(),
            "non-canonical trailing bits"
        );
        // Unbounded verify window is clamped, not a hang.
        let mut account = TotpAccount::new(
            "I",
            "a",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        assert_eq!(
            account.verify("46119246", 59, u64::MAX),
            VerifyOutcome::Accepted { counter: 1 }
        );
        assert_eq!(
            account.verify(&"1".repeat(10_000), 59, 1),
            VerifyOutcome::Rejected
        );
    }

    #[test]
    fn otpauth_absent_algorithm_defaults_to_sha1() {
        // Key URI Format: algorithm defaults to SHA1.
        let acct = TotpAccount::from_otpauth_uri(
            "otpauth://totp/Issuer:acct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
        )
        .unwrap();
        assert_eq!(acct.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(acct.code_at(59).unwrap(), "94287082");
        // Encoded colon in account name is not an issuer separator.
        let acct = TotpAccount::from_otpauth_uri(
            "otpauth://totp/Evil%3Aacct?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        .unwrap();
        assert_eq!(acct.issuer, "");
        assert_eq!(acct.account, "Evil:acct");
    }

    #[test]
    fn verify_window_replay_and_rejection() {
        let mut account = TotpAccount::new(
            "Example Bank",
            "roshan",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        // t=59 is counter 1; code from RFC vector.
        assert_eq!(
            account.verify("46119246", 59, 1),
            VerifyOutcome::Accepted { counter: 1 }
        );
        // Same code again: replay, even inside the window.
        assert_eq!(
            account.verify("46119246", 61, 1),
            VerifyOutcome::Replay { counter: 1 }
        );
        // Wrong code and malformed input are plain rejections.
        assert_eq!(account.verify("00000000", 61, 1), VerifyOutcome::Rejected);
        assert_eq!(account.verify("4611", 61, 1), VerifyOutcome::Rejected);
        assert_eq!(account.verify("abcdefgh", 61, 1), VerifyOutcome::Rejected);
        // Next period's code verifies; grouped input is accepted.
        let next = account.code_at(90).unwrap();
        let grouped = format!("{} {}", &next[..4], &next[4..]);
        assert_eq!(
            account.verify(&grouped, 90, 1),
            VerifyOutcome::Accepted { counter: 3 }
        );
        // Debug output never contains the secret.
        assert!(!format!("{account:?}").contains("1234567890"));
    }
    fn replay_test_dir(name: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "crabby-totp-replay-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn replay_account() -> TotpAccount {
        TotpAccount::new(
            "Example Bank",
            "roshan",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap()
    }

    #[test]
    fn replay_state_survives_restart_and_blocks_replay() {
        let dir = replay_test_dir("restart");
        let path = dir.join("replay.state");
        let mut account = replay_account();
        account.initialize_replay_state(&path).unwrap();
        // State file carries neither the secret nor the code.
        let state = std::fs::read_to_string(&path).unwrap();
        assert!(!state.contains("1234567890") && !state.contains("46119246"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "replay state must be owner-only");
        }
        assert_eq!(
            account.verify_persistent(&path, "46119246", 59, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 1 }
        );
        // Simulated restart: a fresh account (guard reset in
        // memory) must still reject the same code as replay.
        let mut restarted = replay_account();
        assert_eq!(restarted.last_accepted_counter(), None);
        assert_eq!(
            restarted
                .verify_persistent(&path, "46119246", 61, 1)
                .unwrap(),
            VerifyOutcome::Replay { counter: 1 }
        );
        assert_eq!(restarted.last_accepted_counter(), Some(1));
        // A wrong code neither advances nor resets the guard.
        assert_eq!(
            restarted
                .verify_persistent(&path, "00000000", 61, 1)
                .unwrap(),
            VerifyOutcome::Rejected
        );
        // The next period's code still verifies after restart,
        // and then the older code is replay forever.
        let next = restarted.code_at(90).unwrap();
        assert_eq!(
            restarted.verify_persistent(&path, &next, 90, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 3 }
        );
        let mut again = replay_account();
        assert_eq!(
            again.verify_persistent(&path, "46119246", 90, 10).unwrap(),
            VerifyOutcome::Replay { counter: 1 }
        );
        // Re-initializing over existing state is refused.
        assert!(matches!(
            again.initialize_replay_state(&path),
            Err(TotpError::ReplayState(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_state_missing_corrupt_or_foreign_fails_closed() {
        let dir = replay_test_dir("corrupt");
        let path = dir.join("replay.state");
        let mut account = replay_account();
        // Missing state: never silently treated as fresh.
        assert!(matches!(
            account.verify_persistent(&path, "46119246", 59, 1),
            Err(TotpError::ReplayState(_))
        ));
        account.initialize_replay_state(&path).unwrap();
        assert_eq!(
            account.verify_persistent(&path, "46119246", 59, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 1 }
        );
        let good = std::fs::read(&path).unwrap();
        // Tampered counter (rollback attempt), truncation,
        // trailing junk, non-canonical counter, oversized file:
        // all fail closed and leave the file untouched.
        let text = String::from_utf8(good.clone()).unwrap();
        for bad in [
            text.replace("last-accepted=1", "last-accepted=none")
                .into_bytes(),
            text.replace("last-accepted=1", "last-accepted=01")
                .into_bytes(),
            text.replace("last-accepted=1", "last-accepted=+1")
                .into_bytes(),
            good[..good.len() / 2].to_vec(),
            format!("{text}extra=1\n").into_bytes(),
            vec![b'x'; MAX_REPLAY_STATE_LEN + 1],
            Vec::new(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let mut fresh = replay_account();
            assert!(
                matches!(
                    fresh.verify_persistent(&path, "46119246", 59, 1),
                    Err(TotpError::ReplayState(_))
                ),
                "state {:?} must fail closed",
                String::from_utf8_lossy(&bad[..bad.len().min(60)])
            );
            assert_eq!(std::fs::read(&path).unwrap(), bad, "file must be untouched");
        }
        // Foreign account (different binding) and same account
        // with a different secret (MAC mismatch) both refused.
        std::fs::write(&path, &good).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut other = TotpAccount::new(
            "Other Bank",
            "roshan",
            SECRET_SHA256.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        assert!(other.verify_persistent(&path, "46119246", 59, 1).is_err());
        let mut wrong_secret = TotpAccount::new(
            "Example Bank",
            "roshan",
            SECRET_SHA512.to_vec(),
            TotpAlgorithm::Sha256,
            8,
            30,
        )
        .unwrap();
        assert!(wrong_secret
            .verify_persistent(&path, "46119246", 59, 1)
            .is_err());
        // Deleted state after acceptance: fail closed, not reset.
        std::fs::remove_file(&path).unwrap();
        let mut fresh = replay_account();
        assert!(fresh.verify_persistent(&path, "46119246", 59, 1).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn replay_state_symlink_fifo_and_lock_refused() {
        let dir = replay_test_dir("links");
        let path = dir.join("replay.state");
        let mut account = replay_account();
        account.initialize_replay_state(&path).unwrap();
        let good = std::fs::read(&path).unwrap();
        // Symlink at the state path is never followed.
        let target = dir.join("target.state");
        std::fs::write(&target, &good).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(account.verify_persistent(&path, "46119246", 59, 1).is_err());
        assert!(account.initialize_replay_state(&path).is_err());
        // FIFO must not hang the verifier.
        std::fs::remove_file(&path).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(account.verify_persistent(&path, "46119246", 59, 1).is_err());
        std::fs::remove_file(&path).unwrap();
        // A held (or stale) lock fails closed; removing it
        // restores verification.
        std::fs::write(&path, &good).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::create_dir(dir.join("replay.state.lock")).unwrap();
        assert!(account.verify_persistent(&path, "46119246", 59, 1).is_err());
        std::fs::remove_dir(dir.join("replay.state.lock")).unwrap();
        assert_eq!(
            account.verify_persistent(&path, "46119246", 59, 1).unwrap(),
            VerifyOutcome::Accepted { counter: 1 }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_last_accepted_counter_only_moves_forward() {
        let mut account = replay_account();
        account.restore_last_accepted_counter(Some(5)).unwrap();
        assert_eq!(account.last_accepted_counter(), Some(5));
        assert!(account.restore_last_accepted_counter(Some(4)).is_err());
        assert!(account.restore_last_accepted_counter(None).is_err());
        account.restore_last_accepted_counter(Some(5)).unwrap();
        account.restore_last_accepted_counter(Some(6)).unwrap();
        assert_eq!(account.last_accepted_counter(), Some(6));
    }

    #[test]
    fn proof25_base32_padding_and_otpauth_issuer_exact() {
        assert_eq!(base32_decode("MY======").unwrap(), b"f");
        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
        assert_eq!(base32_decode("MZXW6YQ=").unwrap(), b"foob");
        for bad in ["MY=", "MY====", "MY=======", "MZXW6YQ======", "MZXW6YQ=="] {
            assert!(base32_decode(bad).is_err(), "{bad:?}");
        }
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for uri in [
            format!("otpauth://totp/Bank:alice?secret={secret}&issuer="),
            format!("otpauth://totp/Bank:alice?secret={secret}&issuer=%20"),
            format!("otpauth://totp/%20:alice?secret={secret}"),
            format!("otpauth://totp/Bank:alice?secret={secret}&issuer=Other"),
        ] {
            assert!(TotpAccount::from_otpauth_uri(&uri).is_err(), "{uri}");
        }
        let ok = TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={secret}&issuer=Bank"
        ))
        .unwrap();
        assert_eq!(ok.issuer, "Bank");
    }

    #[test]
    fn proof26_whitespace_padded_binding_names_refused() {
        // Issuer/account are replay/throttle binding identity.
        // Padding must not create a second spelling of the same
        // identity (or silently trim into it at verify time).
        for (issuer, account) in [
            (" Bank", "alice"),
            ("Bank ", "alice"),
            ("Bank", " alice"),
            ("Bank", "alice "),
        ] {
            assert!(
                TotpAccount::new(issuer, account, vec![7u8; 20], TotpAlgorithm::Sha256, 6, 30)
                    .is_err(),
                "{issuer:?}/{account:?}"
            );
        }
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert!(TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/alice?secret={secret}&issuer=%20Bank%20"
        ))
        .is_err());
    }

    #[test]
    fn proof29_otpauth_roundtrip_encoded_keys_label_padding_format_chars() {
        // Empty-issuer account must round-trip through its own URI.
        let acct =
            TotpAccount::new("", "alice", vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).unwrap();
        let reparsed = TotpAccount::from_otpauth_uri(&acct.to_otpauth_uri()).unwrap();
        assert_eq!(reparsed.issuer, "");
        assert_eq!(reparsed.account, "alice");
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        // Percent-encoded parameter names are the same parameters:
        // ignoring them enrolls defaults the issuer did not intend.
        let enc = TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={secret}&issuer=Bank&%64igits=8&period=60"
        ))
        .unwrap();
        assert_eq!(enc.digits, 8);
        assert_eq!(enc.period_secs, 60);
        // Encoded duplicate of a plain key is still a duplicate.
        assert!(TotpAccount::from_otpauth_uri(&format!(
            "otpauth://totp/Bank:alice?secret={secret}&digits=6&%64igits=8"
        ))
        .is_err());
        // Label padding must not silently trim into the binding identity.
        for uri in [
            format!("otpauth://totp/%20Bank:alice?secret={secret}"),
            format!("otpauth://totp/Bank%20:alice?secret={secret}"),
            format!("otpauth://totp/Bank:%20alice?secret={secret}"),
            format!("otpauth://totp/Bank:alice%20?secret={secret}"),
            format!("otpauth://totp/%20alice?secret={secret}"),
        ] {
            assert!(TotpAccount::from_otpauth_uri(&uri).is_err(), "{uri}");
        }
        // Bidi isolates / format / tag chars are display-spoofing in
        // issuer/account, same list the vault enforces.
        for bad in [
            "\u{2066}Bank",
            "Bank\u{2069}",
            "\u{061c}Bank",
            "Bank\u{00ad}",
            "\u{180e}Bank",
            "Bank\u{fe0f}",
            "Bank\u{e0020}",
        ] {
            assert!(
                TotpAccount::new(bad, "alice", vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
            assert!(
                TotpAccount::new("Bank", bad, vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    #[test]
    fn proof87_extended_format_identity_refused() {
        for bad in [
            "Ba\u{034f}nk",
            "Bank\u{17b4}",
            "Bank\u{2800}",
            "Bank\u{3164}",
            "Bank\u{ffa0}",
            "Bank\u{fffc}",
        ] {
            assert!(
                TotpAccount::new(bad, "alice", vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
            assert!(
                TotpAccount::new("Bank", bad, vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod proof111_tests {
    use super::*;

    #[test]
    fn proof111_issuer_account_canonical_extra_format_set_pin() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            let bad = format!("Ba{c}nk");
            assert!(
                TotpAccount::new(&bad, "alice", vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "issuer {c:?}"
            );
            assert!(
                TotpAccount::new("Bank", &bad, vec![7u8; 20], TotpAlgorithm::Sha1, 6, 30).is_err(),
                "account {c:?}"
            );
        }
    }
}
