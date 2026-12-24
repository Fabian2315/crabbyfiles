//! Nearby-sharing protocol core (Android Quick Share-style), std only.
//!
//! Layers: device identity, mDNS/DNS-SD discovery packets (pure encode/decode),
//! PIN pairing, and an encrypted TCP transfer.
//!
//! Transport security (protocol v3): a SPAKE2-style PAKE over
//! ristretto255 runs first, then a Noise-style `XXpsk0` handshake
//! (`Noise_XXpsk0_25519_ChaChaPoly_SHA256` symmetric state, our own
//! framing) with the PAKE output as the PSK. Both sides prove
//! possession of a long-term static X25519 key (sent encrypted,
//! XX-style), ephemeral keys give forward secrecy, the transcript
//! hash `h` authenticates every handshake byte, and a wrong PIN
//! fails key confirmation before any file metadata is exchanged.
//! After `Split()`, every frame payload is ChaCha20-Poly1305-sealed
//! with a per-direction counter nonce and the frame header as AAD.
//! Every frame starts with a protocol-version byte; v1 (plaintext)
//! and v2 peers are rejected — accepting v2 would re-open the
//! offline PIN-guessing hole the PAKE closes, so there is no
//! downgrade path. Per-file SHA-256 verification is kept as a
//! second integrity layer.
//!
//! PAKE design (own composition, honestly labeled): the protocol
//! shape follows RFC 9382 (SPAKE2) — `pA = x*G + w*M`,
//! `pB = y*G + w*N`, `K = x*(pB - w*N) = y*(pA - w*M)`, transcript
//! `TT` binding roles, shares, `K`, and `w`, `Ke || Ka = SHA-512(TT)`,
//! explicit key confirmation tags under `Ka`, and `Ke` fed through
//! HKDF-SHA256 as the Noise PSK. The group is ristretto255
//! (RFC 9496, prime order, cofactor 1) instead of an RFC 9382
//! ciphersuite group; `M`/`N` are nothing-up-my-sleeve points
//! derived by hashing fixed domain strings to the group
//! ([`spake2_m`]/[`spake2_n`], encodings pinned by test). Group
//! arithmetic is `curve25519-dalek` (already in the tree as the
//! x25519/ed25519 backend) behind `foundation::crypto`; hashes,
//! HMAC, HKDF, and the AEAD are RustCrypto. What is *ours* and
//! unaudited is the composition: framing, transcript encoding,
//! confirmation tags, and the PAKE-to-Noise binding. No audited
//! pure-Rust PAKE crate is adopted; this closes the offline
//! dictionary attack against a captured handshake (a passive
//! capture gives no PIN test: checking a guess requires solving
//! the ristretto255 Diffie-Hellman problem or interacting online,
//! one guess per connection), but it has not had external
//! cryptographic review.
//!
//! Honest limits: a 6-digit PIN is still low-entropy *online*.
//! [`PinGuard`] bounds that in core: the PIN expires after
//! [`PIN_TTL_SECS`], and [`PIN_MAX_ATTEMPTS`] failed handshakes
//! lock pairing for [`PIN_LOCKOUT_SECS`], after which the PIN
//! rotates. The password scalar `w` is derived with iterated
//! SHA-256 (50k rounds), not a memory-hard function — RFC 9382
//! recommends an MHF; none is in the audited dependency tree, and
//! in a PAKE the stretching only raises the per-online-guess cost,
//! it is not what stops offline guessing. The receiver accept
//! prompt remains the final gate. The pairing QR carries a
//! high-entropy, expiring pairing token instead of the PIN (see
//! [`PairingInfo`]); the token runs through the same PAKE (the
//! initiator declares PIN-vs-token in the clear so the responder
//! picks the right secret — that reveals only which credential
//! type is in use). A QR photo is a credential until the token
//! rotates and must be treated like one.
//!
//! Trusted devices (TOFU): after a user accepts a transfer, the sender's
//! static key is pinned in a persisted [`TrustStore`]. Later transfers from
//! the same key are recognized (and can auto-accept if the user opted in
//! per device); the same device *name* presenting a *different* key is a
//! [`TrustAssessment::KeyMismatch`] and must be warned about loudly —
//! either the peer reinstalled or someone is impersonating it. A pairing
//! QR code ([`pairing_payload`], rendered with `crate::qr`) carries the
//! rendezvous data (name, fingerprint, address, pairing token) for
//! first contact.
//!
//! Transfers report progress and support in-session pause/resume/cancel
//! via [`TransferControl`]: pausing stops chunk flow (the peer sees TCP
//! backpressure), resuming continues the same encrypted session. There is
//! no resume-after-disconnect yet; a dropped connection restarts the
//! transfer and partial outputs are deleted.

use crate::sha256::Sha256;
use foundation::crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, hkdf_sha256, hmac_sha256,
    sha256 as sha256_once, sha512, x25519, x25519_base, RistrettoPoint,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SERVICE_TYPE: &str = "_crabby-share._tcp.local";
/// Wire protocol version, the first byte of every frame. v1 was
/// plaintext and v2 mixed the stretched PIN directly as the Noise
/// PSK (offline-guessable from a capture); neither is accepted.
pub const PROTOCOL_VERSION: u8 = 3;
const MAGIC: &[u8; 6] = b"CRABY3";
const CHUNK_SIZE: usize = 64 * 1024;
const MAX_FRAME: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub enum NearbyError {
    Io(io::Error),
    Invalid(&'static str),
    /// Handshake failed: wrong PIN, tampered handshake bytes, a small-order
    /// peer key, or an old (v1/v2) peer. Deliberately undifferentiated
    /// on the wire.
    Handshake(&'static str),
    Rejected,
    HashMismatch(String),
    /// Cancelled locally via [`TransferControl::cancel`].
    Cancelled,
}
impl fmt::Display for NearbyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Invalid(m) => write!(f, "invalid packet: {m}"),
            Self::Handshake(m) => write!(f, "handshake failed: {m}"),
            Self::Rejected => write!(f, "transfer rejected by receiver"),
            Self::HashMismatch(n) => write!(f, "sha-256 mismatch for {n}"),
            Self::Cancelled => write!(f, "transfer cancelled"),
        }
    }
}
impl std::error::Error for NearbyError {}
impl From<io::Error> for NearbyError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
pub type Result<T> = std::result::Result<T, NearbyError>;

/// Fill from the OS RNG (foundation: /dev/urandom, BCryptGenRandom on
/// Windows). Keys and PINs must never come from a weak fallback, so failure
/// is an error, not a silent downgrade.
fn random_bytes(out: &mut [u8]) -> Result<()> {
    foundation::tls::fill_random(out)
        .map_err(|_| NearbyError::Handshake("OS randomness unavailable"))
}

/// Control / bidi / zero-width format characters have no place in a
/// device name, platform, file name, or pairing field: they let a
/// peer spoof the accept prompt (e.g. U+202E reversing a name).
fn has_control_or_format(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || (c as u32 & 0xffff) >= 0xfffe
            || matches!(
                c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                    | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                    | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                    | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
            )
    })
}

fn valid_display_field(s: &str, max_bytes: usize) -> bool {
    !s.is_empty() && s.len() <= max_bytes && s.trim() == s && !has_control_or_format(s)
}

fn valid_fingerprint(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            part.len() == 4
                && part
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

// ---------- Device identity ----------
/// Long-term static X25519 keypair. The public key is the device's stable
/// identity across sessions when the secret is persisted (see
/// [`LocalIdentity::load_or_create`]); the fingerprint shown to users is
/// derived from it.
#[derive(Clone)]
pub struct StaticKeypair {
    secret: [u8; 32],
    public: [u8; 32],
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the secret.
        write!(f, "StaticKeypair({})", self.fingerprint())
    }
}

impl StaticKeypair {
    pub fn generate() -> Result<Self> {
        let mut secret = [0u8; 32];
        random_bytes(&mut secret)?;
        Ok(Self::from_secret(secret))
    }

    pub fn from_secret(secret: [u8; 32]) -> Self {
        let public = x25519_base(&secret);
        Self { secret, public }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Raw secret, for persistence by the owner only.
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret
    }

    /// Short human-comparable fingerprint of the public key, e.g.
    /// "3f9a-c41d-77e0-1b2c". Stable for a given keypair.
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.public)
    }
}

fn fingerprint_of(public_key: &[u8; 32]) -> String {
    let digest = sha256_once(public_key);
    format!(
        "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    )
}

/// Public device identity: what discovery announces and what the peer
/// learns (authenticated) during the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub id: [u8; 16],
    pub name: String,
    pub platform: String,
    pub public_key: [u8; 32],
}
impl DeviceIdentity {
    pub fn new(name: &str, public_key: [u8; 32]) -> Self {
        // The id is derived from the static key so discovery, the handshake
        // and the fingerprint all name the same device across restarts.
        let digest = sha256_once(&public_key);
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Self {
            id,
            name: name.to_string(),
            platform: std::env::consts::OS.to_string(),
            public_key,
        }
    }
    pub fn id_hex(&self) -> String {
        self.id.iter().map(|b| format!("{b:02x}")).collect()
    }
    /// Fingerprint of the static public key; see [`StaticKeypair::fingerprint`].
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.public_key)
    }
}

/// This device: public identity plus the static secret that proves it.
#[derive(Clone, Debug)]
pub struct LocalIdentity {
    pub device: DeviceIdentity,
    pub keypair: StaticKeypair,
}

impl LocalIdentity {
    /// Fresh ephemeral identity (new fingerprint every call).
    pub fn generate(name: &str) -> Result<Self> {
        let keypair = StaticKeypair::generate()?;
        Ok(Self::from_keypair(name, keypair))
    }

    pub fn from_keypair(name: &str, keypair: StaticKeypair) -> Self {
        Self {
            device: DeviceIdentity::new(name, keypair.public_key()),
            keypair,
        }
    }

    /// Load the persisted static secret (hex) from `path`, creating and
    /// storing a new one (owner-only permissions on Unix) if absent, so
    /// the device fingerprint is stable across restarts.
    pub fn load_or_create(name: &str, path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => {
                // Exactly as written: 64 lowercase hex + newline. A
                // corrupt store is an error, never a silent rotation
                // to a new identity (which would break every pin).
                let secret = text
                    .strip_suffix('\n')
                    .filter(|hex| {
                        hex.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    })
                    .and_then(parse_hex32)
                    .filter(|secret| *secret != [0u8; 32])
                    .ok_or(NearbyError::Invalid("stored nearby identity is corrupt"))?;
                return Ok(Self::from_keypair(name, StaticKeypair::from_secret(secret)));
            }
            // Only a genuinely absent file mints a new identity.
            // Permission errors, invalid UTF-8, a dangling symlink:
            // overwriting would destroy or redirect the identity.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(path).is_err() => {}
            Err(e) => return Err(NearbyError::Io(e)),
        }
        let identity = Self::generate(name)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let hex: String = identity
            .keypair
            .secret_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        write_secret_file(path, format!("{hex}\n").as_bytes())?;
        Ok(identity)
    }

    pub fn fingerprint(&self) -> String {
        self.keypair.fingerprint()
    }
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<()> {
    // create_new: never truncate through a pre-planted symlink or
    // clobber an existing file; callers pick a fresh path.
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    Ok(())
}

// ---------- Trusted devices (TOFU) ----------

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A device whose static key the user has pinned after a first accepted
/// transfer (trust on first use).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedDevice {
    pub name: String,
    pub platform: String,
    pub public_key: [u8; 32],
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    /// Skip the accept prompt for this device (user opt-in per device).
    pub auto_accept: bool,
}
impl TrustedDevice {
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.public_key)
    }
}

/// How a presented identity relates to the trust store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustAssessment {
    /// Never seen: first contact, PIN + accept prompt decide.
    Unknown,
    /// Exact static-key match with a pinned device.
    Trusted { auto_accept: bool },
    /// A pinned device with this name exists but presents a different
    /// key: reinstall or impersonation. Warn; never auto-accept.
    KeyMismatch {
        known_fingerprint: String,
        presented_fingerprint: String,
    },
}

/// Persisted set of trusted devices. File format (own, line-based):
/// a header line, then one tab-separated device per line with
/// percent-escaped name/platform. Only public keys are stored.
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    path: Option<PathBuf>,
    devices: Vec<TrustedDevice>,
}

fn escape_field(s: &str) -> String {
    // Char-wise: byte-wise `b as char` corrupted every
    // non-ASCII name (é -> Ã©) on save.
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '%' | '\t' | '\n' | '\r' => out.push_str(&format!("%{:02X}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}
/// Strict inverse of [`escape_field`] for the trust store:
/// only the canonical codes it emits (`%25`/`%09`/`%0A`/`%0D`)
/// decode. `%2F`, lowercase `%0a`, or a stray `%` is a line
/// this writer did not produce; decoding it would rewrite a
/// trusted device's name/platform identity.
fn unescape_field_strict(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            match (chars.next(), chars.next()) {
                (Some('2'), Some('5')) => out.push('%'),
                (Some('0'), Some('9')) => out.push('\t'),
                (Some('0'), Some('A')) => out.push('\n'),
                (Some('0'), Some('D')) => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}
/// Canonical u64 as written: digits, no sign/leading zeros.
fn parse_u64_canonical(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}
fn hex32(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

impl TrustStore {
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Load from `path`; a missing file is an empty store bound to that
    /// path. Malformed lines are skipped, never fatal.
    pub fn load(path: &Path) -> Result<Self> {
        let mut store = Self {
            path: Some(path.to_path_buf()),
            devices: Vec::new(),
        };
        // Bounded read: an oversized/foreign file mints no trust.
        match fs::metadata(path) {
            Ok(meta) if meta.len() > 1_048_576 => return Ok(store),
            _ => {}
        }
        let Ok(text) = fs::read_to_string(path) else {
            return Ok(store);
        };
        let mut lines = text.lines();
        // A foreign/absent header mints no trusted devices.
        if lines.next() != Some("crabby-trusted-devices v1") {
            return Ok(store);
        }
        for line in lines {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 6 {
                continue;
            }
            // Canonical key hex exactly as written (lowercase).
            if !fields[0]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                continue;
            }
            let Some(public_key) = parse_hex32(fields[0]) else {
                continue;
            };
            // Exactly as written: 0/1 auto-accept, canonical
            // timestamps, canonical escapes, one row per key
            // (a duplicate would shadow in assess()).
            let auto_accept = match fields[1] {
                "0" => false,
                "1" => true,
                _ => continue,
            };
            let (Some(first_seen_unix), Some(last_seen_unix)) = (
                parse_u64_canonical(fields[2]),
                parse_u64_canonical(fields[3]),
            ) else {
                continue;
            };
            let (Some(name), Some(platform)) = (
                unescape_field_strict(fields[4]),
                unescape_field_strict(fields[5]),
            ) else {
                continue;
            };
            if first_seen_unix > last_seen_unix
                || !valid_display_field(&name, 128)
                || !valid_display_field(&platform, 64)
                || store.devices.len() >= 1024
                || store
                    .devices
                    .iter()
                    .any(|d| d.public_key == public_key || d.name.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            store.devices.push(TrustedDevice {
                public_key,
                auto_accept,
                first_seen_unix,
                last_seen_unix,
                name,
                platform,
            });
        }
        Ok(store)
    }

    /// Atomically persist (temp file + rename). No-op for in-memory stores.
    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut text = String::from("crabby-trusted-devices v1\n");
        for d in &self.devices {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\n",
                hex32(&d.public_key),
                u8::from(d.auto_accept),
                d.first_seen_unix,
                d.last_seen_unix,
                escape_field(&d.name),
                escape_field(&d.platform),
            ));
        }
        // Unpredictable create_new temp name: a pre-planted
        // `<path>.tmp` symlink must not redirect the write.
        let mut suffix = [0u8; 8];
        random_bytes(&mut suffix)?;
        let tmp = path.with_extension(format!(
            "tmp-{}",
            suffix
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        let result = write_secret_file(&tmp, text.as_bytes())
            .and_then(|()| fs::rename(&tmp, path).map_err(NearbyError::from));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    pub fn devices(&self) -> &[TrustedDevice] {
        &self.devices
    }

    pub fn assess(&self, identity: &DeviceIdentity) -> TrustAssessment {
        if let Some(d) = self
            .devices
            .iter()
            .find(|d| d.public_key == identity.public_key)
        {
            return TrustAssessment::Trusted {
                auto_accept: d.auto_accept,
            };
        }
        if let Some(d) = self
            .devices
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(&identity.name))
        {
            return TrustAssessment::KeyMismatch {
                known_fingerprint: d.fingerprint(),
                presented_fingerprint: identity.fingerprint(),
            };
        }
        TrustAssessment::Unknown
    }

    /// Assess a discovery announcement (name + fingerprint, no key yet).
    pub fn assess_discovered(&self, name: &str, fingerprint: &str) -> TrustAssessment {
        if let Some(d) = self.devices.iter().find(|d| d.fingerprint() == fingerprint) {
            return TrustAssessment::Trusted {
                auto_accept: d.auto_accept,
            };
        }
        if let Some(d) = self
            .devices
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name))
        {
            return TrustAssessment::KeyMismatch {
                known_fingerprint: d.fingerprint(),
                presented_fingerprint: fingerprint.to_string(),
            };
        }
        TrustAssessment::Unknown
    }

    /// Pin (or refresh) a device after the user accepted it. If a device
    /// with the same name but a different key was pinned, it is replaced —
    /// callers must only do this after the mismatch warning was accepted.
    /// Preserves the existing auto-accept choice unless `auto_accept` is
    /// explicitly `Some`.
    pub fn trust(&mut self, identity: &DeviceIdentity, auto_accept: Option<bool>) -> Result<()> {
        let now = now_unix();
        if let Some(d) = self
            .devices
            .iter_mut()
            .find(|d| d.public_key == identity.public_key)
        {
            d.name = identity.name.clone();
            d.platform = identity.platform.clone();
            d.last_seen_unix = now;
            if let Some(auto) = auto_accept {
                d.auto_accept = auto;
            }
        } else {
            self.devices
                .retain(|d| !d.name.eq_ignore_ascii_case(&identity.name));
            self.devices.push(TrustedDevice {
                name: identity.name.clone(),
                platform: identity.platform.clone(),
                public_key: identity.public_key,
                first_seen_unix: now,
                last_seen_unix: now,
                auto_accept: auto_accept.unwrap_or(false),
            });
        }
        self.save()
    }

    pub fn remove(&mut self, public_key: &[u8; 32]) -> Result<bool> {
        let before = self.devices.len();
        self.devices.retain(|d| &d.public_key != public_key);
        let removed = self.devices.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn set_auto_accept(&mut self, public_key: &[u8; 32], auto: bool) -> Result<bool> {
        let Some(d) = self
            .devices
            .iter_mut()
            .find(|d| &d.public_key == public_key)
        else {
            return Ok(false);
        };
        d.auto_accept = auto;
        self.save()?;
        Ok(true)
    }
}

// ---------- Pairing payload (QR) ----------

/// Rendezvous data carried by the pairing QR code. The fingerprint
/// lets the sender verify the handshake peer is the device whose
/// code was scanned. New payloads carry `token` (a high-entropy,
/// expiring pairing token from [`PinGuard`]) instead of the PIN;
/// `pin` is only populated when parsing legacy payloads that still
/// embed the 6-digit PIN. Either way the QR is a credential until
/// the guard rotates — do not share screenshots of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingInfo {
    pub name: String,
    pub fingerprint: String,
    /// Legacy PIN payloads only; empty in token payloads.
    pub pin: String,
    /// High-entropy pairing token (`ct1_…`); preferred over `pin`.
    pub token: Option<String>,
    pub addr: Option<String>,
}

impl PairingInfo {
    /// The secret the sender feeds to the handshake PSK.
    pub fn secret(&self) -> &str {
        self.token.as_deref().unwrap_or(&self.pin)
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
/// Strict inverse of [`percent_encode`]: raw bytes only from its
/// unreserved set, escapes only canonical uppercase `%XX` of a
/// byte it would escape, valid UTF-8 out. `+`, lowercase escapes,
/// `%41`-style escaped unreserved bytes, and lossy UTF-8 are
/// payloads this writer did not produce.
fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' => {
                out.push(bytes[i]);
                i += 1;
            }
            b'%' => {
                let hex = s.get(i + 1..i + 3)?;
                if !hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
                {
                    return None;
                }
                let v = u8::from_str_radix(hex, 16).ok()?;
                if matches!(v, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':')
                {
                    return None;
                }
                out.push(v);
                i += 3;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}

fn valid_pairing_addr(addr: &str) -> bool {
    // host:port as emitted (LAN IPv4 or hostname), canonical port.
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    if host.is_empty()
        || host.len() > 253
        || host.starts_with(['.', '-'])
        || host.ends_with(['.', '-'])
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || host.contains("..")
    {
        return false;
    }
    // A dotted-quad-looking host must be a real IPv4 address.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') && host.parse::<Ipv4Addr>().is_err() {
        return false;
    }
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && !(port.len() > 1 && port.starts_with('0'))
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

pub fn pairing_payload(info: &PairingInfo) -> String {
    // Token payloads deliberately omit the PIN. Legacy PIN payloads
    // are still emitted when no token is set (old receivers), and
    // still parsed below.
    let secret = match &info.token {
        Some(token) => format!("tok={}", percent_encode(token)),
        None => format!("pin={}", percent_encode(&info.pin)),
    };
    let mut out = format!(
        "crabby-share://pair?v={PROTOCOL_VERSION}&name={}&fp={}&{secret}",
        percent_encode(&info.name),
        percent_encode(&info.fingerprint),
    );
    if let Some(addr) = &info.addr {
        out.push_str(&format!("&addr={}", percent_encode(addr)));
    }
    out
}

pub fn parse_pairing_payload(text: &str) -> Option<PairingInfo> {
    // A pairing payload is a credential plus the fingerprint the
    // sender verifies against: parse it exactly as emitted.
    // Duplicate/unknown keys, a missing or downgraded version,
    // both secrets at once, or non-canonical fields are refused
    // rather than letting an appended pair override an earlier
    // fingerprint, secret, or address.
    if text.len() > 1024 {
        return None;
    }
    let query = text
        .strip_prefix("crabby-share://pair?")
        .or_else(|| text.strip_prefix("unify-share://pair?"))?;
    let mut info = PairingInfo {
        name: String::new(),
        fingerprint: String::new(),
        pin: String::new(),
        token: None,
        addr: None,
    };
    let mut seen: Vec<&str> = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if seen.contains(&key) {
            return None;
        }
        seen.push(key);
        match key {
            "v" if value == PROTOCOL_VERSION.to_string() => {}
            "name" => info.name = percent_decode(value)?,
            "fp" => info.fingerprint = percent_decode(value)?,
            "pin" => info.pin = percent_decode(value)?,
            "tok" => info.token = Some(percent_decode(value)?),
            "addr" => info.addr = Some(percent_decode(value)?),
            _ => return None,
        }
    }
    if !seen.contains(&"v") || !seen.contains(&"name") || !seen.contains(&"fp") {
        return None;
    }
    let secret_ok = match (&info.token, info.pin.is_empty()) {
        (Some(token), true) => token.strip_prefix("ct1_").is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        (None, false) => info.pin.len() == 6 && info.pin.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    };
    if !secret_ok
        || !valid_display_field(&info.name, 128)
        || !valid_fingerprint(&info.fingerprint)
        || info.addr.as_deref().is_some_and(|a| !valid_pairing_addr(a))
    {
        return None;
    }
    Some(info)
}

// ---------- Transfer progress / pause / resume / cancel ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferState {
    Running,
    Paused,
    Cancelled,
    Done,
    Failed,
}

#[derive(Clone, Debug)]
pub struct TransferProgress {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: usize,
    pub files_total: usize,
    pub current_file: String,
    pub state: TransferState,
}
impl TransferProgress {
    pub fn fraction(&self) -> f32 {
        if self.bytes_total == 0 {
            return if self.state == TransferState::Done {
                1.0
            } else {
                0.0
            };
        }
        (self.bytes_done as f64 / self.bytes_total as f64).clamp(0.0, 1.0) as f32
    }
}

/// Shared handle the UI uses to observe and control a running transfer.
/// Pause stops chunk flow in-session (peer sees backpressure); resume
/// continues the same encrypted session; cancel aborts and partial
/// outputs are removed by the receiver.
pub struct TransferControl {
    state: AtomicU8, // 0 running, 1 paused, 2 cancelled, 3 done, 4 failed
    bytes_done: AtomicU64,
    bytes_total: AtomicU64,
    files_done: AtomicUsize,
    files_total: AtomicUsize,
    current_file: Mutex<String>,
    /// Held by the sender for the duration of one chunk send.
    /// `pause()` acquires it after flipping state, so when pause
    /// returns no chunk is in flight and progress is truly frozen
    /// (previously a chunk encrypted/sent during pause could land
    /// after the caller sampled progress).
    chunk_gate: Mutex<()>,
}
impl Default for TransferControl {
    fn default() -> Self {
        Self::new()
    }
}
impl TransferControl {
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
            bytes_done: AtomicU64::new(0),
            bytes_total: AtomicU64::new(0),
            files_done: AtomicUsize::new(0),
            files_total: AtomicUsize::new(0),
            current_file: Mutex::new(String::new()),
            chunk_gate: Mutex::new(()),
        }
    }
    pub fn pause(&self) {
        let _ = self
            .state
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst);
        // Wait out any in-flight chunk so progress is frozen on return.
        let _gate = self.chunk_gate.lock().unwrap();
    }
    pub fn resume(&self) {
        let _ = self
            .state
            .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
    pub fn cancel(&self) {
        self.state.store(2, Ordering::SeqCst);
    }
    pub fn state(&self) -> TransferState {
        match self.state.load(Ordering::SeqCst) {
            1 => TransferState::Paused,
            2 => TransferState::Cancelled,
            3 => TransferState::Done,
            4 => TransferState::Failed,
            _ => TransferState::Running,
        }
    }
    pub fn progress(&self) -> TransferProgress {
        TransferProgress {
            bytes_done: self.bytes_done.load(Ordering::SeqCst),
            bytes_total: self.bytes_total.load(Ordering::SeqCst),
            files_done: self.files_done.load(Ordering::SeqCst),
            files_total: self.files_total.load(Ordering::SeqCst),
            current_file: self.current_file.lock().unwrap().clone(),
            state: self.state(),
        }
    }
    pub(crate) fn set_totals(&self, bytes: u64, files: usize) {
        self.bytes_total.store(bytes, Ordering::SeqCst);
        self.files_total.store(files, Ordering::SeqCst);
    }
    pub(crate) fn set_current(&self, name: &str) {
        *self.current_file.lock().unwrap() = name.to_string();
    }
    pub(crate) fn add_bytes(&self, n: u64) {
        self.bytes_done.fetch_add(n, Ordering::SeqCst);
    }
    pub(crate) fn file_done(&self) {
        self.files_done.fetch_add(1, Ordering::SeqCst);
    }
    pub(crate) fn finish(&self, ok: bool) {
        if self.state() != TransferState::Cancelled {
            self.state.store(if ok { 3 } else { 4 }, Ordering::SeqCst);
        }
    }
    /// Acquire the per-chunk send permit, blocking while paused.
    /// The returned guard must be held across the chunk send and
    /// the progress update, then dropped before the next chunk.
    pub(crate) fn begin_chunk(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        loop {
            let gate = self.chunk_gate.lock().unwrap();
            match self.state() {
                TransferState::Paused => {
                    drop(gate);
                    std::thread::sleep(Duration::from_millis(25));
                }
                TransferState::Cancelled => return Err(NearbyError::Cancelled),
                _ => return Ok(gate),
            }
        }
    }
    /// Block while paused; error if cancelled. Called between chunks.
    pub(crate) fn wait_if_paused(&self) -> Result<()> {
        loop {
            match self.state() {
                TransferState::Paused => std::thread::sleep(Duration::from_millis(25)),
                TransferState::Cancelled => return Err(NearbyError::Cancelled),
                _ => return Ok(()),
            }
        }
    }
}

// ---------- PIN pairing ----------
pub fn generate_pin() -> String {
    let mut b = [0u8; 4];
    // A PIN from a weak fallback would be worse than crashing; the OS RNG
    // failing is not a recoverable state for pairing.
    random_bytes(&mut b).expect("OS randomness unavailable");
    // Rejection-free modulo bias is ~2^-22 here; irrelevant for a PIN.
    format!("{:06}", u32::from_le_bytes(b) % 1_000_000)
}

/// Derive the 6-digit PIN both sides display from a shared secret + counter,
/// so a user can visually confirm they are pairing with the right device.
pub fn derive_pin(secret: &[u8], counter: u64) -> String {
    let mut h = Sha256::new();
    h.update(secret);
    h.update(&counter.to_be_bytes());
    let digest = h.finalize();
    let v = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    format!("{:06}", v % 1_000_000)
}

pub fn verify_pin(expected: &str, presented: &str) -> bool {
    if expected.is_empty() || expected.len() != presented.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(presented.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Which pairing secret the initiator is using. Declared in the
/// clear in the first PAKE frame so the responder (which holds
/// both the PIN and the QR token) runs the PAKE with the matching
/// secret; with a PAKE there is no trial-decryption to discover
/// it. Reveals only the credential type, never the secret.
pub const SECRET_KIND_PIN: u8 = 0;
pub const SECRET_KIND_TOKEN: u8 = 1;

pub fn secret_kind(secret: &str) -> u8 {
    if secret.starts_with("ct1_") {
        SECRET_KIND_TOKEN
    } else {
        SECRET_KIND_PIN
    }
}

/// Reject pairing secrets that would silently weaken the PAKE: an
/// empty/oversized PIN, or a `ct1_`-prefixed string that is not a
/// full 128-bit token from [`generate_pairing_token`] (such a
/// string would skip the PIN stretching on the assumption it is
/// high-entropy, so a short `ct1_x` must never be accepted as a
/// token). PINs are not forced to 6 digits here — the guard/UI
/// generate those — but they must be present and bounded.
fn validate_pairing_secret(secret: &str) -> Result<()> {
    if secret_kind(secret) == SECRET_KIND_TOKEN {
        // Canonical lowercase hex exactly as generated: an
        // uppercase token would derive a different scalar than
        // the responder's, so refuse it instead of failing PAKE.
        let hex = &secret[4..];
        if hex.len() != 32
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(NearbyError::Handshake("malformed pairing token"));
        }
    } else if secret.is_empty()
        || secret.len() > 64
        || secret.trim() != secret
        || has_control_or_format(secret)
    {
        return Err(NearbyError::Handshake("malformed pairing PIN"));
    }
    Ok(())
}

/// Derive the PAKE password scalar input `w` (64 wide bytes,
/// reduced mod the group order inside foundation) from the
/// pairing secret. A 6-digit PIN first gets iterated SHA-256 —
/// in a PAKE this only raises the cost of each *online* guess
/// (offline guessing is already prevented by the protocol); it
/// is not a memory-hard function, see the module docs. A `ct1_`
/// pairing token is already high-entropy and is hashed directly.
/// The kind byte domain-separates PIN and token scalars even if
/// the strings could collide.
fn pake_w_wide(secret: &str) -> [u8; 64] {
    let kind = secret_kind(secret);
    let material: Vec<u8> = if kind == SECRET_KIND_TOKEN {
        secret.as_bytes().to_vec()
    } else {
        let mut state = sha256_once(
            &[
                b"crabby-nearby-pin-stretch-v3:".as_slice(),
                secret.as_bytes(),
            ]
            .concat(),
        );
        for _ in 0..50_000 {
            let mut h = Sha256::new();
            h.update(&state);
            h.update(secret.as_bytes());
            state = h.finalize();
        }
        state.to_vec()
    };
    let mut input = Vec::with_capacity(32 + material.len());
    input.extend_from_slice(b"crabby-nearby-spake2-w-v3:");
    input.push(kind);
    input.extend_from_slice(&material);
    sha512(&input)
}

/// Seconds a receiver PIN/token pair stays valid before rotation.
pub const PIN_TTL_SECS: u64 = 600;
/// Failed handshakes tolerated before pairing locks out.
pub const PIN_MAX_ATTEMPTS: u32 = 5;
/// Seconds pairing stays locked after too many failures; the PIN
/// and token rotate when the lockout ends.
pub const PIN_LOCKOUT_SECS: u64 = 300;

/// Generate a high-entropy pairing token for the QR code
/// (`ct1_` + 128 bits hex). Unlike the PIN it is not guessable
/// online or offline; it expires and rotates with the guard.
pub fn generate_pairing_token() -> String {
    let mut b = [0u8; 16];
    random_bytes(&mut b).expect("OS randomness unavailable");
    let mut out = String::from("ct1_");
    for byte in b {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Receiver-side PIN lifecycle: expiry, failed-attempt lockout, and
/// rotation, enforced in core (not just UI). The app owns one guard
/// per receiver session, hands it to
/// [`responder_handshake_guarded`], and rotates it when
/// [`PinGuard::needs_rotation`] reports expiry or an elapsed
/// lockout, refreshing the displayed PIN/QR. Tradeoff: the lockout
/// is global, so an attacker on the LAN can deny pairing for the
/// lockout window — bounded, and rotation afterwards invalidates
/// whatever they were guessing.
pub struct PinGuard {
    pin: String,
    token: String,
    created: Instant,
    failures: u32,
    /// Handshakes currently in flight against this guard. They
    /// count against `max_attempts` from the moment they start
    /// (see [`PinGuard::begin_attempt`]), so parallel connections
    /// cannot each get a free guess before any failure is recorded.
    in_flight: u32,
    /// Set when the failure budget is spent; only [`PinGuard::rotate`]
    /// clears it. In particular the PIN does not become usable
    /// again merely because the lockout interval elapsed or a
    /// stray success was recorded — rotation is mandatory.
    exhausted: bool,
    /// Bumped on every rotation; attempts begun under an older
    /// generation are refused at completion even if the handshake
    /// itself succeeded against the old secret.
    generation: u64,
    /// Ids of attempts begun and not yet completed. Completion is
    /// accepted exactly once per id, so a copied/replayed
    /// `PinAttempt` cannot clear failures or double-spend budget.
    outstanding: BTreeSet<u64>,
    next_attempt_id: u64,
    locked_until: Option<Instant>,
    ttl: Duration,
    max_attempts: u32,
    lockout: Duration,
}

/// One reserved handshake attempt against a [`PinGuard`], from
/// [`PinGuard::begin_attempt`]. Must be handed back to
/// [`PinGuard::complete_attempt`] exactly once; dropping it
/// without completing leaks the reservation until rotation, which
/// fails closed (fewer guesses), never open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinAttempt {
    generation: u64,
    id: u64,
}

impl PinGuard {
    pub fn new(pin: String) -> Self {
        Self::with_limits(
            pin,
            Duration::from_secs(PIN_TTL_SECS),
            PIN_MAX_ATTEMPTS,
            Duration::from_secs(PIN_LOCKOUT_SECS),
        )
    }

    pub fn with_limits(pin: String, ttl: Duration, max_attempts: u32, lockout: Duration) -> Self {
        Self::at(pin, Instant::now(), ttl, max_attempts, lockout)
    }

    pub fn at(
        pin: String,
        now: Instant,
        ttl: Duration,
        max_attempts: u32,
        lockout: Duration,
    ) -> Self {
        Self {
            pin,
            token: generate_pairing_token(),
            created: now,
            failures: 0,
            in_flight: 0,
            exhausted: false,
            generation: 0,
            outstanding: BTreeSet::new(),
            next_attempt_id: 1,
            locked_until: None,
            ttl,
            max_attempts: max_attempts.max(1),
            lockout,
        }
    }

    pub fn pin(&self) -> &str {
        &self.pin
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now.duration_since(self.created) >= self.ttl
    }

    pub fn is_locked(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }

    /// True when the app should rotate to a fresh PIN/token: TTL
    /// elapsed, or a lockout has just ended.
    pub fn needs_rotation(&self, now: Instant) -> bool {
        self.is_expired(now) || self.locked_until.is_some_and(|until| now >= until)
    }

    /// Gate one handshake attempt without reserving it. Prefer
    /// [`PinGuard::begin_attempt`], which also counts the attempt
    /// against the failure budget while it is in flight; this
    /// check alone is a TOCTOU race under concurrent connections.
    pub fn authorize(&self, now: Instant) -> Result<()> {
        if self.exhausted || self.is_locked(now) {
            return Err(NearbyError::Handshake(
                "pairing locked after too many failed PIN attempts",
            ));
        }
        if self.is_expired(now) {
            return Err(NearbyError::Handshake("pairing PIN expired"));
        }
        Ok(())
    }

    /// Reserve one handshake attempt: authorize it and count it
    /// against the failure budget immediately, so at most
    /// `max_attempts` guesses (failed + in-flight) can ever be
    /// made against one PIN/token generation, however many
    /// connections arrive in parallel. Complete the reservation
    /// with [`PinGuard::complete_attempt`].
    pub fn begin_attempt(&mut self, now: Instant) -> Result<PinAttempt> {
        self.authorize(now)?;
        if self.failures.saturating_add(self.in_flight) >= self.max_attempts {
            return Err(NearbyError::Handshake(
                "pairing locked after too many failed PIN attempts",
            ));
        }
        self.in_flight = self.in_flight.saturating_add(1);
        let id = self.next_attempt_id;
        self.next_attempt_id = self.next_attempt_id.wrapping_add(1).max(1);
        self.outstanding.insert(id);
        Ok(PinAttempt {
            generation: self.generation,
            id,
        })
    }

    /// Complete a reserved attempt. A failure spends budget (and
    /// may trigger lockout/exhaustion); a success clears the
    /// failure count — but only if the attempt still belongs to
    /// the current, unexpired generation. A handshake that
    /// succeeded against a secret that has since rotated or
    /// expired is reported as an error so the caller drops the
    /// channel instead of trusting it.
    pub fn complete_attempt(
        &mut self,
        attempt: PinAttempt,
        succeeded: bool,
        now: Instant,
    ) -> Result<()> {
        if !self.outstanding.remove(&attempt.id) {
            return Err(NearbyError::Handshake(
                "unknown or replayed pairing attempt",
            ));
        }
        self.in_flight = self.in_flight.saturating_sub(1);
        if attempt.generation != self.generation {
            return Err(NearbyError::Handshake("pairing PIN rotated"));
        }
        if succeeded {
            if self.is_expired(now) {
                return Err(NearbyError::Handshake("pairing PIN expired"));
            }
            if self.exhausted {
                return Err(NearbyError::Handshake(
                    "pairing locked after too many failed PIN attempts",
                ));
            }
            self.failures = 0;
            Ok(())
        } else {
            self.record_failure(now);
            Ok(())
        }
    }

    /// Attempts currently in flight (reserved, not yet completed).
    pub fn in_flight(&self) -> u32 {
        self.in_flight
    }

    /// Record a failed handshake; returns true if this failure
    /// triggered the lockout.
    pub fn record_failure(&mut self, now: Instant) -> bool {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= self.max_attempts && !self.exhausted {
            self.exhausted = true;
            self.locked_until = Some(now + self.lockout);
            return true;
        }
        false
    }

    /// Clear the failure count after a success. Never clears an
    /// exhausted/locked guard: once the budget is spent, only
    /// rotation makes pairing usable again.
    pub fn record_success(&mut self) {
        if !self.exhausted {
            self.failures = 0;
        }
    }

    /// Fresh PIN + token, failure count and lockout cleared.
    pub fn rotate(&mut self, now: Instant) {
        // Best-effort wipe of the old secrets before dropping them.
        // SAFETY: wiping to NUL bytes keeps the Strings valid
        // UTF-8; both are replaced immediately below.
        wipe(unsafe { self.pin.as_bytes_mut() });
        wipe(unsafe { self.token.as_bytes_mut() });
        self.pin = generate_pin();
        self.token = generate_pairing_token();
        self.created = now;
        self.failures = 0;
        self.exhausted = false;
        self.generation = self.generation.wrapping_add(1);
        self.locked_until = None;
        // in_flight is deliberately not reset: attempts begun
        // under the old generation still occupy budget until they
        // complete (and are then refused by generation check).
    }
}

// ---------- mDNS / DNS-SD packets ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordData {
    Ptr(String),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Txt(BTreeMap<String, String>),
    A(Ipv4Addr),
    Other(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: RecordData,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsPacket {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_SRV: u16 = 33;
pub const CLASS_IN: u16 = 1;

/// Truncate to at most `max` bytes on a char boundary (never
/// split UTF-8 into a lossy label/value).
fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let label = truncate_bytes(label, 63);
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn decode_name(data: &[u8], pos: usize) -> Result<(String, usize)> {
    decode_name_bounded(data, pos, data.len())
}

/// Decode a DNS name whose uncompressed portion must lie within
/// `limit` (the enclosing rdata for PTR/SRV targets, so a name
/// cannot read into following records). Compression pointers
/// must point strictly backwards, labels are strict UTF-8 with
/// no control/format bytes or embedded dots (which would forge
/// hierarchy when joined), and the whole name is capped at the
/// DNS 255-byte wire limit.
fn decode_name_bounded(data: &[u8], start: usize, limit: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut next = None;
    let mut jumps = 0;
    let mut wire_len = 1usize; // root terminator
    loop {
        let bound = if next.is_none() { limit } else { data.len() };
        if pos >= bound {
            return Err(NearbyError::Invalid("dns name truncated"));
        }
        let len = data[pos] as usize;
        if len == 0 {
            if next.is_none() {
                next = Some(pos + 1);
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 2 > bound {
                return Err(NearbyError::Invalid("dns pointer truncated"));
            }
            let target = ((len & 0x3F) << 8) | data[pos + 1] as usize;
            if target >= start {
                return Err(NearbyError::Invalid("dns pointer not backwards"));
            }
            if next.is_none() {
                next = Some(pos + 2);
            }
            pos = target;
            jumps += 1;
            if jumps > 16 {
                return Err(NearbyError::Invalid("dns compression loop"));
            }
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(NearbyError::Invalid("bad dns label"));
        }
        wire_len += len + 1;
        if wire_len > 255 || labels.len() >= 127 {
            return Err(NearbyError::Invalid("dns name too long"));
        }
        let end = pos + 1 + len;
        if end > bound {
            return Err(NearbyError::Invalid("dns label truncated"));
        }
        let label = std::str::from_utf8(&data[pos + 1..end])
            .map_err(|_| NearbyError::Invalid("dns label not utf-8"))?;
        if label.contains('.') || has_control_or_format(label) {
            return Err(NearbyError::Invalid("bad dns label"));
        }
        labels.push(label.to_string());
        pos = end;
    }
    Ok((labels.join("."), next.unwrap()))
}

fn encode_dns_header(out: &mut Vec<u8>, id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) {
    for v in [id, flags, qd, an, ns, ar] {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// mDNS query: "who offers _crabby-share._tcp.local?"
pub fn encode_discovery_query() -> Vec<u8> {
    let mut out = Vec::new();
    encode_dns_header(&mut out, 0, 0, 1, 0, 0, 0);
    encode_name(&mut out, SERVICE_TYPE);
    out.extend_from_slice(&TYPE_PTR.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// mDNS announcement response: PTR + SRV + TXT (+ A) for this device.
pub fn encode_announcement(
    identity: &DeviceIdentity,
    host: &str,
    port: u16,
    addr: Option<Ipv4Addr>,
) -> Vec<u8> {
    // One truncated name used consistently for the instance
    // label and the TXT record, so they cannot disagree.
    let display_name = truncate_bytes(&identity.name, 48);
    let instance = format!("{}.{}", display_name.replace('.', "-"), SERVICE_TYPE);
    let host_fqdn = if host.ends_with(".local") {
        host.to_string()
    } else {
        format!("{host}.local")
    };
    let answers = 3 + u16::from(addr.is_some());
    let mut out = Vec::new();
    encode_dns_header(&mut out, 0, 0x8400, 0, answers, 0, 0); // response + authoritative
                                                              // PTR
    encode_name(&mut out, SERVICE_TYPE);
    out.extend_from_slice(&TYPE_PTR.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&120u32.to_be_bytes());
    let mut rdata = Vec::new();
    encode_name(&mut rdata, &instance);
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    // SRV
    encode_name(&mut out, &instance);
    out.extend_from_slice(&TYPE_SRV.to_be_bytes());
    out.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes()); // cache-flush
    out.extend_from_slice(&120u32.to_be_bytes());
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&port.to_be_bytes());
    encode_name(&mut rdata, &host_fqdn);
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    // TXT
    encode_name(&mut out, &instance);
    out.extend_from_slice(&TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes());
    out.extend_from_slice(&120u32.to_be_bytes());
    let mut rdata = Vec::new();
    for pair in [
        format!("id={}", identity.id_hex()),
        format!("name={display_name}"),
        format!("platform={}", truncate_bytes(&identity.platform, 48)),
        format!("fp={}", identity.fingerprint()),
        format!("v={PROTOCOL_VERSION}"),
    ] {
        let pair = truncate_bytes(&pair, 255);
        rdata.push(pair.len() as u8);
        rdata.extend_from_slice(pair.as_bytes());
    }
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    // A
    if let Some(ip) = addr {
        encode_name(&mut out, &host_fqdn);
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&(CLASS_IN | 0x8000).to_be_bytes());
        out.extend_from_slice(&120u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

fn be16(data: &[u8], pos: usize) -> Result<u16> {
    data.get(pos..pos + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
        .ok_or(NearbyError::Invalid("dns packet truncated"))
}
fn be32(data: &[u8], pos: usize) -> Result<u32> {
    data.get(pos..pos + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(NearbyError::Invalid("dns packet truncated"))
}

fn decode_record(data: &[u8], mut pos: usize) -> Result<(DnsRecord, usize)> {
    let (name, next) = decode_name(data, pos)?;
    if name.is_empty() {
        return Err(NearbyError::Invalid("dns record name empty"));
    }
    pos = next;
    let rtype = be16(data, pos)?;
    let class = be16(data, pos + 2)?;
    let ttl = be32(data, pos + 4)?;
    let rdlen = be16(data, pos + 8)? as usize;
    let rstart = pos + 10;
    let rend = rstart + rdlen;
    if rend > data.len() {
        return Err(NearbyError::Invalid("dns rdata truncated"));
    }
    let parsed = match rtype {
        TYPE_PTR => {
            let (target, end) = decode_name_bounded(data, rstart, rend)?;
            if target.is_empty() || end != rend {
                return Err(NearbyError::Invalid("bad ptr rdata"));
            }
            RecordData::Ptr(target)
        }
        TYPE_SRV => {
            if rdlen < 7 {
                return Err(NearbyError::Invalid("srv rdata too short"));
            }
            let port = be16(data, rstart + 4)?;
            let (target, end) = decode_name_bounded(data, rstart + 6, rend)?;
            if port == 0 || target.is_empty() || end != rend {
                return Err(NearbyError::Invalid("bad srv rdata"));
            }
            RecordData::Srv {
                priority: be16(data, rstart)?,
                weight: be16(data, rstart + 2)?,
                port,
                target,
            }
        }
        TYPE_TXT => {
            let mut map: BTreeMap<String, String> = BTreeMap::new();
            let mut p = rstart;
            while p < rend {
                let len = data[p] as usize;
                p += 1;
                if p + len > rend {
                    return Err(NearbyError::Invalid("txt string truncated"));
                }
                if len == 0 {
                    return Err(NearbyError::Invalid("txt string empty"));
                }
                let s = std::str::from_utf8(&data[p..p + len])
                    .map_err(|_| NearbyError::Invalid("txt string not utf-8"))?;
                let (k, v) = match s.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (s, ""),
                };
                // Duplicate keys (any case) must not let a later
                // fp/name/v override the first.
                if k.is_empty()
                    || !k.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
                    || has_control_or_format(v)
                    || map.keys().any(|existing| existing.eq_ignore_ascii_case(k))
                {
                    return Err(NearbyError::Invalid("bad txt string"));
                }
                map.insert(k.to_string(), v.to_string());
                p += len;
            }
            RecordData::Txt(map)
        }
        TYPE_A if rdlen != 4 => return Err(NearbyError::Invalid("bad a rdata")),
        TYPE_A => RecordData::A(Ipv4Addr::new(
            data[rstart],
            data[rstart + 1],
            data[rstart + 2],
            data[rstart + 3],
        )),
        _ => RecordData::Other(data[rstart..rend].to_vec()),
    };
    Ok((
        DnsRecord {
            name,
            rtype,
            class,
            ttl,
            data: parsed,
        },
        rend,
    ))
}

pub fn decode_packet(data: &[u8]) -> Result<DnsPacket> {
    if data.len() < 12 || data.len() > 65_535 {
        return Err(NearbyError::Invalid("dns packet size"));
    }
    let mut packet = DnsPacket {
        id: be16(data, 0)?,
        flags: be16(data, 2)?,
        ..Default::default()
    };
    let qd = be16(data, 4)? as usize;
    let an = be16(data, 6)? as usize;
    let ns = be16(data, 8)? as usize;
    let ar = be16(data, 10)? as usize;
    if qd > 256 || an > 256 || ns > 256 || ar > 256 || qd + an + ns + ar > 512 {
        return Err(NearbyError::Invalid("dns packet counts"));
    }
    let mut pos = 12;
    for _ in 0..qd {
        let (name, next) = decode_name(data, pos)?;
        if name.is_empty() {
            return Err(NearbyError::Invalid("dns question name empty"));
        }
        pos = next;
        packet.questions.push(DnsQuestion {
            name,
            qtype: be16(data, pos)?,
            qclass: be16(data, pos + 2)?,
        });
        pos += 4;
    }
    for _ in 0..an {
        let (rec, next) = decode_record(data, pos)?;
        packet.answers.push(rec);
        pos = next;
    }
    for _ in 0..ns {
        let (_, next) = decode_record(data, pos)?;
        pos = next;
    }
    for _ in 0..ar {
        let (rec, next) = decode_record(data, pos)?;
        packet.additionals.push(rec);
        pos = next;
    }
    if pos != data.len() {
        return Err(NearbyError::Invalid("dns packet trailing bytes"));
    }
    Ok(packet)
}

// ---------- Transfer framing ----------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferHeader {
    pub sender: DeviceIdentity,
    pub files: Vec<FileMeta>,
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}
fn get_str(data: &[u8], pos: &mut usize) -> Result<String> {
    let len = be16(data, *pos)? as usize;
    *pos += 2;
    let end = pos
        .checked_add(len)
        .ok_or(NearbyError::Invalid("string overflow"))?;
    let s = data
        .get(*pos..end)
        .ok_or(NearbyError::Invalid("string truncated"))?;
    *pos = end;
    String::from_utf8(s.to_vec()).map_err(|_| NearbyError::Invalid("string not utf-8"))
}

fn encode_identity(out: &mut Vec<u8>, identity: &DeviceIdentity) {
    out.extend_from_slice(&identity.id);
    out.extend_from_slice(&identity.public_key);
    put_str(out, &identity.name);
    put_str(out, &identity.platform);
}

fn decode_identity(data: &[u8], pos: &mut usize) -> Result<DeviceIdentity> {
    let take = |data: &[u8], pos: &mut usize, n: usize| -> Result<Vec<u8>> {
        let end = pos
            .checked_add(n)
            .ok_or(NearbyError::Invalid("identity overflow"))?;
        let bytes = data
            .get(*pos..end)
            .ok_or(NearbyError::Invalid("identity truncated"))?
            .to_vec();
        *pos = end;
        Ok(bytes)
    };
    let id: [u8; 16] = take(data, pos, 16)?.try_into().unwrap();
    let public_key: [u8; 32] = take(data, pos, 32)?.try_into().unwrap();
    let name = get_str(data, pos)?;
    let platform = get_str(data, pos)?;
    // The id is derived from the static key (DeviceIdentity::new);
    // a presented identity whose id names a different key, or
    // with empty/control name/platform, is not this device.
    let digest = sha256_once(&public_key);
    if public_key == [0u8; 32]
        || id != digest[..16]
        || !valid_display_field(&name, 128)
        || !valid_display_field(&platform, 64)
    {
        return Err(NearbyError::Invalid("bad device identity"));
    }
    Ok(DeviceIdentity {
        id,
        name,
        platform,
        public_key,
    })
}

pub fn encode_header(header: &TransferHeader) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    encode_identity(&mut out, &header.sender);
    out.extend_from_slice(&(header.files.len() as u32).to_be_bytes());
    for f in &header.files {
        put_str(&mut out, &f.name);
        out.extend_from_slice(&f.size.to_be_bytes());
        out.extend_from_slice(&f.sha256);
    }
    out
}

pub fn decode_header(data: &[u8]) -> Result<TransferHeader> {
    if data.len() < 6 || &data[..6] != MAGIC {
        return Err(NearbyError::Invalid("bad transfer magic"));
    }
    let mut pos = 6;
    let sender = decode_identity(data, &mut pos)?;
    let count = be32(data, pos)? as usize;
    pos += 4;
    if count == 0 || count > 100_000 {
        return Err(NearbyError::Invalid("bad file count"));
    }
    // Capacity bounded by bytes actually present (min record is
    // name-len + 1 + size + hash), not by the claimed count.
    let mut files = Vec::with_capacity(count.min((data.len() - pos) / 43 + 1));
    let mut total_size: u64 = 0;
    for _ in 0..count {
        let name = get_str(data, &mut pos)?;
        let size_bytes = data
            .get(pos..pos + 8)
            .ok_or(NearbyError::Invalid("header truncated"))?;
        let size = u64::from_be_bytes(size_bytes.try_into().unwrap());
        pos += 8;
        let hash_bytes = data
            .get(pos..pos + 32)
            .ok_or(NearbyError::Invalid("header truncated"))?;
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(hash_bytes);
        pos += 32;
        if safe_file_name(&name)
            .map(|safe| safe != name)
            .unwrap_or(true)
        {
            return Err(NearbyError::Invalid("unsafe file name"));
        }
        total_size = total_size
            .checked_add(size)
            .ok_or(NearbyError::Invalid("transfer size overflow"))?;
        files.push(FileMeta { name, size, sha256 });
    }
    if pos != data.len() {
        return Err(NearbyError::Invalid("header trailing bytes"));
    }
    Ok(TransferHeader { sender, files })
}

/// Validate a header however it was constructed (decoded or
/// built by a caller): non-empty, bounded count, safe names,
/// and a total size that cannot overflow progress accounting.
fn validate_header(header: &TransferHeader) -> Result<u64> {
    if header.files.is_empty() || header.files.len() > 100_000 {
        return Err(NearbyError::Invalid("bad file count"));
    }
    let mut total: u64 = 0;
    for meta in &header.files {
        if safe_file_name(&meta.name)
            .map(|safe| safe != meta.name)
            .unwrap_or(true)
        {
            return Err(NearbyError::Invalid("unsafe file name"));
        }
        total = total
            .checked_add(meta.size)
            .ok_or(NearbyError::Invalid("transfer size overflow"))?;
    }
    Ok(total)
}

// ---------- Framing ----------
// Wire frame: [version: u8][kind: u8][payload_len: u32 BE][payload].
// Handshake payloads are Noise messages; after the handshake every payload
// is ChaCha20-Poly1305 ciphertext||tag with [version, kind, len] as AAD.

pub const FRAME_HEADER: u8 = 1;
pub const FRAME_CHUNK: u8 = 2;
pub const FRAME_DONE: u8 = 3;
pub const FRAME_ACCEPT: u8 = 4;
pub const FRAME_REJECT: u8 = 5;
pub const FRAME_ACK: u8 = 6;
const FRAME_PAKE_1: u8 = 0x0e;
const FRAME_PAKE_2: u8 = 0x0f;
const FRAME_HANDSHAKE_1: u8 = 0x10;
const FRAME_HANDSHAKE_2: u8 = 0x11;
const FRAME_HANDSHAKE_3: u8 = 0x12;

fn write_raw_frame(stream: &mut TcpStream, kind: u8, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(NearbyError::Invalid("frame too large"));
    }
    stream.write_all(&[PROTOCOL_VERSION, kind])?;
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload)?;
    Ok(())
}

/// Read one frame, capping the payload by kind *before*
/// allocating: an unauthenticated peer cannot force a 64 MiB
/// allocation with a handshake frame that is 33 bytes by design,
/// and unknown kinds are refused unread.
fn read_raw_frame_capped(
    stream: &mut TcpStream,
    cap_for_kind: impl Fn(u8) -> Option<usize>,
) -> Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 6];
    stream.read_exact(&mut head)?;
    if head[0] != PROTOCOL_VERSION {
        // Includes v1 peers (first byte was a plaintext frame kind)
        // and v2 peers (PIN-as-PSK, offline-guessable): no downgrade.
        return Err(NearbyError::Handshake(
            "unsupported protocol version (v1/v2 peers are rejected)",
        ));
    }
    let len = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
    let cap = cap_for_kind(head[1]).ok_or(NearbyError::Invalid("unknown frame kind"))?;
    if len > cap.min(MAX_FRAME) {
        return Err(NearbyError::Invalid("frame too large"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok((head[1], payload))
}

/// Sealed-payload cap per transport frame kind (payload + tag).
fn transport_frame_cap(kind: u8) -> Option<usize> {
    match kind {
        FRAME_HEADER => Some(32 * 1024 * 1024 + 16),
        FRAME_CHUNK => Some(12 + CHUNK_SIZE + 16),
        FRAME_DONE | FRAME_ACCEPT | FRAME_REJECT | FRAME_ACK => Some(16),
        _ => None,
    }
}

pub fn encode_chunk(file_index: u32, offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&file_index.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn decode_chunk(payload: &[u8]) -> Result<(u32, u64, &[u8])> {
    if payload.len() < 12 || payload.len() > 12 + CHUNK_SIZE {
        return Err(NearbyError::Invalid("bad chunk size"));
    }
    let idx = be32(payload, 0)?;
    let offset = u64::from_be_bytes(payload[4..12].try_into().unwrap());
    Ok((idx, offset, &payload[12..]))
}

// ---------- SPAKE2-style PAKE (ristretto255) ----------
//
// Own composition following RFC 9382's SPAKE2 shape over the
// ristretto255 prime-order group; see the module docs for what is
// audited primitive vs. our glue. Pure state machines (no IO) so
// the negative cases are unit-testable without sockets.
//
//   initiator: pA = x*G + w*M        responder: pB = y*G + w*N
//   K = x*(pB - w*N) = y*(pA - w*M)  (abort if K is identity)
//   TT = len(A)||A || len(B)||B || len(pA)||pA || len(pB)||pB
//        || len(K)||K || len(w)||w        (len = u64 little-endian)
//   Ke || Ka = SHA-512(TT)
//   cA = HMAC(Ka, confirm-domain-A || SHA-256(TT))
//   cB = HMAC(Ka, confirm-domain-B || SHA-256(TT))
//   Noise PSK = HKDF-SHA256(Ke, salt, info)  (32 bytes)
//
// A/B are fixed role strings, not device identities: static-key
// identity is authenticated by the Noise handshake that follows
// under this PSK, and including device names here would leak them
// in cleartext before authentication. A verbatim relay between
// two honest parties therefore still ends with each side
// authenticating the other's real static key (TOFU/accept prompt
// decide); a relay that modifies shares or tags fails key
// confirmation without knowing the PIN.

/// Nothing-up-my-sleeve point M (initiator blinding). Derived by
/// hashing a fixed domain string to the group; the encoding is
/// pinned by test so a derivation change is a visible protocol
/// break, not a silent one.
fn spake2_m() -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(&sha512(b"crabby-nearby-spake2-M-v3"))
}

/// Nothing-up-my-sleeve point N (responder blinding). Distinct
/// from M so a reflected share cannot be replayed across roles.
fn spake2_n() -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(&sha512(b"crabby-nearby-spake2-N-v3"))
}

fn pake_transcript(
    kind: u8,
    p_a: &[u8; 32],
    p_b: &[u8; 32],
    k: &[u8; 32],
    w_wide: &[u8; 64],
) -> Vec<u8> {
    fn field(tt: &mut Vec<u8>, bytes: &[u8]) {
        tt.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        tt.extend_from_slice(bytes);
    }
    let mut tt = Vec::with_capacity(256);
    field(&mut tt, b"crabby-nearby-spake2-v3");
    field(&mut tt, &[kind]);
    field(&mut tt, b"crabby-nearby-initiator");
    field(&mut tt, b"crabby-nearby-responder");
    field(&mut tt, p_a);
    field(&mut tt, p_b);
    field(&mut tt, k);
    field(&mut tt, w_wide);
    tt
}

/// Derive (Noise PSK, initiator tag cA, responder tag cB) from
/// the shared group element. Both sides compute all three; each
/// sends its own tag and verifies the peer's in constant time.
fn pake_derive(
    kind: u8,
    w_wide: &[u8; 64],
    p_a: &[u8; 32],
    p_b: &[u8; 32],
    shared: &RistrettoPoint,
) -> Result<([u8; 32], [u8; 32], [u8; 32])> {
    if shared.is_identity() {
        return Err(NearbyError::Handshake("PAKE shared element is identity"));
    }
    let tt = pake_transcript(kind, p_a, p_b, &shared.compress(), w_wide);
    let ke_ka = sha512(&tt);
    let (ke, ka) = ke_ka.split_at(32);
    let tt_hash = sha256_once(&tt);
    let confirm = |domain: &[u8]| {
        let mut data = domain.to_vec();
        data.extend_from_slice(&tt_hash);
        hmac_sha256(ka, &data)
    };
    let c_a = confirm(b"crabby-nearby-pake-confirm-initiator-v3:");
    let c_b = confirm(b"crabby-nearby-pake-confirm-responder-v3:");
    let psk_vec = hkdf_sha256(
        ke,
        b"crabby-nearby-pake-psk-salt-v3",
        b"crabby-nearby-noise-psk-v3",
        32,
    );
    let psk: [u8; 32] = psk_vec.try_into().expect("32-byte HKDF output");
    Ok((psk, c_a, c_b))
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(&*bytes);
}

/// Initiator PAKE state (public so the Android JNI bridge in
/// `crates/crabby-nearby-jni` runs this exact state machine instead
/// of a Kotlin reimplementation of the group arithmetic). `start`
/// produces the first frame payload
/// (`kind || pA`); `finish` consumes the responder's payload
/// (`pB || cB`), verifies `cB`, and returns the Noise PSK plus
/// the initiator confirmation tag `cA` to piggyback on Noise
/// message 1.
pub struct PakeInitiator {
    kind: u8,
    x_wide: [u8; 64],
    w_wide: [u8; 64],
    p_a: [u8; 32],
}

impl PakeInitiator {
    pub fn start(secret: &str) -> Result<(Self, Vec<u8>)> {
        let mut x_wide = [0u8; 64];
        random_bytes(&mut x_wide)?;
        Self::start_with_ephemeral(secret, x_wide)
    }

    fn start_with_ephemeral(secret: &str, x_wide: [u8; 64]) -> Result<(Self, Vec<u8>)> {
        validate_pairing_secret(secret)?;
        let w_wide = pake_w_wide(secret);
        let blind = spake2_m().mul_scalar_wide(&w_wide);
        let share = RistrettoPoint::basepoint()
            .mul_scalar_wide(&x_wide)
            .add(&blind);
        // Identity share, an identity blind (w == 0), or a share
        // equal to the blind (x == 0, which would make the shared
        // element identity and the transcript the only secret)
        // must never be sent.
        if share.is_identity() || blind.is_identity() || share == blind {
            return Err(NearbyError::Handshake("PAKE share is identity"));
        }
        let p_a = share.compress();
        let kind = secret_kind(secret);
        let mut payload = Vec::with_capacity(33);
        payload.push(kind);
        payload.extend_from_slice(&p_a);
        Ok((
            Self {
                kind,
                x_wide,
                w_wide,
                p_a,
            },
            payload,
        ))
    }

    pub fn finish(mut self, payload: &[u8]) -> Result<([u8; 32], [u8; 32])> {
        let result = self.finish_inner(payload);
        wipe(&mut self.x_wide);
        wipe(&mut self.w_wide);
        result
    }

    fn finish_inner(&self, payload: &[u8]) -> Result<([u8; 32], [u8; 32])> {
        if payload.len() != 64 {
            return Err(NearbyError::Handshake("unexpected PAKE message"));
        }
        let p_b: [u8; 32] = payload[..32].try_into().unwrap();
        let c_b: [u8; 32] = payload[32..].try_into().unwrap();
        let peer = RistrettoPoint::decompress(&p_b)
            .filter(|point| !point.is_identity())
            .ok_or(NearbyError::Handshake("invalid PAKE share"))?;
        // pB == w*N would mean the responder ephemeral is zero;
        // the shared element would be identity (rejected in
        // pake_derive), but refuse the degenerate share directly.
        if peer == spake2_n().mul_scalar_wide(&self.w_wide) {
            return Err(NearbyError::Handshake("invalid PAKE share"));
        }
        let shared = peer
            .sub(&spake2_n().mul_scalar_wide(&self.w_wide))
            .mul_scalar_wide(&self.x_wide);
        let (psk, c_a, expected_c_b) =
            pake_derive(self.kind, &self.w_wide, &self.p_a, &p_b, &shared)?;
        if !ct_eq_32(&c_b, &expected_c_b) {
            return Err(NearbyError::Handshake(
                "PAKE key confirmation failed (wrong PIN or tampered handshake)",
            ));
        }
        Ok((psk, c_a))
    }
}

impl Drop for PakeInitiator {
    fn drop(&mut self) {
        wipe(&mut self.x_wide);
        wipe(&mut self.w_wide);
    }
}

/// Responder PAKE state. `start` consumes the initiator payload
/// (`kind || pA`) with the secret matching the declared kind and
/// produces the reply payload (`pB || cB`); `verify` checks the
/// initiator tag `cA` piggybacked on Noise message 1.
pub struct PakeResponder {
    expected_c_a: [u8; 32],
    psk: [u8; 32],
}

impl PakeResponder {
    pub fn start(secret: &str, payload: &[u8]) -> Result<(Self, Vec<u8>)> {
        let mut y_wide = [0u8; 64];
        random_bytes(&mut y_wide)?;
        Self::start_with_ephemeral(secret, payload, y_wide)
    }

    fn start_with_ephemeral(
        secret: &str,
        payload: &[u8],
        mut y_wide: [u8; 64],
    ) -> Result<(Self, Vec<u8>)> {
        let result = Self::start_inner(secret, payload, &y_wide);
        wipe(&mut y_wide);
        result
    }

    fn start_inner(secret: &str, payload: &[u8], y_wide: &[u8; 64]) -> Result<(Self, Vec<u8>)> {
        if payload.len() != 33 {
            return Err(NearbyError::Handshake("unexpected PAKE message"));
        }
        let kind = payload[0];
        if kind != secret_kind(secret) {
            return Err(NearbyError::Handshake("pairing secret kind mismatch"));
        }
        let p_a: [u8; 32] = payload[1..].try_into().unwrap();
        validate_pairing_secret(secret)?;
        let peer = RistrettoPoint::decompress(&p_a)
            .filter(|point| !point.is_identity())
            .ok_or(NearbyError::Handshake("invalid PAKE share"))?;
        let mut w_wide = pake_w_wide(secret);
        if peer == spake2_m().mul_scalar_wide(&w_wide) {
            wipe(&mut w_wide);
            return Err(NearbyError::Handshake("invalid PAKE share"));
        }
        let blind = spake2_n().mul_scalar_wide(&w_wide);
        let share = RistrettoPoint::basepoint()
            .mul_scalar_wide(y_wide)
            .add(&blind);
        if share.is_identity() || blind.is_identity() || share == blind {
            wipe(&mut w_wide);
            return Err(NearbyError::Handshake("PAKE share is identity"));
        }
        let p_b = share.compress();
        let shared = peer
            .sub(&spake2_m().mul_scalar_wide(&w_wide))
            .mul_scalar_wide(y_wide);
        let derived = pake_derive(kind, &w_wide, &p_a, &p_b, &shared);
        wipe(&mut w_wide);
        let (psk, expected_c_a, c_b) = derived?;
        let mut reply = Vec::with_capacity(64);
        reply.extend_from_slice(&p_b);
        reply.extend_from_slice(&c_b);
        Ok((Self { expected_c_a, psk }, reply))
    }

    pub fn verify(&self, c_a: &[u8; 32]) -> Result<[u8; 32]> {
        if !ct_eq_32(c_a, &self.expected_c_a) {
            return Err(NearbyError::Handshake(
                "PAKE key confirmation failed (wrong PIN or tampered handshake)",
            ));
        }
        Ok(self.psk)
    }
}

impl Drop for PakeResponder {
    fn drop(&mut self) {
        wipe(&mut self.expected_c_a);
        wipe(&mut self.psk);
    }
}

// ---------- Noise-style XXpsk0 handshake ----------

const PROTOCOL_NAME: &[u8] = b"Noise_XXpsk0_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"crabby-nearby-v3-spake2-ristretto255";

/// Noise HKDF (spec §4.3): HMAC-SHA256 chain keyed by the chaining key,
/// *not* RFC 5869 HKDF. Returns `outputs` 32-byte values.
fn noise_hkdf(chaining_key: &[u8; 32], ikm: &[u8], outputs: usize) -> Vec<[u8; 32]> {
    let temp_key = hmac_sha256(chaining_key, ikm);
    let mut out = Vec::with_capacity(outputs);
    let mut previous: Vec<u8> = Vec::new();
    for i in 1..=outputs {
        let mut data = previous.clone();
        data.push(i as u8);
        let value = hmac_sha256(&temp_key, &data);
        out.push(value);
        previous = value.to_vec();
    }
    out
}

/// Noise symmetric state: chaining key, transcript hash, cipher key+nonce.
#[derive(Clone)]
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

fn noise_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

impl SymmetricState {
    fn initialize(psk: &[u8; 32]) -> Self {
        // Protocol name is longer than the hash, so h = SHA256(name).
        let h = sha256_once(PROTOCOL_NAME);
        let mut state = Self {
            ck: h,
            h,
            k: None,
            n: 0,
        };
        state.mix_hash(PROLOGUE);
        // XXpsk0: the PSK is mixed before the first message.
        state.mix_key_and_hash(psk);
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(&self.h);
        hasher.update(data);
        self.h = hasher.finalize();
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let out = noise_hkdf(&self.ck, ikm, 2);
        self.ck = out[0];
        self.k = Some(out[1]);
        self.n = 0;
    }

    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let out = noise_hkdf(&self.ck, ikm, 3);
        self.ck = out[0];
        self.mix_hash(&out[1]);
        self.k = Some(out[2]);
        self.n = 0;
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let ciphertext = match &self.k {
            Some(key) => {
                let sealed =
                    chacha20_poly1305_encrypt(key, &noise_nonce(self.n), plaintext, &self.h);
                self.n += 1;
                sealed
            }
            None => plaintext.to_vec(),
        };
        self.mix_hash(&ciphertext);
        ciphertext
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let plaintext = match &self.k {
            Some(key) => {
                let opened =
                    chacha20_poly1305_decrypt(key, &noise_nonce(self.n), ciphertext, &self.h)
                        .ok_or(NearbyError::Handshake(
                            "authentication failed (wrong PIN or tampered handshake)",
                        ))?;
                self.n += 1;
                opened
            }
            None => ciphertext.to_vec(),
        };
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    /// `Split()`: (initiator->responder, responder->initiator) transport
    /// keys, plus the final transcript hash for channel binding.
    fn split(self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let out = noise_hkdf(&self.ck, &[], 2);
        (out[0], out[1], self.h)
    }
}

fn dh(secret: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32]> {
    let shared = x25519(secret, peer_public);
    if shared == [0u8; 32] {
        return Err(NearbyError::Handshake("small-order peer public key"));
    }
    Ok(shared)
}

fn ephemeral() -> Result<([u8; 32], [u8; 32])> {
    let mut secret = [0u8; 32];
    random_bytes(&mut secret)?;
    let public = x25519_base(&secret);
    Ok((secret, public))
}

/// An established encrypted channel: AEAD-sealed frames with per-direction
/// counter nonces. The peer's static key and identity were authenticated
/// during the handshake.
pub struct SecureChannel {
    stream: TcpStream,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
    remote_static: [u8; 32],
    remote_identity: DeviceIdentity,
    handshake_hash: [u8; 32],
}

impl SecureChannel {
    pub fn remote_static(&self) -> [u8; 32] {
        self.remote_static
    }

    pub fn remote_identity(&self) -> &DeviceIdentity {
        &self.remote_identity
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.stream.set_read_timeout(timeout)?;
        Ok(())
    }

    /// Final Noise transcript hash; both sides derive the same value and
    /// can compare it out of band for channel binding.
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.handshake_hash
    }

    fn frame_aad(kind: u8, ciphertext_len: usize) -> [u8; 6] {
        let mut aad = [0u8; 6];
        aad[0] = PROTOCOL_VERSION;
        aad[1] = kind;
        aad[2..].copy_from_slice(&(ciphertext_len as u32).to_be_bytes());
        aad
    }

    pub fn send_frame(&mut self, kind: u8, payload: &[u8]) -> Result<()> {
        let cap = transport_frame_cap(kind).ok_or(NearbyError::Invalid("unknown frame kind"))?;
        if payload.len() + 16 > cap {
            return Err(NearbyError::Invalid("frame too large"));
        }
        let ciphertext_len = payload.len() + 16;
        let aad = Self::frame_aad(kind, ciphertext_len);
        let sealed = chacha20_poly1305_encrypt(
            &self.send_key,
            &noise_nonce(self.send_counter),
            payload,
            &aad,
        );
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(NearbyError::Invalid("frame counter exhausted"))?;
        write_raw_frame(&mut self.stream, kind, &sealed)
    }

    pub fn recv_frame(&mut self) -> Result<(u8, Vec<u8>)> {
        let (kind, sealed) = read_raw_frame_capped(&mut self.stream, transport_frame_cap)?;
        let aad = Self::frame_aad(kind, sealed.len());
        let payload = chacha20_poly1305_decrypt(
            &self.recv_key,
            &noise_nonce(self.recv_counter),
            &sealed,
            &aad,
        )
        .ok_or(NearbyError::Handshake(
            "frame authentication failed (tampered or out of order)",
        ))?;
        self.recv_counter = self
            .recv_counter
            .checked_add(1)
            .ok_or(NearbyError::Invalid("frame counter exhausted"))?;
        Ok((kind, payload))
    }
}

/// Initiator (sender) side of the handshake: SPAKE2-style PAKE
/// first (`-> kind, pA` / `<- pB, cB`), then the XXpsk0 handshake
/// (`-> psk, e` / `<- e, ee, s, es` / `-> s, se`) with the PAKE
/// output as PSK and the initiator confirmation tag `cA`
/// piggybacked on message 1. Each side's public identity is the
/// encrypted payload of its static-key message.
pub fn initiator_handshake(
    mut stream: TcpStream,
    local: &LocalIdentity,
    pin: &str,
) -> Result<SecureChannel> {
    // PAKE: prove knowledge of the pairing secret without giving a
    // passive capture anything to guess against offline.
    let (pake, pake_payload) = PakeInitiator::start(pin)?;
    write_raw_frame(&mut stream, FRAME_PAKE_1, &pake_payload)?;
    let (kind, pake_reply) = read_raw_frame_capped(&mut stream, |kind| match kind {
        FRAME_PAKE_2 => Some(64),
        FRAME_REJECT => Some(0),
        _ => None,
    })?;
    if kind == FRAME_REJECT {
        return Err(NearbyError::Rejected);
    }
    if kind != FRAME_PAKE_2 {
        return Err(NearbyError::Handshake("unexpected PAKE message"));
    }
    let (psk, c_a) = match pake.finish(&pake_reply) {
        Ok(pair) => pair,
        Err(err) => {
            // Best-effort reject so the responder records a failed
            // attempt (PinGuard lockout) instead of waiting on EOF.
            let _ = write_raw_frame(&mut stream, FRAME_REJECT, &[]);
            return Err(err);
        }
    };

    let mut state = SymmetricState::initialize(&psk);
    let (e_secret, e_public) = ephemeral()?;

    // -> psk, e (plus PAKE confirmation tag cA, verified by the
    // responder before it sends message 2)
    state.mix_hash(&e_public);
    state.mix_key(&e_public); // PSK patterns also MixKey the ephemeral.
    let mut msg1 = e_public.to_vec();
    msg1.extend_from_slice(&state.encrypt_and_hash(&[]));
    msg1.extend_from_slice(&c_a);
    write_raw_frame(&mut stream, FRAME_HANDSHAKE_1, &msg1)?;

    // <- e, ee, s, es
    let (kind, msg2) = read_raw_frame_capped(&mut stream, |kind| match kind {
        FRAME_HANDSHAKE_2 => Some(1024),
        FRAME_REJECT => Some(0),
        _ => None,
    })?;
    if kind == FRAME_REJECT {
        return Err(NearbyError::Rejected);
    }
    if kind != FRAME_HANDSHAKE_2 || msg2.len() < 32 + 48 + 16 {
        return Err(NearbyError::Handshake("unexpected handshake message"));
    }
    let re_public: [u8; 32] = msg2[..32].try_into().unwrap();
    state.mix_hash(&re_public);
    state.mix_key(&re_public);
    state.mix_key(&dh(&e_secret, &re_public)?); // ee
    let rs_public: [u8; 32] = state
        .decrypt_and_hash(&msg2[32..80])?
        .try_into()
        .map_err(|_| NearbyError::Handshake("bad static key"))?;
    state.mix_key(&dh(&e_secret, &rs_public)?); // es
    let identity_bytes = state.decrypt_and_hash(&msg2[80..])?;
    let mut pos = 0;
    let remote_identity = decode_identity(&identity_bytes, &mut pos)?;
    if pos != identity_bytes.len() {
        return Err(NearbyError::Handshake("identity trailing bytes"));
    }
    if remote_identity.public_key != rs_public {
        return Err(NearbyError::Handshake("identity does not match static key"));
    }

    // -> s, se
    let mut msg3 = state.encrypt_and_hash(&local.keypair.public_key());
    state.mix_key(&dh(&local.keypair.secret, &re_public)?); // se
    let mut identity = Vec::new();
    encode_identity(&mut identity, &local.device);
    msg3.extend_from_slice(&state.encrypt_and_hash(&identity));
    write_raw_frame(&mut stream, FRAME_HANDSHAKE_3, &msg3)?;

    let (send_key, recv_key, handshake_hash) = state.split();
    Ok(SecureChannel {
        stream,
        send_key,
        recv_key,
        send_counter: 0,
        recv_counter: 0,
        remote_static: rs_public,
        remote_identity,
        handshake_hash,
    })
}

/// Responder (receiver) side of the handshake. A wrong PIN fails here,
/// while decrypting the first message, before any metadata is exchanged.
pub fn responder_handshake(
    stream: TcpStream,
    local: &LocalIdentity,
    pin: &str,
) -> Result<SecureChannel> {
    responder_handshake_with_secrets(stream, local, &[pin])
}

/// Like [`responder_handshake`], accepting any of `secrets` (the
/// manual PIN and/or the QR pairing token). The initiator
/// declares which kind it is using in the first PAKE frame; the
/// matching secret runs the PAKE. A declared kind with no
/// matching secret is refused.
pub fn responder_handshake_with_secrets(
    mut stream: TcpStream,
    local: &LocalIdentity,
    secrets: &[&str],
) -> Result<SecureChannel> {
    match responder_handshake_inner(&mut stream, local, secrets) {
        Ok(channel) => Ok(channel),
        Err(err) => {
            // Best-effort plaintext reject so the sender learns it was
            // refused (wrong PIN / old client) instead of a bare EOF. It
            // carries no information beyond that.
            let _ = write_raw_frame(&mut stream, FRAME_REJECT, &[]);
            Err(err)
        }
    }
}

/// Responder handshake gated by a [`PinGuard`]: expired or locked-out
/// pairing is refused before the handshake, and the outcome feeds
/// the guard's failure count. This is the receiver path the app
/// uses; bare [`responder_handshake`] remains for tests/tools.
pub fn responder_handshake_guarded(
    mut stream: TcpStream,
    local: &LocalIdentity,
    guard: &Mutex<PinGuard>,
) -> Result<SecureChannel> {
    // Reserve the attempt *before* releasing the lock: the
    // reservation counts against the failure budget while the
    // handshake runs, so parallel connections cannot each guess
    // once before any failure is recorded (the previous
    // authorize-then-record flow allowed exactly that).
    let (attempt, mut secrets) = {
        let mut guard = guard.lock().unwrap();
        match guard.begin_attempt(Instant::now()) {
            Ok(attempt) => (
                attempt,
                vec![guard.pin().to_string(), guard.token().to_string()],
            ),
            Err(err) => {
                let _ = write_raw_frame(&mut stream, FRAME_REJECT, &[]);
                return Err(err);
            }
        }
    };
    // Bound the handshake itself, whatever timeout the caller set
    // for the transfer phase: a peer that trickles PAKE/Noise
    // frames must not hold a reserved attempt (or the receiver)
    // indefinitely. Restored before returning the channel.
    let prev_read_timeout = stream.read_timeout().ok().flatten();
    let prev_write_timeout = stream.write_timeout().ok().flatten();
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let result = responder_handshake_with_secrets(stream, local, &secret_refs);
    for secret in &mut secrets {
        // SAFETY: wiping to NUL bytes keeps the String valid UTF-8;
        // it is dropped immediately after.
        wipe(unsafe { secret.as_bytes_mut() });
    }
    let succeeded = result.is_ok();
    // Completion re-checks generation/expiry/exhaustion: a
    // handshake that succeeded against a secret that rotated or
    // expired mid-flight is refused and its channel dropped.
    let completion = guard
        .lock()
        .unwrap()
        .complete_attempt(attempt, succeeded, Instant::now());
    match (result, completion) {
        (Ok(channel), Ok(())) => {
            let _ = channel.stream.set_read_timeout(prev_read_timeout);
            let _ = channel.stream.set_write_timeout(prev_write_timeout);
            Ok(channel)
        }
        (Ok(_channel), Err(err)) => Err(err),
        (Err(err), _) => Err(err),
    }
}

/// Deadline for one PAKE + Noise handshake in
/// [`responder_handshake_guarded`]. Generous for LAN RTT plus the
/// 50k-round PIN stretch on both sides; short enough that a
/// trickling peer cannot hold a reserved PIN attempt hostage.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

fn responder_handshake_inner(
    stream: &mut TcpStream,
    local: &LocalIdentity,
    secrets: &[&str],
) -> Result<SecureChannel> {
    // <- kind, pA (PAKE). Select the secret of the declared kind;
    // there is no trial-decryption with a PAKE, and trying the
    // other secret would give an attacker two guesses per
    // connection instead of one.
    let (kind, pake_payload) = read_raw_frame_capped(stream, |kind| match kind {
        FRAME_PAKE_1 => Some(33),
        _ => None,
    })?;
    if kind != FRAME_PAKE_1 || pake_payload.len() != 33 {
        return Err(NearbyError::Handshake("unexpected PAKE message"));
    }
    let declared = pake_payload[0];
    let secret = secrets
        .iter()
        .find(|candidate| secret_kind(candidate) == declared)
        .ok_or(NearbyError::Handshake("no pairing secret of declared kind"))?;
    let (pake, pake_reply) = PakeResponder::start(secret, &pake_payload)?;
    write_raw_frame(stream, FRAME_PAKE_2, &pake_reply)?;

    // <- psk, e, cA
    let (kind, msg1) = read_raw_frame_capped(stream, |kind| match kind {
        FRAME_HANDSHAKE_1 => Some(32 + 16 + 32),
        FRAME_REJECT => Some(0),
        _ => None,
    })?;
    if kind != FRAME_HANDSHAKE_1 || msg1.len() != 32 + 16 + 32 {
        return Err(NearbyError::Handshake("unexpected handshake message"));
    }
    let c_a: [u8; 32] = msg1[48..].try_into().unwrap();
    let psk = pake.verify(&c_a)?;
    let mut state = SymmetricState::initialize(&psk);
    let re_public: [u8; 32] = msg1[..32].try_into().unwrap();
    state.mix_hash(&re_public);
    state.mix_key(&re_public);
    state.decrypt_and_hash(&msg1[32..48])?;

    // -> e, ee, s, es
    let (e_secret, e_public) = ephemeral()?;
    state.mix_hash(&e_public);
    state.mix_key(&e_public);
    state.mix_key(&dh(&e_secret, &re_public)?); // ee
    let mut msg2 = e_public.to_vec();
    msg2.extend_from_slice(&state.encrypt_and_hash(&local.keypair.public_key()));
    state.mix_key(&dh(&local.keypair.secret, &re_public)?); // es
    let mut identity = Vec::new();
    encode_identity(&mut identity, &local.device);
    msg2.extend_from_slice(&state.encrypt_and_hash(&identity));
    write_raw_frame(stream, FRAME_HANDSHAKE_2, &msg2)?;

    // <- s, se
    let (kind, msg3) = read_raw_frame_capped(stream, |kind| match kind {
        FRAME_HANDSHAKE_3 => Some(1024),
        _ => None,
    })?;
    if kind != FRAME_HANDSHAKE_3 || msg3.len() < 48 + 16 {
        return Err(NearbyError::Handshake("unexpected handshake message"));
    }
    let rs_public: [u8; 32] = state
        .decrypt_and_hash(&msg3[..48])?
        .try_into()
        .map_err(|_| NearbyError::Handshake("bad static key"))?;
    state.mix_key(&dh(&e_secret, &rs_public)?); // se
    let identity_bytes = state.decrypt_and_hash(&msg3[48..])?;
    let mut pos = 0;
    let remote_identity = decode_identity(&identity_bytes, &mut pos)?;
    if pos != identity_bytes.len() {
        return Err(NearbyError::Handshake("identity trailing bytes"));
    }
    if remote_identity.public_key != rs_public {
        return Err(NearbyError::Handshake("identity does not match static key"));
    }

    let (recv_key, send_key, handshake_hash) = state.split();
    // The channel owns a clone of the socket; the caller keeps no handle.
    let stream = stream.try_clone()?;
    Ok(SecureChannel {
        stream,
        send_key,
        recv_key,
        send_counter: 0,
        recv_counter: 0,
        remote_static: rs_public,
        remote_identity,
        handshake_hash,
    })
}

fn hash_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hasher.finalize(), size))
}

/// Send files to a receiver over the encrypted channel. Blocks until
/// accepted/rejected and verified.
pub fn send_files(
    addr: SocketAddr,
    local: &LocalIdentity,
    pin: &str,
    paths: &[PathBuf],
) -> Result<()> {
    send_files_with_control(addr, local, pin, paths, None)
}

/// [`send_files`] with progress reporting and pause/resume/cancel.
pub fn send_files_with_control(
    addr: SocketAddr,
    local: &LocalIdentity,
    pin: &str,
    paths: &[PathBuf],
    control: Option<Arc<TransferControl>>,
) -> Result<()> {
    let result = send_files_inner(addr, local, pin, paths, control.as_deref());
    if let Some(c) = &control {
        c.finish(result.is_ok());
    }
    result
}

fn send_files_inner(
    addr: SocketAddr,
    local: &LocalIdentity,
    pin: &str,
    paths: &[PathBuf],
    control: Option<&TransferControl>,
) -> Result<()> {
    if paths.is_empty() || paths.len() > 100_000 {
        return Err(NearbyError::Invalid("bad file count"));
    }
    let mut files = Vec::new();
    for path in paths {
        let (sha256, size) = hash_file(path)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or(NearbyError::Invalid("path has no file name"))?;
        files.push(FileMeta { name, size, sha256 });
    }
    let header = TransferHeader {
        sender: local.device.clone(),
        files,
    };
    // Refuse locally what the receiver must refuse (unsafe name,
    // size overflow) instead of a false-ready send.
    let total = validate_header(&header)?;
    if let Some(c) = control {
        c.set_totals(total, header.files.len());
    }
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    let mut channel = initiator_handshake(stream, local, pin)?;
    channel.send_frame(FRAME_HEADER, &encode_header(&header))?;
    let (kind, _) = channel.recv_frame()?;
    if kind == FRAME_REJECT {
        return Err(NearbyError::Rejected);
    }
    if kind != FRAME_ACCEPT {
        return Err(NearbyError::Invalid("expected accept"));
    }
    // A user may pause for a long time; don't let the socket timeout
    // kill a paused-but-healthy session.
    let _ = channel.set_read_timeout(Some(Duration::from_secs(3600)));
    for (idx, path) in paths.iter().enumerate() {
        if let Some(c) = control {
            c.set_current(&header.files[idx].name);
        }
        let mut file = fs::File::open(path)?;
        let mut offset = 0u64;
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let _permit = match control {
                Some(c) => Some(c.begin_chunk()?),
                None => None,
            };
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            // File grew since hashing: sending more than the
            // header declared would fail receiver verification.
            if offset + n as u64 > header.files[idx].size {
                return Err(NearbyError::Invalid("file changed during send"));
            }
            channel.send_frame(FRAME_CHUNK, &encode_chunk(idx as u32, offset, &buf[..n]))?;
            offset += n as u64;
            if let Some(c) = control {
                c.add_bytes(n as u64);
            }
        }
        if offset != header.files[idx].size {
            return Err(NearbyError::Invalid("file changed during send"));
        }
        if let Some(c) = control {
            c.file_done();
        }
    }
    channel.send_frame(FRAME_DONE, &[])?;
    let (kind, _) = channel.recv_frame()?;
    if kind != FRAME_ACK {
        return Err(NearbyError::Invalid("expected ack"));
    }
    Ok(())
}

/// A received file name must already be a plain basename: path
/// separators are refused, not stripped (stripping silently
/// renames `../../x` to `x`), as are control/format characters,
/// Windows-reserved stems and trailing dot/space, and names over
/// the 255-byte filesystem limit.
fn safe_file_name(name: &str) -> Result<String> {
    let stem = name.split('.').next().unwrap_or("");
    let reserved = matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if name.is_empty()
        || name.len() > 255
        || name.trim() != name
        || name.ends_with(['.', ' '])
        || name.contains(['/', '\\', '<', '>', ':', '"', '|', '?', '*'])
        || has_control_or_format(name)
        || reserved
    {
        return Err(NearbyError::Invalid("unsafe file name"));
    }
    Ok(name.to_string())
}

/// Accept one incoming transfer on `listener`: run the encrypted
/// handshake (wrong PIN fails it), then receive + SHA-256-verify files
/// into `dest`. Returns written paths. Partial outputs are removed on
/// any failure.
pub fn receive_once(
    listener: &TcpListener,
    dest: &Path,
    local: &LocalIdentity,
    expected_pin: &str,
) -> Result<Vec<PathBuf>> {
    receive_once_with_control(listener, dest, local, expected_pin, None)
}

/// [`receive_once`] with progress reporting and pause/resume/cancel.
pub fn receive_once_with_control(
    listener: &TcpListener,
    dest: &Path,
    local: &LocalIdentity,
    expected_pin: &str,
    control: Option<Arc<TransferControl>>,
) -> Result<Vec<PathBuf>> {
    let (stream, _peer) = listener.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    let mut channel = responder_handshake(stream, local, expected_pin)?;
    let (kind, payload) = channel.recv_frame()?;
    if kind != FRAME_HEADER {
        return Err(NearbyError::Invalid("expected header"));
    }
    let header = decode_header(&payload)?;
    if header.sender.public_key != channel.remote_static() {
        let _ = channel.send_frame(FRAME_REJECT, &[]);
        return Err(NearbyError::Handshake(
            "header sender is not the handshake peer",
        ));
    }
    receive_files(&mut channel, &header, dest, control)
}

/// Receive the files described by `header` over an established channel
/// (sends ACCEPT, then ACK after SHA-256 verification). Sanitized,
/// unique-ified names; partial outputs removed on any failure. Shared by
/// [`receive_once`] and the app's accept-prompt flow.
pub fn receive_files(
    channel: &mut SecureChannel,
    header: &TransferHeader,
    dest: &Path,
    control: Option<Arc<TransferControl>>,
) -> Result<Vec<PathBuf>> {
    let result = receive_files_inner(channel, header, dest, control.as_deref());
    if let Some(c) = &control {
        c.finish(result.is_ok());
    }
    result
}

fn receive_files_inner(
    channel: &mut SecureChannel,
    header: &TransferHeader,
    dest: &Path,
    control: Option<&TransferControl>,
) -> Result<Vec<PathBuf>> {
    // The header sender must be exactly the identity authenticated
    // in the handshake — not merely the same key under a
    // trusted-sounding name (the accept prompt and trust store
    // read the header).
    if header.sender != *channel.remote_identity() {
        let _ = channel.send_frame(FRAME_REJECT, &[]);
        return Err(NearbyError::Handshake(
            "header sender is not the handshake peer",
        ));
    }
    let total = validate_header(header)?;
    if let Some(c) = control {
        c.set_totals(total, header.files.len());
        if let Some(first) = header.files.first() {
            c.set_current(&first.name);
        }
    }
    let _ = channel.set_read_timeout(Some(Duration::from_secs(3600)));
    fs::create_dir_all(dest)?;
    // Prepare output files with create_new: an existing entry —
    // including a dangling symlink, which `exists()` misses — is
    // never truncated or written through; the name is uniquified.
    // Any preparation failure removes files already created.
    let mut outputs: Vec<(PathBuf, fs::File, Sha256, u64)> = Vec::new();
    let prepare = |outputs: &mut Vec<(PathBuf, fs::File, Sha256, u64)>| -> Result<()> {
        for meta in &header.files {
            let name = safe_file_name(&meta.name)?;
            let mut created = None;
            for n in 0..10_000u32 {
                let candidate = if n == 0 {
                    name.clone()
                } else {
                    let suffix = format!(" ({n})");
                    format!("{}{suffix}", truncate_bytes(&name, 255 - suffix.len()))
                };
                let path = dest.join(&candidate);
                match fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(file) => {
                        created = Some((path, file));
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(NearbyError::Io(e)),
                }
            }
            let (path, file) =
                created.ok_or(NearbyError::Invalid("cannot uniquify received file name"))?;
            outputs.push((path, file, Sha256::new(), 0));
        }
        Ok(())
    };
    if let Err(err) = prepare(&mut outputs) {
        for (path, ..) in &outputs {
            let _ = fs::remove_file(path);
        }
        return Err(err);
    }
    let result = receive_into(channel, &mut outputs, header, control);
    if let Err(err) = result {
        for (path, ..) in &outputs {
            let _ = fs::remove_file(path);
        }
        return Err(err);
    }
    // Verify every file before ACK; a mismatch removes *all*
    // outputs, not just the mismatched one.
    let mut written = Vec::new();
    let mut mismatch: Option<String> = None;
    for (i, (path, file, hasher, received)) in outputs.into_iter().enumerate() {
        drop(file);
        let meta = &header.files[i];
        if received != meta.size || hasher.finalize() != meta.sha256 {
            mismatch = Some(meta.name.clone());
        }
        written.push(path);
    }
    if let Some(name) = mismatch {
        for path in &written {
            let _ = fs::remove_file(path);
        }
        return Err(NearbyError::HashMismatch(name));
    }
    if let Err(err) = channel.send_frame(FRAME_ACK, &[]) {
        for path in &written {
            let _ = fs::remove_file(path);
        }
        return Err(err);
    }
    Ok(written)
}

fn receive_into(
    channel: &mut SecureChannel,
    outputs: &mut [(PathBuf, fs::File, Sha256, u64)],
    header: &TransferHeader,
    control: Option<&TransferControl>,
) -> Result<()> {
    channel.send_frame(FRAME_ACCEPT, &[])?;
    let mut completed: Vec<bool> = header.files.iter().map(|f| f.size == 0).collect();
    loop {
        if let Some(c) = control {
            if let Err(err) = c.wait_if_paused() {
                let _ = channel.send_frame(FRAME_REJECT, &[]);
                return Err(err);
            }
        }
        let (kind, payload) = channel.recv_frame()?;
        match kind {
            FRAME_CHUNK => {
                let (idx, offset, data) = decode_chunk(&payload)?;
                let slot = outputs
                    .get_mut(idx as usize)
                    .ok_or(NearbyError::Invalid("chunk for unknown file"))?;
                // Strict sequence: the offset must be exactly the
                // bytes already received (no replay, reorder, or
                // gap), and a chunk may not exceed the declared
                // size — otherwise a peer fills the disk or
                // appends past the verified length.
                let declared = header.files[idx as usize].size;
                if data.is_empty() || offset != slot.3 || slot.3 + data.len() as u64 > declared {
                    return Err(NearbyError::Invalid("chunk out of sequence"));
                }
                slot.1.write_all(data)?;
                slot.2.update(data);
                slot.3 += data.len() as u64;
                if slot.3 == declared && !completed[idx as usize] {
                    completed[idx as usize] = true;
                    if let Some(c) = control {
                        c.file_done();
                    }
                }
                if let Some(c) = control {
                    c.add_bytes(data.len() as u64);
                    c.set_current(&header.files[idx as usize].name);
                }
            }
            FRAME_DONE => {
                if !payload.is_empty()
                    || outputs
                        .iter()
                        .zip(&header.files)
                        .any(|(slot, meta)| slot.3 != meta.size)
                {
                    return Err(NearbyError::Invalid("done before transfer complete"));
                }
                return Ok(());
            }
            _ => return Err(NearbyError::Invalid("unexpected frame")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-nearby-test-{}-{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn identity_and_pin() {
        let a = LocalIdentity::generate("Roshan-PC").unwrap();
        let b = LocalIdentity::generate("Roshan-PC").unwrap();
        assert_ne!(a.device.id, b.device.id);
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.device.id_hex().len(), 32);
        assert_eq!(a.device.fingerprint(), a.fingerprint());
        let pin = generate_pin();
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(derive_pin(b"secret", 7), derive_pin(b"secret", 7));
        assert_ne!(derive_pin(b"secret", 7), derive_pin(b"secret", 8));
        assert!(verify_pin("123456", "123456"));
        assert!(!verify_pin("123456", "123457"));
        assert!(!verify_pin("123456", "12345"));
        assert_ne!(pake_w_wide("123456"), pake_w_wide("123457"));
        assert_eq!(pake_w_wide("123456"), pake_w_wide("123456"));
    }

    #[test]
    fn static_fingerprint_is_stable_and_persisted() {
        // Same secret -> same public key and fingerprint, every time.
        let secret = [7u8; 32];
        let one = StaticKeypair::from_secret(secret);
        let two = StaticKeypair::from_secret(secret);
        assert_eq!(one.public_key(), two.public_key());
        assert_eq!(one.fingerprint(), two.fingerprint());
        assert_ne!(
            one.fingerprint(),
            StaticKeypair::from_secret([8u8; 32]).fingerprint()
        );

        // Persisted identity survives reload with the same fingerprint/id.
        let dir = tempdir("identity");
        let path = dir.join("nearby-identity.key");
        let first = LocalIdentity::load_or_create("Roshan-PC", &path).unwrap();
        let second = LocalIdentity::load_or_create("Roshan-PC", &path).unwrap();
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.device.id, second.device.id);
        assert_eq!(first.device.public_key, second.device.public_key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mdns_query_and_announcement_roundtrip() {
        let query = decode_packet(&encode_discovery_query()).unwrap();
        assert_eq!(query.questions.len(), 1);
        assert_eq!(query.questions[0].name, SERVICE_TYPE);
        assert_eq!(query.questions[0].qtype, TYPE_PTR);

        let local = LocalIdentity::generate("Roshan-PC").unwrap();
        let identity = &local.device;
        let packet = encode_announcement(
            identity,
            "roshan-pc",
            53317,
            Some(Ipv4Addr::new(192, 168, 1, 42)),
        );
        let decoded = decode_packet(&packet).unwrap();
        assert_eq!(decoded.answers.len(), 4);
        match &decoded.answers[0].data {
            RecordData::Ptr(target) => assert!(target.contains("Roshan-PC")),
            other => panic!("expected PTR, got {other:?}"),
        }
        match &decoded.answers[1].data {
            RecordData::Srv { port, target, .. } => {
                assert_eq!(*port, 53317);
                assert_eq!(target, "roshan-pc.local");
            }
            other => panic!("expected SRV, got {other:?}"),
        }
        match &decoded.answers[2].data {
            RecordData::Txt(map) => {
                assert_eq!(map.get("id"), Some(&identity.id_hex()));
                assert_eq!(map.get("name").map(String::as_str), Some("Roshan-PC"));
                assert_eq!(map.get("fp"), Some(&identity.fingerprint()));
                assert_eq!(map.get("v").map(String::as_str), Some("3"));
            }
            other => panic!("expected TXT, got {other:?}"),
        }
        match &decoded.answers[3].data {
            RecordData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(192, 168, 1, 42)),
            other => panic!("expected A, got {other:?}"),
        }
        assert!(decode_packet(&[0u8; 5]).is_err());
        assert!(decode_packet(&packet[..packet.len() - 3]).is_err());
    }

    #[test]
    fn header_and_chunk_framing_roundtrip() {
        let header = TransferHeader {
            sender: LocalIdentity::generate("Laptop").unwrap().device,
            files: vec![FileMeta {
                name: "a.txt".into(),
                size: 3,
                sha256: [9u8; 32],
            }],
        };
        assert_eq!(decode_header(&encode_header(&header)).unwrap(), header);
        let chunk = encode_chunk(2, 4096, b"payload");
        let (idx, offset, data) = decode_chunk(&chunk).unwrap();
        assert_eq!((idx, offset, data), (2, 4096, b"payload".as_slice()));
        assert!(decode_header(b"NOPE").is_err());
        // v1/v2 headers are not accepted by the v3 decoder.
        for old in [b'1', b'2'] {
            let mut legacy = encode_header(&header);
            legacy[5] = old;
            assert!(decode_header(&legacy).is_err());
        }
    }

    #[test]
    fn handshake_authenticates_identities_and_binds_transcript() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let receiver_public = receiver_id.keypair.public_key();
        let responder = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut channel = responder_handshake(stream, &receiver_id, "123456").unwrap();
            let (kind, payload) = channel.recv_frame().unwrap();
            assert_eq!(kind, FRAME_HEADER);
            assert_eq!(payload, b"secret header");
            channel.send_frame(FRAME_ACK, b"").unwrap();
            channel
        });
        let sender_id = LocalIdentity::generate("Sender").unwrap();
        let sender_public = sender_id.keypair.public_key();
        let stream = TcpStream::connect(addr).unwrap();
        let mut channel = initiator_handshake(stream, &sender_id, "123456").unwrap();
        assert_eq!(channel.remote_static(), receiver_public);
        assert_eq!(channel.remote_identity().name, "Receiver");
        channel.send_frame(FRAME_HEADER, b"secret header").unwrap();
        let (kind, payload) = channel.recv_frame().unwrap();
        assert_eq!((kind, payload.as_slice()), (FRAME_ACK, b"".as_slice()));

        let responder_channel = responder.join().unwrap();
        assert_eq!(responder_channel.remote_static(), sender_public);
        assert_eq!(responder_channel.remote_identity().name, "Sender");
        // Same transcript hash on both sides (channel binding).
        assert_eq!(channel.handshake_hash(), responder_channel.handshake_hash());
    }

    #[test]
    fn tcp_transfer_end_to_end_encrypted() {
        let src = tempdir("src");
        let dst = tempdir("dst");
        let f1 = src.join("hello.txt");
        let f2 = src.join("big.bin");
        fs::write(&f1, b"hello nearby world").unwrap();
        fs::write(&f2, vec![42u8; 200_000]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let receiver =
            std::thread::spawn(move || receive_once(&listener, &dst_clone, &receiver_id, "123456"));
        let sender_id = LocalIdentity::generate("Sender").unwrap();
        send_files(addr, &sender_id, "123456", &[f1, f2]).unwrap();
        let written = receiver.join().unwrap().unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(
            fs::read(dst.join("hello.txt")).unwrap(),
            b"hello nearby world"
        );
        assert_eq!(fs::read(dst.join("big.bin")).unwrap(), vec![42u8; 200_000]);
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn tcp_transfer_wrong_pin_fails_handshake() {
        let src = tempdir("src2");
        let dst = tempdir("dst2");
        let f1 = src.join("secret.txt");
        fs::write(&f1, b"secret").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let receiver =
            std::thread::spawn(move || receive_once(&listener, &dst_clone, &receiver_id, "999999"));
        let sender_id = LocalIdentity::generate("Sender").unwrap();
        let result = send_files(addr, &sender_id, "123456", &[f1]);
        // v3: the initiator itself detects the mismatch at PAKE
        // key confirmation (cB), before Noise message 1.
        assert!(
            matches!(result, Err(NearbyError::Handshake(_))),
            "{result:?}"
        );
        assert!(matches!(
            receiver.join().unwrap(),
            Err(NearbyError::Handshake(_))
        ));
        assert!(!dst.join("secret.txt").exists());
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn plaintext_v1_peer_is_rejected() {
        let dst = tempdir("dst-v1");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let receiver =
            std::thread::spawn(move || receive_once(&listener, &dst_clone, &receiver_id, "123456"));
        // Old v1 framing: [kind][len][UNIFY1 header...], no version byte.
        let mut stream = TcpStream::connect(addr).unwrap();
        let payload = b"UNIFY1old-plaintext-header";
        stream.write_all(&[FRAME_HEADER]).unwrap();
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(payload).unwrap();
        assert!(matches!(
            receiver.join().unwrap(),
            Err(NearbyError::Handshake(_))
        ));
        let _ = fs::remove_dir_all(&dst);
    }

    /// Forward frames between two sockets; optionally flip a byte in the
    /// first chunk frame and record what chunk bytes looked like on the wire.
    fn proxy_frames(
        mut from: TcpStream,
        mut to: TcpStream,
        tamper_chunk: bool,
        captured: std::sync::mpsc::Sender<Vec<u8>>,
    ) {
        let mut tampered = false;
        loop {
            let mut head = [0u8; 6];
            if from.read_exact(&mut head).is_err() {
                let _ = to.shutdown(std::net::Shutdown::Write);
                return;
            }
            let len = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
            let mut payload = vec![0u8; len];
            if from.read_exact(&mut payload).is_err() {
                return;
            }
            if head[1] == FRAME_CHUNK {
                let _ = captured.send(payload.clone());
                if tamper_chunk && !tampered {
                    tampered = true;
                    let last = payload.len() - 1;
                    payload[last] ^= 0x01;
                }
            }
            if to.write_all(&head).is_err() || to.write_all(&payload).is_err() {
                return;
            }
        }
    }

    #[test]
    fn tampered_frame_is_rejected_and_wire_is_encrypted() {
        let src = tempdir("src3");
        let dst = tempdir("dst3");
        let marker = b"PLAINTEXT-MARKER-that-must-not-appear-on-the-wire";
        let f1 = src.join("marked.bin");
        fs::write(&f1, marker.repeat(40)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let receiver_addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let receiver =
            std::thread::spawn(move || receive_once(&listener, &dst_clone, &receiver_id, "123456"));

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (capture_tx, capture_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let proxy = std::thread::spawn(move || {
            let (client, _) = proxy_listener.accept().unwrap();
            let server = TcpStream::connect(receiver_addr).unwrap();
            let client_read = client.try_clone().unwrap();
            let server_write = server.try_clone().unwrap();
            let up = std::thread::spawn(move || {
                proxy_frames(client_read, server_write, true, capture_tx)
            });
            let (sink_tx, _sink_rx) = std::sync::mpsc::channel::<Vec<u8>>();
            proxy_frames(server, client, false, sink_tx);
            let _ = up.join();
        });

        let sender_id = LocalIdentity::generate("Sender").unwrap();
        let result = send_files(proxy_addr, &sender_id, "123456", &[f1]);
        assert!(result.is_err(), "tampered transfer must fail: {result:?}");
        assert!(matches!(
            receiver.join().unwrap(),
            Err(NearbyError::Handshake(_))
        ));
        // Partial output was cleaned up.
        assert!(!dst.join("marked.bin").exists());
        // The chunk on the wire was ciphertext, not the file contents.
        let captured = capture_rx.recv().unwrap();
        assert!(
            !captured
                .windows(marker.len())
                .any(|window| window == marker.as_slice()),
            "file contents leaked in plaintext"
        );
        let _ = proxy.join();
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn trust_store_tofu_mismatch_and_persistence() {
        let dir = tempdir("trust");
        let path = dir.join("trusted-devices.txt");
        let alice = LocalIdentity::generate("Alice-PC").unwrap();
        let impostor = LocalIdentity::generate("Alice-PC").unwrap();
        let bob = LocalIdentity::generate("Bob-Laptop").unwrap();

        let mut store = TrustStore::load(&path).unwrap();
        assert_eq!(store.assess(&alice.device), TrustAssessment::Unknown);
        store.trust(&alice.device, None).unwrap();
        assert_eq!(
            store.assess(&alice.device),
            TrustAssessment::Trusted { auto_accept: false }
        );
        // Same name, different key: mismatch, never trusted.
        match store.assess(&impostor.device) {
            TrustAssessment::KeyMismatch {
                known_fingerprint,
                presented_fingerprint,
            } => {
                assert_eq!(known_fingerprint, alice.fingerprint());
                assert_eq!(presented_fingerprint, impostor.fingerprint());
            }
            other => panic!("expected mismatch, got {other:?}"),
        }
        assert_eq!(
            store.assess_discovered("Alice-PC", &alice.fingerprint()),
            TrustAssessment::Trusted { auto_accept: false }
        );
        assert!(matches!(
            store.assess_discovered("Alice-PC", &impostor.fingerprint()),
            TrustAssessment::KeyMismatch { .. }
        ));
        // Auto-accept opt-in + persistence round-trip.
        assert!(store
            .set_auto_accept(&alice.device.public_key, true)
            .unwrap());
        store.trust(&bob.device, Some(true)).unwrap();
        let reloaded = TrustStore::load(&path).unwrap();
        assert_eq!(reloaded.devices().len(), 2);
        assert_eq!(
            reloaded.assess(&alice.device),
            TrustAssessment::Trusted { auto_accept: true }
        );
        // Re-trusting preserves auto-accept unless explicitly changed.
        let mut reloaded = reloaded;
        reloaded.trust(&alice.device, None).unwrap();
        assert_eq!(
            reloaded.assess(&alice.device),
            TrustAssessment::Trusted { auto_accept: true }
        );
        // Explicitly accepting the new key replaces the pin.
        reloaded.trust(&impostor.device, None).unwrap();
        assert_eq!(
            reloaded.assess(&impostor.device),
            TrustAssessment::Trusted { auto_accept: false }
        );
        assert!(matches!(
            reloaded.assess(&alice.device),
            TrustAssessment::KeyMismatch { .. }
        ));
        // Removal.
        assert!(reloaded.remove(&bob.device.public_key).unwrap());
        assert!(!reloaded.remove(&bob.device.public_key).unwrap());
        assert_eq!(TrustStore::load(&path).unwrap().devices().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairing_payload_roundtrip() {
        let info = PairingInfo {
            name: "Roshan's PC & Laptop".into(),
            fingerprint: "3f9a-c41d-77e0-1b2c".into(),
            pin: "123456".into(),
            token: None,
            addr: Some("192.168.1.42:48123".into()),
        };
        let payload = pairing_payload(&info);
        assert!(payload.starts_with("crabby-share://pair?v=3&"));
        assert_eq!(parse_pairing_payload(&payload), Some(info));
        // The payload fits a QR symbol comfortably.
        let qr = crate::qr::encode_text(&payload).unwrap();
        assert!(qr.version() <= 8, "version {}", qr.version());
        assert_eq!(parse_pairing_payload("https://example.com"), None);
        assert_eq!(parse_pairing_payload("crabby-share://pair?name=x"), None);

        // Token payloads carry no PIN.
        let token = generate_pairing_token();
        assert!(token.starts_with("ct1_") && token.len() == 36);
        let info = PairingInfo {
            name: "Receiver".into(),
            fingerprint: "3f9a-c41d-77e0-1b2c".into(),
            pin: "123456".into(),
            token: Some(token.clone()),
            addr: None,
        };
        let payload = pairing_payload(&info);
        assert!(!payload.contains("pin="), "{payload}");
        assert!(!payload.contains("123456"), "{payload}");
        let parsed = parse_pairing_payload(&payload).unwrap();
        assert_eq!(parsed.token.as_deref(), Some(token.as_str()));
        assert_eq!(parsed.secret(), token);
        // Token and PIN derive different PAKE scalars; the token
        // scalar is stable.
        assert_ne!(pake_w_wide(&token), pake_w_wide("123456"));
        assert_eq!(pake_w_wide(&token), pake_w_wide(&token));
    }

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn pake_m_n_points_are_pinned_and_distinct() {
        // Nothing-up-my-sleeve points: encodings pinned so any
        // derivation change is a deliberate, visible protocol
        // break (and so companion ports can check their M/N).
        assert_eq!(
            hex32(&spake2_m().compress()),
            "6628ec8ff159dd4b0625c20df7f1f29435a5d6c840be9958077c0137445f383d"
        );
        assert_eq!(
            hex32(&spake2_n().compress()),
            "c85ef7a6177cd138dc0461f204d5501dbea406cd4ccd1ba6a196118e89877037"
        );
        assert_ne!(spake2_m(), spake2_n());
        assert!(!spake2_m().is_identity() && !spake2_n().is_identity());
    }

    #[test]
    fn pake_roundtrip_wrong_pin_and_token() {
        // Deterministic ephemerals: same PIN -> same PSK, mutual
        // key confirmation verifies.
        let x = [0x11u8; 64];
        let y = [0x22u8; 64];
        let (initiator, payload_a) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        assert_eq!(payload_a.len(), 33);
        assert_eq!(payload_a[0], SECRET_KIND_PIN);
        let (responder, payload_b) =
            PakeResponder::start_with_ephemeral("123456", &payload_a, y).unwrap();
        let (psk_i, c_a) = initiator.finish(&payload_b).unwrap();
        assert_eq!(responder.verify(&c_a).unwrap(), psk_i);

        // Fresh ephemerals -> fresh PSK (forward secrecy of the
        // PAKE layer; the Noise ephemerals add their own).
        let (initiator, payload_a2) = PakeInitiator::start("123456").unwrap();
        let (responder, payload_b2) = PakeResponder::start("123456", &payload_a2).unwrap();
        let (psk_i2, c_a2) = initiator.finish(&payload_b2).unwrap();
        assert_eq!(responder.verify(&c_a2).unwrap(), psk_i2);
        assert_ne!(psk_i, psk_i2);

        // Wrong PIN on the responder side: initiator key
        // confirmation fails. Wrong PIN on the initiator side:
        // responder confirmation fails. Either way no PSK is
        // accepted, and each attempt tested exactly one guess.
        let (initiator, payload_a) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let (_responder, payload_b) =
            PakeResponder::start_with_ephemeral("999999", &payload_a, y).unwrap();
        assert!(matches!(
            initiator.finish(&payload_b),
            Err(NearbyError::Handshake(_))
        ));
        let (initiator, payload_a) = PakeInitiator::start_with_ephemeral("999999", x).unwrap();
        let (responder, payload_b) =
            PakeResponder::start_with_ephemeral("123456", &payload_a, y).unwrap();
        // Initiator with the wrong PIN cannot even produce a tag
        // the responder accepts: its finish() rejects cB first.
        assert!(initiator.finish(&payload_b).is_err());
        assert!(responder.verify(&[0u8; 32]).is_err());

        // QR token runs through the same PAKE, declared by kind.
        let token = generate_pairing_token();
        let (initiator, payload_a) = PakeInitiator::start_with_ephemeral(&token, x).unwrap();
        assert_eq!(payload_a[0], SECRET_KIND_TOKEN);
        let (responder, payload_b) =
            PakeResponder::start_with_ephemeral(&token, &payload_a, y).unwrap();
        let (psk_i, c_a) = initiator.finish(&payload_b).unwrap();
        assert_eq!(responder.verify(&c_a).unwrap(), psk_i);
        // Kind mismatch is refused before any group operation on
        // the share: a token declaration against a PIN-only
        // responder (and vice versa) never starts.
        assert!(PakeResponder::start_with_ephemeral("123456", &payload_a, y).is_err());
        let (_initiator, pin_payload) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        assert!(PakeResponder::start_with_ephemeral(&token, &pin_payload, y).is_err());
    }

    #[test]
    fn pake_rejects_tampered_reflected_and_invalid_shares() {
        let x = [0x33u8; 64];
        let y = [0x44u8; 64];
        let (_initiator, payload_a) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let (_responder, payload_b) =
            PakeResponder::start_with_ephemeral("123456", &payload_a, y).unwrap();

        // Tampered confirmation tag.
        let (initiator, _) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let mut bad = payload_b.clone();
        bad[40] ^= 1;
        assert!(initiator.finish(&bad).is_err());
        // Tampered share (still canonical length, wrong point/tag).
        let (initiator, _) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let mut bad = payload_b.clone();
        bad[0] ^= 1;
        assert!(initiator.finish(&bad).is_err());
        // Non-canonical share encoding.
        let (initiator, _) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let mut bad = payload_b.clone();
        bad[..32].copy_from_slice(&[0xffu8; 32]);
        assert!(initiator.finish(&bad).is_err());
        // Identity share.
        let (initiator, _) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let mut bad = payload_b.clone();
        bad[..32].copy_from_slice(&[0u8; 32]);
        assert!(initiator.finish(&bad).is_err());
        // Truncated / oversized payloads.
        let (initiator, _) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        assert!(initiator.finish(&payload_b[..63]).is_err());
        let (initiator, _) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let mut long = payload_b.clone();
        long.push(0);
        assert!(initiator.finish(&long).is_err());
        // Reflection: pA replayed as pB (with the real cB or a
        // zero tag) never confirms — M != N role separation.
        let (initiator, payload_a) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let mut reflected = payload_a[1..].to_vec();
        reflected.extend_from_slice(&payload_b[32..]);
        assert!(initiator.finish(&reflected).is_err());

        // Responder side mirrors: invalid/identity/truncated pA.
        for bad_a in [
            {
                let mut v = vec![SECRET_KIND_PIN];
                v.extend_from_slice(&[0xffu8; 32]);
                v
            },
            {
                let mut v = vec![SECRET_KIND_PIN];
                v.extend_from_slice(&[0u8; 32]);
                v
            },
            vec![SECRET_KIND_PIN, 1, 2, 3],
            vec![9u8; 33], // unknown kind byte
        ] {
            assert!(
                PakeResponder::start_with_ephemeral("123456", &bad_a, y).is_err(),
                "accepted bad PAKE payload {bad_a:?}"
            );
        }
    }

    #[test]
    fn pake_capture_gives_no_offline_pin_test() {
        // Shape of the offline-attack argument, as a regression
        // test: from a captured transcript (pA, pB, cB) an
        // attacker who guesses a PIN and runs the *responder*
        // derivation with their own ephemeral gets a PSK/tag pair
        // that does not match the capture — checking the guess
        // requires the honest ephemeral (or solving DH), i.e. an
        // online interaction. This does not prove PAKE security;
        // it pins that no transcript field is a direct function
        // of the PIN alone (the v2 failure mode).
        let (initiator, payload_a) = PakeInitiator::start("123456").unwrap();
        let (_responder, payload_b) = PakeResponder::start("123456", &payload_a).unwrap();
        let (real_psk, _c_a) = initiator.finish(&payload_b).unwrap();
        for guess in ["000000", "123455", "123457", "999999"] {
            let (_fake, fake_reply) = PakeResponder::start(guess, &payload_a).unwrap();
            assert_ne!(&fake_reply[32..], &payload_b[32..]);
        }
        // Even the correct PIN with a fresh ephemeral does not
        // reproduce the captured PSK.
        let (initiator2, payload_a2) = PakeInitiator::start("123456").unwrap();
        let (_responder2, payload_b2) = PakeResponder::start("123456", &payload_a2).unwrap();
        let (psk2, _) = initiator2.finish(&payload_b2).unwrap();
        assert_ne!(real_psk, psk2);
    }

    #[test]
    fn handshake_rejects_v2_downgrade_and_pake_skip() {
        // A v2 peer (PIN-as-PSK) is refused at the version byte:
        // no downgrade path back to offline-guessable pairing.
        for version in [1u8, 2] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let receiver_id = LocalIdentity::generate("Receiver").unwrap();
            let responder = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                responder_handshake(stream, &receiver_id, "123456").map(|_| ())
            });
            let mut stream = TcpStream::connect(addr).unwrap();
            // Raw legacy frame: [version][kind][len][payload].
            stream
                .write_all(&[version, FRAME_HANDSHAKE_1, 0, 0, 0, 0])
                .unwrap();
            assert!(responder.join().unwrap().is_err());
        }
        // A v3 peer that skips the PAKE and opens with Noise
        // message 1 is refused.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let responder = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            responder_handshake(stream, &receiver_id, "123456").map(|_| ())
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        write_raw_frame(&mut stream, FRAME_HANDSHAKE_1, &[0u8; 80]).unwrap();
        assert!(responder.join().unwrap().is_err());
    }

    #[test]
    fn pin_guard_expiry_lockout_rotation() {
        let t0 = Instant::now();
        let mut guard = PinGuard::at(
            "123456".into(),
            t0,
            Duration::from_secs(600),
            5,
            Duration::from_secs(300),
        );
        assert!(guard.authorize(t0).is_ok());
        assert_eq!(guard.pin(), "123456");
        let first_token = guard.token().to_string();

        // Four failures: still open. Fifth: lockout.
        for _ in 0..4 {
            assert!(!guard.record_failure(t0));
            assert!(guard.authorize(t0).is_ok());
        }
        assert!(guard.record_failure(t0));
        assert!(guard.is_locked(t0));
        assert!(guard.authorize(t0).is_err());
        // Success does not clear an active lockout.
        guard.record_success();
        assert!(guard.authorize(t0).is_err());

        // After lockout: rotation due; rotating clears everything
        // and changes both secrets.
        let t1 = t0 + Duration::from_secs(301);
        assert!(guard.needs_rotation(t1));
        guard.rotate(t1);
        assert!(guard.authorize(t1).is_ok());
        assert_eq!(guard.failures(), 0);
        assert_ne!(guard.token(), first_token);

        // Expiry: authorize fails and rotation is due.
        let t2 = t1 + Duration::from_secs(600);
        assert!(guard.is_expired(t2));
        assert!(guard.authorize(t2).is_err());
        assert!(guard.needs_rotation(t2));
    }

    #[test]
    fn guarded_handshake_accepts_pin_or_token_and_locks_out() {
        // Token path: sender uses the QR token as the secret.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let guard = Arc::new(Mutex::new(PinGuard::new("123456".into())));
        let token = guard.lock().unwrap().token().to_string();
        let thread_guard = guard.clone();
        let responder = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            responder_handshake_guarded(stream, &receiver_id, &thread_guard)
                .map(|c| c.remote_identity().name.clone())
        });
        let sender_id = LocalIdentity::generate("Sender").unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let channel = initiator_handshake(stream, &sender_id, &token).unwrap();
        assert_eq!(channel.remote_identity().name, "Receiver");
        assert_eq!(responder.join().unwrap().unwrap(), "Sender");
        assert_eq!(guard.lock().unwrap().failures(), 0);

        // Wrong PINs feed the lockout; once locked even the correct
        // PIN is refused until rotation.
        let guard = Arc::new(Mutex::new(PinGuard::with_limits(
            "123456".into(),
            Duration::from_secs(600),
            2,
            Duration::from_secs(300),
        )));
        for attempt in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let receiver_id = LocalIdentity::generate("Receiver").unwrap();
            let thread_guard = guard.clone();
            let responder = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                responder_handshake_guarded(stream, &receiver_id, &thread_guard).map(|_| ())
            });
            let sender_id = LocalIdentity::generate("Sender").unwrap();
            let stream = TcpStream::connect(addr).unwrap();
            // Attempts 0-1: wrong PIN. Attempt 2: correct PIN but locked.
            let secret = if attempt < 2 { "999999" } else { "123456" };
            assert!(initiator_handshake(stream, &sender_id, secret).is_err());
            assert!(responder.join().unwrap().is_err());
        }
        assert!(guard.lock().unwrap().is_locked(Instant::now()));
    }

    #[test]
    fn pin_guard_reservations_bound_parallel_guesses() {
        let t0 = Instant::now();
        let mut guard = PinGuard::at(
            "123456".into(),
            t0,
            Duration::from_secs(600),
            3,
            Duration::from_secs(300),
        );
        // Three in-flight attempts exhaust the budget: a fourth
        // parallel guess is refused before any failure is recorded.
        let a1 = guard.begin_attempt(t0).unwrap();
        let a2 = guard.begin_attempt(t0).unwrap();
        let a3 = guard.begin_attempt(t0).unwrap();
        assert_eq!(guard.in_flight(), 3);
        assert!(guard.begin_attempt(t0).is_err());
        // Failures convert reservations into spent budget.
        guard.complete_attempt(a1, false, t0).unwrap();
        guard.complete_attempt(a2, false, t0).unwrap();
        assert!(guard.begin_attempt(t0).is_err());
        guard.complete_attempt(a3, false, t0).unwrap();
        assert!(guard.is_locked(t0));
        // Lockout elapsing does not revive the PIN, and neither
        // does a stray success record: rotation is mandatory.
        let t1 = t0 + Duration::from_secs(301);
        assert!(guard.needs_rotation(t1));
        assert!(guard.authorize(t1).is_err());
        guard.record_success();
        assert!(guard.authorize(t1).is_err());
        guard.rotate(t1);
        assert!(guard.authorize(t1).is_ok());
    }

    #[test]
    fn pin_guard_rotation_invalidates_in_flight_success() {
        let t0 = Instant::now();
        let mut guard = PinGuard::at(
            "123456".into(),
            t0,
            Duration::from_secs(600),
            5,
            Duration::from_secs(300),
        );
        let attempt = guard.begin_attempt(t0).unwrap();
        guard.rotate(t0);
        // Succeeded against the old secret: refused at completion,
        // and the failure does not count against the new PIN.
        assert!(guard.complete_attempt(attempt, true, t0).is_err());
        assert_eq!(guard.failures(), 0);
        assert_eq!(guard.in_flight(), 0);
        // Expiry mid-flight likewise refuses a success.
        let attempt = guard.begin_attempt(t0).unwrap();
        let t1 = t0 + Duration::from_secs(601);
        assert!(guard.complete_attempt(attempt, true, t1).is_err());
    }

    #[test]
    fn pake_rejects_degenerate_ephemerals_and_malformed_secrets() {
        // x == 0 / y == 0 ephemerals (share == blind point).
        assert!(PakeInitiator::start_with_ephemeral("123456", [0u8; 64]).is_err());
        let x = [7u8; 64];
        let (_initiator, payload_a) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        assert!(PakeResponder::start_with_ephemeral("123456", &payload_a, [0u8; 64]).is_err());
        // A peer share equal to w*M (zero-ephemeral initiator) is
        // refused by the responder, and w*N by the initiator.
        let w = pake_w_wide("123456");
        let mut bad_a = vec![SECRET_KIND_PIN];
        bad_a.extend_from_slice(&spake2_m().mul_scalar_wide(&w).compress());
        assert!(PakeResponder::start_with_ephemeral("123456", &bad_a, [9u8; 64]).is_err());
        let (initiator, _payload) = PakeInitiator::start_with_ephemeral("123456", x).unwrap();
        let mut bad_b = spake2_n().mul_scalar_wide(&w).compress().to_vec();
        bad_b.extend_from_slice(&[0u8; 32]);
        assert!(initiator.finish(&bad_b).is_err());
        // Malformed secrets: short ct1_ token would skip stretching.
        assert!(PakeInitiator::start("ct1_short").is_err());
        assert!(PakeInitiator::start("").is_err());
        assert!(PakeInitiator::start(&"1".repeat(65)).is_err());
        assert!(PakeResponder::start("ct1_zzzz", &payload_a).is_err());
    }

    #[test]
    fn transfer_pause_resume_and_progress() {
        let src = tempdir("pause-src");
        let dst = tempdir("pause-dst");
        let big = src.join("big.bin");
        let data: Vec<u8> = (0..6_000_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&big, &data).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let receiver =
            std::thread::spawn(move || receive_once(&listener, &dst_clone, &receiver_id, "123456"));

        let control = Arc::new(TransferControl::new());
        let send_control = control.clone();
        let sender_id = LocalIdentity::generate("Sender").unwrap();
        let sender = std::thread::spawn(move || {
            send_files_with_control(addr, &sender_id, "123456", &[big], Some(send_control))
        });
        // Wait for flow, then pause and prove progress is frozen.
        while control.progress().bytes_done == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
        control.pause();
        assert_eq!(control.state(), TransferState::Paused);
        std::thread::sleep(Duration::from_millis(150));
        let frozen = control.progress().bytes_done;
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(
            control.progress().bytes_done,
            frozen,
            "paused but bytes moved"
        );
        assert!(
            frozen < data.len() as u64,
            "finished before pause took effect"
        );
        control.resume();
        sender.join().unwrap().unwrap();
        receiver.join().unwrap().unwrap();
        let progress = control.progress();
        assert_eq!(progress.state, TransferState::Done);
        assert_eq!(progress.bytes_done, data.len() as u64);
        assert_eq!(progress.bytes_total, data.len() as u64);
        assert_eq!(progress.files_done, 1);
        assert_eq!(fs::read(dst.join("big.bin")).unwrap(), data);
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn transfer_cancel_removes_partial() {
        let src = tempdir("cancel-src");
        let dst = tempdir("cancel-dst");
        let big = src.join("big.bin");
        fs::write(&big, vec![7u8; 6_000_000]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let dst_clone = dst.clone();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let receiver =
            std::thread::spawn(move || receive_once(&listener, &dst_clone, &receiver_id, "123456"));
        let control = Arc::new(TransferControl::new());
        control.pause(); // paused before the first chunk: deterministic
        let send_control = control.clone();
        let sender_id = LocalIdentity::generate("Sender").unwrap();
        let sender = std::thread::spawn(move || {
            send_files_with_control(addr, &sender_id, "123456", &[big], Some(send_control))
        });
        std::thread::sleep(Duration::from_millis(300));
        control.cancel();
        assert!(matches!(
            sender.join().unwrap(),
            Err(NearbyError::Cancelled)
        ));
        assert!(receiver.join().unwrap().is_err());
        assert!(!dst.join("big.bin").exists(), "partial output left behind");
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&dst);
    }

    #[test]
    fn proof32_trust_store_canonical_escapes_and_utf8() {
        let dir =
            std::env::temp_dir().join(format!("crabby-nearby-proof32-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trusted.tsv");
        let key = "ab".repeat(32);
        // Non-canonical escapes (%2F, lowercase), bad header,
        // non-0/1 auto-accept, non-canonical timestamps and
        // duplicate keys must not mint trusted devices.
        for text in [
            format!("crabby-trusted-devices v1\n{key}\t1\t1\t2\tbad%2Fname\tlinux\n"),
            format!("crabby-trusted-devices v1\n{key}\t1\t1\t2\tbad%0aname\tlinux\n"),
            format!("foreign header\n{key}\t1\t1\t2\tname\tlinux\n"),
            format!("crabby-trusted-devices v1\n{key}\tyes\t1\t2\tname\tlinux\n"),
            format!("crabby-trusted-devices v1\n{key}\t1\t+1\t2\tname\tlinux\n"),
        ] {
            fs::write(&path, &text).unwrap();
            assert!(
                TrustStore::load(&path).unwrap().devices().is_empty(),
                "{text:?}"
            );
        }
        fs::write(&path, format!("crabby-trusted-devices v1\n{key}\t1\t1\t2\tfirst\tlinux\n{key}\t0\t1\t2\tsecond\tlinux\n")).unwrap();
        let store = TrustStore::load(&path).unwrap();
        assert_eq!(store.devices().len(), 1);
        assert_eq!(store.devices()[0].name, "first");
        // Non-ASCII names survive save/load byte-exact.
        let mut store = TrustStore::load(&path).unwrap();
        store.devices[0].name = "café-☕".into();
        store.save().unwrap();
        assert_eq!(
            TrustStore::load(&path).unwrap().devices()[0].name,
            "café-☕"
        );
        let _ = fs::remove_dir_all(&dir);
    }
    // ---- proof46 seeded hostile/false-ready regressions ----
    #[test]
    fn proof46_pairing_payload_strict_canonical() {
        let good = "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&addr=192.168.1.42:48123";
        assert!(parse_pairing_payload(good).is_some());
        for bad in [
            // duplicate keys: appended values must not override fp/secret/addr
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&fp=0000-0000-0000-0000",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&pin=999999",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&addr=10.0.0.1:1&addr=10.0.0.2:2",
            // version missing / downgraded / duplicated, unknown keys, empty pair
            "crabby-share://pair?name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=2&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=3&v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&admin=1",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&",
            // both secrets, malformed secrets / fingerprint / name / addr
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&tok=ct1_0123456789abcdef0123456789abcdef",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=12345",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&tok=ct1_0123456789ABCDEF0123456789ABCDEF",
            "crabby-share://pair?v=3&name=Receiver&fp=3F9A-C41D-77E0-1B2C&pin=123456",
            "crabby-share://pair?v=3&name=&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=3&name=Rece%0Aiver&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&addr=192.168.1.42:0",
            "crabby-share://pair?v=3&name=Receiver&fp=3f9a-c41d-77e0-1b2c&pin=123456&addr=192.168.1.42:048123",
            // non-canonical percent escapes / plus-as-space / lossy utf8
            "crabby-share://pair?v=3&name=Rece%69ver&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=3&name=My+PC&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=3&name=%FF&fp=3f9a-c41d-77e0-1b2c&pin=123456",
            "crabby-share://pair?v=3&name=Receiver%2&fp=3f9a-c41d-77e0-1b2c&pin=123456",
        ] {
            assert!(parse_pairing_payload(bad).is_none(), "{bad}");
        }
        assert!(parse_pairing_payload(&format!("{good}&name={}", "x".repeat(4096))).is_none());
    }

    #[test]
    fn proof46_dns_strict_records() {
        let mut trailing = encode_discovery_query();
        trailing.push(0);
        assert!(decode_packet(&trailing).is_err(), "trailing junk");
        // Duplicate TXT keys: last fp must not override the first.
        let mut pkt = Vec::new();
        encode_dns_header(&mut pkt, 0, 0x8400, 0, 1, 0, 0);
        encode_name(&mut pkt, "inst._crabby-share._tcp.local");
        pkt.extend_from_slice(&TYPE_TXT.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut rdata = Vec::new();
        for s in ["fp=aaaa-aaaa-aaaa-aaaa", "fp=bbbb-bbbb-bbbb-bbbb"] {
            rdata.push(s.len() as u8);
            rdata.extend_from_slice(s.as_bytes());
        }
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
        assert!(decode_packet(&pkt).is_err(), "duplicate TXT fp");
        // PTR rdata name must stay inside rdlen.
        let mut pkt = Vec::new();
        encode_dns_header(&mut pkt, 0, 0x8400, 0, 1, 0, 0);
        encode_name(&mut pkt, "x.local");
        pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[3, b'a', b'b', b'c', 0]);
        assert!(decode_packet(&pkt).is_err(), "PTR name overruns rdata");
        // Lossy/control label bytes and oversized names.
        let mut pkt = Vec::new();
        encode_dns_header(&mut pkt, 0, 0, 1, 0, 0, 0);
        pkt.extend_from_slice(&[2, 0xff, 0x01, 0]);
        pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(decode_packet(&pkt).is_err(), "lossy label");
        let mut pkt = Vec::new();
        encode_dns_header(&mut pkt, 0, 0, 1, 0, 0, 0);
        for _ in 0..5 {
            pkt.push(63);
            pkt.extend_from_slice(&[b'a'; 63]);
        }
        pkt.push(0);
        pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(decode_packet(&pkt).is_err(), "name over 255");
        // A record with rdlen != 4 is malformed, not Other.
        let mut pkt = Vec::new();
        encode_dns_header(&mut pkt, 0, 0x8400, 0, 1, 0, 0);
        encode_name(&mut pkt, "host.local");
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&5u16.to_be_bytes());
        pkt.extend_from_slice(&[127, 0, 0, 1, 9]);
        assert!(decode_packet(&pkt).is_err(), "A rdlen 5");
    }

    #[test]
    fn proof46_header_and_identity_strict() {
        let sender = LocalIdentity::generate("Laptop").unwrap().device;
        let meta = |name: &str, size: u64| FileMeta {
            name: name.into(),
            size,
            sha256: [9u8; 32],
        };
        let good = TransferHeader {
            sender: sender.clone(),
            files: vec![meta("a.txt", 3)],
        };
        assert!(decode_header(&encode_header(&good)).is_ok());
        let mut trailing = encode_header(&good);
        trailing.push(0);
        assert!(decode_header(&trailing).is_err(), "trailing junk");
        for files in [
            vec![],
            vec![meta("a.bin", u64::MAX), meta("b.bin", 1)],
            vec![meta("../evil.txt", 1)],
            vec![meta("dir/evil.txt", 1)],
            vec![meta("dir\\evil.txt", 1)],
            vec![meta("CON", 1)],
            vec![meta("a.txt ", 1)],
            vec![meta("a:b.txt", 1)],
            vec![meta("bad\u{202e}txt", 1)],
            vec![meta(&"x".repeat(256), 1)],
        ] {
            let h = TransferHeader {
                sender: sender.clone(),
                files,
            };
            assert!(decode_header(&encode_header(&h)).is_err(), "{h:?}");
        }
        // Identity id must be bound to the public key; names canonical.
        let mut bad_id = sender.clone();
        bad_id.id = [0u8; 16];
        let h = TransferHeader {
            sender: bad_id,
            files: vec![meta("a.txt", 1)],
        };
        assert!(
            decode_header(&encode_header(&h)).is_err(),
            "id/key mismatch"
        );
        for name in ["", "bad\nname", "bad\u{202e}name"] {
            let mut s = sender.clone();
            s.name = name.into();
            let h = TransferHeader {
                sender: s,
                files: vec![meta("a.txt", 1)],
            };
            assert!(
                decode_header(&encode_header(&h)).is_err(),
                "sender name {name:?}"
            );
        }
        assert!(decode_chunk(&encode_chunk(0, 0, &vec![0u8; CHUNK_SIZE + 1])).is_err());
    }

    #[test]
    fn proof46_receive_chunk_state_machine_and_cleanup() {
        // Each scenario: (files, frames after ACCEPT, expect dest empty)
        let sender = LocalIdentity::generate("Sender").unwrap();
        let scenarios: Vec<(Vec<FileMeta>, Vec<(u8, Vec<u8>)>)> = vec![
            // replayed offset: hash matches the appended bytes, still reject
            (
                vec![FileMeta {
                    name: "a.bin".into(),
                    size: 6,
                    sha256: sha256_once(b"abcabc"),
                }],
                vec![
                    (FRAME_CHUNK, encode_chunk(0, 0, b"abc")),
                    (FRAME_CHUNK, encode_chunk(0, 0, b"abc")),
                    (FRAME_DONE, vec![]),
                ],
            ),
            // chunk larger than declared size
            (
                vec![FileMeta {
                    name: "a.bin".into(),
                    size: 3,
                    sha256: sha256_once(b"abcdef"),
                }],
                vec![
                    (FRAME_CHUNK, encode_chunk(0, 0, b"abcdef")),
                    (FRAME_DONE, vec![]),
                ],
            ),
            // DONE before completion; first file complete must also be removed
            (
                vec![
                    FileMeta {
                        name: "a.bin".into(),
                        size: 3,
                        sha256: sha256_once(b"abc"),
                    },
                    FileMeta {
                        name: "b.bin".into(),
                        size: 3,
                        sha256: sha256_once(b"xyz"),
                    },
                ],
                vec![
                    (FRAME_CHUNK, encode_chunk(0, 0, b"abc")),
                    (FRAME_DONE, vec![]),
                ],
            ),
            // DONE with trailing payload
            (
                vec![FileMeta {
                    name: "a.bin".into(),
                    size: 0,
                    sha256: sha256_once(b""),
                }],
                vec![(FRAME_DONE, b"junk".to_vec())],
            ),
        ];
        for (i, (files, frames)) in scenarios.into_iter().enumerate() {
            let dst = tempdir(&format!("proof46-recv-{i}"));
            let header = TransferHeader {
                sender: sender.device.clone(),
                files,
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let receiver_id = LocalIdentity::generate("Receiver").unwrap();
            let dst2 = dst.clone();
            let join = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut channel = responder_handshake(stream, &receiver_id, "123456").unwrap();
                receive_files(&mut channel, &header, &dst2, None)
            });
            let stream = TcpStream::connect(addr).unwrap();
            let mut channel = initiator_handshake(stream, &sender, "123456").unwrap();
            let (kind, payload) = channel.recv_frame().unwrap();
            assert_eq!((kind, payload.len()), (FRAME_ACCEPT, 0), "scenario {i}");
            for (kind, payload) in frames {
                let _ = channel.send_frame(kind, &payload);
            }
            let _ = channel.set_read_timeout(Some(Duration::from_secs(5)));
            assert!(
                !matches!(channel.recv_frame(), Ok((FRAME_ACK, _))),
                "scenario {i} was ACKed"
            );
            drop(channel);
            assert!(join.join().unwrap().is_err(), "scenario {i} must fail");
            assert_eq!(
                fs::read_dir(&dst).unwrap().count(),
                0,
                "scenario {i} left outputs"
            );
            let _ = fs::remove_dir_all(&dst);
        }
    }

    #[test]
    fn proof46_receive_rejects_header_sender_mismatch_and_prep_leak() {
        let sender = LocalIdentity::generate("Sender").unwrap();
        // Header claims a different (trusted-sounding) name than the
        // authenticated handshake identity, same key.
        let mut claimed = sender.device.clone();
        claimed.name = "Trusted-PC".into();
        for (i, files) in [
            vec![FileMeta {
                name: "a.bin".into(),
                size: 0,
                sha256: sha256_once(b""),
            }],
            vec![
                FileMeta {
                    name: "good.bin".into(),
                    size: 0,
                    sha256: sha256_once(b""),
                },
                FileMeta {
                    name: "".into(),
                    size: 0,
                    sha256: sha256_once(b""),
                },
            ],
        ]
        .into_iter()
        .enumerate()
        {
            let dst = tempdir(&format!("proof46-mismatch-{i}"));
            let header = TransferHeader {
                sender: if i == 0 {
                    claimed.clone()
                } else {
                    sender.device.clone()
                },
                files,
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let receiver_id = LocalIdentity::generate("Receiver").unwrap();
            let dst2 = dst.clone();
            let join = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut channel = responder_handshake(stream, &receiver_id, "123456").unwrap();
                receive_files(&mut channel, &header, &dst2, None)
            });
            let stream = TcpStream::connect(addr).unwrap();
            let mut channel = initiator_handshake(stream, &sender, "123456").unwrap();
            let _ = channel.set_read_timeout(Some(Duration::from_secs(5)));
            assert!(
                !matches!(channel.recv_frame(), Ok((FRAME_ACCEPT, _))),
                "case {i} was ACCEPTed"
            );
            drop(channel);
            assert!(join.join().unwrap().is_err(), "case {i}");
            assert_eq!(
                fs::read_dir(&dst).unwrap().count(),
                0,
                "case {i} left outputs"
            );
            let _ = fs::remove_dir_all(&dst);
        }
    }

    #[cfg(unix)]
    #[test]
    fn proof46_receive_dangling_symlink_not_followed() {
        let sender = LocalIdentity::generate("Sender").unwrap();
        let dst = tempdir("proof46-symlink-dst");
        let outside = tempdir("proof46-symlink-outside");
        let victim = outside.join("victim.bin");
        std::os::unix::fs::symlink(&victim, dst.join("a.bin")).unwrap();
        let header = TransferHeader {
            sender: sender.device.clone(),
            files: vec![FileMeta {
                name: "a.bin".into(),
                size: 3,
                sha256: sha256_once(b"abc"),
            }],
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let receiver_id = LocalIdentity::generate("Receiver").unwrap();
        let dst2 = dst.clone();
        let join = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut channel = responder_handshake(stream, &receiver_id, "123456").unwrap();
            receive_files(&mut channel, &header, &dst2, None)
        });
        let stream = TcpStream::connect(addr).unwrap();
        let mut channel = initiator_handshake(stream, &sender, "123456").unwrap();
        assert_eq!(channel.recv_frame().unwrap().0, FRAME_ACCEPT);
        channel
            .send_frame(FRAME_CHUNK, &encode_chunk(0, 0, b"abc"))
            .unwrap();
        channel.send_frame(FRAME_DONE, &[]).unwrap();
        assert_eq!(channel.recv_frame().unwrap().0, FRAME_ACK);
        let written = join.join().unwrap().unwrap();
        assert!(!victim.exists(), "wrote through dangling symlink");
        assert_eq!(written.len(), 1);
        assert_eq!(fs::read(&written[0]).unwrap(), b"abc");
        let _ = fs::remove_dir_all(&dst);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn proof46_pin_attempt_replay_and_secret_canonical() {
        let now = Instant::now();
        let mut guard = PinGuard::at(
            "123456".into(),
            now,
            Duration::from_secs(600),
            5,
            Duration::from_secs(300),
        );
        let attempt = guard.begin_attempt(now).unwrap();
        guard.complete_attempt(attempt, false, now).unwrap();
        assert_eq!(guard.failures(), 1);
        // Replaying the same attempt as a success must not clear failures.
        assert!(guard.complete_attempt(attempt, true, now).is_err());
        assert_eq!(guard.failures(), 1);
        assert_eq!(guard.in_flight(), 0);
        // Uppercase token / control PIN are not canonical secrets.
        assert!(PakeInitiator::start(&format!("ct1_{}", "AB".repeat(16))).is_err());
        assert!(PakeInitiator::start("12345\n").is_err());
    }

    #[test]
    fn proof46_trust_and_identity_files_fail_closed() {
        let dir = tempdir("proof46-trust");
        let path = dir.join("trusted.tsv");
        let key = "ab".repeat(32);
        let key2 = "cd".repeat(32);
        for text in [
            // duplicate name (case-insensitive) with a different key
            format!("crabby-trusted-devices v1\n{key}\t0\t1\t2\tAlice\tlinux\n{key2}\t1\t1\t2\talice\tlinux\n"),
            format!("crabby-trusted-devices v1\n{key}\t1\t5\t2\tAlice\tlinux\n"), // first > last
            format!("crabby-trusted-devices v1\n{key}\t1\t1\t2\t\tlinux\n"),      // empty name
            format!("crabby-trusted-devices v1\n{}\t1\t1\t2\tAlice\tlinux\n", "AB".repeat(32)), // non-canonical hex
        ] {
            fs::write(&path, &text).unwrap();
            let store = TrustStore::load(&path).unwrap();
            assert_eq!(store.devices().len(), if text.contains(&key2) { 1 } else { 0 }, "{text:?}");
            assert!(store.devices().iter().all(|d| !d.auto_accept), "{text:?}");
        }
        // Corrupt (non-UTF8) identity file must not be overwritten.
        let id_path = dir.join("identity.hex");
        fs::write(&id_path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(LocalIdentity::load_or_create("PC", &id_path).is_err());
        assert_eq!(fs::read(&id_path).unwrap(), [0xff, 0xfe, 0x00]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn proof46_secret_file_symlinks_not_followed() {
        let dir = tempdir("proof46-secret-links");
        // Dangling symlink as identity path: must not create the target.
        let victim = dir.join("victim.hex");
        let id_path = dir.join("identity.hex");
        std::os::unix::fs::symlink(&victim, &id_path).unwrap();
        assert!(LocalIdentity::load_or_create("PC", &id_path).is_err());
        assert!(!victim.exists());
        // Predictable trust-store tmp symlink must not clobber its target.
        let trust_path = dir.join("trusted.tsv");
        let tmp_victim = dir.join("tmp-victim.txt");
        fs::write(&tmp_victim, "keep me").unwrap();
        std::os::unix::fs::symlink(&tmp_victim, dir.join("trusted.tmp")).unwrap();
        let mut store = TrustStore::load(&trust_path).unwrap();
        let alice = LocalIdentity::generate("Alice-PC").unwrap();
        store.trust(&alice.device, Some(true)).unwrap();
        assert_eq!(fs::read_to_string(&tmp_victim).unwrap(), "keep me");
        assert_eq!(TrustStore::load(&trust_path).unwrap().devices().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof97_canonical_extended_format_set_rejected() {
        for c in [
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180e}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(has_control_or_format(&format!("PC{c}x")), "{c:?}");
            assert!(!valid_display_field(&format!("PC{c}x"), 64), "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof110_tests {
    use super::*;
    #[test]
    fn proof110_canonical_parity_extra_format_set() {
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
            assert!(has_control_or_format(&format!("a{c}b")), "{c:?}");
        }
    }
}

#[cfg(test)]
mod chief1725_tests {
    use super::*;
    #[test]
    fn chief1725_display_field_rejects_canonical_format_set() {
        for c in ['\u{00ad}','\u{034f}','\u{061c}','\u{115f}','\u{1160}','\u{17b4}','\u{180b}','\u{180f}','\u{200b}','\u{2028}','\u{202e}','\u{2065}','\u{2800}','\u{3164}','\u{fe0f}','\u{feff}','\u{ffa0}','\u{fff9}','\u{fffc}','\u{1bca0}','\u{1d173}','\u{e0001}','\u{e0100}','\u{13430}','\u{1343f}','\u{fdd0}','\u{fdef}','\u{fff0}','\u{fff8}','\u{fffe}','\u{ffff}','\u{1fffe}','\u{10ffff}'] {
            assert!(!valid_display_field(&format!("dev{c}ice"), 64), "{c:?} accepted");
        }
    }
}

