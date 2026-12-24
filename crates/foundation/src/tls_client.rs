//! TLS 1.3 client socket driver (RFC 8446) over [`crate::tls`] and
//! [`crate::verify`]: TCP connect, full handshake with
//! encrypted-flight processing, certificate chain building to a root
//! store, CertificateVerify + Finished verification, application-data
//! `Read`/`Write`, KeyUpdate, alerts, and `close_notify`.
//!
//! Trust roots are loaded from the operating system: the Windows
//! `ROOT` certificate store on Windows, the system PEM bundle
//! (`/etc/ssl/certs/ca-certificates.crt` and friends) elsewhere,
//! or `$SSL_CERT_FILE` when set (which wins on every platform);
//! no roots are embedded. Chain building checks
//! signatures, validity at connect time, basicConstraints CA flag and
//! path length, keyUsage `keyCertSign` when present, leaf
//! extendedKeyUsage `serverAuth` when present (leaf and issuers),
//! and the hostname against SANs. It does not check revocation
//! (CRL/OCSP), name constraints, certificate policies, or SCTs:
//! non-critical pointers to them (CRLDP/AIA/SCT list) are ignored,
//! never treated as proof, while critical spellings and the
//! constraint extensions themselves are refused outright.
//!
//! All three TLS 1.3 cipher suites and both X25519 / secp256r1 groups
//! are offered, and a HelloRetryRequest is answered. Honest limits:
//! CertificateVerify schemes are ecdsa_secp256r1_sha256,
//! rsa_pss_rsae_sha256/384/512, and ed25519 (no P-384); certificate
//! signatures by P-384 issuers or with SHA-1 do not verify; no PSK
//! resumption/0-RTT, client authentication, or renegotiation
//! (TLS 1.2 is refused). EOF without `close_notify` is reported as a
//! clean EOF by `Read` (check [`TlsStream::received_close_notify`]
//! if truncation matters). AEAD record limits are enforced
//! (RFC 8446 §5.5): sending KeyUpdates automatically before the
//! AES-GCM limit, and application data past the limit from a
//! peer that never KeyUpdates is refused.

use crate::tls::{
    content_type, encode_handshake, encode_record, finished_verify_data, handshake_type,
    hkdf_expand_label, parse_certificate_message, parse_certificate_verify,
    parse_handshake_messages, verify_certificate_signature, verify_finished, verify_hostname,
    Certificate, CipherSuite, KeySchedule, RecordProtector, RecordUnprotector, ServerHelloOutcome,
    TlsClient, TlsClientOptions, TlsError,
};
use crate::verify::{parse_spki, verify_ed25519, HashAlg};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ errors

#[derive(Debug)]
pub enum TlsClientError {
    Io(io::Error),
    Tls(TlsError),
    /// Alert received from the peer: (level, description).
    Alert(u8, u8),
    /// Certificate validation failed; the string says why.
    Certificate(String),
    /// Peer violated the protocol; the string says how.
    Protocol(String),
    Unsupported(&'static str),
}

impl fmt::Display for TlsClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsClientError::Io(e) => write!(f, "tls io error: {e}"),
            TlsClientError::Tls(e) => write!(f, "tls error: {e}"),
            TlsClientError::Alert(level, desc) => {
                write!(f, "tls alert level {level}: {} ({desc})", alert_name(*desc))
            }
            TlsClientError::Certificate(m) => write!(f, "certificate validation failed: {m}"),
            TlsClientError::Protocol(m) => write!(f, "tls protocol error: {m}"),
            TlsClientError::Unsupported(m) => write!(f, "unsupported tls feature: {m}"),
        }
    }
}
impl std::error::Error for TlsClientError {}
impl From<io::Error> for TlsClientError {
    fn from(e: io::Error) -> Self {
        TlsClientError::Io(e)
    }
}
impl From<TlsError> for TlsClientError {
    fn from(e: TlsError) -> Self {
        TlsClientError::Tls(e)
    }
}

pub type Result<T> = std::result::Result<T, TlsClientError>;

fn protocol<T>(msg: impl Into<String>) -> Result<T> {
    Err(TlsClientError::Protocol(msg.into()))
}
fn cert_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(TlsClientError::Certificate(msg.into()))
}

pub fn alert_name(description: u8) -> &'static str {
    match description {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        113 => "bad_certificate_status_response",
        115 => "bad_psk_identity",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "unknown alert",
    }
}

// -------------------------------------------------------------- root store

/// A set of trust-anchor certificates.
#[derive(Clone, Debug, Default)]
pub struct RootStore {
    certs: Vec<Certificate>,
}

const SYSTEM_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // Debian/Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora/RHEL
    "/etc/ssl/cert.pem",                  // Alpine/macOS/OpenBSD
    "/etc/pki/tls/cert.pem",
    "/etc/ssl/certs/ca-bundle.crt",
];

/// Bounds for DER roots handed over by an OS store (the Windows
/// `ROOT` store): a real root is a few KiB and a real store holds
/// a few hundred, so anything past these is refused by count in
/// the skipped tally, never silently clamped into the store.
const MAX_ROOT_DER_BYTES: usize = 64 * 1024;
const MAX_SYSTEM_ROOTS: usize = 1024;

/// Where system trust roots may come from, in the order
/// [`root_load_plan`] tries them.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RootSource {
    /// `$SSL_CERT_FILE`: explicit operator choice, authoritative.
    ExplicitPem(String),
    /// Windows `ROOT` certificate store (CryptoAPI, `crypt32`).
    WindowsSystemStore,
    /// A well-known Unix PEM bundle path.
    UnixBundle(&'static str),
}

/// Decide where to load system roots from. Pure, so the Windows
/// ordering is testable on any host: an explicit `$SSL_CERT_FILE`
/// wins everywhere; otherwise Windows uses its native `ROOT`
/// store first (Unix bundle paths do not exist there — that was
/// the v0.2.0 "no system CA bundle found" failure on real
/// Windows) with the Unix paths kept as a later fallback, and
/// other platforms use the Unix paths only.
fn root_load_plan(ssl_cert_file: Option<&str>, is_windows: bool) -> Vec<RootSource> {
    if let Some(path) = ssl_cert_file {
        if !path.is_empty() {
            return vec![RootSource::ExplicitPem(path.to_string())];
        }
    }
    let mut plan = Vec::new();
    if is_windows {
        plan.push(RootSource::WindowsSystemStore);
    }
    plan.extend(
        SYSTEM_BUNDLE_PATHS
            .iter()
            .map(|p| RootSource::UnixBundle(p)),
    );
    plan
}

impl RootStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.certs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }
    pub fn certificates(&self) -> &[Certificate] {
        &self.certs
    }

    pub fn add_certificate(&mut self, cert: Certificate) {
        // The same anchor twice is one trust anchor; duplicates
        // only inflate issuer-candidate counts during chain search.
        if !self.certs.iter().any(|c| c.raw == cert.raw) {
            self.certs.push(cert);
        }
    }

    /// Parse a PEM bundle, adding every `CERTIFICATE` block that
    /// parses. Returns how many blocks were skipped as unparseable.
    pub fn add_pem_bundle(&mut self, pem: &[u8]) -> usize {
        // Skipped counts every CERTIFICATE block that did not
        // become a root, including undecodable base64 -- a
        // bundle that silently drops a block must not report 0.
        let (blocks, undecodable) = pem_blocks_counted(pem, "CERTIFICATE");
        let mut skipped = undecodable;
        for der in blocks {
            match crate::tls::parse_certificate(&der) {
                Ok(cert) => self.add_certificate(cert),
                Err(_) => skipped += 1,
            }
        }
        skipped
    }

    pub fn from_pem_bundle(pem: &[u8]) -> (Self, usize) {
        let mut store = Self::new();
        let skipped = store.add_pem_bundle(pem);
        (store, skipped)
    }

    /// Ingest DER certificates (the form an OS store hands over),
    /// mirroring [`Self::from_pem_bundle`]: parseable, in-bounds
    /// certificates become roots, duplicates collapse to one
    /// anchor, and everything else is counted as skipped.
    fn from_der_certificates<'a>(ders: impl IntoIterator<Item = &'a [u8]>) -> (Self, usize) {
        let mut store = Self::new();
        let mut skipped = 0;
        for der in ders {
            if der.is_empty() || der.len() > MAX_ROOT_DER_BYTES {
                skipped += 1;
                continue;
            }
            match crate::tls::parse_certificate(der) {
                Ok(cert) => {
                    if store.certs.iter().any(|c| c.raw == cert.raw) {
                        // Same anchor twice is one anchor, not a skip.
                    } else if store.len() >= MAX_SYSTEM_ROOTS {
                        skipped += 1;
                    } else {
                        store.certs.push(cert);
                    }
                }
                Err(_) => skipped += 1,
            }
        }
        (store, skipped)
    }

    /// Load the system trust roots: `$SSL_CERT_FILE` if set (an
    /// explicit choice, authoritative on every platform), else
    /// the Windows `ROOT` certificate store on Windows, else the
    /// first existing well-known Unix PEM bundle path. This is
    /// the single root source for every caller (browser, mail,
    /// calendar, widgets, the rustls prototype), so they all
    /// trust exactly the same anchors.
    pub fn from_system() -> Result<Self> {
        let ssl_cert_file = std::env::var("SSL_CERT_FILE").ok();
        Self::from_plan(&root_load_plan(ssl_cert_file.as_deref(), cfg!(windows)))
    }

    fn from_plan(plan: &[RootSource]) -> Result<Self> {
        let mut failures: Vec<String> = Vec::new();
        for source in plan {
            match source {
                RootSource::ExplicitPem(path) => {
                    // Explicit means authoritative: a bad path is
                    // an error, never a silent fall-through to a
                    // different trust set than the operator named.
                    let pem = std::fs::read(path)?;
                    let (store, _) = Self::from_pem_bundle(&pem);
                    if store.is_empty() {
                        return protocol(format!("no certificates parsed from {path}"));
                    }
                    return Ok(store);
                }
                RootSource::WindowsSystemStore => match load_windows_system_roots() {
                    Ok(store) if !store.is_empty() => return Ok(store),
                    Ok(_) => failures.push("Windows ROOT store was empty".to_string()),
                    Err(e) => failures.push(e.to_string()),
                },
                RootSource::UnixBundle(path) => {
                    if let Ok(pem) = std::fs::read(path) {
                        let (store, _) = Self::from_pem_bundle(&pem);
                        if !store.is_empty() {
                            return Ok(store);
                        }
                    }
                }
            }
        }
        let tried = if failures.is_empty() {
            String::new()
        } else {
            format!("; tried: {}", failures.join("; "))
        };
        Err(TlsClientError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no system CA bundle found (set SSL_CERT_FILE){tried}"),
        )))
    }

    /// System roots, parsed once per process and cloned on demand.
    pub fn system_cached() -> Result<Self> {
        static CACHE: OnceLock<std::result::Result<RootStore, String>> = OnceLock::new();
        let cached = CACHE.get_or_init(|| Self::from_system().map_err(|e| e.to_string()));
        match cached {
            Ok(store) => Ok(store.clone()),
            Err(m) => Err(TlsClientError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                m.clone(),
            ))),
        }
    }
}

/// Load trust anchors from the Windows `ROOT` certificate store.
/// Off Windows this fails closed by name; the load plan only asks
/// for it on Windows, so reaching the stub means a caller bug.
fn load_windows_system_roots() -> Result<RootStore> {
    #[cfg(windows)]
    {
        windows_roots::load()
    }
    #[cfg(not(windows))]
    {
        Err(TlsClientError::Unsupported(
            "Windows ROOT certificate store is only available on Windows",
        ))
    }
}

/// Windows native root loading via CryptoAPI (`crypt32.dll`),
/// hand-declared like the other OS FFI in this tree (Credential
/// Manager in `crabby-mail::keychain`, Win32 windowing in
/// `platform::windows`): no new dependency, no C framework, the
/// OS store is the trust source exactly as it is for Edge/Chrome.
///
/// Both the local-machine and current-user `ROOT` stores are read
/// (enterprise roots are usually deployed machine-wide, per-user
/// roots exist too) and merged; duplicates collapse in
/// [`RootStore::from_der_certificates`]. Honest limit: Windows
/// can also download Microsoft Trusted Root Program roots on
/// demand during its own chain building; a root it has not yet
/// cached in `ROOT` will not be enumerated here until an
/// OS-verified application triggers that download.
#[cfg(windows)]
mod windows_roots {
    use super::{protocol, Result, RootStore, TlsClientError, MAX_ROOT_DER_BYTES};
    use std::ffi::c_void;
    use std::io;

    /// `CERT_CONTEXT` (wincrypt.h). Only the encoding type and
    /// the encoded-certificate pointer/length are read; the
    /// trailing fields are declared so the layout matches.
    #[repr(C)]
    struct CertContext {
        dw_cert_encoding_type: u32,
        pb_cert_encoded: *const u8,
        cb_cert_encoded: u32,
        p_cert_info: *mut c_void,
        h_cert_store: *mut c_void,
    }

    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    /// `CERT_STORE_PROV_SYSTEM_W`, passed as a pointer-sized
    /// integer provider id, per wincrypt.h.
    const CERT_STORE_PROV_SYSTEM_W: usize = 10;
    const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 1 << 16;
    const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 2 << 16;
    /// Enumeration bounds: a store claiming more contexts or
    /// bytes than this is refused by name, not truncated.
    const MAX_STORE_CONTEXTS: usize = 8192;
    const MAX_STORE_BYTES: usize = 16 * 1024 * 1024;

    #[link(name = "crypt32")]
    extern "system" {
        fn CertOpenStore(
            store_provider: usize,
            encoding_type: u32,
            crypt_prov: *mut c_void,
            flags: u32,
            para: *const c_void,
        ) -> *mut c_void;
        fn CertEnumCertificatesInStore(
            store: *mut c_void,
            prev_context: *const CertContext,
        ) -> *const CertContext;
        fn CertFreeCertificateContext(context: *const CertContext) -> i32;
        fn CertCloseStore(store: *mut c_void, flags: u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    pub(super) fn load() -> Result<RootStore> {
        let mut ders: Vec<Vec<u8>> = Vec::new();
        let mut skipped = 0usize;
        let mut failures: Vec<String> = Vec::new();
        for (label, location) in [
            ("local-machine", CERT_SYSTEM_STORE_LOCAL_MACHINE),
            ("current-user", CERT_SYSTEM_STORE_CURRENT_USER),
        ] {
            match load_store(location) {
                Ok((mut store_ders, store_skipped)) => {
                    ders.append(&mut store_ders);
                    skipped += store_skipped;
                }
                Err(e) => failures.push(format!("{label} ROOT store: {e}")),
            }
        }
        if ders.is_empty() {
            return Err(TlsClientError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "Windows ROOT certificate store contained no usable \
                     certificates ({skipped} skipped; {})",
                    failures.join("; ")
                ),
            )));
        }
        let (store, unparseable) =
            RootStore::from_der_certificates(ders.iter().map(|d| d.as_slice()));
        if store.is_empty() {
            return protocol(format!(
                "no certificates parsed from Windows ROOT store \
                 ({} skipped)",
                skipped + unparseable
            ));
        }
        // A store that yielded roots is success even if the other
        // location was unreadable; the merged anchors are what
        // the OS itself would trust from the readable store.
        Ok(store)
    }

    /// Enumerate one `ROOT` store location, copying each X.509
    /// certificate's DER out before the context is freed.
    /// Returns the DER blobs and how many contexts were skipped
    /// as non-X.509 / null / out-of-bounds.
    fn load_store(location: u32) -> std::result::Result<(Vec<Vec<u8>>, usize), String> {
        let store_name: Vec<u16> = "ROOT\0".encode_utf16().collect();
        // SAFETY: store_name is a live NUL-terminated wide string
        // for the call; a null return is checked before use.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                std::ptr::null_mut(),
                location | CERT_STORE_READONLY_FLAG,
                store_name.as_ptr() as *const c_void,
            )
        };
        if store.is_null() {
            // SAFETY: GetLastError takes no arguments.
            let code = unsafe { GetLastError() };
            return Err(format!("CertOpenStore failed (Windows error {code})"));
        }
        let result = enumerate(store);
        // SAFETY: store came from CertOpenStore and is closed
        // exactly once, after enumeration freed its contexts.
        unsafe { CertCloseStore(store, 0) };
        result
    }

    fn enumerate(store: *mut c_void) -> std::result::Result<(Vec<Vec<u8>>, usize), String> {
        let mut ders: Vec<Vec<u8>> = Vec::new();
        let mut skipped = 0usize;
        let mut total_bytes = 0usize;
        let mut contexts = 0usize;
        let mut prev: *const CertContext = std::ptr::null();
        loop {
            // SAFETY: store is open; prev is null first, then the
            // context the previous call returned, which this call
            // frees (documented CertEnumCertificatesInStore
            // behavior) — so prev is never freed by us on the
            // normal path, and the final null return means the
            // last context was already freed.
            let context = unsafe { CertEnumCertificatesInStore(store, prev) };
            if context.is_null() {
                break;
            }
            prev = context;
            contexts += 1;
            if contexts > MAX_STORE_CONTEXTS {
                // SAFETY: context is live and not yet freed; we
                // are abandoning enumeration, so free it here.
                unsafe { CertFreeCertificateContext(context) };
                return Err(format!(
                    "ROOT store enumeration exceeded {MAX_STORE_CONTEXTS} certificates"
                ));
            }
            // SAFETY: context is a live CERT_CONTEXT owned by the
            // enumeration until the next call; fields are read
            // (not written) while it is live.
            let (encoding, encoded, encoded_len) = unsafe {
                (
                    (*context).dw_cert_encoding_type,
                    (*context).pb_cert_encoded,
                    (*context).cb_cert_encoded as usize,
                )
            };
            if encoding & X509_ASN_ENCODING == 0
                || encoded.is_null()
                || encoded_len == 0
                || encoded_len > MAX_ROOT_DER_BYTES
            {
                skipped += 1;
                continue;
            }
            total_bytes += encoded_len;
            if total_bytes > MAX_STORE_BYTES {
                // SAFETY: as above, free the live context before
                // abandoning enumeration.
                unsafe { CertFreeCertificateContext(context) };
                return Err(format!(
                    "ROOT store enumeration exceeded {MAX_STORE_BYTES} bytes"
                ));
            }
            // SAFETY: encoded/encoded_len describe the context's
            // DER buffer, live until the next enumeration call;
            // the bytes are copied out now.
            ders.push(unsafe { std::slice::from_raw_parts(encoded, encoded_len) }.to_vec());
        }
        Ok((ders, skipped))
    }
}

/// Extract and base64-decode every PEM block of the given label.
/// Text outside blocks and other labels are ignored. Blocks are
/// strict: BEGIN/END on their own lines, canonical base64
/// (length a multiple of 4, padding only at the end, zero pad
/// bits), headers only before the blank line.
pub fn pem_blocks(pem: &[u8], label: &str) -> Vec<Vec<u8>> {
    pem_blocks_counted(pem, label).0
}

fn pem_blocks_counted(pem: &[u8], label: &str) -> (Vec<Vec<u8>>, usize) {
    let Ok(text) = std::str::from_utf8(pem) else {
        // Not UTF-8: every block of this label in the bytes is
        // undecodable and must count as skipped, not invisible.
        let begin = format!("-----BEGIN {label}-----");
        let skipped = pem
            .windows(begin.len())
            .filter(|w| *w == begin.as_bytes())
            .count();
        return (Vec::new(), skipped);
    };
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut skipped = 0;
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() != begin {
            continue;
        }
        // Exact lines only: padded BEGIN/END/base64/header lines
        // are a second spelling, counted skipped, never repaired.
        let mut malformed = line != begin;
        let mut b64 = String::new();
        let mut headers: Vec<&str> = Vec::new();
        let mut in_headers = true;
        let mut saw_blank = false;
        let mut closed = false;
        for line in lines.by_ref() {
            if line.trim() == end {
                malformed |= line != end;
                closed = true;
                break;
            }
            if line.is_empty() {
                // One blank line separates headers from base64;
                // a blank elsewhere (or with no headers) poisons.
                if !in_headers || saw_blank || headers.is_empty() {
                    malformed = true;
                }
                saw_blank = true;
                in_headers = false;
                continue;
            }
            if in_headers && line.contains(':') {
                // PEM header (e.g. Proc-Type:): canonical
                // `Name: value`, no duplicates.
                let valid = match line.split_once(": ") {
                    Some((name, value)) => {
                        !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            && !value.is_empty()
                            && value.trim() == value
                            && !value.chars().any(|c| c.is_control())
                            && !headers.contains(&name)
                    }
                    None => false,
                };
                if valid {
                    headers.push(line.split_once(':').unwrap().0);
                } else {
                    malformed = true;
                }
                continue;
            }
            if in_headers && !headers.is_empty() {
                malformed = true; // headers must end with a blank line
            }
            in_headers = false;
            if line.trim() != line {
                malformed = true;
            }
            b64.push_str(line);
        }
        if !closed {
            skipped += 1;
            break;
        }
        if malformed {
            skipped += 1;
            continue;
        }
        match base64_decode(&b64) {
            Some(der) if !der.is_empty() => out.push(der),
            _ => skipped += 1,
        }
    }
    (out, skipped)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let pad = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2 || bytes[..bytes.len() - pad].contains(&b'=') {
        return None;
    }
    // Canonical pad bits: the unused low bits of the last
    // significant character must be zero.
    if pad == 1 && value(bytes[bytes.len() - 2])? & 0x03 != 0 {
        return None;
    }
    if pad == 2 && value(bytes[bytes.len() - 3])? & 0x0f != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks_exact(4) {
        let mut n: u32 = 0;
        for &b in chunk {
            n <<= 6;
            if b != b'=' {
                n |= value(b)?;
            }
        }
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    out.truncate(out.len() - pad);
    Some(out)
}

// --------------------------------------------------------- chain building

/// Minimal DER walker for extension values (tls.rs's reader is private).
fn der_children(content: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < content.len() {
        let tag = *content.get(pos)?;
        pos += 1;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let first = *content.get(pos)?;
        pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || pos + n > content.len() || content[pos] == 0 {
                return None;
            }
            let mut v = 0usize;
            for i in 0..n {
                v = (v << 8) | content[pos + i] as usize;
            }
            if v < 128 {
                return None;
            }
            pos += n;
            v
        };
        if pos + len > content.len() {
            return None;
        }
        out.push((tag, &content[pos..pos + len]));
        pos += len;
    }
    Some(out)
}

fn der_sequence(content: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let outer = der_children(content)?;
    if outer.len() != 1 || outer[0].0 != 0x30 {
        return None;
    }
    der_children(outer[0].1)
}

fn oid_string(content: &[u8]) -> Option<String> {
    if content.is_empty() {
        return None;
    }
    let mut subids: Vec<u64> = Vec::new();
    let mut i = 0;
    while i < content.len() {
        if content[i] == 0x80 {
            return None;
        }
        let mut value = 0u64;
        loop {
            let byte = *content.get(i)?;
            i += 1;
            if value > (u64::MAX >> 7) {
                return None;
            }
            value = (value << 7) | (byte & 0x7f) as u64;
            if byte & 0x80 == 0 {
                break;
            }
        }
        subids.push(value);
    }
    let first = subids[0];
    let (arc0, arc1) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut parts = vec![arc0.to_string(), arc1.to_string()];
    parts.extend(subids[1..].iter().map(|v| v.to_string()));
    Some(parts.join("."))
}

fn extension<'a>(cert: &'a Certificate, oid: &str) -> Option<&'a [u8]> {
    let mut found = cert.extensions.iter().filter(|(o, _, _)| o == oid);
    match (found.next(), found.next()) {
        (Some((_, _, v)), None) => Some(v.as_slice()),
        // Absent, or duplicate (ambiguous: verify_chain refuses
        // duplicates before consulting extensions).
        _ => None,
    }
}

/// Extensions this validator actually processes. Any other
/// *critical* extension must refuse the certificate (RFC 5280):
/// ignoring it would validate a cert under rules we never
/// checked. That includes critical certificatePolicies,
/// cRLDistributionPoints, authorityInfoAccess, and SCT lists —
/// revocation/policy/CT are not checked here, so a critical
/// spelling cannot be waved through as "known". Their usual
/// non-critical spellings stay accepted and ignored.
const KNOWN_EXTENSIONS: &[&str] = &[
    "2.5.29.15", // keyUsage
    "2.5.29.17", // subjectAltName
    "2.5.29.19", // basicConstraints
    "2.5.29.37", // extKeyUsage
];

/// Constraint extensions this validator does not enforce. They
/// are refused at any criticality: a non-critical spelling must
/// not evade the critical-extension check while the constraint
/// itself goes unenforced.
const UNENFORCED_CONSTRAINT_EXTENSIONS: &[&str] = &[
    "2.5.29.30", // nameConstraints
    "2.5.29.33", // policyMappings
    "2.5.29.36", // policyConstraints
    "2.5.29.54", // inhibitAnyPolicy
];

fn check_extensions(cert: &Certificate) -> std::result::Result<(), String> {
    let mut seen: Vec<&str> = Vec::new();
    for (oid, critical, _) in &cert.extensions {
        if seen.contains(&oid.as_str()) {
            return Err(format!("duplicate extension {oid}"));
        }
        seen.push(oid);
        if UNENFORCED_CONSTRAINT_EXTENSIONS.contains(&oid.as_str()) {
            return Err(format!("unenforced constraint extension {oid}"));
        }
        if *critical && !KNOWN_EXTENSIONS.contains(&oid.as_str()) {
            return Err(format!("unknown critical extension {oid}"));
        }
    }
    Ok(())
}

/// basicConstraints pathLenConstraint, when present and valid.
/// A malformed/negative/overflowing value reads as `Some(0)`
/// (most restrictive), never as absent.
fn path_len(cert: &Certificate) -> Option<usize> {
    let value = extension(cert, "2.5.29.19")?;
    let children = der_sequence(value)?;
    for (tag, content) in children {
        if tag == 0x02 {
            if content.is_empty()
                || content[0] & 0x80 != 0
                || (content.len() > 1 && content[0] == 0 && content[1] & 0x80 == 0)
                || content.len() > 4
            {
                return Some(0);
            }
            return Some(
                content
                    .iter()
                    .fold(0usize, |acc, &b| (acc << 8) | b as usize),
            );
        }
    }
    None
}

/// keyUsage keyCertSign bit; `None` when the extension is absent.
fn key_usage_bit(cert: &Certificate, mask: u8) -> Option<bool> {
    let value = extension(cert, "2.5.29.15")?;
    // Present but malformed must read as "forbidden", not absent.
    let Some(outer) = der_children(value) else {
        return Some(false);
    };
    if outer.len() != 1
        || outer[0].0 != 0x03
        || outer[0].1.len() < 2
        || outer[0].1[0] > 7
        || (outer[0].1[0] > 0
            && outer[0].1[outer[0].1.len() - 1] & ((1u16 << outer[0].1[0]) - 1) as u8 != 0)
    {
        return Some(false);
    }
    Some(outer[0].1[1] & mask != 0)
}

/// keyUsage keyCertSign bit; `None` when the extension is absent.
fn key_usage_allows_cert_signing(cert: &Certificate) -> Option<bool> {
    key_usage_bit(cert, 0x04)
}

/// Leaf keyUsage digitalSignature bit (bit 0).
fn key_usage_allows_digital_signature(cert: &Certificate) -> Option<bool> {
    key_usage_bit(cert, 0x80)
}

/// Leaf EKU must allow serverAuth (or anyEKU) when the extension exists.
fn eku_allows_server_auth(cert: &Certificate) -> bool {
    let Some(value) = extension(cert, "2.5.29.37") else {
        return true;
    };
    let Some(oids) = der_sequence(value) else {
        return false;
    };
    !oids.is_empty()
        && oids
            .iter()
            .all(|(tag, content)| *tag == 0x06 && oid_string(content).is_some())
        && oids
            .iter()
            .enumerate()
            .all(|(i, (_, c))| !oids[..i].iter().any(|(_, p)| p == c))
        && oids.iter().any(|(_, content)| {
            matches!(
                oid_string(content).as_deref(),
                Some("1.3.6.1.5.5.7.3.1") | Some("2.5.29.37.0")
            )
        })
}

fn check_validity(cert: &Certificate, now: i64) -> std::result::Result<(), String> {
    if now < cert.not_before.unix_seconds {
        return Err(format!(
            "certificate for {} is not yet valid",
            cert.subject.display()
        ));
    }
    if now > cert.not_after.unix_seconds {
        return Err(format!(
            "certificate for {} has expired",
            cert.subject.display()
        ));
    }
    Ok(())
}

struct ChainSearch<'a> {
    intermediates: &'a [Certificate],
    roots: &'a RootStore,
    now: i64,
    best_error: String,
}

impl<'a> ChainSearch<'a> {
    /// Try to extend `chain` (leaf first, last = current cert) to a root.
    /// `ca_below` counts non-self-issued CA certs below the next issuer.
    fn extend(&mut self, chain: &mut Vec<&'a Certificate>, ca_below: usize) -> Option<Vec<String>> {
        let current = *chain.last().expect("non-empty chain");
        // Reached a trust anchor (exact cert present in the root store).
        if self.roots.certs.iter().any(|r| r.raw == current.raw) {
            return Some(chain.iter().map(|c| c.subject.display()).collect());
        }
        if chain.len() > 10 {
            self.best_error = "certificate chain too long".into();
            return None;
        }
        let mut candidates: Vec<(&Certificate, bool)> = Vec::new();
        for cert in self.intermediates {
            if cert.subject == current.issuer {
                candidates.push((cert, false));
            }
        }
        for cert in &self.roots.certs {
            if cert.subject == current.issuer {
                candidates.push((cert, true));
            }
        }
        if candidates.is_empty() {
            self.best_error = format!(
                "no issuer found for {} (issued by {})",
                current.subject.display(),
                current.issuer.display()
            );
            return None;
        }
        if candidates.len() > 16 {
            self.best_error = "too many issuer candidates".into();
            return None;
        }
        for (issuer, is_root) in candidates {
            if let Err(e) = check_extensions(issuer) {
                self.best_error = e;
                continue;
            }
            if chain.iter().any(|c| c.raw == issuer.raw) {
                continue; // loop
            }
            if let Err(e) = check_validity(issuer, self.now) {
                self.best_error = e;
                continue;
            }
            // Intermediates must be CAs; trust anchors may predate
            // basicConstraints but must not explicitly say CA:FALSE.
            let ca_ok = if is_root {
                issuer.is_ca != Some(false)
            } else {
                issuer.is_ca == Some(true)
            };
            if !ca_ok {
                self.best_error = format!(
                    "issuer {} is not a CA certificate",
                    issuer.subject.display()
                );
                continue;
            }
            if key_usage_allows_cert_signing(issuer) == Some(false) {
                self.best_error = format!(
                    "issuer {} keyUsage forbids certificate signing",
                    issuer.subject.display()
                );
                continue;
            }
            if !eku_allows_server_auth(issuer) {
                self.best_error = format!(
                    "issuer {} extendedKeyUsage does not allow serverAuth",
                    issuer.subject.display()
                );
                continue;
            }
            if let Some(limit) = path_len(issuer) {
                if ca_below > limit {
                    self.best_error = format!(
                        "issuer {} path length {limit} exceeded",
                        issuer.subject.display()
                    );
                    continue;
                }
            }
            if !verify_certificate_signature(issuer, current) {
                self.best_error = format!(
                    "signature on {} does not verify with issuer {}",
                    current.subject.display(),
                    issuer.subject.display()
                );
                continue;
            }
            let self_issued = issuer.subject == issuer.issuer;
            let next_ca_below = if issuer.is_ca == Some(true) && !self_issued {
                ca_below + 1
            } else {
                ca_below
            };
            chain.push(issuer);
            if let Some(subjects) = self.extend(chain, next_ca_below) {
                return Some(subjects);
            }
            chain.pop();
        }
        None
    }
}

/// Validate a presented chain (`chain[0]` is the leaf) against `roots`
/// for `hostname` at `now_unix_seconds`. On success returns the subject
/// names leaf→root. Revocation, name constraints, and policies are not
/// checked (see module docs).
pub fn verify_chain(
    chain: &[Certificate],
    roots: &RootStore,
    hostname: &str,
    now_unix_seconds: i64,
) -> Result<Vec<String>> {
    let Some(leaf) = chain.first() else {
        return cert_err("server presented no certificate");
    };
    if chain.len() > 32
        || chain
            .iter()
            .enumerate()
            .any(|(i, c)| chain[..i].iter().any(|p| p.raw == c.raw))
    {
        return cert_err("presented chain too long or contains duplicates");
    }
    check_extensions(leaf).map_err(TlsClientError::Certificate)?;
    if key_usage_allows_digital_signature(leaf) == Some(false) {
        return cert_err("leaf keyUsage does not allow digitalSignature");
    }
    check_validity(leaf, now_unix_seconds).map_err(TlsClientError::Certificate)?;
    if !verify_hostname(leaf, hostname) {
        return cert_err(format!(
            "certificate for {} does not match hostname {hostname}",
            leaf.subject.display()
        ));
    }
    if !eku_allows_server_auth(leaf) {
        return cert_err("leaf extendedKeyUsage does not allow serverAuth");
    }
    let mut search = ChainSearch {
        intermediates: &chain[1..],
        roots,
        now: now_unix_seconds,
        best_error: "untrusted certificate chain".into(),
    };
    // CA certs below the first issuer: the leaf itself only if it is a
    // CA cert being used as an intermediate for something else — it is
    // the end-entity here, so it never counts against path length.
    let mut path = vec![leaf];
    match search.extend(&mut path, 0) {
        Some(subjects) => Ok(subjects),
        None => cert_err(search.best_error),
    }
}

/// Verify a CertificateVerify signature (RFC 8446 §4.4.3) with the
/// leaf's public key over the transcript hash through Certificate.
pub fn verify_certificate_verify(
    leaf: &Certificate,
    scheme: u16,
    signature: &[u8],
    transcript_hash: &[u8],
) -> bool {
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    content.push(0);
    content.extend_from_slice(transcript_hash);
    let Some(spki) = parse_spki(&leaf.spki_raw) else {
        return false;
    };
    match scheme {
        0x0403 => spki
            .p256_key()
            .map(|k| k.verify(HashAlg::Sha256, &content, signature))
            .unwrap_or(false),
        0x0804 | 0x0805 | 0x0806 => {
            let hash = match scheme {
                0x0804 => HashAlg::Sha256,
                0x0805 => HashAlg::Sha384,
                _ => HashAlg::Sha512,
            };
            spki.rsa_key()
                .map(|k| k.verify_pss(hash, hash, Some(hash.digest_len()), &content, signature))
                .unwrap_or(false)
        }
        0x0807 => spki
            .ed25519_key()
            .map(|k| verify_ed25519(&k, &content, signature))
            .unwrap_or(false),
        _ => false,
    }
}

// ------------------------------------------------------------------ stream

#[derive(Clone, Debug)]
pub struct TlsConnectConfig {
    /// ALPN protocol ids to offer, in preference order.
    pub alpn: Vec<String>,
    pub roots: RootStore,
    pub timeout: Option<Duration>,
    /// Cipher suites / groups to offer (default: everything).
    pub options: TlsClientOptions,
}

impl TlsConnectConfig {
    pub fn new(roots: RootStore) -> Self {
        Self {
            alpn: vec!["http/1.1".to_string()],
            roots,
            timeout: Some(Duration::from_secs(30)),
            options: TlsClientOptions::default(),
        }
    }
}

const MAX_CIPHERTEXT: usize = 16_384 + 256;

/// Read one record. `Ok(None)` is a clean TCP EOF at a record boundary.
fn read_record(tcp: &mut TcpStream) -> Result<Option<(u8, Vec<u8>, [u8; 5])>> {
    let mut header = [0u8; 5];
    let mut read = 0;
    while read < 5 {
        match tcp.read(&mut header[read..])? {
            0 => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(TlsClientError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof inside tls record header",
                )));
            }
            n => read += n,
        }
    }
    if !matches!(header[0], 20..=23)
        || !matches!(u16::from_be_bytes([header[1], header[2]]), 0x0301..=0x0303)
    {
        return protocol("record header type/version");
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_CIPHERTEXT {
        return protocol(format!("record length {len} exceeds limit"));
    }
    let mut fragment = vec![0u8; len];
    tcp.read_exact(&mut fragment)?;
    Ok(Some((header[0], fragment, header)))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// An established TLS 1.3 connection. Implements `Read` + `Write` over
/// application data.
pub struct TlsStream {
    tcp: TcpStream,
    tx: RecordProtector,
    rx: RecordUnprotector,
    suite: CipherSuite,
    group: u16,
    tx_secret: Vec<u8>,
    rx_secret: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    /// Leftover post-handshake message bytes (NST / KeyUpdate).
    hs_buf: Vec<u8>,
    alpn: Option<String>,
    peer_certs: Vec<Certificate>,
    chain_subjects: Vec<String>,
    server_name: String,
    received_close_notify: bool,
    sent_close_notify: bool,
    eof: bool,
}

impl fmt::Debug for TlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("server_name", &self.server_name)
            .field("alpn", &self.alpn)
            .field("chain", &self.chain_subjects)
            .finish_non_exhaustive()
    }
}

impl TlsStream {
    /// Resolve, TCP-connect, and handshake with `host` (used for SNI
    /// and hostname verification; SNI is omitted for IP literals).
    pub fn connect(host: &str, port: u16, config: &TlsConnectConfig) -> Result<Self> {
        let timeout = config.timeout.unwrap_or(Duration::from_secs(30));
        let mut last_err: Option<io::Error> = None;
        let mut tcp = None;
        for addr in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp =
            tcp.ok_or_else(|| {
                TlsClientError::Io(last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "host did not resolve")
                }))
            })?;
        Self::connect_over(tcp, host, config)
    }

    /// Handshake over an already-connected TCP stream (e.g. through a
    /// CONNECT tunnel). `server_name` is used for SNI + verification.
    pub fn connect_over(
        tcp: TcpStream,
        server_name: &str,
        config: &TlsConnectConfig,
    ) -> Result<Self> {
        tcp.set_read_timeout(config.timeout)?;
        tcp.set_write_timeout(config.timeout)?;
        let _ = tcp.set_nodelay(true);
        handshake(tcp, server_name, config)
    }

    pub fn alpn_protocol(&self) -> Option<&str> {
        self.alpn.as_deref()
    }
    /// The negotiated cipher suite.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.suite
    }
    /// The negotiated key-exchange group (e.g. `GROUP_X25519`).
    pub fn negotiated_group(&self) -> u16 {
        self.group
    }
    pub fn server_name(&self) -> &str {
        &self.server_name
    }
    pub fn peer_certificates(&self) -> &[Certificate] {
        &self.peer_certs
    }
    /// Validated chain subjects, leaf first, trust anchor last.
    pub fn chain_subjects(&self) -> &[String] {
        &self.chain_subjects
    }
    pub fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_read_timeout(timeout)
    }
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp.set_write_timeout(timeout)
    }
    pub fn get_ref(&self) -> &TcpStream {
        &self.tcp
    }

    fn send_record(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<()> {
        // Rotate before the AEAD confidentiality limit: the
        // KeyUpdate record itself is protected under the old
        // key, so it must be sent while one record of budget
        // remains, then application data continues under the
        // new key. Without this a long-lived AES-GCM connection
        // (large download/upload) would encrypt past 2^24
        // records under one key.
        if self.tx.sequence().saturating_add(1) >= self.suite.confidentiality_limit() {
            let update = encode_handshake(handshake_type::KEY_UPDATE, &[0]);
            let record = self.tx.encrypt(content_type::HANDSHAKE, &update)?;
            self.tcp.write_all(&record)?;
            self.rotate_tx();
        }
        let record = self.tx.encrypt(inner_type, plaintext)?;
        self.tcp.write_all(&record)?;
        Ok(())
    }

    fn send_alert(&mut self, level: u8, description: u8) -> Result<()> {
        self.send_record(content_type::ALERT, &[level, description])
    }

    /// Send `close_notify` and half-close the TCP connection.
    pub fn shutdown(&mut self) -> Result<()> {
        if !self.sent_close_notify {
            self.sent_close_notify = true;
            let _ = self.send_alert(1, 0);
            let _ = self.tcp.flush();
        }
        let _ = self.tcp.shutdown(std::net::Shutdown::Write);
        Ok(())
    }

    fn rotate_rx(&mut self) {
        self.rx_secret = hkdf_expand_label(
            self.suite,
            &self.rx_secret,
            "traffic upd",
            &[],
            self.suite.hash_len(),
        );
        self.rx = RecordUnprotector::new(self.suite, &self.rx_secret);
    }

    fn rotate_tx(&mut self) {
        self.tx_secret = hkdf_expand_label(
            self.suite,
            &self.tx_secret,
            "traffic upd",
            &[],
            self.suite.hash_len(),
        );
        self.tx = RecordProtector::new(self.suite, &self.tx_secret);
    }

    /// Process complete post-handshake messages in `hs_buf`.
    fn process_post_handshake(&mut self) -> Result<()> {
        loop {
            let (messages, consumed) = parse_handshake_messages(&self.hs_buf);
            if messages.is_empty() {
                if self.hs_buf.len() > 65_536 {
                    return protocol("oversized post-handshake message");
                }
                return Ok(());
            }
            self.hs_buf.drain(..consumed);
            for message in messages {
                match message.msg_type {
                    handshake_type::NEW_SESSION_TICKET => {
                        // Resumption is not implemented; tickets are
                        // ignored after structural validation.
                        validate_new_session_ticket(&message.body)?;
                    }
                    handshake_type::KEY_UPDATE => {
                        if message.body.len() != 1 || message.body[0] > 1 {
                            return protocol("malformed KeyUpdate");
                        }
                        let requested = message.body[0];
                        self.rotate_rx();
                        if requested == 1 {
                            let update = encode_handshake(handshake_type::KEY_UPDATE, &[0]);
                            self.send_record(content_type::HANDSHAKE, &update)?;
                            self.tcp.flush()?;
                            self.rotate_tx();
                        }
                    }
                    _ => {
                        return Err(TlsClientError::Unsupported(
                            "post-handshake message (client auth?)",
                        ))
                    }
                }
            }
        }
    }

    /// Read and process one record into `plain`; false means EOF.
    fn fill(&mut self) -> Result<bool> {
        loop {
            let Some((record_type, fragment, header)) = read_record(&mut self.tcp)? else {
                self.eof = true;
                return Ok(false);
            };
            match record_type {
                content_type::CHANGE_CIPHER_SPEC => {
                    if fragment != [1] {
                        return protocol("malformed ChangeCipherSpec");
                    }
                    continue;
                }
                content_type::ALERT => {
                    // Plaintext alert post-handshake is not legal TLS 1.3,
                    // but treat close_notify/fatal sensibly anyway.
                    let (level, description) = parse_alert(&fragment)?;
                    if description == 0 {
                        self.received_close_notify = true;
                        self.eof = true;
                        return Ok(false);
                    }
                    if level == 2 {
                        return Err(TlsClientError::Alert(level, description));
                    }
                    continue;
                }
                content_type::APPLICATION_DATA => {
                    let record = crate::tls::Record {
                        content_type: record_type,
                        legacy_version: u16::from_be_bytes([header[1], header[2]]),
                        fragment,
                    };
                    let (inner_type, plaintext) = self.rx.decrypt_record(&record, &header)?;
                    // decrypt_record allows one grace record past
                    // the AEAD limit for a KeyUpdate; application
                    // data past the limit is refused, not delivered.
                    if inner_type == content_type::APPLICATION_DATA
                        && self.rx.sequence() > self.suite.confidentiality_limit()
                    {
                        return protocol("peer exceeded AEAD record limit without KeyUpdate");
                    }
                    match inner_type {
                        content_type::APPLICATION_DATA => {
                            self.plain = plaintext;
                            self.plain_pos = 0;
                            return Ok(true);
                        }
                        content_type::HANDSHAKE => {
                            self.hs_buf.extend_from_slice(&plaintext);
                            self.process_post_handshake()?;
                        }
                        content_type::ALERT => {
                            let (level, description) = parse_alert(&plaintext)?;
                            if description == 0 {
                                self.received_close_notify = true;
                                self.eof = true;
                                return Ok(false);
                            }
                            if level == 2 {
                                return Err(TlsClientError::Alert(level, description));
                            }
                        }
                        other => {
                            return protocol(format!("unknown inner content type {other}"));
                        }
                    }
                }
                other => return protocol(format!("unexpected record type {other}")),
            }
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.plain_pos >= self.plain.len() {
            if self.eof {
                return Ok(0);
            }
            match self.fill() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(TlsClientError::Io(e)) => return Err(e),
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            }
        }
        let n = (self.plain.len() - self.plain_pos).min(buf.len());
        buf[..n].copy_from_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
        self.plain_pos += n;
        Ok(n)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Plaintext + inner-type byte must fit one record.
        let chunk = buf.len().min(16_383);
        self.send_record(content_type::APPLICATION_DATA, &buf[..chunk])
            .map_err(|e| match e {
                TlsClientError::Io(e) => e,
                other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
            })?;
        Ok(chunk)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

// --------------------------------------------------------------- handshake

/// An alert is exactly level(1) || description(1), level
/// warning(1) or fatal(2) (RFC 8446 §6). Longer bodies or other
/// levels are malformed, not a warning to wave through.
fn parse_alert(body: &[u8]) -> Result<(u8, u8)> {
    if body.len() != 2 || !matches!(body[0], 1 | 2) {
        return protocol("malformed alert");
    }
    Ok((body[0], body[1]))
}

/// Structural validation of a NewSessionTicket we will ignore:
/// ticket_lifetime(4) ticket_age_add(4) ticket_nonce<0..255>
/// ticket<1..2^16-1> extensions<0..2^16-1>, exact consumption.
/// Lifetime is capped at 7 days (RFC 8446 §4.6.1); the only
/// defined ticket extension is early_data (42) with a 4-byte
/// max_early_data_size, duplicates refuse.
fn validate_new_session_ticket(b: &[u8]) -> Result<()> {
    if b.len() < 13 {
        return protocol("malformed NewSessionTicket");
    }
    let lifetime = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    if lifetime > 604_800 {
        return protocol("NewSessionTicket lifetime over 7 days");
    }
    let nonce_len = b[8] as usize;
    let ticket_at = 9 + nonce_len;
    if b.len() < ticket_at + 4 {
        return protocol("malformed NewSessionTicket");
    }
    let ticket_len = u16::from_be_bytes([b[ticket_at], b[ticket_at + 1]]) as usize;
    let ext_at = ticket_at + 2 + ticket_len;
    if ticket_len == 0 || b.len() < ext_at + 2 {
        return protocol("malformed NewSessionTicket");
    }
    let ext_len = u16::from_be_bytes([b[ext_at], b[ext_at + 1]]) as usize;
    if ext_at + 2 + ext_len != b.len() {
        return protocol("malformed NewSessionTicket");
    }
    let mut pos = ext_at + 2;
    let mut seen: Vec<u16> = Vec::new();
    while pos < b.len() {
        if pos + 4 > b.len() {
            return protocol("malformed NewSessionTicket extension");
        }
        let ext_type = u16::from_be_bytes([b[pos], b[pos + 1]]);
        let len = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
        pos += 4;
        if pos + len > b.len() || seen.contains(&ext_type) {
            return protocol("malformed NewSessionTicket extension");
        }
        seen.push(ext_type);
        if ext_type != 42 || len != 4 {
            return protocol("unoffered NewSessionTicket extension");
        }
        pos += len;
    }
    Ok(())
}

fn parse_encrypted_extensions(
    body: &[u8],
    offered_alpn: &[String],
    offered_sni: bool,
) -> Result<Option<String>> {
    if body.len() < 2 {
        return protocol("short EncryptedExtensions");
    }
    let ext_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() != 2 + ext_len {
        return protocol("EncryptedExtensions length mismatch");
    }
    let mut pos = 2;
    let mut alpn = None;
    let mut seen: Vec<u16> = Vec::new();
    while pos + 4 <= body.len() {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > body.len() {
            return protocol("extension overruns EncryptedExtensions");
        }
        if seen.contains(&ext_type) {
            return protocol("duplicate EncryptedExtensions extension");
        }
        seen.push(ext_type);
        let ext = &body[pos..pos + len];
        match ext_type {
            // server_name acknowledgement must be empty;
            // supported_groups may echo our offer. Anything else
            // was not offered for EncryptedExtensions.
            0 => {
                if !offered_sni {
                    return protocol("server_name acknowledgement not offered");
                }
                if !ext.is_empty() {
                    return protocol("server_name acknowledgement not empty");
                }
            }
            10 => {
                // NamedGroupList: u16 length, then that many bytes
                // of u16 groups — non-empty, no zero/duplicate group.
                if ext.len() < 4
                    || u16::from_be_bytes([ext[0], ext[1]]) as usize != ext.len() - 2
                    || (ext.len() - 2) % 2 != 0
                {
                    return protocol("malformed supported_groups in EncryptedExtensions");
                }
                let groups: Vec<u16> = ext[2..]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                if groups.contains(&0)
                    || groups
                        .iter()
                        .enumerate()
                        .any(|(i, g)| groups[..i].contains(g))
                {
                    return protocol("malformed supported_groups in EncryptedExtensions");
                }
            }
            16 => {
                // ProtocolNameList: vec_u16 of vec_u8 names; exactly one.
                if ext.len() < 3 {
                    return protocol("short ALPN extension");
                }
                let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                if 2 + list_len != ext.len() {
                    return protocol("ALPN list length mismatch");
                }
                let name_len = ext[2] as usize;
                if name_len == 0 || 3 + name_len != ext.len() {
                    return protocol("ALPN must select exactly one protocol");
                }
                let name = std::str::from_utf8(&ext[3..])
                    .map_err(|_| TlsClientError::Protocol("ALPN not UTF-8".into()))?
                    .to_string();
                if !offered_alpn.iter().any(|p| p == &name) {
                    return Err(TlsClientError::Alert(2, 120)); // no_application_protocol
                }
                alpn = Some(name);
            }
            _ => return protocol("unoffered EncryptedExtensions extension"),
        }
        pos += len;
    }
    if pos != body.len() {
        return protocol("trailing bytes in EncryptedExtensions");
    }
    Ok(alpn)
}

fn handshake(
    mut tcp: TcpStream,
    server_name: &str,
    config: &TlsConnectConfig,
) -> Result<TlsStream> {
    let sni = if is_ip_literal(server_name) {
        None
    } else {
        Some(server_name.to_string())
    };
    let mut client = TlsClient::with_options(sni, config.alpn.clone(), config.options.clone())?;
    tcp.write_all(&client.client_hello_record()?)?;
    tcp.flush()?;

    // --- ServerHello (plaintext handshake records; CCS may precede it)
    let mut hs_buf: Vec<u8> = Vec::new();
    let schedule: KeySchedule;
    loop {
        let Some((record_type, fragment, _)) = read_record(&mut tcp)? else {
            return protocol("eof before ServerHello");
        };
        match record_type {
            content_type::CHANGE_CIPHER_SPEC => {
                if fragment != [1] {
                    return protocol("malformed ChangeCipherSpec");
                }
                continue;
            }
            content_type::ALERT => {
                let (level, description) = parse_alert(&fragment)?;
                return Err(TlsClientError::Alert(level, description));
            }
            content_type::HANDSHAKE => {
                hs_buf.extend_from_slice(&fragment);
                let (messages, consumed) = parse_handshake_messages(&hs_buf);
                if messages.is_empty() {
                    if hs_buf.len() > 65_536 {
                        return protocol("oversized ServerHello");
                    }
                    continue;
                }
                if messages.len() > 1 || consumed != hs_buf.len() {
                    return protocol("extra data with ServerHello");
                }
                hs_buf.clear();
                match client.accept_server_hello(&messages[0].raw)? {
                    ServerHelloOutcome::Established(s) => {
                        schedule = s;
                        break;
                    }
                    ServerHelloOutcome::Retry { record, .. } => {
                        // HelloRetryRequest: send ClientHello2 (a
                        // middlebox-compat CCS may precede the real
                        // ServerHello; the loop skips it) and keep
                        // reading.
                        tcp.write_all(&record)?;
                        tcp.flush()?;
                    }
                }
            }
            other => return protocol(format!("unexpected record type {other} before ServerHello")),
        }
    }

    let suite = schedule.suite;
    let mut rx = RecordUnprotector::new(suite, &schedule.server_handshake_traffic_secret);
    let mut tx = RecordProtector::new(suite, &schedule.client_handshake_traffic_secret);

    // --- Encrypted flight: EE, [CertRequest], Certificate, CV, Finished
    #[derive(PartialEq)]
    enum Expect {
        EncryptedExtensions,
        Certificate,
        CertificateVerify,
        Finished,
        Done,
    }
    let mut expect = Expect::EncryptedExtensions;
    let mut alpn: Option<String> = None;
    let mut peer_certs: Vec<Certificate> = Vec::new();
    let mut chain_subjects: Vec<String> = Vec::new();
    let mut app_secrets = None;

    // Best-effort fatal alert before bailing out mid-handshake.
    macro_rules! fail {
        ($alert:expr, $err:expr) => {{
            let record = tx.encrypt(content_type::ALERT, &[2, $alert]);
            if let Ok(record) = record {
                let _ = tcp.write_all(&record);
                let _ = tcp.flush();
            }
            return Err($err);
        }};
    }

    while expect != Expect::Done {
        let Some((record_type, fragment, header)) = read_record(&mut tcp)? else {
            return protocol("eof during handshake flight");
        };
        match record_type {
            content_type::CHANGE_CIPHER_SPEC => {
                if fragment != [1] {
                    return protocol("malformed ChangeCipherSpec");
                }
                continue;
            }
            content_type::ALERT => {
                let (level, description) = parse_alert(&fragment)?;
                return Err(TlsClientError::Alert(level, description));
            }
            content_type::APPLICATION_DATA => {}
            other => return protocol(format!("unexpected record type {other} in handshake")),
        }
        let record = crate::tls::Record {
            content_type: record_type,
            legacy_version: u16::from_be_bytes([header[1], header[2]]),
            fragment,
        };
        let (inner_type, plaintext) = match rx.decrypt_record(&record, &header) {
            Ok(v) => v,
            Err(e) => fail!(20, TlsClientError::Tls(e)), // bad_record_mac
        };
        match inner_type {
            content_type::HANDSHAKE => hs_buf.extend_from_slice(&plaintext),
            content_type::ALERT => {
                let (level, description) = parse_alert(&plaintext)?;
                return Err(TlsClientError::Alert(level, description));
            }
            other => {
                fail!(
                    10,
                    TlsClientError::Protocol(format!(
                        "unexpected inner type {other} in handshake flight"
                    ))
                );
            }
        }

        loop {
            let (messages, consumed) = parse_handshake_messages(&hs_buf);
            if messages.is_empty() {
                if hs_buf.len() > 1_048_576 {
                    fail!(
                        22,
                        TlsClientError::Protocol("oversized handshake message".into())
                    );
                }
                break;
            }
            hs_buf.drain(..consumed);
            for message in messages {
                match (message.msg_type, &expect) {
                    (handshake_type::ENCRYPTED_EXTENSIONS, Expect::EncryptedExtensions) => {
                        match parse_encrypted_extensions(
                            &message.body,
                            &config.alpn,
                            !is_ip_literal(server_name),
                        ) {
                            Ok(selected) => alpn = selected,
                            Err(e) => fail!(50, e),
                        }
                        client.transcript().update(&message.raw);
                        expect = Expect::Certificate;
                    }
                    (13, Expect::Certificate) => {
                        // CertificateRequest: client authentication unsupported.
                        fail!(
                            116,
                            TlsClientError::Unsupported("client certificate authentication")
                        );
                    }
                    (handshake_type::CERTIFICATE, Expect::Certificate) => {
                        let (context, entries) = match parse_certificate_message(&message.body) {
                            Ok(v) => v,
                            Err(e) => fail!(50, TlsClientError::Tls(e)),
                        };
                        if !context.is_empty() {
                            fail!(
                                50,
                                TlsClientError::Protocol(
                                    "certificate request context not empty".into()
                                )
                            );
                        }
                        for entry in entries {
                            // We offer neither status_request (OCSP
                            // staple) nor signed_certificate_timestamp,
                            // so a per-entry extension is unoffered —
                            // never silently treated as revocation
                            // or CT proof.
                            if !entry.extensions.is_empty() {
                                fail!(
                                    110,
                                    TlsClientError::Protocol(
                                        "unoffered certificate entry extension".into()
                                    )
                                );
                            }
                            match crate::tls::parse_certificate(&entry.cert_data) {
                                Ok(cert) => peer_certs.push(cert),
                                Err(e) => fail!(42, TlsClientError::Tls(e)),
                            }
                        }
                        client.transcript().update(&message.raw);
                        match verify_chain(&peer_certs, &config.roots, server_name, now_unix()) {
                            Ok(subjects) => chain_subjects = subjects,
                            Err(e) => fail!(46, e), // certificate_unknown
                        }
                        expect = Expect::CertificateVerify;
                    }
                    (handshake_type::CERTIFICATE_VERIFY, Expect::CertificateVerify) => {
                        let (scheme, signature) = match parse_certificate_verify(&message.body) {
                            Ok(v) => v,
                            Err(e) => fail!(50, TlsClientError::Tls(e)),
                        };
                        let transcript_hash = client.transcript().hash(suite);
                        if !verify_certificate_verify(
                            &peer_certs[0],
                            scheme,
                            &signature,
                            &transcript_hash,
                        ) {
                            fail!(
                                51,
                                TlsClientError::Certificate(format!(
                                    "CertificateVerify signature (scheme 0x{scheme:04x}) \
                                     does not verify"
                                ))
                            );
                        }
                        client.transcript().update(&message.raw);
                        expect = Expect::Finished;
                    }
                    (handshake_type::FINISHED, Expect::Finished) => {
                        let transcript_hash = client.transcript().hash(suite);
                        if let Err(e) = verify_finished(
                            suite,
                            &schedule.server_handshake_traffic_secret,
                            &transcript_hash,
                            &message.body,
                        ) {
                            fail!(51, TlsClientError::Tls(e));
                        }
                        client.transcript().update(&message.raw);
                        app_secrets =
                            Some(schedule.application_secrets(&client.transcript().hash(suite)));
                        expect = Expect::Done;
                    }
                    (other, _) => {
                        fail!(
                            10,
                            TlsClientError::Protocol(format!(
                                "unexpected handshake message type {other}"
                            ))
                        );
                    }
                }
                if expect == Expect::Done {
                    break;
                }
            }
            if expect == Expect::Done {
                break;
            }
        }
    }

    let app = app_secrets.expect("set when Finished verified");

    // Middlebox-compat CCS, then our Finished under handshake keys.
    let ccs = encode_record(content_type::CHANGE_CIPHER_SPEC, &[1])?;
    tcp.write_all(&ccs)?;
    let verify_data = finished_verify_data(
        suite,
        &schedule.client_handshake_traffic_secret,
        &client.transcript().hash(suite),
    );
    let finished = encode_handshake(handshake_type::FINISHED, &verify_data);
    let record = tx.encrypt(content_type::HANDSHAKE, &finished)?;
    tcp.write_all(&record)?;
    tcp.flush()?;

    Ok(TlsStream {
        tcp,
        tx: RecordProtector::new(suite, &app.client_application_traffic_secret),
        rx: RecordUnprotector::new(suite, &app.server_application_traffic_secret),
        suite,
        group: client.negotiated_group().unwrap_or(0),
        tx_secret: app.client_application_traffic_secret,
        rx_secret: app.server_application_traffic_secret,
        plain: Vec::new(),
        plain_pos: 0,
        hs_buf, // any post-handshake bytes that shared the Finished record
        alpn,
        peer_certs,
        chain_subjects,
        server_name: server_name.to_string(),
        received_close_notify: false,
        sent_close_notify: false,
        eof: false,
    })
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
#[path = "tls_client_fixtures.rs"]
mod fixtures;

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::tls::parse_certificate;

    fn cert(pem: &str) -> Certificate {
        let ders = pem_blocks(pem.as_bytes(), "CERTIFICATE");
        assert_eq!(ders.len(), 1);
        parse_certificate(&ders[0]).unwrap()
    }

    fn roots_with(pem: &str) -> RootStore {
        let (store, skipped) = RootStore::from_pem_bundle(pem.as_bytes());
        assert_eq!(skipped, 0);
        store
    }

    #[test]
    fn pem_bundle_parsing() {
        // Concatenated bundle with junk and a non-certificate block.
        let bundle = format!(
            "some text\n{ROOT_PEM}\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n{INTERMEDIATE_PEM}\n"
        );
        let (store, skipped) = RootStore::from_pem_bundle(bundle.as_bytes());
        assert_eq!(store.len(), 2);
        assert_eq!(skipped, 0);
        assert!(store.certificates()[0]
            .subject
            .display()
            .contains("Unify Test Root"));
        // Corrupt base64 / DER is skipped, not fatal.
        let bad = "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n";
        let (store, skipped) = RootStore::from_pem_bundle(bad.as_bytes());
        assert_eq!(store.len(), 0);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn system_bundle_loads_when_present() {
        if std::path::Path::new("/etc/ssl/certs/ca-certificates.crt").exists() {
            let store = RootStore::from_system().unwrap();
            assert!(store.len() > 50, "only {} roots", store.len());
            let cached = RootStore::system_cached().unwrap();
            assert_eq!(cached.len(), store.len());
        }
    }

    #[test]
    fn windows_root_plan_without_env_uses_windows_store_first() {
        // Regression (v0.2.0 on real Windows): with no
        // SSL_CERT_FILE the plan was Unix PEM paths only, none of
        // which exist on Windows, so every HTTPS connect failed
        // with "no system CA bundle found (set SSL_CERT_FILE)".
        let plan = root_load_plan(None, true);
        assert_eq!(plan.first(), Some(&RootSource::WindowsSystemStore));
        // Empty env var is unset, not an explicit empty path.
        assert_eq!(root_load_plan(Some(""), true), plan);
        // Unix bundle paths stay as a later fallback (e.g. an
        // MSYS/Git-for-Windows bundle), never the only hope.
        assert!(plan.iter().any(|s| matches!(s, RootSource::UnixBundle(_))));
    }

    #[test]
    fn explicit_ssl_cert_file_wins_on_every_platform() {
        for is_windows in [true, false] {
            assert_eq!(
                root_load_plan(Some("/custom/roots.pem"), is_windows),
                vec![RootSource::ExplicitPem("/custom/roots.pem".to_string())]
            );
        }
    }

    #[test]
    fn non_windows_root_plan_is_unix_bundles_only() {
        let plan = root_load_plan(None, false);
        assert_eq!(plan.len(), SYSTEM_BUNDLE_PATHS.len());
        assert!(plan.iter().all(|s| matches!(s, RootSource::UnixBundle(_))));
    }

    #[test]
    fn der_certificates_ingest_like_pem() {
        // The Windows store hands over DER, not PEM; ingestion
        // must parse, deduplicate, and count skips exactly like
        // the PEM path does.
        let root_der = pem_blocks(ROOT_PEM.as_bytes(), "CERTIFICATE");
        let other_der = pem_blocks(OTHER_ROOT_PEM.as_bytes(), "CERTIFICATE");
        assert_eq!(root_der.len(), 1);
        assert_eq!(other_der.len(), 1);
        let oversized = vec![0u8; MAX_ROOT_DER_BYTES + 1];
        let (store, skipped) = RootStore::from_der_certificates([
            root_der[0].as_slice(),
            root_der[0].as_slice(), // duplicate: one anchor, not a skip
            other_der[0].as_slice(),
            b"not a certificate".as_slice(),
            oversized.as_slice(),
            b"".as_slice(),
        ]);
        assert_eq!(store.len(), 2);
        assert_eq!(skipped, 3);
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_store_loader_refuses_off_windows() {
        // The cfg(not(windows)) stub must fail closed by name,
        // never panic or return an empty store as success.
        let err = load_windows_system_roots().unwrap_err();
        assert!(matches!(err, TlsClientError::Unsupported(_)), "{err}");
    }

    #[test]
    fn chain_builds_leaf_intermediate_root() {
        let roots = roots_with(ROOT_PEM);
        let now = now_unix();
        for leaf_pem in [LEAF_RSA_PEM, LEAF_EC_PEM] {
            let chain = vec![cert(leaf_pem), cert(INTERMEDIATE_PEM)];
            let subjects = verify_chain(&chain, &roots, "localhost", now).unwrap();
            assert_eq!(subjects.len(), 3);
            assert!(subjects[0].contains("localhost"));
            assert!(subjects[2].contains("Unify Test Root"));
            // IP SAN works too.
            verify_chain(&chain, &roots, "127.0.0.1", now).unwrap();
        }
        // Root also presented by the server: still fine.
        let chain = vec![cert(LEAF_RSA_PEM), cert(INTERMEDIATE_PEM), cert(ROOT_PEM)];
        assert_eq!(
            verify_chain(&chain, &roots, "localhost", now)
                .unwrap()
                .len(),
            3
        );
        // Wildcard SAN.
        let chain = vec![cert(LEAF_WILDCARD_PEM), cert(INTERMEDIATE_PEM)];
        verify_chain(&chain, &roots, "app.example.test", now).unwrap();
        assert!(verify_chain(&chain, &roots, "example.test", now).is_err());
        assert!(verify_chain(&chain, &roots, "a.b.example.test", now).is_err());
    }

    #[test]
    fn chain_rejections() {
        let roots = roots_with(ROOT_PEM);
        let now = now_unix();
        let chain = vec![cert(LEAF_RSA_PEM), cert(INTERMEDIATE_PEM)];

        // Wrong hostname.
        let err = verify_chain(&chain, &roots, "evil.example", now).unwrap_err();
        assert!(matches!(err, TlsClientError::Certificate(_)), "{err}");

        // Expired (evaluate in the far future) and not-yet-valid (past).
        assert!(verify_chain(&chain, &roots, "localhost", now + 100 * 365 * 86_400).is_err());
        assert!(verify_chain(&chain, &roots, "localhost", 0).is_err());

        // Untrusted root / empty store.
        let other = roots_with(OTHER_ROOT_PEM);
        assert!(verify_chain(&chain, &other, "localhost", now).is_err());
        assert!(verify_chain(&chain, &RootStore::new(), "localhost", now).is_err());

        // Missing intermediate.
        assert!(verify_chain(&chain[..1], &roots, "localhost", now).is_err());

        // Issuer that is not a CA (evil leaf signed by the RSA leaf).
        let evil = vec![
            cert(LEAF_EVIL_PEM),
            cert(LEAF_RSA_PEM),
            cert(INTERMEDIATE_PEM),
        ];
        let err = verify_chain(&evil, &roots, "localhost", now).unwrap_err();
        assert!(err.to_string().contains("not a CA"), "{err}");

        // Tampered leaf signature bytes.
        let mut tampered = cert(LEAF_RSA_PEM);
        let last = tampered.signature.len() - 1;
        tampered.signature[last] ^= 1;
        let chain = vec![tampered, cert(INTERMEDIATE_PEM)];
        assert!(verify_chain(&chain, &roots, "localhost", now).is_err());

        // No certificates at all.
        assert!(verify_chain(&[], &roots, "localhost", now).is_err());
    }

    /// Generate a fresh PKI with the openssl CLI and serve one HTTPS
    /// request with `openssl s_server`. Skips when openssl is absent.
    /// `leaf_kind` is "rsa" (RSA-PSS CertificateVerify) or "ec" (ECDSA).
    fn openssl_server_roundtrip(leaf_kind: &str) {
        openssl_server_roundtrip_opts(
            leaf_kind,
            &["-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"],
            TlsClientOptions::default(),
            CipherSuite::ChaCha20Poly1305Sha256,
            None,
        );
    }

    /// As above, with extra `s_server` arguments, client options, and
    /// the expected negotiated suite / group.
    fn openssl_server_roundtrip_opts(
        leaf_kind: &str,
        server_args: &[&str],
        options: TlsClientOptions,
        expected_suite: CipherSuite,
        expected_group: Option<u16>,
    ) {
        if std::process::Command::new("openssl")
            .arg("version")
            .stdout(std::process::Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("openssl not available; skipping");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "crabby-tls-test-{}-{leaf_kind}-{}-{}",
            std::process::id(),
            expected_suite.name(),
            expected_group.unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let run = |args: &[&str]| {
            let status = std::process::Command::new("openssl")
                .args(args)
                .current_dir(&dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "openssl {args:?} failed");
        };
        std::fs::write(
            dir.join("ext.cnf"),
            "[root]\nbasicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\n\
             [inter]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n\
             [leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
        )
        .unwrap();
        run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "root.key",
            "-out",
            "root.crt",
            "-days",
            "365",
            "-nodes",
            "-subj",
            "/CN=Test Root",
            "-extensions",
            "root",
            "-config",
            "ext.cnf",
        ]);
        run(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-keyout",
            "inter.key",
            "-out",
            "inter.csr",
            "-nodes",
            "-subj",
            "/CN=Test Intermediate",
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            "inter.csr",
            "-CA",
            "root.crt",
            "-CAkey",
            "root.key",
            "-CAcreateserial",
            "-out",
            "inter.crt",
            "-days",
            "365",
            "-extensions",
            "inter",
            "-extfile",
            "ext.cnf",
        ]);
        if leaf_kind == "rsa" {
            run(&[
                "req",
                "-newkey",
                "rsa:2048",
                "-keyout",
                "leaf.key",
                "-out",
                "leaf.csr",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ]);
        } else {
            run(&[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-keyout",
                "leaf.key",
                "-out",
                "leaf.csr",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ]);
        }
        run(&[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "inter.crt",
            "-CAkey",
            "inter.key",
            "-CAcreateserial",
            "-out",
            "leaf.crt",
            "-days",
            "365",
            "-extensions",
            "leaf",
            "-extfile",
            "ext.cnf",
        ]);

        // Free port, then hand it to s_server.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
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
                "-cert_chain",
                "inter.crt",
                "-tls1_3",
            ])
            .args(server_args)
            .args(["-alpn", "http/1.1", "-www", "-naccept", "1"])
            .current_dir(&dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let roots = roots_with(&std::fs::read_to_string(dir.join("root.crt")).unwrap());
        let mut config = TlsConnectConfig::new(roots);
        config.timeout = Some(Duration::from_secs(10));
        config.options = options;

        // s_server needs a moment to bind; retry only on connect-refused
        // (a refused connection does not consume the single accept).
        let mut stream = None;
        for _ in 0..50 {
            match TlsStream::connect("localhost", port, &config) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(TlsClientError::Io(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("handshake failed: {e}"),
            }
        }
        let mut stream = stream.expect("server never accepted");
        assert_eq!(stream.alpn_protocol(), Some("http/1.1"));
        assert_eq!(stream.cipher_suite(), expected_suite);
        if let Some(group) = expected_group {
            assert_eq!(stream.negotiated_group(), group);
        }
        assert_eq!(stream.chain_subjects().len(), 3);
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.0 200") || response.starts_with("HTTP/1.1 200"),
            "unexpected response: {}",
            &response[..response.len().min(200)]
        );
        stream.shutdown().unwrap();
        let _ = server.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn openssl_server_rsa_leaf() {
        openssl_server_roundtrip("rsa");
    }

    #[test]
    fn openssl_server_ec_leaf() {
        openssl_server_roundtrip("ec");
    }

    #[test]
    fn openssl_server_aes128_gcm_only() {
        openssl_server_roundtrip_opts(
            "rsa",
            &["-ciphersuites", "TLS_AES_128_GCM_SHA256"],
            TlsClientOptions::default(),
            CipherSuite::Aes128GcmSha256,
            None,
        );
    }

    #[test]
    fn openssl_server_aes256_gcm_sha384_only() {
        openssl_server_roundtrip_opts(
            "ec",
            &["-ciphersuites", "TLS_AES_256_GCM_SHA384"],
            TlsClientOptions::default(),
            CipherSuite::Aes256GcmSha384,
            None,
        );
    }

    #[test]
    fn openssl_server_p256_group_only() {
        // Server only accepts secp256r1; we send that share up front,
        // so no retry is needed.
        openssl_server_roundtrip_opts(
            "ec",
            &["-groups", "P-256"],
            TlsClientOptions::default(),
            CipherSuite::Aes128GcmSha256,
            Some(crate::tls::GROUP_SECP256R1),
        );
    }

    #[test]
    fn openssl_server_hello_retry_request() {
        // We offer secp256r1 but send only an X25519 share; the
        // server accepts only P-256, forcing a HelloRetryRequest.
        let options = TlsClientOptions {
            key_share_groups: vec![crate::tls::GROUP_X25519],
            ..TlsClientOptions::default()
        };
        openssl_server_roundtrip_opts(
            "rsa",
            &[
                "-groups",
                "P-256",
                "-ciphersuites",
                "TLS_AES_256_GCM_SHA384",
            ],
            options,
            CipherSuite::Aes256GcmSha384,
            Some(crate::tls::GROUP_SECP256R1),
        );
    }

    /// Live check against example.com with the system roots. Ignored by
    /// default: needs direct egress (or set CRABBY_TEST_CONNECT_PROXY to
    /// `host:port` of an HTTP CONNECT proxy, with optional
    /// CRABBY_TEST_PROXY_AUTH as a ready-made Proxy-Authorization value).
    #[test]
    #[ignore]
    fn live_example_com() {
        let config = TlsConnectConfig::new(RootStore::system_cached().unwrap());
        let mut stream = if let Ok(proxy) = std::env::var("CRABBY_TEST_CONNECT_PROXY") {
            let mut tcp = TcpStream::connect(&proxy).unwrap();
            let mut request =
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n".to_string();
            if let Ok(auth) = std::env::var("CRABBY_TEST_PROXY_AUTH") {
                request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
            }
            request.push_str("\r\n");
            tcp.write_all(request.as_bytes()).unwrap();
            // Read the proxy response headers byte-wise so no TLS bytes
            // are swallowed into a buffer.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                assert_eq!(tcp.read(&mut byte).unwrap(), 1);
                head.push(byte[0]);
            }
            assert!(
                String::from_utf8_lossy(&head).contains(" 200 "),
                "proxy refused: {}",
                String::from_utf8_lossy(&head)
            );
            TlsStream::connect_over(tcp, "example.com", &config).unwrap()
        } else {
            TlsStream::connect("example.com", 443, &config).unwrap()
        };
        eprintln!("chain: {:?}", stream.chain_subjects());
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.contains("200 OK"),
            "{}",
            &response[..200.min(response.len())]
        );
        assert!(response.contains("Example Domain"));
        stream.shutdown().unwrap();
    }

    #[test]
    fn proof77_encrypted_extensions_strict() {
        let alpn = vec!["h2".to_string()];
        let ext = |t: u16, body: &[u8]| {
            let mut e = t.to_be_bytes().to_vec();
            e.extend_from_slice(&(body.len() as u16).to_be_bytes());
            e.extend_from_slice(body);
            e
        };
        let wrap = |exts: Vec<Vec<u8>>| {
            let body = exts.concat();
            [(body.len() as u16).to_be_bytes().to_vec(), body].concat()
        };
        let alpn_body = [0u8, 3, 2, b'h', b'2'];
        assert_eq!(
            parse_encrypted_extensions(&wrap(vec![ext(16, &alpn_body)]), &alpn, true).unwrap(),
            Some("h2".to_string())
        );
        // Duplicate ALPN: last must not win.
        assert!(parse_encrypted_extensions(
            &wrap(vec![ext(16, &alpn_body), ext(16, &alpn_body)]),
            &alpn,
            true
        )
        .is_err());
        // Unoffered extension types refuse.
        assert!(parse_encrypted_extensions(&wrap(vec![ext(57, &[1])]), &alpn, true).is_err());
        assert!(parse_encrypted_extensions(&wrap(vec![ext(0, &[1])]), &alpn, true).is_err());
        // Invalid UTF-8 ALPN must not lossy-match an offered name.
        let offered = vec!["\u{fffd}".to_string()];
        assert!(
            parse_encrypted_extensions(&wrap(vec![ext(16, &[0, 2, 1, 0xff])]), &offered, true)
                .is_err()
        );
    }

    #[test]
    fn proof84_encrypted_extensions_supported_groups_strict() {
        let alpn: Vec<String> = Vec::new();
        let ext = |t: u16, body: &[u8]| {
            let mut e = t.to_be_bytes().to_vec();
            e.extend_from_slice(&(body.len() as u16).to_be_bytes());
            e.extend_from_slice(body);
            e
        };
        let wrap = |exts: Vec<Vec<u8>>| {
            let body = exts.concat();
            [(body.len() as u16).to_be_bytes().to_vec(), body].concat()
        };
        // Well-formed NamedGroupList is accepted.
        assert!(parse_encrypted_extensions(
            &wrap(vec![ext(10, &[0, 4, 0, 0x1d, 0, 0x17])]),
            &alpn,
            true
        )
        .is_ok());
        // SNI acknowledgement when no SNI was offered (IP literal).
        assert!(parse_encrypted_extensions(&wrap(vec![ext(0, &[])]), &alpn, false).is_err());
        assert!(parse_encrypted_extensions(&wrap(vec![ext(0, &[])]), &alpn, true).is_ok());
        // Empty list, odd length, length mismatch, duplicate and
        // zero groups are malformed, not an ignored echo.
        for bad in [
            vec![0, 0],
            vec![0, 1, 0],
            vec![0, 4, 0, 0x1d],
            vec![0, 4, 0, 0x1d, 0, 0x1d],
            vec![0, 2, 0, 0],
            vec![1],
        ] {
            assert!(
                parse_encrypted_extensions(&wrap(vec![ext(10, &bad)]), &alpn, true).is_err(),
                "supported_groups {bad:?}"
            );
        }
    }

    #[test]
    fn proof84_alert_and_ticket_strict() {
        assert_eq!(parse_alert(&[1, 0]).unwrap(), (1, 0));
        assert_eq!(parse_alert(&[2, 40]).unwrap(), (2, 40));
        for bad in [&[][..], &[1][..], &[1, 0, 0][..], &[0, 0][..], &[3, 40][..]] {
            assert!(parse_alert(bad).is_err(), "alert {bad:?}");
        }
        let ticket = |lifetime: u32, exts: &[(u16, &[u8])]| {
            let mut b = lifetime.to_be_bytes().to_vec();
            b.extend_from_slice(&[0, 0, 0, 1]); // age_add
            b.push(0); // nonce
            b.extend_from_slice(&[0, 3, 1, 2, 3]); // ticket
            let mut e = Vec::new();
            for (t, body) in exts {
                e.extend_from_slice(&t.to_be_bytes());
                e.extend_from_slice(&(body.len() as u16).to_be_bytes());
                e.extend_from_slice(body);
            }
            b.extend_from_slice(&(e.len() as u16).to_be_bytes());
            b.extend_from_slice(&e);
            b
        };
        assert!(validate_new_session_ticket(&ticket(3600, &[])).is_ok());
        assert!(validate_new_session_ticket(&ticket(3600, &[(42, &[0, 0, 0x40, 0])])).is_ok());
        assert!(validate_new_session_ticket(&ticket(604_801, &[])).is_err());
        assert!(validate_new_session_ticket(&ticket(3600, &[(57, &[1])])).is_err());
        assert!(validate_new_session_ticket(&ticket(
            3600,
            &[(42, &[0, 0, 0x40, 0]), (42, &[0, 0, 0x40, 0])]
        ))
        .is_err());
        assert!(validate_new_session_ticket(&ticket(3600, &[(42, &[0, 0, 0])])).is_err());
        let mut truncated = ticket(3600, &[]);
        truncated.pop();
        assert!(validate_new_session_ticket(&truncated).is_err());
    }
}

#[cfg(test)]
mod proof165_tests {
    use super::*;
    #[test]
    fn proof165_pem_padded_or_malformed_headers_not_repaired() {
        let exact = "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_blocks(exact.as_bytes(), "CERTIFICATE").len(), 1);
        for bad in [
            " -----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\n aGVsbG8=\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE----- \n",
            "-----BEGIN CERTIFICATE-----\naGVs\n\nbG8=\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\n: junk\n\naGVsbG8=\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nBad Header: x\n\naGVsbG8=\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nProc-Type: 4,ENCRYPTED\n\naGVsbG8=\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\naGVsbG8=\n-----END CERTIFICATE-----\n",
        ] {
            assert_eq!(pem_blocks_counted(bad.as_bytes(), "CERTIFICATE"), (Vec::new(), 1), "{bad:?}");
        }
    }
}
