//! The actual prototype wiring, compiled only with
//! `--features prototype`. See the crate docs for why this is
//! quarantined and must not carry real traffic yet.

use foundation::tls_client::{pem_blocks, RootStore};
use rustls::client::ClientConnection;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, StreamOwned, SupportedCipherSuite,
    SupportedProtocolVersion,
};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Rustls(rustls::Error),
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "tls prototype io error: {e}"),
            Error::Rustls(e) => write!(f, "tls prototype rustls error: {e}"),
            Error::Invalid(m) => write!(f, "tls prototype invalid input: {m}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<rustls::Error> for Error {
    fn from(e: rustls::Error) -> Self {
        Error::Rustls(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// AEAD confidentiality limit for one traffic key, by suite
/// (RFC 8446 §5.5; draft-irtf-cfrg-aead-limits): AES-GCM suites
/// get 2^24 records, ChaCha20-Poly1305 effectively the whole
/// 64-bit sequence space.
pub fn confidentiality_limit(suite: rustls::CipherSuite) -> u64 {
    use rustls::CipherSuite::*;
    match suite {
        TLS13_AES_128_GCM_SHA256
        | TLS13_AES_256_GCM_SHA384
        | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 1 << 24,
        _ => u64::MAX,
    }
}

/// The upstream provider's suites with corrected
/// `confidentiality_limit`s. rustls-rustcrypto 0.1.0-pre.0 sets
/// `u64::MAX` on every suite, including AES-GCM, which would
/// let a long-lived connection encrypt past the AEAD limit
/// under one key instead of KeyUpdating (TLS 1.3) or failing
/// (TLS 1.2, which has no rekey). Suites are `&'static`, so the
/// corrected copies are leaked once and cached; everything else
/// (hash/HKDF/AEAD/PRF providers, signature schemes) is the
/// upstream suite's own.
fn corrected_suites() -> Vec<SupportedCipherSuite> {
    static SUITES: OnceLock<Vec<SupportedCipherSuite>> = OnceLock::new();
    SUITES
        .get_or_init(|| {
            let upstream = rustls_rustcrypto::provider();
            let mut suites: Vec<SupportedCipherSuite> = upstream
                .cipher_suites
                .iter()
                .map(|suite| {
                    let limit = confidentiality_limit(suite.suite());
                    match suite {
                        SupportedCipherSuite::Tls13(inner) => SupportedCipherSuite::Tls13(
                            Box::leak(Box::new(rustls::Tls13CipherSuite {
                                common: rustls::CipherSuiteCommon {
                                    suite: inner.common.suite,
                                    hash_provider: inner.common.hash_provider,
                                    confidentiality_limit: limit,
                                },
                                hkdf_provider: inner.hkdf_provider,
                                aead_alg: inner.aead_alg,
                                quic: inner.quic,
                            })),
                        ),
                        SupportedCipherSuite::Tls12(inner) => SupportedCipherSuite::Tls12(
                            Box::leak(Box::new(rustls::Tls12CipherSuite {
                                common: rustls::CipherSuiteCommon {
                                    suite: inner.common.suite,
                                    hash_provider: inner.common.hash_provider,
                                    confidentiality_limit: limit,
                                },
                                prf_provider: inner.prf_provider,
                                kx: inner.kx,
                                sign: inner.sign,
                                aead_alg: inner.aead_alg,
                            })),
                        ),
                    }
                })
                .collect();
            // TLS 1.3 suites before TLS 1.2 (upstream lists 1.2 first).
            suites.sort_by_key(|suite| match suite {
                SupportedCipherSuite::Tls13(_) => 0,
                SupportedCipherSuite::Tls12(_) => 1,
            });
            suites
        })
        .clone()
}

/// The pure-Rust CryptoProvider under evaluation:
/// `rustls-rustcrypto` over RustCrypto/dalek primitives, with
/// two deliberate changes from its defaults — TLS 1.3 suites
/// are offered before TLS 1.2 suites (upstream lists TLS 1.2
/// first), and AES-GCM suites carry the RFC 8446 §5.5
/// confidentiality limit instead of `u64::MAX` (see
/// [`corrected_suites`]). Only ECDHE + AEAD suites exist in the
/// provider at all; there is no RSA key exchange, no CBC, no
/// static DH to accidentally enable. Key-exchange groups are
/// X25519, secp256r1, secp384r1 (no post-quantum hybrid — see
/// docs/RUSTLS_PROTOTYPE.md).
pub fn provider() -> CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    provider.cipher_suites = corrected_suites();
    provider
}

/// Build a rustls root store from a PEM bundle. Returns the store
/// plus (added, skipped) counts; unparseable blocks are skipped,
/// mirroring `foundation::tls_client::RootStore::add_pem_bundle`.
pub fn roots_from_pem_bundle(pem: &[u8]) -> (RootCertStore, usize, usize) {
    let mut roots = RootCertStore::empty();
    let (mut added, mut skipped) = (0, 0);
    if pem.len() > 4 * 1024 * 1024 {
        return (roots, 0, 1);
    }
    for der in pem_blocks(pem, "CERTIFICATE").into_iter().take(512) {
        if der.len() > 64 * 1024 {
            skipped += 1;
            continue;
        }
        match roots.add(CertificateDer::from(der)) {
            Ok(()) => added += 1,
            Err(_) => skipped += 1,
        }
    }
    (roots, added, skipped)
}

/// Convert our own TLS client's root store, so the prototype trusts
/// exactly the same anchors as the shipped path (parity is the
/// point of the evaluation).
pub fn roots_from_foundation(store: &RootStore) -> (RootCertStore, usize, usize) {
    let mut roots = RootCertStore::empty();
    let (mut added, mut skipped) = (0, 0);
    for cert in store.certificates().iter().take(512) {
        if cert.raw.len() > 64 * 1024 {
            skipped += 1;
            continue;
        }
        match roots.add(CertificateDer::from(cert.raw.clone())) {
            Ok(()) => added += 1,
            Err(_) => skipped += 1,
        }
    }
    (roots, added, skipped)
}

/// System roots via the same discovery as the shipped TLS
/// client (`$SSL_CERT_FILE` if set, else the Windows `ROOT`
/// certificate store on Windows, else well-known Unix PEM
/// bundle paths), so the prototype trusts exactly the anchors
/// the shipped path trusts on every platform.
pub fn system_roots() -> Result<RootCertStore> {
    let store =
        RootStore::from_system().map_err(|e| Error::Invalid(format!("system root bundle: {e}")))?;
    let (roots, added, _skipped) = roots_from_foundation(&store);
    if added == 0 {
        return Err(Error::Invalid(
            "system root bundle contained no usable certificates".into(),
        ));
    }
    Ok(roots)
}

/// Client config: TLS 1.3 + TLS 1.2 (in that preference order),
/// certificate verification by rustls-webpki against `roots`
/// (empty store refused), no client authentication, optional
/// ALPN protocol list, session resumption and 0-RTT disabled,
/// Extended Master Secret required for TLS 1.2.
pub fn client_config(roots: RootCertStore, alpn: &[&[u8]]) -> Result<Arc<ClientConfig>> {
    client_config_with_versions(
        roots,
        alpn,
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    )
}

/// [`client_config`] with an explicit protocol-version list, for
/// interop tests that pin TLS 1.2 or TLS 1.3.
pub fn client_config_with_versions(
    roots: RootCertStore,
    alpn: &[&[u8]],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>> {
    // Fail closed at config time, not handshake time: an empty
    // root store can only ever reject (or, worse, tempt a caller
    // into a no-verify fallback), and malformed ALPN ids would
    // produce a ClientHello no server can answer sensibly.
    if roots.roots.is_empty() || roots.roots.len() > 512 {
        return Err(Error::Invalid("root store size out of bounds".into()));
    }
    validate_versions(versions)?;
    if alpn.len() > 16 {
        return Err(Error::Invalid("too many ALPN protocol ids".into()));
    }
    for (i, proto) in alpn.iter().enumerate() {
        if proto.is_empty()
            || proto.len() > 255
            || proto.iter().any(|b| *b < 0x20 || *b == 0x7f)
            || alpn[..i].contains(proto)
        {
            return Err(Error::Invalid("invalid ALPN protocol id".into()));
        }
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.check_selected_alpn = true;
    // No resumption, no 0-RTT: session tickets/PSKs are a
    // tracking and replay surface this client does not need
    // (the shipped TLS client has neither), and enabling them
    // is a deliberate policy decision for the step-2 switch,
    // not a library default to inherit silently.
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    // TLS 1.2: require Extended Master Secret (RFC 7627) so a
    // resumed/renegotiated session cannot be spliced onto this
    // handshake; every maintained server supports it.
    config.require_ems = true;
    Ok(Arc::new(config))
}

/// Server config from PEM cert chain + PKCS#8/SEC1/PKCS#1 key.
/// Exists for loopback interop tests and the probe example;
/// CrabbyFiles is not a TLS server and this is not a product API.
pub fn server_config_from_pem(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>> {
    validate_versions(versions)?;
    if cert_chain_pem.len() > 1024 * 1024 || key_pem.len() > 256 * 1024 {
        return Err(Error::Invalid("PEM input oversized".into()));
    }
    let certs: Vec<CertificateDer<'static>> = pem_blocks(cert_chain_pem, "CERTIFICATE")
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    if certs.is_empty() || certs.len() > 16 || certs.iter().any(|c| c.len() > 64 * 1024) {
        return Err(Error::Invalid("cert chain size out of bounds".into()));
    }
    // Exactly one private-key block: ambiguity about which key
    // is in use is a fail-closed error, not first-wins.
    let mut keys: Vec<Vec<u8>> = ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"]
        .iter()
        .flat_map(|label| pem_blocks(key_pem, label))
        .collect();
    if keys.len() != 1 {
        for k in &mut keys {
            k.iter_mut().for_each(|b| *b = 0);
        }
        return Err(Error::Invalid(
            "expected exactly one private key block".into(),
        ));
    }
    let key = keys.remove(0);
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(
            certs,
            PrivateKeyDer::try_from(key).map_err(|e| Error::Invalid(e.to_string()))?,
        )?;
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// A connected prototype TLS stream. Read/Write like the shipped
/// `foundation::tls_client::TlsStream`, plus negotiated-parameter
/// accessors for evaluation reporting.
pub struct PrototypeTlsStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
}

impl PrototypeTlsStream {
    /// Negotiated protocol version name ("TLSv1.3" / "TLSv1.2").
    pub fn protocol_version(&self) -> Option<String> {
        self.inner.conn.protocol_version().map(|v| format!("{v:?}"))
    }

    /// Negotiated cipher suite name, e.g. `TLS13_AES_256_GCM_SHA384`.
    pub fn cipher_suite(&self) -> Option<String> {
        self.inner
            .conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
    }

    /// Negotiated ALPN protocol, if any.
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.inner.conn.alpn_protocol().map(|p| p.to_vec())
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(timeout)
    }

    /// Send `close_notify` and half-close the TCP connection,
    /// matching `foundation::tls_client::TlsStream::shutdown`.
    /// Note the read side is stricter than the shipped client:
    /// rustls reports EOF without `close_notify` as an
    /// `UnexpectedEof` error, not a clean EOF, so truncation
    /// cannot be mistaken for a complete response.
    pub fn shutdown(&mut self) -> Result<()> {
        self.inner.conn.send_close_notify();
        while self.inner.conn.wants_write() {
            self.inner.conn.write_tls(&mut self.inner.sock)?;
        }
        self.inner.sock.shutdown(std::net::Shutdown::Both)?;
        Ok(())
    }
}

impl Read for PrototypeTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for PrototypeTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Default overall deadline for TCP connect + TLS handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// TCP-connect to `host:port` and complete the TLS handshake
/// (SNI + hostname verification against `host`), with
/// [`DEFAULT_HANDSHAKE_TIMEOUT`] as the overall deadline. The
/// handshake is driven to completion before returning, so
/// certificate and protocol failures surface here, not on
/// first read.
pub fn connect(host: &str, port: u16, config: Arc<ClientConfig>) -> Result<PrototypeTlsStream> {
    connect_with_timeout(host, port, config, DEFAULT_HANDSHAKE_TIMEOUT)
}

/// [`connect`] with an explicit overall deadline covering DNS
/// resolution results, every TCP connect attempt, and the
/// handshake. A per-read timeout alone lets a trickling peer
/// hold the handshake open indefinitely, one byte per timeout
/// window; the deadline is re-applied as the socket timeout
/// before every handshake I/O step.
pub fn connect_with_timeout(
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> Result<PrototypeTlsStream> {
    validate_host(host)?;
    if port == 0 {
        return Err(Error::Invalid("port 0 is not a destination".into()));
    }
    let deadline = checked_deadline(timeout)?;
    // Try every resolved address (localhost may resolve to ::1
    // first while the server listens on 127.0.0.1 only), each
    // bounded by the time remaining to the deadline.
    let mut last_err: Option<io::Error> = None;
    let mut sock = None;
    // DNS itself is not deadline-bounded by std; resolved
    // addresses are capped so a hostile answer cannot make us
    // dial unbounded endpoints.
    let addrs: Vec<_> = (host, port).to_socket_addrs()?.take(16).collect();
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let sock = sock.ok_or_else(|| {
        Error::Io(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {host}"))
        }))
    })?;
    handshake_over(sock, host, config, deadline)
}

/// Handshake over an already-connected TCP stream (e.g. through
/// a CONNECT tunnel), mirroring
/// `foundation::tls_client::TlsStream::connect_over` — the seam
/// the step-2 switch needs so callers in `crabby-core::net`,
/// the browser, and mail do not change shape. `server_name` is
/// used for SNI + hostname verification; `timeout` is the
/// overall handshake deadline.
pub fn connect_over(
    sock: TcpStream,
    server_name: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> Result<PrototypeTlsStream> {
    validate_host(server_name)?;
    handshake_over(sock, server_name, config, checked_deadline(timeout)?)
}

fn handshake_over(
    sock: TcpStream,
    server_name: &str,
    config: Arc<ClientConfig>,
    deadline: Instant,
) -> Result<PrototypeTlsStream> {
    let server_name = ServerName::try_from(server_name.to_string())
        .map_err(|_| Error::Invalid("invalid server name".into()))?;
    let conn = ClientConnection::new(config, server_name)?;
    let mut stream = PrototypeTlsStream {
        inner: StreamOwned::new(conn, sock),
    };
    while stream.inner.conn.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "tls handshake deadline exceeded",
            )));
        }
        stream.inner.sock.set_read_timeout(Some(remaining))?;
        stream.inner.sock.set_write_timeout(Some(remaining))?;
        stream
            .inner
            .conn
            .complete_io(&mut stream.inner.sock)
            .map_err(Error::Io)?;
    }
    Ok(stream)
}

/// SNI host validation: bounded DNS name, no controls/empty
/// labels; IP literals rejected (name-only prototype, SNI must
/// not silently disappear).
fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(Error::Invalid("invalid host name".into()));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::Invalid("invalid host name".into()));
        }
    }
    Ok(())
}

fn checked_deadline(timeout: Duration) -> Result<Instant> {
    if timeout.is_zero() || timeout > Duration::from_secs(300) {
        return Err(Error::Invalid(
            "timeout out of bounds (<=300s, nonzero)".into(),
        ));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| Error::Invalid("timeout overflow".into()))
}

fn validate_versions(versions: &[&'static SupportedProtocolVersion]) -> Result<()> {
    if versions.is_empty() || versions.len() > 2 {
        return Err(Error::Invalid("protocol version list out of bounds".into()));
    }
    if versions.len() == 2 && versions[0].version == versions[1].version {
        return Err(Error::Invalid("duplicate protocol version".into()));
    }
    Ok(())
}
