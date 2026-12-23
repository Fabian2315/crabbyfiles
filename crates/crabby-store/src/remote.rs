//! Remote store manifest fetch, verified artifact download, and
//! install staging.
//!
//! Trust model (mirrors `crabby_core::update`, see `docs/UPDATES.md`
//! and `docs/SIGNING.md`):
//! 1. The manifest is fetched over **HTTPS** with the Crabby TLS 1.3
//!    stack ([`crabby_core::net::HttpClient`]). Plain HTTP is refused
//!    except to loopback (local fixture / developer servers), and
//!    every redirect hop is re-validated *before* it is followed, so
//!    an HTTPS URL cannot be downgraded to plain HTTP off-loopback.
//! 2. The manifest envelope carries an **Ed25519 signature** over its
//!    canonical bytes, verified against a caller-pinned public key.
//!    A compromised server/CDN cannot forge entries without the
//!    offline signing seed.
//! 3. Artifact bytes must match the **size + SHA-256** in the signed
//!    manifest before anything is staged; the staged file is
//!    re-hashed before install, and the installed copy is re-hashed
//!    after the move. A mismatch stages/installs nothing.
//!
//! Honest current state: **no production store server and no
//! production signing key exist yet**, so [`STORE_MANIFEST_URL`] is
//! empty and [`STORE_PUBLIC_KEY`] is `None`. Nothing here invents a
//! URL, key, or hash. Developers can point a *debug* build at their
//! own fixture with `CRABBY_STORE_MANIFEST_URL` +
//! `CRABBY_STORE_PUBKEY` (64 hex chars); in release builds those
//! environment overrides are inert, and a pinned key always wins.
//! The CLI also accepts an explicit `--manifest-url`/`--pubkey` pair
//! typed by the user, which is refused if it disagrees with a pinned
//! key once one exists.
//!
//! Leap-18 remote depth, still honestly gated (no server or
//! key is invented): conditional manifest fetch
//! (ETag/Last-Modified validators persisted next to the
//! cache, bound to the exact URL; a 304 reuses only the
//! signature-re-verified cache and every gate still runs),
//! mirror fallback for network/retryable failures only
//! (a signature or gate refusal is a hard stop, never
//! silently retried against another mirror), and typed
//! retryable errors (429/503 with `Retry-After`, 5xx) so
//! the scheduler, not a hidden retry loop, decides when to
//! try again. Validators are dropped when a redirect
//! changes host, so they never leak to another origin.
//!
//! Install staging here means: verified bytes land in
//! `<stage>/<app-id>/<version>/artifact.bin` with a marker, then
//! [`install_staged`] moves them to
//! `<install>/<app-id>/<version>/artifact.bin`. It deliberately does
//! **not** execute an installer or replace a running executable;
//! self-replace for CrabbyFiles itself is `crabby_core::update`'s
//! staged-restart flow, and per-OS installer execution stays with
//! the platform installer (Inno/.app/AppImage) until those are
//! signed (see `docs/SIGNING.md`).

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use crabby_core::net::{HttpClient, Url};

use crate::channels::Channel;
use crate::preflight::{check_space_for, SpaceRequirement, SpaceVerdict};
use crate::{
    assess_manifest_freshness, check_updates, delta, generated_at_epoch, hex_decode, hex_encode,
    DeltaEntry, DownloadProgress, Manifest, ManifestEntry, ManifestError, ManifestFreshness,
    SignedManifest, UpdateOffer, Version, DEFAULT_MANIFEST_MAX_AGE_SECS, MAX_ARTIFACT_BYTES,
    MAX_MANIFEST_BYTES,
};

/// Pinned Ed25519 public key for store manifests. `None` until the
/// first signed store release exists: generate the seed offline
/// (`crabby-store --generate-signing-key <file>`, see
/// `docs/SIGNING.md`), keep it off any server, paste only the public
/// half here.
pub const STORE_PUBLIC_KEY: Option<[u8; 32]> = None;

/// Default remote manifest location once a store server exists.
/// Empty for the same reason as [`STORE_PUBLIC_KEY`]; do not fill
/// this with a guessed URL.
pub const STORE_MANIFEST_URL: &str = "";

pub const ENV_MANIFEST_URL: &str = "CRABBY_STORE_MANIFEST_URL";
pub const ENV_PUBKEY: &str = "CRABBY_STORE_PUBKEY";
/// Comma-separated mirror manifest URLs (debug fixture
/// only, like the primary env pair; each must pass the same
/// secure-URL rules and serves the same pinned-key manifest).
pub const ENV_MANIFEST_MIRRORS: &str = "CRABBY_STORE_MANIFEST_MIRRORS";
/// Pinned mirror manifest URLs once a store server exists.
/// Empty for the same reason as [`STORE_MANIFEST_URL`].
pub const STORE_MANIFEST_MIRRORS: &[&str] = &[];
/// Most mirrors a config may carry.
pub const MAX_MANIFEST_MIRRORS: usize = 4;

const MAX_REDIRECTS: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteError {
    /// No manifest URL / public key configured (the shipped state).
    NotConfigured,
    /// Network or HTTP failure.
    Network(String),
    /// URL, manifest, or staging-marker validation failed.
    Invalid(String),
    /// Manifest signature did not verify against the pinned key.
    BadSignature,
    /// Downloaded/staged bytes did not match the signed size/SHA-256.
    HashMismatch {
        expected: String,
        actual: String,
    },
    /// The caller's progress callback asked to stop.
    Cancelled,
    /// Transient HTTP failure (429/503/5xx): the caller /
    /// update scheduler decides when to retry; nothing here
    /// retries in a hidden loop. `retry_after_secs` is the
    /// server's `Retry-After` delta-seconds when it sent a
    /// parseable one (HTTP-date form is not guessed).
    Retryable {
        status: u16,
        retry_after_secs: Option<u64>,
    },
    /// Known disk-space shortfall at peak (staged + installed
    /// copies), refused before downloading/writing anything.
    InsufficientSpace {
        needed: u64,
        available: u64,
    },
    Io(String),
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RemoteError::NotConfigured => {
                write!(f, "no remote store server configured (pre-release build)")
            }
            RemoteError::Network(m) => write!(f, "remote store fetch failed: {m}"),
            RemoteError::Invalid(m) => write!(f, "invalid remote store data: {m}"),
            RemoteError::BadSignature => {
                write!(f, "store manifest signature did not verify; refusing")
            }
            RemoteError::HashMismatch { expected, actual } => write!(
                f,
                "artifact hash mismatch (expected {expected}, got {actual}); refusing"
            ),
            RemoteError::Cancelled => write!(f, "download cancelled"),
            RemoteError::Retryable {
                status,
                retry_after_secs,
            } => match retry_after_secs {
                Some(secs) => write!(
                    f,
                    "remote store temporarily unavailable (HTTP {status}); retry after {secs}s"
                ),
                None => write!(
                    f,
                    "remote store temporarily unavailable (HTTP {status}); retry later"
                ),
            },
            RemoteError::InsufficientSpace { needed, available } => write!(
                f,
                "not enough disk space: need {} at peak (staged + installed copies), only {} free; free at least {} and retry",
                crate::format_bytes(*needed),
                crate::format_bytes(*available),
                crate::format_bytes(needed.saturating_sub(*available))
            ),
            RemoteError::Io(m) => write!(f, "remote store I/O error: {m}"),
        }
    }
}
impl std::error::Error for RemoteError {}

impl From<ManifestError> for RemoteError {
    fn from(e: ManifestError) -> Self {
        match e {
            ManifestError::BadSignature => RemoteError::BadSignature,
            ManifestError::Invalid(m) => RemoteError::Invalid(m),
            ManifestError::Io(m) => RemoteError::Io(m),
        }
    }
}
impl From<io::Error> for RemoteError {
    fn from(e: io::Error) -> Self {
        RemoteError::Io(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, RemoteError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(RemoteError::Invalid(msg.into()))
}

// ------------------------------------------------------------------ config

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteConfig {
    pub manifest_url: String,
    /// Mirror manifest URLs tried, in order, only when the
    /// primary (or an earlier mirror) fails with a network
    /// or retryable error. Same pinned key, same gates.
    pub mirror_urls: Vec<String>,
    pub public_key: [u8; 32],
    /// Where the config came from, shown verbatim in UI/CLI so a
    /// developer fixture is never mistaken for the production store.
    pub source_label: String,
}

/// Pure config resolution, split out for tests.
///
/// Rules: a pinned key always wins over an environment key; env
/// overrides are honored only when `allow_env` (debug builds); URL
/// and key must both be present or the result is `NotConfigured`
/// (a URL alone is never trusted, a key alone has nothing to fetch).
/// A half-set env pair is an error, not a silent fallback, so a typo
/// cannot quietly repoint trust.
pub fn resolve_remote_config(
    pinned_url: &str,
    pinned_key: Option<[u8; 32]>,
    env_url: Option<&str>,
    env_pubkey_hex: Option<&str>,
    allow_env: bool,
) -> Result<Option<RemoteConfig>> {
    resolve_remote_config_with_mirrors(
        pinned_url,
        &[],
        pinned_key,
        env_url,
        env_pubkey_hex,
        None,
        allow_env,
    )
}

/// Validate a mirror list against the primary URL: bounded,
/// each a secure URL, no duplicates, never the primary
/// itself (a "mirror" of itself only doubles the wait).
fn validate_mirrors(primary: &str, mirrors: &[String]) -> Result<Vec<String>> {
    if mirrors.len() > MAX_MANIFEST_MIRRORS {
        return invalid(format!(
            "at most {MAX_MANIFEST_MIRRORS} manifest mirrors may be configured"
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for mirror in mirrors {
        // Exact entries: a padded mirror is refused, not
        // trim-repaired into a configured trust endpoint.
        // (The env list grammar trims at its comma split.)
        let mirror = mirror.as_str();
        if mirror.is_empty() || mirror.trim() != mirror {
            return invalid("manifest mirror URL must not be empty or padded");
        }
        require_secure_url(mirror)?;
        if mirror == primary || out.iter().any(|m| m == mirror) {
            return invalid(format!("duplicate manifest mirror {mirror:?}"));
        }
        out.push(mirror.to_string());
    }
    Ok(out)
}

/// [`resolve_remote_config`] plus mirrors (Leap-18). Env
/// mirrors are honored only with the env pair in debug
/// builds; pinned mirrors only with a pinned primary+key.
#[allow(clippy::too_many_arguments)]
pub fn resolve_remote_config_with_mirrors(
    pinned_url: &str,
    pinned_mirrors: &[&str],
    pinned_key: Option<[u8; 32]>,
    env_url: Option<&str>,
    env_pubkey_hex: Option<&str>,
    env_mirrors: Option<&str>,
    allow_env: bool,
) -> Result<Option<RemoteConfig>> {
    let env_url = env_url.map(str::trim).filter(|s| !s.is_empty());
    let env_key = env_pubkey_hex.map(str::trim).filter(|s| !s.is_empty());
    if allow_env && (env_url.is_some() || env_key.is_some()) {
        let (Some(url), Some(key_hex)) = (env_url, env_key) else {
            return invalid(format!(
                "{ENV_MANIFEST_URL} and {ENV_PUBKEY} must be set together"
            ));
        };
        let key = parse_pubkey_hex(key_hex)?;
        if let Some(pinned) = pinned_key {
            if pinned != key {
                return invalid("environment public key disagrees with the pinned key; refusing");
            }
        }
        require_secure_url(url)?;
        let mirrors = match env_mirrors.map(str::trim).filter(|m| !m.is_empty()) {
            Some(list) => validate_mirrors(
                url,
                &list
                    .split(',')
                    .map(|m| m.trim().to_string())
                    .collect::<Vec<_>>(),
            )?,
            None => Vec::new(),
        };
        return Ok(Some(RemoteConfig {
            manifest_url: url.to_string(),
            mirror_urls: mirrors,
            public_key: key,
            source_label: "Developer fixture manifest (environment override)".to_string(),
        }));
    }
    if pinned_url.trim().is_empty() || pinned_key.is_none() {
        return Ok(None);
    }
    require_secure_url(pinned_url)?;
    let mirrors = validate_mirrors(
        pinned_url,
        &pinned_mirrors
            .iter()
            .map(|m| m.to_string())
            .collect::<Vec<_>>(),
    )?;
    Ok(Some(RemoteConfig {
        manifest_url: pinned_url.to_string(),
        mirror_urls: mirrors,
        public_key: pinned_key.unwrap(),
        source_label: "Remote store manifest (pinned key)".to_string(),
    }))
}

/// Config for this build: pinned constants, plus env overrides in
/// debug builds only (release env overrides are inert by design).
pub fn remote_config_from_env() -> Result<Option<RemoteConfig>> {
    resolve_remote_config_with_mirrors(
        STORE_MANIFEST_URL,
        STORE_MANIFEST_MIRRORS,
        STORE_PUBLIC_KEY,
        std::env::var(ENV_MANIFEST_URL).ok().as_deref(),
        std::env::var(ENV_PUBKEY).ok().as_deref(),
        std::env::var(ENV_MANIFEST_MIRRORS).ok().as_deref(),
        cfg!(debug_assertions),
    )
}

pub fn parse_pubkey_hex(hex: &str) -> Result<[u8; 32]> {
    // Exact hex only: padded key material is refused, not
    // trim-repaired (hex_decode itself trims, so guard here).
    if hex.trim() != hex {
        return invalid("public key is not hex");
    }
    let bytes =
        hex_decode(hex).ok_or_else(|| RemoteError::Invalid("public key is not hex".into()))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| RemoteError::Invalid("public key must be 32 bytes (64 hex chars)".into()))
}

/// HTTPS everywhere; plain HTTP only to loopback. Credentials in the
/// URL are refused (they would leak into logs/markers).
pub fn require_secure_url(url: &str) -> Result<Url> {
    let parsed =
        Url::parse(url).map_err(|e| RemoteError::Invalid(format!("bad url {url:?}: {e}")))?;
    if parsed.username.is_some() || parsed.password.is_some() {
        return invalid("store URLs must not contain credentials");
    }
    match parsed.scheme.as_str() {
        "https" => Ok(parsed),
        "http" if is_loopback_host(&parsed.host) => Ok(parsed),
        _ => invalid(format!(
            "store URLs must be https (got {}://{}); plain http is loopback-only",
            parsed.scheme, parsed.host
        )),
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    // Whole 127.0.0.0/8 is loopback, plus localhost names.
    let host = host.trim_end_matches('.');
    host == "localhost"
        || host == "::1"
        || host == "[::1]"
        || (host.split('.').count() == 4
            && host.split('.').next() == Some("127")
            && host.split('.').all(|o| {
                // Canonical octets only: "127.999.1.1" is not an
                // IPv4 literal, and a resolver may treat it as a
                // DNS name — plain http must not follow it off-box.
                !o.is_empty()
                    && o.bytes().all(|b| b.is_ascii_digit())
                    && (o.len() == 1 || !o.starts_with('0'))
                    && o.parse::<u16>().is_ok_and(|n| n <= 255)
            }))
}

fn url_to_string(url: &Url) -> String {
    format!("{}://{}{}", url.scheme, url.host_header(), url.path)
}

// ------------------------------------------------------------------- fetch

/// HTTP cache validators for one manifest URL (Leap-18).
/// Values are stored verbatim (quoted ETags included) but
/// bounded and control-free, so a hostile server cannot
/// smuggle header injection into the next request or the
/// sidecar file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

impl Validators {
    pub fn is_empty(&self) -> bool {
        self.etag.is_none() && self.last_modified.is_none()
    }
    fn sanitized(value: Option<&str>) -> Option<String> {
        let value = value?.trim();
        if value.is_empty()
            || value.len() > 512
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_format_char(c))
        {
            return None;
        }
        Some(value.to_string())
    }
    fn from_headers(etag: Option<&str>, last_modified: Option<&str>) -> Self {
        Self {
            etag: Self::sanitized(etag),
            last_modified: Self::sanitized(last_modified),
        }
    }
}

/// Outcome of a conditional fetch: fresh bytes, or the
/// server confirming the cached copy is current (304).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchOutcome {
    Body {
        bytes: Vec<u8>,
        validators: Validators,
    },
    NotModified {
        validators: Validators,
    },
}

/// `Retry-After` delta-seconds, bounded to a day. The
/// HTTP-date form returns `None` rather than guessing a
/// clock conversion here.
pub fn parse_retry_after(value: Option<&str>) -> Option<u64> {
    // Delta-seconds grammar is 1*DIGIT: no sign, no padding
    // repair (`+60` / ` 60` are not a Retry-After value).
    let value = value?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: u64 = value.parse().ok()?;
    (secs <= 86_400).then_some(secs)
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// GET with manual redirect handling: each hop is validated
/// with [`require_secure_url`] *before* it is requested,
/// bodies are capped at `max_bytes`, and only 2xx is
/// success. The underlying client buffers the whole body
/// (no streaming in `HttpClient` yet), so callers report
/// progress as start/complete for network downloads rather
/// than inventing intermediate numbers.
pub fn fetch_bytes(client: &HttpClient, url: &str, max_bytes: u64) -> Result<Vec<u8>> {
    match fetch_bytes_conditional(client, url, max_bytes, &Validators::default())? {
        FetchOutcome::Body { bytes, .. } => Ok(bytes),
        // No validators were sent, so a 304 is a server bug;
        // fetch_bytes_conditional already refuses it.
        FetchOutcome::NotModified { .. } => {
            Err(RemoteError::Network("HTTP 304 without validators".into()))
        }
    }
}

/// Conditional GET (Leap-18): sends `If-None-Match` /
/// `If-Modified-Since` from `validators`, returns
/// [`FetchOutcome::NotModified`] on 304, and captures the
/// response validators either way. Validators are dropped
/// when a redirect changes host, so one origin's ETag is
/// never presented to another. Transient statuses become
/// [`RemoteError::Retryable`]; no retry loop lives here.
pub fn fetch_bytes_conditional(
    client: &HttpClient,
    url: &str,
    max_bytes: u64,
    validators: &Validators,
) -> Result<FetchOutcome> {
    let mut current = require_secure_url(url)?;
    let original_host = current.host.clone();
    let mut send_validators = !validators.is_empty();
    // Clone with redirects disabled; we follow them ourselves so a
    // downgrade hop is refused before any bytes are requested.
    let mut hop_client = client.clone();
    hop_client.follow_redirects = false;
    for _ in 0..=MAX_REDIRECTS {
        let mut headers: Vec<(String, String)> = Vec::new();
        if send_validators {
            if let Some(etag) = &validators.etag {
                headers.push(("If-None-Match".into(), etag.clone()));
            }
            if let Some(modified) = &validators.last_modified {
                headers.push(("If-Modified-Since".into(), modified.clone()));
            }
        }
        let response = hop_client
            .request("GET", &url_to_string(&current), &headers, None)
            .map_err(|e| RemoteError::Network(e.to_string()))?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = response.header("Location") else {
                return Err(RemoteError::Network(format!(
                    "HTTP {} redirect without Location",
                    response.status
                )));
            };
            let next = current
                .resolve(location)
                .map_err(|e| RemoteError::Invalid(format!("bad redirect: {e}")))?;
            // Validate the *next* hop before following it. This is
            // the downgrade guard: https -> http off-loopback dies
            // here, unfetched.
            current = require_secure_url(&url_to_string(&next))?;
            if current.host != original_host {
                send_validators = false;
            }
            continue;
        }
        if response.status == 304 {
            if !send_validators {
                return Err(RemoteError::Network(format!(
                    "HTTP 304 from {} without validators sent",
                    url_to_string(&current)
                )));
            }
            // Prefer fresh validators from the 304; fall back
            // to the ones we sent (they just proved current).
            let fresh =
                Validators::from_headers(response.header("ETag"), response.header("Last-Modified"));
            return Ok(FetchOutcome::NotModified {
                validators: if fresh.is_empty() {
                    validators.clone()
                } else {
                    fresh
                },
            });
        }
        if is_retryable_status(response.status) {
            return Err(RemoteError::Retryable {
                status: response.status,
                retry_after_secs: parse_retry_after(response.header("Retry-After")),
            });
        }
        if !response.is_success() {
            return Err(RemoteError::Network(format!(
                "HTTP {} {} for {}",
                response.status,
                response.reason,
                url_to_string(&current)
            )));
        }
        if response.body.len() as u64 > max_bytes {
            return invalid(format!(
                "response from {} exceeds {max_bytes} byte cap",
                url_to_string(&current)
            ));
        }
        let validators =
            Validators::from_headers(response.header("ETag"), response.header("Last-Modified"));
        return Ok(FetchOutcome::Body {
            bytes: response.body,
            validators,
        });
    }
    invalid("too many redirects")
}

/// Fetch + signature-verify the remote manifest. Nothing in the
/// returned manifest is trusted until this returns `Ok`.
pub fn fetch_remote_manifest(
    client: &HttpClient,
    manifest_url: &str,
    public_key: &[u8; 32],
) -> Result<Manifest> {
    Ok(fetch_remote_signed_manifest(client, manifest_url, public_key)?.manifest)
}

/// Like [`fetch_remote_manifest`] but keeps the signed envelope,
/// so the caller can cache the exact verified bytes for offline
/// use ([`save_cached_manifest`]) instead of re-serializing.
pub fn fetch_remote_signed_manifest(
    client: &HttpClient,
    manifest_url: &str,
    public_key: &[u8; 32],
) -> Result<SignedManifest> {
    if manifest_url.trim().is_empty() {
        return Err(RemoteError::NotConfigured);
    }
    let body = fetch_bytes(client, manifest_url, MAX_MANIFEST_BYTES as u64)?;
    let text = std::str::from_utf8(&body)
        .map_err(|_| RemoteError::Invalid("manifest is not UTF-8".into()))?;
    let signed = SignedManifest::parse(text)?;
    signed.verify(public_key)?;
    Ok(signed)
}

/// Fetch the remote manifest and compute update offers for the
/// installed set. Only strictly newer versions are offered.
pub fn check_remote_updates(
    client: &HttpClient,
    config: &RemoteConfig,
    installed: &[(String, Version)],
) -> Result<(Manifest, Vec<UpdateOffer>)> {
    let manifest = fetch_remote_manifest(client, &config.manifest_url, &config.public_key)?;
    let offers = check_updates(installed, &manifest);
    Ok((manifest, offers))
}

// ------------------------------------------------------- download + staging

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedInstall {
    pub app_id: String,
    pub version: Version,
    pub sha256_hex: String,
    pub size_bytes: u64,
    /// `<stage_root>/<app-id>/<version>/artifact.bin`
    pub staged_path: PathBuf,
    pub stage_dir: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledArtifact {
    pub app_id: String,
    pub version: Version,
    pub sha256_hex: String,
    pub size_bytes: u64,
    /// `<install_root>/<app-id>/<version>/artifact.bin`
    pub installed_path: PathBuf,
}

/// App ids / versions become path components; refuse anything that
/// could escape the stage/install root.
fn safe_component(s: &str) -> Result<()> {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains(['/', '\\', '\0'])
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
    {
        return invalid(format!("unsafe path component {s:?}"));
    }
    Ok(())
}

fn stage_dir_for(stage_root: &Path, app_id: &str, version: &Version) -> Result<PathBuf> {
    safe_component(app_id)?;
    safe_component(&version.raw)?;
    Ok(stage_root.join(app_id).join(&version.raw))
}

fn marker_text(
    app_id: &str,
    version: &Version,
    sha256_hex: &str,
    size: u64,
    source: &str,
) -> String {
    // Source is informational only; strip newlines so the marker
    // stays one-field-per-line parseable.
    let source: String = source
        .chars()
        .filter(|c| *c != '\n' && *c != '\r')
        .collect();
    format!(
        "crabby-store-staged v1\napp: {app_id}\nversion: {}\nsha256: {sha256_hex}\nsize: {size}\nsource: {source}\n",
        version.raw
    )
}

fn parse_marker(text: &str, header: &str) -> Result<(String, Version, String, u64)> {
    // Same strictness as the library audit parser: exact header,
    // each field once, no unknown lines except source:, canonical
    // version/size/hash spellings, bounded size.
    // Writer grammar only: LF endings, final LF present.
    if !text.ends_with('\n') || text.contains('\r') {
        return invalid("bad staged marker grammar");
    }
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return invalid("bad staged marker header");
    }
    let (mut app, mut version, mut sha, mut size, mut source_seen) =
        (None, None, None, None, false);
    for line in lines {
        let slot = if let Some(v) = line.strip_prefix("app: ") {
            app.replace(v.to_string()).map(|_| ())
        } else if let Some(v) = line.strip_prefix("version: ") {
            match Version::parse(v).filter(|parsed| parsed.raw == v) {
                Some(parsed) => version.replace(parsed).map(|_| ()),
                None => return invalid("bad staged marker version"),
            }
        } else if let Some(v) = line.strip_prefix("sha256: ") {
            if v != v.to_ascii_lowercase() {
                return invalid("staged marker sha256 is not canonical");
            }
            sha.replace(v.to_string()).map(|_| ())
        } else if let Some(v) = line.strip_prefix("size: ") {
            match v.parse::<u64>() {
                Ok(n) if n.to_string() == v && n <= MAX_ARTIFACT_BYTES => {
                    size.replace(n).map(|_| ())
                }
                _ => return invalid("bad staged marker size"),
            }
        } else if let Some(v) = line.strip_prefix("source: ") {
            // Exactly one source line, control/format-free:
            // a second source line is not writer grammar.
            if source_seen
                || v.chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
            {
                return invalid("bad staged marker source");
            }
            source_seen = true;
            None
        } else {
            return invalid(format!("unknown staged marker line {line:?}"));
        };
        if slot.is_some() {
            return invalid("duplicate staged marker field");
        }
    }
    match (app, version, sha, size) {
        (Some(a), Some(v), Some(s), Some(n))
            if crate::state::valid_app_id(&a)
                && s.len() == 64
                && s.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok((a, v, s, n))
        }
        _ => invalid("incomplete staged marker"),
    }
}

fn verify_bytes(entry: &ManifestEntry, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != entry.size_bytes {
        return Err(RemoteError::HashMismatch {
            expected: format!("{} bytes", entry.size_bytes),
            actual: format!("{} bytes", bytes.len()),
        });
    }
    let actual = hex_encode(&foundation::crypto::sha256(bytes));
    if actual != entry.sha256_hex.to_ascii_lowercase() {
        return Err(RemoteError::HashMismatch {
            expected: entry.sha256_hex.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(())
}

fn verify_file(path: &Path, sha256_hex: &str, size: u64) -> Result<()> {
    // Streaming: a 512 MiB artifact must not be loaded whole
    // just to re-hash it (install does this three times).
    let mut file = fs::File::open(path)?;
    let mut hasher = foundation::crypto::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
        if len > MAX_ARTIFACT_BYTES {
            return invalid("artifact exceeds size cap");
        }
    }
    if len != size {
        return Err(RemoteError::HashMismatch {
            expected: format!("{size} bytes"),
            actual: format!("{len} bytes"),
        });
    }
    let actual = hex_encode(&hasher.finalize());
    if actual != sha256_hex.to_ascii_lowercase() {
        return Err(RemoteError::HashMismatch {
            expected: sha256_hex.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        WRITE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Executable images get +x; archives/installers stay 0644.
        // Nothing here executes the artifact either way.
        let mode = if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"MZ") {
            0o755
        } else {
            0o644
        };
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Refuse when the root itself or any existing component of
/// `<root>/<app>/<version>` is a symlink: staging/installing/
/// uninstalling must never write or delete through a planted
/// link into another directory. Callers pass `<home>/stage` or
/// `<home>/install` as the root, so the root is an ancestor
/// component inside the store home, not the chosen home itself
/// (the library audit refuses a symlinked root the same way).
fn ensure_no_symlink_components(root: &Path, app_id: &str, version: &Version) -> Result<()> {
    for dir in [
        root.to_path_buf(),
        root.join(app_id),
        root.join(app_id).join(&version.raw),
    ] {
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return invalid(format!(
                    "refusing to use non-directory {} in store home",
                    dir.display()
                ));
            }
        }
    }
    Ok(())
}

/// Refuse on a *known* space shortfall for `needed` peak bytes on
/// the volume holding `root`. Unknown (unprobeable platform)
/// proceeds: the write itself will surface an honest I/O error,
/// and blocking every install there would be worse. See
/// [`crate::preflight`].
fn ensure_space(root: &Path, needed: u64) -> Result<()> {
    match check_space_for(root, needed) {
        SpaceVerdict::Insufficient {
            needed, available, ..
        } => Err(RemoteError::InsufficientSpace { needed, available }),
        SpaceVerdict::Enough { .. } | SpaceVerdict::Unknown { .. } => Ok(()),
    }
}

/// Bytes an atomic rewrite transiently needs beyond the new copy:
/// the file being replaced still exists until the rename.
fn existing_len(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Refuse a yanked offered build before any transfer, staging,
/// or install copy. The entry comes from a signature-verified
/// manifest, so its `revoked:` lines are publisher-signed; a
/// staged copy made before the yank is caught again in
/// [`install_staged`], which re-checks against the new entry.
fn ensure_not_revoked(entry: &ManifestEntry) -> Result<()> {
    if let Some(r) = entry.revocation(&entry.version) {
        return invalid(format!(
            "{} v{} was revoked by the publisher ({}); refusing",
            entry.app_id, entry.version, r.reason
        ));
    }
    Ok(())
}

/// Verify already-downloaded bytes against the signed entry and
/// stage them. On any mismatch nothing is written. A known
/// disk-space shortfall for the staged copy also writes nothing.
pub fn stage_artifact_bytes(
    entry: &ManifestEntry,
    bytes: &[u8],
    stage_root: &Path,
    source_label: &str,
) -> Result<StagedInstall> {
    ensure_not_revoked(entry)?;
    if entry.size_bytes > MAX_ARTIFACT_BYTES {
        return invalid(format!("artifact for {} exceeds size cap", entry.app_id));
    }
    verify_bytes(entry, bytes)?;
    ensure_no_symlink_components(stage_root, &entry.app_id, &entry.version)?;
    let dir = stage_dir_for(stage_root, &entry.app_id, &entry.version)?;
    let staged_path = dir.join("artifact.bin");
    ensure_space(
        stage_root,
        SpaceRequirement::for_entry(entry, None)
            .single_copy_bytes()
            .saturating_add(existing_len(&staged_path)),
    )?;
    write_atomic(&staged_path, bytes)?;
    write_atomic(
        &dir.join("staged.txt"),
        marker_text(
            &entry.app_id,
            &entry.version,
            &entry.sha256_hex.to_ascii_lowercase(),
            entry.size_bytes,
            source_label,
        )
        .as_bytes(),
    )?;
    Ok(StagedInstall {
        app_id: entry.app_id.clone(),
        version: entry.version.clone(),
        sha256_hex: entry.sha256_hex.to_ascii_lowercase(),
        size_bytes: entry.size_bytes,
        staged_path,
        stage_dir: dir,
    })
}

/// Read a verified staged install back, re-hashing the artifact.
/// A tampered/corrupt stage is an error, never silently trusted.
pub fn pending_staged(
    stage_root: &Path,
    app_id: &str,
    version: &Version,
) -> Result<Option<StagedInstall>> {
    // Same symlink discipline as stage/install/discard: a
    // symlinked stage dir must not redirect the read outside
    // the stage root.
    ensure_no_symlink_components(stage_root, app_id, version)?;
    let dir = stage_dir_for(stage_root, app_id, version)?;
    let marker_path = dir.join("staged.txt");
    if !marker_path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&marker_path)?;
    let (m_app, m_version, sha, size) = parse_marker(&text, "crabby-store-staged v1")?;
    if m_app != app_id || m_version != *version {
        return invalid("staged marker does not match requested app/version");
    }
    let staged_path = dir.join("artifact.bin");
    verify_file(&staged_path, &sha, size)?;
    Ok(Some(StagedInstall {
        app_id: app_id.to_string(),
        version: version.clone(),
        sha256_hex: sha,
        size_bytes: size,
        staged_path,
        stage_dir: dir,
    }))
}

pub fn discard_staged(stage_root: &Path, app_id: &str, version: &Version) -> Result<()> {
    ensure_no_symlink_components(stage_root, app_id, version)?;
    let dir = stage_dir_for(stage_root, app_id, version)?;
    let _ = fs::remove_file(dir.join("artifact.bin"));
    let _ = fs::remove_file(dir.join("staged.txt"));
    Ok(())
}

/// Move a verified staged artifact into the install root,
/// re-hashing before and after. Does not execute anything.
///
/// `entry` must come from a signature-verified manifest: the
/// staged marker is unsigned, so trusting its hash alone
/// would let anyone who can write the stage directory plant
/// an arbitrary artifact plus a self-consistent marker and
/// have it installed. The marker's app/version/SHA-256/size
/// must match the signed entry exactly.
pub fn install_staged(
    stage_root: &Path,
    install_root: &Path,
    entry: &ManifestEntry,
) -> Result<InstalledArtifact> {
    ensure_not_revoked(entry)?;
    let app_id = entry.app_id.as_str();
    let version = &entry.version;
    let staged = pending_staged(stage_root, app_id, version)?.ok_or_else(|| {
        RemoteError::Invalid(format!("no staged install for {app_id} v{version}"))
    })?;
    if staged.sha256_hex != entry.sha256_hex.to_ascii_lowercase()
        || staged.size_bytes != entry.size_bytes
    {
        return invalid(
            "staged artifact does not match the verified manifest entry; refusing install",
        );
    }
    ensure_no_symlink_components(install_root, app_id, version)?;
    let dest_dir = {
        safe_component(app_id)?;
        safe_component(&version.raw)?;
        install_root.join(app_id).join(&version.raw)
    };
    let dest = dest_dir.join("artifact.bin");
    // The staged copy still exists while the installed copy is
    // written, so the install volume needs one more full copy
    // (plus any copy being replaced, until the rename).
    ensure_space(
        install_root,
        SpaceRequirement::for_entry(entry, None)
            .single_copy_bytes()
            .saturating_add(existing_len(&dest)),
    )?;
    let bytes = fs::read(&staged.staged_path)?;
    // Verify the exact in-memory bytes being installed, not
    // the path again: a swap between read and path-verify
    // must not clobber the destination with unverified bytes.
    if bytes.len() as u64 != staged.size_bytes
        || hex_encode(&foundation::crypto::sha256(&bytes)) != staged.sha256_hex
    {
        return Err(RemoteError::HashMismatch {
            expected: staged.sha256_hex.clone(),
            actual: hex_encode(&foundation::crypto::sha256(&bytes)),
        });
    }
    write_atomic(&dest, &bytes)?;
    verify_file(&dest, &staged.sha256_hex, staged.size_bytes)?;
    write_atomic(
        &dest_dir.join("installed.txt"),
        marker_text(
            app_id,
            version,
            &staged.sha256_hex,
            staged.size_bytes,
            "staged",
        )
        .replace("crabby-store-staged v1", "crabby-store-installed v1")
        .as_bytes(),
    )?;
    discard_staged(stage_root, app_id, version)?;
    Ok(InstalledArtifact {
        app_id: app_id.to_string(),
        version: version.clone(),
        sha256_hex: staged.sha256_hex,
        size_bytes: staged.size_bytes,
        installed_path: dest,
    })
}

/// Download one manifest entry and stage it after verification.
///
/// Source resolution: `https://` (or loopback `http://`) entries are
/// fetched over the network; relative-path entries are read from
/// under `base_dir` (file-based distribution / local fixtures) with
/// `..` traversal refused. `progress` returns `false` to cancel;
/// for network downloads it is called at start and completion only
/// (the HTTP client buffers the body), for local files per chunk.
pub fn download_and_stage(
    client: &HttpClient,
    entry: &ManifestEntry,
    stage_root: &Path,
    base_dir: Option<&Path>,
    progress: &mut dyn FnMut(DownloadProgress) -> bool,
) -> Result<StagedInstall> {
    ensure_not_revoked(entry)?;
    // Preflight before any transfer: peak is staged + installed
    // copies on the stage volume (shipped layout keeps both
    // under one home). Refusing here costs no bandwidth and
    // leaves nothing partial behind.
    ensure_space(
        stage_root,
        SpaceRequirement::for_entry(entry, None).peak_bytes,
    )?;
    let mut prog = DownloadProgress::new(entry.size_bytes);
    if !progress(prog) {
        return Err(RemoteError::Cancelled);
    }
    let bytes = if entry.url.contains("://") {
        let body = fetch_bytes(client, &entry.url, entry.size_bytes)?;
        prog.advance_to(body.len() as u64);
        if !progress(prog) {
            return Err(RemoteError::Cancelled);
        }
        body
    } else {
        let base = base_dir.ok_or_else(|| {
            RemoteError::Invalid(format!(
                "entry {} uses a relative path but no base directory was given",
                entry.app_id
            ))
        })?;
        let path = resolve_relative(base, &entry.url)?;
        read_file_with_progress(&path, entry.size_bytes, progress)?
    };
    stage_artifact_bytes(entry, &bytes, stage_root, &entry.url)
}

fn resolve_relative(base: &Path, rel: &str) -> Result<PathBuf> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return invalid(format!("relative artifact path escapes base: {rel:?}"));
    }
    Ok(base.join(rel_path))
}

fn read_file_with_progress(
    path: &Path,
    total: u64,
    progress: &mut dyn FnMut(DownloadProgress) -> bool,
) -> Result<Vec<u8>> {
    let mut file =
        fs::File::open(path).map_err(|e| RemoteError::Io(format!("{}: {e}", path.display())))?;
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    let mut prog = DownloadProgress::new(total);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() as u64 > total.min(MAX_ARTIFACT_BYTES) {
            // Stop at the signed size: a local file larger than
            // the manifest entry can never verify.
            return invalid("artifact exceeds signed size");
        }
        prog.advance_to(out.len() as u64);
        if !progress(prog) {
            return Err(RemoteError::Cancelled);
        }
    }
    Ok(out)
}

// ------------------------------------------------- delta download plan

/// Which bytes to fetch for an update. `Delta` is chosen only
/// when the signed manifest carries a delta from exactly the
/// installed version *and* artifact hash; anything else is the
/// full artifact. There is no "try the delta and hope" state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DownloadPlan {
    Full,
    Delta(DeltaEntry),
}

impl DownloadPlan {
    pub fn download_size_bytes(&self, entry: &ManifestEntry) -> u64 {
        match self {
            DownloadPlan::Full => entry.size_bytes,
            DownloadPlan::Delta(d) => d.size_bytes,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            DownloadPlan::Full => "full download",
            DownloadPlan::Delta(_) => "delta update",
        }
    }
}

pub fn plan_download(
    entry: &ManifestEntry,
    installed_version: Option<&Version>,
    installed_sha256_hex: Option<&str>,
) -> DownloadPlan {
    match (installed_version, installed_sha256_hex) {
        (Some(version), Some(sha)) => match entry.delta_for(version, sha) {
            Some(d) => DownloadPlan::Delta(d.clone()),
            None => DownloadPlan::Full,
        },
        _ => DownloadPlan::Full,
    }
}

/// Download the signed delta for `entry`, apply it to the
/// installed artifact bytes, and stage the reconstructed target.
/// Every layer is verified: delta size+SHA-256 against the signed
/// descriptor, base hash inside the delta header, and the
/// reconstructed target against the signed entry (via
/// [`stage_artifact_bytes`]). On any failure nothing is staged
/// and the caller falls back to [`download_and_stage`].
pub fn download_delta_and_stage(
    client: &HttpClient,
    entry: &ManifestEntry,
    delta_entry: &DeltaEntry,
    base_bytes: &[u8],
    stage_root: &Path,
    base_dir: Option<&Path>,
    progress: &mut dyn FnMut(DownloadProgress) -> bool,
) -> Result<StagedInstall> {
    ensure_not_revoked(entry)?;
    // Refuse before any network traffic when the installed bytes
    // are not the base this delta was signed for.
    let base_sha = hex_encode(&foundation::crypto::sha256(base_bytes));
    if !base_sha.eq_ignore_ascii_case(&delta_entry.from_sha256_hex) {
        return Err(RemoteError::HashMismatch {
            expected: delta_entry.from_sha256_hex.to_ascii_lowercase(),
            actual: base_sha,
        });
    }
    ensure_space(
        stage_root,
        SpaceRequirement::for_entry(entry, Some(delta_entry)).peak_bytes,
    )?;
    let pseudo_entry = ManifestEntry {
        app_id: entry.app_id.clone(),
        version: entry.version.clone(),
        size_bytes: delta_entry.size_bytes,
        sha256_hex: delta_entry.sha256_hex.clone(),
        url: delta_entry.url.clone(),
        release_notes: String::new(),
        deltas: Vec::new(),
        security_floor: None,
        revoked: Vec::new(),
        depends_on: Vec::new(),
        conflicts_with: Vec::new(),
        range_relations: Vec::new(),
    };
    let mut prog = DownloadProgress::new(delta_entry.size_bytes);
    if !progress(prog) {
        return Err(RemoteError::Cancelled);
    }
    let delta_bytes = if delta_entry.url.contains("://") {
        let body = fetch_bytes(client, &delta_entry.url, delta_entry.size_bytes)?;
        prog.advance_to(body.len() as u64);
        if !progress(prog) {
            return Err(RemoteError::Cancelled);
        }
        body
    } else {
        let base = base_dir.ok_or_else(|| {
            RemoteError::Invalid(format!(
                "delta for {} uses a relative path but no base directory was given",
                entry.app_id
            ))
        })?;
        let path = resolve_relative(base, &delta_entry.url)?;
        read_file_with_progress(&path, delta_entry.size_bytes, progress)?
    };
    verify_bytes(&pseudo_entry, &delta_bytes)?;
    let target = delta::apply_delta(base_bytes, &delta_bytes)
        .map_err(|e| RemoteError::Invalid(e.to_string()))?;
    stage_artifact_bytes(entry, &target, stage_root, &delta_entry.url)
}

// ------------------------------------------------------ manifest cache

/// A signature-verified manifest loaded from the on-disk cache,
/// with its freshness verdict. Stale is returned (labeled) for
/// offline catalog display; rollback/future caches are errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedManifest {
    pub manifest: Manifest,
    pub freshness: ManifestFreshness,
}

const CACHE_FILE: &str = "manifest-cache.txt";

/// Persist the exact signed manifest text atomically (0600 on
/// unix). Callers must only pass text that already verified —
/// loading re-verifies anyway, so a tampered cache is refused
/// there rather than trusted here.
pub fn save_cached_manifest(cache_dir: &Path, signed: &SignedManifest) -> Result<PathBuf> {
    fs::create_dir_all(cache_dir)?;
    let path = cache_dir.join(CACHE_FILE);
    write_atomic(&path, signed.to_text().as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

/// Load + re-verify the cached manifest. `Ok(None)` = no cache
/// yet. A cache that fails signature, is future-dated, or is
/// older than `last_seen_generated_at_epoch` is an error, never
/// silently used or silently discarded.
pub fn load_cached_manifest(
    cache_dir: &Path,
    public_key: &[u8; 32],
    now_epoch: i64,
    last_seen_generated_at_epoch: Option<i64>,
) -> Result<Option<CachedManifest>> {
    let path = cache_dir.join(CACHE_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let manifest =
        crate::load_signed_manifest_file(&path, public_key).map_err(RemoteError::from)?;
    let freshness = assess_manifest_freshness(
        &manifest,
        now_epoch,
        last_seen_generated_at_epoch,
        DEFAULT_MANIFEST_MAX_AGE_SECS,
    );
    if !freshness.acceptable() {
        return invalid(format!("cached manifest refused: {}", freshness.label()));
    }
    Ok(Some(CachedManifest {
        manifest,
        freshness,
    }))
}

/// Epoch of the cached manifest when its signature verifies,
/// regardless of freshness. An expired-but-genuine cache still
/// proves "nothing older than this was accepted"; a cache whose
/// signature fails proves nothing and returns `None` (a fresh
/// fetch then overwrites it, so key rotation or a tampered cache
/// cannot brick update checks forever).
pub fn cached_manifest_epoch(cache_dir: &Path, public_key: &[u8; 32]) -> Option<i64> {
    let path = cache_dir.join(CACHE_FILE);
    let manifest = crate::load_signed_manifest_file(&path, public_key).ok()?;
    generated_at_epoch(&manifest.generated_at)
}

const VALIDATORS_FILE: &str = "manifest-validators.txt";

/// Persist validators for `url` next to the manifest cache
/// (Leap-18), or clear them when the server sent none. The
/// sidecar is bound to the exact URL: validators for one
/// mirror are never presented to another.
pub fn save_cached_validators(cache_dir: &Path, url: &str, validators: &Validators) -> Result<()> {
    let path = cache_dir.join(VALIDATORS_FILE);
    if validators.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    // Sidecar fields are single-line records: a newline in
    // the URL or a validator would inject records bound to
    // another URL. Refuse rather than write them.
    let clean = |value: &str| {
        !value.is_empty()
            && value.len() <= 2048
            && value.trim() == value
            && !value
                .chars()
                .any(|c| c.is_control() || crate::is_format_char(c))
    };
    if !clean(url)
        || validators
            .etag
            .as_deref()
            .is_some_and(|v| Validators::sanitized(Some(v)).as_deref() != Some(v))
        || validators
            .last_modified
            .as_deref()
            .is_some_and(|v| Validators::sanitized(Some(v)).as_deref() != Some(v))
    {
        return invalid("validators carry control/format characters; refusing to persist");
    }
    fs::create_dir_all(cache_dir)?;
    let mut text = format!("crabby-store-validators v1\nurl {url}\n");
    if let Some(etag) = &validators.etag {
        text.push_str(&format!("etag {etag}\n"));
    }
    if let Some(modified) = &validators.last_modified {
        text.push_str(&format!("last-modified {modified}\n"));
    }
    write_atomic(&path, text.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Validators stored for exactly `url`. Missing, malformed,
/// or other-URL sidecars yield empty validators (a plain
/// unconditional fetch), never an error: validators are an
/// optimisation, and the signature/gates decide trust.
pub fn load_cached_validators(cache_dir: &Path, url: &str) -> Validators {
    let path = cache_dir.join(VALIDATORS_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Validators::default()
        }
        Ok(_) => {}
        Err(_) => return Validators::default(),
    }
    let Ok(file) = fs::File::open(&path) else {
        return Validators::default();
    };
    let mut buf = Vec::new();
    if file.take(16 * 1024 + 1).read_to_end(&mut buf).is_err() || buf.len() > 16 * 1024 {
        return Validators::default();
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Validators::default();
    };
    // Writer grammar only: LF endings, final LF present.
    if !text.ends_with('\n') || text.contains('\r') {
        return Validators::default();
    }
    let mut lines = text.lines();
    if lines.next() != Some("crabby-store-validators v1") {
        return Validators::default();
    }
    let mut stored_url: Option<String> = None;
    let mut validators = Validators::default();
    let (mut seen_etag, mut seen_modified) = (false, false);
    for line in lines {
        let Some((key, value)) = line.split_once(' ') else {
            return Validators::default();
        };
        // Duplicate keys refuse (empty), never last-wins — and
        // a first invalid value does not leave the slot open
        // for a duplicate. Values must already be in sanitized
        // form; padded values are not trim-repaired.
        match key {
            "url" if stored_url.is_none() => stored_url = Some(value.to_string()),
            "etag" if !seen_etag => {
                seen_etag = true;
                match Validators::sanitized(Some(value)) {
                    Some(clean) if clean == value => validators.etag = Some(clean),
                    _ => return Validators::default(),
                }
            }
            "last-modified" if !seen_modified => {
                seen_modified = true;
                match Validators::sanitized(Some(value)) {
                    Some(clean) if clean == value => validators.last_modified = Some(clean),
                    _ => return Validators::default(),
                }
            }
            _ => return Validators::default(),
        }
    }
    if stored_url.as_deref() != Some(url) {
        return Validators::default();
    }
    validators
}

/// Anti-rollback gate for a freshly fetched manifest against the
/// cache: returns the epoch to record as last-seen on success.
/// A replayed older signed manifest is refused even though its
/// signature verifies.
pub fn accept_fetched_manifest(
    fetched: &Manifest,
    cached: Option<&Manifest>,
    now_epoch: i64,
) -> Result<i64> {
    let last_seen = cached.and_then(|m| generated_at_epoch(&m.generated_at));
    let freshness =
        assess_manifest_freshness(fetched, now_epoch, last_seen, DEFAULT_MANIFEST_MAX_AGE_SECS);
    if !freshness.acceptable() {
        return invalid(format!("remote manifest refused: {}", freshness.label()));
    }
    generated_at_epoch(&fetched.generated_at)
        .ok_or_else(|| RemoteError::Invalid("manifest generated-at unparseable".into()))
}

/// Gate a signature-verified fetched manifest before anything in
/// it is trusted: channel acceptance, freshness, and
/// anti-rollback against both the cached manifest and the
/// persisted last-seen epoch. Pure, so the refusal paths are
/// unit-testable without a network. Returns the freshness verdict
/// (stale is acceptable but must be labeled by the caller).
pub fn gate_fetched_manifest(
    fetched: &Manifest,
    cached: Option<&Manifest>,
    last_seen_epoch: Option<i64>,
    channel: &Channel,
    now_epoch: i64,
) -> Result<ManifestFreshness> {
    let manifest_channel = Channel::parse(&fetched.channel);
    if !channel.accepts(&manifest_channel) {
        return invalid(format!(
            "manifest is for the {} channel; this device is on {} (refusing)",
            manifest_channel.name(),
            channel.name()
        ));
    }
    // accept_fetched_manifest covers rollback-vs-cache and
    // future-dating; the persisted clock additionally covers a
    // cache that was deleted to try to replay an old manifest.
    accept_fetched_manifest(fetched, cached, now_epoch)?;
    let generated = generated_at_epoch(&fetched.generated_at)
        .ok_or_else(|| RemoteError::Invalid("manifest generated-at unparseable".into()))?;
    if let Some(last) = last_seen_epoch {
        if generated < last {
            return invalid(
                "remote manifest is older than the last manifest accepted on this device (rollback refused)",
            );
        }
    }
    Ok(assess_manifest_freshness(
        fetched,
        now_epoch,
        last_seen_epoch,
        DEFAULT_MANIFEST_MAX_AGE_SECS,
    ))
}

/// Full result of a gated update check (Leap-18): which
/// URL actually served the manifest, whether it was a 304
/// cache confirmation, and how many mirrors were tried, so
/// UI/CLI can label the source honestly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatedCheckReport {
    pub manifest: Manifest,
    pub offers: Vec<UpdateOffer>,
    pub freshness: ManifestFreshness,
    pub source_url: String,
    pub not_modified: bool,
    pub mirrors_tried: usize,
}

impl GatedCheckReport {
    pub fn source_label(&self) -> String {
        let mut label = if self.mirrors_tried > 0 {
            format!("mirror {}", self.source_url)
        } else {
            self.source_url.clone()
        };
        if self.not_modified {
            label.push_str(" (not modified; verified cache reused)");
        }
        label
    }
}

/// The one update-check path GUI and CLI share: fetch + verify
/// signature, gate on channel/freshness/anti-rollback against the
/// on-disk cache and the persisted clock, cache the exact signed
/// bytes, then compute offers. Nothing is offered from a manifest
/// that failed any gate, and a failed check leaves the previous
/// cache untouched.
pub fn check_remote_updates_gated(
    client: &HttpClient,
    config: &RemoteConfig,
    installed: &[(String, Version)],
    cache_dir: &Path,
    channel: &Channel,
    last_seen_epoch: Option<i64>,
    now_epoch: i64,
) -> Result<(Manifest, Vec<UpdateOffer>, ManifestFreshness)> {
    let report = check_remote_updates_gated_report(
        client,
        config,
        installed,
        cache_dir,
        channel,
        last_seen_epoch,
        now_epoch,
    )?;
    Ok((report.manifest, report.offers, report.freshness))
}

/// [`check_remote_updates_gated`] with source reporting,
/// conditional fetch and mirror fallback (Leap-18).
///
/// Fallback rule, deliberately narrow: only network and
/// retryable failures move to the next mirror. A signature
/// failure, a malformed manifest, or a gate refusal
/// (channel/freshness/anti-rollback) is a hard stop naming
/// the URL that produced it — silently shopping mirrors for
/// a manifest that passes would defeat the gates. A 304
/// reuses the cache only after its signature re-verifies
/// and the same gates pass; a missing/corrupt cache after
/// a 304 triggers one unconditional refetch from the same
/// URL.
pub fn check_remote_updates_gated_report(
    client: &HttpClient,
    config: &RemoteConfig,
    installed: &[(String, Version)],
    cache_dir: &Path,
    channel: &Channel,
    last_seen_epoch: Option<i64>,
    now_epoch: i64,
) -> Result<GatedCheckReport> {
    let urls: Vec<&str> = std::iter::once(config.manifest_url.as_str())
        .chain(config.mirror_urls.iter().map(|m| m.as_str()))
        .collect();
    let mut last_transient: Option<RemoteError> = None;
    for (index, url) in urls.iter().enumerate() {
        match check_one_url(
            client,
            url,
            config,
            installed,
            cache_dir,
            channel,
            last_seen_epoch,
            now_epoch,
        ) {
            Ok(mut report) => {
                report.mirrors_tried = index;
                return Ok(report);
            }
            Err(e @ (RemoteError::Network(_) | RemoteError::Retryable { .. })) => {
                last_transient = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_transient.unwrap_or(RemoteError::NotConfigured))
}

#[allow(clippy::too_many_arguments)]
fn check_one_url(
    client: &HttpClient,
    url: &str,
    config: &RemoteConfig,
    installed: &[(String, Version)],
    cache_dir: &Path,
    channel: &Channel,
    last_seen_epoch: Option<i64>,
    now_epoch: i64,
) -> Result<GatedCheckReport> {
    // An expired or tampered cache must not brick the check: the
    // fresh manifest is gated against the persisted clock and,
    // when the cache signature still verifies, its epoch too.
    let cached = load_cached_manifest(cache_dir, &config.public_key, now_epoch, last_seen_epoch)
        .ok()
        .flatten();
    let cache_epoch = cached_manifest_epoch(cache_dir, &config.public_key);
    let effective_last_seen = [last_seen_epoch, cache_epoch].into_iter().flatten().max();

    let validators = load_cached_validators(cache_dir, url);
    // Only offer validators when a verified cache exists to
    // fall back on; otherwise a 304 would have nothing to
    // reuse and only cost a refetch.
    let offer = if cached.is_some() {
        validators.clone()
    } else {
        Validators::default()
    };
    let outcome = fetch_bytes_conditional(client, url, MAX_MANIFEST_BYTES as u64, &offer)?;
    let (signed, fresh_validators, not_modified) = match outcome {
        FetchOutcome::Body { bytes, validators } => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| RemoteError::Invalid("manifest is not UTF-8".into()))?;
            let signed = SignedManifest::parse(text)?;
            signed.verify(&config.public_key)?;
            (signed, validators, false)
        }
        FetchOutcome::NotModified { validators } => {
            match load_cached_manifest(cache_dir, &config.public_key, now_epoch, last_seen_epoch) {
                Ok(Some(cached)) => {
                    // Rebuild the signed envelope view from
                    // the verified cache manifest; gates
                    // below still run in full.
                    let freshness = gate_fetched_manifest(
                        &cached.manifest,
                        None,
                        effective_last_seen,
                        channel,
                        now_epoch,
                    )?;
                    save_cached_validators(cache_dir, url, &validators)?;
                    let offers = check_updates(installed, &cached.manifest);
                    return Ok(GatedCheckReport {
                        manifest: cached.manifest,
                        offers,
                        freshness,
                        source_url: url.to_string(),
                        not_modified: true,
                        mirrors_tried: 0,
                    });
                }
                _ => {
                    // 304 but no usable cache (deleted or
                    // corrupt since validators were stored):
                    // one unconditional refetch, same URL.
                    let signed = fetch_remote_signed_manifest(client, url, &config.public_key)?;
                    (signed, Validators::default(), false)
                }
            }
        }
    };
    let freshness = gate_fetched_manifest(
        &signed.manifest,
        cached.as_ref().map(|c| &c.manifest),
        effective_last_seen,
        channel,
        now_epoch,
    )?;
    save_cached_manifest(cache_dir, &signed)?;
    save_cached_validators(cache_dir, url, &fresh_validators)?;
    let offers = check_updates(installed, &signed.manifest);
    Ok(GatedCheckReport {
        manifest: signed.manifest,
        offers,
        freshness,
        source_url: url.to_string(),
        not_modified,
        mirrors_tried: 0,
    })
}

/// Remove a real installed artifact (`<install>/<app>/<version>/`).
/// Returns `false` when nothing was there (preview state only).
/// Refuses symlinked directories and unsafe components, and only
/// ever removes the artifact + marker this module wrote.
pub fn uninstall_artifact(install_root: &Path, app_id: &str, version: &Version) -> Result<bool> {
    safe_component(app_id)?;
    safe_component(&version.raw)?;
    ensure_no_symlink_components(install_root, app_id, version)?;
    let dir = install_root.join(app_id).join(&version.raw);
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return invalid(format!(
            "refusing to uninstall through non-directory {}",
            dir.display()
        ));
    }
    let mut removed = false;
    for name in ["artifact.bin", "installed.txt"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let _ = fs::remove_dir(&dir);
    Ok(removed)
}

// -------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    // Test-only seed; no production key exists (see module docs).
    const SEED: [u8; 32] = [7u8; 32];

    fn pubkey() -> [u8; 32] {
        foundation::verify::ed25519_public_key(&SEED)
    }

    fn entry_for(url: String, bytes: &[u8]) -> ManifestEntry {
        ManifestEntry {
            app_id: "com.crabbyfiles.files".into(),
            version: Version::parse("0.1.4").unwrap(),
            size_bytes: bytes.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
            url,
            release_notes: "fixture".into(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn manifest_text(entries: Vec<ManifestEntry>) -> String {
        SignedManifest::sign(
            Manifest {
                channel: "stable".into(),
                generated_at: "2026-12-15T00:00:00Z".into(),
                expires_at: None,
                rollout_percent: None,
                entries,
            },
            &SEED,
        )
        .unwrap()
        .to_text()
    }

    /// Loopback HTTP fixture: routes filled after the port is known
    /// (artifact URLs must be known before signing). Counts hits.
    struct Fixture {
        base: String,
        routes: Arc<Mutex<Vec<(String, u16, Vec<u8>, Option<String>)>>>,
        hits: Arc<Mutex<Vec<String>>>,
    }

    fn fixture(requests: usize) -> Fixture {
        let routes: Arc<Mutex<Vec<(String, u16, Vec<u8>, Option<String>)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (shared, shared_hits) = (routes.clone(), hits.clone());
        std::thread::spawn(move || {
            for _ in 0..requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                shared_hits.lock().unwrap().push(path.clone());
                let (status, body, location) = shared
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(p, _, _, _)| *p == path)
                    .map(|(_, s, b, l)| (*s, b.clone(), l.clone()))
                    .unwrap_or((404, Vec::new(), None));
                let reason = if status == 200 { "OK" } else { "Fixture" };
                let mut head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                if let Some(loc) = location {
                    head.push_str(&format!("Location: {loc}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        Fixture {
            base: format!("http://{addr}"),
            routes,
            hits,
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-remote-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Linux: `/dev` is a small tmpfs in the VM/CI, so a verified
    /// entry whose peak exceeds its real free space must be
    /// refused before any transfer or write. Sized from the live
    /// probe so the test does not assume a particular `/dev`.
    #[cfg(target_os = "linux")]
    #[test]
    fn insufficient_space_refuses_before_download_and_staging() {
        let stage_root = Path::new("/dev/crabby-store-preflight-stage");
        let Some(available) = crate::available_space_bytes(stage_root) else {
            return; // probe unavailable: nothing honest to assert
        };
        if available >= 2 * MAX_ARTIFACT_BYTES {
            return; // volume too large to exceed with a legal entry
        }
        // Peak (2 copies + margin) exceeds free space, while the
        // artifact itself stays under the size cap.
        let size = (available / 2 + 1).min(MAX_ARTIFACT_BYTES);
        let entry = ManifestEntry {
            size_bytes: size,
            ..entry_for("artifacts/files.zip".into(), b"x")
        };
        assert!(
            SpaceRequirement::for_entry(&entry, None).peak_bytes > available,
            "peak must exceed probed free space for this test"
        );

        // Download path: refused before progress, file read, or
        // any stage directory creation.
        let client = HttpClient::default();
        let mut progress_calls = 0;
        let err = download_and_stage(
            &client,
            &entry,
            stage_root,
            Some(Path::new("/nonexistent-base")),
            &mut |_| {
                progress_calls += 1;
                true
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, RemoteError::InsufficientSpace { .. }),
            "{err}"
        );
        assert!(err.to_string().contains("not enough disk space"), "{err}");
        assert_eq!(progress_calls, 0);
        assert!(!stage_root.exists());

        // Staging already-downloaded bytes: a single copy that
        // alone exceeds free space is refused, nothing written.
        // (The download check above is stricter: peak, two
        // copies.) Only when allocating matching bytes is cheap.
        if available <= 64 * 1024 * 1024 {
            let bytes = vec![0u8; available as usize];
            let big = ManifestEntry {
                size_bytes: available,
                sha256_hex: hex_encode(&foundation::crypto::sha256(&bytes)),
                ..entry.clone()
            };
            let err = stage_artifact_bytes(&big, &bytes, stage_root, "test").unwrap_err();
            assert!(
                matches!(err, RemoteError::InsufficientSpace { .. }),
                "{err}"
            );
            assert!(!stage_root.exists());
        }
    }

    #[test]
    fn config_resolution_pinned_wins_and_env_is_debug_only() {
        // Shipped state: nothing configured.
        assert_eq!(
            resolve_remote_config("", None, None, None, true).unwrap(),
            None
        );
        // Env pair honored when allowed.
        let key_hex = hex_encode(&pubkey());
        let cfg = resolve_remote_config(
            "",
            None,
            Some("https://example.invalid/manifest.txt"),
            Some(&key_hex),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.public_key, pubkey());
        assert!(cfg.source_label.contains("Developer fixture"));
        // Same env in release mode (allow_env=false) is inert.
        assert_eq!(
            resolve_remote_config(
                "",
                None,
                Some("https://example.invalid/manifest.txt"),
                Some(&key_hex),
                false,
            )
            .unwrap(),
            None
        );
        // Half-set env is an error, not a fallback.
        assert!(resolve_remote_config("", None, Some("https://x.invalid/m"), None, true).is_err());
        // Env key disagreeing with a pinned key is refused.
        let other = hex_encode(&foundation::verify::ed25519_public_key(&[9u8; 32]));
        assert!(resolve_remote_config(
            "https://example.invalid/m",
            Some(pubkey()),
            Some("https://example.invalid/m"),
            Some(&other),
            true,
        )
        .is_err());
        // Pinned config alone resolves.
        let cfg = resolve_remote_config(
            "https://example.invalid/m",
            Some(pubkey()),
            None,
            None,
            false,
        )
        .unwrap()
        .unwrap();
        assert!(cfg.source_label.contains("pinned"));
        // Plain http off-loopback never resolves.
        assert!(resolve_remote_config(
            "http://example.invalid/m",
            Some(pubkey()),
            None,
            None,
            false
        )
        .is_err());
    }

    #[test]
    fn secure_url_rules() {
        assert!(require_secure_url("https://example.invalid/m.txt").is_ok());
        assert!(require_secure_url("http://127.0.0.1:8080/m.txt").is_ok());
        assert!(require_secure_url("http://localhost:8080/m.txt").is_ok());
        assert!(require_secure_url("http://example.invalid/m.txt").is_err());
        assert!(require_secure_url("ftp://example.invalid/m.txt").is_err());
        assert!(require_secure_url("https://user:pass@example.invalid/m.txt").is_err());
    }

    #[test]
    fn revoked_offered_build_is_never_staged_or_installed() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-remote-revoked-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let stage = dir.join("stage");
        let install = dir.join("install");
        let bytes = b"yanked-artifact-bytes";
        let mut entry = entry_for("artifacts/files.zip".into(), bytes);
        entry.revoked = vec![crate::RevokedVersion {
            version: entry.version.clone(),
            reason: "compromised artifact".into(),
        }];

        // Staging refuses before writing anything.
        let err = stage_artifact_bytes(&entry, bytes, &stage, "test").unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");
        assert!(!stage.join(&entry.app_id).exists());

        // Download refuses before any transfer: the relative
        // path does not even exist, yet revocation is the error.
        let client = HttpClient::default();
        let err =
            download_and_stage(&client, &entry, &stage, Some(&dir), &mut |_| true).unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");

        // A copy staged before the yank is caught at install
        // time against the new (revoking) entry.
        let mut good = entry.clone();
        good.revoked.clear();
        stage_artifact_bytes(&good, bytes, &stage, "test").unwrap();
        let err = install_staged(&stage, &install, &entry).unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");
        assert!(!install.join(&entry.app_id).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_check_download_stage_install_over_loopback() {
        let artifact = b"\x7fELFfixture-artifact-v0.1.4".to_vec();
        let fx = fixture(2);
        let entry = entry_for(format!("{}/artifact.bin", fx.base), &artifact);
        let text = manifest_text(vec![entry.clone()]);
        fx.routes.lock().unwrap().extend([
            ("/manifest.txt".into(), 200, text.into_bytes(), None),
            ("/artifact.bin".into(), 200, artifact.clone(), None),
        ]);
        let config = RemoteConfig {
            manifest_url: format!("{}/manifest.txt", fx.base),
            mirror_urls: Vec::new(),
            public_key: pubkey(),
            source_label: "fixture".into(),
        };
        let client = HttpClient::default();
        let installed = vec![(
            "com.crabbyfiles.files".to_string(),
            Version::parse("0.1.3").unwrap(),
        )];
        let (manifest, offers) = check_remote_updates(&client, &config, &installed).unwrap();
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].available, Version::parse("0.1.4").unwrap());

        let dir = temp_dir("e2e");
        let stage_root = dir.join("stage");
        let install_root = dir.join("install");
        let mut seen = Vec::new();
        let staged = download_and_stage(
            &client,
            manifest.entry("com.crabbyfiles.files").unwrap(),
            &stage_root,
            None,
            &mut |p| {
                seen.push(p.percent());
                true
            },
        )
        .unwrap();
        assert_eq!(seen.first(), Some(&0));
        assert_eq!(seen.last(), Some(&100));
        assert_eq!(fs::read(&staged.staged_path).unwrap(), artifact);
        assert_eq!(
            pending_staged(&stage_root, &staged.app_id, &staged.version)
                .unwrap()
                .unwrap(),
            staged
        );
        // Adversarial: a planted artifact + self-consistent
        // unsigned marker must not install against the signed
        // entry (marker hash alone is not trust).
        {
            let evil = b"\x7fELFplanted-store-artifact".to_vec();
            fs::write(&staged.staged_path, &evil).unwrap();
            fs::write(
                staged.stage_dir.join("staged.txt"),
                marker_text(
                    &staged.app_id,
                    &staged.version,
                    &crate::hex_encode(&foundation::crypto::sha256(&evil)),
                    evil.len() as u64,
                    "planted",
                ),
            )
            .unwrap();
            assert!(install_staged(
                &stage_root,
                &install_root,
                manifest.entry("com.crabbyfiles.files").unwrap()
            )
            .is_err());
            // Restore the genuine stage for the install below.
            fs::write(&staged.staged_path, &artifact).unwrap();
            fs::write(
                staged.stage_dir.join("staged.txt"),
                marker_text(
                    &staged.app_id,
                    &staged.version,
                    &staged.sha256_hex,
                    staged.size_bytes,
                    "fixture",
                ),
            )
            .unwrap();
        }
        let installed_artifact = install_staged(
            &stage_root,
            &install_root,
            manifest.entry("com.crabbyfiles.files").unwrap(),
        )
        .unwrap();
        assert_eq!(
            fs::read(&installed_artifact.installed_path).unwrap(),
            artifact
        );
        // Stage is consumed by install.
        assert!(pending_staged(&stage_root, &staged.app_id, &staged.version)
            .unwrap()
            .is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_remote_manifest_and_wrong_key_refused() {
        let artifact = b"fixture-bytes";
        let fx = fixture(2);
        let entry = entry_for(format!("{}/a.bin", fx.base), artifact);
        let text = manifest_text(vec![entry]);
        let tampered = text.replace("0.1.4", "9.9.9");
        fx.routes.lock().unwrap().extend([
            ("/manifest.txt".into(), 200, tampered.into_bytes(), None),
            ("/good.txt".into(), 200, text.into_bytes(), None),
        ]);
        let client = HttpClient::default();
        assert_eq!(
            fetch_remote_manifest(&client, &format!("{}/manifest.txt", fx.base), &pubkey()),
            Err(RemoteError::BadSignature)
        );
        let other = foundation::verify::ed25519_public_key(&[9u8; 32]);
        assert_eq!(
            fetch_remote_manifest(&client, &format!("{}/good.txt", fx.base), &other),
            Err(RemoteError::BadSignature)
        );
    }

    #[test]
    fn hash_mismatch_stages_nothing_and_cancel_stages_nothing() {
        let good = b"good-artifact-bytes".to_vec();
        let mut bad = good.clone();
        bad[0] ^= 0xff;
        let fx = fixture(1);
        let entry = entry_for(format!("{}/a.bin", fx.base), &good);
        fx.routes
            .lock()
            .unwrap()
            .push(("/a.bin".into(), 200, bad, None));
        let dir = temp_dir("mismatch");
        let stage_root = dir.join("stage");
        let err = download_and_stage(
            &HttpClient::default(),
            &entry,
            &stage_root,
            None,
            &mut |_| true,
        )
        .unwrap_err();
        assert!(matches!(err, RemoteError::HashMismatch { .. }), "{err}");
        assert!(pending_staged(&stage_root, &entry.app_id, &entry.version)
            .unwrap()
            .is_none());
        // Cancel before download.
        let err = download_and_stage(
            &HttpClient::default(),
            &entry,
            &stage_root,
            None,
            &mut |_| false,
        )
        .unwrap_err();
        assert_eq!(err, RemoteError::Cancelled);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redirect_downgrade_refused_before_fetch_and_loopback_redirect_ok() {
        let artifact = b"redirected-artifact";
        let fx = fixture(3);
        fx.routes.lock().unwrap().extend([
            // Downgrade attempt: https is not involved here, but
            // loopback http -> off-loopback http must die unfetched.
            (
                "/downgrade".into(),
                302,
                Vec::new(),
                Some("http://example.invalid/evil".into()),
            ),
            ("/hop".into(), 302, Vec::new(), Some("/artifact.bin".into())),
            ("/artifact.bin".into(), 200, artifact.to_vec(), None),
        ]);
        let client = HttpClient::default();
        let err = fetch_bytes(&client, &format!("{}/downgrade", fx.base), 1024).unwrap_err();
        assert!(matches!(err, RemoteError::Invalid(_)), "{err}");
        // Only the first hop was ever requested.
        assert_eq!(fx.hits.lock().unwrap().len(), 1);
        let body = fetch_bytes(&client, &format!("{}/hop", fx.base), 1024).unwrap();
        assert_eq!(body, artifact);
        // Size cap enforced.
        assert!(fetch_bytes(&client, &format!("{}/artifact.bin", fx.base), 4).is_err());
    }

    #[test]
    fn https_url_to_plain_server_fails_tls_not_downgraded() {
        let fx = fixture(1);
        let https = fx.base.replacen("http://", "https://", 1);
        let mut client = HttpClient::default();
        client.timeout = std::time::Duration::from_secs(5);
        let err = fetch_remote_manifest(&client, &format!("{https}/manifest.txt"), &pubkey())
            .unwrap_err();
        assert!(matches!(err, RemoteError::Network(_)), "{err}");
    }

    #[test]
    fn local_relative_artifact_with_progress_and_traversal_guard() {
        let artifact = vec![0x5au8; 200_000];
        let dir = temp_dir("local");
        let base = dir.join("dist");
        fs::create_dir_all(base.join("artifacts")).unwrap();
        fs::write(base.join("artifacts/app.bin"), &artifact).unwrap();
        let entry = entry_for("artifacts/app.bin".into(), &artifact);
        let mut calls = 0usize;
        let staged = download_and_stage(
            &HttpClient::default(),
            &entry,
            &dir.join("stage"),
            Some(&base),
            &mut |_| {
                calls += 1;
                true
            },
        )
        .unwrap();
        assert!(calls > 2, "local reads report per-chunk progress");
        assert_eq!(fs::read(&staged.staged_path).unwrap(), artifact);
        // Traversal outside the base is refused.
        let evil = entry_for("../secret.bin".into(), &artifact);
        assert!(download_and_stage(
            &HttpClient::default(),
            &evil,
            &dir.join("stage"),
            Some(&base),
            &mut |_| true,
        )
        .is_err());
        // Tampering with the staged file is caught on read-back.
        fs::write(&staged.staged_path, b"tampered").unwrap();
        assert!(pending_staged(&dir.join("stage"), &entry.app_id, &entry.version).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn delta_download_stages_target_and_wrong_base_refused() {
        // Base/target with a small edit so the delta is worthwhile.
        let mut base = vec![0u8; 128 * 1024];
        for (i, b) in base.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) >> 3) as u8;
        }
        let mut target = base.clone();
        target[50_000..50_040].copy_from_slice(&[0xEE; 40]);
        let delta_bytes = delta::create_delta(&base, &target);
        assert!(delta::is_worthwhile(
            delta_bytes.len() as u64,
            target.len() as u64
        ));
        let fx = fixture(1);
        let mut entry = entry_for(format!("{}/full.bin", fx.base), &target);
        entry.deltas.push(crate::DeltaEntry {
            from_version: Version::parse("0.1.3").unwrap(),
            from_sha256_hex: hex_encode(&foundation::crypto::sha256(&base)),
            size_bytes: delta_bytes.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(&delta_bytes)),
            url: format!("{}/update.crabdlt", fx.base),
        });
        fx.routes
            .lock()
            .unwrap()
            .push(("/update.crabdlt".into(), 200, delta_bytes.clone(), None));
        // Plan selection demands version + hash.
        let base_sha = hex_encode(&foundation::crypto::sha256(&base));
        assert!(matches!(
            plan_download(
                &entry,
                Some(&Version::parse("0.1.3").unwrap()),
                Some(&base_sha)
            ),
            DownloadPlan::Delta(_)
        ));
        assert_eq!(
            plan_download(&entry, Some(&Version::parse("0.1.3").unwrap()), Some("00")),
            DownloadPlan::Full
        );
        assert_eq!(plan_download(&entry, None, None), DownloadPlan::Full);

        let dir = temp_dir("delta");
        let stage_root = dir.join("stage");
        let delta_entry = entry.deltas[0].clone();
        let staged = download_delta_and_stage(
            &HttpClient::default(),
            &entry,
            &delta_entry,
            &base,
            &stage_root,
            None,
            &mut |_| true,
        )
        .unwrap();
        assert_eq!(fs::read(&staged.staged_path).unwrap(), target);
        // Wrong installed bytes: refused before staging.
        let err = download_delta_and_stage(
            &HttpClient::default(),
            &entry,
            &delta_entry,
            b"not the installed artifact",
            &dir.join("stage2"),
            None,
            &mut |_| true,
        )
        .unwrap_err();
        assert!(matches!(err, RemoteError::HashMismatch { .. }), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_cache_roundtrip_tamper_and_rollback() {
        let dir = temp_dir("cache");
        let signed = SignedManifest::sign(
            Manifest {
                channel: "stable".into(),
                generated_at: "2026-12-15T00:00:00Z".into(),
                expires_at: None,
                rollout_percent: None,
                entries: vec![entry_for("artifacts/a.bin".into(), b"artifact")],
            },
            &SEED,
        )
        .unwrap();
        let gen = generated_at_epoch("2026-12-15T00:00:00Z").unwrap();
        assert!(load_cached_manifest(&dir, &pubkey(), gen + 60, None)
            .unwrap()
            .is_none());
        save_cached_manifest(&dir, &signed).unwrap();
        let cached = load_cached_manifest(&dir, &pubkey(), gen + 60, None)
            .unwrap()
            .unwrap();
        assert_eq!(cached.manifest, signed.manifest);
        assert!(matches!(cached.freshness, ManifestFreshness::Fresh { .. }));
        // Stale cache still loads, labeled.
        let stale = load_cached_manifest(&dir, &pubkey(), gen + 90 * 86_400, None)
            .unwrap()
            .unwrap();
        assert!(matches!(stale.freshness, ManifestFreshness::Stale { .. }));
        // Rollback gate: fetched older than cache is refused.
        let mut older = signed.manifest.clone();
        older.generated_at = "2026-12-01T00:00:00Z".into();
        assert!(accept_fetched_manifest(&older, Some(&signed.manifest), gen + 60).is_err());
        assert_eq!(
            accept_fetched_manifest(&signed.manifest, Some(&signed.manifest), gen + 60).unwrap(),
            gen
        );
        // Tampered cache file fails re-verification.
        let path = dir.join(CACHE_FILE);
        fs::write(&path, signed.to_text().replace("0.1.4", "9.9.9")).unwrap();
        assert!(load_cached_manifest(&dir, &pubkey(), gen + 60, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn gate_refuses_wrong_channel_and_replay_after_cache_deletion() {
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-15T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![entry_for("artifacts/a.bin".into(), b"artifact")],
        };
        let gen = generated_at_epoch(&manifest.generated_at).unwrap();
        // Stable device, stable manifest, no history: fresh.
        assert!(matches!(
            gate_fetched_manifest(&manifest, None, None, &Channel::Stable, gen + 60).unwrap(),
            ManifestFreshness::Fresh { .. }
        ));
        // Beta device also accepts the more-stable manifest.
        assert!(gate_fetched_manifest(&manifest, None, None, &Channel::Beta, gen + 60).is_ok());
        // Stable device refuses a nightly manifest outright.
        let mut nightly = manifest.clone();
        nightly.channel = "nightly".into();
        assert!(gate_fetched_manifest(&nightly, None, None, &Channel::Stable, gen + 60).is_err());
        // Replay after cache deletion: persisted clock still refuses.
        assert!(gate_fetched_manifest(
            &manifest,
            None,
            Some(gen + 3600),
            &Channel::Stable,
            gen + 7200
        )
        .is_err());
    }

    #[test]
    fn uninstall_removes_only_the_installed_artifact() {
        let dir = temp_dir("uninstall");
        let entry = entry_for("artifacts/a.bin".into(), b"artifact");
        stage_artifact_bytes(&entry, b"artifact", &dir.join("stage"), "test").unwrap();
        let installed = install_staged(&dir.join("stage"), &dir.join("install"), &entry).unwrap();
        assert!(installed.installed_path.is_file());
        assert!(uninstall_artifact(&dir.join("install"), &entry.app_id, &entry.version).unwrap());
        assert!(!installed.installed_path.exists());
        // Second uninstall: nothing there, reported as such.
        assert!(!uninstall_artifact(&dir.join("install"), &entry.app_id, &entry.version).unwrap());
        // Unsafe components never reach the filesystem.
        assert!(uninstall_artifact(&dir.join("install"), "../escape", &entry.version).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_host_range_and_marker_strictness() {
        assert!(is_loopback_host("127.0.0.2"));
        assert!(is_loopback_host("localhost."));
        assert!(!is_loopback_host("127.0.0.1.evil.example"));
        assert!(!is_loopback_host("127.999.1.1"));
        assert!(!is_loopback_host("127.000.0.1"));
        assert!(!is_loopback_host("example.com"));
        let good = "crabby-store-staged v1\napp: com.crabbyfiles.files\nversion: 1.0.0\nsha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nsize: 3\nsource: test\n";
        assert!(parse_marker(good, "crabby-store-staged v1").is_ok());
        let dup = format!("{good}size: 3\n");
        assert!(parse_marker(&dup, "crabby-store-staged v1").is_err());
        let unknown = format!("{good}evil: 1\n");
        assert!(parse_marker(&unknown, "crabby-store-staged v1").is_err());
        // Proof152: writer grammar only — one source line, LF
        // endings, final LF, no format-spoofed source.
        let dup_source = format!("{good}source: other\n");
        assert!(parse_marker(&dup_source, "crabby-store-staged v1").is_err());
        assert!(parse_marker(&good.replace('\n', "\r\n"), "crabby-store-staged v1").is_err());
        assert!(parse_marker(good.trim_end_matches('\n'), "crabby-store-staged v1").is_err());
        let spoof = good.replace("source: test", "source: te\u{200b}st");
        assert!(parse_marker(&spoof, "crabby-store-staged v1").is_err());
    }

    /// Header-aware loopback fixture (Leap-18): routes carry
    /// extra response headers, requests are recorded whole
    /// so conditional headers can be asserted.
    struct HeaderFixture {
        base: String,
        routes: Arc<Mutex<Vec<(String, u16, Vec<u8>, Vec<(String, String)>)>>>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    fn header_fixture(requests: usize) -> HeaderFixture {
        let routes: Arc<Mutex<Vec<(String, u16, Vec<u8>, Vec<(String, String)>)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (shared, shared_seen) = (routes.clone(), seen.clone());
        std::thread::spawn(move || {
            for _ in 0..requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                shared_seen.lock().unwrap().push(request);
                // Conditional request with our ETag: 304.
                let (status, body, headers) = shared
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(p, _, _, _)| *p == path)
                    .map(|(_, s, b, h)| (*s, b.clone(), h.clone()))
                    .unwrap_or((404, Vec::new(), Vec::new()));
                let mut head = format!(
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (name, value) in &headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        HeaderFixture {
            base: format!("http://{addr}"),
            routes,
            requests: seen,
        }
    }

    fn gated_config(primary: String, mirrors: Vec<String>) -> RemoteConfig {
        RemoteConfig {
            manifest_url: primary,
            mirror_urls: mirrors,
            public_key: pubkey(),
            source_label: "test fixture".into(),
        }
    }

    #[test]
    fn conditional_fetch_304_retryable_and_validators_sidecar() {
        let fx = header_fixture(4);
        let manifest = manifest_text(vec![entry_for("artifacts/a.bin".into(), b"artifact")]);
        fx.routes.lock().unwrap().push((
            "/manifest.txt".into(),
            200,
            manifest.clone().into_bytes(),
            vec![("ETag".into(), "\"v1\"".into())],
        ));
        fx.routes.lock().unwrap().push((
            "/not-modified".into(),
            304,
            Vec::new(),
            vec![("ETag".into(), "\"v1\"".into())],
        ));
        fx.routes.lock().unwrap().push((
            "/busy".into(),
            503,
            Vec::new(),
            vec![("Retry-After".into(), "120".into())],
        ));
        fx.routes
            .lock()
            .unwrap()
            .push(("/gone".into(), 404, Vec::new(), Vec::new()));
        let client = HttpClient::default();
        // First fetch captures the ETag.
        let outcome = fetch_bytes_conditional(
            &client,
            &format!("{}/manifest.txt", fx.base),
            MAX_MANIFEST_BYTES as u64,
            &Validators::default(),
        )
        .unwrap();
        let FetchOutcome::Body { validators, .. } = outcome else {
            panic!("expected body");
        };
        assert_eq!(validators.etag.as_deref(), Some("\"v1\""));
        // Conditional fetch sends If-None-Match, gets 304.
        let outcome = fetch_bytes_conditional(
            &client,
            &format!("{}/not-modified", fx.base),
            MAX_MANIFEST_BYTES as u64,
            &validators,
        )
        .unwrap();
        assert!(matches!(outcome, FetchOutcome::NotModified { .. }));
        let requests = fx.requests.lock().unwrap().clone();
        assert!(
            requests[1].contains("If-None-Match: \"v1\""),
            "{}",
            requests[1]
        );
        // 503 + Retry-After is typed retryable, not a string.
        let err = fetch_bytes(&client, &format!("{}/busy", fx.base), 1024).unwrap_err();
        assert_eq!(
            err,
            RemoteError::Retryable {
                status: 503,
                retry_after_secs: Some(120)
            }
        );
        assert!(err.to_string().contains("retry after 120s"), "{err}");
        // 404 stays a plain network error.
        let err = fetch_bytes(&client, &format!("{}/gone", fx.base), 1024).unwrap_err();
        assert!(matches!(err, RemoteError::Network(_)), "{err}");
        assert_eq!(parse_retry_after(Some("60")), Some(60));
        assert_eq!(
            parse_retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")),
            None
        );
        assert_eq!(parse_retry_after(Some("999999")), None);
        // Sidecar is bound to the exact URL.
        let dir = temp_dir("validators");
        let url = format!("{}/manifest.txt", fx.base);
        save_cached_validators(&dir, &url, &validators).unwrap();
        assert_eq!(load_cached_validators(&dir, &url), validators);
        assert!(load_cached_validators(&dir, "http://127.0.0.1/other").is_empty());
        save_cached_validators(&dir, &url, &Validators::default()).unwrap();
        assert!(load_cached_validators(&dir, &url).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof51_validators_injection_and_pending_staged_symlink_refuse() {
        let dir = temp_dir("validators51");
        let url = "https://example.invalid/manifest.txt";
        // A newline in a validator must not inject sidecar
        // records bound to another URL.
        let evil = Validators {
            etag: Some("x\nurl https://other.invalid/m\netag \"evil\"".into()),
            last_modified: None,
        };
        assert!(save_cached_validators(&dir, url, &evil).is_err());
        assert!(load_cached_validators(&dir, "https://other.invalid/m").is_empty());
        // Duplicate keys in a hand-written sidecar refuse
        // (empty validators), never last-wins.
        fs::write(
            dir.join(VALIDATORS_FILE),
            format!("crabby-store-validators v1\nurl {url}\netag \"a\"\netag \"b\"\n"),
        )
        .unwrap();
        assert!(load_cached_validators(&dir, url).is_empty());
        let _ = fs::remove_dir_all(&dir);

        // pending_staged must not follow a symlinked stage dir.
        #[cfg(unix)]
        {
            let root = temp_dir("pending51");
            let stage = root.join("stage");
            let entry = entry_for("artifacts/a.bin".into(), b"artifact");
            let staged = stage_artifact_bytes(&entry, b"artifact", &stage, "test").unwrap();
            assert!(pending_staged(&stage, &entry.app_id, &entry.version)
                .unwrap()
                .is_some());
            let outside = root.join("outside");
            fs::rename(&staged.stage_dir, &outside).unwrap();
            std::os::unix::fs::symlink(&outside, &staged.stage_dir).unwrap();
            assert!(pending_staged(&stage, &entry.app_id, &entry.version).is_err());
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn gated_check_304_reuses_verified_cache_and_mirror_fallback() {
        let dir = temp_dir("gated304");
        let cache = dir.join("cache");
        let gen = generated_at_epoch("2026-12-15T00:00:00Z").unwrap();
        let manifest = manifest_text(vec![entry_for("artifacts/a.bin".into(), b"artifact")]);
        // Primary 503s, mirror serves with an ETag; then a
        // second check against the mirror URL 304s.
        let fx = header_fixture(3);
        fx.routes.lock().unwrap().push((
            "/primary".into(),
            503,
            Vec::new(),
            vec![("Retry-After".into(), "30".into())],
        ));
        fx.routes.lock().unwrap().push((
            "/mirror".into(),
            200,
            manifest.clone().into_bytes(),
            vec![("ETag".into(), "\"m1\"".into())],
        ));
        fx.routes.lock().unwrap().push((
            "/mirror304".into(),
            304,
            Vec::new(),
            vec![("ETag".into(), "\"m1\"".into())],
        ));
        let client = HttpClient::default();
        let config = gated_config(
            format!("{}/primary", fx.base),
            vec![format!("{}/mirror", fx.base)],
        );
        let report = check_remote_updates_gated_report(
            &client,
            &config,
            &[],
            &cache,
            &Channel::Stable,
            None,
            gen + 60,
        )
        .unwrap();
        assert_eq!(report.mirrors_tried, 1);
        assert!(!report.not_modified);
        assert!(
            report.source_label().contains("mirror"),
            "{}",
            report.source_label()
        );
        // Validators were stored for the mirror URL.
        let stored = load_cached_validators(&cache, &format!("{}/mirror", fx.base));
        assert_eq!(stored.etag.as_deref(), Some("\"m1\""));
        // Re-point primary at the 304 route with the same
        // validators bound to that URL: cache is reused
        // after re-verification + gates.
        let url304 = format!("{}/mirror304", fx.base);
        save_cached_validators(&cache, &url304, &stored).unwrap();
        let config = gated_config(url304, Vec::new());
        let report = check_remote_updates_gated_report(
            &client,
            &config,
            &[],
            &cache,
            &Channel::Stable,
            Some(gen),
            gen + 120,
        )
        .unwrap();
        assert!(report.not_modified);
        assert!(report.source_label().contains("not modified"));
        assert_eq!(report.manifest.entries.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gated_check_signature_failure_never_shops_mirrors() {
        let dir = temp_dir("gatedsig");
        let cache = dir.join("cache");
        let gen = generated_at_epoch("2026-12-15T00:00:00Z").unwrap();
        let good = manifest_text(vec![entry_for("artifacts/a.bin".into(), b"artifact")]);
        let tampered = good.replace("0.1.4", "9.9.9");
        // Only one request is served: if the checker fell
        // through to the mirror after the signature failure
        // it would hang/fail differently; the mirror route
        // exists but must not be fetched.
        let fx = header_fixture(1);
        fx.routes
            .lock()
            .unwrap()
            .push(("/primary".into(), 200, tampered.into_bytes(), Vec::new()));
        fx.routes
            .lock()
            .unwrap()
            .push(("/mirror".into(), 200, good.into_bytes(), Vec::new()));
        let client = HttpClient::default();
        let config = gated_config(
            format!("{}/primary", fx.base),
            vec![format!("{}/mirror", fx.base)],
        );
        let err = check_remote_updates_gated_report(
            &client,
            &config,
            &[],
            &cache,
            &Channel::Stable,
            None,
            gen + 60,
        )
        .unwrap_err();
        assert!(matches!(err, RemoteError::BadSignature), "{err}");
        assert_eq!(fx.requests.lock().unwrap().len(), 1, "mirror not fetched");
        // Mirror config validation.
        let key_hex = hex_encode(&pubkey());
        assert!(
            resolve_remote_config_with_mirrors(
                "",
                &[],
                None,
                Some("https://example.invalid/m"),
                Some(&key_hex),
                Some("https://example.invalid/m"),
                true,
            )
            .is_err(),
            "mirror equal to primary refused"
        );
        assert!(
            resolve_remote_config_with_mirrors(
                "",
                &[],
                None,
                Some("https://example.invalid/m"),
                Some(&key_hex),
                Some("http://example.invalid/m2"),
                true,
            )
            .is_err(),
            "plain-http mirror refused"
        );
        let cfg = resolve_remote_config_with_mirrors(
            "",
            &[],
            None,
            Some("https://example.invalid/m"),
            Some(&key_hex),
            Some("https://mirror.invalid/m,https://mirror2.invalid/m"),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.mirror_urls.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn proof56_ancestor_root_symlink_refused() {
        // The stage/install root itself (home/stage, home/install)
        // is an ancestor component inside the store home: a
        // planted symlink there must not redirect writes,
        // reads, discards, or uninstalls outside.
        let root = temp_dir("ancestor56");
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let stage_link = root.join("stage");
        std::os::unix::fs::symlink(&outside, &stage_link).unwrap();
        let entry = entry_for("artifacts/a.bin".into(), b"artifact");
        assert!(stage_artifact_bytes(&entry, b"artifact", &stage_link, "test").is_err());
        assert!(pending_staged(&stage_link, &entry.app_id, &entry.version).is_err());
        assert!(discard_staged(&stage_link, &entry.app_id, &entry.version).is_err());
        assert!(!outside.join(&entry.app_id).exists());

        let victim = outside.join(&entry.app_id).join(&entry.version.raw);
        fs::create_dir_all(&victim).unwrap();
        fs::write(victim.join("artifact.bin"), "outside").unwrap();
        fs::write(victim.join("installed.txt"), "marker").unwrap();
        let install_link = root.join("install");
        std::os::unix::fs::symlink(&outside, &install_link).unwrap();
        assert!(uninstall_artifact(&install_link, &entry.app_id, &entry.version).is_err());
        assert!(victim.join("artifact.bin").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
