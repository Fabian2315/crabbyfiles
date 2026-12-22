//! Applet backend probes, round 4: Remote host, Phone/Modem,
//! and Speech planning/parsing seams.
//!
//! Rounds 1–3 wired consumers for the applet modules that had
//! an honest offline consumer; Remote, Phone/Modem, and Speech
//! stayed state-only because their real backends (a listening
//! remote host, modem hardware, a speech synthesizer) cannot
//! be driven from here. This module is the next honest step
//! for those three: the pure decision logic a future backend
//! would consult, plus strict parsers for the fixture text a
//! backend would feed it. It performs no I/O of any kind:
//!
//! * **Remote host plan** validates a would-be host
//!   configuration and decides, for one described session
//!   request, whether the plan accepts or refuses it and why.
//!   No socket is opened, no listener exists, and an `Accept`
//!   decision is a statement about the plan, never a claim
//!   that a connection was made or authenticated.
//! * **Phone/Modem** parses ModemManager-style fixture text
//!   (exact accepted formats are documented on
//!   [`parse_modem_inventory`]) into a modem inventory and
//!   validates a dial plan against one entry. Nothing is
//!   probed and nothing dials; an inventory parsed here is
//!   only as real as the text the caller supplied.
//! * **Speech** parses espeak-style `--voices` fixture text
//!   (exact accepted format on [`parse_voice_inventory`]) and
//!   builds an ordered voice-calibration plan. No audio is
//!   produced and no synthesizer is invoked; the plan's steps
//!   are instructions for a backend that does not exist yet.
//!
//! All parsers are bounded and hostile-input-safe: input
//! size, line count, line length, field length, and entry
//! count are capped, control characters are refused, and
//! malformed lines are errors with line numbers rather than
//! silently skipped rows. Pure `std`, no crate-internal
//! dependencies, so the module compiles standalone.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Largest fixture text any parser here accepts, in bytes.
pub const MAX_PROBE_TEXT_BYTES: usize = 64 * 1024;
/// Largest number of lines any parser here accepts.
pub const MAX_PROBE_LINES: usize = 1024;
/// Largest single line any parser here accepts, in bytes.
pub const MAX_PROBE_LINE_BYTES: usize = 512;
/// Largest single field (name, manufacturer, model, …).
pub const MAX_PROBE_FIELD_LEN: usize = 128;

// ------------------------------------------------------------ errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    // Shared parser bounds.
    TextTooLong(usize),
    TooManyLines(usize),
    LineTooLong { line: usize, bytes: usize },
    ControlCharacter { line: usize },
    MalformedLine { line: usize, reason: &'static str },
    TooManyEntries { kind: &'static str, max: usize },
    DuplicateEntry { kind: &'static str, key: String },
    // Remote host plan.
    PrivilegedPort(u16),
    InvalidMaxSessions(u16),
    PasswordOnlyBeyondLan,
    // Phone/Modem.
    InvalidModemEntry(String),
    InvalidPhoneNumber(String),
    ModemNotReady { state: ModemState },
    // Speech.
    InvalidVoiceEntry(String),
    UnknownVoice(String),
    InvalidRateWpm(u16),
    InvalidPitch(u16),
    EmptyVoiceInventory,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::TextTooLong(n) => {
                write!(f, "probe text is {n} bytes (max {MAX_PROBE_TEXT_BYTES})")
            }
            ProbeError::TooManyLines(n) => {
                write!(f, "probe text has {n} lines (max {MAX_PROBE_LINES})")
            }
            ProbeError::LineTooLong { line, bytes } => write!(
                f,
                "probe line {line} is {bytes} bytes (max {MAX_PROBE_LINE_BYTES})"
            ),
            ProbeError::ControlCharacter { line } => {
                write!(f, "probe line {line} contains a control character")
            }
            ProbeError::MalformedLine { line, reason } => {
                write!(f, "malformed probe line {line}: {reason}")
            }
            ProbeError::TooManyEntries { kind, max } => {
                write!(f, "at most {max} {kind} entries are accepted")
            }
            ProbeError::DuplicateEntry { kind, key } => {
                write!(f, "duplicate {kind} entry: {key}")
            }
            ProbeError::PrivilegedPort(p) => write!(
                f,
                "remote host port {p} is privileged or zero; use {MIN_REMOTE_HOST_PORT}..=65535"
            ),
            ProbeError::InvalidMaxSessions(n) => write!(
                f,
                "max sessions must be {MIN_REMOTE_HOST_SESSIONS}..={MAX_REMOTE_HOST_SESSIONS}, not {n}"
            ),
            ProbeError::PasswordOnlyBeyondLan => write!(
                f,
                "password-only authentication is refused when the host is reachable beyond the LAN"
            ),
            ProbeError::InvalidModemEntry(m) => write!(f, "invalid modem entry: {m}"),
            ProbeError::InvalidPhoneNumber(n) => write!(f, "invalid phone number: {n:?}"),
            ProbeError::ModemNotReady { state } => write!(
                f,
                "modem state {} cannot dial; registered or connected is required",
                state.slug()
            ),
            ProbeError::InvalidVoiceEntry(m) => write!(f, "invalid voice entry: {m}"),
            ProbeError::UnknownVoice(n) => {
                write!(f, "selected voice is not in the inventory: {n}")
            }
            ProbeError::InvalidRateWpm(r) => write!(
                f,
                "speech rate must be {MIN_SPEECH_RATE_WPM}..={MAX_SPEECH_RATE_WPM} wpm, not {r}"
            ),
            ProbeError::InvalidPitch(p) => write!(
                f,
                "speech pitch must be {MIN_SPEECH_PITCH}..={MAX_SPEECH_PITCH}, not {p}"
            ),
            ProbeError::EmptyVoiceInventory => {
                write!(f, "speech calibration needs a non-empty voice inventory")
            }
        }
    }
}
impl std::error::Error for ProbeError {}

/// Split fixture text into lines under the shared bounds.
/// `\n` and `\r\n` line endings and tab separators are
/// accepted; every other control character (including a lone
/// `\r`) is refused, as are oversize text, too many lines,
/// and overlong lines. Line numbers in errors are 1-based.
fn bounded_lines(text: &str) -> Result<Vec<&str>, ProbeError> {
    if text.len() > MAX_PROBE_TEXT_BYTES {
        return Err(ProbeError::TextTooLong(text.len()));
    }
    let mut line_no = 1usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => line_no += 1,
            '\t' => {}
            '\r' if chars.peek() == Some(&'\n') => {}
            c if c.is_control() => return Err(ProbeError::ControlCharacter { line: line_no }),
            _ => {}
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() > MAX_PROBE_LINES {
        return Err(ProbeError::TooManyLines(lines.len()));
    }
    for (i, line) in lines.iter().enumerate() {
        if line.len() > MAX_PROBE_LINE_BYTES {
            return Err(ProbeError::LineTooLong {
                line: i + 1,
                bytes: line.len(),
            });
        }
    }
    Ok(lines)
}

/// A display field (manufacturer, model, voice name): non-empty,
/// capped, no control characters, no leading/trailing space,
/// and no invisible format characters (bidi overrides/isolates,
/// directional marks, zero-width characters, BOM) that could
/// spoof how the field renders. Callers trim before checking;
/// interior spaces are fine.
fn valid_field(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.chars().all(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
}

// ------------------------------------------------------------ remote host plan

/// Lowest port the plan accepts. Privileged ports (< 1024)
/// are refused outright rather than planned around, so the
/// plan never implies a root-owned listener.
pub const MIN_REMOTE_HOST_PORT: u16 = 1024;
/// Default planned port, matching the Remote settings model.
/// The host is disabled by default; this is only a number in
/// a plan until a backend exists.
pub const DEFAULT_REMOTE_HOST_PORT: u16 = 3389;
pub const MIN_REMOTE_HOST_SESSIONS: u16 = 1;
pub const MAX_REMOTE_HOST_SESSIONS: u16 = 16;
/// Longest peer-address string considered; longer input is
/// malformed by definition (the longest IPv6 literal is 45
/// characters, an IPv4-mapped form included).
pub const MAX_PEER_ADDRESS_LEN: usize = 64;

/// Authentication the planned host requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteAuth {
    /// Password alone. Strongly warned about even on the LAN,
    /// refused beyond it.
    Password,
    /// Key (certificate / public-key) alone.
    KeyOnly,
    /// Both password and key; either alone is insufficient.
    PasswordAndKey,
}

impl RemoteAuth {
    pub fn slug(self) -> &'static str {
        match self {
            RemoteAuth::Password => "password",
            RemoteAuth::KeyOnly => "key-only",
            RemoteAuth::PasswordAndKey => "password-and-key",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RemoteAuth::Password => "Password only",
            RemoteAuth::KeyOnly => "Key only",
            RemoteAuth::PasswordAndKey => "Password and key",
        }
    }
    pub fn from_slug(s: &str) -> Option<RemoteAuth> {
        match s {
            "password" => Some(RemoteAuth::Password),
            "key-only" => Some(RemoteAuth::KeyOnly),
            "password-and-key" => Some(RemoteAuth::PasswordAndKey),
            _ => None,
        }
    }
}

/// Authentication a connecting peer offers. Mirrors
/// [`RemoteAuth`] so "both" is representable; a peer offering
/// more than the plan requires is accepted, offering less or
/// the wrong kind is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferedAuth {
    Password,
    Key,
    PasswordAndKey,
}

impl OfferedAuth {
    pub fn slug(self) -> &'static str {
        match self {
            OfferedAuth::Password => "password",
            OfferedAuth::Key => "key",
            OfferedAuth::PasswordAndKey => "password-and-key",
        }
    }
    fn satisfies(self, required: RemoteAuth) -> bool {
        match required {
            RemoteAuth::Password => {
                matches!(self, OfferedAuth::Password | OfferedAuth::PasswordAndKey)
            }
            RemoteAuth::KeyOnly => {
                matches!(self, OfferedAuth::Key | OfferedAuth::PasswordAndKey)
            }
            RemoteAuth::PasswordAndKey => self == OfferedAuth::PasswordAndKey,
        }
    }
}

/// Non-fatal concerns a valid plan still carries. Surfaced
/// next to the settings rows; never silently dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteHostWarning {
    /// Password-only authentication on a LAN-only host: valid,
    /// but anyone on the LAN can guess at the password, so the
    /// UI must say so in strong terms.
    PasswordOnlyAuth,
}

impl RemoteHostWarning {
    pub fn message(self) -> &'static str {
        match self {
            RemoteHostWarning::PasswordOnlyAuth => {
                "Password-only authentication: anyone on the local network can \
                 attempt to guess the password. Key authentication is strongly \
                 recommended."
            }
        }
    }
}

/// Input configuration for the planned remote host, as an
/// editor page would collect it. Defaults are the safe ones:
/// disabled, key-only, LAN-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteHostConfig {
    pub enabled: bool,
    pub port: u16,
    pub auth: RemoteAuth,
    /// When true, only loopback / RFC 1918 / link-local IPv4
    /// and loopback / ULA / link-local IPv6 peers are accepted
    /// (see [`PeerClass`]). When false, any unicast peer may
    /// be accepted — and password-only auth is then refused.
    pub allow_lan_only: bool,
    /// Concurrent-session cap, 1..=16.
    pub max_sessions: u16,
}

impl Default for RemoteHostConfig {
    fn default() -> Self {
        RemoteHostConfig {
            enabled: false,
            port: DEFAULT_REMOTE_HOST_PORT,
            auth: RemoteAuth::KeyOnly,
            allow_lan_only: true,
            max_sessions: 4,
        }
    }
}

impl RemoteHostConfig {
    /// Validate the configuration, returning warnings for a
    /// configuration that is usable but unwise. Port and
    /// session-cap rules apply even while disabled, so a
    /// stored configuration can never be one toggle away from
    /// a privileged listener; the password-only rules apply
    /// only while enabled, because a disabled host exposes
    /// nothing.
    pub fn validate(&self) -> Result<Vec<RemoteHostWarning>, ProbeError> {
        if self.port < MIN_REMOTE_HOST_PORT {
            return Err(ProbeError::PrivilegedPort(self.port));
        }
        if !(MIN_REMOTE_HOST_SESSIONS..=MAX_REMOTE_HOST_SESSIONS).contains(&self.max_sessions) {
            return Err(ProbeError::InvalidMaxSessions(self.max_sessions));
        }
        let mut warnings = Vec::new();
        if self.enabled && self.auth == RemoteAuth::Password {
            if !self.allow_lan_only {
                return Err(ProbeError::PasswordOnlyBeyondLan);
            }
            warnings.push(RemoteHostWarning::PasswordOnlyAuth);
        }
        Ok(warnings)
    }
}

/// A validated remote-host plan: the configuration plus the
/// warnings it carries. Planning only — constructing one
/// opens no socket and starts no service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteHostPlan {
    pub config: RemoteHostConfig,
    pub warnings: Vec<RemoteHostWarning>,
}

impl RemoteHostPlan {
    pub fn from_config(config: RemoteHostConfig) -> Result<RemoteHostPlan, ProbeError> {
        let warnings = config.validate()?;
        Ok(RemoteHostPlan { config, warnings })
    }

    /// Decide one described session request against the plan.
    /// `active_sessions` is the caller's count of sessions
    /// already running under this plan; the plan itself tracks
    /// none. All applicable refusal reasons are collected, so
    /// the UI can show every problem at once. `Accept` means
    /// the plan permits the session — authentication itself
    /// has not happened and no connection exists.
    pub fn decide_session(
        &self,
        peer_ip: &str,
        offered: OfferedAuth,
        active_sessions: u16,
    ) -> SessionDecision {
        let mut reasons = Vec::new();
        // The plan's fields are pub, so a caller can forge a plan
        // `from_config` would refuse (e.g. password-only auth
        // beyond the LAN, a privileged port). Re-validate here:
        // an invalid configuration refuses every session.
        if self.config.validate().is_err() {
            reasons.push(SessionRefusal::InvalidHostConfig);
        }
        if !self.config.enabled {
            reasons.push(SessionRefusal::HostDisabled);
        }
        let peer_class = match classify_peer(peer_ip) {
            Ok(class) => {
                if self.config.allow_lan_only && !class.is_local() {
                    reasons.push(SessionRefusal::NonLanPeer { class });
                }
                Some(class)
            }
            Err(reason) => {
                reasons.push(reason);
                None
            }
        };
        if !offered.satisfies(self.config.auth) {
            reasons.push(SessionRefusal::InsufficientAuth {
                required: self.config.auth,
                offered,
            });
        }
        if active_sessions >= self.config.max_sessions {
            reasons.push(SessionRefusal::SessionLimitReached {
                max_sessions: self.config.max_sessions,
                active_sessions,
            });
        }
        if reasons.is_empty() {
            // peer_class is Some whenever no refusal was pushed
            // for the address; fall back to Public rather than
            // panicking if that invariant ever breaks.
            SessionDecision::Accept {
                peer_class: match peer_class {
                    Some(class) => class,
                    None => PeerClass::Public,
                },
            }
        } else {
            SessionDecision::Refuse { reasons }
        }
    }
}

/// Where a peer address sits relative to the LAN boundary
/// this plan draws. "Local" means loopback, private
/// (RFC 1918 IPv4 / ULA IPv6), or link-local — exactly the
/// ranges a LAN-only host accepts. CGNAT space
/// (100.64.0.0/10) is deliberately *not* local: it is the
/// ISP's network, not the user's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerClass {
    Loopback,
    PrivateLan,
    LinkLocal,
    Public,
}

impl PeerClass {
    pub fn slug(self) -> &'static str {
        match self {
            PeerClass::Loopback => "loopback",
            PeerClass::PrivateLan => "private-lan",
            PeerClass::LinkLocal => "link-local",
            PeerClass::Public => "public",
        }
    }
    pub fn is_local(self) -> bool {
        !matches!(self, PeerClass::Public)
    }
}

/// Why a session request was refused. A decision may carry
/// several of these at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRefusal {
    HostDisabled,
    /// The peer string is not a strict IP literal (hostname,
    /// shorthand IPv4, leading zeros, zone id, whitespace,
    /// control characters, oversize, …). Hostnames are never
    /// resolved here.
    MalformedPeerAddress,
    /// `0.0.0.0` / `::`: not a peer that can connect.
    UnspecifiedPeer,
    /// Multicast or broadcast address: not a single peer.
    NonUnicastPeer,
    NonLanPeer {
        class: PeerClass,
    },
    InsufficientAuth {
        required: RemoteAuth,
        offered: OfferedAuth,
    },
    SessionLimitReached {
        max_sessions: u16,
        active_sessions: u16,
    },
    /// The plan's configuration itself is invalid (forged past
    /// `RemoteHostPlan::from_config` validation, e.g.
    /// password-only auth beyond the LAN or a privileged port).
    InvalidHostConfig,
}

impl SessionRefusal {
    pub fn message(self) -> String {
        match self {
            SessionRefusal::HostDisabled => "the remote host is disabled".into(),
            SessionRefusal::MalformedPeerAddress => {
                "the peer address is not a valid IP literal".into()
            }
            SessionRefusal::UnspecifiedPeer => "the peer address is the unspecified address".into(),
            SessionRefusal::NonUnicastPeer => {
                "the peer address is multicast or broadcast, not a single peer".into()
            }
            SessionRefusal::NonLanPeer { class } => format!(
                "peer is {} and this host accepts local-network peers only",
                class.slug()
            ),
            SessionRefusal::InsufficientAuth { required, offered } => format!(
                "host requires {} authentication; peer offered {}",
                required.slug(),
                offered.slug()
            ),
            SessionRefusal::SessionLimitReached {
                max_sessions,
                active_sessions,
            } => format!("session limit reached ({active_sessions} of {max_sessions} in use)"),
            SessionRefusal::InvalidHostConfig => "the remote host configuration is invalid".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionDecision {
    Accept { peer_class: PeerClass },
    Refuse { reasons: Vec<SessionRefusal> },
}

impl SessionDecision {
    pub fn is_accepted(&self) -> bool {
        matches!(self, SessionDecision::Accept { .. })
    }
}

/// Strictly parse and classify a peer IP literal. Surrounding
/// whitespace, hostnames, IPv4 shorthand (`127.1`), leading
/// zeros, and IPv6 zone ids (`fe80::1%eth0`) are all refused
/// as malformed rather than normalized — a security decision
/// should not guess what an address meant. IPv4-mapped and
/// IPv4-compatible IPv6 forms are classified by their
/// embedded IPv4 address, so `::ffff:8.8.8.8` cannot slip
/// past a LAN-only plan dressed as IPv6.
pub fn classify_peer(peer_ip: &str) -> Result<PeerClass, SessionRefusal> {
    if peer_ip.is_empty()
        || peer_ip.len() > MAX_PEER_ADDRESS_LEN
        || peer_ip.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SessionRefusal::MalformedPeerAddress);
    }
    match peer_ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => classify_ipv4(addr),
        Ok(IpAddr::V6(addr)) => classify_ipv6(addr),
        Err(_) => Err(SessionRefusal::MalformedPeerAddress),
    }
}

fn classify_ipv4(addr: Ipv4Addr) -> Result<PeerClass, SessionRefusal> {
    let [a, b, _, _] = addr.octets();
    if addr.is_unspecified() {
        return Err(SessionRefusal::UnspecifiedPeer);
    }
    if addr.is_multicast() || addr.is_broadcast() {
        return Err(SessionRefusal::NonUnicastPeer);
    }
    Ok(if a == 127 {
        PeerClass::Loopback
    } else if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        PeerClass::PrivateLan
    } else if a == 169 && b == 254 {
        PeerClass::LinkLocal
    } else {
        PeerClass::Public
    })
}

fn classify_ipv6(addr: Ipv6Addr) -> Result<PeerClass, SessionRefusal> {
    if addr.is_unspecified() {
        return Err(SessionRefusal::UnspecifiedPeer);
    }
    if addr.is_loopback() {
        return Ok(PeerClass::Loopback);
    }
    if addr.is_multicast() {
        return Err(SessionRefusal::NonUnicastPeer);
    }
    // ::ffff:a.b.c.d and the deprecated ::a.b.c.d classify by
    // the embedded IPv4 address. Loopback/unspecified were
    // handled above, so to_ipv4 cannot misread ::1 here.
    if let Some(v4) = addr.to_ipv4() {
        return classify_ipv4(v4);
    }
    let first = addr.segments()[0];
    Ok(if first & 0xfe00 == 0xfc00 {
        // fc00::/7 unique local.
        PeerClass::PrivateLan
    } else if first & 0xffc0 == 0xfe80 {
        // fe80::/10 link local.
        PeerClass::LinkLocal
    } else {
        PeerClass::Public
    })
}

// ------------------------------------------------------------ phone / modem

/// Largest modem inventory accepted, matching the Phone and
/// Modem settings model's cap.
pub const MAX_MODEM_ENTRIES: usize = 16;
/// Largest modem index accepted (the `N` in `…/Modem/N`).
pub const MAX_MODEM_INDEX: u32 = 9999;
pub const MAX_MODEM_FIELD_LEN: usize = 64;
/// The only D-Bus path prefix accepted for a modem entry.
pub const MODEM_PATH_PREFIX: &str = "/org/freedesktop/ModemManager1/Modem/";
/// Longest raw phone-number string considered, separators
/// included. Anything longer is refused before parsing.
pub const MAX_PHONE_NUMBER_LEN: usize = 32;
pub const MIN_PHONE_DIGITS: usize = 3;
pub const MAX_PHONE_DIGITS: usize = 15;

/// Modem state as ModemManager names it. Only `Registered`
/// and `Connected` are dial-ready (see [`ModemState::can_dial`]);
/// every other state refuses a dial plan, including states
/// that might become ready later (`Searching`, `Enabling`) —
/// the plan describes the modem as reported, not as hoped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModemState {
    Unknown,
    Initializing,
    Locked,
    Disabled,
    Disabling,
    Enabling,
    Enabled,
    Searching,
    Registered,
    Disconnecting,
    Connecting,
    Connected,
    Failed,
}

impl ModemState {
    pub fn slug(self) -> &'static str {
        match self {
            ModemState::Unknown => "unknown",
            ModemState::Initializing => "initializing",
            ModemState::Locked => "locked",
            ModemState::Disabled => "disabled",
            ModemState::Disabling => "disabling",
            ModemState::Enabling => "enabling",
            ModemState::Enabled => "enabled",
            ModemState::Searching => "searching",
            ModemState::Registered => "registered",
            ModemState::Disconnecting => "disconnecting",
            ModemState::Connecting => "connecting",
            ModemState::Connected => "connected",
            ModemState::Failed => "failed",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ModemState::Unknown => "Unknown",
            ModemState::Initializing => "Initializing",
            ModemState::Locked => "Locked",
            ModemState::Disabled => "Disabled",
            ModemState::Disabling => "Disabling",
            ModemState::Enabling => "Enabling",
            ModemState::Enabled => "Enabled",
            ModemState::Searching => "Searching",
            ModemState::Registered => "Registered",
            ModemState::Disconnecting => "Disconnecting",
            ModemState::Connecting => "Connecting",
            ModemState::Connected => "Connected",
            ModemState::Failed => "Failed",
        }
    }
    pub fn from_slug(s: &str) -> Option<ModemState> {
        match s {
            "unknown" => Some(ModemState::Unknown),
            "initializing" => Some(ModemState::Initializing),
            "locked" => Some(ModemState::Locked),
            "disabled" => Some(ModemState::Disabled),
            "disabling" => Some(ModemState::Disabling),
            "enabling" => Some(ModemState::Enabling),
            "enabled" => Some(ModemState::Enabled),
            "searching" => Some(ModemState::Searching),
            "registered" => Some(ModemState::Registered),
            "disconnecting" => Some(ModemState::Disconnecting),
            "connecting" => Some(ModemState::Connecting),
            "connected" => Some(ModemState::Connected),
            "failed" => Some(ModemState::Failed),
            _ => None,
        }
    }
    /// Dial-ready states: registered on a network, or already
    /// connected. Nothing else may dial.
    pub fn can_dial(self) -> bool {
        matches!(self, ModemState::Registered | ModemState::Connected)
    }
}

/// One modem as reported in fixture text. The parser is the
/// intended source; hand-built entries are re-validated by
/// [`plan_dial`] before use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModemEntry {
    pub index: u32,
    /// D-Bus object path, always `MODEM_PATH_PREFIX` + index.
    pub path: String,
    pub manufacturer: String,
    pub model: String,
    pub state: ModemState,
}

impl ModemEntry {
    pub fn validate(&self) -> Result<(), ProbeError> {
        if self.index > MAX_MODEM_INDEX {
            return Err(ProbeError::InvalidModemEntry(format!(
                "index {} exceeds {MAX_MODEM_INDEX}",
                self.index
            )));
        }
        if self.path != format!("{MODEM_PATH_PREFIX}{}", self.index) {
            return Err(ProbeError::InvalidModemEntry(format!(
                "path {:?} does not match index {}",
                self.path, self.index
            )));
        }
        if !valid_field(&self.manufacturer, MAX_MODEM_FIELD_LEN)
            || self.manufacturer.contains(['[', ']'])
        {
            return Err(ProbeError::InvalidModemEntry(format!(
                "bad manufacturer {:?}",
                self.manufacturer
            )));
        }
        if !valid_field(&self.model, MAX_MODEM_FIELD_LEN) {
            return Err(ProbeError::InvalidModemEntry(format!(
                "bad model {:?}",
                self.model
            )));
        }
        Ok(())
    }
}

/// Parse a modem inventory from fixture text.
///
/// This accepts exactly two documented forms (they may be
/// mixed in one text). It is a fixture format *inspired by*
/// `mmcli -L`, not a claim of compatibility with real
/// ModemManager output, whose wording varies by version.
///
/// **List form** — one modem per line, as `mmcli -L` prints:
///
/// ```text
/// /org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25
/// /org/freedesktop/ModemManager1/Modem/1 [Sierra Wireless] EM7455 state=registered
/// ```
///
/// The manufacturer is the bracketed text (no `[`/`]` inside),
/// the model is the rest of the line (interior spaces kept).
/// An optional trailing ` state=<slug>` token sets the state;
/// without it the state is `unknown`, because the list form
/// itself reports none. A model literally ending in
/// ` state=<slug>` is therefore read as carrying a state —
/// documented ambiguity, accepted for fixture text. Leading
/// whitespace is allowed. The exact line
/// `No modems were found` yields an empty inventory and must
/// be the only content line if present.
///
/// **Key=value block form** — for fixtures that know more:
///
/// ```text
/// [modem 0]
/// path=/org/freedesktop/ModemManager1/Modem/0
/// manufacturer=Quectel
/// model=EC25
/// state=registered
/// ```
///
/// The header is `[modem <index>]`. Keys are exactly `path`,
/// `manufacturer`, `model`, `state`; each at most once per
/// block. `path`, `manufacturer`, and `model` are required,
/// `state` defaults to `unknown`. Values are trimmed; the
/// path's index must equal the header index. A block ends at
/// the next header, the next list-form line, or end of text;
/// an incomplete block is an error.
///
/// Blank lines and `#` comment lines are ignored everywhere.
/// Anything else — unknown keys, duplicate indexes, bad
/// states, paths outside [`MODEM_PATH_PREFIX`], oversize or
/// control-character input — is an error naming the line.
/// At most [`MAX_MODEM_ENTRIES`] modems are accepted.
pub fn parse_modem_inventory(text: &str) -> Result<Vec<ModemEntry>, ProbeError> {
    let lines = bounded_lines(text)?;
    let mut entries: Vec<ModemEntry> = Vec::new();
    let mut block: Option<ModemBlock> = None;
    let mut saw_no_modems = false;
    let mut saw_content = false;

    // Finish any open key=value block, validating it whole.
    macro_rules! flush_block {
        () => {
            if let Some(done) = block.take() {
                push_modem(&mut entries, done.finish()?)?;
            }
        };
    }

    for (i, raw) in lines.iter().enumerate() {
        let line_no = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "No modems were found" {
            if saw_content {
                return Err(ProbeError::MalformedLine {
                    line: line_no,
                    reason: "\"No modems were found\" must be the only content line",
                });
            }
            saw_no_modems = true;
            saw_content = true;
            continue;
        }
        if saw_no_modems {
            return Err(ProbeError::MalformedLine {
                line: line_no,
                reason: "content after \"No modems were found\"",
            });
        }
        saw_content = true;
        if let Some(rest) = line.strip_prefix("[modem ") {
            flush_block!();
            let index = rest.strip_suffix(']').and_then(parse_modem_index).ok_or(
                ProbeError::MalformedLine {
                    line: line_no,
                    reason: "expected [modem <index>] header",
                },
            )?;
            block = Some(ModemBlock::new(index, line_no));
        } else if line.starts_with(MODEM_PATH_PREFIX) {
            flush_block!();
            let entry = parse_modem_list_line(line, line_no)?;
            push_modem(&mut entries, entry)?;
        } else if block.is_some() {
            // Key=value line inside a block. The block borrow
            // is scoped so the error path stays simple.
            let (key, value) = line.split_once('=').ok_or(ProbeError::MalformedLine {
                line: line_no,
                reason: "expected key=value inside modem block",
            })?;
            match &mut block {
                Some(open) => open.set(key.trim(), value.trim(), line_no)?,
                None => {
                    return Err(ProbeError::MalformedLine {
                        line: line_no,
                        reason: "key=value outside modem block",
                    })
                }
            }
        } else {
            return Err(ProbeError::MalformedLine {
                line: line_no,
                reason: "expected modem path, [modem <index>] header, or comment",
            });
        }
    }
    flush_block!();
    Ok(entries)
}

fn push_modem(entries: &mut Vec<ModemEntry>, entry: ModemEntry) -> Result<(), ProbeError> {
    entry.validate()?;
    if entries.iter().any(|e| e.index == entry.index) {
        return Err(ProbeError::DuplicateEntry {
            kind: "modem",
            key: entry.path.clone(),
        });
    }
    if entries.len() >= MAX_MODEM_ENTRIES {
        return Err(ProbeError::TooManyEntries {
            kind: "modem",
            max: MAX_MODEM_ENTRIES,
        });
    }
    entries.push(entry);
    Ok(())
}

/// Decimal index with no sign, no leading zeros (except `0`
/// itself), within [`MAX_MODEM_INDEX`].
fn parse_modem_index(s: &str) -> Option<u32> {
    if s.is_empty()
        || s.len() > 5
        || !s.chars().all(|c| c.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u32>().ok().filter(|n| *n <= MAX_MODEM_INDEX)
}

fn parse_modem_list_line(line: &str, line_no: usize) -> Result<ModemEntry, ProbeError> {
    let malformed = |reason: &'static str| ProbeError::MalformedLine {
        line: line_no,
        reason,
    };
    let rest = line
        .strip_prefix(MODEM_PATH_PREFIX)
        .ok_or_else(|| malformed("modem path outside the ModemManager prefix"))?;
    let (index_text, after_index) = match rest.find(|c: char| c == ' ' || c == '\t') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => return Err(malformed("expected '<path> [<manufacturer>] <model>'")),
    };
    let index =
        parse_modem_index(index_text).ok_or_else(|| malformed("bad modem index in path"))?;
    let after_index = after_index.trim_start();
    let bracketed = after_index
        .strip_prefix('[')
        .ok_or_else(|| malformed("expected [<manufacturer>] after modem path"))?;
    let (manufacturer, after_manufacturer) = bracketed
        .split_once(']')
        .ok_or_else(|| malformed("unterminated [<manufacturer>]"))?;
    let mut model = after_manufacturer.trim();
    if model.is_empty() || model.starts_with("state=") {
        return Err(malformed("missing modem model"));
    }
    // Optional trailing ` state=<slug>` token (documented
    // ambiguity: a model ending that way reads as a state).
    let mut state = ModemState::Unknown;
    if let Some((head, tail)) = model.rsplit_once(' ') {
        if let Some(slug) = tail.strip_prefix("state=") {
            state =
                ModemState::from_slug(slug).ok_or_else(|| malformed("unknown modem state slug"))?;
            model = head.trim_end();
            if model.is_empty() {
                return Err(malformed("missing modem model"));
            }
        }
    }
    let entry = ModemEntry {
        index,
        path: format!("{MODEM_PATH_PREFIX}{index}"),
        manufacturer: manufacturer.trim().to_string(),
        model: model.to_string(),
        state,
    };
    entry
        .validate()
        .map_err(|_| malformed("modem manufacturer or model is empty, overlong, or invalid"))?;
    Ok(entry)
}

/// Accumulator for one key=value modem block.
struct ModemBlock {
    index: u32,
    header_line: usize,
    path: Option<String>,
    manufacturer: Option<String>,
    model: Option<String>,
    state: Option<ModemState>,
}

impl ModemBlock {
    fn new(index: u32, header_line: usize) -> ModemBlock {
        ModemBlock {
            index,
            header_line,
            path: None,
            manufacturer: None,
            model: None,
            state: None,
        }
    }

    fn set(&mut self, key: &str, value: &str, line_no: usize) -> Result<(), ProbeError> {
        let malformed = |reason: &'static str| ProbeError::MalformedLine {
            line: line_no,
            reason,
        };
        if value.len() > MAX_PROBE_FIELD_LEN {
            return Err(malformed("modem field value is overlong"));
        }
        match key {
            "path" | "manufacturer" | "model" => {
                let slot = match key {
                    "path" => &mut self.path,
                    "manufacturer" => &mut self.manufacturer,
                    _ => &mut self.model,
                };
                if slot.is_some() {
                    return Err(malformed("duplicate key in modem block"));
                }
                *slot = Some(value.to_string());
            }
            "state" => {
                if self.state.is_some() {
                    return Err(malformed("duplicate key in modem block"));
                }
                self.state = Some(
                    ModemState::from_slug(value)
                        .ok_or_else(|| malformed("unknown modem state slug"))?,
                );
            }
            _ => return Err(malformed("unknown key in modem block")),
        }
        Ok(())
    }

    fn finish(self) -> Result<ModemEntry, ProbeError> {
        let incomplete = ProbeError::MalformedLine {
            line: self.header_line,
            reason: "modem block is missing path, manufacturer, or model",
        };
        let entry = ModemEntry {
            index: self.index,
            path: self.path.ok_or(incomplete.clone())?,
            manufacturer: self.manufacturer.ok_or(incomplete.clone())?,
            model: self.model.ok_or(incomplete)?,
            state: match self.state {
                Some(state) => state,
                None => ModemState::Unknown,
            },
        };
        entry.validate().map_err(|_| ProbeError::MalformedLine {
            line: self.header_line,
            reason: "modem block fields are invalid or path index mismatches header",
        })?;
        Ok(entry)
    }
}

/// A validated dial plan: which modem, and the normalized
/// number a backend would dial. Planning only — nothing here
/// opens the modem or places a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialPlan {
    pub modem_index: u32,
    pub modem_path: String,
    /// `+` (if given) followed by digits only, separators
    /// stripped. E.164-shaped when `+` is present.
    pub normalized_number: String,
    pub modem_state: ModemState,
}

/// Validate a phone number and a modem's readiness to dial it.
///
/// Number rules (strict, E.164-ish): at most
/// [`MAX_PHONE_NUMBER_LEN`] raw characters; an optional
/// leading `+` (only as the first character, immediately
/// followed by a digit or `(`); digits plus the separators
/// space, `-`, `(`, `)`; letters, `*`, `#`, control
/// characters, and everything else are refused — service
/// codes are deliberately not dialable through this plan.
/// Parentheses must be a single balanced pair with digits
/// inside. Separators may not lead, trail, or repeat (except
/// the `) ` / ` (` shapes of `(415) 555`). After stripping
/// separators there must be [`MIN_PHONE_DIGITS`]..=
/// [`MAX_PHONE_DIGITS`] digits, and an international (`+`)
/// number may not start with `0`.
///
/// The modem entry is re-validated, and dialing is refused
/// unless its state is registered or connected. The number
/// is checked before the state, so malformed input is
/// reported even for a modem that could not dial anyway.
pub fn plan_dial(modem: &ModemEntry, number: &str) -> Result<DialPlan, ProbeError> {
    let normalized_number = normalize_phone_number(number)?;
    modem.validate()?;
    if !modem.state.can_dial() {
        return Err(ProbeError::ModemNotReady { state: modem.state });
    }
    Ok(DialPlan {
        modem_index: modem.index,
        modem_path: modem.path.clone(),
        normalized_number,
        modem_state: modem.state,
    })
}

fn normalize_phone_number(number: &str) -> Result<String, ProbeError> {
    let invalid = || ProbeError::InvalidPhoneNumber(number.to_string());
    if number.is_empty() || number.len() > MAX_PHONE_NUMBER_LEN {
        return Err(invalid());
    }
    let mut chars = number.chars().peekable();
    let international = chars.peek() == Some(&'+');
    if international {
        chars.next();
        match chars.peek() {
            Some(c) if c.is_ascii_digit() || *c == '(' => {}
            _ => return Err(invalid()),
        }
    }
    let mut digits = String::new();
    let mut prev_was_separator = false;
    let mut prev_char: Option<char> = None;
    let mut open_paren_at: Option<usize> = None; // digit count when '(' seen
    let mut closed_paren = false;
    let mut last_was_digit = false;
    for c in chars {
        match c {
            '0'..='9' => {
                digits.push(c);
                prev_was_separator = false;
                last_was_digit = true;
            }
            ' ' | '-' => {
                if digits.is_empty() && open_paren_at.is_none() {
                    return Err(invalid()); // leading separator
                }
                if prev_char == Some('(') {
                    return Err(invalid()); // separator right after '('
                }
                if prev_was_separator && prev_char != Some(')') {
                    return Err(invalid()); // repeated separator
                }
                prev_was_separator = true;
                last_was_digit = false;
            }
            '(' => {
                if open_paren_at.is_some() || closed_paren {
                    return Err(invalid()); // at most one pair
                }
                // '(' may start the number, follow '+', a digit,
                // or a single space — not '-'.
                if prev_char == Some('-') {
                    return Err(invalid());
                }
                open_paren_at = Some(digits.len());
                prev_was_separator = true;
                last_was_digit = false;
            }
            ')' => {
                match open_paren_at {
                    Some(at) if !closed_paren && digits.len() > at && last_was_digit => {
                        closed_paren = true;
                    }
                    _ => return Err(invalid()),
                }
                prev_was_separator = true;
                last_was_digit = false;
            }
            _ => return Err(invalid()),
        }
        prev_char = Some(c);
    }
    if open_paren_at.is_some() && !closed_paren {
        return Err(invalid());
    }
    if !last_was_digit {
        return Err(invalid()); // trailing separator or no digits
    }
    if !(MIN_PHONE_DIGITS..=MAX_PHONE_DIGITS).contains(&digits.len()) {
        return Err(invalid());
    }
    if international && digits.starts_with('0') {
        return Err(invalid());
    }
    Ok(if international {
        format!("+{digits}")
    } else {
        digits
    })
}

// ------------------------------------------------------------ speech

/// Largest voice inventory accepted. Real espeak ships a few
/// hundred voices; the cap keeps fixture text bounded.
pub const MAX_VOICE_ENTRIES: usize = 512;
pub const MAX_VOICE_NAME_LEN: usize = 64;
pub const MAX_VOICE_LANGUAGE_LEN: usize = 16;
pub const MAX_VOICE_VARIANT_LEN: usize = 16;
pub const MIN_SPEECH_RATE_WPM: u16 = 80;
pub const MAX_SPEECH_RATE_WPM: u16 = 450;
pub const MIN_SPEECH_PITCH: u16 = 0;
pub const MAX_SPEECH_PITCH: u16 = 99;

/// One voice from the inventory. `language` is the base tag
/// (`en`, `en-US`, `pt-BR`, `es-419`); `variant` is the
/// espeak voice variant (`f3`, `m1`, …) when the fixture
/// named one, split out of the language or file column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoiceEntry {
    pub language: String,
    pub name: String,
    pub variant: Option<String>,
}

impl VoiceEntry {
    pub fn validate(&self) -> Result<(), ProbeError> {
        if !valid_voice_language(&self.language) {
            return Err(ProbeError::InvalidVoiceEntry(format!(
                "bad language {:?}",
                self.language
            )));
        }
        if !valid_field(&self.name, MAX_VOICE_NAME_LEN) {
            return Err(ProbeError::InvalidVoiceEntry(format!(
                "bad voice name {:?}",
                self.name
            )));
        }
        if let Some(variant) = &self.variant {
            if !valid_voice_variant(variant) {
                return Err(ProbeError::InvalidVoiceEntry(format!(
                    "bad voice variant {variant:?}"
                )));
            }
        }
        Ok(())
    }

    /// Stable identifier for selection UIs:
    /// `en-US`, or `en+f3` with a variant.
    pub fn voice_id(&self) -> String {
        match &self.variant {
            Some(variant) => format!("{}+{}", self.language, variant),
            None => self.language.clone(),
        }
    }
}

/// Language tag shape accepted from fixtures: 2–3 lowercase
/// letters, optionally `-` plus a two-letter uppercase region
/// or a three-digit region (`en`, `yue`, `en-US`, `es-419`).
/// Richer BCP 47 tags are refused rather than guessed at;
/// a backend normalizes before supplying fixture text.
fn valid_voice_language(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > MAX_VOICE_LANGUAGE_LEN {
        return false;
    }
    let (language, region) = match tag.split_once('-') {
        Some((language, region)) => (language, Some(region)),
        None => (tag, None),
    };
    if !(2..=3).contains(&language.len()) || !language.chars().all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    match region {
        None => true,
        Some(region) => {
            (region.len() == 2 && region.chars().all(|c| c.is_ascii_uppercase()))
                || (region.len() == 3 && region.chars().all(|c| c.is_ascii_digit()))
        }
    }
}

/// Variant shape: 1–16 lowercase letters/digits (`f3`, `m1`,
/// `whisper`).
fn valid_voice_variant(variant: &str) -> bool {
    !variant.is_empty()
        && variant.len() <= MAX_VOICE_VARIANT_LEN
        && variant
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Parse a voice inventory from espeak-style `--voices`
/// fixture text.
///
/// Exact accepted format — one voice per line, columns
/// separated by runs of spaces or tabs, as `espeak --voices`
/// prints:
///
/// ```text
/// Pty Language       Age/Gender VoiceName       File                 Other Languages
///  5  en              --/M      English         gmw/en
///  5  en-US           --/M      English (America) gmw/en-US
///  5  en+f3           --/F      English         gmw/en+f3
///  5  af              --/M      Afrikaans       gmw/af               (nl 5)(de 7)
/// ```
///
/// Rules: the header line (starting `Pty Language`) is
/// skipped and may appear at most once, before any voice.
/// Each voice row is `<pty> <language> <age/gender> <voice
/// name…> <file> [other languages…]` where `pty` is a decimal
/// priority 0..=99, `language` matches the tag shape on
/// [`VoiceEntry`] optionally suffixed `+<variant>`,
/// `age/gender` is `--/M`, `--/F`, `--/-`, or a two-digit age
/// in place of `--`, the voice name is every token up to the
/// file column joined with single spaces, and `file` is the
/// first token containing `/` (a relative path of
/// `[A-Za-z0-9/_+.-]`, no `..` component, not absolute).
/// Tokens after the file column (espeak's "Other Languages")
/// are ignored after the shared bounds checks. A variant may
/// be named in the language column, the file basename, or
/// both; if both name one they must agree. The file column
/// is validated and then dropped — entries carry language,
/// name, and variant only, because that is what selection
/// and calibration need.
///
/// Blank lines and `#` comment lines are ignored. Anything
/// else — missing columns, bad tags, duplicate voice_id
/// (language+variant) rows, oversize or
/// control-character input — is an error naming the line.
/// At most [`MAX_VOICE_ENTRIES`] voices are accepted. This
/// is a fixture format in espeak's shape, not a claim that
/// every espeak version's output parses unchanged.
pub fn parse_voice_inventory(text: &str) -> Result<Vec<VoiceEntry>, ProbeError> {
    let lines = bounded_lines(text)?;
    let mut entries: Vec<VoiceEntry> = Vec::new();
    let mut saw_header = false;
    for (i, raw) in lines.iter().enumerate() {
        let line_no = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("Pty Language") {
            if saw_header || !entries.is_empty() {
                return Err(ProbeError::MalformedLine {
                    line: line_no,
                    reason: "voice header must appear once, before any voice",
                });
            }
            saw_header = true;
            continue;
        }
        let entry = parse_voice_line(line, line_no)?;
        // The voice_id is the selection identity: two rows with
        // the same id are ambiguous even if their names differ.
        if entries.iter().any(|e| e.voice_id() == entry.voice_id()) {
            return Err(ProbeError::DuplicateEntry {
                kind: "voice",
                key: format!("{} {}", entry.voice_id(), entry.name),
            });
        }
        if entries.len() >= MAX_VOICE_ENTRIES {
            return Err(ProbeError::TooManyEntries {
                kind: "voice",
                max: MAX_VOICE_ENTRIES,
            });
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_voice_line(line: &str, line_no: usize) -> Result<VoiceEntry, ProbeError> {
    let malformed = |reason: &'static str| ProbeError::MalformedLine {
        line: line_no,
        reason,
    };
    let tokens: Vec<&str> = line.split_whitespace().collect();
    // pty, language, age/gender, at least one name token, file.
    if tokens.len() < 5 {
        return Err(malformed(
            "expected '<pty> <language> <age/gender> <name> <file>'",
        ));
    }
    let pty = tokens[0];
    if pty.is_empty() || pty.len() > 2 || !pty.chars().all(|c| c.is_ascii_digit()) {
        return Err(malformed("bad voice priority column"));
    }
    let (language, language_variant) = split_variant(tokens[1]);
    if !valid_voice_language(language) {
        return Err(malformed("bad voice language column"));
    }
    if let Some(variant) = language_variant {
        if !valid_voice_variant(variant) {
            return Err(malformed("bad voice variant in language column"));
        }
    }
    if !valid_age_gender(tokens[2]) {
        return Err(malformed("bad age/gender column"));
    }
    // The file column is the first token from index 4 on that
    // contains '/'; everything between age/gender and it is
    // the voice name.
    let file_at = tokens[4..]
        .iter()
        .position(|t| t.contains('/'))
        .map(|offset| offset + 4)
        .ok_or_else(|| malformed("missing voice file column"))?;
    let file = tokens[file_at];
    if !valid_voice_file(file) {
        return Err(malformed("bad voice file column"));
    }
    let name = tokens[3..file_at].join(" ");
    let basename = match file.rsplit('/').next() {
        Some(base) => base,
        None => file,
    };
    let (_, file_variant) = split_variant(basename);
    if let Some(variant) = file_variant {
        if !valid_voice_variant(variant) {
            return Err(malformed("bad voice variant in file column"));
        }
    }
    let variant = match (language_variant, file_variant) {
        (Some(a), Some(b)) if a != b => {
            return Err(malformed("language and file variants disagree"))
        }
        (Some(a), _) => Some(a.to_string()),
        (None, Some(b)) => Some(b.to_string()),
        (None, None) => None,
    };
    let entry = VoiceEntry {
        language: language.to_string(),
        name,
        variant,
    };
    entry
        .validate()
        .map_err(|_| malformed("voice name is empty, overlong, or invalid"))?;
    Ok(entry)
}

/// Split `en+f3` into (`en`, Some(`f3`)); no `+`, no variant.
fn split_variant(s: &str) -> (&str, Option<&str>) {
    match s.split_once('+') {
        Some((head, variant)) => (head, Some(variant)),
        None => (s, None),
    }
}

fn valid_age_gender(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 4
        && ((bytes[0] == b'-' && bytes[1] == b'-')
            || (bytes[0].is_ascii_digit() && bytes[1].is_ascii_digit()))
        && bytes[2] == b'/'
        && matches!(bytes[3], b'M' | b'F' | b'-')
}

fn valid_voice_file(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= MAX_PROBE_FIELD_LEN
        && !file.starts_with('/')
        && !file.ends_with('/')
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '.' | '-'))
        && file.split('/').all(|part| !part.is_empty() && part != "..")
}

/// One step of a calibration plan, in execution order. These
/// are instructions for a future speech backend; building
/// the plan speaks nothing and measures nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalibrationStep {
    SelectVoice {
        voice: VoiceEntry,
    },
    SetRateWpm(u16),
    SetPitch(u16),
    SpeakTestPhrase {
        /// Language the phrase is written in.
        phrase_language: &'static str,
        /// Language of the selected voice.
        voice_language: String,
        phrase: &'static str,
        /// True when no phrase is known for the voice's
        /// language and the English phrase is substituted —
        /// the backend/UI must not present it as native.
        is_fallback: bool,
    },
    /// Ask the user whether the phrase was intelligible at
    /// these settings. The answer is the user's; the plan
    /// does not presume it.
    ConfirmIntelligibility,
}

/// A validated calibration plan: the selected voice, the
/// rate/pitch to try, and the ordered steps. No audio.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpeechCalibrationPlan {
    pub voice: VoiceEntry,
    pub rate_wpm: u16,
    pub pitch: u16,
    pub steps: Vec<CalibrationStep>,
}

/// Test phrases by base language. Short, neutral, and
/// pronounceable by a synthesizer voice for that language.
/// Languages not listed fall back to English, flagged as a
/// fallback in the plan.
fn test_phrase(base_language: &str) -> Option<(&'static str, &'static str)> {
    match base_language {
        "en" => Some(("en", "The quick brown fox jumps over the lazy dog.")),
        "es" => Some((
            "es",
            "El zorro marrón rápido salta sobre el perro perezoso.",
        )),
        "fr" => Some((
            "fr",
            "Le renard brun rapide saute par-dessus le chien paresseux.",
        )),
        "de" => Some((
            "de",
            "Der schnelle braune Fuchs springt über den faulen Hund.",
        )),
        "it" => Some(("it", "La volpe marrone veloce salta sopra il cane pigro.")),
        "pt" => Some((
            "pt",
            "A raposa marrom rápida salta sobre o cachorro preguiçoso.",
        )),
        "nl" => Some(("nl", "De snelle bruine vos springt over de luie hond.")),
        "ja" => Some(("ja", "素早い茶色のキツネが怠け者の犬を飛び越えます。")),
        "zh" => Some(("zh", "敏捷的棕色狐狸跳过了懒狗。")),
        _ => None,
    }
}

/// Build a calibration plan for one selected voice.
///
/// The inventory must be non-empty, within
/// [`MAX_VOICE_ENTRIES`], and free of invalid or duplicate
/// entries (hand-built inventories are checked, not trusted);
/// the selected voice must exist in it exactly — same
/// language, name, and variant. Rate must be
/// [`MIN_SPEECH_RATE_WPM`]..=[`MAX_SPEECH_RATE_WPM`] words
/// per minute and pitch [`MIN_SPEECH_PITCH`]..=
/// [`MAX_SPEECH_PITCH`] (espeak's `-p` scale). The test
/// phrase is chosen by the voice's base language (`en-US`
/// uses the English phrase, not a fallback); unknown
/// languages get the English phrase flagged `is_fallback`.
pub fn plan_speech_calibration(
    inventory: &[VoiceEntry],
    selected: &VoiceEntry,
    rate_wpm: u16,
    pitch: u16,
) -> Result<SpeechCalibrationPlan, ProbeError> {
    if inventory.is_empty() {
        return Err(ProbeError::EmptyVoiceInventory);
    }
    if inventory.len() > MAX_VOICE_ENTRIES {
        return Err(ProbeError::TooManyEntries {
            kind: "voice",
            max: MAX_VOICE_ENTRIES,
        });
    }
    for (i, voice) in inventory.iter().enumerate() {
        voice.validate()?;
        if inventory[..i]
            .iter()
            .any(|v| v.voice_id() == voice.voice_id())
        {
            return Err(ProbeError::DuplicateEntry {
                kind: "voice",
                key: format!("{} {}", voice.voice_id(), voice.name),
            });
        }
    }
    selected.validate()?;
    if !inventory.contains(selected) {
        return Err(ProbeError::UnknownVoice(format!(
            "{} {}",
            selected.voice_id(),
            selected.name
        )));
    }
    if !(MIN_SPEECH_RATE_WPM..=MAX_SPEECH_RATE_WPM).contains(&rate_wpm) {
        return Err(ProbeError::InvalidRateWpm(rate_wpm));
    }
    if !(MIN_SPEECH_PITCH..=MAX_SPEECH_PITCH).contains(&pitch) {
        return Err(ProbeError::InvalidPitch(pitch));
    }
    let base_language = match selected.language.split('-').next() {
        Some(base) => base,
        None => &selected.language,
    };
    let (phrase_language, phrase, is_fallback) = match test_phrase(base_language) {
        Some((language, phrase)) => (language, phrase, false),
        None => match test_phrase("en") {
            Some((language, phrase)) => (language, phrase, true),
            // test_phrase("en") is Some by construction; this
            // arm exists so the plan never panics.
            None => ("en", "The quick brown fox jumps over the lazy dog.", true),
        },
    };
    let steps = vec![
        CalibrationStep::SelectVoice {
            voice: selected.clone(),
        },
        CalibrationStep::SetRateWpm(rate_wpm),
        CalibrationStep::SetPitch(pitch),
        CalibrationStep::SpeakTestPhrase {
            phrase_language,
            voice_language: selected.language.clone(),
            phrase,
            is_fallback,
        },
        CalibrationStep::ConfirmIntelligibility,
    ];
    Ok(SpeechCalibrationPlan {
        voice: selected.clone(),
        rate_wpm,
        pitch,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(
        enabled: bool,
        auth: RemoteAuth,
        allow_lan_only: bool,
    ) -> Result<RemoteHostPlan, ProbeError> {
        RemoteHostPlan::from_config(RemoteHostConfig {
            enabled,
            auth,
            allow_lan_only,
            ..RemoteHostConfig::default()
        })
    }

    // ------------------------------------------------ remote plan

    #[test]
    fn remote_defaults_are_safe() {
        let plan = RemoteHostPlan::from_config(RemoteHostConfig::default()).unwrap();
        assert!(!plan.config.enabled);
        assert_eq!(plan.config.auth, RemoteAuth::KeyOnly);
        assert!(plan.config.allow_lan_only);
        assert!(plan.warnings.is_empty());
        assert_eq!(
            RemoteAuth::from_slug(RemoteAuth::PasswordAndKey.slug()),
            Some(RemoteAuth::PasswordAndKey)
        );
        assert_eq!(RemoteAuth::from_slug("none"), None);
    }

    #[test]
    fn remote_port_and_session_bounds() {
        for port in [0, 22, 443, MIN_REMOTE_HOST_PORT - 1] {
            let config = RemoteHostConfig {
                port,
                ..RemoteHostConfig::default()
            };
            assert_eq!(
                RemoteHostPlan::from_config(config),
                Err(ProbeError::PrivilegedPort(port)),
                "port {port}"
            );
        }
        for port in [MIN_REMOTE_HOST_PORT, 65535] {
            let config = RemoteHostConfig {
                port,
                ..RemoteHostConfig::default()
            };
            assert!(RemoteHostPlan::from_config(config).is_ok(), "port {port}");
        }
        for max_sessions in [0, MAX_REMOTE_HOST_SESSIONS + 1, u16::MAX] {
            let config = RemoteHostConfig {
                max_sessions,
                ..RemoteHostConfig::default()
            };
            assert_eq!(
                RemoteHostPlan::from_config(config),
                Err(ProbeError::InvalidMaxSessions(max_sessions))
            );
        }
        // Bounds apply while disabled too.
        let config = RemoteHostConfig {
            enabled: false,
            port: 80,
            ..RemoteHostConfig::default()
        };
        assert!(RemoteHostPlan::from_config(config).is_err());
    }

    #[test]
    fn remote_password_only_warning_and_refusal() {
        // LAN-only + password-only: valid, strong warning.
        let plan = host(true, RemoteAuth::Password, true).unwrap();
        assert_eq!(plan.warnings, vec![RemoteHostWarning::PasswordOnlyAuth]);
        assert!(plan.warnings[0].message().contains("strongly"));
        // Beyond LAN + password-only: refused.
        assert_eq!(
            host(true, RemoteAuth::Password, false),
            Err(ProbeError::PasswordOnlyBeyondLan)
        );
        // Disabled exposes nothing: no warning, no refusal.
        let plan = host(false, RemoteAuth::Password, false).unwrap();
        assert!(plan.warnings.is_empty());
        // Key-bearing auth beyond LAN is fine, unwarned.
        for auth in [RemoteAuth::KeyOnly, RemoteAuth::PasswordAndKey] {
            assert!(host(true, auth, false).unwrap().warnings.is_empty());
        }
    }

    #[test]
    fn peer_classification_ipv4() {
        for (ip, class) in [
            ("127.0.0.1", PeerClass::Loopback),
            ("127.53.0.9", PeerClass::Loopback),
            ("10.0.0.5", PeerClass::PrivateLan),
            ("172.16.0.1", PeerClass::PrivateLan),
            ("172.31.255.1", PeerClass::PrivateLan),
            ("192.168.1.20", PeerClass::PrivateLan),
            ("169.254.7.7", PeerClass::LinkLocal),
            ("172.32.0.1", PeerClass::Public),
            ("192.169.0.1", PeerClass::Public),
            ("100.64.0.1", PeerClass::Public), // CGNAT is not the LAN
            ("8.8.8.8", PeerClass::Public),
        ] {
            assert_eq!(classify_peer(ip), Ok(class), "{ip}");
            assert_eq!(class.is_local(), class != PeerClass::Public);
        }
        assert_eq!(
            classify_peer("0.0.0.0"),
            Err(SessionRefusal::UnspecifiedPeer)
        );
        assert_eq!(
            classify_peer("224.0.0.1"),
            Err(SessionRefusal::NonUnicastPeer)
        );
        assert_eq!(
            classify_peer("255.255.255.255"),
            Err(SessionRefusal::NonUnicastPeer)
        );
    }

    #[test]
    fn peer_classification_ipv6_and_mapped() {
        for (ip, class) in [
            ("::1", PeerClass::Loopback),
            ("fd00::1", PeerClass::PrivateLan),
            ("fc12:3456::1", PeerClass::PrivateLan),
            ("fe80::1", PeerClass::LinkLocal),
            ("febf::1", PeerClass::LinkLocal),
            ("2001:4860:4860::8888", PeerClass::Public),
            ("fec0::1", PeerClass::Public), // deprecated site-local: not local
            ("::ffff:192.168.1.5", PeerClass::PrivateLan),
            ("::ffff:8.8.8.8", PeerClass::Public),
            ("::ffff:127.0.0.1", PeerClass::Loopback),
            ("::10.0.0.9", PeerClass::PrivateLan),
        ] {
            assert_eq!(classify_peer(ip), Ok(class), "{ip}");
        }
        assert_eq!(classify_peer("::"), Err(SessionRefusal::UnspecifiedPeer));
        assert_eq!(
            classify_peer("ff02::1"),
            Err(SessionRefusal::NonUnicastPeer)
        );
    }

    #[test]
    fn peer_malformed_inputs_refused() {
        for ip in [
            "",
            "localhost",
            "example.com",
            "127.1",
            "0177.0.0.1",
            "192.168.1",
            "192.168.1.256",
            " 192.168.1.1",
            "192.168.1.1 ",
            "192.168.1.1\n",
            "fe80::1%eth0",
            "::ffff:999.1.1.1",
            "1:2:3:4:5:6:7:8:9",
            "gggg::1",
            "192.168.1.1:3389",
            "[::1]",
        ] {
            assert_eq!(
                classify_peer(ip),
                Err(SessionRefusal::MalformedPeerAddress),
                "{ip:?}"
            );
        }
        let oversize = "1".repeat(MAX_PEER_ADDRESS_LEN + 1);
        assert_eq!(
            classify_peer(&oversize),
            Err(SessionRefusal::MalformedPeerAddress)
        );
        assert_eq!(
            classify_peer("192.168.1.1\u{7}"),
            Err(SessionRefusal::MalformedPeerAddress)
        );
    }

    #[test]
    fn session_decisions_collect_reasons() {
        let plan = host(true, RemoteAuth::KeyOnly, true).unwrap();
        assert_eq!(
            plan.decide_session("192.168.1.9", OfferedAuth::Key, 0),
            SessionDecision::Accept {
                peer_class: PeerClass::PrivateLan
            }
        );
        // Public peer on a LAN-only plan.
        let decision = plan.decide_session("8.8.8.8", OfferedAuth::Key, 0);
        assert_eq!(
            decision,
            SessionDecision::Refuse {
                reasons: vec![SessionRefusal::NonLanPeer {
                    class: PeerClass::Public
                }]
            }
        );
        // Wrong auth.
        assert!(matches!(
            plan.decide_session("10.0.0.2", OfferedAuth::Password, 0),
            SessionDecision::Refuse { reasons } if reasons.len() == 1
                && matches!(reasons[0], SessionRefusal::InsufficientAuth { .. })
        ));
        // Offering both satisfies any requirement.
        assert!(plan
            .decide_session("10.0.0.2", OfferedAuth::PasswordAndKey, 0)
            .is_accepted());
        // Session limit.
        assert!(matches!(
            plan.decide_session("10.0.0.2", OfferedAuth::Key, plan.config.max_sessions),
            SessionDecision::Refuse { reasons }
                if matches!(reasons[0], SessionRefusal::SessionLimitReached { .. })
        ));
        // Everything wrong at once: disabled + malformed + auth + limit.
        let disabled = host(false, RemoteAuth::PasswordAndKey, true).unwrap();
        match disabled.decide_session("nope", OfferedAuth::Password, 99) {
            SessionDecision::Refuse { reasons } => assert_eq!(reasons.len(), 4),
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[test]
    fn session_auth_matrix() {
        // (required, offered, accepted) for a LAN peer, host on.
        let cases = [
            (RemoteAuth::Password, OfferedAuth::Password, true),
            (RemoteAuth::Password, OfferedAuth::Key, false),
            (RemoteAuth::Password, OfferedAuth::PasswordAndKey, true),
            (RemoteAuth::KeyOnly, OfferedAuth::Password, false),
            (RemoteAuth::KeyOnly, OfferedAuth::Key, true),
            (RemoteAuth::KeyOnly, OfferedAuth::PasswordAndKey, true),
            (RemoteAuth::PasswordAndKey, OfferedAuth::Password, false),
            (RemoteAuth::PasswordAndKey, OfferedAuth::Key, false),
            (
                RemoteAuth::PasswordAndKey,
                OfferedAuth::PasswordAndKey,
                true,
            ),
        ];
        for (required, offered, accepted) in cases {
            let plan = host(true, required, true).unwrap();
            assert_eq!(
                plan.decide_session("127.0.0.1", offered, 0).is_accepted(),
                accepted,
                "{required:?} vs {offered:?}"
            );
        }
        // Non-LAN plan accepts a public peer with key auth.
        let open = host(true, RemoteAuth::KeyOnly, false).unwrap();
        assert!(open
            .decide_session("203.0.113.7", OfferedAuth::Key, 0)
            .is_accepted());
    }

    // ------------------------------------------------ modem parser

    const MODEM_LIST: &str = "\
    /org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25
    /org/freedesktop/ModemManager1/Modem/1 [Sierra Wireless Inc.] EM7455 state=registered
";

    #[test]
    fn modem_list_form_parses() {
        let entries = parse_modem_inventory(MODEM_LIST).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].index, 0);
        assert_eq!(entries[0].manufacturer, "Quectel");
        assert_eq!(entries[0].model, "EC25");
        assert_eq!(entries[0].state, ModemState::Unknown);
        assert_eq!(entries[1].model, "EM7455");
        assert_eq!(entries[1].state, ModemState::Registered);
        assert_eq!(
            parse_modem_inventory("No modems were found\n").unwrap(),
            Vec::new()
        );
        assert_eq!(parse_modem_inventory("# none\n\n").unwrap(), Vec::new());
        assert_eq!(parse_modem_inventory("").unwrap(), Vec::new());
    }

    #[test]
    fn modem_block_form_parses_and_mixes() {
        let text = "\
# fixture
[modem 2]
path=/org/freedesktop/ModemManager1/Modem/2
manufacturer = Fibocom
model=L850-GL
state=connected
/org/freedesktop/ModemManager1/Modem/3 [Telit] LN940 state=searching
[modem 4]
path=/org/freedesktop/ModemManager1/Modem/4
manufacturer=Quectel
model=RM500Q
";
        let entries = parse_modem_inventory(text).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].state, ModemState::Connected);
        assert_eq!(entries[0].manufacturer, "Fibocom");
        assert_eq!(entries[1].state, ModemState::Searching);
        assert_eq!(entries[2].state, ModemState::Unknown);
        for state in [ModemState::Registered, ModemState::Connected] {
            assert!(state.can_dial());
            assert_eq!(ModemState::from_slug(state.slug()), Some(state));
        }
        assert!(!ModemState::Searching.can_dial());
        assert_eq!(ModemState::from_slug("ready"), None);
    }

    #[test]
    fn modem_parser_refusals() {
        let cases: &[&str] = &[
            // Unknown content.
            "hello\n",
            "Found 1 modems:\n",
            // Bad paths / indexes.
            "/org/freedesktop/ModemManager1/Modem/01 [Quectel] EC25\n",
            "/org/freedesktop/ModemManager1/Modem/10000 [Quectel] EC25\n",
            "/org/freedesktop/ModemManager1/Modem/x [Quectel] EC25\n",
            "/org/other/Modem/0 [Quectel] EC25\n",
            // Missing pieces.
            "/org/freedesktop/ModemManager1/Modem/0 Quectel EC25\n",
            "/org/freedesktop/ModemManager1/Modem/0 [] EC25\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel]\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] state=registered\n",
            // Bad state slug.
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25 state=ready\n",
            // Duplicate index across forms.
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\n\
             [modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\n",
            // Block problems: incomplete, unknown key, dup key,
            // header/path index mismatch, bad header.
            "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\nmanufacturer=Quectel\n",
            "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\nsignal=99\n",
            "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\nmodel=EC21\n",
            "[modem 1]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\n",
            "[modem]\npath=/org/freedesktop/ModemManager1/Modem/0\n",
            "state=registered\n",
            // No-modems line combined with content.
            "No modems were found\n/org/freedesktop/ModemManager1/Modem/0 [Q] M\n",
        ];
        for text in cases {
            assert!(
                parse_modem_inventory(text).is_err(),
                "must refuse: {text:?}"
            );
        }
        // Errors name the line.
        assert!(matches!(
            parse_modem_inventory("# ok\n\nbogus\n"),
            Err(ProbeError::MalformedLine { line: 3, .. })
        ));
    }

    #[test]
    fn modem_parser_bounds_and_hostile_input() {
        assert!(matches!(
            parse_modem_inventory(&"x".repeat(MAX_PROBE_TEXT_BYTES + 1)),
            Err(ProbeError::TextTooLong(_))
        ));
        let many_lines = "#\n".repeat(MAX_PROBE_LINES + 1);
        assert!(matches!(
            parse_modem_inventory(&many_lines),
            Err(ProbeError::TooManyLines(_))
        ));
        let long_line = format!("#{}\n", "x".repeat(MAX_PROBE_LINE_BYTES));
        assert!(matches!(
            parse_modem_inventory(&long_line),
            Err(ProbeError::LineTooLong { line: 1, .. })
        ));
        for hostile in [
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\u{7}\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\rX\n",
            "[modem 0]\nmanufacturer=Que\u{1b}ctel\n",
        ] {
            assert!(
                matches!(
                    parse_modem_inventory(hostile),
                    Err(ProbeError::ControlCharacter { .. })
                ),
                "{hostile:?}"
            );
        }
        // CRLF and tabs are fine.
        let crlf = "/org/freedesktop/ModemManager1/Modem/0\t[Quectel]\tEC25\r\n";
        assert_eq!(parse_modem_inventory(crlf).unwrap().len(), 1);
        // Overlong manufacturer / model refused.
        let long_field = "M".repeat(MAX_MODEM_FIELD_LEN + 1);
        let text = format!("/org/freedesktop/ModemManager1/Modem/0 [{long_field}] EC25\n");
        assert!(parse_modem_inventory(&text).is_err());
        let text = format!("/org/freedesktop/ModemManager1/Modem/0 [Quectel] {long_field}\n");
        assert!(parse_modem_inventory(&text).is_err());
        // Entry cap.
        let mut text = String::new();
        for i in 0..=MAX_MODEM_ENTRIES {
            text.push_str(&format!(
                "/org/freedesktop/ModemManager1/Modem/{i} [Quectel] EC25\n"
            ));
        }
        assert!(matches!(
            parse_modem_inventory(&text),
            Err(ProbeError::TooManyEntries { .. })
        ));
    }

    // ------------------------------------------------ dial plan

    fn registered_modem() -> ModemEntry {
        ModemEntry {
            index: 0,
            path: format!("{MODEM_PATH_PREFIX}0"),
            manufacturer: "Quectel".into(),
            model: "EC25".into(),
            state: ModemState::Registered,
        }
    }

    #[test]
    fn dial_plan_normalizes_numbers() {
        let modem = registered_modem();
        for (raw, normalized) in [
            ("+1 (415) 555-0132", "+14155550132"),
            ("415-555-0132", "4155550132"),
            ("+44 20 7946 0958", "+442079460958"),
            ("(415) 555 0132", "4155550132"),
            ("112", "112"),
            ("+81-3-0000-0000", "+81300000000"),
            ("020 7946 0958", "02079460958"),
        ] {
            let plan = plan_dial(&modem, raw).unwrap();
            assert_eq!(plan.normalized_number, normalized, "{raw}");
            assert_eq!(plan.modem_index, 0);
            assert_eq!(plan.modem_state, ModemState::Registered);
        }
        let mut connected = registered_modem();
        connected.state = ModemState::Connected;
        assert!(plan_dial(&connected, "112").is_ok());
    }

    #[test]
    fn dial_plan_refuses_bad_numbers() {
        let modem = registered_modem();
        for raw in [
            "",
            "+",
            "12",
            "+1234567890123456", // 16 digits
            "+0123456789",       // international leading zero
            "415-CALL-NOW",
            "*#06#",
            "+1+4155550132",
            "415 555 0132 x9",
            " 4155550132",
            "4155550132 ",
            "-4155550132",
            "4155550132-",
            "415--5550132",
            "415 - 5550132",
            "(415 555-0132",
            "415) 555-0132",
            "() 5550132",
            "(415) (555) 0132",
            "+ 4155550132",
            "415.555.0132",
            "415/5550132",
            "4155550132\n",
            "4155550132\u{7}",
            "４１５５５５０１３２", // full-width digits are not digits here
        ] {
            assert!(
                matches!(
                    plan_dial(&modem, raw),
                    Err(ProbeError::InvalidPhoneNumber(_))
                ),
                "must refuse {raw:?}"
            );
        }
        let oversize = "1".repeat(MAX_PHONE_NUMBER_LEN + 1);
        assert!(plan_dial(&modem, &oversize).is_err());
    }

    #[test]
    fn dial_plan_refuses_unready_or_invalid_modem() {
        for state in [
            ModemState::Unknown,
            ModemState::Initializing,
            ModemState::Locked,
            ModemState::Disabled,
            ModemState::Enabling,
            ModemState::Enabled,
            ModemState::Searching,
            ModemState::Connecting,
            ModemState::Disconnecting,
            ModemState::Failed,
        ] {
            let mut modem = registered_modem();
            modem.state = state;
            assert_eq!(
                plan_dial(&modem, "112"),
                Err(ProbeError::ModemNotReady { state }),
                "{state:?}"
            );
        }
        // Hand-built inconsistent entry is re-validated.
        let mut modem = registered_modem();
        modem.path = format!("{MODEM_PATH_PREFIX}7");
        assert!(matches!(
            plan_dial(&modem, "112"),
            Err(ProbeError::InvalidModemEntry(_))
        ));
        // Number errors win over state errors (documented order).
        let mut modem = registered_modem();
        modem.state = ModemState::Disabled;
        assert!(matches!(
            plan_dial(&modem, "call me"),
            Err(ProbeError::InvalidPhoneNumber(_))
        ));
    }

    // ------------------------------------------------ voice parser

    const VOICES: &str = "\
Pty Language       Age/Gender VoiceName       File                 Other Languages
 5  en              --/M      English         gmw/en
 5  en-US           --/M      English (America) gmw/en-US
 5  en+f3           --/F      English         gmw/en+f3
 5  af              --/M      Afrikaans       gmw/af               (nl 5)(de 7)
 9  es-419          12/F      Spanish (Latin America) roa/es-419
";

    #[test]
    fn voice_inventory_parses() {
        let voices = parse_voice_inventory(VOICES).unwrap();
        assert_eq!(voices.len(), 5);
        assert_eq!(voices[0].language, "en");
        assert_eq!(voices[0].name, "English");
        assert_eq!(voices[0].variant, None);
        assert_eq!(voices[1].language, "en-US");
        assert_eq!(voices[1].name, "English (America)");
        assert_eq!(voices[2].variant.as_deref(), Some("f3"));
        assert_eq!(voices[2].voice_id(), "en+f3");
        assert_eq!(voices[4].language, "es-419");
        assert_eq!(voices[4].name, "Spanish (Latin America)");
        // Header optional; comments and blanks ignored.
        assert_eq!(
            parse_voice_inventory("# fixture\n\n 5 en --/M English gmw/en\n")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(parse_voice_inventory("").unwrap(), Vec::new());
        // Variant named only in the file column is picked up.
        let voices = parse_voice_inventory("5 en --/F English gmw/en+m2\n").unwrap();
        assert_eq!(voices[0].variant.as_deref(), Some("m2"));
    }

    #[test]
    fn voice_parser_refusals() {
        let cases: &[&str] = &[
            "5 en --/M English\n",                                  // no file column
            "5 en --/M gmw/en\n",                                   // no name token
            "x en --/M English gmw/en\n",                           // bad pty
            "100 en --/M English gmw/en\n",                         // pty overlong
            "5 EN --/M English gmw/en\n",                           // language case
            "5 e --/M English gmw/en\n",                            // language too short
            "5 en-us --/M English gmw/en\n",                        // region case
            "5 en_US --/M English gmw/en\n",                        // underscore tag
            "5 en --/X English gmw/en\n",                           // bad gender
            "5 en 1/M English gmw/en\n",                            // bad age shape
            "5 en --/M English /gmw/en\n",                          // absolute file
            "5 en --/M English gmw/../en\n",                        // dotdot file
            "5 en --/M English gmw//en\n",                          // empty component
            "5 en+F3 --/F English gmw/en+F3\n",                     // variant case
            "5 en+f3 --/F English gmw/en+m1\n",                     // variant disagreement
            "5 en --/M English gmw/en\n5 en --/M English gmw/en\n", // duplicate
            "Pty Language Age/Gender VoiceName File\n\
             Pty Language Age/Gender VoiceName File\n", // double header
            "5 en --/M English gmw/en\nPty Language Age/Gender VoiceName File\n",
            "garbage line here\n",
        ];
        for text in cases {
            assert!(
                parse_voice_inventory(text).is_err(),
                "must refuse: {text:?}"
            );
        }
        assert!(matches!(
            parse_voice_inventory("5 en --/M English gmw/en\nbogus\n"),
            Err(ProbeError::MalformedLine { line: 2, .. })
        ));
    }

    #[test]
    fn voice_parser_bounds_and_hostile_input() {
        assert!(matches!(
            parse_voice_inventory(&"x".repeat(MAX_PROBE_TEXT_BYTES + 1)),
            Err(ProbeError::TextTooLong(_))
        ));
        assert!(matches!(
            parse_voice_inventory(&"#\n".repeat(MAX_PROBE_LINES + 1)),
            Err(ProbeError::TooManyLines(_))
        ));
        let long_line = format!("5 en --/M {} gmw/en\n", "N".repeat(MAX_PROBE_LINE_BYTES));
        assert!(matches!(
            parse_voice_inventory(&long_line),
            Err(ProbeError::LineTooLong { line: 1, .. })
        ));
        assert!(matches!(
            parse_voice_inventory("5 en --/M English\u{1b}[31m gmw/en\n"),
            Err(ProbeError::ControlCharacter { line: 1 })
        ));
        // Overlong voice name refused even within line bounds.
        let long_name = format!("5 en --/M {} gmw/en\n", "N".repeat(MAX_VOICE_NAME_LEN + 1));
        assert!(parse_voice_inventory(&long_name).is_err());
        // Entry cap: distinct variants keep voice_ids unique.
        let mut text = String::new();
        for i in 0..=MAX_VOICE_ENTRIES {
            text.push_str(&format!("5 en+v{i} --/M Voice{i} gmw/en+v{i}\n"));
        }
        assert!(matches!(
            parse_voice_inventory(&text),
            Err(ProbeError::TooManyEntries { .. })
        ));
        // Tabs as column separators are fine.
        assert_eq!(
            parse_voice_inventory("5\ten\t--/M\tEnglish\tgmw/en\n")
                .unwrap()
                .len(),
            1
        );
    }

    // ------------------------------------------------ calibration

    #[test]
    fn calibration_plan_steps_and_phrases() {
        let voices = parse_voice_inventory(VOICES).unwrap();
        let plan = plan_speech_calibration(&voices, &voices[1], 175, 50).unwrap();
        assert_eq!(plan.rate_wpm, 175);
        assert_eq!(plan.pitch, 50);
        assert_eq!(plan.steps.len(), 5);
        assert!(matches!(
            &plan.steps[0],
            CalibrationStep::SelectVoice { voice } if voice.language == "en-US"
        ));
        assert_eq!(plan.steps[1], CalibrationStep::SetRateWpm(175));
        assert_eq!(plan.steps[2], CalibrationStep::SetPitch(50));
        match &plan.steps[3] {
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                voice_language,
                phrase,
                is_fallback,
            } => {
                assert_eq!(*phrase_language, "en");
                assert_eq!(voice_language, "en-US");
                assert!(phrase.contains("quick brown fox"));
                assert!(!is_fallback);
            }
            other => panic!("expected test phrase step, got {other:?}"),
        }
        assert_eq!(plan.steps[4], CalibrationStep::ConfirmIntelligibility);

        // Known non-English language gets its own phrase.
        let spanish = &voices[4];
        let plan = plan_speech_calibration(&voices, spanish, 160, 40).unwrap();
        match &plan.steps[3] {
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                is_fallback,
                ..
            } => {
                assert_eq!(*phrase_language, "es");
                assert!(!is_fallback);
            }
            other => panic!("expected test phrase step, got {other:?}"),
        }

        // Unknown language: English phrase, flagged fallback.
        let afrikaans = &voices[3];
        let plan = plan_speech_calibration(&voices, afrikaans, 160, 40).unwrap();
        match &plan.steps[3] {
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                voice_language,
                is_fallback,
                ..
            } => {
                assert_eq!(*phrase_language, "en");
                assert_eq!(voice_language, "af");
                assert!(*is_fallback);
            }
            other => panic!("expected test phrase step, got {other:?}"),
        }
    }

    #[test]
    fn calibration_refusals() {
        let voices = parse_voice_inventory(VOICES).unwrap();
        let selected = voices[0].clone();
        assert_eq!(
            plan_speech_calibration(&[], &selected, 175, 50),
            Err(ProbeError::EmptyVoiceInventory)
        );
        let stranger = VoiceEntry {
            language: "en".into(),
            name: "Not Installed".into(),
            variant: None,
        };
        assert!(matches!(
            plan_speech_calibration(&voices, &stranger, 175, 50),
            Err(ProbeError::UnknownVoice(_))
        ));
        // Same language/name, different variant: still unknown.
        let mut wrong_variant = selected.clone();
        wrong_variant.variant = Some("f9".into());
        assert!(matches!(
            plan_speech_calibration(&voices, &wrong_variant, 175, 50),
            Err(ProbeError::UnknownVoice(_))
        ));
        for rate in [0, MIN_SPEECH_RATE_WPM - 1, MAX_SPEECH_RATE_WPM + 1] {
            assert_eq!(
                plan_speech_calibration(&voices, &selected, rate, 50),
                Err(ProbeError::InvalidRateWpm(rate))
            );
        }
        for pitch in [MAX_SPEECH_PITCH + 1, u16::MAX] {
            assert_eq!(
                plan_speech_calibration(&voices, &selected, 175, pitch),
                Err(ProbeError::InvalidPitch(pitch))
            );
        }
        // Range edges accepted.
        assert!(
            plan_speech_calibration(&voices, &selected, MIN_SPEECH_RATE_WPM, MIN_SPEECH_PITCH)
                .is_ok()
        );
        assert!(
            plan_speech_calibration(&voices, &selected, MAX_SPEECH_RATE_WPM, MAX_SPEECH_PITCH)
                .is_ok()
        );
        // Hand-built invalid/duplicate inventories are checked.
        let bad = vec![VoiceEntry {
            language: "EN".into(),
            name: "English".into(),
            variant: None,
        }];
        assert!(matches!(
            plan_speech_calibration(&bad, &bad[0], 175, 50),
            Err(ProbeError::InvalidVoiceEntry(_))
        ));
        let dup = vec![selected.clone(), selected.clone()];
        assert!(matches!(
            plan_speech_calibration(&dup, &selected, 175, 50),
            Err(ProbeError::DuplicateEntry { .. })
        ));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    #[test]
    fn proof15_forged_remote_host_plan_password_beyond_lan_refused() {
        // RemoteHostPlan's fields are pub, so a caller can forge a
        // plan from_config would refuse (password-only auth with
        // allow_lan_only=false). decide_session must re-check that
        // invariant itself and refuse a public peer.
        let forged = RemoteHostPlan {
            config: RemoteHostConfig {
                enabled: true,
                port: DEFAULT_REMOTE_HOST_PORT,
                auth: RemoteAuth::Password,
                allow_lan_only: false,
                max_sessions: 4,
            },
            warnings: Vec::new(),
        };
        let decision = forged.decide_session("8.8.8.8", OfferedAuth::Password, 0);
        assert!(
            matches!(decision, SessionDecision::Refuse { .. }),
            "forged password-only beyond-LAN plan accepted public peer: {decision:?}"
        );
    }

    #[test]
    fn proof15_voice_inventory_duplicate_id_and_bidi_name_refused() {
        // Two rows with the same voice_id ("en") but different
        // names are an ambiguous inventory, not two voices.
        let dup = " 5 en --/M English gmw/en\n 5 en --/M English Evil gmw/en\n";
        assert!(
            parse_voice_inventory(dup).is_err(),
            "duplicate voice_id with different names accepted: {:?}",
            parse_voice_inventory(dup)
        );
        // A bidi override in a voice name is a display spoof and
        // must be refused like other invisible format characters.
        let bidi = " 5 en --/M Eng\u{202e}lish gmw/en\n";
        assert!(
            parse_voice_inventory(bidi).is_err(),
            "bidi-spoof voice name accepted: {:?}",
            parse_voice_inventory(bidi)
        );
    }
}
