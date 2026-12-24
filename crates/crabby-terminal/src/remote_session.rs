//! Roaming remote-session planning: mosh / Eternal Terminal /
//! ssh+multiplexer (Leap-10).
//!
//! `ssh_config.rs` (Leap-9) resolves *how to reach* a host over
//! SSH, but the sessions people actually live in on flaky links
//! are roaming ones: mosh (UDP, predictive echo, survives IP
//! changes), Eternal Terminal (TCP reconnect with replay), or
//! plain ssh into tmux/screen. Each has different failure modes,
//! port/firewall needs, and honesty requirements — mosh cannot
//! forward agents or X11, prediction must never echo into a
//! password prompt, UDP ranges get firewalled — and none of that
//! was modelled, so a UI could only offer a bare command string.
//!
//! This module plans, never connects:
//!
//! - [`parse_target`]: `[user@]host[:port]` with flag-injection
//!   and shell-metacharacter refusal (targets end up in argv).
//! - [`plan_session`]: transport choice from link facts
//!   (UDP allowed? roaming needed? agent forwarding needed?),
//!   the exact argv a host *would* run, environment to set,
//!   firewall notes, and risk warnings. Argv is data; nothing
//!   here executes, spawns, or opens a socket.
//! - [`parse_mosh_connect`]: the `MOSH CONNECT <port> <key>`
//!   line mosh-server prints. The key is a session secret: it is
//!   validated, stored, and *redacted* in `Debug`, summaries and
//!   errors — it must never reach a log or an agent audit.
//! - [`SessionTracker`]: connection state machine
//!   (connecting/connected/degraded/suspended/reconnecting)
//!   with caller-supplied time, RTT smoothing, liveness
//!   assessment, and a deterministic capped reconnect backoff
//!   (seeded jitter, so tests and post-mortems agree).
//! - [`prediction_advice`]: when predictive echo is safe
//!   (normal shell prompt) vs must be off (password/no-echo,
//!   alternate screen, high RTT) — the rule mosh leaves to
//!   heuristics, stated explicitly.

/// Hostname characters cap (DNS limit).
pub const MAX_HOST_CHARS: usize = 253;
/// Username cap.
pub const MAX_USER_CHARS: usize = 64;
/// mosh UDP port range defaults (mosh-server scans upward).
pub const MOSH_PORT_FIRST: u16 = 60001;
pub const MOSH_PORT_LAST: u16 = 60999;
/// Eternal Terminal default port.
pub const ET_DEFAULT_PORT: u16 = 2022;
/// Reconnect backoff bounds.
pub const BACKOFF_BASE_MS: u64 = 500;
pub const BACKOFF_CAP_MS: u64 = 60_000;
/// Silence after which a connected session reads as degraded,
/// then suspended (caller-supplied clock).
pub const DEGRADED_AFTER_MS: u64 = 10_000;
pub const SUSPENDED_AFTER_MS: u64 = 60_000;

/// A validated `[user@]host[:port]` target. `port` is the
/// **SSH** port (mosh/ssh spend it that way); it is not an
/// Eternal Terminal server port. Fields are public for
/// inspection, so [`plan_session`] revalidates before
/// putting any of them in argv.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteTarget {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

fn user_ok(user: &str) -> bool {
    !user.is_empty()
        && user.chars().count() <= MAX_USER_CHARS
        && !user.starts_with('-')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn host_ok(host: &str) -> bool {
    if host.is_empty() || host.chars().count() > MAX_HOST_CHARS || host.starts_with('-') {
        return false;
    }
    // IPv6 literal in brackets, or a DNS/ssh-alias name. Shell
    // metacharacters, whitespace and controls are refused: the
    // host lands in argv and in firewall notes.
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        // proof21: a real IPv6 literal (optional %zone), not
        // a charset check: [:], [%], [12345::] parsed ready.
        let addr = match inner.split_once('%') {
            Some((addr, zone)) => {
                if zone.is_empty()
                    || !zone
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
                {
                    return false;
                }
                addr
            }
            None => inner,
        };
        return addr.parse::<std::net::Ipv6Addr>().is_ok();
    }
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && !host.starts_with('.')
        && !host.contains("..")
}

/// Parse `[user@]host[:port]`. A bare IPv6 literal without
/// brackets is refused as ambiguous with the port separator —
/// guessing here connects to the wrong place.
pub fn parse_target(text: &str) -> Result<RemoteTarget, String> {
    let text = text.trim();
    if text.is_empty() || text.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("target is empty or contains whitespace/controls".into());
    }
    let (user, rest) = match text.split_once('@') {
        Some((user, rest)) => {
            if !user_ok(user) {
                return Err("implausible user".into());
            }
            (Some(user.to_string()), rest)
        }
        None => (None, text),
    };
    let (host, port) = if rest.starts_with('[') {
        match rest.split_once(']') {
            Some((host, tail)) => {
                let host = format!("{host}]");
                if tail.is_empty() {
                    (host, None)
                } else if let Some(port) = tail.strip_prefix(':') {
                    (host, Some(parse_port(port)?))
                } else {
                    return Err("trailing garbage after IPv6 host".into());
                }
            }
            None => return Err("unterminated IPv6 literal".into()),
        }
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => {
                (host.to_string(), Some(parse_port(port)?))
            }
            Some(_) => {
                return Err("bare IPv6 target must use [brackets]".into());
            }
            None => (rest.to_string(), None),
        }
    };
    if !host_ok(&host) {
        return Err("implausible host".into());
    }
    Ok(RemoteTarget { user, host, port })
}

fn parse_port(text: &str) -> Result<u16, String> {
    // Canonical decimal only: `+22`/`022` are not spellings
    // a target or MOSH CONNECT line carries (proof 14).
    if text.is_empty()
        || text.len() > 5
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err("bad port".to_string());
    }
    let port: u32 = text.parse().map_err(|_| "bad port".to_string())?;
    if port == 0 || port > 65535 {
        return Err(format!("port out of range: {port}"));
    }
    Ok(port as u16)
}

impl RemoteTarget {
    /// `user@host` (or bare host) for argv; port travels
    /// separately so it can never be re-parsed as a flag.
    pub fn destination(&self) -> String {
        match &self.user {
            Some(user) => format!("{user}@{}", self.host),
            None => self.host.clone(),
        }
    }
    pub fn is_loopback(&self) -> bool {
        matches!(
            self.host.as_str(),
            "localhost" | "127.0.0.1" | "[::1]" | "::1"
        )
    }
}

/// Roaming transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Mosh,
    EternalTerminal,
    /// ssh into a multiplexer (tmux/screen) — survives drops by
    /// reattaching, not by roaming.
    SshMux,
    /// Plain ssh; dies with the link.
    Ssh,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Transport::Mosh => "mosh",
            Transport::EternalTerminal => "eternal-terminal",
            Transport::SshMux => "ssh+mux",
            Transport::Ssh => "ssh",
        }
    }
    pub fn roams(self) -> bool {
        matches!(self, Transport::Mosh | Transport::EternalTerminal)
    }
    pub fn needs_udp(self) -> bool {
        matches!(self, Transport::Mosh)
    }
}

/// mosh predictive-echo mode (`--predict=`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Prediction {
    #[default]
    Adaptive,
    Always,
    Never,
    Experimental,
}

impl Prediction {
    pub fn flag(self) -> &'static str {
        match self {
            Prediction::Adaptive => "adaptive",
            Prediction::Always => "always",
            Prediction::Never => "never",
            Prediction::Experimental => "experimental",
        }
    }
}

/// Link/session facts the caller knows; planning is a pure
/// function of these plus the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkFacts {
    pub udp_allowed: bool,
    pub roaming_needed: bool,
    pub agent_forwarding_needed: bool,
    pub x11_needed: bool,
    /// Multiplexer session name for SshMux (`None` = default).
    pub mux_session: Option<String>,
    pub prediction: Prediction,
    /// `TERM` to advertise remotely; validated, never raw env.
    pub term: String,
    /// UTF-8 locale available locally (mosh requires one).
    pub utf8_locale: bool,
}

impl Default for LinkFacts {
    fn default() -> Self {
        LinkFacts {
            udp_allowed: true,
            roaming_needed: true,
            agent_forwarding_needed: false,
            x11_needed: false,
            mux_session: None,
            prediction: Prediction::Adaptive,
            term: "xterm-256color".into(),
            utf8_locale: true,
        }
    }
}

/// A planned (never executed) remote session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionPlan {
    pub transport: Transport,
    /// Exact argv a host would run. Data only.
    pub argv: Vec<String>,
    /// Environment pairs to set for the client process.
    pub env: Vec<(String, String)>,
    /// Firewall / network requirements in plain language.
    pub network_notes: Vec<String>,
    pub warnings: Vec<String>,
    /// Transports that were considered and why they lost.
    pub rejected: Vec<(Transport, String)>,
}

fn mux_session_ok(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 64
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Choose a transport and build its plan. Hard requirements
/// (agent/X11 forwarding) beat roaming preference; a blocked
/// UDP path falls back with the reason recorded, never silently.
pub fn plan_session(target: &RemoteTarget, facts: &LinkFacts) -> Result<SessionPlan, String> {
    // Revalidate: fields are public, and a hand-built target
    // must not put a flag injection (`-oProxyCommand=…`)
    // into argv — Eternal Terminal's argv has no `--`
    // guard here, and the others should not need theirs.
    if target.user.as_deref().is_some_and(|u| !user_ok(u))
        || !host_ok(&target.host)
        || target.port == Some(0)
    {
        return Err("implausible remote target".into());
    }
    if !crate::capabilities::is_sane_term(&facts.term) {
        return Err("implausible TERM".into());
    }
    if let Some(session) = &facts.mux_session {
        if !mux_session_ok(session) {
            return Err("implausible mux session name".into());
        }
    }
    let mut rejected: Vec<(Transport, String)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let transport = if facts.agent_forwarding_needed || facts.x11_needed {
        let need = if facts.agent_forwarding_needed {
            "agent forwarding"
        } else {
            "X11 forwarding"
        };
        rejected.push((Transport::Mosh, format!("mosh cannot do {need}")));
        rejected.push((
            Transport::EternalTerminal,
            format!("eternal-terminal cannot do {need}"),
        ));
        if facts.roaming_needed {
            Transport::SshMux
        } else {
            Transport::Ssh
        }
    } else if facts.roaming_needed && facts.udp_allowed && facts.utf8_locale {
        Transport::Mosh
    } else if facts.roaming_needed && target.port.is_some_and(|p| p != 22) {
        // target.port is the SSH port. Eternal Terminal's
        // --port is the etserver port, and this planner has
        // no field for a custom etserver port or for ET's
        // SSH-handshake port: spending one as the other
        // connects to the wrong service. Fall back to
        // ssh+mux, which spends the port correctly, and
        // record why ET lost.
        if !facts.udp_allowed {
            rejected.push((Transport::Mosh, "UDP appears blocked".into()));
        }
        if !facts.utf8_locale {
            rejected.push((Transport::Mosh, "mosh requires a UTF-8 locale".into()));
        }
        rejected.push((
            Transport::EternalTerminal,
            "custom SSH port cannot be expressed as an Eternal Terminal port".into(),
        ));
        Transport::SshMux
    } else if facts.roaming_needed {
        if !facts.udp_allowed {
            rejected.push((Transport::Mosh, "UDP appears blocked".into()));
        }
        if !facts.utf8_locale {
            rejected.push((Transport::Mosh, "mosh requires a UTF-8 locale".into()));
        }
        Transport::EternalTerminal
    } else {
        Transport::Ssh
    };

    let destination = target.destination();
    let (argv, network_notes) = match transport {
        Transport::Mosh => {
            let mut argv = vec![
                "mosh".to_string(),
                format!("--predict={}", facts.prediction.flag()),
            ];
            if let Some(port) = target.port {
                argv.push(format!("--ssh=ssh -p {port}"));
            }
            argv.push("--".into());
            argv.push(destination);
            (
                argv,
                vec![format!(
                    "UDP {MOSH_PORT_FIRST}-{MOSH_PORT_LAST} to the host must be reachable; \
                     the initial SSH handshake uses TCP"
                )],
            )
        }
        Transport::EternalTerminal => {
            // No --port: target.port is the SSH port, not
            // the etserver port (a custom SSH port already
            // fell back above; port 22 is the default
            // handshake). The etserver stays on its default.
            let argv = vec!["et".to_string(), destination];
            (
                argv,
                vec![format!(
                    "TCP {ET_DEFAULT_PORT} (etserver) plus SSH for the initial handshake"
                )],
            )
        }
        Transport::SshMux => {
            let session = facts.mux_session.as_deref().unwrap_or("main");
            let mut argv = vec!["ssh".to_string(), "-t".into()];
            if facts.agent_forwarding_needed {
                argv.push("-A".into());
                warnings.push(
                    "agent forwarding lets the remote host use your keys while connected".into(),
                );
            }
            if facts.x11_needed {
                argv.push("-X".into());
            }
            if let Some(port) = target.port {
                argv.push("-p".into());
                argv.push(port.to_string());
            }
            argv.push("--".into());
            argv.push(destination);
            // Remote command as separate argv words after the
            // destination: attach-or-create, never a shell string
            // assembled from unvalidated pieces (session name was
            // validated above).
            argv.push("tmux".into());
            argv.push("new-session".into());
            argv.push("-A".into());
            argv.push("-s".into());
            argv.push(session.to_string());
            (
                argv,
                vec!["TCP (SSH) only; session survives drops inside tmux".into()],
            )
        }
        Transport::Ssh => {
            let mut argv = vec!["ssh".to_string()];
            if facts.agent_forwarding_needed {
                argv.push("-A".into());
                warnings.push(
                    "agent forwarding lets the remote host use your keys while connected".into(),
                );
            }
            if facts.x11_needed {
                argv.push("-X".into());
            }
            if let Some(port) = target.port {
                argv.push("-p".into());
                argv.push(port.to_string());
            }
            argv.push("--".into());
            argv.push(destination);
            (
                argv,
                vec!["TCP (SSH) only; a dropped link ends the session".into()],
            )
        }
    };
    if transport == Transport::Mosh && facts.prediction == Prediction::Always {
        warnings.push(
            "predict=always echoes speculatively even at no-echo prompts in some builds; \
             prefer adaptive"
                .into(),
        );
    }
    if target.is_loopback() && transport.roams() {
        warnings.push("roaming transport to loopback is unnecessary overhead".into());
    }
    Ok(SessionPlan {
        transport,
        argv,
        env: vec![("TERM".into(), facts.term.clone())],
        network_notes,
        warnings,
        rejected,
    })
}

/// Parsed `MOSH CONNECT` line. The key is a secret: `Debug`
/// redacts it, and no summary in this module includes it.
#[derive(Clone, PartialEq, Eq)]
pub struct MoshConnect {
    pub port: u16,
    key: String,
}

impl std::fmt::Debug for MoshConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoshConnect")
            .field("port", &self.port)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl MoshConnect {
    /// The key, for the one caller that hands it to mosh-client
    /// via environment. Never log the return value.
    pub fn key_for_client(&self) -> &str {
        &self.key
    }
    pub fn env_pair(&self) -> (String, String) {
        ("MOSH_KEY".into(), self.key.clone())
    }
}

/// Parse `MOSH CONNECT <port> <base64-key>` exactly as
/// mosh-server prints it (possibly among other lines — pass the
/// single line). Port must be in the mosh UDP range; the key
/// must be plausible base64 of the right length.
pub fn parse_mosh_connect(line: &str) -> Result<MoshConnect, String> {
    let mut parts = line.trim().split_whitespace();
    if parts.next() != Some("MOSH") || parts.next() != Some("CONNECT") {
        return Err("not a MOSH CONNECT line".into());
    }
    let port_text = parts.next().ok_or("MOSH CONNECT missing port")?;
    let port = parse_port(port_text)?;
    if !(MOSH_PORT_FIRST..=MOSH_PORT_LAST).contains(&port) {
        return Err(format!(
            "mosh port {port} outside {MOSH_PORT_FIRST}-{MOSH_PORT_LAST}"
        ));
    }
    let key = parts.next().ok_or("MOSH CONNECT missing key")?;
    if parts.next().is_some() {
        return Err("trailing data after MOSH CONNECT key".into());
    }
    // 128-bit key, base64: 22 chars + optional padding.
    // Padding only trails (at most two), and a key that is
    // all padding is not a key (proof 14).
    let padding = key.len() - key.trim_end_matches('=').len();
    let key_ok = (22..=24).contains(&key.len())
        && padding <= 2
        && key.len() - padding >= 22
        // Padding only trails: an internal '=' is not a
        // base64 key spelling (proof25).
        && !key[..key.len() - padding].contains('=')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
    if !key_ok {
        // Never echo the candidate key back in an error.
        return Err("MOSH CONNECT key is malformed".into());
    }
    Ok(MoshConnect {
        port,
        key: key.to_string(),
    })
}

/// Connection lifecycle states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SessionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    /// Connected but silent past the degraded threshold.
    Degraded,
    /// Silent long enough that the peer may be gone; mosh keeps
    /// the session, ssh+mux keeps it in tmux, plain ssh is dead.
    Suspended,
    Reconnecting,
    Failed,
}

impl SessionState {
    pub fn name(self) -> &'static str {
        match self {
            SessionState::Disconnected => "disconnected",
            SessionState::Connecting => "connecting",
            SessionState::Connected => "connected",
            SessionState::Degraded => "degraded",
            SessionState::Suspended => "suspended",
            SessionState::Reconnecting => "reconnecting",
            SessionState::Failed => "failed",
        }
    }
}

/// Tracks one roaming session's health. Time is caller-supplied
/// milliseconds (monotonic), like the rest of the crate.
#[derive(Clone, Debug)]
pub struct SessionTracker {
    pub transport: Transport,
    state: SessionState,
    last_seen_ms: Option<u64>,
    rtt_ewma_ms: Option<u64>,
    reconnect_attempts: u32,
    roam_count: u32,
}

impl SessionTracker {
    pub fn new(transport: Transport) -> Self {
        SessionTracker {
            transport,
            state: SessionState::Disconnected,
            last_seen_ms: None,
            rtt_ewma_ms: None,
            reconnect_attempts: 0,
            roam_count: 0,
        }
    }
    pub fn state(&self) -> SessionState {
        self.state
    }
    pub fn begin_connect(&mut self) {
        self.state = SessionState::Connecting;
    }
    pub fn on_connected(&mut self, now_ms: u64) {
        self.state = SessionState::Connected;
        self.last_seen_ms = Some(now_ms);
        self.reconnect_attempts = 0;
    }
    /// A packet/frame arrived; optionally with an RTT sample.
    pub fn on_activity(&mut self, now_ms: u64, rtt_ms: Option<u64>) {
        self.last_seen_ms = Some(now_ms);
        if matches!(
            self.state,
            SessionState::Degraded | SessionState::Suspended | SessionState::Reconnecting
        ) {
            self.state = SessionState::Connected;
            self.reconnect_attempts = 0;
        }
        if let Some(sample) = rtt_ms {
            let sample = sample.min(60_000);
            self.rtt_ewma_ms = Some(match self.rtt_ewma_ms {
                // EWMA, alpha 1/4, integer arithmetic.
                Some(prev) => (prev * 3 + sample) / 4,
                None => sample,
            });
        }
    }
    /// Local IP/interface changed (Wi-Fi hop, VPN up/down).
    pub fn on_roam(&mut self) {
        self.roam_count = self.roam_count.saturating_add(1);
        if self.state == SessionState::Connected {
            self.state = if self.transport.roams() {
                SessionState::Degraded
            } else {
                SessionState::Reconnecting
            };
        }
    }
    pub fn on_disconnect(&mut self, clean: bool) {
        self.state = if clean {
            SessionState::Disconnected
        } else if self.transport.roams() || self.transport == Transport::SshMux {
            SessionState::Reconnecting
        } else {
            SessionState::Failed
        };
    }
    /// Reassess silence-based state at `now_ms`.
    pub fn tick(&mut self, now_ms: u64) -> SessionState {
        if let Some(last) = self.last_seen_ms {
            let silent = now_ms.saturating_sub(last);
            match self.state {
                SessionState::Connected if silent > SUSPENDED_AFTER_MS => {
                    self.state = SessionState::Suspended;
                }
                SessionState::Connected if silent > DEGRADED_AFTER_MS => {
                    self.state = SessionState::Degraded;
                }
                SessionState::Degraded if silent > SUSPENDED_AFTER_MS => {
                    self.state = SessionState::Suspended;
                }
                _ => {}
            }
        }
        self.state
    }
    pub fn rtt_ms(&self) -> Option<u64> {
        self.rtt_ewma_ms
    }
    pub fn roam_count(&self) -> u32 {
        self.roam_count
    }
    /// Delay before reconnect attempt `attempt` (0-based):
    /// exponential from [`BACKOFF_BASE_MS`], capped, with
    /// deterministic jitter derived from `seed` so a fleet of
    /// clients does not reconnect in lockstep and tests are
    /// reproducible. Roaming transports reconnect sooner (the
    /// session still exists server-side).
    pub fn backoff_ms(&self, attempt: u32, seed: u64) -> u64 {
        let shift = attempt.min(10);
        let base = BACKOFF_BASE_MS
            .saturating_mul(1u64 << shift)
            .min(BACKOFF_CAP_MS);
        // SplitMix64-ish scramble of (seed, attempt).
        let mut z = seed ^ (u64::from(attempt) + 0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let jitter = z % (base / 2 + 1);
        let total = base / 2 + jitter;
        if self.transport.roams() {
            total / 2
        } else {
            total
        }
    }
    pub fn next_reconnect_delay_ms(&mut self, seed: u64) -> u64 {
        let delay = self.backoff_ms(self.reconnect_attempts, seed);
        self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);
        delay
    }
}

/// Terminal conditions that gate predictive echo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PredictionContext {
    /// Echo disabled by the tty (password prompt).
    pub no_echo: bool,
    pub alternate_screen: bool,
    pub rtt_ms: Option<u64>,
}

/// Should predictive echo be on right now, and why not if not?
/// The no-echo rule is absolute: speculatively echoing a
/// password — even underlined, even briefly — is a leak.
pub fn prediction_advice(mode: Prediction, ctx: &PredictionContext) -> (bool, &'static str) {
    if ctx.no_echo {
        return (false, "no-echo prompt (password); prediction must stay off");
    }
    match mode {
        Prediction::Never => (false, "prediction disabled by user"),
        Prediction::Always => (true, "prediction forced on"),
        Prediction::Adaptive | Prediction::Experimental => {
            if ctx.alternate_screen {
                return (false, "alternate screen; predictions would corrupt redraws");
            }
            match ctx.rtt_ms {
                Some(rtt) if rtt < 30 => (false, "link is fast; prediction adds no value"),
                Some(_) => (true, "latency high enough for prediction to help"),
                None => (true, "latency unknown; adaptive prediction on"),
            }
        }
    }
}

/// Content-light summary: transport and shape, never the key,
/// and the host only as the caller supplied it (targets are
/// user-chosen, not program output).
pub fn summary(plan: &SessionPlan) -> String {
    let mut out = format!(
        "remote plan: {} via {} argv word(s), {} network note(s), {} rejected alternative(s)",
        plan.transport.name(),
        plan.argv.len(),
        plan.network_notes.len(),
        plan.rejected.len()
    );
    // Forged warnings are sanitised and bounded
    // (proof15): this summary is a counts-only surface,
    // not an escape/bidi echo, and must not grow with
    // a forged warning list.
    for warning in plan.warnings.iter().take(8) {
        out.push_str("; warning: ");
        out.push_str(&crate::host_osc::sanitize_host_text(warning, 160));
    }
    if plan.warnings.len() > 8 {
        out.push_str(&format!("; +{} more warning(s)", plan.warnings.len() - 8));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        let t = parse_target("alice@host.example.com:2222").expect("target");
        assert_eq!(t.user.as_deref(), Some("alice"));
        assert_eq!(t.host, "host.example.com");
        assert_eq!(t.port, Some(2222));
        assert_eq!(t.destination(), "alice@host.example.com");
        let v6 = parse_target("[2001:db8::1]:22").expect("v6");
        assert_eq!(v6.port, Some(22));
        assert!(parse_target("host").expect("bare").port.is_none());
    }

    #[test]
    fn refuses_hostile_targets() {
        for bad in [
            "-oProxyCommand=evil",
            "host;rm -rf /",
            "user name@host",
            "host:0",
            "host:99999",
            "2001:db8::1",
            "@host",
            "host..example",
            "",
        ] {
            assert!(parse_target(bad).is_err(), "{bad:?} must refuse");
        }
    }

    #[test]
    fn plan_prefers_mosh_when_roaming() {
        let target = parse_target("alice@host.example.com").expect("t");
        let plan = plan_session(&target, &LinkFacts::default()).expect("plan");
        assert_eq!(plan.transport, Transport::Mosh);
        assert_eq!(plan.argv[0], "mosh");
        assert!(plan.argv.iter().any(|a| a == "--predict=adaptive"));
        assert!(plan.network_notes[0].contains("UDP"));
    }

    #[test]
    fn plan_falls_back_when_udp_blocked() {
        let target = parse_target("host.example.com").expect("t");
        let facts = LinkFacts {
            udp_allowed: false,
            ..Default::default()
        };
        let plan = plan_session(&target, &facts).expect("plan");
        assert_eq!(plan.transport, Transport::EternalTerminal);
        assert!(plan
            .rejected
            .iter()
            .any(|(t, why)| *t == Transport::Mosh && why.contains("UDP")));
    }

    #[test]
    fn forwarding_beats_roaming() {
        let target = parse_target("host.example.com").expect("t");
        let facts = LinkFacts {
            agent_forwarding_needed: true,
            mux_session: Some("work".into()),
            ..Default::default()
        };
        let plan = plan_session(&target, &facts).expect("plan");
        assert_eq!(plan.transport, Transport::SshMux);
        assert!(plan.argv.iter().any(|a| a == "-A"));
        assert!(plan.argv.iter().any(|a| a == "work"));
        assert!(plan.warnings.iter().any(|w| w.contains("agent forwarding")));
        // Hostile session name refused, not quoted-and-hoped.
        let bad = LinkFacts {
            mux_session: Some("x; reboot".into()),
            ..Default::default()
        };
        assert!(plan_session(&target, &bad).is_err());
    }

    #[test]
    fn mosh_connect_key_never_leaks() {
        let key = "abcdefghijklmnopqrstuv";
        let parsed = parse_mosh_connect(&format!("MOSH CONNECT 60001 {key}")).expect("parse");
        assert_eq!(parsed.port, 60001);
        assert_eq!(parsed.key_for_client(), key);
        let debug = format!("{parsed:?}");
        assert!(!debug.contains(key), "Debug must redact: {debug}");
        assert!(parse_mosh_connect("MOSH CONNECT 22 abcdefghijklmnopqrstuv").is_err());
        assert!(parse_mosh_connect("MOSH CONNECT 60001 short").is_err());
        let err = parse_mosh_connect("MOSH CONNECT 60001 !!!notbase64!!!").unwrap_err();
        assert!(!err.contains("notbase64"));
    }

    #[test]
    fn tracker_state_machine() {
        let mut tracker = SessionTracker::new(Transport::Mosh);
        tracker.begin_connect();
        tracker.on_connected(1_000);
        assert_eq!(tracker.tick(5_000), SessionState::Connected);
        assert_eq!(tracker.tick(20_000), SessionState::Degraded);
        assert_eq!(tracker.tick(120_000), SessionState::Suspended);
        tracker.on_activity(121_000, Some(80));
        assert_eq!(tracker.state(), SessionState::Connected);
        assert_eq!(tracker.rtt_ms(), Some(80));
        tracker.on_activity(122_000, Some(40));
        assert_eq!(tracker.rtt_ms(), Some(70));
        tracker.on_roam();
        assert_eq!(tracker.state(), SessionState::Degraded);
        assert_eq!(tracker.roam_count(), 1);
        tracker.on_disconnect(false);
        assert_eq!(tracker.state(), SessionState::Reconnecting);
    }

    #[test]
    fn plain_ssh_disconnect_is_terminal() {
        let mut tracker = SessionTracker::new(Transport::Ssh);
        tracker.on_connected(0);
        tracker.on_disconnect(false);
        assert_eq!(tracker.state(), SessionState::Failed);
        tracker.on_disconnect(true);
        assert_eq!(tracker.state(), SessionState::Disconnected);
    }

    #[test]
    fn backoff_is_capped_and_deterministic() {
        let tracker = SessionTracker::new(Transport::SshMux);
        assert_eq!(tracker.backoff_ms(3, 42), tracker.backoff_ms(3, 42));
        assert_ne!(tracker.backoff_ms(3, 42), tracker.backoff_ms(3, 43));
        for attempt in 0..30 {
            assert!(tracker.backoff_ms(attempt, 7) <= BACKOFF_CAP_MS);
        }
        let mosh = SessionTracker::new(Transport::Mosh);
        assert!(mosh.backoff_ms(2, 7) <= tracker.backoff_ms(2, 7));
    }

    #[test]
    fn prediction_rules() {
        let password = PredictionContext {
            no_echo: true,
            ..Default::default()
        };
        assert!(!prediction_advice(Prediction::Always, &password).0);
        let fast = PredictionContext {
            rtt_ms: Some(5),
            ..Default::default()
        };
        assert!(!prediction_advice(Prediction::Adaptive, &fast).0);
        let slow = PredictionContext {
            rtt_ms: Some(200),
            ..Default::default()
        };
        assert!(prediction_advice(Prediction::Adaptive, &slow).0);
        let alt = PredictionContext {
            alternate_screen: true,
            rtt_ms: Some(200),
            ..Default::default()
        };
        assert!(!prediction_advice(Prediction::Adaptive, &alt).0);
    }
}
