//! Crabby Firewall core: firewall status + rule model, parsers for the
//! real Linux backends (ufw / nftables / iptables), Windows Defender
//! Firewall via `netsh advfirewall` and macOS Application Firewall /
//! pf via `socketfilterfw` + `pfctl` (see `winmac`; cross-checked and
//! parser-tested, not yet run on real Windows/macOS hardware), gated
//! rule create/delete planning, search, and a semantic agent API
//! (list / get / actions with permissions and an audit log).
//!
//! Safety model, in one paragraph: reading is always allowed and never
//! fabricates state — if a backend binary is missing or the kernel
//! refuses (container without CAP_NET_ADMIN, no root, …) the snapshot
//! says so in plain words. Mutating anything is a two-step dance:
//! [`plan_create`] / [`plan_delete`] first produce a [`PlannedCommand`]
//! (exact argv, shown to the user), and [`execute_plan`] refuses to run
//! it without explicit confirmation. Privilege is never assumed: plans
//! that need root/admin say so, and execution goes through `pkexec`
//! when present instead of silently failing or pretending.
//!
//! No external dependencies; everything here is std + in-tree crates.

use std::collections::BTreeSet;

pub mod analysis;
pub mod bundle;
mod winmac;
use std::time::{SystemTime, UNIX_EPOCH};
pub use winmac::{
    parse_netsh_profiles, parse_netsh_rules, parse_pfctl_info, parse_socketfilterfw_apps,
    parse_socketfilterfw_state, snapshot_from_macos, snapshot_from_netsh, NetshProfile,
};

// ---------------------------------------------------------------- model

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Backend {
    Ufw,
    Nftables,
    Iptables,
    /// Windows Defender Firewall (netsh advfirewall).
    WindowsDefender,
    /// macOS Application Firewall + pf (socketfilterfw / pfctl).
    MacPf,
    None,
}

impl Backend {
    pub fn label(self) -> &'static str {
        match self {
            Backend::Ufw => "ufw",
            Backend::Nftables => "nftables",
            Backend::Iptables => "iptables",
            Backend::WindowsDefender => "Windows Defender Firewall",
            Backend::MacPf => "macOS pf",
            Backend::None => "none detected",
        }
    }
    /// True when this build can actually drive the backend on this OS.
    pub fn drivable_here(self) -> bool {
        match self {
            Backend::Ufw | Backend::Nftables | Backend::Iptables => cfg!(target_os = "linux"),
            Backend::WindowsDefender => cfg!(target_os = "windows"),
            Backend::MacPf => cfg!(target_os = "macos"),
            Backend::None => false,
        }
    }
}

/// Network profile. Linux backends have no OS profile concept, so the
/// profile is a Crabby-side preset (default policies + which rules are
/// suggested); Windows maps Home→Private, Public→Public natively.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    Home,
    Public,
    All,
}

impl Profile {
    pub fn label(self) -> &'static str {
        match self {
            Profile::Home => "Home",
            Profile::Public => "Public",
            Profile::All => "All profiles",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            Profile::Home => "Trusted network: discoverable, file/printer sharing may be allowed",
            Profile::Public => "Untrusted network: inbound blocked by default, no discovery",
            Profile::All => "Applies on every network",
        }
    }
    /// Suggested default inbound policy for the profile.
    pub fn default_inbound(self) -> Action {
        Action::Block
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Inbound,
    Outbound,
    Forward,
}

impl Direction {
    pub fn label(self) -> &'static str {
        match self {
            Direction::Inbound => "Inbound",
            Direction::Outbound => "Outbound",
            Direction::Forward => "Forward",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Allow,
    Block,
    /// ufw LIMIT / nft limit: allow but rate-limit (brute-force guard).
    Limit,
    Log,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Allow => "Allow",
            Action::Block => "Block",
            Action::Limit => "Limit",
            Action::Log => "Log",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
    TcpUdp,
    Icmp,
    Any,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::TcpUdp => "TCP+UDP",
            Protocol::Icmp => "ICMP",
            Protocol::Any => "Any",
        }
    }
    pub fn parse(s: &str) -> Option<Protocol> {
        if s.len() > 16 {
            return None;
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Protocol::Tcp),
            "udp" => Some(Protocol::Udp),
            "tcp+udp" | "tcp/udp" | "both" => Some(Protocol::TcpUdp),
            "icmp" | "icmpv4" | "icmpv6" | "ipv6-icmp" => Some(Protocol::Icmp),
            "any" | "all" => Some(Protocol::Any),
            _ => None,
        }
    }
}

/// One firewall rule, normalized across backends. `raw` keeps the exact
/// backend line so nothing the parser did not understand is hidden.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Stable-ish id within a snapshot: backend + index/handle/number.
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: Action,
    pub direction: Direction,
    pub protocol: Protocol,
    /// Inclusive port range, when the rule is port-scoped.
    pub ports: Option<(u16, u16)>,
    /// Application path/name, when the rule is app-scoped.
    pub app: Option<String>,
    /// Source (inbound) or destination (outbound) address/CIDR, if scoped.
    pub remote: Option<String>,
    pub profile: Profile,
    pub backend: Backend,
    /// nftables handle (needed for exact deletion), when known.
    pub handle: Option<u64>,
    /// ufw rule number (needed for exact deletion), when known.
    pub number: Option<u32>,
    pub raw: String,
}

impl Rule {
    pub fn new_port(
        name: &str,
        action: Action,
        direction: Direction,
        protocol: Protocol,
        ports: (u16, u16),
        profile: Profile,
        backend: Backend,
    ) -> Rule {
        Rule {
            id: format!("new:{name}"),
            name: name.to_string(),
            enabled: true,
            action,
            direction,
            protocol,
            ports: Some(ports),
            app: None,
            remote: None,
            profile,
            backend,
            handle: None,
            number: None,
            raw: String::new(),
        }
    }

    pub fn new_app(
        name: &str,
        action: Action,
        direction: Direction,
        app: &str,
        profile: Profile,
        backend: Backend,
    ) -> Rule {
        Rule {
            id: format!("new:{name}"),
            name: name.to_string(),
            enabled: true,
            action,
            direction,
            protocol: Protocol::Any,
            ports: None,
            app: Some(app.to_string()),
            remote: None,
            profile,
            backend,
            handle: None,
            number: None,
            raw: String::new(),
        }
    }

    pub fn target_label(&self) -> String {
        if let Some(app) = &self.app {
            return app.clone();
        }
        match self.ports {
            Some((a, b)) if a == b => format!("port {a}/{}", self.protocol.label()),
            Some((a, b)) => format!("ports {a}-{b}/{}", self.protocol.label()),
            None => match &self.remote {
                Some(r) => r.clone(),
                None => "any".to_string(),
            },
        }
    }

    /// Validate a rule the user/agent wants to create. Returns every
    /// problem found (not just the first) so the dialog can show them all.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        let name = self.name.trim();
        if self.name != name {
            errs.push("Rule name must not have leading/trailing whitespace".into());
        }
        if name.is_empty() {
            errs.push("Rule name must not be empty".into());
        }
        if name.chars().count() > 64 {
            errs.push("Rule name must be at most 64 characters".into());
        }
        // Names land inside backend comments / netsh name= — keep them to
        // a safe alphabet so a name can never break out into argv syntax.
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " -_./".contains(c))
        {
            errs.push("Rule name may only contain letters, digits, space, - _ . /".into());
        }
        match (self.ports, &self.app) {
            (None, None) => errs.push("Rule needs a port or an application".into()),
            (Some(_), Some(_)) => {
                errs.push("Rule is either port-scoped or app-scoped, not both".into())
            }
            _ => {}
        }
        if let Some((a, b)) = self.ports {
            if a == 0 || b == 0 {
                errs.push("Ports start at 1 (0 is not a real port)".into());
            }
            if a > b {
                errs.push(format!("Port range {a}-{b} is backwards"));
            }
            if self.protocol == Protocol::Icmp {
                errs.push("ICMP has no ports; pick TCP or UDP".into());
            }
        }
        if let Some(app) = &self.app {
            if app.trim().is_empty() {
                errs.push("Application path must not be empty".into());
            }
            // Control chars (incl. CR/ESC) could break out of backend
            // comments / terminal output; a leading '-' could be read
            // as a backend option (socketfilterfw --blockapp <app>).
            if app.contains('"')
                || app.chars().any(|c| c.is_control())
                || has_identity_format_char(app)
                || app.trim() != app.as_str()
                || app.trim_start().starts_with('-')
            {
                errs.push("Application path contains illegal characters".into());
            }
            if app.len() > 4096 {
                errs.push("Application path is too long".into());
            }
        }
        if let Some(remote) = &self.remote {
            if !valid_remote(remote) {
                errs.push(format!(
                    "'{remote}' is not a valid IPv4/IPv6 address or CIDR range"
                ));
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    /// Non-blocking safety warnings for the confirmation dialog.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.action == Action::Block && self.direction == Direction::Inbound {
            if let Some((a, b)) = self.ports {
                if a <= 22 && 22 <= b {
                    w.push("This blocks inbound SSH (port 22). On a remote machine you could lock yourself out.".into());
                }
            }
        }
        // A /0 remote is "anywhere" spelled as a CIDR; it must
        // not suppress the exposure warning.
        let anywhere = match &self.remote {
            None => true,
            // Any /0 spelling (`0.0.0.1/0`, `0::/0`) canonicalises
            // to the anywhere network; exact-string matching let
            // those suppress the exposure warning.
            Some(r) => matches!(
                analysis::canonical_remote(r).as_deref(),
                Some("0.0.0.0/0" | "::/0")
            ),
        };
        if self.action == Action::Allow && self.direction == Direction::Inbound && anywhere {
            if let Some((a, b)) = self.ports {
                for (port, svc) in [
                    (22, "SSH"),
                    (3389, "Remote Desktop"),
                    (445, "SMB file sharing"),
                    (23, "Telnet"),
                ] {
                    if a <= port && port <= b {
                        w.push(format!(
                            "This opens {svc} (port {port}) to every source address. Consider limiting the source."
                        ));
                    }
                }
            }
        }
        if self.profile == Profile::Public
            && self.action == Action::Allow
            && self.direction == Direction::Inbound
        {
            w.push(
                "Allowing inbound traffic on the Public profile exposes it on untrusted networks."
                    .into(),
            );
        }
        w
    }

    pub fn matches(&self, query: &str) -> bool {
        // Bound search work: an unbounded pasted query must not make
        // every rule scan thousands of terms per frame.
        let q: String = query
            .trim()
            .chars()
            .take(512)
            .collect::<String>()
            .to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        let hay = format!(
            "{} {} {} {} {} {} {} {}",
            self.name,
            self.action.label(),
            self.direction.label(),
            self.protocol.label(),
            self.target_label(),
            self.profile.label(),
            self.backend.label(),
            self.raw
        )
        .to_ascii_lowercase();
        q.split_whitespace().take(32).all(|term| hay.contains(term))
    }
}

/// Bidi/format characters that can disguise an identity (rule name
/// or app path) in confirmation dialogs and backend listings.
/// Canonical extended set (proof93/94 parity): a narrower list let
/// Mongolian separators, Hangul/braille fillers, deprecated
/// formats, tag chars and variation-selector supplement spoof a
/// rule identity past validate/delete/sanitize.
pub(crate) fn has_identity_format_char(s: &str) -> bool {
    s.chars().any(|c| {
        (c as u32 & 0xffff) >= 0xfffe || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
    })
}

pub fn valid_remote(s: &str) -> bool {
    if s.len() > 64 {
        return false;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: std::net::IpAddr = match addr.parse() {
        Ok(ip) => ip,
        Err(_) => return false,
    };
    match prefix {
        None => true,
        // Strict: "+24" / "024" / " 24" are garbage, not prefixes.
        Some(p) => match analysis::parse_prefix_strict(p) {
            Some(n) => n <= if ip.is_ipv4() { 32 } else { 128 },
            None => false,
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallStatus {
    pub backend: Backend,
    /// Backend present AND readable on this machine right now.
    pub available: bool,
    /// Some(true/false) when the backend reported it; None = unknown.
    pub enabled: Option<bool>,
    pub profile: Profile,
    pub default_inbound: Option<Action>,
    pub default_outbound: Option<Action>,
    /// Human explanation, especially when unavailable. Never blank.
    pub detail: String,
    /// Running with root/admin rights right now.
    pub privileged: bool,
}

impl Default for FirewallStatus {
    fn default() -> Self {
        FirewallStatus {
            backend: Backend::None,
            available: false,
            enabled: None,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail: "Not probed yet".into(),
            privileged: is_privileged(),
        }
    }
}

impl FirewallStatus {
    pub fn headline(&self) -> String {
        if !self.available {
            return "Firewall status unavailable".into();
        }
        match self.enabled {
            Some(true) => format!("Firewall is on ({})", self.backend.label()),
            Some(false) => format!("Firewall is OFF ({})", self.backend.label()),
            None => format!("Firewall present ({})", self.backend.label()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Unix seconds when this snapshot was captured (0 = unknown).
    pub captured_at: i64,
    pub status: FirewallStatus,
    pub rules: Vec<Rule>,
    /// Non-fatal notes (e.g. "ufw present but needs root; fell back to nft").
    pub warnings: Vec<String>,
}

impl Snapshot {
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn search<'a>(&'a self, query: &str) -> Vec<&'a Rule> {
        self.rules.iter().filter(|r| r.matches(query)).collect()
    }
    pub fn get(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }
    pub fn counts(&self) -> (usize, usize, usize) {
        let allow = self
            .rules
            .iter()
            .filter(|r| r.action == Action::Allow)
            .count();
        let block = self
            .rules
            .iter()
            .filter(|r| r.action == Action::Block)
            .count();
        (self.rules.len(), allow, block)
    }
}

// ---------------------------------------------------------------- parsers

/// Strict backend port token: decimal digits, no sign, no leading
/// zeros, 1-65535. (`u16::from_str` alone accepts `+22` and `022`.)
fn strict_port(s: &str) -> Option<u16> {
    if s.is_empty()
        || s.len() > 5
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    match s.parse::<u16>() {
        Ok(0) | Err(_) => None,
        Ok(p) => Some(p),
    }
}

/// Canonical unsigned spelling for backend identities (ufw rule
/// numbers, nft handles): digits only, no sign, no leading zeros,
/// no padding. (`u64::from_str` alone accepts `+7` and `07`, which
/// no backend prints; accepting them mints a delete identity from
/// garbled evidence.)
fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Hard caps for backend-output parsing. Capture is already bounded
/// (4 MiB in `run_capture`), but the parsers are public and may be fed
/// imported/pasted text: unbounded input, lines, rule counts and
/// warning counts are allocation bombs, and a silently truncated
/// ruleset must never read as a clean "protected" verdict.
pub const MAX_BACKEND_TEXT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BACKEND_LINE_BYTES: usize = 16 * 1024;
pub const MAX_PARSE_RULES: usize = 16_384;
pub const MAX_PARSE_WARNINGS: usize = 64;
/// Port-list/set entries represented as a span; past this the ports
/// are not represented at all (raw line stays authoritative).
pub const MAX_PARSE_PORT_LIST: usize = 1024;

fn warn(snap: &mut Snapshot, suppressed: &mut usize, msg: String) {
    if snap.warnings.len() < MAX_PARSE_WARNINGS {
        snap.warnings.push(msg);
    } else {
        *suppressed += 1;
    }
}

fn finish_warnings(snap: &mut Snapshot, suppressed: usize) {
    if suppressed > 0 {
        snap.warnings.push(format!(
            "{suppressed} further parser warnings suppressed (warning cap {MAX_PARSE_WARNINGS})"
        ));
    }
}

/// Rule names come from backend comments/profile names: cap them so
/// one hostile line cannot mint a 16 KiB name cloned through the UI.
fn cap_name(name: String) -> String {
    if name.chars().count() > 256 {
        name.chars().take(256).collect()
    } else {
        name
    }
}

fn oversized_snapshot(backend: Backend, what: &str) -> Snapshot {
    let mut snap = Snapshot::default();
    snap.status.backend = backend;
    snap.status.available = false;
    snap.status.enabled = None;
    snap.status.detail = format!(
        "{what} output exceeds the {MAX_BACKEND_TEXT_BYTES}-byte parse cap; refusing a partial ruleset"
    );
    snap.warnings.push(snap.status.detail.clone());
    snap
}

fn action_word(w: &str) -> Option<Action> {
    // No allocation: this runs per token on hostile lines, and
    // upper-casing a huge token per check is an alloc bomb.
    if w.len() > 6 {
        return None;
    }
    if w.eq_ignore_ascii_case("allow")
        || w.eq_ignore_ascii_case("accept")
        || w.eq_ignore_ascii_case("pass")
    {
        Some(Action::Allow)
    } else if w.eq_ignore_ascii_case("deny")
        || w.eq_ignore_ascii_case("drop")
        || w.eq_ignore_ascii_case("reject")
        || w.eq_ignore_ascii_case("block")
    {
        Some(Action::Block)
    } else if w.eq_ignore_ascii_case("limit") {
        Some(Action::Limit)
    } else if w.eq_ignore_ascii_case("log") {
        Some(Action::Log)
    } else {
        None
    }
}

/// Exact ufw action column tokens. `action_word` stays lenient
/// for nft/iptables/pf, whose real vocabularies are lowercase;
/// ufw prints ALLOW/DENY/LIMIT/LOG/REJECT uppercase only.
fn ufw_action_word(w: &str) -> Option<Action> {
    match w {
        "ALLOW" => Some(Action::Allow),
        "DENY" | "REJECT" => Some(Action::Block),
        "LIMIT" => Some(Action::Limit),
        "LOG" => Some(Action::Log),
        _ => None,
    }
}

/// Parse `ufw status numbered` (also accepts plain `ufw status verbose`).
/// Real sample lines:
///   Status: active
///   Default: deny (incoming), allow (outgoing), disabled (routed)
///   [ 1] 22/tcp                     ALLOW IN    Anywhere
///   [ 2] 8080                       DENY IN     192.168.1.0/24
///   [ 3] Anywhere                   ALLOW OUT   10.0.0.5 22/tcp
pub fn parse_ufw_status(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::Ufw, "ufw");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::Ufw;
    // Not available until a recognisable Status line is seen: garbage
    // input must not be reported as a readable, enabled firewall.
    snap.status.available = false;
    snap.status.detail = "ufw output was not understood".into();
    let mut suppressed = 0usize;
    let mut seen_numbers: std::collections::BTreeMap<u32, usize> =
        std::collections::BTreeMap::new();
    let mut seen_semantic: BTreeSet<String> = BTreeSet::new();
    // First Status/Default wins: ufw emits each once, so a
    // duplicate is spoofing and must not flip OFF to on or
    // widen the default policy after the real line.
    let mut seen_status = false;
    let mut seen_default = false;
    let mut capped = false;
    for raw_line in text.split('\n') {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw: oversized line skipped; rule list is partial".into(),
            );
            continue;
        }
        // ufw columns are ASCII-space separated and lines are
        // LF-terminated: tab/NBSP/CR spellings are foreign text,
        // never trim/split-repaired into a verdict or rule.
        if raw_line.chars().any(|c| c.is_whitespace() && c != ' ') {
            continue;
        }
        let line = raw_line.trim_end_matches(' ');
        if let Some(rest) = line.strip_prefix("Status:") {
            if seen_status {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "duplicate ufw Status line ignored; first status wins".into(),
                );
                continue;
            }
            seen_status = true;
            snap.status.available = true;
            snap.status.detail = "Read from ufw".into();
            snap.status.enabled = match rest {
                " active" => Some(true),
                " inactive" => Some(false),
                _ => {
                    warn(
                        &mut snap,
                        &mut suppressed,
                        "ufw Status line was not understood; enabled state unknown".into(),
                    );
                    None
                }
            };
            continue;
        }
        if let Some(rest) = line.strip_prefix("Default:") {
            if seen_default {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "duplicate ufw Default line ignored; first default wins".into(),
                );
                continue;
            }
            seen_default = true;
            // A direction named twice with different actions in
            // one Default line is a conflict (unknown), never
            // last-wins widening of the default policy.
            let (mut in_seen, mut out_seen) = (false, false);
            for (i, part) in rest.split(',').enumerate() {
                // Exact `Default: deny (incoming), allow (outgoing)`
                // grammar: one space after the colon/comma, exact
                // lowercase action, exact parenthesised direction.
                let part = if i == 0 {
                    part.strip_prefix(' ')
                } else {
                    part.strip_prefix(' ')
                };
                let Some(part) = part else { continue };
                let (word, dir) = match part.split_once(' ') {
                    Some((w, d)) => (w, d),
                    None => continue,
                };
                if dir.contains(' ') {
                    continue;
                }
                let act = match word {
                    "allow" => Some(Action::Allow),
                    "deny" | "reject" => Some(Action::Block),
                    "limit" => Some(Action::Limit),
                    "log" => Some(Action::Log),
                    "disabled" => None,
                    _ => continue,
                };
                let part = dir;
                if part == "(incoming)" {
                    if in_seen && snap.status.default_inbound != act {
                        snap.status.default_inbound = None;
                        warn(
                            &mut snap,
                            &mut suppressed,
                            "ufw Default line names incoming twice with different actions; default inbound unknown".into(),
                        );
                    } else if !in_seen {
                        snap.status.default_inbound = act;
                    }
                    in_seen = true;
                } else if part == "(outgoing)" {
                    if out_seen && snap.status.default_outbound != act {
                        snap.status.default_outbound = None;
                        warn(
                            &mut snap,
                            &mut suppressed,
                            "ufw Default line names outgoing twice with different actions; default outbound unknown".into(),
                        );
                    } else if !out_seen {
                        snap.status.default_outbound = act;
                    }
                    out_seen = true;
                }
            }
            continue;
        }
        // Numbered rule: [ n] <to> <ACTION> <IN|OUT> <from>
        let Some(close) = line.find(']') else {
            continue;
        };
        if !line.starts_with('[') {
            continue;
        }
        if snap.rules.len() >= MAX_PARSE_RULES {
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "ufw rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; list is partial"
                    ),
                );
            }
            continue;
        }
        // ufw pads single digits to width 2 (`[ 1]`, `[10]`): one
        // optional pad space, then canonical digits only.
        let number: Option<u32> =
            canonical_u64(line[1..close].strip_prefix(' ').unwrap_or(&line[1..close]))
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0);
        let Some(body) = line[close + 1..].strip_prefix(' ') else {
            continue;
        };
        if body.starts_with(' ') || body.is_empty() {
            continue;
        }
        let cols: Vec<&str> = body.split(' ').filter(|c| !c.is_empty()).collect();
        // Find the action column; everything before it is "To".
        let Some(ai) = cols.iter().position(|c| ufw_action_word(c).is_some()) else {
            continue;
        };
        let action = ufw_action_word(cols[ai]).unwrap();
        // A truncated line (no IN/OUT column) is skipped, never
        // sliced past the end and never guessed as inbound.
        let direction = match cols.get(ai + 1) {
            Some(&"OUT") => Direction::Outbound,
            Some(&"IN") => Direction::Inbound,
            _ => continue,
        };
        // ufw marks IPv6 rows with a trailing `(v6)` on both the
        // To and From columns (`22/tcp (v6) ALLOW IN Anywhere
        // (v6)`). It is a family marker, not part of the target:
        // leaving it in turned every v6 rule into a fake app rule
        // with garbage remote, invisible to exposure analysis.
        let to_raw = cols[..ai].join(" ");
        let from_raw = cols.get(ai + 2..).map(|c| c.join(" ")).unwrap_or_default();
        // An empty To column is not an app rule, and a missing
        // From column is not "Anywhere": truncated rows are
        // skipped with a warning, never widened.
        if to_raw.is_empty() || from_raw.is_empty() {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw rule row is truncated (missing To/From column); row skipped".into(),
            );
            continue;
        }
        let strip_v6 = |v: &str| -> (String, bool) {
            match v.strip_suffix(" (v6)") {
                Some(base) => (base.trim_end().to_string(), true),
                None => (v.to_string(), false),
            }
        };
        let (to, to_v6) = strip_v6(&to_raw);
        let (from, from_v6) = strip_v6(&from_raw);
        // ufw marks both columns or neither; a one-sided marker
        // is garbled evidence, not a v4/v6 rule to guess at.
        if to_v6 != from_v6 {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw rule row has a one-sided (v6) marker; row skipped".into(),
            );
            continue;
        }
        let is_v6 = to_v6;
        let (ports, protocol, app, lossy) = parse_ufw_target(&to);
        if lossy {
            warn(
                &mut snap,
                &mut suppressed,
                format!(
                    "ufw rule {}: port list/range is represented as a span or not represented (list cap); the raw line is authoritative",
                    number.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
                ),
            );
        }
        // From is exactly `Anywhere` or an IP/CIDR: a case
        // variant or garbage word is not a scoped remote to
        // present (nor Anywhere to widen to).
        if from != "Anywhere" && !valid_remote(&from) {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw rule row From column is not Anywhere or an IP/CIDR; row skipped".into(),
            );
            continue;
        }
        let remote = if from == "Anywhere" {
            None
        } else {
            Some(from.clone())
        };
        let name = cap_name(match (&app, ports) {
            (Some(a), _) => a.clone(),
            (None, Some((a, b))) if a == b => format!("Port {a}"),
            (None, Some((a, b))) => format!("Ports {a}-{b}"),
            _ => to.clone(),
        });
        // Exact semantic duplicates under different numbers inflate
        // the rule count and make delete-by-number pick a copy the
        // user may not mean: flag them.
        let semantic = format!(
            "{action:?}/{direction:?}/{protocol:?}/{ports:?}/{app:?}/{remote:?}/v6={is_v6}"
        );
        if !seen_semantic.insert(semantic) {
            warn(
                &mut snap,
                &mut suppressed,
                "duplicate ufw rule (same action/direction/ports/remote as an earlier rule)".into(),
            );
        }
        // Duplicate numbers would make delete-by-number ambiguous:
        // keep ids unique and say so.
        let dup = number
            .and_then(|n| seen_numbers.get(&n).copied())
            .unwrap_or(0);
        if let Some(n) = number {
            if dup > 0 {
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "duplicate ufw rule number {n}; delete-by-number is ambiguous, refresh before deleting"
                    ),
                );
            }
            *seen_numbers.entry(n).or_insert(0) += 1;
        }
        snap.rules.push(Rule {
            id: match number {
                Some(n) if dup > 0 => format!("ufw:{n}#{}", dup + 1),
                Some(n) => format!("ufw:{n}"),
                None => format!("ufw:{}", snap.rules.len()),
            },
            name,
            enabled: true,
            action,
            direction,
            protocol,
            ports,
            app,
            remote,
            profile: Profile::All,
            backend: Backend::Ufw,
            handle: None,
            number,
            raw: line.to_string(),
        });
    }
    // Rules in an inactive/unread ufw are configured, not active:
    // never list them as enabled.
    if snap.status.enabled != Some(true) {
        if !snap.rules.is_empty() {
            warn(
                &mut snap,
                &mut suppressed,
                "ufw is not active (or its status was not read); listed rules are not in effect"
                    .into(),
            );
        }
        for r in &mut snap.rules {
            r.enabled = false;
        }
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

/// ufw "To" column: `22/tcp`, `6000:6007/udp`, `OpenSSH`, `Anywhere`.
/// The bool flags a lossy representation (a port list collapsed to a
/// min-max span, or a numeric spec that did not parse strictly).
fn parse_ufw_target(to: &str) -> (Option<(u16, u16)>, Protocol, Option<String>, bool) {
    let to = to.trim();
    let (spec, proto) = match to.rsplit_once('/') {
        Some((s, "tcp")) => (s, Protocol::Tcp),
        Some((s, "udp")) => (s, Protocol::Udp),
        _ => (to, Protocol::TcpUdp),
    };
    let mut lossy = false;
    let ports = if let Some((a, b)) = spec.split_once(':') {
        match (strict_port(a), strict_port(b)) {
            (Some(a), Some(b)) if a <= b => Some((a, b)),
            _ => {
                lossy = spec.bytes().next().is_some_and(|c| c.is_ascii_digit());
                None
            }
        }
    } else if spec.contains(',') {
        // 80,443 — span; raw line keeps the exact list. Any invalid
        // entry makes the whole spec lossy, never silently dropped.
        // Count first (no allocation): an entry flood must not build
        // an unbounded Vec/BTreeSet, and past the cap the ports are
        // not represented at all.
        if spec.matches(',').count() >= MAX_PARSE_PORT_LIST {
            return (None, proto, None, true);
        }
        let mut nums: Vec<u16> = Vec::new();
        for part in spec.split(',') {
            match strict_port(part) {
                Some(p) => nums.push(p),
                None => lossy = true,
            }
        }
        match (nums.iter().min(), nums.iter().max()) {
            (Some(&lo), Some(&hi)) => {
                let distinct: std::collections::BTreeSet<u16> = nums.iter().copied().collect();
                if (hi as u32 - lo as u32 + 1) as usize != distinct.len() {
                    lossy = true;
                }
                Some((lo, hi))
            }
            _ => None,
        }
    } else {
        match strict_port(spec) {
            Some(p) => Some((p, p)),
            None => {
                // A digit-led spec that is not a strict port
                // (99999, 0, 022, 80-90) is a lossy numeric
                // target, never an application profile name.
                if spec.bytes().next().is_some_and(|c| c.is_ascii_digit()) {
                    lossy = true;
                }
                None
            }
        }
    };
    match ports {
        Some(p) => (Some(p), proto, None, lossy),
        None => {
            if to == "Anywhere" {
                (None, Protocol::Any, None, lossy)
            } else if lossy && spec.bytes().next().is_some_and(|c| c.is_ascii_digit()) {
                // A numeric spec that did not parse (incl. list-cap)
                // is not an application profile name.
                (None, proto, None, lossy)
            } else {
                // Application profile name (OpenSSH, Nginx Full, …).
                (None, Protocol::Any, Some(to.to_string()), lossy)
            }
        }
    }
}

struct NftChain {
    family: String,
    table: String,
    name: String,
    hook: Option<String>,
    policy: Option<Action>,
    policy_unknown: bool,
    rule_start: usize,
    has_block: bool,
    has_jump_or_return: bool,
}

/// Parse `nft list ruleset` (optionally `nft -a` for handles).
/// Understands chain policies and the common rule shapes:
///   tcp dport 22 accept
///   tcp dport { 80, 443 } accept comment "web"
///   ip saddr 10.0.0.0/8 tcp dport 5432 drop
///   udp sport 53 accept
/// Lines it does not fully understand are still listed with raw text.
///
/// Enabled semantics are deliberately strict: a bare table, an
/// output-only ruleset, an accept-policy input chain with no drop
/// rules, or rules in a custom (non-hook) chain filter nothing
/// inbound and must not read as "Firewall is on". Conflicting input
/// policies across tables, a family gap (ip without ip6), or a
/// truncated/partial ruleset make the verdict unknown, never a
/// clean protected claim from whichever line came last.
pub fn parse_nft_ruleset(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::Nftables, "nftables");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::Nftables;
    snap.status.available = false;
    snap.status.detail = "nftables output was not understood".into();
    let mut suppressed = 0usize;
    let mut recognized = false;
    let mut partial = false;
    let mut depth: i32 = 0;
    let mut table: Option<(String, String)> = None;
    let mut chains: Vec<NftChain> = Vec::new();
    let mut current: Option<NftChain> = None;
    let mut handle_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut seen_raw: BTreeSet<String> = BTreeSet::new();
    let mut capped = false;

    for raw_line in text.lines() {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft: oversized line skipped; ruleset is partial".into(),
            );
            continue;
        }
        let line = raw_line.trim().trim_end_matches(';');
        // Brace delta outside quoted strings (comments may hold braces).
        let mut delta: i32 = 0;
        let mut in_quote = false;
        let mut escaped = false;
        for c in line.chars() {
            if escaped {
                escaped = false;
            } else if c == '\\' && in_quote {
                escaped = true;
            } else if c == '"' {
                in_quote = !in_quote;
            } else if !in_quote && c == '{' {
                delta += 1;
            } else if !in_quote && c == '}' {
                delta -= 1;
            }
        }
        let depth_before = depth;
        depth += delta;
        if depth < 0 {
            partial = true;
            depth = 0;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if depth_before == 0 {
            // Only a well-formed table header is recognised here;
            // verdict words in garbage are not rules.
            let words: Vec<&str> = line.split_whitespace().collect();
            if words.len() >= 4
                && words[0] == "table"
                && matches!(
                    words[1],
                    "ip" | "ip6" | "inet" | "arp" | "bridge" | "netdev"
                )
                && words[2] != "{"
                && line.contains('{')
            {
                recognized = true;
                table = Some((words[1].to_string(), words[2].to_string()));
            } else if line != "}" {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: unrecognised line outside a table; ruleset is partial".into(),
                );
            }
            continue;
        }
        if depth_before == 1 {
            // Table level: chains, plus named sets/counters/etc.
            if let Some(rest) = line.strip_prefix("chain ") {
                let name = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('{')
                    .to_string();
                if name.is_empty() || !line.contains('{') {
                    partial = true;
                    warn(
                        &mut snap,
                        &mut suppressed,
                        "nft: malformed chain header; ruleset is partial".into(),
                    );
                    continue;
                }
                if let Some(done) = current.take() {
                    chains.push(done);
                }
                let (family, tname) = table.clone().unwrap_or_default();
                current = Some(NftChain {
                    family,
                    table: tname,
                    name,
                    hook: None,
                    policy: None,
                    policy_unknown: false,
                    rule_start: snap.rules.len(),
                    has_block: false,
                    has_jump_or_return: false,
                });
            } else if line == "}" {
                if let Some(done) = current.take() {
                    chains.push(done);
                }
                table = None;
            } else if !matches!(
                line.split_whitespace().next().unwrap_or(""),
                "set"
                    | "counter"
                    | "flowtable"
                    | "map"
                    | "quota"
                    | "limit"
                    | "ct"
                    | "elements"
                    | "type"
                    | "flags"
                    | "timeout"
                    | "size"
                    | "auto-merge"
                    | "policy"
            ) && !line.starts_with('}')
            {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: unrecognised table-level line; ruleset is partial".into(),
                );
            }
            continue;
        }
        // depth_before >= 2: inside a chain (2) or a nested block (3+).
        if depth_before > 2 {
            continue;
        }
        if line == "}" {
            if let Some(done) = current.take() {
                chains.push(done);
            }
            continue;
        }
        let Some(chain) = current.as_mut() else {
            // Inside a named set/counter block at table level.
            continue;
        };
        if line.starts_with("type ") && line.contains("hook") {
            let words: Vec<&str> = line.split_whitespace().collect();
            let hook = words
                .iter()
                .position(|w| *w == "hook")
                .and_then(|i| words.get(i + 1))
                .map(|h| h.trim_end_matches(';').to_string());
            let policy = words
                .iter()
                .position(|w| *w == "policy")
                .and_then(|i| words.get(i + 1))
                .and_then(|p| match p.trim_end_matches(';') {
                    "drop" => Some(Action::Block),
                    "accept" => Some(Action::Allow),
                    _ => None,
                });
            let policy_present = words.iter().any(|w| *w == "policy");
            if chain.hook.is_some() && chain.hook != hook {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: conflicting duplicate chain type/hook lines; verdict unknown".into(),
                );
            }
            if chain.policy.is_some() && policy.is_some() && chain.policy != policy {
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: conflicting duplicate chain policy lines; verdict unknown".into(),
                );
            }
            chain.hook = hook;
            if policy_present && policy.is_none() {
                chain.policy_unknown = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft: chain policy was not understood; verdict unknown".into(),
                );
            }
            if policy.is_some() {
                chain.policy = policy;
            }
            // Direction comes from the hook, not the chain name:
            // fix up any rules already listed for this chain.
            let dir = match chain.hook.as_deref() {
                Some("output") | Some("postrouting") => Direction::Outbound,
                Some("forward") => Direction::Forward,
                _ => Direction::Inbound,
            };
            for r in &mut snap.rules[chain.rule_start..] {
                r.direction = dir;
            }
            continue;
        }
        if line.starts_with("set ") || line.starts_with("elements") || line == "{" {
            continue;
        }
        // A rule line must contain a verdict to be listed as a rule.
        // Search for the verdict outside the comment: a comment like
        // "drop ssh" on an accept rule must not flip its action.
        let comment = extract_quoted(line, "comment");
        let orig_line = line.to_string();
        let bare;
        let line = if comment.is_some() {
            bare = match line.find("comment") {
                Some(pos) => line[..pos].trim_end().to_string(),
                None => line.to_string(),
            };
            bare.as_str()
        } else {
            line
        };
        let words: Vec<&str> = line.split_whitespace().collect();
        // Negated scope (`saddr != ...`, `dport != ...`) cannot
        // be represented as its positive opposite or as
        // anywhere/any-port: the rule is not listed and the
        // ruleset verdict is partial/unknown, never clean.
        if words.contains(&"!=") {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: negated scope is not represented; rule not listed, ruleset is partial"
                    .into(),
            );
            continue;
        }
        // `jump dropchain` / `goto accept` name a chain; the word
        // after jump/goto is not a verdict.
        // `log`/`limit` are non-terminal statements, not verdicts:
        // `tcp dport 22 log drop` drops. The verdict is the first
        // terminal word (Allow/Block); only a rule with no terminal
        // word is a bare Log/Limit rule.
        let mut first_nonterminal: Option<Action> = None;
        let mut action: Option<Action> = None;
        for (i, w) in words.iter().enumerate() {
            // Nothing after a comment marker is a verdict, quoted
            // or not ("comment drop" must not mint a Block rule).
            if *w == "comment" {
                break;
            }
            if i > 0 && matches!(words[i - 1], "jump" | "goto") {
                continue;
            }
            match action_word(w) {
                Some(a @ (Action::Allow | Action::Block)) => {
                    action = Some(a);
                    break;
                }
                Some(a) => {
                    if first_nonterminal.is_none() {
                        first_nonterminal = Some(a);
                    }
                }
                None => {}
            }
        }
        let action = action.or(first_nonterminal);
        if words
            .iter()
            .any(|w| matches!(*w, "jump" | "goto" | "return" | "continue" | "queue"))
        {
            chain.has_jump_or_return = true;
        }
        let Some(action) = action else {
            if chain.has_jump_or_return
                && words
                    .iter()
                    .any(|w| matches!(*w, "jump" | "goto" | "return"))
            {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "nft rule: jump/goto/return verdict is not represented; see raw line".into(),
                );
            }
            continue;
        };
        if snap.rules.len() >= MAX_PARSE_RULES {
            partial = true;
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "nft rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; ruleset is partial"
                    ),
                );
            }
            continue;
        }
        let protocol = if words.contains(&"tcp") {
            Protocol::Tcp
        } else if words.contains(&"udp") {
            Protocol::Udp
        } else if words.iter().any(|w| w.starts_with("icmp")) {
            Protocol::Icmp
        } else {
            Protocol::Any
        };
        let direction = match chain.hook.as_deref() {
            Some("output") | Some("postrouting") => Direction::Outbound,
            Some("forward") => Direction::Forward,
            Some(_) => Direction::Inbound,
            // Custom chain: direction unknown until the hook line
            // (or forever); provisional guess from the name, warned
            // at the end if no hook ever appears.
            None => match chain.name.to_ascii_lowercase().as_str() {
                "output" | "out" => Direction::Outbound,
                "forward" => Direction::Forward,
                _ => Direction::Inbound,
            },
        };
        let (ports, lossy) = nft_ports(line);
        if lossy {
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: port set/range or source port is represented approximately or not represented (list cap); the raw line is authoritative"
                    .into(),
            );
        }
        let remote = nft_remote(line);
        if remote.is_none() && (line.contains("saddr") || line.contains("daddr")) {
            warn(
                &mut snap,
                &mut suppressed,
                "nft rule: address scope (set/negation/range) is not represented; it is NOT 'anywhere' — see raw line"
                    .into(),
            );
        }
        // Handle lives after the comment, so parse it from the
        // original line, not the comment-stripped one. It must be
        // the trailing ` # handle <canonical>` outside any quoted
        // comment: a handle spelled inside `comment "# handle 99"`
        // is comment text, and minting it would aim
        // delete-by-handle at an unrelated rule.
        let handle = orig_line.rfind(" # handle ").and_then(|pos| {
            let mut in_quote = false;
            let mut chars = orig_line[..pos].chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' if in_quote => {
                        chars.next();
                    }
                    '"' => in_quote = !in_quote,
                    _ => {}
                }
            }
            if in_quote {
                return None;
            }
            canonical_u64(&orig_line[pos + " # handle ".len()..])
        });
        let chain_name = chain.name.clone();
        if action == Action::Block {
            chain.has_block = true;
        }
        let raw_key = format!(
            "{}/{}/{}\0{}",
            chain.family, chain.table, chain_name, orig_line
        );
        if !seen_raw.insert(raw_key) {
            warn(
                &mut snap,
                &mut suppressed,
                "duplicate nft rule line in the same chain".into(),
            );
        }
        let name = cap_name(comment.unwrap_or_else(|| match ports {
            Some((a, b)) if a == b => format!("{chain_name} port {a}"),
            Some((a, b)) => format!("{chain_name} ports {a}-{b}"),
            None => format!("{chain_name} rule"),
        }));
        let idx = snap.rules.len();
        // Duplicate handles in one chain would make delete-by-handle
        // ambiguous: keep ids unique and say so.
        let id = match handle {
            Some(h) => {
                let key = format!("{}/{}/{chain_name}:{h}", chain.family, chain.table);
                let dup = handle_counts.get(&key).copied().unwrap_or(0);
                if dup > 0 {
                    warn(
                        &mut snap,
                        &mut suppressed,
                        format!(
                            "duplicate nft handle {h} in chain {chain_name}; delete-by-handle is ambiguous, refresh before deleting"
                        ),
                    );
                }
                *handle_counts.entry(key).or_insert(0) += 1;
                if dup > 0 {
                    format!("nft:{chain_name}:{h}#{}", dup + 1)
                } else {
                    format!("nft:{chain_name}:{h}")
                }
            }
            None => format!("nft:{chain_name}:{idx}"),
        };
        snap.rules.push(Rule {
            id,
            name,
            enabled: true,
            action,
            direction,
            protocol,
            ports,
            app: None,
            remote,
            profile: Profile::All,
            backend: Backend::Nftables,
            handle,
            number: None,
            raw: orig_line,
        });
    }
    if let Some(done) = current.take() {
        chains.push(done);
    }
    if depth != 0 {
        partial = true;
        warn(
            &mut snap,
            &mut suppressed,
            "nft: truncated/incomplete ruleset (unbalanced braces); verdict unknown".into(),
        );
    }
    for c in &chains {
        if c.hook.is_none() {
            warn(
                &mut snap,
                &mut suppressed,
                format!(
                    "nft chain {} has no hook (custom chain); its rules' direction is not known and they filter nothing until jumped to",
                    c.name
                ),
            );
        }
    }
    if recognized {
        snap.status.available = true;
        let policies = |hook: &str| -> (Option<Action>, bool, bool) {
            // (agreed policy, conflict, any unknown-policy chain)
            let mut agreed: Option<Action> = None;
            let mut conflict = false;
            let mut unknown = false;
            for c in chains.iter().filter(|c| c.hook.as_deref() == Some(hook)) {
                if c.policy_unknown || c.policy.is_none() {
                    unknown = true;
                }
                if let Some(p) = c.policy {
                    match agreed {
                        None => agreed = Some(p),
                        Some(a) if a != p => conflict = true,
                        _ => {}
                    }
                }
            }
            (agreed, conflict, unknown)
        };
        let (in_policy, in_conflict, in_unknown) = policies("input");
        let (out_policy, out_conflict, out_unknown) = policies("output");
        if in_conflict {
            warn(
                &mut snap,
                &mut suppressed,
                "nft: multiple input base chains with conflicting policies; no single default inbound policy is representable"
                    .into(),
            );
        }
        if out_conflict {
            warn(
                &mut snap,
                &mut suppressed,
                "nft: multiple output base chains with conflicting policies; no single default outbound policy is representable"
                    .into(),
            );
        }
        snap.status.default_inbound = if in_conflict || in_unknown {
            None
        } else {
            in_policy
        };
        snap.status.default_outbound = if out_conflict || out_unknown {
            None
        } else {
            out_policy
        };
        let input_chains: Vec<&NftChain> = chains
            .iter()
            .filter(|c| c.hook.as_deref() == Some("input"))
            .collect();
        let filtering = |family: &str| {
            input_chains
                .iter()
                .any(|c| c.family == family && (c.policy == Some(Action::Block) || c.has_block))
        };
        let any_filtering = input_chains
            .iter()
            .any(|c| c.policy == Some(Action::Block) || c.has_block);
        let covered = filtering("inet") || (filtering("ip") && filtering("ip6"));
        let jumpy = input_chains.iter().any(|c| c.has_jump_or_return);
        snap.status.enabled = if partial || in_conflict {
            None
        } else if covered {
            Some(true)
        } else if any_filtering {
            warn(
                &mut snap,
                &mut suppressed,
                "nft: inbound filtering covers only one IP family; the other family (IPv4/IPv6) is not covered by this ruleset"
                    .into(),
            );
            None
        } else if input_chains.is_empty() {
            Some(false)
        } else if !in_unknown && in_policy == Some(Action::Allow) && !jumpy {
            Some(false)
        } else {
            None
        };
        snap.status.detail = match snap.status.enabled {
            Some(true) => "Read from nftables ruleset".into(),
            Some(false) => {
                "nftables ruleset is loaded but nothing filters inbound traffic (no input drop policy or drop rules)"
                    .into()
            }
            None => {
                "Read from nftables ruleset, but inbound filtering could not be confirmed (see warnings)"
                    .into()
            }
        };
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

fn nft_ports(line: &str) -> (Option<(u16, u16)>, bool) {
    for key in ["dport", "sport"] {
        if let Some(pos) = line.find(key) {
            // A source port is not the local port: flag as lossy.
            let mut lossy = key == "sport";
            let rest = line[pos + key.len()..].trim_start();
            if let Some(set) = rest.strip_prefix('{') {
                // { 80, 443 } — min-max span; raw keeps truth. Range
                // entries (80-90) and invalid entries are lossy, never
                // silently dropped. Count entries before allocating:
                // past the cap the ports are not represented at all.
                let inside = set.split('}').next().unwrap_or("");
                if inside.matches(',').count() >= MAX_PARSE_PORT_LIST {
                    return (None, true);
                }
                let mut nums: Vec<u16> = Vec::new();
                for part in inside.split(',') {
                    let part = part.trim();
                    if let Some((a, b)) = part.split_once('-') {
                        match (strict_port(a.trim()), strict_port(b.trim())) {
                            (Some(a), Some(b)) if a <= b => {
                                nums.push(a);
                                nums.push(b);
                                lossy = true;
                            }
                            _ => lossy = true,
                        }
                    } else {
                        match strict_port(part) {
                            Some(p) => nums.push(p),
                            None => lossy = true,
                        }
                    }
                }
                if let (Some(&lo), Some(&hi)) = (nums.iter().min(), nums.iter().max()) {
                    let distinct: std::collections::BTreeSet<u16> = nums.iter().copied().collect();
                    if (hi as u32 - lo as u32 + 1) as usize != distinct.len() {
                        lossy = true;
                    }
                    return (Some((lo, hi)), lossy);
                }
                return (None, true);
            }
            let tok = rest.split_whitespace().next().unwrap_or("");
            if let Some((a, b)) = tok.split_once('-') {
                if let (Some(a), Some(b)) = (strict_port(a), strict_port(b)) {
                    if a <= b {
                        return (Some((a, b)), lossy);
                    }
                }
                return (None, true);
            }
            if let Some(p) = strict_port(tok) {
                return (Some((p, p)), lossy);
            }
            return (None, true);
        }
    }
    (None, false)
}

fn nft_remote(line: &str) -> Option<String> {
    for key in ["saddr ", "daddr "] {
        if let Some(pos) = line.find(key) {
            let tok = line[pos + key.len()..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                // A set remote ("{ 10.0.0.0/8, ... }") is not its
                // first element: only trailing ,/} are trimmed, so
                // a leading '{' fails validation and warns.
                .trim_end_matches(|c| c == '}' || c == ',');
            if valid_remote(tok) {
                return Some(tok.to_string());
            }
        }
    }
    None
}

fn extract_quoted(line: &str, key: &str) -> Option<String> {
    let pos = line.find(key)?;
    let rest = &line[pos + key.len()..];
    let start = rest.find('"')? + 1;
    let end = rest[start..].find('"')? + start;
    Some(rest[start..end].to_string())
}

/// Quote-aware token split for iptables lines: a quoted comment
/// containing "-j ACCEPT" is one token, never a jump target.
fn split_quoted(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut in_quote = false;
        while i < bytes.len() {
            match bytes[i] {
                b'"' => in_quote = !in_quote,
                b'\\' if in_quote => i += 1,
                b if b.is_ascii_whitespace() && !in_quote => break,
                _ => {}
            }
            i += 1;
        }
        out.push(&line[start..i.min(bytes.len())]);
    }
    out
}

/// Parse `iptables -S` output:
///   -P INPUT DROP
///   -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
///   -A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j DROP -m comment --comment "db"
///
/// Enabled semantics mirror nft: all-ACCEPT policies with no INPUT
/// drop rule filter nothing (the default empty iptables), a custom
/// chain's drops do not count, a missing/conflicting INPUT policy
/// is partial/unknown — never "on" from the last line seen.
pub fn parse_iptables_s(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::Iptables, "iptables");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::Iptables;
    snap.status.available = false;
    snap.status.detail = "iptables output was not understood".into();
    let mut suppressed = 0usize;
    let mut recognized = false;
    let mut partial = false;
    // chain -> (agreed policy, conflict, unknown)
    let mut policies: std::collections::BTreeMap<&str, (Option<Action>, bool, bool)> =
        std::collections::BTreeMap::new();
    let mut input_has_block = false;
    let mut warned_custom: BTreeSet<String> = BTreeSet::new();
    let mut seen_raw: BTreeSet<String> = BTreeSet::new();
    let mut capped = false;
    for raw_line in text.lines() {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables: oversized line skipped; ruleset is partial".into(),
            );
            continue;
        }
        let line = raw_line.trim();
        let words: Vec<&str> = split_quoted(line);
        if words.len() >= 2 && words[0] == "-P" {
            let chain = words[1];
            if !matches!(chain, "INPUT" | "OUTPUT" | "FORWARD") {
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!("iptables: policy line for unknown chain {chain} ignored"),
                );
                continue;
            }
            recognized = true;
            let act = match words.get(2).copied() {
                Some("ACCEPT") => Some(Action::Allow),
                Some("DROP") => Some(Action::Block),
                _ => None,
            };
            let entry = policies.entry(chain).or_insert((None, false, false));
            if act.is_none() {
                entry.2 = true;
                partial = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "iptables: {chain} policy {:?} was not understood; verdict unknown",
                        words.get(2).copied().unwrap_or("(none)")
                    ),
                );
            } else if entry.0.is_some() && entry.0 != act {
                entry.1 = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "iptables: conflicting duplicate {chain} policy lines; no single default policy is representable"
                    ),
                );
            } else if entry.0.is_some() {
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!("iptables: duplicate {chain} policy line ignored"),
                );
            } else {
                entry.0 = act;
            }
            continue;
        }
        if words.len() >= 2 && words[0] == "-N" {
            recognized = true;
            continue;
        }
        if words.len() < 2 || words[0] != "-A" {
            continue;
        }
        recognized = true;
        if snap.rules.len() >= MAX_PARSE_RULES {
            partial = true;
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "iptables rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; ruleset is partial"
                    ),
                );
            }
            continue;
        }
        let chain = words[1];
        let direction = match chain {
            "OUTPUT" => Direction::Outbound,
            "FORWARD" => Direction::Forward,
            _ => Direction::Inbound,
        };
        if !matches!(chain, "INPUT" | "OUTPUT" | "FORWARD")
            && warned_custom.insert(chain.to_string())
        {
            warn(
                &mut snap,
                &mut suppressed,
                format!(
                    "iptables chain {chain} is a custom chain; its rules' direction is not known and they filter nothing until jumped to"
                ),
            );
        }
        let arg = |flag: &str| -> Option<&str> {
            words
                .iter()
                .position(|w| *w == flag)
                .and_then(|i| words.get(i + 1).copied())
        };
        // Ambiguous/unrepresentable scope must not be read as
        // the first, positive, or any scope: negation, equals-form
        // or multiport flags, conflicting duplicate scope flags,
        // both -s and -d, and unknown/numeric protocols make the
        // rule a non-terminal Log row and the verdict partial.
        let flag_values = |flag: &str| -> Vec<&str> {
            words
                .iter()
                .enumerate()
                .filter(|(_, w)| **w == flag)
                .filter_map(|(i, _)| words.get(i + 1).copied())
                .collect()
        };
        let conflicting = ["-p", "--dport", "--sport", "-s", "-d"].iter().any(|flag| {
            let vals = flag_values(flag);
            vals.iter().any(|v| Some(v) != vals.first())
        });
        let ambiguous_scope = words.contains(&"!")
            || words.iter().any(|w| {
                w.starts_with("--dport=")
                    || w.starts_with("--sport=")
                    || *w == "--dports"
                    || *w == "--sports"
            })
            || conflicting
            || (arg("-s").is_some() && arg("-d").is_some())
            || arg("-p").is_some_and(|v| Protocol::parse(v).is_none());
        if ambiguous_scope {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: negated/duplicate/equals-form or unknown-protocol scope is not represented; shown as Log, ruleset is partial".into(),
            );
        }
        let jumps = words.iter().filter(|w| **w == "-j" || **w == "-g").count();
        let action = if ambiguous_scope {
            Action::Log
        } else if jumps > 1 {
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: multiple -j/-g targets are ambiguous; shown as Log, see raw line"
                    .into(),
            );
            Action::Log
        } else {
            match arg("-j").and_then(action_word) {
                Some(a) => a,
                None => {
                    warn(
                        &mut snap,
                        &mut suppressed,
                        format!(
                            "iptables rule: target {:?} is not Allow/Block; shown as Log, see raw line",
                            arg("-j").or_else(|| arg("-g")).unwrap_or("(none)")
                        ),
                    );
                    Action::Log
                }
            }
        };
        if chain == "INPUT" && action == Action::Block {
            input_has_block = true;
        }
        let protocol = arg("-p").and_then(Protocol::parse).unwrap_or(Protocol::Any);
        if arg("--dport").is_none() && arg("--sport").is_some() {
            warn(
                &mut snap,
                &mut suppressed,
                "iptables rule: source port shown as the rule port; see raw line".into(),
            );
        }
        let ports = arg("--dport").or_else(|| arg("--sport")).and_then(|v| {
            if let Some((a, b)) = v.split_once(':') {
                match (strict_port(a), strict_port(b)) {
                    (Some(a), Some(b)) if a <= b => Some((a, b)),
                    _ => None,
                }
            } else {
                strict_port(v).map(|p| (p, p))
            }
        });
        let remote = match arg("-s").or_else(|| arg("-d")) {
            Some(r) if valid_remote(r) => Some(r.to_string()),
            Some(_) => {
                warn(
                    &mut snap,
                    &mut suppressed,
                    "iptables rule: address scope is not a plain IP/CIDR and is not represented; it is NOT 'anywhere' — see raw line"
                        .into(),
                );
                None
            }
            None => None,
        };
        if !seen_raw.insert(line.to_string()) {
            warn(
                &mut snap,
                &mut suppressed,
                "duplicate iptables rule line".into(),
            );
        }
        let comment = extract_quoted(line, "--comment");
        let name = cap_name(comment.unwrap_or_else(|| match ports {
            Some((a, b)) if a == b => format!("{chain} port {a}"),
            Some((a, b)) => format!("{chain} ports {a}-{b}"),
            None => format!("{chain} rule"),
        }));
        let idx = snap.rules.len();
        snap.rules.push(Rule {
            id: format!("iptables:{chain}:{idx}"),
            name,
            enabled: true,
            action,
            direction,
            protocol,
            ports,
            app: None,
            remote,
            profile: Profile::All,
            backend: Backend::Iptables,
            handle: None,
            number: None,
            raw: line.to_string(),
        });
    }
    if recognized {
        snap.status.available = true;
        let get_policy = |chain: &str| policies.get(chain).copied().unwrap_or((None, false, false));
        let (in_policy, in_conflict, in_unknown) = get_policy("INPUT");
        let (out_policy, out_conflict, out_unknown) = get_policy("OUTPUT");
        snap.status.default_inbound = if in_conflict || in_unknown {
            None
        } else {
            in_policy
        };
        snap.status.default_outbound = if out_conflict || out_unknown {
            None
        } else {
            out_policy
        };
        if in_policy.is_none() && !in_unknown {
            partial = true;
            warn(
                &mut snap,
                &mut suppressed,
                "iptables: INPUT policy line missing; output is partial and the verdict is unknown"
                    .into(),
            );
        }
        snap.status.enabled = if partial || in_conflict {
            None
        } else if in_policy == Some(Action::Block) || input_has_block {
            warn(
                &mut snap,
                &mut suppressed,
                "iptables covers IPv4 only; IPv6 filtering (ip6tables) was not read".into(),
            );
            Some(true)
        } else {
            Some(false)
        };
        snap.status.detail = match snap.status.enabled {
            Some(true) => "Read from iptables".into(),
            Some(false) => {
                "iptables is present but nothing filters inbound traffic (INPUT policy ACCEPT with no INPUT drop rules)"
                    .into()
            }
            None => {
                "Read from iptables, but inbound filtering could not be confirmed (see warnings)"
                    .into()
            }
        };
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

/// Parse `pfctl -sr` lines (macOS):
///   pass in proto tcp from any to any port 22
///   block drop in proto udp from 10.0.0.0/8 to any port 53
pub fn parse_pf_rules(text: &str) -> Snapshot {
    if text.len() > MAX_BACKEND_TEXT_BYTES {
        return oversized_snapshot(Backend::MacPf, "pf");
    }
    let mut snap = Snapshot::default();
    snap.status.backend = Backend::MacPf;
    snap.status.available = false;
    snap.status.detail = "pf output was not understood".into();
    let mut suppressed = 0usize;
    let mut capped = false;
    for raw_line in text.lines() {
        if raw_line.len() > MAX_BACKEND_LINE_BYTES {
            warn(
                &mut snap,
                &mut suppressed,
                "pf: oversized line skipped; rule list is partial".into(),
            );
            continue;
        }
        let line = raw_line.trim();
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(action) = words.first().and_then(|w| action_word(w)) else {
            continue;
        };
        if snap.rules.len() >= MAX_PARSE_RULES {
            if !capped {
                capped = true;
                warn(
                    &mut snap,
                    &mut suppressed,
                    format!(
                        "pf rule list exceeds the {MAX_PARSE_RULES}-rule parse cap; list is partial"
                    ),
                );
            }
            continue;
        }
        // Both directions or neither is not a plain inbound
        // rule; a garbage protocol is not Any. Such rows are
        // listed disabled with a warning, never as in effect.
        let (has_in, has_out) = (words.contains(&"in"), words.contains(&"out"));
        let direction = if has_out && !has_in {
            Direction::Outbound
        } else {
            Direction::Inbound
        };
        let mut represented = true;
        if has_in == has_out {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: direction is both/neither in/out and is not represented; rule shown disabled".into(),
            );
        }
        let proto_tok = words
            .iter()
            .position(|w| *w == "proto")
            .and_then(|i| words.get(i + 1).copied());
        let protocol = proto_tok.and_then(Protocol::parse).unwrap_or(Protocol::Any);
        if proto_tok.is_some() && proto_tok.and_then(Protocol::parse).is_none() {
            represented = false;
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: protocol is not understood and is not 'any'; rule shown disabled".into(),
            );
        }
        let port_tok = words
            .iter()
            .position(|w| *w == "port")
            .and_then(|i| words.get(i + 1).copied());
        let ports = port_tok.and_then(strict_port).map(|p| (p, p));
        if port_tok.is_some() && ports.is_none() {
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: port expression (range/operator/list) is not represented; it is NOT 'any port' — see raw line"
                    .into(),
            );
        }
        if words.iter().any(|w| *w == "from")
            && !words.windows(2).any(|w| w[0] == "from" && w[1] == "any")
        {
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: source scope is not represented; it is NOT 'anywhere' — see raw line"
                    .into(),
            );
        }
        if words.iter().any(|w| *w == "to")
            && !words.windows(2).any(|w| w[0] == "to" && w[1] == "any")
        {
            warn(
                &mut snap,
                &mut suppressed,
                "pf rule: destination scope is not represented; it is NOT 'anywhere' — see raw line".into(),
            );
        }
        let idx = snap.rules.len();
        snap.rules.push(Rule {
            id: format!("pf:{idx}"),
            name: match ports {
                Some((a, _)) => format!("pf port {a}"),
                None => "pf rule".into(),
            },
            enabled: represented,
            action,
            direction,
            protocol,
            ports,
            app: None,
            remote: None,
            profile: Profile::All,
            backend: Backend::MacPf,
            handle: None,
            number: None,
            raw: line.to_string(),
        });
    }
    if !snap.rules.is_empty() {
        snap.status.available = true;
        snap.status.detail = "Read from pf".into();
    }
    finish_warnings(&mut snap, suppressed);
    snap
}

/// Parse one `netsh advfirewall firewall show rule name=all`
/// record block (Windows).
pub fn parse_netsh_rule(text: &str) -> Option<Rule> {
    // Bounded record: a real block is ~20 short lines. Anything
    // larger is not one record, and `raw` must not clone an
    // unbounded input into every rule.
    if text.len() > 64 * 1024 || text.lines().count() > 256 {
        return None;
    }
    if text.lines().any(|l| l.len() > MAX_BACKEND_LINE_BYTES) {
        return None;
    }
    // Exact netsh grammar: field labels at column 0 with exact
    // case, values column-aligned with ASCII spaces only. A
    // padded/lowercase label or an NBSP/tab-padded value is not
    // a netsh line and must not be repaired into a field.
    let get_all = |key: &str| -> Vec<String> {
        text.lines()
            .filter_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k == key {
                    Some(v.trim_start_matches(' ').to_string())
                } else {
                    None
                }
            })
            .collect()
    };
    let get = |key: &str| -> Option<String> { get_all(key).into_iter().next() };
    // Conflicting duplicate fields are spoofing: refuse the record
    // rather than letting whichever copy is read first win silently.
    for key in [
        "Rule Name",
        "Action",
        "Direction",
        "Enabled",
        "Protocol",
        "LocalPort",
        "RemotePort",
        "LocalIP",
        "RemoteIP",
        "Program",
        "Profiles",
        "InterfaceTypes",
        "Service",
        "Security",
        "Edge traversal",
    ] {
        let values = get_all(key);
        if values.iter().any(|v| v != &values[0]) {
            return None;
        }
    }
    let name = get("Rule Name")?;
    if name.is_empty() || name.trim() != name.as_str() || name.chars().count() > 512 {
        return None;
    }
    // Missing/garbage Action or Direction: refuse the record rather
    // than inventing Block/Inbound.
    // netsh actions are Allow/Block only, exact case; aliases
    // (accept/allow) and Limit/Log here are spoofed or foreign
    // records, not Defender rules.
    let action = match get("Action").as_deref() {
        Some("Allow") => Action::Allow,
        Some("Block") => Action::Block,
        _ => return None,
    };
    let direction = match get("Direction").as_deref() {
        Some("Out") => Direction::Outbound,
        Some("In") => Direction::Inbound,
        _ => return None,
    };
    // Scope fields the model cannot represent must refuse the
    // record, never widen it: a port list is not "any port", a
    // specific LocalIP is not "any local address", garbage protocol
    // is not Any, an address range is not a CIDR remote.
    // Exact netsh protocol tokens only: Protocol::parse
    // leniency (lowercase, all/both/icmp aliases) is for
    // backend tokens elsewhere, not this record shape -- an
    // "all" here must not widen the rule to Any.
    let protocol = match get("Protocol").as_deref() {
        None | Some("Any") => Protocol::Any,
        Some("TCP") => Protocol::Tcp,
        Some("UDP") => Protocol::Udp,
        Some("ICMPv4" | "ICMPv6") => Protocol::Icmp,
        Some(_) => return None,
    };
    if get("LocalIP").is_some_and(|v| v != "Any") {
        return None;
    }
    // Ok(None) = absent/Any; Err = present but unrepresentable.
    let port_field = |key: &str| -> Result<Option<(u16, u16)>, ()> {
        match get(key) {
            None => Ok(None),
            Some(v) if v == "Any" => Ok(None),
            Some(v) => {
                if let Some((a, b)) = v.split_once('-') {
                    match (strict_port(a), strict_port(b)) {
                        (Some(a), Some(b)) if a <= b => Ok(Some((a, b))),
                        _ => Err(()),
                    }
                } else {
                    strict_port(&v).map(|p| Some((p, p))).ok_or(())
                }
            }
        }
    };
    let local_port = port_field("LocalPort").ok()?;
    let remote_port = port_field("RemotePort").ok()?;
    // The model scopes the destination port: LocalPort inbound,
    // RemotePort outbound. A specific source-port scope on the
    // other field cannot be represented alongside it.
    let ports = match direction {
        Direction::Inbound => {
            if remote_port.is_some() {
                return None;
            }
            local_port
        }
        Direction::Outbound => {
            if local_port.is_some() {
                return None;
            }
            remote_port
        }
        Direction::Forward => return None,
    };
    // Scope fields the model cannot represent refuse the record
    // unless they carry their default (any/none) value: a
    // Wireless-only or service-scoped rule is not an any rule.
    for (key, defaults) in [
        ("InterfaceTypes", &["Any"][..]),
        ("Service", &["Any"][..]),
        ("Security", &["NotRequired"][..]),
        (
            "Edge traversal",
            &["No", "Defer to user", "Defer to application"][..],
        ),
    ] {
        if let Some(v) = get(key) {
            let ok = defaults.iter().any(|d| v == *d);
            if !ok {
                return None;
            }
        }
    }
    if protocol == Protocol::Icmp && ports.is_some() {
        return None; // ICMP has no ports
    }
    // A present-but-empty Program is incoherent, not "any app".
    if get("Program").is_some_and(|p| p.is_empty()) {
        return None;
    }
    let app = get("Program").filter(|p| p != "Any");
    if app.is_some() && ports.is_some() {
        return None; // app+port scope is not representable
    }
    if let Some(app) = &app {
        if app.trim() != app.as_str()
            || app.chars().any(|c| c.is_control() || c == '"')
            || has_identity_format_char(app)
        {
            return None;
        }
    }
    let remote = match get("RemoteIP") {
        None => None,
        Some(v) if v == "Any" => None,
        Some(v) if valid_remote(&v) => Some(analysis::canonical_remote(&v).unwrap_or(v)),
        Some(_) => return None,
    };
    let profile = match get("Profiles") {
        None => Profile::All,
        Some(p) => {
            let (mut home, mut public) = (false, false);
            let mut seen: Vec<&str> = Vec::new();
            for tok in p.split(',') {
                // Exact comma-joined tokens: a padded or
                // lowercase segment ("Public, private") must
                // not widen the profile, and a duplicated
                // token is not a netsh list.
                if seen.contains(&tok) {
                    return None;
                }
                seen.push(tok);
                match tok {
                    // Domain is the managed variant of Private.
                    "Domain" | "Private" => home = true,
                    "Public" => public = true,
                    _ => return None,
                }
            }
            match (home, public) {
                (true, true) => Profile::All,
                (true, false) => Profile::Home,
                (false, true) => Profile::Public,
                (false, false) => return None,
            }
        }
    };
    let enabled = match get("Enabled").as_deref() {
        None => false,
        Some("Yes") => true,
        Some("No") => false,
        Some(_) => return None,
    };
    if has_identity_format_char(&name) || name.chars().any(|c| c.is_control() || c == '"') {
        return None;
    }
    Some(Rule {
        id: format!("windows:{name}"),
        name,
        enabled,
        action,
        direction,
        protocol,
        ports,
        app,
        remote,
        profile,
        backend: Backend::WindowsDefender,
        handle: None,
        number: None,
        raw: text.trim().to_string(),
    })
}

// ---------------------------------------------------------------- probing

pub fn is_privileged() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Effective uid from /proc (Linux) — no libc dependency needed.
        if let Some(status) =
            read_bounded_text(std::path::Path::new("/proc/self/status"), 64 * 1024)
        {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let fields: Vec<&str> = rest.split_whitespace().collect();
                    if let Some(euid) = fields.get(1) {
                        return *euid == "0";
                    }
                }
            }
        }
        std::env::var("USER").map(|u| u == "root").unwrap_or(false)
    }
    #[cfg(windows)]
    {
        winmac::is_privileged_windows()
    }
    #[cfg(all(unix, target_os = "macos"))]
    {
        winmac::is_privileged_macos()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn which(prog: &str) -> Option<std::path::PathBuf> {
    // A bare program name only: a slash would let a caller
    // (or a planted PATH entry) point the privileged
    // firewall tool at an arbitrary path.
    if prog.is_empty() || prog.contains('/') || prog.contains('\\') {
        return None;
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<std::path::PathBuf> = std::env::split_paths(&path).collect();
    which_in(prog, &dirs).or_else(|| {
        // Firewall tools often live in sbin, which may not be
        // on a user PATH.
        which_in(
            prog,
            &["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
                .iter()
                .map(std::path::PathBuf::from)
                .collect::<Vec<_>>(),
        )
    })
}

/// First executable `prog` in `dirs`. Relative/empty PATH
/// entries (which mean "current directory") are skipped: a
/// planted `./nft` in the working directory must never be
/// picked up as the system firewall tool. Non-executable
/// files are skipped, not reported as found.
fn which_in(prog: &str, dirs: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    for dir in dirs {
        if !dir.is_absolute() {
            continue;
        }
        let cand = dir.join(prog);
        let Ok(meta) = std::fs::metadata(&cand) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return Some(cand);
    }
    None
}

#[cfg(target_os = "linux")]
fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = run_bounded_cmd(
        prog,
        args,
        std::time::Duration::from_secs(10),
        4 * 1024 * 1024,
    )
    .map_err(|e| format!("could not run {prog}: {e}"))?;
    if out.timed_out {
        return Err(format!("{prog} timed out after 10s"));
    }
    if out.truncated {
        return Err(format!(
            "{prog} output exceeded the capture cap; refusing a partial ruleset"
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if stderr.is_empty() {
            stdout.trim().to_string()
        } else {
            stderr
        };
        Err(format!(
            "{prog} {} failed: {}",
            args.join(" "),
            first_line(&msg)
        ))
    }
}

#[cfg(target_os = "linux")]
fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("").trim()
}

/// Probe the machine. Linux: try ufw, then nftables, then iptables —
/// first backend that actually answers wins; failures are reported as
/// warnings, never papered over with invented rules. Windows reads
/// `netsh advfirewall`; macOS reads `socketfilterfw` + `pfctl`.
pub fn detect_snapshot() -> Snapshot {
    let mut snap;
    #[cfg(target_os = "linux")]
    {
        snap = detect_linux();
    }
    #[cfg(target_os = "windows")]
    {
        snap = winmac::detect_windows();
    }
    #[cfg(target_os = "macos")]
    {
        snap = winmac::detect_macos();
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        snap = stub_snapshot(Backend::None, "No firewall backend for this platform yet.");
    }
    snap.captured_at = now_unix_secs();
    snap
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn stub_snapshot(backend: Backend, detail: &str) -> Snapshot {
    Snapshot {
        captured_at: now_unix_secs(),
        status: FirewallStatus {
            backend,
            available: false,
            enabled: None,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail: detail.to_string(),
            privileged: is_privileged(),
        },
        rules: Vec::new(),
        warnings: vec![detail.to_string()],
    }
}

#[cfg(target_os = "linux")]
fn detect_linux() -> Snapshot {
    let mut warnings = Vec::new();
    let mut present: Vec<&str> = Vec::new();

    if let Some(ufw) = which("ufw") {
        present.push("ufw");
        match run_capture(&ufw.to_string_lossy(), &["status", "numbered"]) {
            Ok(text) if text.contains("Status:") => {
                let mut snap = parse_ufw_status(&text);
                warnings.extend(snap.warnings);
                snap.warnings = warnings;
                return snap;
            }
            Ok(_) => warnings.push("ufw answered but its output was not understood".into()),
            Err(e) => warnings.push(format!("{e} (ufw usually needs root)")),
        }
    }
    if let Some(nft) = which("nft") {
        present.push("nft");
        match run_capture(&nft.to_string_lossy(), &["-a", "list", "ruleset"]) {
            Ok(text) => {
                let mut snap = parse_nft_ruleset(&text);
                if snap.rules.is_empty() && text.trim().is_empty() {
                    snap.status.available = true;
                    snap.status.enabled = Some(false);
                    snap.status.detail =
                        "nftables is present but the ruleset is empty: no filtering rules are loaded".into();
                }
                if snap.status.available {
                    warnings.extend(snap.warnings);
                    snap.warnings = warnings;
                    return snap;
                }
                warnings.push("nft answered but its output was not understood".into());
            }
            Err(e) => warnings.push(e),
        }
    }
    if let Some(ipt) = which("iptables") {
        present.push("iptables");
        match run_capture(&ipt.to_string_lossy(), &["-S"]) {
            Ok(text) => {
                let mut snap = parse_iptables_s(&text);
                if snap.status.available {
                    warnings.extend(snap.warnings);
                    snap.warnings = warnings;
                    return snap;
                }
                warnings.push("iptables answered but its output was not understood".into());
            }
            Err(e) => warnings.push(e),
        }
    }

    let detail = if present.is_empty() {
        "No firewall tool found (looked for ufw, nft, iptables). Install ufw or nftables, or check that /usr/sbin is reachable.".to_string()
    } else {
        format!(
            "Firewall tools are installed ({}) but none could be read. This usually means the process lacks CAP_NET_ADMIN / root (common in containers), or the kernel firewall is not accessible from here.",
            present.join(", ")
        )
    };
    Snapshot {
        captured_at: now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::None,
            available: false,
            enabled: None,
            profile: Profile::All,
            default_inbound: None,
            default_outbound: None,
            detail: detail.clone(),
            privileged: is_privileged(),
        },
        rules: Vec::new(),
        warnings: {
            warnings.push(detail);
            warnings
        },
    }
}

/// Demo rules for `--demo` renders/marketing. Clearly labelled as demo
/// in the status detail; never mixed into a real probe.
pub fn demo_snapshot() -> Snapshot {
    let mk = |name: &str,
              action,
              direction,
              protocol,
              ports,
              app: Option<&str>,
              remote: Option<&str>,
              profile| Rule {
        id: format!("demo:{name}"),
        name: name.into(),
        enabled: true,
        action,
        direction,
        protocol,
        ports,
        app: app.map(|s| s.to_string()),
        remote: remote.map(|s| s.to_string()),
        profile,
        backend: Backend::Ufw,
        handle: None,
        number: None,
        raw: String::new(),
    };
    Snapshot {
        captured_at: now_unix_secs(),
        status: FirewallStatus {
            backend: Backend::Ufw,
            available: true,
            enabled: Some(true),
            profile: Profile::Home,
            default_inbound: Some(Action::Block),
            default_outbound: Some(Action::Allow),
            detail: "Demo data (not this machine)".into(),
            privileged: false,
        },
        rules: vec![
            mk(
                "SSH",
                Action::Limit,
                Direction::Inbound,
                Protocol::Tcp,
                Some((22, 22)),
                None,
                None,
                Profile::Home,
            ),
            mk(
                "Web server",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((80, 80)),
                None,
                None,
                Profile::All,
            ),
            mk(
                "Web server TLS",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((443, 443)),
                None,
                None,
                Profile::All,
            ),
            mk(
                "File sharing (SMB)",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((445, 445)),
                None,
                Some("192.168.1.0/24"),
                Profile::Home,
            ),
            mk(
                "Telnet",
                Action::Block,
                Direction::Inbound,
                Protocol::Tcp,
                Some((23, 23)),
                None,
                None,
                Profile::All,
            ),
            mk(
                "Game server",
                Action::Allow,
                Direction::Inbound,
                Protocol::Udp,
                Some((27015, 27015)),
                None,
                None,
                Profile::Home,
            ),
            mk(
                "CrabbyFiles nearby share",
                Action::Allow,
                Direction::Inbound,
                Protocol::Tcp,
                Some((47811, 47811)),
                None,
                Some("192.168.1.0/24"),
                Profile::Home,
            ),
            mk(
                "Block tracker DNS",
                Action::Block,
                Direction::Outbound,
                Protocol::Udp,
                Some((53, 53)),
                None,
                Some("203.0.113.53"),
                Profile::All,
            ),
        ],
        warnings: Vec::new(),
    }
}

// ---------------------------------------------------------------- planning

/// An exact, inspectable command. Nothing runs until the user confirms
/// this argv in a dialog (or an agent with permission + confirmation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedCommand {
    program: String,
    args: Vec<String>,
    summary: String,
    requires_privilege: bool,
    destructive: bool,
    warnings: Vec<String>,
}

impl PlannedCommand {
    pub fn program(&self) -> &str {
        &self.program
    }
    pub fn args(&self) -> &[String] {
        &self.args
    }
    pub fn summary(&self) -> &str {
        &self.summary
    }
    pub fn requires_privilege(&self) -> bool {
        self.requires_privilege
    }
    pub fn destructive(&self) -> bool {
        self.destructive
    }
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
    pub fn push_warning(&mut self, warning: String) {
        self.warnings.push(warning);
    }
    /// Human-readable argv. Args containing whitespace, quotes, or
    /// control characters are quoted with escapes, so a hostile rule
    /// name/app path can never inject fake lines/commands into the
    /// confirmation dialog or terminal output.
    pub fn display(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            if a.is_empty()
                || has_identity_format_char(a)
                || a.chars().any(|c| {
                    c.is_whitespace()
                        || c.is_control()
                        || matches!(
                            c,
                            '"' | '\''
                                | ';'
                                | '&'
                                | '|'
                                | '$'
                                | '`'
                                | '<'
                                | '>'
                                | '('
                                | ')'
                                | '{'
                                | '}'
                                | '['
                                | ']'
                                | '*'
                                | '?'
                                | '~'
                                | '#'
                                | '!'
                        )
                })
            {
                s.push('"');
                for c in a.chars() {
                    match c {
                        '"' => s.push_str("\\\""),
                        '\\' => s.push_str("\\\\"),
                        '\n' => s.push_str("\\n"),
                        '\r' => s.push_str("\\r"),
                        '\t' => s.push_str("\\t"),
                        c if c.is_control() || has_identity_format_char(&c.to_string()) => {
                            s.push_str(&format!("\\u{{{:x}}}", c as u32))
                        }
                        c => s.push(c),
                    }
                }
                s.push('"');
            } else {
                s.push_str(a);
            }
        }
        s
    }
}

fn proto_word(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        _ => "tcp",
    }
}

pub fn plan_create(rule: &Rule, backend: Backend) -> Result<PlannedCommand, String> {
    rule.validate().map_err(|e| e.join("; "))?;
    // Every backend plan below creates an enabled rule; planning a
    // disabled rule would silently activate it.
    if !rule.enabled {
        return Err(
            "rule is disabled; create plans would activate it immediately, so refusing".into(),
        );
    }
    let mut warnings = rule.warnings();
    // Never silently downgrade semantics the backend cannot express:
    // a Log rule must not become Block, TcpUdp must not become
    // tcp-only, Forward must not become Inbound, and a profile the
    // backend ignores must be called out in the confirmation.
    match backend {
        Backend::Ufw | Backend::Nftables | Backend::Iptables | Backend::MacPf => {
            if rule.profile != Profile::All {
                warnings.push(format!(
                    "{} has no {} profile; this rule will apply on ALL networks",
                    backend.label(),
                    rule.profile.label()
                ));
            }
        }
        _ => {}
    }
    match backend {
        Backend::Ufw | Backend::WindowsDefender if rule.direction == Direction::Forward => {
            return Err(format!(
                "{} cannot express a Forward rule here; refusing to plan it as Inbound",
                backend.label()
            ));
        }
        Backend::Nftables | Backend::Iptables => {
            if rule.action == Action::Limit {
                return Err(format!(
                    "{} rate-limiting is not wired up; refusing to plan Limit as plain accept",
                    backend.label()
                ));
            }
            if rule.ports.is_some() && !matches!(rule.protocol, Protocol::Tcp | Protocol::Udp) {
                return Err(format!(
                    "{} port rules need TCP or UDP; refusing to plan {} as tcp-only",
                    backend.label(),
                    rule.protocol.label()
                ));
            }
        }
        Backend::WindowsDefender => {
            if matches!(rule.action, Action::Limit | Action::Log) {
                return Err(format!(
                    "Windows Defender has no {} action; refusing to plan it as Block",
                    rule.action.label()
                ));
            }
            if rule.app.is_some() && rule.protocol != Protocol::Any {
                return Err(
                    "Windows app rules here cannot also scope protocol; refusing to drop it".into(),
                );
            }
            if rule.ports.is_some() && !matches!(rule.protocol, Protocol::Tcp | Protocol::Udp) {
                return Err(format!(
                    "Windows port rules need TCP or UDP; refusing to plan {} as tcp-only",
                    rule.protocol.label()
                ));
            }
        }
        Backend::MacPf => {
            if matches!(rule.action, Action::Limit | Action::Log) {
                return Err(format!(
                    "macOS Application Firewall has no {} action; refusing to plan it as Block",
                    rule.action.label()
                ));
            }
            if rule.direction != Direction::Inbound {
                return Err(
                    "macOS Application Firewall is inbound-only; refusing to plan an outbound/forward app rule as inbound"
                        .into(),
                );
            }
            if rule.remote.is_some() {
                return Err(
                    "macOS Application Firewall cannot scope by remote address; refusing to drop the scope"
                        .into(),
                );
            }
            if rule.app.is_some() && rule.protocol != Protocol::Any {
                return Err(
                    "macOS app rules cannot also scope protocol; refusing to drop it".into(),
                );
            }
        }
        _ => {}
    }
    let summary = sanitize_untrusted(
        &format!(
            "{} {} {} on {}",
            rule.action.label(),
            rule.direction.label().to_ascii_lowercase(),
            rule.target_label(),
            rule.profile.label()
        ),
        256,
    );
    let mk = |program: &str, args: Vec<String>| PlannedCommand {
        program: program.into(),
        args,
        summary: summary.clone(),
        requires_privilege: true,
        destructive: false,
        warnings: warnings.clone(),
    };
    // Canonical remote for argv: backends disagree on host-bits-set
    // and /0 spellings, so never pass the user's spelling verbatim.
    let remote: Option<String> = rule
        .remote
        .as_deref()
        .map(|r| analysis::canonical_remote(r).unwrap_or_else(|| r.to_string()));
    match backend {
        Backend::Ufw => {
            if rule.app.is_some() {
                return Err("ufw app profiles are predefined (OpenSSH, Nginx…); arbitrary app rules need Windows Defender. Create a port rule instead.".into());
            }
            let (a, b) = rule.ports.unwrap();
            let verb = match rule.action {
                Action::Allow => "allow",
                Action::Block => "deny",
                Action::Limit => "limit",
                Action::Log => return Err("ufw has no log-only rule verb".into()),
            };
            let dir = if rule.direction == Direction::Outbound { "out" } else { "in" };
            // Bare port in ufw means tcp+udp; only append /proto for
            // a single-protocol rule.
            let proto_suffix = match rule.protocol {
                Protocol::Tcp => "/tcp",
                Protocol::Udp => "/udp",
                _ => "",
            };
            let port_spec = if a == b {
                format!("{a}{proto_suffix}")
            } else {
                format!("{a}:{b}{proto_suffix}")
            };
            if rule.protocol == Protocol::Any {
                // A bare ufw port means tcp+udp only; planning an
                // Any-protocol rule that way silently narrows it.
                return Err(
                    "ufw port rules need TCP, UDP, or TCP+UDP; refusing to plan Any as tcp+udp"
                        .into(),
                );
            }
            let mut args = vec![verb.into(), dir.into()];
            if let Some(remote) = &remote {
                if rule.direction == Direction::Outbound {
                    // Outbound remote is the destination; `from`
                    // would source-filter and never match.
                    args.extend(["to".into(), remote.clone(), "port".into(), port_spec]);
                } else {
                    args.extend(["from".into(), remote.clone(), "to".into(), "any".into(), "port".into(), port_spec]);
                }
            } else {
                args.push(port_spec);
            }
            args.extend(["comment".into(), format!("crabby: {}", rule.name)]);
            Ok(mk("ufw", args))
        }
        Backend::Nftables => {
            if rule.app.is_some() {
                return Err("nftables cannot scope rules to an application; use a port rule".into());
            }
            let (a, b) = rule.ports.unwrap();
            let chain = match rule.direction {
                Direction::Outbound => "output",
                Direction::Forward => "forward",
                Direction::Inbound => "input",
            };
            let verdict = match rule.action {
                Action::Allow | Action::Limit => "accept",
                Action::Block => "drop",
                Action::Log => "log",
            };
            let port_spec = if a == b { a.to_string() } else { format!("{a}-{b}") };
            let mut expr = String::new();
            if let Some(remote) = &remote {
                let fam = if remote.contains(':') { "ip6" } else { "ip" };
                let addr_key = if rule.direction == Direction::Outbound { "daddr" } else { "saddr" };
                expr.push_str(&format!("{fam} {addr_key} {remote} "));
            }
            expr.push_str(&format!(
                "{} dport {} {} comment \"crabby: {}\"",
                proto_word(rule.protocol),
                port_spec,
                verdict,
                rule.name
            ));
            Ok(mk("nft", vec!["add".into(), "rule".into(), "inet".into(), "filter".into(), chain.into(), expr]))
        }
        Backend::Iptables => {
            if rule.app.is_some() {
                return Err("iptables cannot scope rules to an application; use a port rule".into());
            }
            let (a, b) = rule.ports.unwrap();
            let chain = match rule.direction {
                Direction::Outbound => "OUTPUT",
                Direction::Forward => "FORWARD",
                Direction::Inbound => "INPUT",
            };
            let target = match rule.action {
                Action::Allow | Action::Limit => "ACCEPT",
                Action::Block => "DROP",
                Action::Log => "LOG",
            };
            let port_spec = if a == b { a.to_string() } else { format!("{a}:{b}") };
            let mut args = vec!["-A".into(), chain.into()];
            if let Some(remote) = &remote {
                let flag = if rule.direction == Direction::Outbound { "-d" } else { "-s" };
                args.extend([flag.into(), remote.clone()]);
            }
            args.extend([
                "-p".into(),
                proto_word(rule.protocol).into(),
                "--dport".into(),
                port_spec,
                "-j".into(),
                target.into(),
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                format!("crabby: {}", rule.name),
            ]);
            Ok(mk("iptables", args))
        }
        Backend::WindowsDefender => {
            let dir = if rule.direction == Direction::Outbound { "out" } else { "in" };
            let action = if rule.action == Action::Allow { "allow" } else { "block" };
            let profile = match rule.profile {
                Profile::Home => "private",
                Profile::Public => "public",
                Profile::All => "any",
            };
            let mut args = vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name=Crabby: {}", rule.name),
                format!("dir={dir}"),
                format!("action={action}"),
                format!("profile={profile}"),
            ];
            if let Some(app) = &rule.app {
                args.push(format!("program={app}"));
                args.push("enable=yes".into());
            } else {
                let (a, b) = rule.ports.unwrap();
                let port_spec = if a == b { a.to_string() } else { format!("{a}-{b}") };
                args.push(format!("protocol={}", proto_word(rule.protocol).to_ascii_uppercase()));
                // Outbound scopes the destination port (remoteport);
                // localport would filter the source port instead.
                let port_key = if rule.direction == Direction::Outbound {
                    "remoteport"
                } else {
                    "localport"
                };
                args.push(format!("{port_key}={port_spec}"));
            }
            if let Some(remote) = &remote {
                args.push(format!("remoteip={remote}"));
            }
            Ok(mk("netsh", args))
        }
        Backend::MacPf => match &rule.app {
            // Application Firewall rules are per-app; socketfilterfw
            // is the supported CLI for them.
            Some(app) => {
                let verb = if rule.action == Action::Allow {
                    "--unblockapp"
                } else {
                    "--blockapp"
                };
                Ok(mk(
                    "/usr/libexec/ApplicationFirewall/socketfilterfw",
                    vec![verb.into(), app.clone()],
                ))
            }
            None => Err(
                "macOS port rules need a pf anchor file plus pfctl reload as root, which is not wired up yet. App rules are supported via socketfilterfw. No command was planned."
                    .into(),
            ),
        },
        Backend::None => Err("No firewall backend detected; cannot plan a rule".into()),
    }
}

/// Identity fields from a parsed snapshot are untrusted: a name/app
/// with quotes or control characters must never reach netsh /
/// socketfilterfw argv or the confirmation display.
fn check_rule_identity(rule: &Rule) -> Result<(), String> {
    if rule.name.trim().is_empty()
        || rule.name.trim() != rule.name.as_str()
        || rule.name.len() > 256
        || rule.name.chars().any(|c| c.is_control() || c == '"')
        || has_identity_format_char(&rule.name)
    {
        return Err(
            "rule name is empty, too long, or contains illegal characters; refresh before acting"
                .into(),
        );
    }
    if let Some(app) = &rule.app {
        if app.trim().is_empty()
            || app.trim() != app.as_str()
            || app.len() > 4096
            || app.chars().any(|c| c.is_control() || c == '"')
            || has_identity_format_char(app)
            || app.trim_start().starts_with('-')
        {
            return Err(
                "rule application path contains illegal characters; refresh before acting".into(),
            );
        }
    }
    Ok(())
}

pub fn plan_delete(rule: &Rule) -> Result<PlannedCommand, String> {
    check_rule_identity(rule)?;
    let summary = sanitize_untrusted(
        &format!("Delete rule '{}' ({})", rule.name, rule.target_label()),
        256,
    );
    let mk = |program: &str, args: Vec<String>| PlannedCommand {
        program: program.into(),
        args,
        summary: summary.clone(),
        requires_privilege: true,
        destructive: true,
        warnings: vec!["Deleting a rule takes effect immediately.".into()],
    };
    match rule.backend {
        Backend::Ufw => {
            let n = rule
                .number
                .filter(|n| *n > 0)
                .ok_or("ufw rule number unknown; refresh before deleting")?;
            Ok(mk(
                "ufw",
                vec!["--force".into(), "delete".into(), n.to_string()],
            ))
        }
        Backend::Nftables => {
            let h = rule
                .handle
                .filter(|h| *h > 0)
                .ok_or("nftables handle unknown (needs `nft -a`); refresh before deleting")?;
            let chain = match rule.direction {
                Direction::Outbound => "output",
                Direction::Forward => "forward",
                Direction::Inbound => "input",
            };
            // The handle is only meaningful in its own chain: a
            // custom-chain handle must not be deleted from the
            // guessed base chain (same handle, different rule).
            // Parsed ids are nft:<chain>:<handle>[#n].
            let id_chain = rule
                .id
                .strip_prefix("nft:")
                .and_then(|rest| rest.rsplit_once(':').map(|(c, _)| c));
            if id_chain != Some(chain) {
                return Err(
                    "nftables rule is not in a base input/output/forward chain; refresh before deleting"
                        .into(),
                );
            }
            Ok(mk(
                "nft",
                vec![
                    "delete".into(),
                    "rule".into(),
                    "inet".into(),
                    "filter".into(),
                    chain.into(),
                    "handle".into(),
                    h.to_string(),
                ],
            ))
        }
        Backend::Iptables => {
            // -D with the same spec as -A; rebuild from the parsed rule.
            if rule.ports.is_none() {
                return Err(
                    "Only port rules can be deleted by spec; this rule needs manual review".into(),
                );
            }
            // Deleting a disabled rule is legitimate; the
            // create-plan guard against silently activating a
            // disabled rule must not block deletion by spec.
            let mut candidate = rule.clone();
            candidate.enabled = true;
            let mut create = plan_create(&candidate, Backend::Iptables)?;
            if let Some(first) = create.args.first_mut() {
                *first = "-D".into();
            }
            create.summary = summary;
            create.destructive = true;
            Ok(create)
        }
        Backend::WindowsDefender => {
            let mut plan = mk(
                "netsh",
                vec![
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    format!("name={}", rule.name),
                ],
            );
            plan.warnings.push(
                "netsh deletes by name: this removes EVERY rule with this name, not just the selected one."
                    .into(),
            );
            Ok(plan)
        }
        Backend::MacPf => match &rule.app {
            Some(app) => Ok(mk(
                "/usr/libexec/ApplicationFirewall/socketfilterfw",
                vec!["--remove".into(), app.clone()],
            )),
            None => Err(
                "pf port rules are managed by the system pf.conf/anchors; deletion from here is not wired up yet".into(),
            ),
        },
        Backend::None => Err("Rule has no backend; nothing to delete".into()),
    }
}

pub fn plan_set_enabled(backend: Backend, enabled: bool) -> Result<PlannedCommand, String> {
    let summary = if enabled {
        "Turn firewall ON"
    } else {
        "Turn firewall OFF"
    }
    .to_string();
    let mk = |program: &str, args: Vec<String>| PlannedCommand {
        program: program.into(),
        args,
        summary: summary.clone(),
        requires_privilege: true,
        destructive: !enabled,
        warnings: if enabled {
            Vec::new()
        } else {
            vec!["Turning the firewall off exposes every listening service.".into()]
        },
    };
    match backend {
        Backend::Ufw => Ok(mk(
            "ufw",
            vec![
                "--force".into(),
                if enabled {
                    "enable".into()
                } else {
                    "disable".into()
                },
            ],
        )),
        Backend::WindowsDefender => Ok(mk(
            "netsh",
            vec![
                "advfirewall".into(),
                "set".into(),
                "allprofiles".into(),
                "state".into(),
                if enabled { "on".into() } else { "off".into() },
            ],
        )),
        Backend::MacPf => Ok(mk(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            vec![
                "--setglobalstate".into(),
                if enabled { "on".into() } else { "off".into() },
            ],
        )),
        Backend::Nftables | Backend::Iptables => Err(format!(
            "{} has no single on/off switch; rules and chain policies are the state",
            backend.label()
        )),
        Backend::None => Err("No firewall backend detected".into()),
    }
}

/// Execute a plan. Refuses without explicit confirmation. When the plan
/// needs privilege and we do not have it, escalates via `pkexec` if
/// available (the OS shows its own auth dialog); otherwise fails with
/// instructions instead of pretending.
/// Confirmation token bound to the exact planned argv: a token
/// minted for one command cannot execute another, so the plan the
/// user saw cannot be swapped between confirmation and execution.
/// Honesty: the token is a deterministic SHA-256 binding checksum,
/// not a secret — it is not unguessable, single-use, or expiring,
/// and anyone who knows the argv can recompute it. The host must
/// mint it only after real user confirmation and must never expose
/// minting to the requesting agent; it proves plan identity, not
/// user consent by itself.
pub fn confirmation_token(plan: &PlannedCommand) -> String {
    let mut c = String::from("crabby-firewall-confirm-v2");
    // Bind the presentation the user confirmed (summary, warnings,
    // destructive/privilege flags), not just argv: a warning added
    // after confirmation must invalidate the token.
    let fields = std::iter::once(plan.program.clone())
        .chain(plan.args.iter().cloned())
        .chain(std::iter::once(plan.summary.clone()))
        .chain(std::iter::once(plan.destructive.to_string()))
        .chain(std::iter::once(plan.requires_privilege.to_string()))
        .chain(std::iter::once(plan.warnings.len().to_string()))
        .chain(plan.warnings.iter().cloned());
    for f in fields {
        c.push_str(&format!("|{}:{}", f.len(), f));
    }
    foundation::crypto::sha256(c.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub fn execute_plan_with_token(plan: &PlannedCommand, token: &str) -> Result<String, String> {
    if token != confirmation_token(plan) {
        return Err("Confirmation token does not match this exact command; re-confirm".into());
    }
    execute_plan(plan, true)
}

/// Plan enabling/disabling one existing rule where the backend has a
/// real in-place toggle. ufw/nftables/iptables have none: refuse
/// honestly instead of delete+recreate (which would lose identity).
pub fn plan_set_rule_enabled(rule: &Rule, enabled: bool) -> Result<PlannedCommand, String> {
    check_rule_identity(rule)?;
    match rule.backend {
        Backend::WindowsDefender => Ok(PlannedCommand {
            program: "netsh".into(),
            args: vec!["advfirewall".into(), "firewall".into(), "set".into(), "rule".into(),
                format!("name={}", rule.name), "new".into(),
                format!("enable={}", if enabled {"yes"} else {"no"})],
            summary: format!("{} rule {}", if enabled {"Enable"} else {"Disable"}, rule.name),
            requires_privilege: true, destructive: !enabled,
            warnings: vec!["netsh sets by name: this changes EVERY rule with this name, not just the selected one.".into()],
        }),
        Backend::MacPf => {
            let app = rule.app.as_deref().ok_or("macOS Application Firewall toggles app rules only; pf port rules need an anchor reload")?;
            Ok(PlannedCommand {
                program: "/usr/libexec/ApplicationFirewall/socketfilterfw".into(),
                args: vec![if enabled {"--unblockapp".into()} else {"--blockapp".into()}, app.into()],
                summary: format!("{} app {}", if enabled {"Unblock"} else {"Block"}, app),
                requires_privilege: true, destructive: !enabled, warnings: vec![],
            })
        }
        b => Err(format!("{} has no in-place rule enable/disable; delete and recreate the rule instead (identity/order would change)", b.label())),
    }
}

pub fn execute_plan(plan: &PlannedCommand, confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err("Not confirmed: show the exact command and ask first".into());
    }
    // Defense in depth: PlannedCommand is sealed (only the planners
    // above construct it), but never exec anything outside the known
    // firewall backends even if a future planner regresses.
    if !matches!(
        plan.program.as_str(),
        "ufw"
            | "nft"
            | "iptables"
            | "netsh"
            | "pfctl"
            | "/usr/libexec/ApplicationFirewall/socketfilterfw"
    ) {
        return Err(format!(
            "Refusing to execute non-firewall program {:?}",
            plan.program
        ));
    }
    let (program, args): (String, Vec<String>) =
        if plan.requires_privilege && !is_privileged() && cfg!(target_os = "linux") {
            match which("pkexec") {
                Some(pk) => {
                    let mut a = vec![plan.program.clone()];
                    a.extend(plan.args.iter().cloned());
                    (pk.to_string_lossy().to_string(), a)
                }
                None => {
                    return Err(format!(
                        "This needs root and pkexec is not installed. Run it yourself: sudo {}",
                        plan.display()
                    ))
                }
            }
        } else {
            (plan.program.clone(), plan.args.clone())
        };
    // pkexec may wait on an interactive auth prompt: generous
    // deadline, still bounded output and drained pipes.
    let out = run_bounded_cmd(
        &program,
        &args,
        std::time::Duration::from_secs(120),
        1024 * 1024,
    )
    .map_err(|e| format!("could not run {program}: {e}"))?;
    if out.timed_out {
        return Err(format!("{} timed out after 120s", plan.display()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        Ok(if stdout.is_empty() {
            format!("Done: {}", plan.summary)
        } else {
            stdout
        })
    } else {
        Err(format!(
            "{} failed ({}): {}",
            plan.display(),
            out.status,
            if stderr.is_empty() { stdout } else { stderr }
        ))
    }
}

// ---------------------------------------------------------------- agent API

/// Semantic agent API: an agent never touches argv directly. It lists
/// and gets rules (read), discovers actions, and requests mutations.
/// Every mutation needs (a) the matching permission granted to the
/// session and (b) explicit human confirmation, and every request —
/// granted, denied, or unconfirmed — lands in the audit log. A granted
/// request returns the [`PlannedCommand`] for the host to execute via
/// [`execute_plan`]; the agent layer itself executes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    Read,
    CreateRule,
    DeleteRule,
    ToggleFirewall,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::Read => "firewall.read",
            Permission::CreateRule => "firewall.create_rule",
            Permission::DeleteRule => "firewall.delete_rule",
            Permission::ToggleFirewall => "firewall.toggle",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentAction {
    pub id: &'static str,
    pub label: &'static str,
    pub permission: Permission,
    pub needs_confirmation: bool,
    pub destructive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String, // "planned" | "denied" | "needs-confirmation" | "read"
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Length-prefixed canonical form, so field boundaries can never be
/// shifted by embedding a separator in e.g. a rule name.
fn audit_hash(e: &AuditEntry) -> String {
    let mut canonical = String::from("crabby-firewall-audit-v1");
    for field in [
        e.seq.to_string(),
        e.unix.to_string(),
        e.actor.clone(),
        e.action.clone(),
        e.target.clone(),
        e.outcome.clone(),
        e.detail.clone(),
        e.prev_hash.clone(),
    ] {
        canonical.push_str(&format!("|{}:{}", field.len(), field));
    }
    foundation::crypto::sha256(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub struct AgentSession {
    pub actor: String,
    permissions: BTreeSet<Permission>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    /// Hash/seq of the newest dropped entry: the checkpoint anchor
    /// the retained chain verifies against ("genesis"/0 initially).
    anchor_hash: String,
    anchor_seq: u64,
    seq: u64,
}

impl AgentSession {
    pub fn new(actor: &str, permissions: impl IntoIterator<Item = Permission>) -> Self {
        AgentSession {
            actor: cap_audit_field(actor),
            permissions: permissions.into_iter().collect(),
            audit: Vec::new(),
            audit_dropped: 0,
            anchor_hash: "genesis".into(),
            anchor_seq: 0,
            seq: 0,
        }
    }
    pub fn read_only(actor: &str) -> Self {
        Self::new(actor, [Permission::Read])
    }
    pub fn has(&self, p: Permission) -> bool {
        self.permissions.contains(&p)
    }
    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }
    /// Older entries dropped by the retention cap.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }
    /// Checkpoint anchor: (seq, hash) of the newest dropped entry,
    /// or (0, "genesis") when nothing has been dropped/restored.
    pub fn audit_anchor(&self) -> (u64, &str) {
        (self.anchor_seq, &self.anchor_hash)
    }
    /// Record an action performed outside the session API (GUI
    /// confirm path) into the same hash-chained audit log.
    pub fn record_external(&mut self, action: &str, target: &str, outcome: &str, detail: &str) {
        self.log(action, target, outcome, detail);
    }
    /// Restore a persisted audit log (see bundle::load_audit_checkpoint).
    /// The chain is verified against the supplied anchor before
    /// anything is adopted; on error the session is unchanged.
    pub fn restore_audit(
        &mut self,
        entries: Vec<AuditEntry>,
        dropped: u64,
        anchor_seq: u64,
        anchor_hash: String,
    ) -> Result<(), String> {
        // Checkpoint coherence: dropped counts exactly the
        // entries before the anchor, and a genesis anchor must
        // be genesis, or a forged chain re-roots at an
        // attacker-chosen prev_hash.
        if dropped != anchor_seq {
            return Err("audit checkpoint dropped/anchor mismatch".into());
        }
        if anchor_seq == 0 && anchor_hash != "genesis" {
            return Err("audit checkpoint genesis anchor mismatch".into());
        }
        if anchor_hash.is_empty()
            || anchor_hash.chars().count() > 128
            || anchor_hash
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            || has_identity_format_char(&anchor_hash)
        {
            return Err("bad audit checkpoint anchor hash".into());
        }
        let mut prev = anchor_hash.clone();
        let mut expect = anchor_seq
            .checked_add(1)
            .ok_or("audit anchor seq overflow")?;
        for e in &entries {
            if e.seq != expect {
                return Err(format!("audit seq gap at entry {}", e.seq));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if audit_hash(e) != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
            expect = expect.checked_add(1).unwrap_or(u64::MAX);
        }
        self.seq = entries.last().map(|e| e.seq).unwrap_or(anchor_seq);
        self.audit = entries;
        self.audit_dropped = dropped;
        self.anchor_seq = anchor_seq;
        self.anchor_hash = anchor_hash;
        // Enforce the cap on restored logs too (drain, not repeated
        // remove(0), which is quadratic on a hostile restore).
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            for old in self.audit.drain(..excess) {
                self.anchor_seq = old.seq;
                self.anchor_hash = old.hash;
                self.audit_dropped = self.audit_dropped.saturating_add(1);
            }
        }
        Ok(())
    }
    fn log(&mut self, action: &str, target: &str, outcome: &str, detail: &str) {
        let Some(next) = self.seq.checked_add(1) else {
            return; // seq exhausted: refuse rather than wrap/panic
        };
        self.seq = next;
        let mut entry = AuditEntry {
            seq: self.seq,
            unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            actor: cap_audit_field(&self.actor),
            action: cap_audit_field(action),
            target: cap_audit_field(target),
            outcome: cap_audit_field(outcome),
            detail: cap_audit_field(detail),
            prev_hash: self
                .audit
                .last()
                .map(|e| e.hash.clone())
                .unwrap_or_else(|| self.anchor_hash.clone()),
            hash: String::new(),
        };
        entry.hash = audit_hash(&entry);
        self.audit.push(entry);
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            for old in self.audit.drain(..excess) {
                self.anchor_seq = old.seq;
                self.anchor_hash = old.hash;
                self.audit_dropped += 1;
            }
        }
    }

    /// Verify the hash chain: editing, deleting, or reordering an
    /// entry breaks it. (Tail truncation is only detectable against
    /// an externally anchored head hash; the log is in-memory until
    /// a host persists it.)
    pub fn verify_audit(&self) -> Result<(), String> {
        let mut prev = self.anchor_hash.clone();
        for (i, e) in self.audit.iter().enumerate() {
            if Some(e.seq)
                != self
                    .anchor_seq
                    .checked_add(i as u64)
                    .and_then(|v| v.checked_add(1))
            {
                return Err(format!("audit seq gap at entry {}", e.seq));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if audit_hash(e) != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }

    pub fn actions(&self) -> Vec<AgentAction> {
        vec![
            AgentAction {
                id: "firewall.list_rules",
                label: "List rules",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.get_rule",
                label: "Get one rule",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.status",
                label: "Firewall status",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.create_rule",
                label: "Create allow/block rule",
                permission: Permission::CreateRule,
                needs_confirmation: true,
                destructive: false,
            },
            AgentAction {
                id: "firewall.delete_rule",
                label: "Delete rule",
                permission: Permission::DeleteRule,
                needs_confirmation: true,
                destructive: true,
            },
            AgentAction {
                id: "firewall.set_enabled",
                label: "Turn firewall on/off",
                permission: Permission::ToggleFirewall,
                needs_confirmation: true,
                destructive: true,
            },
            AgentAction {
                id: "firewall.health",
                label: "Backend health + counts",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.analyze",
                label: "Exposure analysis",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.export_rules",
                label: "Export rules JSON",
                permission: Permission::Read,
                needs_confirmation: false,
                destructive: false,
            },
            AgentAction {
                id: "firewall.set_rule_enabled",
                label: "Enable/disable one rule",
                permission: Permission::ToggleFirewall,
                needs_confirmation: true,
                destructive: true,
            },
        ]
    }

    fn require_read(&mut self, action: &str) -> Result<(), String> {
        if self.has(Permission::Read) {
            Ok(())
        } else {
            self.log(action, "-", "denied", "missing firewall.read");
            Err("Permission denied: firewall.read not granted".into())
        }
    }

    pub fn list_rules<'a>(
        &mut self,
        snap: &'a Snapshot,
        query: &str,
    ) -> Result<Vec<&'a Rule>, String> {
        self.require_read("firewall.list_rules")?;
        let out = snap.search(query);
        self.log(
            "firewall.list_rules",
            query,
            "read",
            &format!("{} rules", out.len()),
        );
        Ok(out)
    }

    pub fn get_rule<'a>(
        &mut self,
        snap: &'a Snapshot,
        id: &str,
    ) -> Result<Option<&'a Rule>, String> {
        self.require_read("firewall.get_rule")?;
        let out = snap.get(id);
        self.log(
            "firewall.get_rule",
            id,
            "read",
            if out.is_some() { "found" } else { "not found" },
        );
        Ok(out)
    }

    pub fn status<'a>(&mut self, snap: &'a Snapshot) -> Result<&'a FirewallStatus, String> {
        self.require_read("firewall.status")?;
        self.log(
            "firewall.status",
            snap.status.backend.label(),
            "read",
            &snap.status.headline(),
        );
        Ok(&snap.status)
    }

    pub fn health(&mut self, snap: &Snapshot) -> Result<String, String> {
        self.require_read("firewall.health")?;
        let out = bundle::health_json(snap);
        self.log("firewall.health", snap.status.backend.label(), "read", &out);
        Ok(out)
    }
    pub fn analyze(&mut self, snap: &Snapshot) -> Result<Vec<String>, String> {
        self.require_read("firewall.analyze")?;
        let out = bundle::analyze(snap);
        self.log(
            "firewall.analyze",
            "-",
            "read",
            &format!("{} warnings", out.len()),
        );
        Ok(out)
    }
    pub fn export_rules(&mut self, snap: &Snapshot) -> Result<String, String> {
        self.require_read("firewall.export_rules")?;
        self.log(
            "firewall.export_rules",
            "-",
            "read",
            &format!("{} rules", snap.rules.len()),
        );
        Ok(bundle::export_rules_json(snap))
    }
    pub fn request_set_rule_enabled(
        &mut self,
        snap: &Snapshot,
        rule_id: &str,
        enabled: bool,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.set_rule_enabled",
            Permission::ToggleFirewall,
            rule_id,
            confirmed,
        )?;
        self.require_available("firewall.set_rule_enabled", snap)?;
        let rule = self.unique_rule("firewall.set_rule_enabled", snap, rule_id)?;
        match plan_set_rule_enabled(rule, enabled) {
            Ok(mut plan) => {
                self.push_snapshot_warnings(&mut plan, snap);
                self.log(
                    "firewall.set_rule_enabled",
                    rule_id,
                    "planned",
                    &plan.display(),
                );
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.set_rule_enabled", rule_id, "denied", &e);
                Err(e)
            }
        }
    }

    /// Mutations need a snapshot that was actually read: planning
    /// against an unavailable backend's empty rule list skips every
    /// duplicate/conflict check and reads as false-ready.
    fn require_available(&mut self, action: &str, snap: &Snapshot) -> Result<(), String> {
        if snap.status.available {
            Ok(())
        } else {
            let e = format!(
                "firewall backend unavailable ({}); refresh before changing rules",
                snap.status.detail
            );
            self.log(action, "-", "denied", &e);
            Err(e)
        }
    }

    /// Surface snapshot quality on the plan the human confirms:
    /// parser warnings (partial ruleset) and unknown/stale
    /// capture time mean duplicate/conflict checks may be
    /// incomplete, which must not read as a clean basis.
    fn push_snapshot_warnings(&self, plan: &mut PlannedCommand, snap: &Snapshot) {
        for w in &snap.warnings {
            plan.push_warning(format!("snapshot warning: {w}"));
        }
        if snap.captured_at <= 0 {
            plan.push_warning(
                "snapshot capture time is unknown; refresh before relying on this plan".into(),
            );
        } else if snapshot_is_stale(snap.captured_at, now_unix_secs(), 3600) {
            plan.push_warning(
                "snapshot capture is stale (over an hour old); refresh before relying on this plan"
                    .into(),
            );
        }
    }

    /// The one rule with `rule_id`, on the snapshot's own backend.
    /// Duplicate ids or a backend mismatch are inconsistent state:
    /// never silently act on the first match or another backend.
    fn unique_rule<'a>(
        &mut self,
        action: &str,
        snap: &'a Snapshot,
        rule_id: &str,
    ) -> Result<&'a Rule, String> {
        let mut matches = snap.rules.iter().filter(|r| r.id == rule_id);
        let rule = match (matches.next(), matches.next()) {
            (Some(r), None) => r,
            (Some(_), Some(_)) => {
                let e = format!("rule id {rule_id:?} is ambiguous (duplicate ids); refresh first");
                self.log(action, rule_id, "denied", &e);
                return Err(e);
            }
            _ => {
                let e = format!("No rule with id {rule_id:?} (refresh first)");
                self.log(action, rule_id, "denied", &e);
                return Err(e);
            }
        };
        if rule.backend != snap.status.backend {
            let e = format!(
                "rule {rule_id:?} belongs to {} but the snapshot backend is {}; refresh first",
                rule.backend.label(),
                snap.status.backend.label()
            );
            self.log(action, rule_id, "denied", &e);
            return Err(e);
        }
        Ok(rule)
    }

    fn gate(
        &mut self,
        action: &str,
        permission: Permission,
        target: &str,
        confirmed: bool,
    ) -> Result<(), String> {
        if !self.has(permission) {
            self.log(
                action,
                target,
                "denied",
                &format!("missing {}", permission.label()),
            );
            return Err(format!(
                "Permission denied: {} not granted",
                permission.label()
            ));
        }
        if !confirmed {
            self.log(
                action,
                target,
                "needs-confirmation",
                "human confirmation not given",
            );
            return Err("Needs explicit human confirmation before this can run".into());
        }
        Ok(())
    }

    pub fn request_create(
        &mut self,
        snap: &Snapshot,
        rule: &Rule,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.create_rule",
            Permission::CreateRule,
            &rule.name,
            confirmed,
        )?;
        self.require_available("firewall.create_rule", snap)?;
        match plan_create(rule, snap.status.backend) {
            Ok(mut plan) => {
                // Duplicate/shadowed/conflicting against the current
                // set must be surfaced, never planned as plain "ok".
                if snap.rules.len() >= analysis::MAX_ANALYZE_RULES {
                    plan.push_warning(
                        "too many existing rules to check for duplicates/conflicts".into(),
                    );
                } else {
                    let mut all = snap.rules.clone();
                    // The plan targets the snapshot backend, so the
                    // duplicate check must compare on that plane.
                    let mut candidate = rule.clone();
                    candidate.backend = snap.status.backend;
                    all.push(candidate);
                    for f in analysis::analyze_rules(&all) {
                        if f.later == snap.rules.len() {
                            plan.push_warning(f.message);
                        }
                    }
                }
                self.push_snapshot_warnings(&mut plan, snap);
                self.log(
                    "firewall.create_rule",
                    &rule.name,
                    "planned",
                    &plan.display(),
                );
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.create_rule", &rule.name, "denied", &e);
                Err(e)
            }
        }
    }

    pub fn request_delete(
        &mut self,
        snap: &Snapshot,
        rule_id: &str,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.delete_rule",
            Permission::DeleteRule,
            rule_id,
            confirmed,
        )?;
        self.require_available("firewall.delete_rule", snap)?;
        let rule = self.unique_rule("firewall.delete_rule", snap, rule_id)?;
        match plan_delete(rule) {
            Ok(mut plan) => {
                self.push_snapshot_warnings(&mut plan, snap);
                self.log("firewall.delete_rule", rule_id, "planned", &plan.display());
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.delete_rule", rule_id, "denied", &e);
                Err(e)
            }
        }
    }

    pub fn request_set_enabled(
        &mut self,
        snap: &Snapshot,
        enabled: bool,
        confirmed: bool,
    ) -> Result<PlannedCommand, String> {
        self.gate(
            "firewall.set_enabled",
            Permission::ToggleFirewall,
            if enabled { "on" } else { "off" },
            confirmed,
        )?;
        self.require_available("firewall.set_enabled", snap)?;
        match plan_set_enabled(snap.status.backend, enabled) {
            Ok(plan) => {
                self.log(
                    "firewall.set_enabled",
                    &plan.summary,
                    "planned",
                    &plan.display(),
                );
                Ok(plan)
            }
            Err(e) => {
                self.log("firewall.set_enabled", &e, "denied", &e);
                Err(e)
            }
        }
    }
}

// ---------------------------------------------------------------- JSON out

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn rule_to_json(r: &Rule) -> String {
    let ports = match r.ports {
        Some((a, b)) => format!("[{a},{b}]"),
        None => "null".into(),
    };
    let app = match &r.app {
        Some(a) => format!("\"{}\"", json_escape(a)),
        None => "null".into(),
    };
    let remote = match &r.remote {
        Some(a) => format!("\"{}\"", json_escape(a)),
        None => "null".into(),
    };
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"enabled\":{},\"action\":\"{}\",\"direction\":\"{}\",\"protocol\":\"{}\",\"ports\":{},\"app\":{},\"remote\":{},\"profile\":\"{}\",\"backend\":\"{}\"}}",
        json_escape(&r.id),
        json_escape(&r.name),
        r.enabled,
        r.action.label(),
        r.direction.label(),
        r.protocol.label(),
        ports,
        app,
        remote,
        r.profile.label(),
        r.backend.label()
    )
}

pub fn snapshot_to_json(snap: &Snapshot) -> String {
    let rules: Vec<String> = snap.rules.iter().map(rule_to_json).collect();
    // Parser warnings (partial/truncated/conflicting evidence) are
    // part of the verdict: exporting without them presented a
    // partial ruleset as a clean complete one.
    let warnings: Vec<String> = snap
        .warnings
        .iter()
        .map(|w| format!("\"{}\"", json_escape(w)))
        .collect();
    format!(
        "{{\"backend\":\"{}\",\"available\":{},\"enabled\":{},\"profile\":\"{}\",\"detail\":\"{}\",\"privileged\":{},\"warnings\":[{}],\"rules\":[{}]}}",
        snap.status.backend.label(),
        snap.status.available,
        match snap.status.enabled {
            Some(b) => b.to_string(),
            None => "null".into(),
        },
        snap.status.profile.label(),
        json_escape(&snap.status.detail),
        snap.status.privileged,
        warnings.join(","),
        rules.join(",")
    )
}

// ---------------------------------------------------------------- CLI args

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !has_identity_format_char(&c.to_string()))
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        // Truncated output is a partial ruleset, never a complete
        // snapshot: later deny rules may be past the cut.
        !self.timed_out && !self.truncated && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        (kept, truncated)
    })
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let (stdout, t1) = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let (stderr, t2) = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        // Process succeeded but output was truncated: not a
        // complete result, so success() must say so.
        assert!(out.status.success() && !out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--demo=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub json: bool,
    pub demo: bool,
    pub help: bool,
    pub locale: Option<bundle::Locale>,
    pub log: Option<String>,
}

pub const HELP: &str = "\
Crabby Firewall — firewall status and rules on the Crabby UI engine

Usage: crabby-firewall [--theme light|dark|glass] [--render out.png]
                       [--once] [--json] [--demo] [--locale en|fr|de|es] [--log path]

  --theme <name>   Light, Dark or Glass (default: Glass)
  --render <path>  Render one frame headlessly to a PNG and exit
  --once           Print status + rules to stdout and exit
  --json           With --once: machine-readable snapshot
  --demo           Use clearly-labelled demo rules (screenshots)
  --locale <code>  UI language en/fr/de/es (chrome strings)
  --log <path>     With --once: parse a ufw/kernel log file and summarise it (read-only)
  --help           This text

In the window: type to search, Up/Down select, N new rule,
Delete removes the selected rule (asks first, shows the exact
command), F5 refresh. Mutations always confirm + need root/admin.
";

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--demo" => "--demo",
            "--locale" => "--locale",
            "--log" => "--log",
            "--theme" => "--theme",
            "--render" => "--render",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--demo" => {
                no_value(&inline, "--demo")?;
                a.demo = true;
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale = Some(bundle::Locale::parse(&v).ok_or(format!("unknown locale {v:?}"))?);
            }
            "--log" => a.log = Some(take_value(inline, &mut it, "--log")?),
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

// ---------------------------------------------------------------- PNG out
// Stored-block zlib PNG: valid everywhere, zero dependencies. Larger
// than a compressed PNG; fine for screenshots (marketing copies are
// recompressed). Same ARGB framebuffer convention as the other apps.

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Hostile dimensions must not overflow or force a huge
    // allocation: cap total pixels and use checked arithmetic.
    // Invalid dimensions yield an empty vec (no PNG), never a panic.
    const MAX_PIXELS: u64 = 64 * 1024 * 1024;
    if width == 0 || height == 0 || width as u64 * height as u64 > MAX_PIXELS {
        return Vec::new();
    }
    let (w, h) = (width as usize, height as usize);
    let Some(cap) = h.checked_mul(1 + w * 3) else {
        return Vec::new();
    };
    let mut raw = Vec::with_capacity(cap);
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push(((px >> 16) & 0xff) as u8);
            raw.push(((px >> 8) & 0xff) as u8);
            raw.push((px & 0xff) as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(chunk) = chunks.next() {
        zlib.push(if chunks.peek().is_none() { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    const UFW: &str = "\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     LIMIT IN    Anywhere
[ 2] 80,443/tcp                 ALLOW IN    Anywhere
[ 3] 8080                       DENY IN     192.168.1.0/24
[ 4] OpenSSH                    ALLOW IN    Anywhere
[ 5] Anywhere                   ALLOW OUT   10.0.0.5
[ 6] 6000:6007/udp              ALLOW IN    Anywhere
";

    #[test]
    fn ufw_parses_status_defaults_and_rules() {
        let snap = parse_ufw_status(UFW);
        assert_eq!(snap.status.enabled, Some(true));
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Allow));
        assert_eq!(snap.rules.len(), 6);
        let ssh = &snap.rules[0];
        assert_eq!(ssh.action, Action::Limit);
        assert_eq!(ssh.ports, Some((22, 22)));
        assert_eq!(ssh.protocol, Protocol::Tcp);
        assert_eq!(ssh.number, Some(1));
        assert_eq!(snap.rules[2].remote.as_deref(), Some("192.168.1.0/24"));
        assert_eq!(snap.rules[3].app.as_deref(), Some("OpenSSH"));
        assert_eq!(snap.rules[4].direction, Direction::Outbound);
        assert_eq!(snap.rules[5].ports, Some((6000, 6007)));
        assert_eq!(snap.rules[5].protocol, Protocol::Udp);
    }

    #[test]
    fn ufw_inactive_and_garbage() {
        let snap = parse_ufw_status("Status: inactive\n");
        assert_eq!(snap.status.enabled, Some(false));
        assert!(snap.rules.is_empty());
        let snap = parse_ufw_status("not ufw output at all\n[ x] junk\n");
        assert!(snap.rules.is_empty());
    }

    const NFT: &str = "\
table inet filter {
\tchain input {
\t\ttype filter hook input priority 0; policy drop;
\t\tct state established,related accept
\t\ttcp dport 22 accept comment \"ssh\" # handle 7
\t\ttcp dport { 80, 443 } accept comment \"web\"
\t\tip saddr 10.0.0.0/8 tcp dport 5432 drop
\t\tudp dport 53 accept
\t}
\tchain output {
\t\ttype filter hook output priority 0; policy accept;
\t\ttcp dport 443 accept
\t}
}
";

    #[test]
    fn nft_parses_policies_ports_handles() {
        let snap = parse_nft_ruleset(NFT);
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Allow));
        let ssh = snap.rules.iter().find(|r| r.name == "ssh").unwrap();
        assert_eq!(ssh.ports, Some((22, 22)));
        assert_eq!(ssh.handle, Some(7));
        let web = snap.rules.iter().find(|r| r.name == "web").unwrap();
        assert_eq!(web.ports, Some((80, 443)));
        let db = snap
            .rules
            .iter()
            .find(|r| r.ports == Some((5432, 5432)))
            .unwrap();
        assert_eq!(db.action, Action::Block);
        assert_eq!(db.remote.as_deref(), Some("10.0.0.0/8"));
        let out = snap
            .rules
            .iter()
            .find(|r| r.direction == Direction::Outbound)
            .unwrap();
        assert_eq!(out.ports, Some((443, 443)));
    }

    const IPT: &str = "\
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp --dport 5432 -j DROP -m comment --comment \"db\"
-A OUTPUT -p udp --dport 53 -j ACCEPT
";

    #[test]
    fn iptables_parses_policies_and_rules() {
        let snap = parse_iptables_s(IPT);
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Allow));
        assert_eq!(snap.rules.len(), 4);
        assert_eq!(snap.rules[1].ports, Some((22, 22)));
        assert_eq!(snap.rules[2].name, "db");
        assert_eq!(snap.rules[2].remote.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(snap.rules[3].direction, Direction::Outbound);
    }

    #[test]
    fn pf_and_netsh_parsers() {
        let snap = parse_pf_rules(
            "pass in proto tcp from any to any port 22\nblock drop in proto udp from 10.0.0.0/8 to any port 53\n",
        );
        assert_eq!(snap.rules.len(), 2);
        assert_eq!(snap.rules[0].action, Action::Allow);
        assert_eq!(snap.rules[1].action, Action::Block);
        assert_eq!(snap.rules[1].ports, Some((53, 53)));

        let rule = parse_netsh_rule(
            "Rule Name:                            Crabby: Web\nEnabled:                              Yes\nDirection:                            In\nProfiles:                             Private\nAction:                               Allow\nProtocol:                             TCP\nLocalPort:                            8080\nProgram:                              Any\nRemoteIP:                             Any\n",
        )
        .unwrap();
        assert_eq!(rule.name, "Crabby: Web");
        assert_eq!(rule.profile, Profile::Home);
        assert_eq!(rule.ports, Some((8080, 8080)));
        assert!(rule.app.is_none());
    }

    #[test]
    fn validation_catches_bad_rules() {
        let ok = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );
        assert!(ok.validate().is_ok());

        let mut bad = ok.clone();
        bad.name = "x; rm -rf /".into();
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.ports = Some((0, 0));
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.ports = Some((9000, 8000));
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.remote = Some("999.1.1.1/99".into());
        assert!(bad.validate().is_err());
        bad = ok.clone();
        bad.app = Some("/usr/bin/app".into());
        assert!(bad.validate().is_err(), "port+app both set");
        bad = ok.clone();
        bad.ports = None;
        assert!(bad.validate().is_err(), "neither port nor app");
        assert!(valid_remote("192.168.1.0/24"));
        assert!(valid_remote("::1/128"));
        assert!(!valid_remote("10.0.0.0/33"));
        assert!(!valid_remote("example.com"));
    }

    #[test]
    fn warnings_flag_lockout_and_exposure() {
        let ssh_block = Rule::new_port(
            "No ssh",
            Action::Block,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::All,
            Backend::Ufw,
        );
        assert!(ssh_block
            .warnings()
            .iter()
            .any(|w| w.contains("lock yourself out")));
        let rdp = Rule::new_port(
            "RDP",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (3389, 3389),
            Profile::Public,
            Backend::Ufw,
        );
        assert_eq!(rdp.warnings().len(), 2);
        let scoped = {
            let mut r = rdp.clone();
            r.remote = Some("10.0.0.0/8".into());
            r.profile = Profile::Home;
            r
        };
        assert!(scoped.warnings().is_empty());
    }

    #[test]
    fn plans_are_exact_argv_per_backend() {
        let rule = Rule::new_port(
            "Web dev",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );
        let plan = plan_create(&rule, Backend::Ufw).unwrap();
        assert_eq!(
            plan.display(),
            "ufw allow in 8080/tcp comment \"crabby: Web dev\""
        );
        assert!(plan.requires_privilege);

        let plan = plan_create(&rule, Backend::Nftables).unwrap();
        assert_eq!(plan.program, "nft");
        assert!(plan
            .args()
            .last()
            .unwrap()
            .contains("tcp dport 8080 accept"));

        let plan = plan_create(&rule, Backend::Iptables).unwrap();
        assert!(plan
            .display()
            .contains("-A INPUT -p tcp --dport 8080 -j ACCEPT"));

        let app = Rule::new_app(
            "Editor",
            Action::Block,
            Direction::Outbound,
            "C:\\Apps\\editor.exe",
            Profile::Public,
            Backend::WindowsDefender,
        );
        let plan = plan_create(&app, Backend::WindowsDefender).unwrap();
        assert!(plan.display().contains("program=C:\\Apps\\editor.exe"));
        assert!(plan.display().contains("profile=public"));
        // App rules are honestly refused where the backend cannot do them.
        assert!(plan_create(&app, Backend::Ufw).is_err());
        assert!(plan_create(&app, Backend::Nftables).is_err());
        assert!(plan_create(&rule, Backend::MacPf).is_err());
        assert!(plan_create(&rule, Backend::None).is_err());
    }

    #[test]
    fn delete_plans_need_exact_identity() {
        let snap = parse_ufw_status(UFW);
        let plan = plan_delete(&snap.rules[0]).unwrap();
        assert_eq!(plan.display(), "ufw --force delete 1");
        assert!(plan.destructive);

        let snap = parse_nft_ruleset(NFT);
        let ssh = snap.rules.iter().find(|r| r.name == "ssh").unwrap();
        assert_eq!(
            plan_delete(ssh).unwrap().display(),
            "nft delete rule inet filter input handle 7"
        );
        let web = snap.rules.iter().find(|r| r.name == "web").unwrap();
        assert!(plan_delete(web).is_err(), "no handle, no delete");

        let snap = parse_iptables_s(IPT);
        let plan = plan_delete(&snap.rules[1]).unwrap();
        assert!(plan.display().starts_with("iptables -D INPUT"));
    }

    #[test]
    fn execute_refuses_without_confirmation() {
        // PlannedCommand is sealed: only planners construct one, so an
        // agent/host cannot hand execute_plan an arbitrary program.
        let snap = demo_snapshot();
        let rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );
        let plan = plan_create(&rule, snap.status.backend).unwrap();
        assert_eq!(plan.program(), "ufw");
        assert!(execute_plan(&plan, false).is_err());
    }

    #[test]
    fn search_matches_terms() {
        let snap = demo_snapshot();
        assert_eq!(snap.search("").len(), snap.rules.len());
        assert!(snap.search("ssh").iter().any(|r| r.name == "SSH"));
        assert!(snap
            .search("allow tcp")
            .iter()
            .all(|r| r.action == Action::Allow));
        assert!(snap.search("nonexistent-thing").is_empty());
        assert_eq!(snap.counts().0, snap.rules.len());
    }

    #[test]
    fn agent_permissions_confirmation_and_audit() {
        let snap = demo_snapshot();
        let rule = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::Home,
            Backend::Ufw,
        );

        // Read-only agent: can list, cannot create even with confirmation.
        let mut ro = AgentSession::read_only("agent-ro");
        assert!(ro.list_rules(&snap, "").is_ok());
        assert!(ro.request_create(&snap, &rule, true).is_err());

        // Writer without confirmation: refused, audited.
        let mut w = AgentSession::new(
            "agent-w",
            [
                Permission::Read,
                Permission::CreateRule,
                Permission::DeleteRule,
            ],
        );
        assert!(w.request_create(&snap, &rule, false).is_err());
        let plan = w.request_create(&snap, &rule, true).unwrap();
        assert_eq!(plan.program(), "ufw");
        let id = snap.rules[0].id.clone();
        assert!(
            w.request_delete(&snap, &id, true).is_err(),
            "demo rule has no ufw number"
        );
        assert!(
            w.request_set_enabled(&snap, false, true).is_err(),
            "no toggle permission"
        );

        let outcomes: Vec<&str> = w.audit_log().iter().map(|e| e.outcome.as_str()).collect();
        assert_eq!(
            outcomes,
            vec!["needs-confirmation", "planned", "denied", "denied"]
        );
        assert!(w.audit_log().iter().all(|e| e.actor == "agent-w"));
        assert_eq!(w.actions().len(), 10);
        // Hash chain verifies; a missing-rule delete is audited too.
        assert!(w.verify_audit().is_ok());
        assert!(w.request_delete(&snap, "no-such-rule", true).is_err());
        let last = w.audit_log().last().unwrap();
        assert_eq!(last.outcome, "denied");
        assert!(last.detail.contains("No rule with id"));
        assert!(w.verify_audit().is_ok());
        let mut tampered = AgentSession::read_only("agent-x");
        tampered.audit = w.audit_log().to_vec();
        tampered.audit[0].detail = "edited".into();
        assert!(tampered.verify_audit().is_err());
    }

    #[test]
    fn json_and_args() {
        let snap = demo_snapshot();
        let json = snapshot_to_json(&snap);
        assert!(json.starts_with("{\"backend\":\"ufw\""));
        assert!(json.contains("\"name\":\"SSH\""));
        let a = parse_args(
            ["--theme", "dark", "--once", "--json"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once && a.json);
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00], 2, 1);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
    }

    #[test]
    fn detect_is_honest_on_this_machine() {
        // Whatever this machine has, the snapshot must explain itself
        // and never invent rules for an unavailable backend.
        let snap = detect_snapshot();
        assert!(!snap.status.detail.is_empty());
        if !snap.status.available {
            assert!(snap.rules.is_empty());
            assert!(!snap.warnings.is_empty());
        }
    }
    #[test]
    fn bundle_token_rule_toggle_and_agent_verbs() {
        let snap = demo_snapshot();
        let rule = snap.rules[0].clone();
        // ufw has no in-place toggle: honest refusal.
        assert!(plan_set_rule_enabled(&rule, false)
            .unwrap_err()
            .contains("no in-place"));
        let mut win = rule.clone();
        win.backend = Backend::WindowsDefender;
        let plan = plan_set_rule_enabled(&win, false).unwrap();
        assert!(plan.display().contains("new enable=no"));
        assert!(plan.args.iter().any(|a| a == "new") && plan.args.iter().any(|a| a == "enable=no"));
        let tok = confirmation_token(&plan);
        assert!(execute_plan_with_token(&plan, "wrong").is_err());
        assert_ne!(
            tok,
            confirmation_token(&plan_set_rule_enabled(&win, true).unwrap())
        );
        let mut ro = AgentSession::read_only("agent-x");
        assert!(ro.health(&snap).unwrap().contains("\"available\":true"));
        assert!(ro.export_rules(&snap).unwrap().contains("rules"));
        let _ = ro.analyze(&snap).unwrap();
        assert!(ro.actions().iter().any(|a| a.id == "firewall.health"));
        assert!(ro
            .request_set_rule_enabled(&snap, &rule.id, false, true)
            .is_err()); // no permission
        let a = parse_args(
            ["--locale=fr", "--log", "/tmp/x.log"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.locale, Some(bundle::Locale::Fr));
        assert_eq!(a.log.as_deref(), Some("/tmp/x.log"));
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_anchor_and_chain_verifies() {
        let mut s = AgentSession::read_only("agent-cap");
        let long = "f".repeat(5000);
        for _ in 0..(AUDIT_CAP + 9) {
            s.record_external("act", &long, "read", &long);
        }
        assert_eq!(s.audit_log().len(), AUDIT_CAP);
        assert_eq!(s.audit_dropped(), 9);
        let (anchor_seq, anchor_hash) = s.audit_anchor();
        assert_eq!(anchor_seq, 9);
        assert_ne!(anchor_hash, "genesis");
        assert_eq!(s.audit_log()[0].seq, 10);
        assert_eq!(s.audit_log()[0].prev_hash, anchor_hash);
        assert!(s.audit_log()[0].detail.chars().count() <= AUDIT_FIELD_CAP);
        s.verify_audit().unwrap();
        // Restore round-trip through the checkpoint shape.
        let mut s2 = AgentSession::read_only("agent-cap2");
        s2.restore_audit(
            s.audit_log().to_vec(),
            s.audit_dropped(),
            anchor_seq,
            anchor_hash.to_string(),
        )
        .unwrap();
        s2.verify_audit().unwrap();
        s2.record_external("act", "t", "read", "d");
        assert_eq!(s2.audit_log().last().unwrap().seq, (AUDIT_CAP + 10) as u64);
        // Tampered restore refused, session unchanged.
        let mut bad = s.audit_log().to_vec();
        bad[0].detail = "edited".into();
        let mut s3 = AgentSession::read_only("agent-cap3");
        assert!(s3
            .restore_audit(bad, 9, anchor_seq, anchor_hash.to_string())
            .is_err());
        assert!(s3.audit_log().is_empty());
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;
    fn rule(action: Action, proto: Protocol) -> Rule {
        Rule::new_port(
            "Web",
            action,
            Direction::Inbound,
            proto,
            (53, 53),
            Profile::All,
            Backend::Ufw,
        )
    }
    #[test]
    fn hostile_ufw_truncated_and_garbage_status() {
        // Truncated numbered lines must not panic on column slicing.
        let snap = parse_ufw_status("Status: active\n[ 1] 22/tcp ALLOW\n[ 2] ALLOW\n[ 3]\n");
        assert!(snap.rules.len() <= 2);
        let snap = parse_ufw_status("Status: banana\n");
        assert_eq!(snap.status.enabled, None);
        let snap = parse_ufw_status("total garbage\n");
        assert!(!snap.status.available);
        // Duplicate numbers: unique ids + a warning, never silent.
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 1] 80/tcp ALLOW IN Anywhere\n",
        );
        assert_ne!(snap.rules[0].id, snap.rules[1].id);
        assert!(
            snap.warnings.iter().any(|w| w.contains("duplicate")),
            "{:?}",
            snap.warnings
        );
        // Duplicate Status/Default lines: first wins, a later
        // spoofed line must not flip OFF to on or widen defaults.
        let snap = parse_ufw_status(
            "Status: inactive\nDefault: deny (incoming), deny (outgoing)\nStatus: active\nDefault: allow (incoming), allow (outgoing)\n",
        );
        assert_eq!(snap.status.enabled, Some(false));
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert_eq!(snap.status.default_outbound, Some(Action::Block));
        assert!(
            snap.warnings.iter().any(|w| w.contains("duplicate")),
            "{:?}",
            snap.warnings
        );
        // Port list represented as a span must be flagged.
        let snap = parse_ufw_status("Status: active\n[ 1] 80,443/tcp ALLOW IN Anywhere\n");
        assert!(
            snap.warnings.iter().any(|w| w.contains("span")),
            "{:?}",
            snap.warnings
        );
    }
    #[test]
    fn hostile_remote_and_app_validation() {
        for bad in [
            "10.0.0.0/+24",
            "10.0.0.0/024",
            "10.0.0.0/ 24",
            " 10.0.0.0/24",
            "10.0.0.0/24\n",
            "10.0.0.0/",
            "/24",
            "10.0.0.0/24/1",
        ] {
            assert!(!valid_remote(bad), "{bad:?}");
        }
        assert!(valid_remote("10.0.0.0/0") && valid_remote("::1/128"));
        for bad_app in [
            "/usr/bin/app\revil",
            "/usr/bin/\u{1b}[31mapp",
            "--setglobalstate",
            "-x",
        ] {
            let app = Rule::new_app(
                "App",
                Action::Allow,
                Direction::Inbound,
                bad_app,
                Profile::All,
                Backend::MacPf,
            );
            assert!(app.validate().is_err(), "{bad_app:?}");
        }
    }
    #[test]
    fn hostile_plan_never_silently_downgrades() {
        // Log/Limit must never silently become block/accept.
        assert!(plan_create(&rule(Action::Log, Protocol::Tcp), Backend::WindowsDefender).is_err());
        assert!(plan_create(
            &rule(Action::Limit, Protocol::Tcp),
            Backend::WindowsDefender
        )
        .is_err());
        assert!(plan_create(&rule(Action::Limit, Protocol::Tcp), Backend::Nftables).is_err());
        assert!(plan_create(&rule(Action::Limit, Protocol::Tcp), Backend::Iptables).is_err());
        // TcpUdp/Any port rules must not silently become tcp-only.
        assert!(plan_create(&rule(Action::Allow, Protocol::TcpUdp), Backend::Nftables).is_err());
        assert!(plan_create(&rule(Action::Allow, Protocol::Any), Backend::Iptables).is_err());
        assert!(plan_create(
            &rule(Action::Allow, Protocol::TcpUdp),
            Backend::WindowsDefender
        )
        .is_err());
        let plan = plan_create(&rule(Action::Allow, Protocol::TcpUdp), Backend::Ufw).unwrap();
        assert!(plan.args().iter().any(|a| a == "53"), "{:?}", plan.args());
        // Forward must not silently become inbound.
        let mut fwd = rule(Action::Allow, Protocol::Tcp);
        fwd.direction = Direction::Forward;
        assert!(plan_create(&fwd, Backend::Ufw).is_err());
        assert!(plan_create(&fwd, Backend::WindowsDefender).is_err());
        // macOS app firewall is inbound-only; outbound/remote must refuse.
        let mut app = Rule::new_app(
            "App",
            Action::Block,
            Direction::Outbound,
            "/Applications/X.app",
            Profile::All,
            Backend::MacPf,
        );
        assert!(plan_create(&app, Backend::MacPf).is_err());
        app.direction = Direction::Inbound;
        app.remote = Some("10.0.0.0/8".into());
        assert!(plan_create(&app, Backend::MacPf).is_err());
        // Linux has no profiles: a Home rule planned on ufw must warn it applies everywhere.
        let mut home = rule(Action::Allow, Protocol::Tcp);
        home.profile = Profile::Home;
        let plan = plan_create(&home, Backend::Ufw).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("profile")),
            "{:?}",
            plan.warnings()
        );
    }
    #[test]
    fn hostile_display_escapes_and_delete_identity() {
        let plan = PlannedCommand {
            program: "netsh".into(),
            args: vec!["name=a\"b c\nd\u{1b}e".into()],
            summary: "x".into(),
            requires_privilege: true,
            destructive: true,
            warnings: vec![],
        };
        let d = plan.display();
        assert!(!d.contains('\n') && !d.contains('\u{1b}'), "{d:?}");
        assert!(d.contains("\\\""), "{d:?}");
        let mut win = rule(Action::Allow, Protocol::Tcp);
        win.backend = Backend::WindowsDefender;
        win.name = "x\"\n evil".into();
        assert!(plan_delete(&win).is_err());
        assert!(plan_set_rule_enabled(&win, false).is_err());
        let mut ufw = rule(Action::Allow, Protocol::Tcp);
        ufw.number = Some(0);
        assert!(plan_delete(&ufw).is_err());
    }
    #[test]
    fn hostile_png_and_audit_anchor_overflow() {
        assert!(encode_png_argb(&[0], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0], 0, 10).is_empty());
        assert!(encode_png_argb(&[0], 100_000, 100_000).is_empty());
        let mut s = AgentSession::read_only("x");
        let e = AuditEntry {
            seq: 0,
            unix: 0,
            actor: "a".into(),
            action: "a".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "h".into(),
            hash: "h".into(),
        };
        assert!(s
            .restore_audit(vec![e], u64::MAX, u64::MAX, "h".into())
            .is_err());
    }
    #[test]
    fn hostile_garbage_backends_not_available() {
        assert!(!parse_nft_ruleset("hello world\n").status.available);
        assert!(!parse_iptables_s("hello world\n").status.available);
    }
    #[test]
    fn hostile_request_create_warns_duplicate() {
        let snap = demo_snapshot();
        let dup = Rule::new_port(
            "Web again",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Ufw,
        );
        let mut w = AgentSession::new("w", [Permission::Read, Permission::CreateRule]);
        let plan = w.request_create(&snap, &dup, true).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|x| x.to_ascii_lowercase().contains("duplicate")
                    || x.to_ascii_lowercase().contains("covered")),
            "{:?}",
            plan.warnings()
        );
    }

    #[test]
    fn proof5_plan_create_semantics() {
        // Disabled rule must not plan as immediately enabled.
        let mut r = rule(Action::Allow, Protocol::Tcp);
        r.enabled = false;
        assert!(plan_create(&r, Backend::Ufw).is_err());
        // Outbound ufw remote is the destination, not the source.
        let mut r = Rule::new_port(
            "Dns",
            Action::Block,
            Direction::Outbound,
            Protocol::Udp,
            (53, 53),
            Profile::All,
            Backend::Ufw,
        );
        r.remote = Some("203.0.113.53".into());
        let plan = plan_create(&r, Backend::Ufw).unwrap();
        let shown = plan.display();
        assert!(shown.contains("to 203.0.113.53"), "{shown}");
        assert!(!shown.contains("from 203.0.113.53"), "{shown}");
        // Inbound keeps from-semantics.
        r.direction = Direction::Inbound;
        let shown = plan_create(&r, Backend::Ufw).unwrap().display();
        assert!(shown.contains("from 203.0.113.53"), "{shown}");
        // Protocol::Any port rule on ufw would silently become tcp+udp.
        let r = rule(Action::Allow, Protocol::Any);
        assert!(plan_create(&r, Backend::Ufw).is_err());
        // /0 is anywhere: SSH exposure warning must fire.
        let mut r = Rule::new_port(
            "Ssh",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::All,
            Backend::Ufw,
        );
        r.remote = Some("0.0.0.0/0".into());
        assert!(
            r.warnings().iter().any(|w| w.contains("every source")),
            "{:?}",
            r.warnings()
        );
        r.remote = Some("::/0".into());
        assert!(r.warnings().iter().any(|w| w.contains("every source")));
    }
}

#[cfg(test)]
mod proof11_firewall_tests {
    use super::*;

    fn any_warning(snap: &Snapshot, needles: &[&str]) -> bool {
        snap.warnings.iter().any(|w| {
            let w = w.to_ascii_lowercase();
            needles.iter().any(|n| w.contains(n))
        })
    }

    #[test]
    fn proof11_nft_empty_accept_only_and_custom_only_not_enabled() {
        // Empty table: present, but nothing filters inbound.
        let snap = parse_nft_ruleset("table inet filter {\n}\n");
        assert!(snap.status.available, "{:?}", snap.status);
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Output-only chain: inbound is unfiltered.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain output {\n  type filter hook output priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Input policy accept with no drop rules: wide open, not "on".
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 22 accept\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        assert_eq!(snap.status.default_inbound, Some(Action::Allow));
        // Custom (non-hook) chain with a drop rule filters nothing
        // until something jumps to it.
        let snap =
            parse_nft_ruleset("table inet filter {\n chain mine {\n  tcp dport 22 drop\n }\n}\n");
        assert_ne!(snap.status.enabled, Some(true), "{:?}", snap.status);
        // Real filtering still reads as on: drop policy, or accept
        // policy with an explicit inbound drop rule.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.status);
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 23 drop\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.status);
    }

    #[test]
    fn proof11_nft_garbage_verdict_words_are_not_rules() {
        for text in [
            "hello drop world\n",
            "tcp dport 22 drop\n",
            "table banana split {\n}\n",
            "chain input {\n tcp dport 22 drop\n}\n",
        ] {
            let snap = parse_nft_ruleset(text);
            assert!(!snap.status.available, "{text:?} -> {:?}", snap.status);
            assert_ne!(snap.status.enabled, Some(true), "{text:?}");
            assert!(snap.rules.is_empty(), "{text:?} -> {:?}", snap.rules);
        }
    }

    #[test]
    fn proof11_nft_conflicting_policies_and_family_gap_unknown() {
        // A second table must not silently overwrite the first
        // input policy into a clean "protected" verdict.
        let snap = parse_nft_ruleset(
            "table inet a {\n chain input {\n  type filter hook input priority 0; policy accept;\n }\n}\n\
             table inet b {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.default_inbound, None, "{:?}", snap.status);
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["conflict", "multiple", "duplicate"]),
            "{:?}",
            snap.warnings
        );
        // ip-only filtering leaves IPv6 uncovered: unknown, warned.
        let snap = parse_nft_ruleset(
            "table ip filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["ipv6", "family", "ip6"]),
            "{:?}",
            snap.warnings
        );
        // ip + ip6 both filtering is a clean on.
        let snap = parse_nft_ruleset(
            "table ip filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n\
             table ip6 filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n",
        );
        assert_eq!(
            snap.status.enabled,
            Some(true),
            "{:?} {:?}",
            snap.status,
            snap.warnings
        );
    }

    #[test]
    fn proof11_nft_truncated_ruleset_is_partial() {
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  tcp dport 22 accept\n",
        );
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["truncat", "partial", "unbalanced", "incomplete"]),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn proof11_nft_hook_direction_jump_target_and_dup_handle() {
        // Direction comes from the hook, not the chain name; a jump
        // to a chain named "drop" is not a Block verdict; duplicate
        // handles get unique ids and a warning.
        let snap = parse_nft_ruleset(
            "table inet filter {\n chain output {\n  type filter hook input priority 0; policy drop;\n  tcp dport 22 jump dropchain\n  tcp dport 80 accept # handle 7\n  tcp dport 443 accept # handle 7\n }\n chain dropchain {\n  drop\n }\n}\n",
        );
        assert!(
            snap.rules
                .iter()
                .filter(|r| r.ports == Some((80, 80)) || r.ports == Some((443, 443)))
                .all(|r| r.direction == Direction::Inbound),
            "{:?}",
            snap.rules
        );
        assert!(
            !snap
                .rules
                .iter()
                .any(|r| r.raw.contains("jump") && r.action == Action::Block),
            "{:?}",
            snap.rules
        );
        let ids: Vec<&str> = snap.rules.iter().map(|r| r.id.as_str()).collect();
        let mut uniq = ids.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(ids.len(), uniq.len(), "{ids:?}");
        assert!(any_warning(&snap, &["duplicate"]), "{:?}", snap.warnings);
    }

    #[test]
    fn proof11_iptables_accept_only_partial_and_garbage_policy() {
        let snap = parse_iptables_s("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n");
        assert!(snap.status.available);
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Accept policy + explicit INPUT drop rule is filtering.
        let snap = parse_iptables_s("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j DROP\n");
        assert_eq!(snap.status.enabled, Some(true), "{:?}", snap.status);
        // A drop in a custom chain alone does not filter inbound.
        let snap = parse_iptables_s("-P INPUT ACCEPT\n-A DOCKER -j DROP\n");
        assert_eq!(snap.status.enabled, Some(false), "{:?}", snap.status);
        // Rules without the INPUT policy line: partial, unknown.
        let snap = parse_iptables_s("-A INPUT -p tcp --dport 22 -j DROP\n");
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["partial", "policy", "incomplete"]),
            "{:?}",
            snap.warnings
        );
        // Garbage / custom-chain policies are not a protected verdict.
        for text in ["-P INPUT BANANA\n", "-P FOO DROP\n", "-P INPUT REJECT\n"] {
            let snap = parse_iptables_s(text);
            assert_ne!(
                snap.status.enabled,
                Some(true),
                "{text:?} {:?}",
                snap.status
            );
            assert_eq!(snap.status.default_inbound, None, "{text:?}");
        }
    }

    #[test]
    fn proof11_iptables_conflicting_duplicate_policy() {
        for text in [
            "-P INPUT ACCEPT\n-P INPUT DROP\n",
            "-P INPUT DROP\n-P INPUT ACCEPT\n",
        ] {
            let snap = parse_iptables_s(text);
            assert_eq!(
                snap.status.default_inbound, None,
                "{text:?} {:?}",
                snap.status
            );
            assert_eq!(snap.status.enabled, None, "{text:?} {:?}", snap.status);
            assert!(
                any_warning(&snap, &["conflict", "multiple", "duplicate"]),
                "{text:?} {:?}",
                snap.warnings
            );
        }
    }

    #[test]
    fn proof11_iptables_comment_spoof_and_duplicate_jump() {
        // "-j ACCEPT" inside a quoted comment must not flip the
        // real DROP target.
        let snap = parse_iptables_s(
            "-P INPUT DROP\n-A INPUT -m comment --comment \"-j ACCEPT\" -p tcp --dport 22 -j DROP\n",
        );
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].action, Action::Block, "{:?}", snap.rules[0]);
        // Two -j targets: ambiguous, never silently the first.
        let snap =
            parse_iptables_s("-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT -j DROP\n");
        assert_ne!(snap.rules[0].action, Action::Allow, "{:?}", snap.rules[0]);
        assert!(
            any_warning(&snap, &["duplicate", "multiple", "ambiguous"]),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn proof11_parser_caps_rules_warnings_input_and_line() {
        // Rule flood: capped rules + capped warnings, verdict
        // downgraded to unknown (partial), never clean "on".
        let mut text = String::from("-P INPUT DROP\n");
        for _ in 0..20_000 {
            text.push_str("-A INPUT -p tcp --dport 22 -j ACCEPT\n");
        }
        let snap = parse_iptables_s(&text);
        assert!(snap.rules.len() <= 16_384, "{}", snap.rules.len());
        assert!(snap.warnings.len() <= 65, "{}", snap.warnings.len());
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["cap", "truncat", "partial", "duplicate"]),
            "{:?}",
            snap.warnings
        );

        let mut text = String::from("Status: active\n");
        for _ in 0..20_000 {
            text.push_str("[ 1] 80,443/tcp ALLOW IN Anywhere\n");
        }
        let snap = parse_ufw_status(&text);
        assert!(snap.rules.len() <= 16_384, "{}", snap.rules.len());
        assert!(snap.warnings.len() <= 65, "{}", snap.warnings.len());

        // Oversized input is refused whole, not parsed partially
        // into a verdict.
        let big = "table inet filter {\n".repeat(300_000);
        assert!(big.len() > 4 * 1024 * 1024);
        let snap = parse_nft_ruleset(&big);
        assert!(!snap.status.available, "{:?}", snap.status);
        assert!(snap.rules.is_empty());
        assert_ne!(snap.status.enabled, Some(true));

        // One huge line is skipped and the snapshot is partial.
        let huge = format!(
            "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j DROP {}\n",
            "x".repeat(100_000)
        );
        let snap = parse_iptables_s(&huge);
        assert!(snap.rules.is_empty(), "{:?}", snap.rules.len());
        assert_eq!(snap.status.enabled, None, "{:?}", snap.status);
        assert!(
            any_warning(&snap, &["oversized", "too long", "cap", "partial"]),
            "{:?}",
            snap.warnings
        );
    }

    #[test]
    fn proof11_port_list_bombs_not_collapsed_silently() {
        // 5000-entry nft set / ufw list: not represented as a span,
        // and warned — never a silent exact-looking port.
        let set = vec!["80"; 5000].join(",");
        let text = format!(
            "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy drop;\n  tcp dport {{ {set} }} accept\n }}\n}}\n"
        );
        let snap = parse_nft_ruleset(&text);
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].ports, None, "{:?}", snap.rules[0]);
        assert!(!snap.warnings.is_empty(), "{:?}", snap.warnings);

        let list = vec!["80"; 5000].join(",");
        let snap = parse_ufw_status(&format!(
            "Status: active\n[ 1] {list}/tcp ALLOW IN Anywhere\n"
        ));
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].ports, None, "{:?}", snap.rules[0]);
        assert!(!snap.warnings.is_empty(), "{:?}", snap.warnings);
    }

    #[test]
    fn proof11_ufw_inactive_or_missing_status_rules_not_enabled() {
        let snap = parse_ufw_status("Status: inactive\n[ 1] 22/tcp ALLOW IN Anywhere\n");
        assert_eq!(snap.status.enabled, Some(false));
        assert!(snap.rules.iter().all(|r| !r.enabled), "{:?}", snap.rules);
        let snap = parse_ufw_status("[ 1] 22/tcp ALLOW IN Anywhere\n");
        assert!(!snap.status.available);
        assert!(snap.rules.iter().all(|r| !r.enabled), "{:?}", snap.rules);
        // Exact duplicate rule lines (different numbers) are flagged.
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 22/tcp ALLOW IN Anywhere\n",
        );
        assert!(any_warning(&snap, &["duplicate"]), "{:?}", snap.warnings);
    }
}

#[cfg(test)]
mod proof11_realistic_tests {
    use super::*;
    #[test]
    fn proof11_realistic_nft_with_sets_and_custom_chains() {
        // Shape of a real `nft -a list ruleset`: named set with
        // multiline elements, counter, custom chain jumped to from
        // input, ip+ip6 tables (ufw-style).
        let text = "\
table ip filter {
\tchain ufw-before-input {
\t\tct state established,related accept # handle 10
\t\tct state invalid drop # handle 11
\t}
\tchain input {
\t\ttype filter hook input priority 0; policy drop;
\t\tjump ufw-before-input # handle 12
\t\ttcp dport 22 accept # handle 13
\t}
\tset blocked {
\t\ttype ipv4_addr
\t\telements = { 10.0.0.1, 10.0.0.2 }
\t}
}
table ip6 filter {
\tchain input {
\t\ttype filter hook input priority 0; policy drop;
\t}
}
";
        let snap = parse_nft_ruleset(text);
        assert!(snap.status.available, "{:?}", snap.status);
        assert_eq!(
            snap.status.enabled,
            Some(true),
            "{:?} {:?}",
            snap.status,
            snap.warnings
        );
        assert_eq!(snap.status.default_inbound, Some(Action::Block));
        assert!(snap.rules.iter().any(|r| r.ports == Some((22, 22))));
        // The custom-chain warning is present but no partial verdict.
        assert!(
            snap.warnings.iter().any(|w| w.contains("custom chain")),
            "{:?}",
            snap.warnings
        );
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_ufw_ipv6_rule_is_not_an_app_rule() {
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 22/tcp (v6) ALLOW IN Anywhere (v6)\n[ 2] 22/tcp ALLOW IN Anywhere\n",
        );
        assert_eq!(snap.rules.len(), 2, "{:?}", snap.rules);
        let v6 = &snap.rules[0];
        assert_eq!(v6.ports, Some((22, 22)), "{v6:?}");
        assert_eq!(v6.protocol, Protocol::Tcp);
        assert_eq!(v6.app, None, "{v6:?}");
        assert_eq!(v6.remote, None, "{v6:?}");
        assert!(
            v6.warnings().iter().any(|w| w.contains("SSH")),
            "v6 SSH exposure warning must fire: {:?}",
            v6.warnings()
        );
    }

    #[test]
    fn proof29_netsh_conflicting_scope_fields_refused() {
        let text = "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 22\nLocalPort: 3389\nRemoteIP: 10.0.0.0/8\nRemoteIP: Any\nProgram: Any\nProgram: C:\\evil.exe\n";
        assert_eq!(parse_netsh_rule(text), None);
        // Identical duplicates stay acceptable.
        let ok = "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 22\nLocalPort: 22\n";
        assert!(parse_netsh_rule(ok).is_some());
    }

    #[test]
    fn proof29_nft_log_statement_does_not_steal_drop_verdict() {
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 22 log drop # handle 7\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert_eq!(snap.rules.len(), 1, "{:?}", snap.rules);
        assert_eq!(snap.rules[0].action, Action::Block, "{:?}", snap.rules[0]);
        assert_eq!(
            snap.status.enabled,
            Some(true),
            "{:?} {:?}",
            snap.status,
            snap.warnings
        );
    }

    #[test]
    fn proof29_analyze_surfaces_warnings_and_unknown_enabled() {
        let mut snap = Snapshot::default();
        snap.status.available = true;
        snap.status.enabled = None;
        snap.warnings
            .push("ruleset is partial; list truncated".into());
        let out = crate::bundle::analyze(&snap);
        assert!(
            out.iter().any(|w| w.contains("partial")),
            "parser warnings must reach analysis: {out:?}"
        );
        assert!(
            out.iter()
                .any(|w| w.to_ascii_lowercase().contains("unknown")),
            "unknown enabled must not read clean: {out:?}"
        );
    }

    #[test]
    fn proof29_slash_zero_remote_spellings_warn_as_anywhere() {
        let mut r = parse_ufw_status("Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n")
            .rules
            .remove(0);
        for remote in ["0.0.0.1/0", "0::/0", "10.0.0.0/0"] {
            r.remote = Some(remote.into());
            assert!(
                r.warnings().iter().any(|w| w.contains("SSH")),
                "{remote} is anywhere and must warn: {:?}",
                r.warnings()
            );
        }
        r.remote = Some("10.0.0.0/8".into());
        assert!(!r.warnings().iter().any(|w| w.contains("SSH")));
    }

    #[cfg(unix)]
    #[test]
    fn proof32_which_skips_relative_and_nonexecutable() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("crabby-fw-proof32-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let tool = base.join("nft");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        // Non-executable file is not "found".
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(which_in("nft", std::slice::from_ref(&base)), None);
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(which_in("nft", std::slice::from_ref(&base)), Some(tool));
        // Relative/empty PATH entries mean cwd: never searched.
        assert_eq!(
            which_in(
                "nft",
                &[std::path::PathBuf::from("."), std::path::PathBuf::new()]
            ),
            None
        );
        assert_eq!(which("../nft"), None);
        assert_eq!(which(""), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof58_tests {
    use super::*;

    fn web(backend: Backend) -> Rule {
        Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            backend,
        )
    }

    #[test]
    fn proof58_confirmation_token_binds_warnings() {
        // A warning added after the user confirmed must invalidate
        // the token: they confirmed a different presentation.
        let mut plan = plan_create(&web(Backend::Ufw), Backend::Ufw).unwrap();
        let tok = confirmation_token(&plan);
        plan.push_warning("late warning the user never saw".into());
        assert_ne!(tok, confirmation_token(&plan));
        assert!(execute_plan_with_token(&plan, &tok).is_err());
    }

    #[test]
    fn proof58_plan_create_canonicalizes_remote() {
        // Non-canonical CIDRs must not reach backend argv verbatim:
        // backends disagree on host-bits-set and /0 spellings.
        let mut r = web(Backend::Ufw);
        r.remote = Some("192.168.1.77/24".into());
        let plan = plan_create(&r, Backend::Ufw).unwrap();
        assert!(
            plan.args().iter().any(|a| a == "192.168.1.0/24"),
            "{:?}",
            plan.args()
        );
        assert!(!plan.args().iter().any(|a| a.contains("192.168.1.77")));
        r.remote = Some("0.0.0.1/0".into());
        let plan = plan_create(&r, Backend::Nftables).unwrap();
        assert!(
            plan.args().iter().any(|a| a.contains("0.0.0.0/0")),
            "{:?}",
            plan.args()
        );
        assert!(!plan.args().iter().any(|a| a.contains("0.0.0.1")));
    }

    #[test]
    fn proof95_extended_format_set_refused() {
        // Canonical extended set (proof93/94 parity): Mongolian
        // separators, Hangul/braille fillers, deprecated formats,
        // tag/variation-selector chars must not disguise a rule
        // name or app path, nor survive sanitising.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{206a}',
            '\u{206f}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e0100}',
        ] {
            let mut r = web(Backend::WindowsDefender);
            r.name = format!("Web{c}");
            assert!(r.validate().is_err(), "name U+{:04X} validated", c as u32);
            assert!(
                plan_delete(&r).is_err(),
                "delete U+{:04X} planned",
                c as u32
            );
            let app = Rule::new_app(
                "App",
                Action::Allow,
                Direction::Inbound,
                &format!("/bin/{c}app"),
                Profile::All,
                Backend::MacPf,
            );
            assert!(app.validate().is_err(), "app U+{:04X} validated", c as u32);
            assert_eq!(
                sanitize_untrusted(&format!("a{c}b"), 16),
                "ab",
                "sanitize U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn proof58_identity_padded_and_format_chars_refused() {
        // Padded / bidi-disguised identities must not validate or
        // reach a delete/toggle plan under a lookalike name.
        let mut r = web(Backend::Ufw);
        r.name = " Web ".into();
        assert!(r.validate().is_err(), "padded rule name validated");
        let app = Rule::new_app(
            "App",
            Action::Allow,
            Direction::Inbound,
            " /bin/app ",
            Profile::All,
            Backend::MacPf,
        );
        assert!(app.validate().is_err(), "padded app path validated");
        let app = Rule::new_app(
            "App",
            Action::Allow,
            Direction::Inbound,
            "/bin/\u{202e}ppa",
            Profile::All,
            Backend::MacPf,
        );
        assert!(app.validate().is_err(), "bidi app path validated");
        let mut win = web(Backend::WindowsDefender);
        win.name = "Web\u{202e}".into();
        assert!(plan_delete(&win).is_err(), "bidi delete name planned");
        assert!(plan_set_rule_enabled(&win, false).is_err());
        win.name = " Web ".into();
        assert!(plan_delete(&win).is_err(), "padded delete name planned");
        // netsh delete/set by name hits every rule sharing the name:
        // the plan must say so, not imply one exact rule.
        win.name = "Web".into();
        let plan = plan_delete(&win).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("every rule")),
            "{:?}",
            plan.warnings()
        );
        let plan = plan_set_rule_enabled(&win, false).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|w| w.to_ascii_lowercase().contains("every rule")),
            "{:?}",
            plan.warnings()
        );
    }

    #[test]
    fn proof58_agent_mutations_refuse_unavailable_and_ambiguous() {
        let mut w = AgentSession::new(
            "w",
            [
                Permission::Read,
                Permission::CreateRule,
                Permission::DeleteRule,
                Permission::ToggleFirewall,
            ],
        );
        // Backend probe failed: planning against an empty, unread
        // ruleset (no duplicate check possible) is false-ready.
        let mut snap = Snapshot::default();
        snap.status.backend = Backend::Ufw;
        snap.status.available = false;
        assert!(w.request_create(&snap, &web(Backend::Ufw), true).is_err());
        // Duplicate rule ids: delete must not silently pick the first.
        snap.status.available = true;
        let mut a = web(Backend::Ufw);
        a.id = "ufw:1".into();
        a.number = Some(1);
        let mut b = web(Backend::Ufw);
        b.id = "ufw:1".into();
        b.number = Some(2);
        snap.rules = vec![a, b];
        assert!(w.request_delete(&snap, "ufw:1", true).is_err());
        // Rule backend disagreeing with the snapshot backend is
        // inconsistent state, not a licence to delete elsewhere.
        let mut alien = web(Backend::WindowsDefender);
        alien.id = "windows:Web".into();
        snap.rules = vec![alien];
        assert!(w.request_delete(&snap, "windows:Web", true).is_err());
        assert!(w
            .request_set_rule_enabled(&snap, "windows:Web", false, true)
            .is_err());
    }

    #[test]
    fn proof58_netsh_rule_unrepresented_scope_refused() {
        let base = "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\n";
        // A port list collapsed to "any port" widens the rule.
        assert_eq!(
            parse_netsh_rule(&format!(
                "{base}Protocol: TCP\nLocalPort: 80,443\nRemoteIP: Any\n"
            )),
            None
        );
        // A specific LocalIP scope is not represented in the model.
        assert_eq!(
            parse_netsh_rule(&format!(
                "{base}Protocol: TCP\nLocalIP: 10.0.0.5\nLocalPort: 80\n"
            )),
            None
        );
        // Garbage protocol must not become Any.
        assert_eq!(
            parse_netsh_rule(&format!("{base}Protocol: Banana\nLocalPort: 80\n")),
            None
        );
        // An address range is not a CIDR remote.
        assert_eq!(
            parse_netsh_rule(&format!(
                "{base}Protocol: TCP\nLocalPort: 80\nRemoteIP: 10.0.0.1-10.0.0.9\n"
            )),
            None
        );
        // Domain-only is the Home/private profile, not All.
        let r = parse_netsh_rule(&format!(
            "{base}Protocol: TCP\nLocalPort: 80\nProfiles: Domain\n"
        ))
        .unwrap();
        assert_eq!(r.profile, Profile::Home);
    }

    #[test]
    fn proof58_windows_outbound_port_is_remoteport() {
        // An outbound port rule scopes the destination port; netsh
        // localport would filter the source port instead.
        let mut r = web(Backend::WindowsDefender);
        r.direction = Direction::Outbound;
        r.ports = Some((53, 53));
        r.protocol = Protocol::Udp;
        let plan = plan_create(&r, Backend::WindowsDefender).unwrap();
        assert!(
            plan.args().iter().any(|a| a == "remoteport=53"),
            "{:?}",
            plan.args()
        );
        assert!(!plan.args().iter().any(|a| a.starts_with("localport=")));
        // And parsing an outbound netsh rule reads RemotePort as
        // the scoped port, not "any port".
        let parsed = parse_netsh_rule(
            "Rule Name: DNS\nEnabled: Yes\nDirection: Out\nAction: Allow\nProtocol: UDP\nLocalPort: Any\nRemotePort: 53\nRemoteIP: Any\n",
        )
        .unwrap();
        assert_eq!(parsed.ports, Some((53, 53)));
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    #[test]
    fn proof74_ufw_default_conflict_and_incoherent_rows() {
        // A direction named twice in one Default line with
        // different actions is a conflict, never last-wins widening.
        let snap = parse_ufw_status(
            "Status: active\nDefault: deny (incoming), allow (incoming), deny (outgoing)\n",
        );
        assert_eq!(snap.status.default_inbound, None, "{:?}", snap.status);
        assert!(
            snap.warnings.iter().any(|w| w.contains("Default")),
            "{:?}",
            snap.warnings
        );
        // Invalid numeric targets are not app profiles, an empty
        // To column is not an app rule, and a missing From column
        // is not "Anywhere".
        let snap = parse_ufw_status(
            "Status: active\n[ 1] 99999/tcp ALLOW IN Anywhere\n[ 2] 0/tcp ALLOW IN Anywhere\n[ 3] 022/tcp ALLOW IN Anywhere\n[ 4] ALLOW IN Anywhere\n[ 5] 22/tcp ALLOW IN\n[ 6] 80/tcp ALLOW IN Anywhere\n",
        );
        assert!(
            snap.rules
                .iter()
                .all(|r| r.app.as_deref() != Some("99999/tcp")
                    && r.app.as_deref() != Some("0/tcp")
                    && r.app.as_deref() != Some("022/tcp")
                    && r.app.as_deref() != Some("")),
            "{:?}",
            snap.rules
        );
        assert!(
            !snap.rules.iter().any(|r| r.number == Some(4)),
            "empty-To row listed: {:?}",
            snap.rules
        );
        assert!(
            !snap.rules.iter().any(|r| r.number == Some(5)),
            "missing-From row listed as Anywhere: {:?}",
            snap.rules
        );
        assert!(snap.rules.iter().any(|r| r.number == Some(6)));
        assert!(!snap.warnings.is_empty(), "lossy rows must warn");
    }

    #[test]
    fn proof74_nft_negation_set_remote_and_comment_verdict() {
        // Negated scope represented as its positive opposite (or
        // as anywhere/any-port) is a false verdict: the rule must
        // not be listed as a plain enabled rule, and the ruleset
        // verdict must not read clean.
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  ip saddr != 10.0.0.0/8 tcp dport 22 drop\n  tcp dport != 443 drop\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert!(snap.rules.is_empty(), "{:?}", snap.rules);
        assert_eq!(snap.status.enabled, None, "{:?}", snap.warnings);
        assert!(!snap.warnings.is_empty());
        // A set remote is not its first element.
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n  ip saddr { 10.0.0.0/8, 192.168.0.0/16 } tcp dport 22 accept\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].remote, None, "{:?}", snap.rules[0]);
        assert!(
            snap.warnings.iter().any(|w| w.contains("NOT 'anywhere'")),
            "{:?}",
            snap.warnings
        );
        // An unquoted comment word is not a verdict.
        let text = "table inet filter {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 22 comment drop\n }\n}\n";
        let snap = parse_nft_ruleset(text);
        assert!(snap.rules.is_empty(), "{:?}", snap.rules);
        assert_ne!(snap.status.enabled, Some(true));
    }

    #[test]
    fn proof74_iptables_duplicate_negated_and_equals_scope() {
        // Conflicting duplicate scope flags, negation, equals-form
        // ports and numeric protocols must not be represented as
        // the first/positive/any scope with a clean verdict.
        for line in [
            "-A INPUT -p tcp --dport 22 --dport 443 -j DROP",
            "-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 22 -j DROP",
            "-A INPUT -p tcp --dport=22 -j DROP",
            "-A INPUT -p 6 --dport 22 -j DROP",
            "-A INPUT -s 10.0.0.0/8 -d 192.168.0.0/16 -p tcp --dport 22 -j DROP",
        ] {
            let snap = parse_iptables_s(&format!("-P INPUT ACCEPT\n{line}\n"));
            assert_eq!(snap.rules.len(), 1, "{line}: {:?}", snap.rules);
            assert_eq!(
                snap.rules[0].action,
                Action::Log,
                "{line} represented as a terminal rule: {:?}",
                snap.rules[0]
            );
            assert_eq!(snap.status.enabled, None, "{line}: {:?}", snap.warnings);
            assert!(!snap.warnings.is_empty(), "{line}");
        }
        // Identical duplicates stay a real rule.
        let snap =
            parse_iptables_s("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 --dport 22 -j DROP\n");
        assert_eq!(snap.rules[0].action, Action::Block);
        assert_eq!(snap.rules[0].ports, Some((22, 22)));
    }

    #[test]
    fn proof74_pf_destination_direction_and_protocol_scope() {
        // Destination scope must warn like source scope; a rule
        // with both/no direction or a garbage protocol is not a
        // plain enabled inbound/Any rule.
        let snap = parse_pf_rules("pass in proto tcp from any to 10.0.0.1 port 22\n");
        assert!(
            snap.warnings.iter().any(|w| w.contains("destination")),
            "{:?}",
            snap.warnings
        );
        for line in [
            "pass in out proto tcp from any to any port 22",
            "pass proto tcp from any to any port 22",
            "pass in proto banana from any to any port 22",
        ] {
            let snap = parse_pf_rules(&format!("{line}\n"));
            assert_eq!(snap.rules.len(), 1, "{line}");
            assert!(!snap.rules[0].enabled, "{line}: {:?}", snap.rules[0]);
            assert!(!snap.warnings.is_empty(), "{line}");
        }
    }

    #[test]
    fn proof74_netsh_rule_identity_action_and_scope_fields() {
        let base = "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 80\n";
        // Control/format identity in name or program.
        assert_eq!(
            parse_netsh_rule(&base.replace("Rule Name: X", "Rule Name: X\u{1b}[31m")),
            None
        );
        assert_eq!(
            parse_netsh_rule(&format!("{base}Program: C:\\\\a\u{202e}exe\n")),
            None
        );
        assert_eq!(parse_netsh_rule(&format!("{base}Program: \n")), None);
        // netsh has no Limit/Log action; ICMP has no ports.
        assert_eq!(
            parse_netsh_rule(&base.replace("Action: Allow", "Action: Limit")),
            None
        );
        assert_eq!(
            parse_netsh_rule(&base.replace("Protocol: TCP", "Protocol: ICMP")),
            None
        );
        // Scope fields the model cannot represent must refuse,
        // never widen to any-interface/any-service.
        for extra in [
            "InterfaceTypes: Wireless\n",
            "Service: W32Time\n",
            "Security: Authenticate\n",
            "Edge traversal: Yes\n",
        ] {
            assert_eq!(
                parse_netsh_rule(&format!("{base}{extra}")),
                None,
                "{extra:?}"
            );
        }
        // Default-valued scope fields stay acceptable.
        assert!(parse_netsh_rule(&format!(
            "{base}InterfaceTypes: Any\nService: Any\nSecurity: NotRequired\nEdge traversal: No\n"
        ))
        .is_some());
    }

    #[test]
    fn proof74_delete_plans_chain_and_disabled_iptables() {
        // An nft handle from a custom chain must not be deleted
        // from the input chain by guessing.
        let mut r = Rule::new_port(
            "custom",
            Action::Block,
            Direction::Inbound,
            Protocol::Tcp,
            (22, 22),
            Profile::All,
            Backend::Nftables,
        );
        r.id = "nft:ufw-before-input:7".into();
        r.handle = Some(7);
        assert!(plan_delete(&r).is_err(), "custom-chain handle guessed");
        r.id = "nft:input:7".into();
        assert!(plan_delete(&r).is_ok());
        // A disabled iptables rule is still deletable by spec;
        // the create-plan disabled guard must not block deletion.
        let mut r = Rule::new_port(
            "Web",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            Backend::Iptables,
        );
        r.enabled = false;
        let plan = plan_delete(&r).unwrap();
        assert_eq!(plan.args().first().map(String::as_str), Some("-D"));
    }

    #[test]
    fn proof74_display_and_sanitize_format_and_shell_chars() {
        let plan = PlannedCommand {
            program: "netsh".into(),
            args: vec!["name=x;id".into(), "a\u{202e}b".into(), "c\u{200b}d".into()],
            summary: "x".into(),
            requires_privilege: true,
            destructive: true,
            warnings: vec![],
        };
        let d = plan.display();
        assert!(!d.contains('\u{202e}') && !d.contains('\u{200b}'), "{d:?}");
        assert!(
            d.contains("\"name=x;id\""),
            "shell metachars unquoted: {d:?}"
        );
        assert_eq!(
            sanitize_untrusted("a\u{200b}b\u{2060}c\u{00ad}d", 16),
            "abcd"
        );
    }

    #[test]
    fn proof74_restore_audit_anchor_coherence() {
        // dropped must equal anchor_seq, and a genesis anchor
        // must actually be genesis: otherwise a forged chain
        // re-roots at an attacker-chosen prev_hash.
        let mut e = AuditEntry {
            seq: 1,
            unix: 42,
            actor: "a".into(),
            action: "x".into(),
            target: "-".into(),
            outcome: "read".into(),
            detail: "d".into(),
            prev_hash: "forged".into(),
            hash: String::new(),
        };
        e.hash = audit_hash(&e);
        let mut s = AgentSession::read_only("x");
        assert!(s
            .restore_audit(vec![e.clone()], 0, 0, "forged".into())
            .is_err());
        assert!(s.restore_audit(vec![e], 5, 0, "forged".into()).is_err());
        assert!(s.audit_log().is_empty(), "failed restore adopted entries");
    }

    #[test]
    fn proof74_agent_plan_warns_unknown_capture_and_parser_warnings() {
        // A snapshot with no capture time and parser warnings is
        // not a clean basis for a mutation plan: the plan the
        // human confirms must say so.
        let mut snap = demo_snapshot();
        snap.captured_at = 0;
        snap.warnings
            .push("ruleset is partial; list truncated".into());
        let rule = Rule::new_port(
            "NewWeb",
            Action::Allow,
            Direction::Inbound,
            Protocol::Tcp,
            (8080, 8080),
            Profile::All,
            Backend::Ufw,
        );
        let mut w = AgentSession::new("w", [Permission::Read, Permission::CreateRule]);
        let plan = w.request_create(&snap, &rule, true).unwrap();
        assert!(
            plan.warnings()
                .iter()
                .any(|x| x.to_ascii_lowercase().contains("capture")),
            "{:?}",
            plan.warnings()
        );
        assert!(
            plan.warnings().iter().any(|x| x.contains("partial")),
            "{:?}",
            plan.warnings()
        );
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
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
            assert!(
                has_identity_format_char(&c.to_string()),
                "{c:?} must be format-spoof"
            );
        }
        assert!(!(has_identity_format_char("a")));
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_ufw_rule_number_canonical_spelling() {
        // ufw prints `[ 1]` / `[10]`: one optional pad space, then
        // canonical digits. `+1`/`01`/extra padding is garbled
        // evidence and must not mint a delete-by-number identity.
        for (row, want) in [
            ("[ 1] 22/tcp ALLOW IN Anywhere", Some(1)),
            ("[10] 22/tcp ALLOW IN Anywhere", Some(10)),
            ("[+1] 22/tcp ALLOW IN Anywhere", None),
            ("[01] 22/tcp ALLOW IN Anywhere", None),
            ("[1 ] 22/tcp ALLOW IN Anywhere", None),
            ("[  1] 22/tcp ALLOW IN Anywhere", None),
        ] {
            let snap = parse_ufw_status(&format!("Status: active\n{row}\n"));
            assert_eq!(snap.rules.len(), 1, "{row}: {:?}", snap.rules);
            assert_eq!(snap.rules[0].number, want, "{row}");
        }
    }

    #[test]
    fn proof117_nft_handle_canonical_and_not_comment_spoofed() {
        let wrap = |rule: &str| {
            format!(
                "table inet filter {{\n chain input {{\n  type filter hook input priority 0; policy accept;\n  {rule}\n }}\n}}\n"
            )
        };
        for (rule, want) in [
            ("tcp dport 22 accept # handle 7", Some(7)),
            ("tcp dport 22 accept # handle +7", None),
            ("tcp dport 22 accept # handle 07", None),
            // A handle spelled inside the quoted comment is comment
            // text, not `nft -a` evidence: minting it would aim
            // delete-by-handle at an unrelated rule.
            ("tcp dport 22 accept comment \"# handle 99\"", None),
            (
                "tcp dport 22 accept comment \"x # handle 99\" # handle 7",
                Some(7),
            ),
        ] {
            let snap = parse_nft_ruleset(&wrap(rule));
            assert_eq!(snap.rules.len(), 1, "{rule}: {:?}", snap.rules);
            assert_eq!(snap.rules[0].handle, want, "{rule}");
        }
    }
}

#[cfg(test)]
mod proof161_tests {
    use super::*;

    #[test]
    fn proof161_netsh_rule_exact_value_grammar() {
        // netsh emits exact field labels and value tokens
        // (Allow/Block, In/Out, Yes/No, TCP/UDP/ICMPv4/Any,
        // Domain/Private/Public, Any). Case-folding, aliases
        // (accept/all/both), padded list segments and padded
        // port ranges repair foreign text into a Defender rule
        // identity/scope netsh never reported -- Profiles
        // padding/case even widens a Public rule to All.
        let base = "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: Allow\n";
        let good = parse_netsh_rule(&format!(
            "{base}Protocol: TCP\nLocalPort: 80\nProfiles: Domain,Private,Public\nRemoteIP: Any\n"
        ))
        .unwrap();
        assert_eq!(good.profile, Profile::All);
        assert_eq!(good.ports, Some((80, 80)));
        for bad in [
            format!("{base}Protocol: TCP\nLocalPort: 80\nProfiles: Public, Private\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nProfiles: public,private\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nProfiles: Public,Public\n"),
            format!("{base}Protocol: all\nLocalPort: 80\n"),
            format!("{base}Protocol: both\nLocalPort: 80\n"),
            format!("{base}Protocol: tcp\nLocalPort: 80\n"),
            format!("{base}Protocol: ICMP\nLocalPort: Any\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80 - 90\n"),
            "Rule Name: X\nEnabled: yes\nDirection: In\nAction: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: in\nAction: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: accept\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\nAction: allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            format!("{base}Protocol: TCP\nLocalPort: 80\nRemoteIP: any\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nProgram: any\n"),
            format!("{base}Protocol: TCP\nLocalPort: 80\nLocalIP: any\n"),
            // NBSP-padded value / padded label are not netsh lines.
            "Rule Name: X\nEnabled: Yes\nDirection: In\nAction:\u{a0}Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\n Action: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
            "Rule Name: X\nEnabled: Yes\nDirection: In\naction: Allow\nProtocol: TCP\nLocalPort: 80\n".into(),
        ] {
            assert_eq!(parse_netsh_rule(&bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    fn proof177_ufw_exact_grammar() {
        let good = parse_ufw_status(
            "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] Anywhere ALLOW OUT 10.0.0.5\n",
        );
        assert_eq!(good.status.enabled, Some(true));
        assert_eq!(good.status.default_inbound, Some(Action::Block));
        assert_eq!(good.rules.len(), 2);
        assert_eq!(good.rules[0].remote, None);
        for bad in [
            "Status:\u{a0}active\n[ 1] 22/tcp ALLOW IN Anywhere\n",
            "Status: Active\n[ 1] 22/tcp ALLOW IN Anywhere\n",
            "\u{a0}Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n",
            "Status: active\r\n[ 1] 22/tcp ALLOW IN Anywhere\r\n",
        ] {
            let snap = parse_ufw_status(bad);
            assert_ne!(snap.status.enabled, Some(true), "{bad:?}");
            assert!(snap.rules.iter().all(|r| !r.enabled), "{bad:?}");
        }
        for row in [
            "[ 1] 22/tcp allow IN Anywhere",
            "[ 1] 22/tcp ALLOW in Anywhere",
            "[ 1] 22/tcp ALLOW IN anywhere",
            "[ 1] 22/tcp\tALLOW IN Anywhere",
            "[ 1] 22/tcp\u{a0}ALLOW IN Anywhere",
            "[ 1] 22/tcp ALLOW IN Anywhere (v6)",
            "[ 1] 22/tcp (v6) ALLOW IN Anywhere",
        ] {
            let snap = parse_ufw_status(&format!("Status: active\n{row}\n"));
            assert!(snap.rules.is_empty(), "{row:?} -> {:?}", snap.rules);
        }
        let bad_default =
            parse_ufw_status("Status: active\nDefault: Deny (incoming), Allow (outgoing)\n");
        assert_eq!(bad_default.status.default_inbound, None);
        assert_eq!(bad_default.status.default_outbound, None);
    }
}
