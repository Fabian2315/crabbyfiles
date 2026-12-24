//! Next-depth Network backend pieces the in-model executor
//! (`settings_network::apply_agent_action_with`) deliberately does
//! not cover, kept as a separate plan-based layer so the two never
//! double-apply the same change:
//!
//! - Transient-passphrase Wi-Fi connect and secured hotspot:
//!   the model executor refuses to collect passphrases; here a
//!   caller that already holds one (a password prompt) can pass it
//!   for exactly one argv. It is never stored in settings, never
//!   written to history/audit, and [`NetPlan`]'s `Debug`/`summary`
//!   redact it. Callers must not persist plans.
//! - Single-family IP mode and metered marking on a named
//!   connection profile, with read-back, for Settings rows that
//!   change one family / the metered flag independently (a
//!   whole-profile plan would silently reset the other family).
//! - Read-only firewall status probe (ufw / firewalld). Enforcement
//!   stays refused at the privilege boundary in the model executor.
//! - Connection-profile inventory/property parsers and
//!   resolvectl/gsettings readout parsers the registry uses to
//!   resolve targets and report state honestly.
//!
//! Same contract as `settings_backends`: plan/apply separated,
//! argv arrays only (never a shell string), every value validated
//! before it enters an argv, confirmation-gated execution, and
//! read-back verification whose disagreement reports
//! [`NetOutcome::Unverified`] instead of a clean success. Absent
//! tool / nonzero exit reports stored-only with the reason. No
//! telemetry, no network access of our own.

use std::net::IpAddr;
use std::path::PathBuf;

use crate::settings_backends::{tool_in_dirs, CommandRunner};
use crate::settings_network::{
    valid_hostname, valid_interface_name, valid_ssid, HotspotBand, HotspotSettings, IpMode,
    WifiSecurity,
};

/// Bounded connection list: a hostile/broken tool cannot flood the UI.
pub const MAX_CONNECTIONS: usize = 256;

// ---------------------------------------------------------------- tools

/// Which network backend tools exist on this machine. Drives honest
/// row descriptions and which plan alternatives are offered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetTools {
    pub nmcli: bool,
    pub iw: bool,
    pub resolvectl: bool,
    pub gsettings: bool,
    pub ufw: bool,
    pub firewall_cmd: bool,
}

impl NetTools {
    pub fn probe(dirs: &[PathBuf]) -> Self {
        let has = |t: &str| tool_in_dirs(t, dirs);
        Self {
            nmcli: has("nmcli"),
            iw: has("iw"),
            resolvectl: has("resolvectl"),
            gsettings: has("gsettings"),
            ufw: has("ufw"),
            firewall_cmd: has("firewall-cmd"),
        }
    }
    pub fn probe_path() -> Self {
        Self::probe(&crate::settings_backends::path_dirs())
    }
    /// Any tool that can scan for Wi-Fi networks.
    pub fn can_scan(&self) -> bool {
        self.nmcli || self.iw
    }
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// A name that may enter an argv as a value: bounded, no controls,
/// never option-shaped. Connection names may contain spaces (NM
/// allows them), SSIDs are checked by `valid_ssid` separately.
fn valid_arg_value(v: &str, max: usize) -> bool {
    !v.is_empty()
        && v.len() <= max
        && !v.starts_with('-')
        && v.trim() == v
        && !v.chars().any(char::is_control)
}

fn valid_connection_name(name: &str) -> bool {
    valid_arg_value(name, 128)
}

/// WPA passphrases: 8..=63 printable ASCII, or a 64-hex PSK.
/// Open networks pass `None` instead; WEP keys are refused (weak,
/// and NM needs key-type disambiguation we will not guess).
fn valid_passphrase(p: &str) -> bool {
    (p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        || ((8..=63).contains(&p.len()) && p.bytes().all(|b| (0x20..=0x7e).contains(&b)))
}

// ---------------------------------------------------------------- plans

/// Read-back check run after an alternative's steps succeed.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadBack {
    pub argv: Vec<String>,
    /// Exact read-back lines (or `:`-field prefixes of a line,
    /// e.g. `Hotspot` in `Hotspot:wlan0`) that must all appear.
    /// Never substring-matched: `*:Home` must not verify against
    /// a different in-use SSID such as `*:HomeNetEvil`. An empty
    /// list verifies nothing and can never report verified.
    pub must_contain: Vec<String>,
    /// Substrings (case-insensitive) that must not appear.
    pub must_not_contain: Vec<String>,
}

/// One planned network change: ordered backend alternatives (each a
/// sequence of argv steps that must all succeed), tried until one
/// fully succeeds and verifies. Planning executes nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct NetPlan {
    pub id: &'static str,
    pub label: String,
    pub alternatives: Vec<(&'static str, Vec<Vec<String>>)>,
    pub read_back: Option<ReadBack>,
    /// Why there is no read-back, when there is none.
    pub unverifiable_reason: Option<&'static str>,
}

impl NetPlan {
    fn new(id: &'static str, label: String) -> Self {
        Self {
            id,
            label,
            alternatives: Vec::new(),
            read_back: None,
            unverifiable_reason: None,
        }
    }
    /// Human summary with any passphrase argv redacted. Safe to log.
    pub fn summary(&self) -> String {
        let mut parts = vec![self.label.clone()];
        for (via, steps) in &self.alternatives {
            for step in steps {
                parts.push(format!("{via}: {}", redact_argv(step).join(" ")));
            }
        }
        parts.join("; ")
    }
}

impl std::fmt::Debug for NetPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never leak a transient passphrase through a debug print.
        f.debug_struct("NetPlan")
            .field("id", &self.id)
            .field("summary", &self.summary())
            .field("has_read_back", &self.read_back.is_some())
            .finish()
    }
}

/// Replace the value after a `password` argv token with `********`.
pub fn redact_argv(step: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(step.len());
    let mut redact_next = false;
    for tok in step {
        if redact_next {
            out.push("********".into());
            redact_next = false;
        } else {
            redact_next = tok == "password";
            out.push(tok.clone());
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetOutcome {
    /// A backend ran, every step succeeded, and the read-back (when
    /// the plan has one) agreed.
    Applied { via: &'static str, verified: bool },
    /// Steps succeeded but the read-back disagreed or could not be
    /// read: the change may not have taken effect.
    Unverified { via: &'static str, detail: String },
    /// No backend could apply it; the preference is only stored.
    StoredOnly { reason: String },
    /// Refused at plan/execute time (invalid value, missing secret,
    /// privilege boundary). Nothing ran.
    Refused { reason: String },
    /// Caller did not confirm a connectivity-changing plan.
    NeedsConfirmation,
}

impl NetOutcome {
    pub fn applied(&self) -> bool {
        matches!(self, NetOutcome::Applied { .. })
    }
    pub fn suffix(&self) -> String {
        match self {
            NetOutcome::Applied {
                via,
                verified: true,
            } => {
                format!(" (applied via {via}, read-back verified)")
            }
            NetOutcome::Applied {
                via,
                verified: false,
            } => {
                format!(" (applied via {via}; no stock read-back)")
            }
            NetOutcome::Unverified { via, detail } => {
                format!(" (sent via {via} but read-back disagrees: {detail})")
            }
            NetOutcome::StoredOnly { reason } => format!(" (stored; {reason})"),
            NetOutcome::Refused { reason } => format!(" (refused: {reason})"),
            NetOutcome::NeedsConfirmation => " (not applied; confirmation required)".into(),
        }
    }
}

/// Execute a plan. Every network plan is confirmation-gated.
/// Alternatives whose tool is absent or fails fall through to the
/// next; read-back disagreement is reported, never retried into a
/// different backend (the first backend may have half-applied).
pub fn execute_net_plan(runner: &dyn CommandRunner, plan: &NetPlan, confirmed: bool) -> NetOutcome {
    if !confirmed {
        return NetOutcome::NeedsConfirmation;
    }
    if plan.alternatives.is_empty() {
        return NetOutcome::StoredOnly {
            reason: "no network backend available on this machine".into(),
        };
    }
    let mut last_reason = String::new();
    for (via, steps) in &plan.alternatives {
        // A vacuous alternative ran no backend at all; it can
        // never count as applied, verified or otherwise.
        if steps.is_empty() || steps.iter().any(|step| step.is_empty()) {
            last_reason = format!("{via} plan has no steps; nothing ran");
            continue;
        }
        let mut ok = true;
        for step in steps {
            match runner.run(step) {
                Ok(out) if out.success => {}
                Ok(out) => {
                    let msg = out.stderr.trim();
                    let msg = if msg.is_empty() {
                        out.stdout.trim()
                    } else {
                        msg
                    };
                    last_reason = if msg.is_empty() {
                        format!("{via} failed")
                    } else {
                        format!("{via}: {}", first_line(msg))
                    };
                    ok = false;
                    break;
                }
                Err(e) => {
                    last_reason = format!("{via} unavailable ({e})");
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        // Steps succeeded: verify before claiming success.
        return match &plan.read_back {
            None => NetOutcome::Applied {
                via,
                verified: false,
            },
            Some(rb) if rb.must_contain.is_empty() || rb.argv.is_empty() => {
                NetOutcome::Unverified {
                    via,
                    detail: "read-back checks nothing (empty must_contain)".into(),
                }
            }
            Some(rb) => match runner.run(&rb.argv) {
                Ok(out) if out.success => {
                    let hay = out.stdout.to_ascii_lowercase();
                    let missing: Vec<&str> = rb
                        .must_contain
                        .iter()
                        .filter(|n| !read_back_line_matches(&out.stdout, n))
                        .map(|s| s.as_str())
                        .collect();
                    let present: Vec<&str> = rb
                        .must_not_contain
                        .iter()
                        .filter(|n| hay.contains(&n.to_ascii_lowercase()))
                        .map(|s| s.as_str())
                        .collect();
                    if missing.is_empty() && present.is_empty() {
                        NetOutcome::Applied {
                            via,
                            verified: true,
                        }
                    } else {
                        NetOutcome::Unverified {
                            via,
                            detail: format!(
                                "missing {missing:?}, unexpected {present:?} in read-back"
                            ),
                        }
                    }
                }
                Ok(out) => NetOutcome::Unverified {
                    via,
                    detail: format!("read-back failed: {}", first_line(out.stderr.trim())),
                },
                Err(e) => NetOutcome::Unverified {
                    via,
                    detail: format!("read-back unavailable ({e})"),
                },
            },
        };
    }
    NetOutcome::StoredOnly {
        reason: if last_reason.is_empty() {
            "network backend unavailable".into()
        } else {
            last_reason
        },
    }
}

/// A must_contain needle matches only a whole read-back line,
/// or a line whose next character after the needle is the `:`
/// field separator (so `Hotspot` matches `Hotspot:wlan0` but
/// `*:Home` does not match `*:HomeNetEvil`).
fn read_back_line_matches(stdout: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    stdout.lines().any(|line| {
        let line = line.trim_end();
        line == needle
            || line
                .strip_prefix(needle)
                .is_some_and(|rest| rest.starts_with(':'))
    })
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s)
}

// ---------------------------------------------------------------- parsers

/// Split one `nmcli -t` (terse) line on unescaped `:`, unescaping
/// `\:` and `\\` per nmcli's terse-mode escaping.
pub fn split_nmcli_terse(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(n @ (':' | '\\')) => cur.push(n),
                Some(n) => {
                    cur.push('\\');
                    cur.push(n);
                }
                None => cur.push('\\'),
            },
            ':' => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

/// One NetworkManager connection profile as `nmcli -t -f
/// NAME,TYPE,DEVICE,AUTOCONNECT connection show` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NmConnection {
    pub name: String,
    pub kind: String,
    pub device: Option<String>,
    pub autoconnect: bool,
}

pub fn parse_nmcli_connections(text: &str) -> Vec<NmConnection> {
    let mut out = Vec::new();
    for line in text.lines().take(MAX_CONNECTIONS) {
        let f = split_nmcli_terse(line.trim_end());
        if f.len() < 4 || !valid_connection_name(f[0].trim()) {
            continue;
        }
        out.push(NmConnection {
            name: f[0].trim().to_string(),
            kind: f[1].trim().to_string(),
            device: {
                let d = f[2].trim();
                (!d.is_empty() && d != "--" && valid_interface_name(d)).then(|| d.to_string())
            },
            autoconnect: matches!(f[3].trim(), "yes" | "true"),
        });
    }
    out
}

impl NmConnection {
    pub fn is_wifi(&self) -> bool {
        self.kind.contains("wireless")
    }
    pub fn is_vpn(&self) -> bool {
        self.kind == "vpn" || self.kind == "wireguard"
    }
    pub fn is_active(&self) -> bool {
        self.device.is_some()
    }
}

/// The connection a DNS/IP/metered change should target: the active
/// non-VPN connection on the default-route interface when known,
/// else the first active non-VPN connection. Never guesses among
/// inactive profiles.
pub fn pick_target_connection<'a>(
    conns: &'a [NmConnection],
    default_iface: Option<&str>,
) -> Option<&'a NmConnection> {
    let active: Vec<&NmConnection> = conns
        .iter()
        .filter(|c| c.is_active() && !c.is_vpn() && c.kind != "loopback")
        .collect();
    if let Some(iface) = default_iface {
        if let Some(c) = active.iter().find(|c| c.device.as_deref() == Some(iface)) {
            return Some(c);
        }
    }
    active.first().copied()
}

/// Parse `nmcli -t -f <props> connection show <name>` property
/// lines (`property:value`, terse-escaped) into (property, value).
pub fn parse_nmcli_props(text: &str) -> Vec<(String, String)> {
    text.lines()
        .take(512)
        .filter_map(|line| {
            let f = split_nmcli_terse(line.trim_end());
            if f.len() >= 2 && !f[0].trim().is_empty() {
                Some((f[0].trim().to_string(), f[1..].join(":")))
            } else {
                None
            }
        })
        .collect()
}

pub fn prop<'a>(props: &'a [(String, String)], name: &str) -> Option<&'a str> {
    props.iter().find(|(k, _)| k == name).map(|(_, v)| v.trim())
}

/// DNS state from `resolvectl status` (first link/global block).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedStatus {
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    pub dns_over_tls: Option<bool>,
    pub dnssec: Option<bool>,
}

pub fn parse_resolvectl_status(text: &str) -> ResolvedStatus {
    let mut st = ResolvedStatus::default();
    for line in text.lines().take(512) {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("DNS Servers:") {
            for tok in v.split_whitespace() {
                if tok.parse::<IpAddr>().is_ok() && !st.dns_servers.contains(&tok.to_string()) {
                    st.dns_servers.push(tok.to_string());
                }
            }
        } else if let Some(v) = t.strip_prefix("DNS Domain:") {
            for tok in v.split_whitespace() {
                let d = tok.trim_start_matches('~');
                if valid_hostname(d) && !st.search_domains.contains(&d.to_string()) {
                    st.search_domains.push(d.to_string());
                }
            }
        } else if t.starts_with("Protocols:") {
            if t.contains("+DNSOverTLS") {
                st.dns_over_tls = Some(true);
            } else if t.contains("-DNSOverTLS") {
                st.dns_over_tls = Some(false);
            }
            if t.contains("+DNSSEC") {
                st.dnssec = Some(true);
            } else if t.contains("-DNSSEC") {
                st.dnssec = Some(false);
            }
        }
    }
    st
}

/// Proxy state from `gsettings get org.gnome.system.proxy ...`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GnomeProxy {
    pub mode: Option<String>,
    pub http_host: Option<String>,
    pub http_port: Option<u16>,
    pub https_host: Option<String>,
    pub https_port: Option<u16>,
    pub socks_host: Option<String>,
    pub socks_port: Option<u16>,
    pub autoconfig_url: Option<String>,
    pub ignore_hosts: Vec<String>,
}

/// `gsettings get` prints strings single-quoted, arrays as
/// `['a', 'b']`, numbers bare. Parse defensively; anything
/// unexpected yields `None`/empty, never a guess.
pub fn parse_gsettings_value(text: &str) -> Option<String> {
    let t = text.trim();
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.replace("\\'", "'").replace("\\\\", "\\"));
    }
    (!t.is_empty() && !t.contains(char::is_control)).then(|| t.to_string())
}

pub fn parse_gsettings_array(text: &str) -> Vec<String> {
    let t = text.trim();
    let Some(inner) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    inner
        .split(',')
        .filter_map(|part| parse_gsettings_value(part.trim()))
        .filter(|v| !v.is_empty() && v.len() <= 253)
        .take(128)
        .collect()
}

/// Firewall status probe result. Enforcement is never attempted
/// from this unprivileged layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallProbe {
    pub enabled: Option<bool>,
    pub via: &'static str,
    pub detail: String,
}

pub fn parse_ufw_status(text: &str) -> Option<bool> {
    let first = text.lines().next()?.trim().to_ascii_lowercase();
    if first.starts_with("status: active") {
        Some(true)
    } else if first.starts_with("status: inactive") {
        Some(false)
    } else {
        None
    }
}

pub fn parse_firewall_cmd_state(text: &str) -> Option<bool> {
    match text.trim() {
        "running" => Some(true),
        "not running" => Some(false),
        _ => None,
    }
}

// ---------------------------------------------------------------- probes

/// Live Wi-Fi scan: `nmcli` first (it knows saved/connected state),
/// All NM connection profiles (active devices marked).
pub fn list_connections(
    runner: &dyn CommandRunner,
    tools: NetTools,
) -> Result<Vec<NmConnection>, String> {
    if !tools.nmcli {
        return Err("nmcli unavailable".into());
    }
    let step = argv(&[
        "nmcli",
        "-t",
        "-f",
        "NAME,TYPE,DEVICE,AUTOCONNECT",
        "connection",
        "show",
    ]);
    match runner.run(&step) {
        Ok(out) if out.success => Ok(parse_nmcli_connections(&out.stdout)),
        Ok(out) => Err(format!("nmcli: {}", first_line(out.stderr.trim()))),
        Err(e) => Err(format!("nmcli unavailable ({e})")),
    }
}

/// Read back one connection's properties (DNS/IP/metered/autoconnect).
pub fn connection_props(
    runner: &dyn CommandRunner,
    tools: NetTools,
    name: &str,
) -> Result<Vec<(String, String)>, String> {
    if !tools.nmcli {
        return Err("nmcli unavailable".into());
    }
    if !valid_connection_name(name) {
        return Err("invalid connection name".into());
    }
    let step = argv(&[
        "nmcli",
        "-t",
        "-f",
        "connection.autoconnect,connection.metered,ipv4.method,ipv4.addresses,ipv4.gateway,ipv4.dns,ipv4.ignore-auto-dns,ipv6.method,ipv6.addresses,ipv6.gateway,ipv6.dns,ipv6.ignore-auto-dns",
        "connection",
        "show",
        name,
    ]);
    match runner.run(&step) {
        Ok(out) if out.success => Ok(parse_nmcli_props(&out.stdout)),
        Ok(out) => Err(format!("nmcli: {}", first_line(out.stderr.trim()))),
        Err(e) => Err(format!("nmcli unavailable ({e})")),
    }
}

/// Firewall status via ufw/firewalld probes (read-only).
pub fn probe_firewall(runner: &dyn CommandRunner, tools: NetTools) -> FirewallProbe {
    if tools.ufw {
        if let Ok(out) = runner.run(&argv(&["ufw", "status"])) {
            if let Some(enabled) = parse_ufw_status(&out.stdout) {
                return FirewallProbe {
                    enabled: Some(enabled),
                    via: "ufw",
                    detail: first_line(out.stdout.trim()).to_string(),
                };
            }
        }
    }
    if tools.firewall_cmd {
        if let Ok(out) = runner.run(&argv(&["firewall-cmd", "--state"])) {
            if let Some(enabled) = parse_firewall_cmd_state(&out.stdout) {
                return FirewallProbe {
                    enabled: Some(enabled),
                    via: "firewall-cmd",
                    detail: out.stdout.trim().to_string(),
                };
            }
        }
    }
    FirewallProbe {
        enabled: None,
        via: "none",
        detail: "no ufw/firewalld status probe answered".into(),
    }
}

// ---------------------------------------------------------------- wifi plans

/// Connect to a Wi-Fi network. `password` is transient (see module
/// docs); `None` means an open network or a saved profile NM
/// already holds credentials for.
pub fn plan_wifi_connect(
    tools: NetTools,
    ssid: &str,
    password: Option<&str>,
    hidden: bool,
    iface: Option<&str>,
) -> Result<NetPlan, String> {
    if !valid_ssid(ssid) || ssid.starts_with('-') {
        return Err("invalid SSID".into());
    }
    if let Some(p) = password {
        if !valid_passphrase(p) {
            return Err("passphrase must be 8-63 printable characters or a 64-hex PSK".into());
        }
    }
    if let Some(i) = iface {
        if !valid_interface_name(i) {
            return Err("invalid interface name".into());
        }
    }
    let mut plan = NetPlan::new("network.wifi.connect", format!("Connect to {ssid}"));
    if tools.nmcli {
        let mut step = argv(&["nmcli", "device", "wifi", "connect", ssid]);
        if let Some(p) = password {
            step.push("password".into());
            step.push(p.to_string());
        }
        if hidden {
            step.push("hidden".into());
            step.push("yes".into());
        }
        if let Some(i) = iface {
            step.push("ifname".into());
            step.push(i.to_string());
        }
        plan.alternatives.push(("nmcli", vec![step]));
        plan.read_back = Some(ReadBack {
            argv: argv(&[
                "nmcli",
                "-t",
                "-f",
                "IN-USE,SSID",
                "device",
                "wifi",
                "list",
                "--rescan",
                "no",
            ]),
            must_contain: vec![format!("*:{ssid}")],
            must_not_contain: Vec::new(),
        });
    }
    Ok(plan)
}

/// Forget a saved Wi-Fi network (deletes its NM profile).
/// Apply one family's assignment mode only (Settings rows change
/// v4 and v6 independently; a whole-profile plan would silently
/// reset the other family). Static still needs the address, which
/// a mode row does not carry, so it refuses honestly.
pub fn plan_ip_mode(
    tools: NetTools,
    connection: &str,
    ipv6: bool,
    mode: IpMode,
) -> Result<NetPlan, String> {
    if !valid_connection_name(connection) {
        return Err("invalid connection name".into());
    }
    if mode == IpMode::Static {
        return Err(
            "static assignment needs an address/gateway, which the mode row does not carry; preference stored"
                .into(),
        );
    }
    let (prop, method) = match (ipv6, mode) {
        (false, IpMode::Dhcp) => ("ipv4.method", "auto"),
        (false, IpMode::LinkLocal) => ("ipv4.method", "link-local"),
        (false, IpMode::Disabled) => ("ipv4.method", "disabled"),
        (true, IpMode::Dhcp) => ("ipv6.method", "auto"),
        (true, IpMode::LinkLocal) => ("ipv6.method", "link-local"),
        (true, IpMode::Disabled) => ("ipv6.method", "ignore"),
        (_, IpMode::Static) => unreachable!("refused above"),
    };
    let mut plan = NetPlan::new(
        "network.ip.mode",
        format!(
            "{} assignment {} on {connection}; applies on reconnect",
            if ipv6 { "IPv6" } else { "IPv4" },
            mode.as_str()
        ),
    );
    if tools.nmcli {
        plan.alternatives.push((
            "nmcli",
            vec![argv(&[
                "nmcli",
                "connection",
                "modify",
                connection,
                prop,
                method,
            ])],
        ));
        plan.read_back = Some(ReadBack {
            argv: argv(&["nmcli", "-t", "-f", prop, "connection", "show", connection]),
            must_contain: vec![format!("{prop}:{method}")],
            must_not_contain: Vec::new(),
        });
    }
    Ok(plan)
}

/// Mark/unmark a connection metered (NM `connection.metered`).
pub fn plan_metered(tools: NetTools, connection: &str, metered: bool) -> Result<NetPlan, String> {
    if !valid_connection_name(connection) {
        return Err("invalid connection name".into());
    }
    let mut plan = NetPlan::new(
        "network.metered.apply",
        format!(
            "Metered {} on {connection}",
            if metered { "on" } else { "off" }
        ),
    );
    if tools.nmcli {
        plan.alternatives.push((
            "nmcli",
            vec![argv(&[
                "nmcli",
                "connection",
                "modify",
                connection,
                "connection.metered",
                if metered { "yes" } else { "no" },
            ])],
        ));
        plan.read_back = Some(ReadBack {
            argv: argv(&[
                "nmcli",
                "-t",
                "-f",
                "connection.metered",
                "connection",
                "show",
                connection,
            ]),
            must_contain: vec![format!(
                "connection.metered:{}",
                if metered { "yes" } else { "no" }
            )],
            must_not_contain: Vec::new(),
        });
    }
    Ok(plan)
}

/// Start/stop a mobile hotspot via NM AP mode. Starting a secured
/// hotspot needs a transient password (never stored); an open
/// hotspot is allowed only when the stored security says open, and
/// the label says so plainly.
pub fn plan_hotspot(
    tools: NetTools,
    hotspot: &HotspotSettings,
    password: Option<&str>,
    iface: Option<&str>,
) -> Result<NetPlan, String> {
    if !hotspot.enabled {
        // Stop: NM names the hotspot profile "Hotspot" by default.
        let mut plan = NetPlan::new("network.hotspot.stop", "Stop mobile hotspot".into());
        if tools.nmcli {
            plan.alternatives.push((
                "nmcli",
                vec![argv(&["nmcli", "connection", "down", "id", "Hotspot"])],
            ));
            plan.unverifiable_reason =
                Some("hotspot profile name is NM-chosen; no stock read-back");
        }
        return Ok(plan);
    }
    if !valid_ssid(&hotspot.ssid) || hotspot.ssid.starts_with('-') {
        return Err("invalid hotspot SSID".into());
    }
    if let Some(c) = hotspot.channel {
        if !crate::settings_network::valid_hotspot_channel(hotspot.band, c) {
            return Err("channel does not exist on the selected band".into());
        }
    }
    if let Some(i) = iface {
        if !valid_interface_name(i) {
            return Err("invalid interface name".into());
        }
    }
    match hotspot.security {
        WifiSecurity::Open => {
            if password.is_some() {
                return Err("open hotspot takes no password".into());
            }
        }
        WifiSecurity::Wep => return Err("WEP hotspot is refused (weak security)".into()),
        _ => match password {
            Some(p) if valid_passphrase(p) => {}
            _ => return Err("secured hotspot needs a transient password (never stored)".into()),
        },
    }
    let band = match hotspot.band {
        HotspotBand::Band24 => "bg",
        HotspotBand::Band5 => "a",
        HotspotBand::Band6 => "6ghz",
    };
    let mut plan = NetPlan::new(
        "network.hotspot.start",
        format!(
            "Start hotspot {} ({}{})",
            hotspot.ssid,
            hotspot.security.as_str(),
            if hotspot.security == WifiSecurity::Open {
                ", open network"
            } else {
                ""
            }
        ),
    );
    if tools.nmcli {
        let mut step = argv(&["nmcli", "device", "wifi", "hotspot"]);
        if let Some(i) = iface {
            step.push("ifname".into());
            step.push(i.to_string());
        }
        step.push("ssid".into());
        step.push(hotspot.ssid.clone());
        step.push("band".into());
        step.push(band.into());
        if let Some(c) = hotspot.channel {
            step.push("channel".into());
            step.push(c.to_string());
        }
        if let Some(p) = password {
            step.push("password".into());
            step.push(p.to_string());
        }
        plan.alternatives.push(("nmcli", vec![step]));
        plan.read_back = Some(ReadBack {
            argv: argv(&[
                "nmcli",
                "-t",
                "-f",
                "NAME,DEVICE",
                "connection",
                "show",
                "--active",
            ]),
            must_contain: vec!["Hotspot".into()],
            must_not_contain: Vec::new(),
        });
    }
    Ok(plan)
}

/// Firewall enforcement is a privilege boundary: this layer probes
/// status (see [`probe_firewall`]) and refuses to fake enforcement.
pub fn plan_firewall_enforcement() -> NetOutcome {
    NetOutcome::Refused {
        reason: "firewall enforcement needs administrator privilege (nftables/ufw/firewalld); status is probed read-only".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn tools() -> NetTools {
        NetTools {
            nmcli: true,
            iw: true,
            resolvectl: true,
            gsettings: true,
            ufw: true,
            firewall_cmd: true,
        }
    }

    #[test]
    fn connections_parse_and_target_pick() {
        let text = "\
HomeNet:802-11-wireless:wlan0:yes
Wired:802-3-ethernet:eth0:yes
Work VPN:vpn:tun0:no
Old:802-11-wireless:--:yes
lo:loopback:lo:yes
";
        let conns = parse_nmcli_connections(text);
        assert_eq!(conns.len(), 5);
        assert!(conns[0].is_wifi() && conns[0].is_active());
        assert!(conns[2].is_vpn());
        assert!(!conns[3].is_active());
        // Default-route iface wins; VPN/loopback never targeted.
        assert_eq!(
            pick_target_connection(&conns, Some("eth0")).unwrap().name,
            "Wired"
        );
        assert_eq!(
            pick_target_connection(&conns, Some("tun0")).unwrap().name,
            "HomeNet"
        );
        assert_eq!(
            pick_target_connection(&conns, None).unwrap().name,
            "HomeNet"
        );
    }

    #[test]
    fn resolvectl_and_gsettings_parsers() {
        let st = parse_resolvectl_status(
            "Global\n  Protocols: +LLMNR -mDNS +DNSOverTLS +DNSSEC\n  DNS Servers: 1.1.1.1 9.9.9.9\nLink 2 (wlan0)\n  DNS Domain: home.lan ~corp.example\n",
        );
        assert_eq!(st.dns_servers, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(st.search_domains, vec!["home.lan", "corp.example"]);
        assert_eq!(st.dns_over_tls, Some(true));
        assert_eq!(st.dnssec, Some(true));
        assert_eq!(parse_gsettings_value("'manual'").as_deref(), Some("manual"));
        assert_eq!(parse_gsettings_value("8080").as_deref(), Some("8080"));
        assert_eq!(
            parse_gsettings_array("['localhost', '127.0.0.1']"),
            vec!["localhost", "127.0.0.1"]
        );
        assert!(parse_gsettings_array("@as []").is_empty());
        assert_eq!(parse_ufw_status("Status: active\n"), Some(true));
        assert_eq!(parse_ufw_status("Status: inactive\n"), Some(false));
        assert_eq!(parse_firewall_cmd_state("running\n"), Some(true));
        assert_eq!(parse_firewall_cmd_state("not running\n"), Some(false));
    }

    #[test]
    fn wifi_connect_plan_redacts_password_and_verifies() {
        let plan =
            plan_wifi_connect(tools(), "HomeNet", Some("correct horse"), false, None).unwrap();
        assert!(
            !plan.summary().contains("correct horse"),
            "{}",
            plan.summary()
        );
        assert!(!format!("{plan:?}").contains("correct horse"));
        assert!(plan.summary().contains("********"));
        // Unconfirmed refuses before running anything.
        let runner = MockRunner::new();
        assert_eq!(
            execute_net_plan(&runner, &plan, false),
            NetOutcome::NeedsConfirmation
        );
        assert!(runner.calls().is_empty());
        // Confirmed + read-back agrees.
        let runner = MockRunner::new()
            .on(
                &[
                    "nmcli",
                    "device",
                    "wifi",
                    "connect",
                    "HomeNet",
                    "password",
                    "correct horse",
                ],
                CommandOutput::ok("Device 'wlan0' successfully activated"),
            )
            .on(
                &[
                    "nmcli",
                    "-t",
                    "-f",
                    "IN-USE,SSID",
                    "device",
                    "wifi",
                    "list",
                    "--rescan",
                    "no",
                ],
                CommandOutput::ok("*:HomeNet\n:Other\n"),
            );
        let out = execute_net_plan(&runner, &plan, true);
        assert_eq!(
            out,
            NetOutcome::Applied {
                via: "nmcli",
                verified: true
            }
        );
        // Read-back disagrees: honest Unverified, not success.
        let runner = MockRunner::new()
            .on(
                &[
                    "nmcli",
                    "device",
                    "wifi",
                    "connect",
                    "HomeNet",
                    "password",
                    "correct horse",
                ],
                CommandOutput::ok("ok"),
            )
            .on(
                &[
                    "nmcli",
                    "-t",
                    "-f",
                    "IN-USE,SSID",
                    "device",
                    "wifi",
                    "list",
                    "--rescan",
                    "no",
                ],
                CommandOutput::ok(":HomeNet\n*:Other\n"),
            );
        assert!(matches!(
            execute_net_plan(&runner, &plan, true),
            NetOutcome::Unverified { .. }
        ));
        // Invalid inputs refuse at plan time.
        assert!(plan_wifi_connect(tools(), "-evil", None, false, None).is_err());
        assert!(plan_wifi_connect(tools(), "HomeNet", Some("short"), false, None).is_err());
        assert!(plan_wifi_connect(tools(), "HomeNet", None, false, Some("wlan0;rm")).is_err());
    }

    #[test]
    fn ip_mode_metered_hotspot_plans() {
        // Single-family: v6 disabled -> ignore, v4 untouched.
        let plan = plan_ip_mode(tools(), "Wired", true, IpMode::Disabled).unwrap();
        let step = &plan.alternatives[0].1[0];
        assert!(step.windows(2).any(|w| w == ["ipv6.method", "ignore"]));
        assert!(!step.iter().any(|a| a.starts_with("ipv4.")));
        // Static from a mode row refuses (no address carried).
        assert!(plan_ip_mode(tools(), "Wired", false, IpMode::Static).is_err());
        assert!(plan_ip_mode(tools(), "-evil", false, IpMode::Dhcp).is_err());

        let plan = plan_metered(tools(), "HomeNet", true).unwrap();
        assert!(plan.alternatives[0].1[0]
            .windows(2)
            .any(|w| w == ["connection.metered", "yes"]));

        // Secured hotspot: transient password required + redacted.
        let hs = HotspotSettings {
            enabled: true,
            ..HotspotSettings::default()
        };
        assert!(plan_hotspot(tools(), &hs, None, None).is_err());
        let plan = plan_hotspot(tools(), &hs, Some("hotspot-pass"), Some("wlan0")).unwrap();
        assert!(!plan.summary().contains("hotspot-pass"));
        assert!(!format!("{plan:?}").contains("hotspot-pass"));
        let mut wep = hs.clone();
        wep.security = WifiSecurity::Wep;
        assert!(plan_hotspot(tools(), &wep, Some("hotspot-pass"), None).is_err());
        let stop = plan_hotspot(tools(), &HotspotSettings::default(), None, None).unwrap();
        assert_eq!(stop.id, "network.hotspot.stop");

        // Firewall status probe parses; no tool -> unknown, not off.
        let runner =
            MockRunner::new().on(&["ufw", "status"], CommandOutput::ok("Status: active\n"));
        let probe = probe_firewall(&runner, tools());
        assert_eq!(probe.enabled, Some(true));
        assert_eq!(probe.via, "ufw");
        let probe = probe_firewall(&MockRunner::new(), NetTools::default());
        assert_eq!(probe.enabled, None);
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn proof15_vacuous_plan_must_not_report_applied_verified() {
        // An alternative with no steps ran nothing, and a read-back
        // with an empty must_contain checks nothing; together (or
        // either alone) they must never yield Applied{verified:true}.
        let read_back = ReadBack {
            argv: vec!["nmcli".into(), "radio".into()],
            must_contain: Vec::new(),
            must_not_contain: Vec::new(),
        };
        let runner = MockRunner::new().on(&["nmcli", "radio"], CommandOutput::ok("anything"));
        let empty_steps = NetPlan {
            id: "proof15.vacuous",
            label: "vacuous".into(),
            alternatives: vec![("nmcli", Vec::new())],
            read_back: Some(read_back.clone()),
            unverifiable_reason: None,
        };
        let outcome = execute_net_plan(&runner, &empty_steps, true);
        assert!(
            !matches!(outcome, NetOutcome::Applied { verified: true, .. }),
            "empty-steps alternative with empty must_contain verified: {outcome:?}"
        );
        // A real step plus an empty-must_contain read-back still
        // verifies nothing about the change.
        let runner = MockRunner::new()
            .on(&["nmcli", "radio", "wifi", "on"], CommandOutput::ok(""))
            .on(&["nmcli", "radio"], CommandOutput::ok("unrelated output"));
        let empty_check = NetPlan {
            id: "proof15.vacuous-check",
            label: "vacuous check".into(),
            alternatives: vec![(
                "nmcli",
                vec![vec![
                    "nmcli".into(),
                    "radio".into(),
                    "wifi".into(),
                    "on".into(),
                ]],
            )],
            read_back: Some(read_back),
            unverifiable_reason: None,
        };
        let outcome = execute_net_plan(&runner, &empty_check, true);
        assert!(
            !matches!(outcome, NetOutcome::Applied { verified: true, .. }),
            "empty must_contain read-back verified: {outcome:?}"
        );
    }

    #[test]
    fn proof15_readback_substring_must_not_false_verify_ssid() {
        // Connecting to SSID "Home" must not verify against a
        // read-back whose in-use SSID is the different network
        // "HomeNetEvil" merely because "*:Home" is a substring.
        let tools = NetTools {
            nmcli: true,
            ..NetTools::default()
        };
        let plan = plan_wifi_connect(tools, "Home", None, false, None).unwrap();
        let runner = MockRunner::new()
            .on(
                &["nmcli", "device", "wifi", "connect", "Home"],
                CommandOutput::ok("activated"),
            )
            .on(
                &[
                    "nmcli",
                    "-t",
                    "-f",
                    "IN-USE,SSID",
                    "device",
                    "wifi",
                    "list",
                    "--rescan",
                    "no",
                ],
                CommandOutput::ok("*:HomeNetEvil\n :Home\n"),
            );
        let outcome = execute_net_plan(&runner, &plan, true);
        assert!(
            matches!(outcome, NetOutcome::Unverified { .. }),
            "substring read-back false-verified a different SSID: {outcome:?}"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_ufw_status_exact() {
        assert_eq!(parse_ufw_status("Status: active\n"), Some(true));
        assert_eq!(parse_ufw_status("Status: inactive\n"), Some(false));
        assert_eq!(
            parse_ufw_status("Status: activex\n"),
            None,
            "forged active claimed firewall on"
        );
        assert_eq!(parse_ufw_status("Status: inactive (something)\n"), None);
    }
}
