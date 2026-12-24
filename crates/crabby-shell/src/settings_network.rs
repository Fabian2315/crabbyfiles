//! Network & Internet settings completeness model for Crabby Shell.
//!
//! Self-contained, pure `std`, no new dependencies. This module is a
//! *model*: it can be rendered by the shell, driven by semantic agent
//! actions, and unit-tested standalone (`rustc --test`) without being
//! wired into `lib.rs` yet.
//!
//! Honesty rules (the point of this file):
//! * Live readouts come only from Linux `/proc`, `/sys`, and
//!   `/etc/resolv.conf`, and say so. Interface state, MAC, MTU, link
//!   speed/carrier, byte/packet counters, default gateway, DNS servers,
//!   IPv6 addresses, rfkill state, and IP-forwarding are real.
//! * IPv4 addresses are best-effort from `/proc/net/fib_trie` `LOCAL`
//!   entries and are *not* attributed to a specific interface, because
//!   that file does not attribute them either.
//! * Wi-Fi scanning/connection, VPN connection, proxy/DNS/IP
//!   application, hotspot broadcast, and radio (airplane/Wi-Fi)
//!   switching run through the real backend executor at the bottom
//!   of this file (`scan_wifi_networks_with` /
//!   `apply_agent_action_with`: nmcli/rfkill/iw/resolvectl/
//!   gsettings, allowlisted argv, fallbacks, read-back). The pure
//!   model entry points (`scan_wifi_networks`, `StubBackend`) still
//!   refuse without a runner, and firewall enforcement refuses
//!   outright (privileged; never sudo from Settings).
//! * Firewall *status* is `Unknown` until a real nftables/iptables probe
//!   exists; `ip_forward` is reported separately and never dressed up
//!   as "firewall on".
//! * Secrets are never modelled: no Wi-Fi passphrase, VPN key/password,
//!   hotspot password, or proxy credential field exists, config parsing
//!   rejects secret-looking keys, and proxy environment values are
//!   redacted to host:port before they reach a snapshot or audit log.
//! * "Online" is never claimed from link state alone: the overview says
//!   "link + gateway present; internet reachability not probed".

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

// ---------------------------------------------------------------------
// Small shared vocabulary
// ---------------------------------------------------------------------

/// How real a feature is today. Rendered next to rows so the UI cannot
/// accidentally present a stored preference as a live system state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// Read from the running system (`/proc`, `/sys`, resolv.conf).
    LiveReadout,
    /// Validated and persisted preference; no backend applies it yet.
    StoredOnly,
    /// A real backend executor applies it on confirm
    /// (`apply_agent_action_with` / `scan_wifi_networks_with`).
    Backend,
    /// Not implemented; needs a named backend before it can work.
    Unsupported,
    /// Cannot be determined with the probes available.
    Unknown,
}

impl Capability {
    pub fn label(self) -> &'static str {
        match self {
            Capability::LiveReadout => "live",
            Capability::StoredOnly => "stored",
            Capability::Backend => "backend",
            Capability::Unsupported => "not yet available",
            Capability::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityInfo {
    pub feature: &'static str,
    pub capability: Capability,
    pub detail: &'static str,
}

/// Machine-readable honesty table for every Network & Internet area.
pub fn capabilities() -> Vec<CapabilityInfo> {
    use Capability::*;
    let c = |feature, capability, detail| CapabilityInfo {
        feature,
        capability,
        detail,
    };
    vec![
        c("Wi-Fi interface/rfkill readout", LiveReadout, "/sys/class/net + /sys/class/rfkill + /proc/net/wireless"),
        c("Wi-Fi scan / connect / forget-on-system", Backend, "nmcli scan/connect/delete with iw scan fallback; secured networks need a saved profile (no passphrase collected)"),
        c("Ethernet link/carrier/speed readout", LiveReadout, "/sys/class/net/<iface>/{operstate,carrier,speed,duplex}"),
        c("VPN interface detection", LiveReadout, "wg*/tun*/tap*/ppp* interfaces in /sys/class/net"),
        c("VPN connect/disconnect", Backend, "nmcli connection up/down for NetworkManager VPN/WireGuard profiles; profiles store no secrets"),
        c("Proxy environment readout", LiveReadout, "http_proxy/https_proxy/all_proxy env, credentials redacted"),
        c("System-wide proxy application", Backend, "gsettings org.gnome.system.proxy with read-back; KDE kwriteconfig fallback for mode"),
        c("DNS server readout", LiveReadout, "/etc/resolv.conf nameserver/search lines"),
        c("DNS configuration application", Backend, "resolvectl dns/domain/dnsovertls with NetworkManager fallback; DoH has no backend and refuses"),
        c("IP address/gateway readout", LiveReadout, "/proc/net/route, /proc/net/if_inet6, /proc/net/fib_trie (v4 unattributed)"),
        c("Static IP / DHCP application", Backend, "nmcli connection modify ipv4/ipv6 method/addresses/gateway + device reapply"),
        c("Firewall status", Backend, "read-only ufw status / firewall-cmd --state probe (settings_network_backend); ip_forward reported separately"),
        c("Firewall rule enforcement", Unsupported, "privileged nftables/ufw helper needed; Crabby never sudo-es from Settings, profile stays stored"),
        c("Data usage counters", LiveReadout, "/sys/class/net statistics + /proc/net/dev; counters are since boot/interface reset"),
        c("Data limit enforcement", StoredOnly, "limit/warning preference stored; nothing throttles traffic yet"),
        c("Mobile hotspot broadcast", Backend, "nmcli device wifi hotspot; secured hotspot needs a transient password (settings_network_backend), never stored"),
        c("Airplane mode readout", LiveReadout, "rfkill soft/hard block state when present"),
        c("Airplane / radio switching", Backend, "nmcli radio with rfkill fallback and read-back"),
        c("Metered connection marking", Backend, "nmcli connection.metered on the active connection; enforcement is NetworkManager/apps"),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub field: String,
    pub message: String,
}

impl ValidationError {
    fn new(field: &str, message: impl Into<String>) -> Self {
        Self {
            field: field.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

// ---------------------------------------------------------------------
// Enumerations (all with stable config spellings)
// ---------------------------------------------------------------------

macro_rules! str_enum {
    ($name:ident, $(($variant:ident, $s:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $s),+ }
            }
            pub fn from_str(s: &str) -> Option<Self> {
                match s.trim().to_ascii_lowercase().as_str() {
                    $($s => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

str_enum!(
    InterfaceKind,
    (Wifi, "wifi"),
    (Ethernet, "ethernet"),
    (Loopback, "loopback"),
    (Vpn, "vpn"),
    (Bridge, "bridge"),
    (Cellular, "cellular"),
    (Tunnel, "tunnel"),
    (Unknown, "unknown")
);
str_enum!(
    LinkState,
    (Up, "up"),
    (Down, "down"),
    (Dormant, "dormant"),
    (LowerLayerDown, "lowerlayerdown"),
    (Unknown, "unknown")
);
str_enum!(
    WifiSecurity,
    (Open, "open"),
    (Wep, "wep"),
    (Wpa2, "wpa2"),
    (Wpa3, "wpa3"),
    (Wpa2Wpa3, "wpa2-wpa3"),
    (Wpa2Enterprise, "wpa2-enterprise"),
    (Wpa3Enterprise, "wpa3-enterprise")
);
str_enum!(
    MacRandomization,
    (Off, "off"),
    (On, "on"),
    (PerNetwork, "per-network")
);
str_enum!(
    VpnKind,
    (WireGuard, "wireguard"),
    (OpenVpn, "openvpn"),
    (Ikev2, "ikev2"),
    (L2tp, "l2tp")
);
str_enum!(
    ProxyMode,
    (Off, "off"),
    (Manual, "manual"),
    (AutoPac, "auto-pac")
);
str_enum!(
    DnsMode,
    (Auto, "auto"),
    (Manual, "manual"),
    (EncryptedHttps, "doh"),
    (EncryptedTls, "dot")
);
str_enum!(
    IpMode,
    (Dhcp, "dhcp"),
    (Static, "static"),
    (LinkLocal, "link-local"),
    (Disabled, "disabled")
);
str_enum!(
    FirewallProfile,
    (Public, "public"),
    (Private, "private"),
    (Domain, "domain")
);
str_enum!(FirewallDefault, (Allow, "allow"), (Deny, "deny"));
str_enum!(
    HotspotBand,
    (Band24, "2.4ghz"),
    (Band5, "5ghz"),
    (Band6, "6ghz")
);

impl WifiSecurity {
    /// WEP/open networks deserve a warning in the UI, not silent parity.
    pub fn is_weak(self) -> bool {
        matches!(self, WifiSecurity::Open | WifiSecurity::Wep)
    }
}

// ---------------------------------------------------------------------
// Stored preference model
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedWifi {
    pub ssid: String,
    pub security: WifiSecurity,
    pub auto_connect: bool,
    pub metered: bool,
    /// Connect even if the SSID is not broadcast.
    pub hidden: bool,
    // Deliberately no passphrase field: secrets belong in a keyring.
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnProfile {
    pub id: String,
    pub name: String,
    pub kind: VpnKind,
    /// `host` or `host:port`; credentials/keys are never stored here.
    pub endpoint: String,
    pub auto_connect: bool,
    /// Block traffic outside the tunnel (stored pref; backend pending).
    pub kill_switch: bool,
    pub split_tunnel: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxySettings {
    pub mode: ProxyMode,
    /// Each is `host:port` with no userinfo (credentials rejected).
    pub http: Option<String>,
    pub https: Option<String>,
    pub socks: Option<String>,
    /// Use the HTTP proxy for HTTPS/FTP too (classic settings toggle).
    pub use_for_all: bool,
    pub pac_url: Option<String>,
    pub bypass: Vec<String>,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            mode: ProxyMode::Off,
            http: None,
            https: None,
            socks: None,
            use_for_all: false,
            pac_url: None,
            bypass: vec!["127.0.0.1".into(), "::1".into(), "localhost".into()],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsSettings {
    pub mode: DnsMode,
    pub servers: Vec<String>,
    pub search_domains: Vec<String>,
    /// DoH endpoint URL (https, no credentials) when mode is DoH.
    pub encrypted_url: Option<String>,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            mode: DnsMode::Auto,
            servers: Vec::new(),
            search_domains: Vec::new(),
            encrypted_url: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpSettings {
    /// Interface the static config targets; `None` = default route iface.
    pub interface: Option<String>,
    pub v4_mode: IpMode,
    /// CIDR, e.g. `192.168.1.10/24`.
    pub v4_address: Option<String>,
    pub v4_gateway: Option<String>,
    pub v6_mode: IpMode,
    pub v6_address: Option<String>,
    pub v6_gateway: Option<String>,
}

impl Default for IpSettings {
    fn default() -> Self {
        Self {
            interface: None,
            v4_mode: IpMode::Dhcp,
            v4_address: None,
            v4_gateway: None,
            v6_mode: IpMode::Dhcp,
            v6_address: None,
            v6_gateway: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallSettings {
    /// Stored preference only; enforcement needs an nftables backend.
    pub enabled: bool,
    pub profile: FirewallProfile,
    pub inbound_default: FirewallDefault,
    pub outbound_default: FirewallDefault,
    pub notify_blocked: bool,
}

impl Default for FirewallSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            profile: FirewallProfile::Public,
            inbound_default: FirewallDefault::Deny,
            outbound_default: FirewallDefault::Allow,
            notify_blocked: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotspotSettings {
    /// Stored preference only; broadcast needs hostapd/NM AP mode.
    pub enabled: bool,
    pub ssid: String,
    pub band: HotspotBand,
    /// `None` = automatic channel.
    pub channel: Option<u16>,
    pub security: WifiSecurity,
    pub max_clients: u8,
    /// Upstream interface to share from; `None` = default route iface.
    pub share_from: Option<String>,
    // Deliberately no password field.
}

impl Default for HotspotSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            ssid: "Crabby Hotspot".into(),
            band: HotspotBand::Band24,
            channel: None,
            security: WifiSecurity::Wpa2,
            max_clients: 8,
            share_from: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataUsageSettings {
    /// `None` = no limit. Stored/warning only; nothing throttles yet.
    pub limit_bytes: Option<u64>,
    pub warn_percent: u8,
    /// Day of month the accounting period resets (1..=28).
    pub reset_day: u8,
    /// Baseline counters captured by "reset usage" so the UI can show
    /// usage since reset even though kernel counters run since boot.
    pub baseline_rx_bytes: u64,
    pub baseline_tx_bytes: u64,
}

impl Default for DataUsageSettings {
    fn default() -> Self {
        Self {
            limit_bytes: None,
            warn_percent: 80,
            reset_day: 1,
            baseline_rx_bytes: 0,
            baseline_tx_bytes: 0,
        }
    }
}

/// All Network & Internet preferences. Defaults are safe: radios on,
/// airplane/hotspot off, proxy off, DNS/IP automatic, firewall profile
/// public with inbound deny (as a stored preference).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkSettings {
    pub wifi_enabled: bool,
    pub ethernet_enabled: bool,
    pub airplane_mode: bool,
    pub wifi_auto_connect: bool,
    pub mac_randomization: MacRandomization,
    pub saved_wifi: Vec<SavedWifi>,
    pub vpn_profiles: Vec<VpnProfile>,
    /// Desired VPN profile id (stored; connection itself is a backend op).
    pub desired_vpn: Option<String>,
    pub proxy: ProxySettings,
    pub dns: DnsSettings,
    pub ip: IpSettings,
    pub firewall: FirewallSettings,
    pub hotspot: HotspotSettings,
    pub data_usage: DataUsageSettings,
    /// Default metered marking for new connections.
    pub metered_default: bool,
    /// Interfaces explicitly marked metered (sorted, de-duplicated).
    pub metered_interfaces: Vec<String>,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            wifi_enabled: true,
            ethernet_enabled: true,
            airplane_mode: false,
            wifi_auto_connect: true,
            mac_randomization: MacRandomization::PerNetwork,
            saved_wifi: Vec::new(),
            vpn_profiles: Vec::new(),
            desired_vpn: None,
            proxy: ProxySettings::default(),
            dns: DnsSettings::default(),
            ip: IpSettings::default(),
            firewall: FirewallSettings::default(),
            hotspot: HotspotSettings::default(),
            data_usage: DataUsageSettings::default(),
            metered_default: false,
            metered_interfaces: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------
// Validation helpers (pure, shared by config parse + agent actions)
// ---------------------------------------------------------------------

/// Linux interface names: 1..=15 bytes, no `/`, whitespace, or controls.
pub fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// SSIDs are 1..=32 *bytes* (802.11), printable enough for a settings UI.
pub fn valid_ssid(ssid: &str) -> bool {
    !ssid.is_empty()
        && ssid.len() <= 32
        && !ssid.chars().any(|c| c.is_control())
        && ssid.trim() == ssid
}

pub fn valid_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// `host:port` (or `[ipv6]:port`), port 1..=65535, no userinfo/path.
pub fn valid_host_port(value: &str) -> bool {
    if value.contains('@') || value.contains('/') || value.chars().any(char::is_whitespace) {
        return false;
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (h, p),
            None => return false,
        }
    } else {
        match value.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => return false,
        }
    };
    let port_ok = port
        .parse::<u32>()
        .map(|p| (1..=65535).contains(&p))
        .unwrap_or(false);
    let host_ok = host.parse::<IpAddr>().is_ok() || valid_hostname(host);
    port_ok && host_ok
}

/// http/https URL with a real host and no embedded credentials.
pub fn valid_http_url(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    if rest.is_empty() || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false; // credentials in URLs are secrets; refuse to store
    }
    if authority.contains(':') {
        valid_host_port(authority)
    } else {
        authority.parse::<IpAddr>().is_ok() || valid_hostname(authority)
    }
}

/// CIDR with the requested address family; prefix bounds checked.
pub fn valid_cidr(value: &str, ipv6: bool) -> bool {
    let Some((addr, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    if ipv6 {
        addr.parse::<Ipv6Addr>().is_ok() && prefix <= 128
    } else {
        addr.parse::<Ipv4Addr>().is_ok() && prefix <= 32
    }
}

pub fn valid_mac(value: &str) -> bool {
    let parts: Vec<&str> = value.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_bypass_entry(entry: &str) -> bool {
    // localhost, a hostname, an IP, a CIDR, or a *.domain / .domain suffix.
    let e = entry.trim();
    if e.is_empty() || e.contains('@') || e.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some(suffix) = e.strip_prefix("*.").or_else(|| e.strip_prefix('.')) {
        return valid_hostname(suffix);
    }
    e.parse::<IpAddr>().is_ok() || valid_cidr(e, false) || valid_cidr(e, true) || valid_hostname(e)
}

fn valid_vpn_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Channels that exist per band (regulatory availability still varies;
/// this only rejects channels that cannot exist on the band at all).
pub fn valid_hotspot_channel(band: HotspotBand, channel: u16) -> bool {
    match band {
        HotspotBand::Band24 => (1..=14).contains(&channel),
        HotspotBand::Band5 => matches!(
            channel,
            36 | 40
                | 44
                | 48
                | 52
                | 56
                | 60
                | 64
                | 100
                | 104
                | 108
                | 112
                | 116
                | 120
                | 124
                | 128
                | 132
                | 136
                | 140
                | 144
                | 149
                | 153
                | 157
                | 161
                | 165
        ),
        HotspotBand::Band6 => channel >= 1 && channel <= 233 && channel % 4 == 1,
    }
}

impl NetworkSettings {
    /// Sort/de-duplicate list fields so equality and serialization are
    /// deterministic regardless of input order.
    pub fn normalize(&mut self) {
        let dedupe = |v: &mut Vec<String>| {
            v.retain(|s| !s.trim().is_empty());
            for s in v.iter_mut() {
                *s = s.trim().to_string();
            }
            v.sort();
            v.dedup();
        };
        dedupe(&mut self.metered_interfaces);
        dedupe(&mut self.proxy.bypass);
        dedupe(&mut self.dns.servers);
        dedupe(&mut self.dns.search_domains);
        self.saved_wifi.sort_by(|a, b| a.ssid.cmp(&b.ssid));
        self.saved_wifi.dedup_by(|a, b| a.ssid == b.ssid);
        self.vpn_profiles.sort_by(|a, b| a.id.cmp(&b.id));
        self.vpn_profiles.dedup_by(|a, b| a.id == b.id);
    }

    /// Whole-model validation. Empty vec = valid. Never panics on
    /// hand-edited config values.
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut e: Vec<ValidationError> = Vec::new();
        let mut err = |field: &str, msg: &str| e.push(ValidationError::new(field, msg));

        if self.airplane_mode && self.wifi_enabled {
            err(
                "network.wifi_enabled",
                "Wi-Fi cannot be on while airplane mode is on",
            );
        }
        if self.airplane_mode && self.hotspot.enabled {
            err(
                "hotspot.enabled",
                "hotspot cannot broadcast while airplane mode is on",
            );
        }
        if self.hotspot.enabled && !self.wifi_enabled {
            err("hotspot.enabled", "hotspot needs Wi-Fi enabled");
        }
        for name in &self.metered_interfaces {
            if !valid_interface_name(name) {
                err(
                    "network.metered_interfaces",
                    &format!("invalid interface name {name:?}"),
                );
            }
        }
        if self.saved_wifi.len() > 64 {
            err("wifi.saved", "at most 64 saved networks");
        }
        for (i, w) in self.saved_wifi.iter().enumerate() {
            if !valid_ssid(&w.ssid) {
                err(
                    &format!("wifi.saved.{i}.ssid"),
                    "SSID must be 1-32 bytes, no controls/edge spaces",
                );
            }
        }
        if self.vpn_profiles.len() > 32 {
            err("vpn.profiles", "at most 32 VPN profiles");
        }
        for (i, v) in self.vpn_profiles.iter().enumerate() {
            if !valid_vpn_id(&v.id) {
                err(
                    &format!("vpn.{i}.id"),
                    "id must be 1-64 chars of [A-Za-z0-9._-]",
                );
            }
            if v.name.trim().is_empty() || v.name.len() > 64 || v.name.chars().any(char::is_control)
            {
                err(
                    &format!("vpn.{i}.name"),
                    "name must be 1-64 printable chars",
                );
            }
            let endpoint_ok = valid_host_port(&v.endpoint)
                || v.endpoint.parse::<IpAddr>().is_ok()
                || valid_hostname(&v.endpoint);
            if !endpoint_ok {
                err(
                    &format!("vpn.{i}.endpoint"),
                    "endpoint must be host or host:port, no credentials",
                );
            }
        }
        if let Some(id) = &self.desired_vpn {
            if !self.vpn_profiles.iter().any(|v| &v.id == id) {
                err("vpn.desired", "desired VPN does not match any profile id");
            }
        }
        // Proxy
        for (field, value) in [
            ("proxy.http", &self.proxy.http),
            ("proxy.https", &self.proxy.https),
            ("proxy.socks", &self.proxy.socks),
        ] {
            if let Some(v) = value {
                if !valid_host_port(v) {
                    err(field, "must be host:port with no credentials");
                }
            }
        }
        if self.proxy.mode == ProxyMode::Manual
            && self.proxy.http.is_none()
            && self.proxy.https.is_none()
            && self.proxy.socks.is_none()
        {
            err(
                "proxy.mode",
                "manual proxy needs at least one proxy host:port",
            );
        }
        if self.proxy.mode == ProxyMode::AutoPac {
            match &self.proxy.pac_url {
                Some(u) if valid_http_url(u) => {}
                _ => err(
                    "proxy.pac_url",
                    "auto proxy needs a valid http(s) PAC URL without credentials",
                ),
            }
        }
        if self.proxy.bypass.len() > 64 {
            err("proxy.bypass", "at most 64 bypass entries");
        }
        for b in &self.proxy.bypass {
            if !valid_bypass_entry(b) {
                err("proxy.bypass", &format!("invalid bypass entry {b:?}"));
            }
        }
        // DNS
        if self.dns.servers.len() > 8 {
            err("dns.servers", "at most 8 DNS servers");
        }
        for s in &self.dns.servers {
            if s.parse::<IpAddr>().is_err() {
                err("dns.servers", &format!("{s:?} is not an IP address"));
            }
        }
        if matches!(self.dns.mode, DnsMode::Manual | DnsMode::EncryptedTls)
            && self.dns.servers.is_empty()
        {
            err("dns.servers", "manual/DoT DNS needs at least one server");
        }
        if self.dns.mode == DnsMode::EncryptedHttps {
            match &self.dns.encrypted_url {
                Some(u) if u.starts_with("https://") && valid_http_url(u) => {}
                _ => err(
                    "dns.encrypted_url",
                    "DoH needs an https URL without credentials",
                ),
            }
        }
        for d in &self.dns.search_domains {
            if !valid_hostname(d) {
                err(
                    "dns.search_domains",
                    &format!("invalid search domain {d:?}"),
                );
            }
        }
        // IP
        if let Some(iface) = &self.ip.interface {
            if !valid_interface_name(iface) {
                err("ip.interface", "invalid interface name");
            }
        }
        if self.ip.v4_mode == IpMode::Static {
            match &self.ip.v4_address {
                Some(a) if valid_cidr(a, false) => {}
                _ => err(
                    "ip.v4_address",
                    "static IPv4 needs a CIDR like 192.168.1.10/24",
                ),
            }
        }
        if let Some(g) = &self.ip.v4_gateway {
            if g.parse::<Ipv4Addr>().is_err() {
                err("ip.v4_gateway", "must be an IPv4 address");
            }
        }
        if self.ip.v6_mode == IpMode::Static {
            match &self.ip.v6_address {
                Some(a) if valid_cidr(a, true) => {}
                _ => err("ip.v6_address", "static IPv6 needs a CIDR like fd00::10/64"),
            }
        }
        if let Some(g) = &self.ip.v6_gateway {
            if g.parse::<Ipv6Addr>().is_err() {
                err("ip.v6_gateway", "must be an IPv6 address");
            }
        }
        // Hotspot
        if !valid_ssid(&self.hotspot.ssid) {
            err(
                "hotspot.ssid",
                "SSID must be 1-32 bytes, no controls/edge spaces",
            );
        }
        if let Some(ch) = self.hotspot.channel {
            if !valid_hotspot_channel(self.hotspot.band, ch) {
                err(
                    "hotspot.channel",
                    "channel does not exist on the selected band",
                );
            }
        }
        if self.hotspot.enabled && self.hotspot.security.is_weak() {
            err(
                "hotspot.security",
                "an enabled hotspot must not use open/WEP security",
            );
        }
        if !(1..=32).contains(&self.hotspot.max_clients) {
            err("hotspot.max_clients", "must be 1-32");
        }
        if let Some(iface) = &self.hotspot.share_from {
            if !valid_interface_name(iface) {
                err("hotspot.share_from", "invalid interface name");
            }
        }
        // Data usage
        if let Some(limit) = self.data_usage.limit_bytes {
            if limit == 0 {
                err(
                    "data_usage.limit_bytes",
                    "limit must be above zero, or unset for no limit",
                );
            }
        }
        if !(1..=100).contains(&self.data_usage.warn_percent) {
            err("data_usage.warn_percent", "must be 1-100");
        }
        if !(1..=28).contains(&self.data_usage.reset_day) {
            err(
                "data_usage.reset_day",
                "must be 1-28 so every month has that day",
            );
        }
        e
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_empty()
    }

    pub fn is_metered(&self, interface: &str) -> bool {
        self.metered_interfaces.iter().any(|i| i == interface) || self.metered_default
    }
}

// ---------------------------------------------------------------------
// Config parse / serialize (self-contained TOML-subset, key = value)
// ---------------------------------------------------------------------

fn escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unescape_string(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                let code = u32::from_str_radix(&hex, 16).ok()?;
                out.push(char::from_u32(code)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "psk",
        "private_key",
        "privatekey",
        "token",
        "credential",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

impl NetworkSettings {
    /// Deterministic serialization. Lists are comma-joined inside one
    /// quoted string (entries are validated to contain no commas);
    /// saved Wi-Fi / VPN profiles use indexed keys. No secret is ever
    /// written because no secret field exists.
    pub fn serialize(&self) -> String {
        let mut s = String::new();
        macro_rules! line {
            ($k:expr, $v:expr $(,)?) => {{
                s.push_str($k);
                s.push_str(" = ");
                s.push_str(&$v);
                s.push('\n');
            }};
        }
        s.push_str("# Crabby Network & Internet preferences (stored prefs; see settings_network capabilities)\n");
        s.push_str("[network]\n");
        line!("wifi_enabled", self.wifi_enabled.to_string());
        line!("ethernet_enabled", self.ethernet_enabled.to_string());
        line!("airplane_mode", self.airplane_mode.to_string());
        line!("wifi_auto_connect", self.wifi_auto_connect.to_string());
        line!(
            "mac_randomization",
            escape_string(self.mac_randomization.as_str()),
        );
        line!("metered_default", self.metered_default.to_string());
        line!(
            "metered_interfaces",
            escape_string(&self.metered_interfaces.join(",")),
        );
        for (i, w) in self.saved_wifi.iter().enumerate() {
            line!(&format!("saved_wifi.{i}.ssid"), escape_string(&w.ssid));
            line!(
                &format!("saved_wifi.{i}.security"),
                escape_string(w.security.as_str()),
            );
            line!(
                &format!("saved_wifi.{i}.auto_connect"),
                w.auto_connect.to_string(),
            );
            line!(&format!("saved_wifi.{i}.metered"), w.metered.to_string());
            line!(&format!("saved_wifi.{i}.hidden"), w.hidden.to_string());
        }
        s.push_str("[vpn]\n");
        if let Some(id) = &self.desired_vpn {
            line!("desired", escape_string(id));
        }
        for (i, v) in self.vpn_profiles.iter().enumerate() {
            line!(&format!("profile.{i}.id"), escape_string(&v.id));
            line!(&format!("profile.{i}.name"), escape_string(&v.name));
            line!(&format!("profile.{i}.kind"), escape_string(v.kind.as_str()));
            line!(&format!("profile.{i}.endpoint"), escape_string(&v.endpoint));
            line!(
                &format!("profile.{i}.auto_connect"),
                v.auto_connect.to_string(),
            );
            line!(
                &format!("profile.{i}.kill_switch"),
                v.kill_switch.to_string(),
            );
            line!(
                &format!("profile.{i}.split_tunnel"),
                v.split_tunnel.to_string(),
            );
        }
        s.push_str("[proxy]\n");
        line!("mode", escape_string(self.proxy.mode.as_str()));
        if let Some(v) = &self.proxy.http {
            line!("http", escape_string(v));
        }
        if let Some(v) = &self.proxy.https {
            line!("https", escape_string(v));
        }
        if let Some(v) = &self.proxy.socks {
            line!("socks", escape_string(v));
        }
        line!("use_for_all", self.proxy.use_for_all.to_string());
        if let Some(v) = &self.proxy.pac_url {
            line!("pac_url", escape_string(v));
        }
        line!("bypass", escape_string(&self.proxy.bypass.join(",")));
        s.push_str("[dns]\n");
        line!("mode", escape_string(self.dns.mode.as_str()));
        line!("servers", escape_string(&self.dns.servers.join(",")));
        line!(
            "search_domains",
            escape_string(&self.dns.search_domains.join(",")),
        );
        if let Some(v) = &self.dns.encrypted_url {
            line!("encrypted_url", escape_string(v));
        }
        s.push_str("[ip]\n");
        if let Some(v) = &self.ip.interface {
            line!("interface", escape_string(v));
        }
        line!("v4_mode", escape_string(self.ip.v4_mode.as_str()));
        if let Some(v) = &self.ip.v4_address {
            line!("v4_address", escape_string(v));
        }
        if let Some(v) = &self.ip.v4_gateway {
            line!("v4_gateway", escape_string(v));
        }
        line!("v6_mode", escape_string(self.ip.v6_mode.as_str()));
        if let Some(v) = &self.ip.v6_address {
            line!("v6_address", escape_string(v));
        }
        if let Some(v) = &self.ip.v6_gateway {
            line!("v6_gateway", escape_string(v));
        }
        s.push_str("[firewall]\n");
        line!("enabled", self.firewall.enabled.to_string());
        line!("profile", escape_string(self.firewall.profile.as_str()));
        line!(
            "inbound_default",
            escape_string(self.firewall.inbound_default.as_str()),
        );
        line!(
            "outbound_default",
            escape_string(self.firewall.outbound_default.as_str()),
        );
        line!("notify_blocked", self.firewall.notify_blocked.to_string());
        s.push_str("[hotspot]\n");
        line!("enabled", self.hotspot.enabled.to_string());
        line!("ssid", escape_string(&self.hotspot.ssid));
        line!("band", escape_string(self.hotspot.band.as_str()));
        if let Some(ch) = self.hotspot.channel {
            line!("channel", ch.to_string());
        }
        line!("security", escape_string(self.hotspot.security.as_str()));
        line!("max_clients", self.hotspot.max_clients.to_string());
        if let Some(v) = &self.hotspot.share_from {
            line!("share_from", escape_string(v));
        }
        s.push_str("[data_usage]\n");
        if let Some(v) = self.data_usage.limit_bytes {
            line!("limit_bytes", v.to_string());
        }
        line!("warn_percent", self.data_usage.warn_percent.to_string());
        line!("reset_day", self.data_usage.reset_day.to_string());
        line!(
            "baseline_rx_bytes",
            self.data_usage.baseline_rx_bytes.to_string(),
        );
        line!(
            "baseline_tx_bytes",
            self.data_usage.baseline_tx_bytes.to_string(),
        );
        s
    }

    /// Strict parse: unknown keys, duplicate keys, secret-looking keys,
    /// malformed values, and validation failures are all errors.
    /// Missing keys fall back to defaults.
    pub fn parse(text: &str) -> Result<Self, Vec<ValidationError>> {
        let (settings, issues) = Self::parse_inner(text);
        if issues.is_empty() {
            Ok(settings)
        } else {
            Err(issues)
        }
    }

    /// Lenient parse for startup: never fails. Invalid entries are
    /// skipped (defaults kept), airplane mode wins over Wi-Fi/hotspot,
    /// and every problem is returned for logging/display.
    pub fn parse_lenient(text: &str) -> (Self, Vec<ValidationError>) {
        let (mut settings, mut issues) = Self::parse_inner(text);
        if settings.airplane_mode && (settings.wifi_enabled || settings.hotspot.enabled) {
            settings.wifi_enabled = false;
            settings.hotspot.enabled = false;
            issues.push(ValidationError::new(
                "network.airplane_mode",
                "airplane mode forced Wi-Fi/hotspot off",
            ));
        }
        (settings, issues)
    }

    fn parse_inner(text: &str) -> (Self, Vec<ValidationError>) {
        let mut cfg = NetworkSettings::default();
        let mut issues: Vec<ValidationError> = Vec::new();
        let mut section = String::new();
        let mut seen: Vec<String> = Vec::new();
        // Indexed collections under construction.
        let mut saved: BTreeMap<usize, SavedWifi> = BTreeMap::new();
        let mut vpns: BTreeMap<usize, VpnProfile> = BTreeMap::new();
        let mut saw_saved = false;
        let mut saw_vpn = false;

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = name.trim().to_ascii_lowercase();
                if !matches!(
                    section.as_str(),
                    "network"
                        | "vpn"
                        | "proxy"
                        | "dns"
                        | "ip"
                        | "firewall"
                        | "hotspot"
                        | "data_usage"
                ) {
                    issues.push(ValidationError::new(
                        &format!("line {}", lineno + 1),
                        format!("unknown section [{section}]"),
                    ));
                }
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                issues.push(ValidationError::new(
                    &format!("line {}", lineno + 1),
                    "expected key = value",
                ));
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            let full = if section.is_empty() {
                key.clone()
            } else {
                format!("{section}.{key}")
            };
            if is_secret_key(&key) {
                // Never echo the value back: it may be a real secret.
                issues.push(ValidationError::new(
                    &full,
                    "secret values are not stored in network settings; use a keyring",
                ));
                continue;
            }
            if seen.contains(&full) {
                issues.push(ValidationError::new(&full, "duplicate key"));
                continue;
            }
            seen.push(full.clone());

            // Typed value extraction helpers (record issue, keep default).
            let as_bool = |issues: &mut Vec<ValidationError>| -> Option<bool> {
                match value {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => {
                        issues.push(ValidationError::new(&full, "expected true or false"));
                        None
                    }
                }
            };
            let as_str = |issues: &mut Vec<ValidationError>| -> Option<String> {
                match unescape_string(value) {
                    Some(s) => Some(s),
                    None => {
                        issues.push(ValidationError::new(&full, "expected a quoted string"));
                        None
                    }
                }
            };
            let as_u64 = |issues: &mut Vec<ValidationError>| -> Option<u64> {
                match value.parse::<u64>() {
                    Ok(n) => Some(n),
                    Err(_) => {
                        issues.push(ValidationError::new(
                            &full,
                            "expected a non-negative integer",
                        ));
                        None
                    }
                }
            };
            let as_list = |issues: &mut Vec<ValidationError>| -> Option<Vec<String>> {
                as_str(issues).map(|s| {
                    s.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
            };

            // Indexed entries first: saved_wifi.<i>.<field> / profile.<i>.<field>
            let parts: Vec<&str> = key.split('.').collect();
            if section == "network" && parts.len() == 3 && parts[0] == "saved_wifi" {
                saw_saved = true;
                let Ok(idx) = parts[1].parse::<usize>() else {
                    issues.push(ValidationError::new(&full, "bad saved_wifi index"));
                    continue;
                };
                let entry = saved.entry(idx).or_insert_with(|| SavedWifi {
                    ssid: String::new(),
                    security: WifiSecurity::Wpa2,
                    auto_connect: true,
                    metered: false,
                    hidden: false,
                });
                match parts[2] {
                    "ssid" => {
                        if let Some(v) = as_str(&mut issues) {
                            entry.ssid = v;
                        }
                    }
                    "security" => {
                        match as_str(&mut issues).and_then(|v| WifiSecurity::from_str(&v)) {
                            Some(v) => entry.security = v,
                            None => {
                                issues.push(ValidationError::new(&full, "unknown Wi-Fi security"))
                            }
                        }
                    }
                    "auto_connect" => {
                        if let Some(v) = as_bool(&mut issues) {
                            entry.auto_connect = v;
                        }
                    }
                    "metered" => {
                        if let Some(v) = as_bool(&mut issues) {
                            entry.metered = v;
                        }
                    }
                    "hidden" => {
                        if let Some(v) = as_bool(&mut issues) {
                            entry.hidden = v;
                        }
                    }
                    _ => issues.push(ValidationError::new(&full, "unknown key")),
                }
                continue;
            }
            if section == "vpn" && parts.len() == 3 && parts[0] == "profile" {
                saw_vpn = true;
                let Ok(idx) = parts[1].parse::<usize>() else {
                    issues.push(ValidationError::new(&full, "bad profile index"));
                    continue;
                };
                let entry = vpns.entry(idx).or_insert_with(|| VpnProfile {
                    id: String::new(),
                    name: String::new(),
                    kind: VpnKind::WireGuard,
                    endpoint: String::new(),
                    auto_connect: false,
                    kill_switch: false,
                    split_tunnel: false,
                });
                match parts[2] {
                    "id" => {
                        if let Some(v) = as_str(&mut issues) {
                            entry.id = v;
                        }
                    }
                    "name" => {
                        if let Some(v) = as_str(&mut issues) {
                            entry.name = v;
                        }
                    }
                    "kind" => match as_str(&mut issues).and_then(|v| VpnKind::from_str(&v)) {
                        Some(v) => entry.kind = v,
                        None => issues.push(ValidationError::new(&full, "unknown VPN kind")),
                    },
                    "endpoint" => {
                        if let Some(v) = as_str(&mut issues) {
                            entry.endpoint = v;
                        }
                    }
                    "auto_connect" => {
                        if let Some(v) = as_bool(&mut issues) {
                            entry.auto_connect = v;
                        }
                    }
                    "kill_switch" => {
                        if let Some(v) = as_bool(&mut issues) {
                            entry.kill_switch = v;
                        }
                    }
                    "split_tunnel" => {
                        if let Some(v) = as_bool(&mut issues) {
                            entry.split_tunnel = v;
                        }
                    }
                    _ => issues.push(ValidationError::new(&full, "unknown key")),
                }
                continue;
            }

            macro_rules! set_bool {
                ($target:expr) => {
                    if let Some(v) = as_bool(&mut issues) {
                        $target = v;
                    }
                };
            }
            macro_rules! set_str {
                ($target:expr) => {
                    if let Some(v) = as_str(&mut issues) {
                        $target = v;
                    }
                };
            }
            macro_rules! set_opt_str {
                ($target:expr) => {
                    if let Some(v) = as_str(&mut issues) {
                        $target = if v.is_empty() { None } else { Some(v) };
                    }
                };
            }
            macro_rules! set_enum {
                ($target:expr, $ty:ty) => {
                    match as_str(&mut issues).and_then(|v| <$ty>::from_str(&v)) {
                        Some(v) => $target = v,
                        None => issues.push(ValidationError::new(&full, "unknown value")),
                    }
                };
            }

            match (section.as_str(), key.as_str()) {
                ("network", "wifi_enabled") => set_bool!(cfg.wifi_enabled),
                ("network", "ethernet_enabled") => set_bool!(cfg.ethernet_enabled),
                ("network", "airplane_mode") => set_bool!(cfg.airplane_mode),
                ("network", "wifi_auto_connect") => set_bool!(cfg.wifi_auto_connect),
                ("network", "mac_randomization") => {
                    set_enum!(cfg.mac_randomization, MacRandomization)
                }
                ("network", "metered_default") => set_bool!(cfg.metered_default),
                ("network", "metered_interfaces") => {
                    if let Some(v) = as_list(&mut issues) {
                        cfg.metered_interfaces = v;
                    }
                }
                ("vpn", "desired") => set_opt_str!(cfg.desired_vpn),
                ("proxy", "mode") => set_enum!(cfg.proxy.mode, ProxyMode),
                ("proxy", "http") => set_opt_str!(cfg.proxy.http),
                ("proxy", "https") => set_opt_str!(cfg.proxy.https),
                ("proxy", "socks") => set_opt_str!(cfg.proxy.socks),
                ("proxy", "use_for_all") => set_bool!(cfg.proxy.use_for_all),
                ("proxy", "pac_url") => set_opt_str!(cfg.proxy.pac_url),
                ("proxy", "bypass") => {
                    if let Some(v) = as_list(&mut issues) {
                        cfg.proxy.bypass = v;
                    }
                }
                ("dns", "mode") => set_enum!(cfg.dns.mode, DnsMode),
                ("dns", "servers") => {
                    if let Some(v) = as_list(&mut issues) {
                        cfg.dns.servers = v;
                    }
                }
                ("dns", "search_domains") => {
                    if let Some(v) = as_list(&mut issues) {
                        cfg.dns.search_domains = v;
                    }
                }
                ("dns", "encrypted_url") => set_opt_str!(cfg.dns.encrypted_url),
                ("ip", "interface") => set_opt_str!(cfg.ip.interface),
                ("ip", "v4_mode") => set_enum!(cfg.ip.v4_mode, IpMode),
                ("ip", "v4_address") => set_opt_str!(cfg.ip.v4_address),
                ("ip", "v4_gateway") => set_opt_str!(cfg.ip.v4_gateway),
                ("ip", "v6_mode") => set_enum!(cfg.ip.v6_mode, IpMode),
                ("ip", "v6_address") => set_opt_str!(cfg.ip.v6_address),
                ("ip", "v6_gateway") => set_opt_str!(cfg.ip.v6_gateway),
                ("firewall", "enabled") => set_bool!(cfg.firewall.enabled),
                ("firewall", "profile") => set_enum!(cfg.firewall.profile, FirewallProfile),
                ("firewall", "inbound_default") => {
                    set_enum!(cfg.firewall.inbound_default, FirewallDefault)
                }
                ("firewall", "outbound_default") => {
                    set_enum!(cfg.firewall.outbound_default, FirewallDefault)
                }
                ("firewall", "notify_blocked") => set_bool!(cfg.firewall.notify_blocked),
                ("hotspot", "enabled") => set_bool!(cfg.hotspot.enabled),
                ("hotspot", "ssid") => set_str!(cfg.hotspot.ssid),
                ("hotspot", "band") => set_enum!(cfg.hotspot.band, HotspotBand),
                ("hotspot", "channel") => {
                    if let Some(v) = as_u64(&mut issues) {
                        cfg.hotspot.channel = u16::try_from(v).ok();
                        if cfg.hotspot.channel.is_none() {
                            issues.push(ValidationError::new(&full, "channel out of range"));
                        }
                    }
                }
                ("hotspot", "security") => set_enum!(cfg.hotspot.security, WifiSecurity),
                ("hotspot", "max_clients") => {
                    if let Some(v) = as_u64(&mut issues) {
                        cfg.hotspot.max_clients = v.min(255) as u8;
                    }
                }
                ("hotspot", "share_from") => set_opt_str!(cfg.hotspot.share_from),
                ("data_usage", "limit_bytes") => {
                    if let Some(v) = as_u64(&mut issues) {
                        cfg.data_usage.limit_bytes = Some(v);
                    }
                }
                ("data_usage", "warn_percent") => {
                    if let Some(v) = as_u64(&mut issues) {
                        cfg.data_usage.warn_percent = v.min(255) as u8;
                    }
                }
                ("data_usage", "reset_day") => {
                    if let Some(v) = as_u64(&mut issues) {
                        cfg.data_usage.reset_day = v.min(255) as u8;
                    }
                }
                ("data_usage", "baseline_rx_bytes") => {
                    if let Some(v) = as_u64(&mut issues) {
                        cfg.data_usage.baseline_rx_bytes = v;
                    }
                }
                ("data_usage", "baseline_tx_bytes") => {
                    if let Some(v) = as_u64(&mut issues) {
                        cfg.data_usage.baseline_tx_bytes = v;
                    }
                }
                _ => issues.push(ValidationError::new(&full, "unknown key")),
            }
        }

        if saw_saved {
            cfg.saved_wifi = saved.into_values().collect();
        }
        if saw_vpn {
            cfg.vpn_profiles = vpns.into_values().collect();
        }
        cfg.normalize();
        issues.extend(cfg.validate());
        (cfg, issues)
    }
}

// ---------------------------------------------------------------------
// Live Linux readout: parsers (pure) + snapshot (thin IO wrapper)
// ---------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_dropped: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub name: String,
    pub kind: InterfaceKind,
    pub state: LinkState,
    pub mac: Option<String>,
    pub mtu: Option<u32>,
    /// Negotiated speed when the driver reports a positive value.
    pub speed_mbps: Option<u32>,
    pub duplex: Option<String>,
    pub carrier: Option<bool>,
    pub counters: InterfaceCounters,
    /// IPv6 addresses with prefix, from `/proc/net/if_inet6`.
    pub ipv6_addresses: Vec<String>,
    /// dBm from `/proc/net/wireless` when present (Wi-Fi only).
    pub wifi_signal_dbm: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RfkillDevice {
    pub name: String,
    pub kind: String,
    pub soft_blocked: bool,
    pub hard_blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallStatus {
    /// Always `Unknown` until a real nftables/iptables probe exists.
    pub capability: Capability,
    pub enabled: Option<bool>,
    pub backend: Option<String>,
    /// Reported separately; forwarding is not firewall state.
    pub ip_forward: Option<bool>,
    pub note: String,
}

impl Default for FirewallStatus {
    fn default() -> Self {
        Self {
            capability: Capability::Unknown,
            enabled: None,
            backend: None,
            ip_forward: None,
            note: "firewall status not probed (no nftables/iptables backend yet)".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataUsageTotals {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl DataUsageTotals {
    pub fn total(&self) -> u64 {
        self.rx_bytes.saturating_add(self.tx_bytes)
    }
    /// Usage since a stored baseline (kernel counters run since boot,
    /// so a baseline is how "reset usage" is represented honestly).
    pub fn since_baseline(&self, baseline_rx: u64, baseline_tx: u64) -> DataUsageTotals {
        DataUsageTotals {
            rx_bytes: self.rx_bytes.saturating_sub(baseline_rx),
            tx_bytes: self.tx_bytes.saturating_sub(baseline_tx),
        }
    }
    /// Percent of a limit, `None` when no/zero limit is set.
    pub fn percent_of(&self, limit_bytes: Option<u64>) -> Option<u32> {
        let limit = limit_bytes.filter(|l| *l > 0)?;
        Some(((self.total() as u128 * 100) / limit as u128).min(u32::MAX as u128) as u32)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub interfaces: Vec<InterfaceSnapshot>,
    /// (interface, gateway) for the IPv4 default route.
    pub default_gateway_v4: Option<(String, String)>,
    pub default_gateway_v6: Option<String>,
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    /// Local IPv4 addresses from fib_trie; not attributed to an iface.
    pub local_ipv4: Vec<String>,
    pub rfkill: Vec<RfkillDevice>,
    pub ipv6_disabled: Option<bool>,
    /// (variable, redacted host:port) for proxy env vars that are set.
    pub proxy_env: Vec<(String, String)>,
    pub firewall: FirewallStatus,
    /// Sum over non-loopback interfaces, since boot/interface reset.
    pub data_usage: DataUsageTotals,
}

impl NetworkSnapshot {
    pub fn interface(&self, name: &str) -> Option<&InterfaceSnapshot> {
        self.interfaces.iter().find(|i| i.name == name)
    }
    pub fn wifi_interfaces(&self) -> Vec<&InterfaceSnapshot> {
        self.interfaces
            .iter()
            .filter(|i| i.kind == InterfaceKind::Wifi)
            .collect()
    }
    pub fn ethernet_interfaces(&self) -> Vec<&InterfaceSnapshot> {
        self.interfaces
            .iter()
            .filter(|i| i.kind == InterfaceKind::Ethernet)
            .collect()
    }
    pub fn vpn_interfaces(&self) -> Vec<&InterfaceSnapshot> {
        self.interfaces
            .iter()
            .filter(|i| i.kind == InterfaceKind::Vpn)
            .collect()
    }
    /// Any radio hard/soft blocked. `None` when no rfkill device exists
    /// (absence of rfkill is not proof airplane mode is off).
    pub fn radios_blocked(&self) -> Option<bool> {
        if self.rfkill.is_empty() {
            None
        } else {
            Some(self.rfkill.iter().any(|r| r.soft_blocked || r.hard_blocked))
        }
    }
    /// Honest connectivity summary: link + gateway, never "internet OK".
    pub fn connectivity_summary(&self) -> String {
        let up: Vec<&str> = self
            .interfaces
            .iter()
            .filter(|i| {
                i.kind != InterfaceKind::Loopback
                    && i.state == LinkState::Up
                    && i.carrier != Some(false)
            })
            .map(|i| i.name.as_str())
            .collect();
        if up.is_empty() {
            return "No active link detected".into();
        }
        match &self.default_gateway_v4 {
            Some((iface, gw)) => format!(
                "Link up ({}) via gateway {gw} on {iface}; internet reachability not probed",
                up.join(", ")
            ),
            None => format!(
                "Link up ({}) but no default gateway; internet reachability not probed",
                up.join(", ")
            ),
        }
    }
}

/// Classify an interface from name + sysfs hints. Name heuristics are a
/// fallback; `wireless` dir presence and ARPHRD type win when known.
pub fn classify_interface(
    name: &str,
    is_wireless: bool,
    arphrd_type: Option<u32>,
    devtype: Option<&str>,
) -> InterfaceKind {
    if name == "lo" || arphrd_type == Some(772) {
        return InterfaceKind::Loopback;
    }
    if is_wireless || devtype == Some("wlan") {
        return InterfaceKind::Wifi;
    }
    let n = name.to_ascii_lowercase();
    let starts = |prefixes: &[&str]| prefixes.iter().any(|p| n.starts_with(p));
    if starts(&["wg", "tun", "tap", "ppp", "vpn", "tailscale", "zt"]) {
        // tap is a tunnel device; in consumer settings it is VPN-class.
        return InterfaceKind::Vpn;
    }
    if starts(&["br", "virbr", "docker", "veth"]) {
        return InterfaceKind::Bridge;
    }
    if starts(&["ww", "rmnet", "ccmni", "modem"]) {
        return InterfaceKind::Cellular;
    }
    if starts(&["wlan", "wifi", "wlp", "wlx"]) {
        return InterfaceKind::Wifi;
    }
    if arphrd_type == Some(1) || starts(&["eth", "enp", "ens", "eno", "enx", "host"]) {
        return InterfaceKind::Ethernet;
    }
    if arphrd_type == Some(65534) {
        return InterfaceKind::Tunnel;
    }
    InterfaceKind::Unknown
}

pub fn parse_link_state(s: &str) -> LinkState {
    match s.trim().to_ascii_lowercase().as_str() {
        "up" => LinkState::Up,
        "down" => LinkState::Down,
        "dormant" => LinkState::Dormant,
        "lowerlayerdown" => LinkState::LowerLayerDown,
        _ => LinkState::Unknown,
    }
}

/// `/proc/net/dev` counters keyed by interface.
pub fn parse_proc_net_dev(text: &str) -> BTreeMap<String, InterfaceCounters> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let nums: Vec<u64> = rest
            .split_whitespace()
            .map(|v| v.parse::<u64>().unwrap_or(0))
            .collect();
        if nums.len() < 16 {
            continue;
        }
        out.insert(
            name.to_string(),
            InterfaceCounters {
                rx_bytes: nums[0],
                rx_packets: nums[1],
                rx_errors: nums[2],
                rx_dropped: nums[3],
                tx_bytes: nums[8],
                tx_packets: nums[9],
                tx_errors: nums[10],
                tx_dropped: nums[11],
            },
        );
    }
    out
}

/// Default IPv4 gateway from `/proc/net/route` (little-endian hex).
/// Returns (interface, gateway).
pub fn parse_default_gateway_v4(text: &str) -> Option<(String, String)> {
    // A real default route: destination and mask all-zero,
    // 8-hex gateway, UP+GATEWAY flags, canonical metric, and
    // the lowest metric wins (ties via different gateways are
    // ambiguous). Only the actual header line is skipped, so
    // a headerless file keeps its first route.
    let canonical = |v: &str| {
        !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
            && !(v.len() > 1 && v.starts_with('0'))
    };
    let mut best: Option<(u32, String, String)> = None;
    let mut ambiguous = false;
    for line in text.lines().take(65_536) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 11 || f[0] == "Iface" {
            continue;
        }
        if f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        if f[2].len() != 8
            || !f[2].bytes().all(|b| b.is_ascii_hexdigit())
            || f[2] == "00000000"
            || f[3].len() != 4
            || !f[3].bytes().all(|b| b.is_ascii_hexdigit())
            || !canonical(f[6])
            || f[0].is_empty()
            || f[0].len() > 32
            || !f[0]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
        {
            continue;
        }
        let flags = u32::from_str_radix(f[3], 16).ok()?;
        if flags & 0x3 != 0x3 {
            continue;
        }
        let metric: u32 = f[6].parse().ok()?;
        let v = u32::from_str_radix(f[2], 16).ok()?;
        let gw = Ipv4Addr::new(
            (v & 0xff) as u8,
            ((v >> 8) & 0xff) as u8,
            ((v >> 16) & 0xff) as u8,
            ((v >> 24) & 0xff) as u8,
        )
        .to_string();
        match &best {
            None => best = Some((metric, f[0].to_string(), gw)),
            Some((m, _, _)) if metric < *m => {
                best = Some((metric, f[0].to_string(), gw));
                ambiguous = false;
            }
            Some((m, iface, prev_gw)) if metric == *m && (iface != f[0] || *prev_gw != gw) => {
                ambiguous = true;
            }
            _ => {}
        }
    }
    if ambiguous {
        None
    } else {
        best.map(|(_, iface, gw)| (iface, gw))
    }
}

/// Default IPv6 gateway from `/proc/net/ipv6_route`: destination and
/// next-hop are 32 hex chars; default route destination is all zeros.
pub fn parse_default_gateway_v6(text: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    let mut ambiguous = false;
    for line in text.lines().take(65_536) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 10 {
            continue;
        }
        // Exact kernel shape: 32-hex dest/source/next-hop,
        // zero prefix lengths, 8-hex metric/flags.
        if f[0].len() != 32
            || !f[0].bytes().all(|c| c == b'0')
            || f[1] != "00"
            || f[2].len() != 32
            || !f[2].bytes().all(|b| b.is_ascii_hexdigit())
            || f[3] != "00"
            || f[5].len() != 8
            || !f[5].bytes().all(|b| b.is_ascii_hexdigit())
            || f[8].len() != 8
            || !f[8].bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let Some(addr) = parse_hex_ipv6(f[4]) else {
            continue;
        };
        if addr == Ipv6Addr::UNSPECIFIED {
            continue;
        }
        let metric = u32::from_str_radix(f[5], 16).ok()?;
        let gw = addr.to_string();
        match &best {
            None => best = Some((metric, gw)),
            Some((m, _)) if metric < *m => {
                best = Some((metric, gw));
                ambiguous = false;
            }
            Some((m, prev)) if metric == *m && *prev != gw => ambiguous = true,
            _ => {}
        }
    }
    if ambiguous {
        None
    } else {
        best.map(|(_, gw)| gw)
    }
}

fn parse_hex_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(hex, 16).ok().map(Ipv6Addr::from)
}

/// `/proc/net/if_inet6`: address(hex) ifindex prefixlen(hex) scope
/// flags iface. Returns (iface, "addr/prefix") pairs.
pub fn parse_if_inet6(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines().take(65_536) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 6
            || f[1].len() != 2
            || f[2].len() != 2
            || f[3].len() != 2
            || f[4].len() != 2
            || ![f[1], f[2], f[3], f[4]]
                .iter()
                .all(|v| v.bytes().all(|b| b.is_ascii_hexdigit()))
            || f[5].is_empty()
            || f[5].len() > 32
        {
            continue;
        }
        let (Some(addr), Ok(prefix)) = (parse_hex_ipv6(f[0]), u32::from_str_radix(f[2], 16)) else {
            continue;
        };
        if prefix > 128 {
            continue;
        }
        let pair = (f[5].to_string(), format!("{addr}/{prefix}"));
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

/// Local IPv4 addresses from `/proc/net/fib_trie`: an address line
/// `|-- a.b.c.d` followed by a `/32 host LOCAL` line. Loopback and
/// unspecified/broadcast addresses are excluded. These addresses are
/// deliberately *not* attributed to an interface.
pub fn parse_fib_trie_local_ipv4(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut pending: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|--") {
            let candidate = rest.trim();
            pending = candidate
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|a| !a.is_loopback() && !a.is_unspecified() && !a.is_broadcast())
                .map(|a| a.to_string());
        } else if t.contains("host LOCAL") {
            if let Some(addr) = pending.take() {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out.sort();
    out
}

/// `/etc/resolv.conf` nameservers + search domains (comments stripped).
pub fn parse_resolv_conf(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut servers, mut search) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("nameserver") => {
                if let Some(v) = parts.next() {
                    if v.parse::<IpAddr>().is_ok() && !servers.contains(&v.to_string()) {
                        servers.push(v.to_string());
                    }
                }
            }
            Some("search") => {
                for d in parts {
                    if valid_hostname(d) && !search.contains(&d.to_string()) {
                        search.push(d.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    (servers, search)
}

/// `/proc/net/wireless`: `iface: status link. level. noise. ...`
/// Level is usually negative dBm. Returns iface -> dBm.
pub fn parse_proc_net_wireless(text: &str) -> BTreeMap<String, i32> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // fields: status, link, level, noise, ...
        if let Some(level) = fields.get(2) {
            if let Ok(v) = level.trim_end_matches('.').parse::<i32>() {
                out.insert(name.to_string(), v);
            }
        }
    }
    out
}

/// Redact a proxy URL/env value to `scheme://host:port` (or host:port),
/// dropping any userinfo, path, and query. Returns `None` if unusable.
pub fn redact_proxy_value(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (scheme, rest) = match value.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, value),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        return None;
    }
    // Bare host without port is still informative; keep it as-is.
    let ok = valid_host_port(host_port)
        || host_port.parse::<IpAddr>().is_ok()
        || valid_hostname(host_port);
    if !ok {
        return None;
    }
    Some(match scheme {
        Some(s) => format!("{s}://{host_port}"),
        None => host_port.to_string(),
    })
}

/// dBm -> 0..=100 signal percent (common -100..-50 dBm mapping).
pub fn signal_percent(dbm: i32) -> u8 {
    ((dbm.clamp(-100, -50) + 100) * 2) as u8
}

/// Center frequency in MHz for common Wi-Fi channels, when well-defined.
pub fn channel_frequency_mhz(band: HotspotBand, channel: u16) -> Option<u32> {
    if !valid_hotspot_channel(band, channel) {
        return None;
    }
    Some(match band {
        HotspotBand::Band24 => {
            if channel == 14 {
                2484
            } else {
                2407 + 5 * channel as u32
            }
        }
        HotspotBand::Band5 => 5000 + 5 * channel as u32,
        HotspotBand::Band6 => 5950 + 5 * channel as u32,
    })
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn read_trim(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_u64(path: &Path) -> Option<u64> {
    read_trim(path).and_then(|s| s.parse::<u64>().ok())
}

/// Live snapshot from Linux `/proc` + `/sys` + `/etc/resolv.conf`.
/// Every source is optional: missing files yield empty/`None` fields,
/// never a panic and never an invented value. Read-only; this function
/// changes nothing on the system.
pub fn snapshot() -> NetworkSnapshot {
    let dev_counters = std::fs::read_to_string("/proc/net/dev")
        .map(|t| parse_proc_net_dev(&t))
        .unwrap_or_default();
    let wireless = std::fs::read_to_string("/proc/net/wireless")
        .map(|t| parse_proc_net_wireless(&t))
        .unwrap_or_default();
    let mut ipv6_by_iface: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string("/proc/net/if_inet6") {
        for (iface, addr) in parse_if_inet6(&text) {
            ipv6_by_iface.entry(iface).or_default().push(addr);
        }
    }

    let mut interfaces = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let base = entry.path();
            let is_wireless = base.join("wireless").exists() || wireless.contains_key(&name);
            let arphrd = read_u64(&base.join("type")).map(|v| v as u32);
            let devtype = read_trim(&base.join("uevent")).and_then(|text| {
                text.lines()
                    .find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_string))
            });
            let kind = classify_interface(&name, is_wireless, arphrd, devtype.as_deref());
            let stats = base.join("statistics");
            let stat = |file: &str| read_u64(&stats.join(file)).unwrap_or(0);
            let mut counters = InterfaceCounters {
                rx_bytes: stat("rx_bytes"),
                rx_packets: stat("rx_packets"),
                rx_errors: stat("rx_errors"),
                rx_dropped: stat("rx_dropped"),
                tx_bytes: stat("tx_bytes"),
                tx_packets: stat("tx_packets"),
                tx_errors: stat("tx_errors"),
                tx_dropped: stat("tx_dropped"),
            };
            if counters == InterfaceCounters::default() {
                if let Some(from_proc) = dev_counters.get(&name) {
                    counters = from_proc.clone();
                }
            }
            interfaces.push(InterfaceSnapshot {
                state: parse_link_state(&read_trim(&base.join("operstate")).unwrap_or_default()),
                mac: read_trim(&base.join("address"))
                    .map(|m| m.to_ascii_lowercase())
                    .filter(|m| valid_mac(m)),
                mtu: read_u64(&base.join("mtu")).map(|v| v as u32),
                // Drivers report -1 or an error when link is down.
                speed_mbps: read_trim(&base.join("speed"))
                    .and_then(|s| s.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                    .map(|v| v as u32),
                duplex: read_trim(&base.join("duplex")).filter(|d| d != "unknown"),
                carrier: read_trim(&base.join("carrier")).map(|c| c == "1"),
                ipv6_addresses: ipv6_by_iface.remove(&name).unwrap_or_default(),
                wifi_signal_dbm: wireless.get(&name).copied(),
                kind,
                counters,
                name,
            });
        }
    }
    // Interfaces known only to /proc/net/dev (rare) still get a row.
    for (name, counters) in &dev_counters {
        if !interfaces.iter().any(|i| &i.name == name) {
            interfaces.push(InterfaceSnapshot {
                kind: classify_interface(name, wireless.contains_key(name), None, None),
                state: LinkState::Unknown,
                mac: None,
                mtu: None,
                speed_mbps: None,
                duplex: None,
                carrier: None,
                counters: counters.clone(),
                ipv6_addresses: ipv6_by_iface.remove(name).unwrap_or_default(),
                wifi_signal_dbm: wireless.get(name).copied(),
                name: name.clone(),
            });
        }
    }
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));

    let data_usage = interfaces
        .iter()
        .filter(|i| i.kind != InterfaceKind::Loopback)
        .fold(DataUsageTotals::default(), |mut acc, i| {
            acc.rx_bytes = acc.rx_bytes.saturating_add(i.counters.rx_bytes);
            acc.tx_bytes = acc.tx_bytes.saturating_add(i.counters.tx_bytes);
            acc
        });

    let (dns_servers, search_domains) = std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| parse_resolv_conf(&t))
        .unwrap_or_default();

    let mut rfkill = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/rfkill") {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let base = entry.path();
            // state: 0 = soft-blocked, 1 = unblocked, 2 = hard-blocked.
            let state = read_trim(&base.join("state")).unwrap_or_default();
            rfkill.push(RfkillDevice {
                name: read_trim(&base.join("name"))
                    .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned()),
                kind: read_trim(&base.join("type")).unwrap_or_else(|| "unknown".into()),
                soft_blocked: read_trim(&base.join("soft")).as_deref() == Some("1") || state == "0",
                hard_blocked: read_trim(&base.join("hard")).as_deref() == Some("1") || state == "2",
            });
        }
    }

    let mut proxy_env = Vec::new();
    for var in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        if let Ok(value) = std::env::var(var) {
            if let Some(redacted) = redact_proxy_value(&value) {
                if !proxy_env.iter().any(|(v, _)| v == var) {
                    proxy_env.push((var.to_string(), redacted));
                }
            }
        }
    }

    let ip_forward = read_trim(Path::new("/proc/sys/net/ipv4/ip_forward")).map(|v| v == "1");
    NetworkSnapshot {
        default_gateway_v4: std::fs::read_to_string("/proc/net/route")
            .ok()
            .and_then(|t| parse_default_gateway_v4(&t)),
        default_gateway_v6: std::fs::read_to_string("/proc/net/ipv6_route")
            .ok()
            .and_then(|t| parse_default_gateway_v6(&t)),
        local_ipv4: std::fs::read_to_string("/proc/net/fib_trie")
            .map(|t| parse_fib_trie_local_ipv4(&t))
            .unwrap_or_default(),
        ipv6_disabled: read_trim(Path::new("/proc/sys/net/ipv6/conf/all/disable_ipv6"))
            .map(|v| v == "1"),
        firewall: FirewallStatus {
            ip_forward,
            ..FirewallStatus::default()
        },
        interfaces,
        dns_servers,
        search_domains,
        rfkill,
        proxy_env,
        data_usage,
    }
}

// ---------------------------------------------------------------------
// Wi-Fi scan model (data shape only; scanning itself is Unsupported)
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiNetwork {
    pub ssid: String,
    pub bssid: Option<String>,
    pub signal_dbm: Option<i32>,
    /// Signal percent when the backend reports percent natively
    /// (nmcli SIGNAL); `signal_percent()` prefers it over the
    /// dBm-derived estimate.
    pub signal_percent: Option<u8>,
    pub channel: Option<u16>,
    pub band: Option<HotspotBand>,
    pub security: WifiSecurity,
    pub connected: bool,
    pub saved: bool,
}

impl WifiNetwork {
    pub fn signal_percent(&self) -> Option<u8> {
        self.signal_percent
            .or_else(|| self.signal_dbm.map(signal_percent))
    }
}

/// Live Wi-Fi scan through [`scan_wifi_networks_with`] with the
/// system runner. Explicit unsupported error — never a fake empty
/// list that would look like "no networks nearby" — when no scan
/// tool answers on this machine.
pub fn scan_wifi_networks() -> Result<Vec<WifiNetwork>, Unsupported> {
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(15),
    };
    scan_wifi_networks_with(&runner).map_err(|_| Unsupported {
        feature: "Wi-Fi scan",
        backend_needed: "nmcli or iw",
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsupported {
    pub feature: &'static str,
    pub backend_needed: &'static str,
}

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} is not yet available (needs {})",
            self.feature, self.backend_needed
        )
    }
}

// ---------------------------------------------------------------------
// Row model the shell renders (one section per settings page)
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Overview,
    Wifi,
    Ethernet,
    Vpn,
    Proxy,
    Dns,
    Ip,
    Firewall,
    DataUsage,
    Hotspot,
    AirplaneAndMetered,
}

impl Section {
    pub const ALL: [Section; 11] = [
        Section::Overview,
        Section::Wifi,
        Section::Ethernet,
        Section::Vpn,
        Section::Proxy,
        Section::Dns,
        Section::Ip,
        Section::Firewall,
        Section::DataUsage,
        Section::Hotspot,
        Section::AirplaneAndMetered,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::Overview => "Network & Internet",
            Section::Wifi => "Wi-Fi",
            Section::Ethernet => "Ethernet",
            Section::Vpn => "VPN",
            Section::Proxy => "Proxy",
            Section::Dns => "DNS",
            Section::Ip => "IP settings",
            Section::Firewall => "Firewall",
            Section::DataUsage => "Data usage",
            Section::Hotspot => "Mobile hotspot",
            Section::AirplaneAndMetered => "Airplane mode & metered",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    /// Confirmation-gated backend action button (scan, VPN check).
    Action {
        button: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// Stable semantic id; agent actions use the same vocabulary.
    pub id: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
    pub capability: Capability,
}

fn info(id: &'static str, label: &str, desc: &str, value: String, cap: Capability) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Info(value),
        capability: cap,
    }
}
fn toggle(id: &'static str, label: &str, desc: &str, on: bool, cap: Capability) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on, locked: false },
        capability: cap,
    }
}
fn choice(
    id: &'static str,
    label: &str,
    desc: &str,
    options: &[&str],
    selected: &str,
    cap: Capability,
) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: options.iter().map(|s| s.to_string()).collect(),
            selected: options.iter().position(|o| *o == selected).unwrap_or(0),
        },
        capability: cap,
    }
}

fn action(id: &'static str, label: &str, desc: &str, button: &str, cap: Capability) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Action {
            button: button.into(),
        },
        capability: cap,
    }
}

fn iface_summary(i: &InterfaceSnapshot) -> String {
    let mut parts = vec![i.state.as_str().to_string()];
    if let Some(mbps) = i.speed_mbps {
        parts.push(format!("{mbps} Mb/s"));
    }
    if let Some(dbm) = i.wifi_signal_dbm {
        parts.push(format!("{dbm} dBm ({}%)", signal_percent(dbm)));
    }
    if i.carrier == Some(false) {
        parts.push("no carrier".into());
    }
    format!("{} ({})", i.name, parts.join(", "))
}

pub fn rows(section: Section, s: &NetworkSettings, snap: &NetworkSnapshot) -> Vec<Row> {
    use Capability::*;
    match section {
        Section::Overview => vec![
            info(
                "network.overview.status",
                "Status",
                "Link/gateway readout; reachability is not probed",
                snap.connectivity_summary(),
                LiveReadout,
            ),
            info(
                "network.overview.interfaces",
                "Interfaces",
                "From /sys/class/net",
                if snap.interfaces.is_empty() {
                    "No interfaces found".into()
                } else {
                    snap.interfaces
                        .iter()
                        .map(iface_summary)
                        .collect::<Vec<_>>()
                        .join("; ")
                },
                LiveReadout,
            ),
            info(
                "network.overview.gateway",
                "Default gateway",
                "From /proc/net/route",
                snap.default_gateway_v4
                    .as_ref()
                    .map(|(i, g)| format!("{g} via {i}"))
                    .unwrap_or_else(|| "None".into()),
                LiveReadout,
            ),
            info(
                "network.overview.dns",
                "DNS servers",
                "From /etc/resolv.conf",
                if snap.dns_servers.is_empty() {
                    "None configured".into()
                } else {
                    snap.dns_servers.join(", ")
                },
                LiveReadout,
            ),
            toggle(
                "network.wifi_enabled",
                "Wi-Fi",
                "Stored; radio control pending NetworkManager/rfkill wiring",
                s.wifi_enabled,
                StoredOnly,
            ),
            toggle(
                "network.airplane_mode",
                "Airplane mode",
                "Stored; rfkill state is shown on the Airplane page",
                s.airplane_mode,
                StoredOnly,
            ),
        ],
        Section::Wifi => {
            let wifi = snap.wifi_interfaces();
            let mut v = vec![
                toggle(
                    "network.wifi_enabled",
                    "Wi-Fi",
                    "Applies via nmcli radio / rfkill with read-back",
                    s.wifi_enabled,
                    StoredOnly,
                ),
                info(
                    "network.wifi.interfaces",
                    "Wi-Fi interfaces",
                    "From /sys/class/net + /proc/net/wireless",
                    if wifi.is_empty() {
                        "No Wi-Fi interface detected".into()
                    } else {
                        wifi.iter()
                            .map(|i| iface_summary(i))
                            .collect::<Vec<_>>()
                            .join("; ")
                    },
                    LiveReadout,
                ),
                action(
                    "network.wifi.scan",
                    "Available networks",
                    "Scan via nmcli (rescan) with iw fallback; reports strongest networks, never a fake empty list",
                    "Scan",
                    Backend,
                ),
                info(
                    "network.wifi.connected",
                    "Connected network",
                    "Current SSID from the nmcli backend scan (connected flag)",
                    "Unknown".into(),
                    Unknown,
                ),
                toggle(
                    "network.wifi.auto_connect",
                    "Auto-connect to saved networks",
                    "Stored preference",
                    s.wifi_auto_connect,
                    StoredOnly,
                ),
                choice(
                    "network.wifi.mac_randomization",
                    "Random hardware address",
                    "Stored preference",
                    &["off", "on", "per-network"],
                    s.mac_randomization.as_str(),
                    StoredOnly,
                ),
                info(
                    "network.wifi.saved",
                    "Saved networks",
                    "Names/security only; passphrases live in a keyring, never here",
                    if s.saved_wifi.is_empty() {
                        "None saved".into()
                    } else {
                        s.saved_wifi
                            .iter()
                            .map(|w| {
                                format!(
                                    "{} ({}{})",
                                    w.ssid,
                                    w.security.as_str(),
                                    if w.security.is_weak() { ", weak" } else { "" }
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("; ")
                    },
                    StoredOnly,
                ),
            ];
            if let Some(blocked) = snap.radios_blocked() {
                v.push(info(
                    "network.wifi.rfkill",
                    "Radio block (rfkill)",
                    "From /sys/class/rfkill",
                    if blocked {
                        "Blocked".into()
                    } else {
                        "Not blocked".into()
                    },
                    LiveReadout,
                ));
            }
            v
        }
        Section::Ethernet => {
            let eth = snap.ethernet_interfaces();
            vec![
                toggle(
                    "network.ethernet_enabled",
                    "Ethernet",
                    "Applies via nmcli device connect/disconnect with read-back",
                    s.ethernet_enabled,
                    StoredOnly,
                ),
                info(
                    "network.ethernet.interfaces",
                    "Ethernet interfaces",
                    "From /sys/class/net",
                    if eth.is_empty() {
                        "No Ethernet interface detected".into()
                    } else {
                        eth.iter()
                            .map(|i| iface_summary(i))
                            .collect::<Vec<_>>()
                            .join("; ")
                    },
                    LiveReadout,
                ),
                info(
                    "network.ethernet.details",
                    "MAC / MTU / duplex",
                    "From /sys/class/net/<iface>",
                    eth.iter()
                        .map(|i| {
                            format!(
                                "{}: {} / MTU {} / {}",
                                i.name,
                                i.mac.as_deref().unwrap_or("unknown MAC"),
                                i.mtu.map(|m| m.to_string()).unwrap_or_else(|| "?".into()),
                                i.duplex.as_deref().unwrap_or("unknown duplex")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; "),
                    LiveReadout,
                ),
            ]
        }
        Section::Vpn => vec![
            info(
                "network.vpn.active_interfaces",
                "Active VPN interfaces",
                "wg*/tun*/tap*/ppp* in /sys/class/net",
                {
                    let v = snap.vpn_interfaces();
                    if v.is_empty() {
                        "None active".into()
                    } else {
                        v.iter()
                            .map(|i| iface_summary(i))
                            .collect::<Vec<_>>()
                            .join("; ")
                    }
                },
                LiveReadout,
            ),
            info(
                "network.vpn.profiles",
                "VPN profiles",
                "Stored; keys/passwords are never stored here",
                if s.vpn_profiles.is_empty() {
                    "No profiles".into()
                } else {
                    s.vpn_profiles
                        .iter()
                        .map(|p| format!("{} ({}, {})", p.name, p.kind.as_str(), p.endpoint))
                        .collect::<Vec<_>>()
                        .join("; ")
                },
                StoredOnly,
            ),
            info(
                "network.vpn.desired",
                "Desired connection",
                "Connects via nmcli connection up/down",
                s.desired_vpn.clone().unwrap_or_else(|| "None".into()),
                StoredOnly,
            ),
            action(
                "network.vpn.connect",
                "Connect / disconnect",
                "Report active/available NetworkManager VPN/WireGuard profiles via nmcli; secrets stay in NetworkManager",
                "Check",
                Backend,
            ),
        ],
        Section::Proxy => vec![
            choice(
                "network.proxy.mode",
                "Proxy mode",
                "Applies via gsettings proxy with read-back",
                &["off", "manual", "auto-pac"],
                s.proxy.mode.as_str(),
                StoredOnly,
            ),
            info(
                "network.proxy.manual",
                "Manual proxy",
                "host:port per protocol; credentials are never stored",
                format!(
                    "HTTP {} · HTTPS {} · SOCKS {}",
                    s.proxy.http.as_deref().unwrap_or("-"),
                    s.proxy.https.as_deref().unwrap_or("-"),
                    s.proxy.socks.as_deref().unwrap_or("-")
                ),
                StoredOnly,
            ),
            info(
                "network.proxy.pac",
                "Automatic configuration (PAC)",
                "Stored preference",
                s.proxy.pac_url.clone().unwrap_or_else(|| "Not set".into()),
                StoredOnly,
            ),
            info(
                "network.proxy.bypass",
                "Bypass list",
                "Hosts that skip the proxy (stored)",
                s.proxy.bypass.join(", "),
                StoredOnly,
            ),
            info(
                "network.proxy.env",
                "Proxy environment",
                "From process env; credentials redacted",
                if snap.proxy_env.is_empty() {
                    "No proxy env vars set".into()
                } else {
                    snap.proxy_env
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                },
                LiveReadout,
            ),
        ],
        Section::Dns => vec![
            info(
                "network.dns.current",
                "Current DNS servers",
                "From /etc/resolv.conf",
                if snap.dns_servers.is_empty() {
                    "None configured".into()
                } else {
                    snap.dns_servers.join(", ")
                },
                LiveReadout,
            ),
            info(
                "network.dns.search",
                "Search domains",
                "From /etc/resolv.conf",
                if snap.search_domains.is_empty() {
                    "None".into()
                } else {
                    snap.search_domains.join(", ")
                },
                LiveReadout,
            ),
            choice(
                "network.dns.mode",
                "DNS mode",
                "Stored; applying needs resolved/NetworkManager wiring",
                &["auto", "manual", "doh", "dot"],
                s.dns.mode.as_str(),
                StoredOnly,
            ),
            info(
                "network.dns.configured",
                "Configured servers",
                "Stored preference",
                if s.dns.servers.is_empty() {
                    "Automatic".into()
                } else {
                    s.dns.servers.join(", ")
                },
                StoredOnly,
            ),
        ],
        Section::Ip => vec![
            info(
                "network.ip.v4_addresses",
                "IPv4 addresses",
                "From /proc/net/fib_trie; not attributed to an interface",
                if snap.local_ipv4.is_empty() {
                    "None found".into()
                } else {
                    snap.local_ipv4.join(", ")
                },
                LiveReadout,
            ),
            info(
                "network.ip.v6_addresses",
                "IPv6 addresses",
                "From /proc/net/if_inet6",
                {
                    let all: Vec<String> = snap
                        .interfaces
                        .iter()
                        .flat_map(|i| {
                            i.ipv6_addresses
                                .iter()
                                .map(move |a| format!("{} {a}", i.name))
                        })
                        .collect();
                    if all.is_empty() {
                        "None found".into()
                    } else {
                        all.join("; ")
                    }
                },
                LiveReadout,
            ),
            info(
                "network.ip.gateway",
                "Default gateway",
                "From /proc/net/route (+ ipv6_route)",
                format!(
                    "IPv4 {} · IPv6 {}",
                    snap.default_gateway_v4
                        .as_ref()
                        .map(|(_, g)| g.as_str())
                        .unwrap_or("none"),
                    snap.default_gateway_v6.as_deref().unwrap_or("none")
                ),
                LiveReadout,
            ),
            choice(
                "network.ip.v4_mode",
                "IPv4 assignment",
                "Applies via resolvectl/NetworkManager backend",
                &["dhcp", "static", "link-local", "disabled"],
                s.ip.v4_mode.as_str(),
                Backend,
            ),
            choice(
                "network.ip.v6_mode",
                "IPv6 assignment",
                "Applies via resolvectl/NetworkManager backend",
                &["dhcp", "static", "link-local", "disabled"],
                s.ip.v6_mode.as_str(),
                Backend,
            ),
            info(
                "network.ip.ipv6_disabled",
                "IPv6 disabled (kernel)",
                "From /proc/sys/net/ipv6/conf/all/disable_ipv6",
                match snap.ipv6_disabled {
                    Some(true) => "Yes".into(),
                    Some(false) => "No".into(),
                    None => "Unknown".into(),
                },
                LiveReadout,
            ),
        ],
        Section::Firewall => vec![
            info(
                "network.firewall.status",
                "Firewall status",
                &snap.firewall.note,
                match snap.firewall.enabled {
                    Some(true) => "On".into(),
                    Some(false) => "Off".into(),
                    None => "Unknown".into(),
                },
                snap.firewall.capability,
            ),
            info(
                "network.firewall.ip_forward",
                "IP forwarding",
                "From /proc/sys/net/ipv4/ip_forward; not firewall state",
                match snap.firewall.ip_forward {
                    Some(true) => "Enabled".into(),
                    Some(false) => "Disabled".into(),
                    None => "Unknown".into(),
                },
                LiveReadout,
            ),
            toggle(
                "network.firewall.enabled",
                "Firewall",
                "Stored preference; enforcement needs an nftables backend",
                s.firewall.enabled,
                StoredOnly,
            ),
            choice(
                "network.firewall.profile",
                "Network profile",
                "Stored preference",
                &["public", "private", "domain"],
                s.firewall.profile.as_str(),
                StoredOnly,
            ),
            choice(
                "network.firewall.inbound",
                "Inbound default",
                "Stored preference",
                &["allow", "deny"],
                s.firewall.inbound_default.as_str(),
                StoredOnly,
            ),
            choice(
                "network.firewall.outbound",
                "Outbound default",
                "Stored preference",
                &["allow", "deny"],
                s.firewall.outbound_default.as_str(),
                StoredOnly,
            ),
            toggle(
                "network.firewall.notify",
                "Notify when an app is blocked",
                "Stored preference",
                s.firewall.notify_blocked,
                StoredOnly,
            ),
        ],
        Section::DataUsage => {
            let since = snap.data_usage.since_baseline(
                s.data_usage.baseline_rx_bytes,
                s.data_usage.baseline_tx_bytes,
            );
            vec![
                info(
                    "network.data.since_boot",
                    "Usage since boot",
                    "Kernel counters, non-loopback interfaces; resets on reboot/interface reset",
                    format!(
                        "Received {} · Sent {} · Total {}",
                        human_bytes(snap.data_usage.rx_bytes),
                        human_bytes(snap.data_usage.tx_bytes),
                        human_bytes(snap.data_usage.total())
                    ),
                    LiveReadout,
                ),
                info(
                    "network.data.since_reset",
                    "Usage since reset",
                    "Since the stored baseline captured by Reset",
                    format!(
                        "Received {} · Sent {} · Total {}",
                        human_bytes(since.rx_bytes),
                        human_bytes(since.tx_bytes),
                        human_bytes(since.total())
                    ),
                    LiveReadout,
                ),
                info(
                    "network.data.per_interface",
                    "Per interface",
                    "From /sys/class/net statistics",
                    snap.interfaces
                        .iter()
                        .filter(|i| i.kind != InterfaceKind::Loopback)
                        .map(|i| {
                            format!(
                                "{}: {} down / {} up",
                                i.name,
                                human_bytes(i.counters.rx_bytes),
                                human_bytes(i.counters.tx_bytes)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; "),
                    LiveReadout,
                ),
                info(
                    "network.data.limit",
                    "Data limit",
                    "Stored; warning only, nothing throttles traffic yet",
                    match s.data_usage.limit_bytes {
                        Some(limit) => format!(
                            "{} ({}% used since reset, warn at {}%, resets day {})",
                            human_bytes(limit),
                            since.percent_of(Some(limit)).unwrap_or(0),
                            s.data_usage.warn_percent,
                            s.data_usage.reset_day
                        ),
                        None => "No limit set".into(),
                    },
                    StoredOnly,
                ),
            ]
        }
        Section::Hotspot => vec![
            toggle(
                "network.hotspot.enabled",
                "Mobile hotspot",
                "Hotspot via nmcli; secured hotspot needs a transient password, never stored",
                s.hotspot.enabled,
                Backend,
            ),
            info(
                "network.hotspot.ssid",
                "Network name (SSID)",
                "Stored preference",
                s.hotspot.ssid.clone(),
                StoredOnly,
            ),
            choice(
                "network.hotspot.band",
                "Band",
                "Stored preference",
                &["2.4ghz", "5ghz", "6ghz"],
                s.hotspot.band.as_str(),
                StoredOnly,
            ),
            info(
                "network.hotspot.channel",
                "Channel",
                "Stored preference; automatic when unset",
                s.hotspot
                    .channel
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "Automatic".into()),
                StoredOnly,
            ),
            choice(
                "network.hotspot.security",
                "Security",
                "Stored; the hotspot password is never stored in settings",
                &["wpa2", "wpa3", "wpa2-wpa3"],
                s.hotspot.security.as_str(),
                StoredOnly,
            ),
            info(
                "network.hotspot.clients",
                "Connected clients",
                "Needs a hotspot backend to enumerate",
                "Unknown".into(),
                Unknown,
            ),
        ],
        Section::AirplaneAndMetered => vec![
            toggle(
                "network.airplane_mode",
                "Airplane mode",
                "Stored; turning it on also stores Wi-Fi/hotspot off",
                s.airplane_mode,
                StoredOnly,
            ),
            info(
                "network.airplane.rfkill",
                "Radio block state",
                "From /sys/class/rfkill",
                if snap.rfkill.is_empty() {
                    "No rfkill devices found".into()
                } else {
                    snap.rfkill
                        .iter()
                        .map(|r| {
                            format!(
                                "{} ({}): {}",
                                r.name,
                                r.kind,
                                if r.hard_blocked {
                                    "hard-blocked"
                                } else if r.soft_blocked {
                                    "soft-blocked"
                                } else {
                                    "unblocked"
                                }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                },
                LiveReadout,
            ),
            toggle(
                "network.metered_default",
                "Metered by default",
                "Applied to the active connection (connection.metered) via nmcli",
                s.metered_default,
                Backend,
            ),
            info(
                "network.metered_interfaces",
                "Metered interfaces",
                "Stored preference",
                if s.metered_interfaces.is_empty() {
                    "None marked".into()
                } else {
                    s.metered_interfaces.join(", ")
                },
                StoredOnly,
            ),
        ],
    }
}

// ---------------------------------------------------------------------
// Semantic agent actions, permissions, audit
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Actor {
    User,
    Agent(String),
    System,
}

impl Actor {
    pub fn label(&self) -> String {
        match self {
            Actor::User => "user".into(),
            Actor::Agent(name) => format!("agent:{name}"),
            Actor::System => "system".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Read,
    Configure,
    Connect,
    ManageVpn,
    ManageFirewall,
    ManageHotspot,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::Read => "network.read",
            Permission::Configure => "network.configure",
            Permission::Connect => "network.connect",
            Permission::ManageVpn => "network.vpn",
            Permission::ManageFirewall => "network.firewall",
            Permission::ManageHotspot => "network.hotspot",
        }
    }
    fn bit(self) -> u32 {
        match self {
            Permission::Read => 1 << 0,
            Permission::Configure => 1 << 1,
            Permission::Connect => 1 << 2,
            Permission::ManageVpn => 1 << 3,
            Permission::ManageFirewall => 1 << 4,
            Permission::ManageHotspot => 1 << 5,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PermissionSet(u32);

impl PermissionSet {
    pub fn none() -> Self {
        Self(0)
    }
    pub fn read_only() -> Self {
        Self(Permission::Read.bit())
    }
    /// Day-to-day settings changes; not firewall/hotspot/VPN management.
    pub fn configure() -> Self {
        Self(Permission::Read.bit() | Permission::Configure.bit() | Permission::Connect.bit())
    }
    pub fn admin() -> Self {
        Self(0b11_1111)
    }
    pub fn grant(&mut self, p: Permission) {
        self.0 |= p.bit();
    }
    pub fn contains(&self, p: Permission) -> bool {
        self.0 & p.bit() != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Low,
    Medium,
    High,
}

/// Semantic actions an agent (or the UI) can request. Every variant is
/// validated as a whole-model change before anything mutates, and the
/// outcome states plainly whether a backend still has to act.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentAction {
    SetWifiEnabled(bool),
    SetEthernetEnabled(bool),
    SetAirplaneMode(bool),
    SetWifiAutoConnect(bool),
    SetMacRandomization(MacRandomization),
    /// Needs a Wi-Fi backend; records nothing as "connected".
    ConnectWifi {
        ssid: String,
    },
    SaveWifi(SavedWifi),
    ForgetWifi {
        ssid: String,
    },
    UpsertVpnProfile(VpnProfile),
    RemoveVpnProfile {
        id: String,
    },
    /// Stores the desired profile; connection needs a VPN backend.
    ConnectVpn {
        id: String,
    },
    DisconnectVpn,
    SetProxy(ProxySettings),
    SetDns(DnsSettings),
    SetIp(IpSettings),
    SetFirewall(FirewallSettings),
    SetHotspot(HotspotSettings),
    SetMeteredDefault(bool),
    SetInterfaceMetered {
        interface: String,
        metered: bool,
    },
    SetDataLimit {
        limit_bytes: Option<u64>,
        warn_percent: u8,
        reset_day: u8,
    },
    /// Capture current kernel counters as the usage baseline.
    ResetDataUsage {
        rx_bytes: u64,
        tx_bytes: u64,
    },
}

impl AgentAction {
    pub fn id(&self) -> &'static str {
        match self {
            AgentAction::SetWifiEnabled(_) => "network.wifi.set_enabled",
            AgentAction::SetEthernetEnabled(_) => "network.ethernet.set_enabled",
            AgentAction::SetAirplaneMode(_) => "network.airplane.set",
            AgentAction::SetWifiAutoConnect(_) => "network.wifi.set_auto_connect",
            AgentAction::SetMacRandomization(_) => "network.wifi.set_mac_randomization",
            AgentAction::ConnectWifi { .. } => "network.wifi.connect",
            AgentAction::SaveWifi(_) => "network.wifi.save",
            AgentAction::ForgetWifi { .. } => "network.wifi.forget",
            AgentAction::UpsertVpnProfile(_) => "network.vpn.upsert_profile",
            AgentAction::RemoveVpnProfile { .. } => "network.vpn.remove_profile",
            AgentAction::ConnectVpn { .. } => "network.vpn.connect",
            AgentAction::DisconnectVpn => "network.vpn.disconnect",
            AgentAction::SetProxy(_) => "network.proxy.set",
            AgentAction::SetDns(_) => "network.dns.set",
            AgentAction::SetIp(_) => "network.ip.set",
            AgentAction::SetFirewall(_) => "network.firewall.set",
            AgentAction::SetHotspot(_) => "network.hotspot.set",
            AgentAction::SetMeteredDefault(_) => "network.metered.set_default",
            AgentAction::SetInterfaceMetered { .. } => "network.metered.set_interface",
            AgentAction::SetDataLimit { .. } => "network.data.set_limit",
            AgentAction::ResetDataUsage { .. } => "network.data.reset_usage",
        }
    }

    pub fn required_permission(&self) -> Permission {
        match self {
            AgentAction::ConnectWifi { .. } => Permission::Connect,
            AgentAction::UpsertVpnProfile(_)
            | AgentAction::RemoveVpnProfile { .. }
            | AgentAction::ConnectVpn { .. }
            | AgentAction::DisconnectVpn => Permission::ManageVpn,
            AgentAction::SetFirewall(_) => Permission::ManageFirewall,
            AgentAction::SetHotspot(_) => Permission::ManageHotspot,
            _ => Permission::Configure,
        }
    }

    pub fn risk(&self) -> Risk {
        match self {
            AgentAction::SetFirewall(_) | AgentAction::SetHotspot(_) => Risk::High,
            AgentAction::SetAirplaneMode(true)
            | AgentAction::ConnectWifi { .. }
            | AgentAction::ConnectVpn { .. }
            | AgentAction::SetProxy(_)
            | AgentAction::SetDns(_)
            | AgentAction::SetIp(_) => Risk::Medium,
            _ => Risk::Low,
        }
    }

    /// High-risk actions always need explicit confirmation, even for an
    /// actor holding the permission.
    pub fn requires_confirmation(&self) -> bool {
        self.risk() == Risk::High
    }

    /// Backend that must still act before the system actually changes,
    /// if any. `None` means the stored preference *is* the whole effect.
    pub fn backend_needed(&self) -> Option<&'static str> {
        match self {
            AgentAction::SetWifiEnabled(_)
            | AgentAction::SetAirplaneMode(_)
            | AgentAction::ConnectWifi { .. } => Some("NetworkManager/nl80211/rfkill"),
            AgentAction::SetEthernetEnabled(_) => Some("NetworkManager"),
            AgentAction::ConnectVpn { .. } | AgentAction::DisconnectVpn => {
                Some("WireGuard/OpenVPN/IKEv2 backend")
            }
            AgentAction::SetProxy(_) => Some("desktop session proxy wiring"),
            AgentAction::SetDns(_) => Some("systemd-resolved/NetworkManager"),
            AgentAction::SetIp(_) => Some("NetworkManager/systemd-networkd"),
            AgentAction::SetFirewall(_) => Some("nftables backend (privileged)"),
            AgentAction::SetHotspot(_) => Some("hostapd/NetworkManager AP mode"),
            _ => None,
        }
    }

    /// Audit-safe summary: SSIDs/profile names/hosts only, never secrets
    /// (the model holds none, and proxy values are credential-free by
    /// validation).
    pub fn summary(&self) -> String {
        match self {
            AgentAction::SetWifiEnabled(on) => format!("wifi_enabled={on}"),
            AgentAction::SetEthernetEnabled(on) => format!("ethernet_enabled={on}"),
            AgentAction::SetAirplaneMode(on) => format!("airplane_mode={on}"),
            AgentAction::SetWifiAutoConnect(on) => format!("wifi_auto_connect={on}"),
            AgentAction::SetMacRandomization(m) => format!("mac_randomization={}", m.as_str()),
            AgentAction::ConnectWifi { ssid } => format!("connect ssid={ssid:?}"),
            AgentAction::SaveWifi(w) => {
                format!("save ssid={:?} security={}", w.ssid, w.security.as_str())
            }
            AgentAction::ForgetWifi { ssid } => format!("forget ssid={ssid:?}"),
            AgentAction::UpsertVpnProfile(p) => {
                format!(
                    "vpn profile id={} kind={} endpoint={}",
                    p.id,
                    p.kind.as_str(),
                    redact_proxy_value(&p.endpoint).unwrap_or_else(|| "<redacted>".into())
                )
            }
            AgentAction::RemoveVpnProfile { id } => format!("remove vpn profile id={id}"),
            AgentAction::ConnectVpn { id } => format!("connect vpn id={id}"),
            AgentAction::DisconnectVpn => "disconnect vpn".into(),
            AgentAction::SetProxy(p) => {
                // Redact even attempted/invalid values: they may carry
                // credentials that must never reach the audit log.
                let safe = |v: &Option<String>| {
                    v.as_deref()
                        .map(|x| redact_proxy_value(x).unwrap_or_else(|| "<redacted>".into()))
                        .unwrap_or_else(|| "-".into())
                };
                format!(
                    "proxy mode={} http={} https={} socks={} pac={}",
                    p.mode.as_str(),
                    safe(&p.http),
                    safe(&p.https),
                    safe(&p.socks),
                    safe(&p.pac_url),
                )
            }
            AgentAction::SetDns(d) => {
                format!(
                    "dns mode={} servers={}",
                    d.mode.as_str(),
                    d.servers.join(",")
                )
            }
            AgentAction::SetIp(ip) => format!(
                "ip v4={} {} v6={} {}",
                ip.v4_mode.as_str(),
                ip.v4_address.as_deref().unwrap_or("-"),
                ip.v6_mode.as_str(),
                ip.v6_address.as_deref().unwrap_or("-"),
            ),
            AgentAction::SetFirewall(f) => format!(
                "firewall enabled={} profile={} in={} out={}",
                f.enabled,
                f.profile.as_str(),
                f.inbound_default.as_str(),
                f.outbound_default.as_str()
            ),
            AgentAction::SetHotspot(h) => format!(
                "hotspot enabled={} ssid={:?} band={} security={}",
                h.enabled,
                h.ssid,
                h.band.as_str(),
                h.security.as_str()
            ),
            AgentAction::SetMeteredDefault(on) => format!("metered_default={on}"),
            AgentAction::SetInterfaceMetered { interface, metered } => {
                format!("interface {interface} metered={metered}")
            }
            AgentAction::SetDataLimit {
                limit_bytes,
                warn_percent,
                reset_day,
            } => format!(
                "data limit={} warn={warn_percent}% reset_day={reset_day}",
                limit_bytes
                    .map(human_bytes)
                    .unwrap_or_else(|| "none".into())
            ),
            AgentAction::ResetDataUsage { rx_bytes, tx_bytes } => {
                format!("reset usage baseline rx={rx_bytes} tx={tx_bytes}")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionOutcome {
    /// Preference stored; that is the complete effect.
    Stored,
    /// Preference stored (or, for connect actions, nothing stored as
    /// connected) but a named backend must act before the system
    /// changes. Never report this as "done" to the user.
    NeedsBackend {
        backend: &'static str,
    },
    Denied {
        permission: Permission,
    },
    NeedsConfirmation,
    Invalid {
        errors: Vec<ValidationError>,
    },
}

impl ActionOutcome {
    pub fn label(&self) -> String {
        match self {
            ActionOutcome::Stored => "stored".into(),
            ActionOutcome::NeedsBackend { backend } => format!("stored; needs backend: {backend}"),
            ActionOutcome::Denied { permission } => {
                format!("denied: missing {}", permission.label())
            }
            ActionOutcome::NeedsConfirmation => "needs confirmation".into(),
            ActionOutcome::Invalid { errors } => format!(
                "invalid: {}",
                errors
                    .iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }
    }
    pub fn mutated(&self) -> bool {
        matches!(
            self,
            ActionOutcome::Stored | ActionOutcome::NeedsBackend { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_unix: i64,
    pub actor: String,
    pub action_id: &'static str,
    pub summary: String,
    pub outcome: String,
}

/// Bounded append-only audit trail. Every `apply_action` call records
/// exactly one entry, including denials and confirmation requests.
#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    next_seq: u64,
    pub max_entries: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 1,
            max_entries: 500,
        }
    }
}

impl AuditLog {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    fn record(
        &mut self,
        timestamp_unix: i64,
        actor: &Actor,
        action: &AgentAction,
        outcome: &ActionOutcome,
    ) {
        let entry = AuditEntry {
            seq: self.next_seq,
            timestamp_unix,
            actor: actor.label(),
            action_id: action.id(),
            summary: action.summary(),
            outcome: outcome.label(),
        };
        self.next_seq += 1;
        self.entries.push(entry);
        let max = self.max_entries.max(1);
        if self.entries.len() > max {
            let excess = self.entries.len() - max;
            self.entries.drain(..excess);
        }
    }
    /// Tab-separated, escaped, one entry per line (log-file friendly).
    pub fn to_text(&self) -> String {
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        };
        self.entries
            .iter()
            .map(|e| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    e.seq,
                    e.timestamp_unix,
                    esc(&e.actor),
                    e.action_id,
                    esc(&e.summary),
                    esc(&e.outcome)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Apply one semantic action atomically:
/// permission check -> confirmation check -> mutate a candidate ->
/// whole-model validation -> commit only if valid. Denied, unconfirmed,
/// and invalid actions never mutate settings. Every call is audited.
pub fn apply_action(
    settings: &mut NetworkSettings,
    audit: &mut AuditLog,
    actor: &Actor,
    permissions: PermissionSet,
    action: &AgentAction,
    confirmed: bool,
    now_unix: i64,
) -> ActionOutcome {
    let outcome = apply_action_inner(settings, permissions, action, confirmed);
    audit.record(now_unix, actor, action, &outcome);
    outcome
}

fn apply_action_inner(
    settings: &mut NetworkSettings,
    permissions: PermissionSet,
    action: &AgentAction,
    confirmed: bool,
) -> ActionOutcome {
    let required = action.required_permission();
    if !permissions.contains(required) {
        return ActionOutcome::Denied {
            permission: required,
        };
    }
    if action.requires_confirmation() && !confirmed {
        return ActionOutcome::NeedsConfirmation;
    }

    // ConnectWifi has no stored effect to commit: claiming a connection
    // without a backend would be a lie, so validate and report honestly.
    if let AgentAction::ConnectWifi { ssid } = action {
        let mut errors = Vec::new();
        if !valid_ssid(ssid) {
            errors.push(ValidationError::new("wifi.ssid", "invalid SSID"));
        }
        if settings.airplane_mode {
            errors.push(ValidationError::new(
                "network.airplane_mode",
                "cannot connect while airplane mode is on",
            ));
        }
        if !settings.wifi_enabled {
            errors.push(ValidationError::new("network.wifi_enabled", "Wi-Fi is off"));
        }
        if !errors.is_empty() {
            return ActionOutcome::Invalid { errors };
        }
        return ActionOutcome::NeedsBackend {
            backend: action.backend_needed().unwrap_or("Wi-Fi backend"),
        };
    }

    let mut candidate = settings.clone();
    match action {
        AgentAction::SetWifiEnabled(on) => {
            candidate.wifi_enabled = *on;
            if *on {
                candidate.airplane_mode = false;
            } else {
                candidate.hotspot.enabled = false;
            }
        }
        AgentAction::SetEthernetEnabled(on) => candidate.ethernet_enabled = *on,
        AgentAction::SetAirplaneMode(on) => {
            candidate.airplane_mode = *on;
            if *on {
                candidate.wifi_enabled = false;
                candidate.hotspot.enabled = false;
            }
        }
        AgentAction::SetWifiAutoConnect(on) => candidate.wifi_auto_connect = *on,
        AgentAction::SetMacRandomization(m) => candidate.mac_randomization = *m,
        AgentAction::ConnectWifi { .. } => unreachable!("handled above"),
        AgentAction::SaveWifi(w) => {
            candidate.saved_wifi.retain(|x| x.ssid != w.ssid);
            candidate.saved_wifi.push(w.clone());
        }
        AgentAction::ForgetWifi { ssid } => {
            candidate.saved_wifi.retain(|x| &x.ssid != ssid);
        }
        AgentAction::UpsertVpnProfile(p) => {
            candidate.vpn_profiles.retain(|x| x.id != p.id);
            candidate.vpn_profiles.push(p.clone());
        }
        AgentAction::RemoveVpnProfile { id } => {
            candidate.vpn_profiles.retain(|x| &x.id != id);
            if candidate.desired_vpn.as_deref() == Some(id.as_str()) {
                candidate.desired_vpn = None;
            }
        }
        AgentAction::ConnectVpn { id } => candidate.desired_vpn = Some(id.clone()),
        AgentAction::DisconnectVpn => candidate.desired_vpn = None,
        AgentAction::SetProxy(p) => candidate.proxy = p.clone(),
        AgentAction::SetDns(d) => candidate.dns = d.clone(),
        AgentAction::SetIp(ip) => candidate.ip = ip.clone(),
        AgentAction::SetFirewall(f) => candidate.firewall = f.clone(),
        AgentAction::SetHotspot(h) => candidate.hotspot = h.clone(),
        AgentAction::SetMeteredDefault(on) => candidate.metered_default = *on,
        AgentAction::SetInterfaceMetered { interface, metered } => {
            candidate.metered_interfaces.retain(|i| i != interface);
            if *metered {
                candidate.metered_interfaces.push(interface.clone());
            }
        }
        AgentAction::SetDataLimit {
            limit_bytes,
            warn_percent,
            reset_day,
        } => {
            candidate.data_usage.limit_bytes = *limit_bytes;
            candidate.data_usage.warn_percent = *warn_percent;
            candidate.data_usage.reset_day = *reset_day;
        }
        AgentAction::ResetDataUsage { rx_bytes, tx_bytes } => {
            candidate.data_usage.baseline_rx_bytes = *rx_bytes;
            candidate.data_usage.baseline_tx_bytes = *tx_bytes;
        }
    }
    candidate.normalize();
    let errors = candidate.validate();
    if !errors.is_empty() {
        return ActionOutcome::Invalid { errors };
    }
    *settings = candidate;
    match action.backend_needed() {
        Some(backend) => ActionOutcome::NeedsBackend { backend },
        None => ActionOutcome::Stored,
    }
}

/// Model-only backend (no runner): named, explicit "not yet
/// available" instead of a silent no-op. The real backend is
/// [`apply_agent_action_with`].
pub struct StubBackend;

impl StubBackend {
    pub fn apply(&self, action: &AgentAction) -> Result<(), Unsupported> {
        match action.backend_needed() {
            Some(backend) => Err(Unsupported {
                feature: action.id(),
                backend_needed: backend,
            }),
            None => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// Real backend executor (NetworkManager / rfkill / resolvectl /
// gsettings). The model above stays pure; this section is the
// reviewed backend `StubBackend` always said was missing. Every
// command is allowlisted argv (never a shell, never sudo), user
// values are validated before entering an argv, fallback chains
// run only when the primary tool is absent/fails, and mutating
// actions are read back where the tool can report state: a
// read-back that disagrees is a failure, never a claimed success.
// Secrets are still never collected: connecting to a secured
// network with no saved profile, or broadcasting a secured
// hotspot, fails/refuses honestly instead of prompting here.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendStatus {
    Applied,
    StoredOnly,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendOutcome {
    pub status: BackendStatus,
    pub message: String,
    /// Every argv actually attempted, in order (audit/display).
    pub attempted: Vec<Vec<String>>,
}

impl BackendOutcome {
    fn new(status: BackendStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
        }
    }
    pub fn applied(&self) -> bool {
        self.status == BackendStatus::Applied
    }
}

pub const NETWORK_BACKEND_PROGRAMS: &[&str] = &[
    "nmcli",
    "rfkill",
    "iw",
    "resolvectl",
    "gsettings",
    "kwriteconfig6",
    "kwriteconfig5",
];

fn valid_ssid_arg(s: &str) -> bool {
    valid_ssid(s) && !s.starts_with('-')
}
fn valid_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
fn valid_profile_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.starts_with('-') && s.chars().all(|c| !c.is_control())
}

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(NETWORK_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

/// Split one `nmcli -t` line on unescaped `:`, unescaping `\:`/`\\`.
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

fn security_from_nmcli(s: &str) -> WifiSecurity {
    let up = s.to_ascii_uppercase();
    if up.is_empty() || up == "--" {
        WifiSecurity::Open
    } else if up.contains("802.1X") {
        if up.contains("WPA3") {
            WifiSecurity::Wpa3Enterprise
        } else {
            WifiSecurity::Wpa2Enterprise
        }
    } else if up.contains("WPA3") && up.contains("WPA2") {
        WifiSecurity::Wpa2Wpa3
    } else if up.contains("WPA3") || up.contains("SAE") {
        WifiSecurity::Wpa3
    } else if up.contains("WEP") && !up.contains("WPA") {
        WifiSecurity::Wep
    } else {
        WifiSecurity::Wpa2
    }
}

fn band_from_freq_mhz(freq: u32) -> Option<HotspotBand> {
    match freq {
        2400..=2500 => Some(HotspotBand::Band24),
        4900..=5900 => Some(HotspotBand::Band5),
        5901..=7125 => Some(HotspotBand::Band6),
        _ => None,
    }
}

/// Parse `nmcli -t -f IN-USE,SSID,BSSID,SIGNAL,CHAN,FREQ,SECURITY
/// device wifi list`. SIGNAL is a percentage; `signal_dbm` is the
/// conventional estimate `pct/2 - 100` (labelled an estimate in
/// the UI), because nmcli does not report dBm. Hidden SSIDs
/// (empty) are skipped, duplicates keep the strongest reading.
pub fn parse_nmcli_wifi_list(stdout: &str) -> Vec<WifiNetwork> {
    let mut by_ssid: BTreeMap<String, WifiNetwork> = BTreeMap::new();
    for line in stdout.lines() {
        let f = split_nmcli_terse(line.trim());
        if f.len() < 7 || f[1].is_empty() {
            continue;
        }
        let pct: Option<i32> = f[3].trim().parse().ok();
        let freq: u32 = f[5]
            .trim()
            .trim_end_matches("MHz")
            .trim()
            .parse()
            .unwrap_or(0);
        let net = WifiNetwork {
            ssid: f[1].clone(),
            bssid: (!f[2].is_empty()).then(|| f[2].clone()),
            signal_dbm: pct.map(|p| p.clamp(0, 100) / 2 - 100),
            signal_percent: pct.map(|p| p.clamp(0, 100) as u8),
            channel: f[4].trim().parse().ok(),
            band: band_from_freq_mhz(freq),
            security: security_from_nmcli(&f[6]),
            connected: f[0].trim() == "*",
            saved: false,
        };
        match by_ssid.get(&net.ssid) {
            Some(old)
                if old.connected
                    || old.signal_dbm.unwrap_or(-999) >= net.signal_dbm.unwrap_or(-999) => {}
            _ => {
                by_ssid.insert(net.ssid.clone(), net);
            }
        }
    }
    let mut nets: Vec<WifiNetwork> = by_ssid.into_values().collect();
    nets.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then(
                b.signal_dbm
                    .unwrap_or(-999)
                    .cmp(&a.signal_dbm.unwrap_or(-999)),
            )
            .then(a.ssid.cmp(&b.ssid))
    });
    nets.truncate(64);
    nets
}

/// Parse `iw dev <iface> scan` output (real dBm here). Blocks
/// start with `BSS <mac>(on <iface>)`.
pub fn parse_iw_scan(stdout: &str) -> Vec<WifiNetwork> {
    let mut nets: Vec<WifiNetwork> = Vec::new();
    let mut cur: Option<WifiNetwork> = None;
    let mut privacy = false;
    let mut rsn = false;
    let mut wpa = false;
    let flush = |cur: &mut Option<WifiNetwork>,
                 privacy: bool,
                 rsn: bool,
                 wpa: bool,
                 nets: &mut Vec<WifiNetwork>| {
        if let Some(mut n) = cur.take() {
            n.security = if rsn {
                WifiSecurity::Wpa2
            } else if wpa {
                WifiSecurity::Wpa2
            } else if privacy {
                WifiSecurity::Wep
            } else {
                WifiSecurity::Open
            };
            if !n.ssid.is_empty() {
                nets.push(n);
            }
        }
    };
    for line in stdout.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("BSS ") {
            flush(&mut cur, privacy, rsn, wpa, &mut nets);
            privacy = false;
            rsn = false;
            wpa = false;
            let mac = rest.split(['(', ' ']).next().unwrap_or("");
            cur = Some(WifiNetwork {
                ssid: String::new(),
                bssid: (!mac.is_empty()).then(|| mac.to_string()),
                signal_dbm: None,
                signal_percent: None,
                channel: None,
                band: None,
                security: WifiSecurity::Open,
                connected: rest.contains(" -- associated"),
                saved: false,
            });
            continue;
        }
        let Some(n) = cur.as_mut() else { continue };
        if let Some(v) = t.strip_prefix("SSID:") {
            n.ssid = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("signal:") {
            n.signal_dbm = v
                .split_whitespace()
                .next()
                .and_then(|x| x.parse::<f32>().ok())
                .map(|x| x.round() as i32);
        } else if let Some(v) = t.strip_prefix("freq:") {
            if let Ok(freq) = v.trim().parse::<u32>() {
                n.band = band_from_freq_mhz(freq);
            }
        } else if t.starts_with("DS Parameter set: channel") {
            n.channel = t.rsplit(' ').next().and_then(|x| x.parse().ok());
        } else if t.starts_with("capability:") {
            privacy = t.contains("Privacy");
        } else if t.starts_with("RSN:") {
            rsn = true;
        } else if t.starts_with("WPA:") {
            wpa = true;
        }
    }
    flush(&mut cur, privacy, rsn, wpa, &mut nets);
    nets.sort_by(|a, b| {
        b.connected.cmp(&a.connected).then(
            b.signal_dbm
                .unwrap_or(-999)
                .cmp(&a.signal_dbm.unwrap_or(-999)),
        )
    });
    nets.truncate(64);
    nets
}

/// Parse `nmcli -t -f NAME,TYPE,DEVICE connection show --active`
/// into (name, type, device) triples.
pub fn parse_nmcli_active(stdout: &str) -> Vec<(String, String, String)> {
    stdout
        .lines()
        .filter_map(|l| {
            let f = split_nmcli_terse(l.trim());
            (f.len() >= 3 && !f[0].is_empty()).then(|| (f[0].clone(), f[1].clone(), f[2].clone()))
        })
        .collect()
}

/// Parse `nmcli -t -f DEVICE,TYPE,STATE device status`.
pub fn parse_nmcli_devices(stdout: &str) -> Vec<(String, String, String)> {
    parse_nmcli_active(stdout)
}

fn active_connections(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
) -> Vec<(String, String, String)> {
    match run_argv(
        runner,
        attempted,
        &[
            "nmcli",
            "-t",
            "-f",
            "NAME,TYPE,DEVICE",
            "connection",
            "show",
            "--active",
        ],
    ) {
        Ok(out) if out.success => parse_nmcli_active(&out.stdout),
        _ => Vec::new(),
    }
}

fn devices(runner: Runner<'_>, attempted: &mut Vec<Vec<String>>) -> Vec<(String, String, String)> {
    match run_argv(
        runner,
        attempted,
        &["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"],
    ) {
        Ok(out) if out.success => parse_nmcli_devices(&out.stdout),
        _ => Vec::new(),
    }
}

/// Real Wi-Fi scan: nmcli (rescan) first, `iw` fallback per
/// wireless interface. Saved flags come from NM profile names.
/// An empty result from a working backend is a real empty list;
/// no working backend is `Err`, never a fake "no networks".
pub fn scan_wifi_networks_with(runner: Runner<'_>) -> Result<Vec<WifiNetwork>, BackendOutcome> {
    let mut attempted = Vec::new();
    let mut last_err: String;
    match run_argv(
        runner,
        &mut attempted,
        &[
            "nmcli",
            "-t",
            "-f",
            "IN-USE,SSID,BSSID,SIGNAL,CHAN,FREQ,SECURITY",
            "device",
            "wifi",
            "list",
            "--rescan",
            "yes",
        ],
    ) {
        Ok(out) if out.success => {
            let mut nets = parse_nmcli_wifi_list(&out.stdout);
            if let Ok(profiles) = run_argv(
                runner,
                &mut attempted,
                &["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"],
            ) {
                if profiles.success {
                    let saved: Vec<String> = profiles
                        .stdout
                        .lines()
                        .filter_map(|l| {
                            let f = split_nmcli_terse(l.trim());
                            (f.len() >= 2 && f[1].contains("wireless")).then(|| f[0].clone())
                        })
                        .collect();
                    for n in &mut nets {
                        n.saved = saved.iter().any(|s| s == &n.ssid);
                    }
                }
            }
            return Ok(nets);
        }
        Ok(out) => {
            last_err = out
                .stderr
                .trim()
                .lines()
                .last()
                .unwrap_or("nmcli failed")
                .into()
        }
        Err(e) => last_err = e,
    }
    // iw fallback: enumerate wireless interfaces, scan each.
    if let Ok(out) = run_argv(runner, &mut attempted, &["iw", "dev"]) {
        if out.success {
            let ifaces: Vec<String> = out
                .stdout
                .lines()
                .filter_map(|l| {
                    l.trim()
                        .strip_prefix("Interface ")
                        .map(|s| s.trim().to_string())
                })
                .filter(|i| valid_iface(i))
                .collect();
            for iface in ifaces.iter().take(4) {
                if let Ok(scan) = run_argv(runner, &mut attempted, &["iw", "dev", iface, "scan"]) {
                    if scan.success {
                        return Ok(parse_iw_scan(&scan.stdout));
                    }
                    last_err = scan
                        .stderr
                        .trim()
                        .lines()
                        .last()
                        .unwrap_or("iw scan failed (often needs privileges)")
                        .into();
                }
            }
        }
    }
    Err(BackendOutcome::new(
        BackendStatus::Unavailable,
        format!("Wi-Fi scan unavailable: {last_err}; no networks were listed"),
        attempted,
    ))
}

fn radio_apply(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    what: &str,
    on: bool,
) -> BackendOutcome {
    // what: "wifi" | "all"
    let state = if on { "on" } else { "off" };
    let primary = run_argv(runner, attempted, &["nmcli", "radio", what, state]);
    let primary_ok = matches!(&primary, Ok(out) if out.success);
    if !primary_ok {
        let rf = if what == "all" { "all" } else { "wifi" };
        let verb = if on { "unblock" } else { "block" };
        match run_argv(runner, attempted, &["rfkill", verb, rf]) {
            Ok(out) if out.success => {}
            Ok(out) => {
                return BackendOutcome::new(
                    BackendStatus::Failed,
                    format!(
                        "radio {what} {state} failed via nmcli and rfkill: {}",
                        out.stderr.trim().lines().last().unwrap_or("no output")
                    ),
                    attempted.clone(),
                )
            }
            Err(e) => {
                return BackendOutcome::new(
                    BackendStatus::Unavailable,
                    format!("radio {what} {state} unavailable: nmcli/rfkill not usable ({e}); nothing changed"),
                    attempted.clone(),
                )
            }
        }
    }
    // Read back: nmcli radio <what> prints enabled/disabled.
    if let Ok(out) = run_argv(runner, attempted, &["nmcli", "radio", what]) {
        if out.success {
            let reported = out.stdout.trim().to_ascii_lowercase();
            // Exact vocabulary only (proof24): "enabled-ish"
            // or "enabled\njunk" is not evidence.
            let enabled = matches!(reported.as_str(), "enabled" | "on");
            let disabled = matches!(reported.as_str(), "disabled" | "off");
            if (on && disabled) || (!on && enabled) {
                return BackendOutcome::new(
                    BackendStatus::Failed,
                    format!(
                        "radio {what} {state} ran but read-back still reports {reported}; not claiming success"
                    ),
                    attempted.clone(),
                );
            }
            if enabled || disabled {
                return BackendOutcome::new(
                    BackendStatus::Applied,
                    format!("{what} radio {state} (read back: {reported})"),
                    attempted.clone(),
                );
            }
            // Successful probe, garbage answer: fail closed
            // rather than Applied with no read-back.
            return BackendOutcome::new(
                BackendStatus::Failed,
                format!(
                    "radio {what} {state} ran but read-back was unrecognised ({reported:?}); not claiming success"
                ),
                attempted.clone(),
            );
        }
    }
    BackendOutcome::new(
        BackendStatus::Applied,
        format!("{what} radio {state} command succeeded (no read-back available)"),
        attempted.clone(),
    )
}

fn nmcli_simple(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
    ok_message: String,
) -> BackendOutcome {
    match run_argv(runner, attempted, argv) {
        Ok(out) if out.success => {
            BackendOutcome::new(BackendStatus::Applied, ok_message, attempted.clone())
        }
        Ok(out) => BackendOutcome::new(
            BackendStatus::Failed,
            format!(
                "{} failed: {}",
                argv[0],
                out.stderr
                    .trim()
                    .lines()
                    .last()
                    .filter(|l| !l.is_empty())
                    .or_else(|| out.stdout.trim().lines().last())
                    .unwrap_or("no output")
            ),
            attempted.clone(),
        ),
        Err(e) => BackendOutcome::new(
            BackendStatus::Unavailable,
            format!("{} unavailable: {e}; nothing changed", argv[0]),
            attempted.clone(),
        ),
    }
}

fn split_host_port(v: &str) -> Option<(String, u16)> {
    let (host, port) = v.rsplit_once(':')?;
    let host = host.trim_matches(['[', ']']);
    if host.is_empty()
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

fn proxy_apply(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    p: &ProxySettings,
) -> BackendOutcome {
    let mode = match p.mode {
        ProxyMode::Off => "none",
        ProxyMode::Manual => "manual",
        ProxyMode::AutoPac => "auto",
    };
    let mut steps: Vec<Vec<String>> = vec![vec![
        "gsettings".into(),
        "set".into(),
        "org.gnome.system.proxy".into(),
        "mode".into(),
        mode.into(),
    ]];
    if p.mode == ProxyMode::Manual {
        for (schema, value) in [
            ("org.gnome.system.proxy.http", &p.http),
            ("org.gnome.system.proxy.https", &p.https),
            ("org.gnome.system.proxy.socks", &p.socks),
        ] {
            if let Some(v) = value {
                let Some((host, port)) = split_host_port(v) else {
                    return BackendOutcome::new(
                        BackendStatus::Refused,
                        format!("proxy value {v:?} is not host:port; nothing applied"),
                        attempted.clone(),
                    );
                };
                steps.push(vec![
                    "gsettings".into(),
                    "set".into(),
                    schema.into(),
                    "host".into(),
                    host,
                ]);
                steps.push(vec![
                    "gsettings".into(),
                    "set".into(),
                    schema.into(),
                    "port".into(),
                    port.to_string(),
                ]);
            }
        }
        if p.use_for_all {
            steps.push(vec![
                "gsettings".into(),
                "set".into(),
                "org.gnome.system.proxy".into(),
                "use-same-proxy".into(),
                "true".into(),
            ]);
        }
        if !p.bypass.is_empty()
            && p.bypass
                .iter()
                .all(|b| !b.contains(['\'', '"', '\\']) && !b.chars().any(|c| c.is_control()))
        {
            let list = format!(
                "[{}]",
                p.bypass
                    .iter()
                    .map(|b| format!("'{b}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            steps.push(vec![
                "gsettings".into(),
                "set".into(),
                "org.gnome.system.proxy".into(),
                "ignore-hosts".into(),
                list,
            ]);
        }
    }
    if p.mode == ProxyMode::AutoPac {
        if let Some(url) = &p.pac_url {
            if url.starts_with('-') || url.chars().any(|c| c.is_control() || c == '\'') {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    "PAC URL failed validation; nothing applied".into(),
                    attempted.clone(),
                );
            }
            steps.push(vec![
                "gsettings".into(),
                "set".into(),
                "org.gnome.system.proxy".into(),
                "autoconfig-url".into(),
                url.clone(),
            ]);
        }
    }
    for step in &steps {
        let refs: Vec<&str> = step.iter().map(|s| s.as_str()).collect();
        match run_argv(runner, attempted, &refs) {
            Ok(out) if out.success => {}
            Ok(out) => {
                return BackendOutcome::new(
                    BackendStatus::Failed,
                    format!(
                        "gsettings proxy apply failed at {}: {}",
                        step.join(" "),
                        out.stderr.trim().lines().last().unwrap_or("no output")
                    ),
                    attempted.clone(),
                )
            }
            Err(e) => {
                // KDE fallback for the mode at least.
                let kde_mode = match p.mode {
                    ProxyMode::Off => "0",
                    ProxyMode::Manual => "1",
                    ProxyMode::AutoPac => "2",
                };
                for tool in ["kwriteconfig6", "kwriteconfig5"] {
                    if let Ok(out) = run_argv(
                        runner,
                        attempted,
                        &[
                            tool,
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            "ProxyType",
                            kde_mode,
                        ],
                    ) {
                        if out.success {
                            return BackendOutcome::new(
                                BackendStatus::Applied,
                                format!(
                                    "proxy mode {mode} written via {tool} (KDE); per-protocol hosts need KDE proxy settings"
                                ),
                                attempted.clone(),
                            );
                        }
                    }
                }
                return BackendOutcome::new(
                    BackendStatus::Unavailable,
                    format!("proxy apply unavailable: gsettings/kwriteconfig not usable ({e}); stored only"),
                    attempted.clone(),
                );
            }
        }
    }
    // Read back the mode.
    if let Ok(out) = run_argv(
        runner,
        attempted,
        &["gsettings", "get", "org.gnome.system.proxy", "mode"],
    ) {
        if out.success {
            let got = out.stdout.trim().trim_matches('\'');
            if got != mode {
                return BackendOutcome::new(
                    BackendStatus::Failed,
                    format!(
                        "proxy mode read back as {got:?}, expected {mode:?}; not claiming success"
                    ),
                    attempted.clone(),
                );
            }
            return BackendOutcome::new(
                BackendStatus::Applied,
                format!("proxy {mode} applied via gsettings (read back confirmed)"),
                attempted.clone(),
            );
        }
    }
    BackendOutcome::new(
        BackendStatus::Applied,
        format!("proxy {mode} applied via gsettings"),
        attempted.clone(),
    )
}

fn dns_apply(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    d: &DnsSettings,
    iface: Option<&str>,
) -> BackendOutcome {
    if d.mode == DnsMode::EncryptedHttps {
        return BackendOutcome::new(
            BackendStatus::Refused,
            "DNS-over-HTTPS has no systemd-resolved/NetworkManager backend here; stored only, nothing applied".into(),
            attempted.clone(),
        );
    }
    let iface = match iface.filter(|i| valid_iface(i)) {
        Some(i) => i.to_string(),
        None => match devices(runner, attempted)
            .into_iter()
            .find(|(_, t, s)| t != "loopback" && s.starts_with("connected"))
        {
            Some((dev, _, _)) => dev,
            None => {
                return BackendOutcome::new(
                    BackendStatus::Unavailable,
                    "no connected interface found for DNS apply; stored only".into(),
                    attempted.clone(),
                )
            }
        },
    };
    if d.mode == DnsMode::Auto {
        let out = nmcli_simple(
            runner,
            attempted,
            &["resolvectl", "revert", &iface],
            format!("DNS on {iface} reverted to automatic (resolvectl)"),
        );
        if out.applied() {
            return out;
        }
        // NM fallback: clear manual DNS on the active connection.
        if let Some((name, _, _)) = active_connections(runner, attempted)
            .into_iter()
            .find(|(_, _, dev)| dev == &iface)
        {
            return nmcli_simple(
                runner,
                attempted,
                &[
                    "nmcli",
                    "connection",
                    "modify",
                    "id",
                    &name,
                    "ipv4.dns",
                    "",
                    "ipv4.ignore-auto-dns",
                    "no",
                    "ipv6.dns",
                    "",
                    "ipv6.ignore-auto-dns",
                    "no",
                ],
                format!("DNS on {name} reverted to automatic (NetworkManager)"),
            );
        }
        return out;
    }
    // Manual / DoT.
    for server in &d.servers {
        if server.parse::<IpAddr>().is_err() {
            return BackendOutcome::new(
                BackendStatus::Refused,
                format!("DNS server {server:?} is not an IP address; nothing applied"),
                attempted.clone(),
            );
        }
    }
    if d.servers.is_empty() {
        return BackendOutcome::new(
            BackendStatus::Refused,
            "manual DNS with no servers; nothing applied".into(),
            attempted.clone(),
        );
    }
    let mut argv: Vec<&str> = vec!["resolvectl", "dns", &iface];
    argv.extend(d.servers.iter().map(|s| s.as_str()));
    let mut out = nmcli_simple(
        runner,
        attempted,
        &argv,
        format!(
            "DNS on {iface} set to {} (resolvectl)",
            d.servers.join(", ")
        ),
    );
    if out.applied() {
        if d.mode == DnsMode::EncryptedTls {
            let tls = nmcli_simple(
                runner,
                attempted,
                &["resolvectl", "dnsovertls", &iface, "yes"],
                format!("DNS-over-TLS enabled on {iface} (resolvectl)"),
            );
            if !tls.applied() {
                out.message = format!(
                    "{}; but DNS-over-TLS could not be enabled: {}",
                    out.message, tls.message
                );
                out.status = BackendStatus::Failed;
            }
        }
        if !d.search_domains.is_empty()
            && d.search_domains
                .iter()
                .all(|s| valid_profile_name(s) && !s.contains(' '))
        {
            let mut dom: Vec<&str> = vec!["resolvectl", "domain", &iface];
            dom.extend(d.search_domains.iter().map(|s| s.as_str()));
            let _ = run_argv(runner, attempted, &dom);
        }
        // Read back.
        if let Ok(rb) = run_argv(runner, attempted, &["resolvectl", "dns", &iface]) {
            if rb.success && !d.servers.iter().any(|s| rb.stdout.contains(s.as_str())) {
                out.status = BackendStatus::Failed;
                out.message = format!(
                    "DNS apply ran but resolvectl read-back does not list {}; not claiming success",
                    d.servers.join(", ")
                );
            }
        }
        out.attempted = attempted.clone();
        return out;
    }
    // NM fallback.
    if let Some((name, _, _)) = active_connections(runner, attempted)
        .into_iter()
        .find(|(_, _, dev)| dev == &iface)
    {
        let joined = d.servers.join(" ");
        let mut fallback = nmcli_simple(
            runner,
            attempted,
            &[
                "nmcli",
                "connection",
                "modify",
                "id",
                &name,
                "ipv4.dns",
                &joined,
                "ipv4.ignore-auto-dns",
                "yes",
            ],
            format!(
                "DNS on {name} set to {joined} (NetworkManager; reconnect/reapply may be needed)"
            ),
        );
        if fallback.applied() {
            let _ = run_argv(runner, attempted, &["nmcli", "device", "reapply", &iface]);
            fallback.attempted = attempted.clone();
        }
        return fallback;
    }
    out
}

fn ip_apply(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    ip: &IpSettings,
) -> BackendOutcome {
    let active = active_connections(runner, attempted);
    let target = match &ip.interface {
        Some(iface) if valid_iface(iface) => active
            .iter()
            .find(|(_, _, dev)| dev == iface)
            .map(|(name, _, dev)| (name.clone(), dev.clone())),
        Some(_) => {
            return BackendOutcome::new(
                BackendStatus::Refused,
                "interface name failed validation; nothing applied".into(),
                attempted.clone(),
            )
        }
        None => active
            .iter()
            .find(|(_, t, _)| t != "loopback")
            .map(|(name, _, dev)| (name.clone(), dev.clone())),
    };
    let Some((name, dev)) = target else {
        return BackendOutcome::new(
            BackendStatus::Unavailable,
            "no active NetworkManager connection to apply IP settings to; stored only".into(),
            attempted.clone(),
        );
    };
    let mut args: Vec<String> = vec![
        "nmcli".into(),
        "connection".into(),
        "modify".into(),
        "id".into(),
        name.clone(),
    ];
    let mut push_family = |family: &str,
                           mode: IpMode,
                           addr: &Option<String>,
                           gw: &Option<String>|
     -> Result<(), String> {
        let method = match mode {
            IpMode::Dhcp => "auto",
            IpMode::Static => "manual",
            IpMode::LinkLocal => "link-local",
            IpMode::Disabled => "disabled",
        };
        args.push(format!("{family}.method"));
        args.push(method.into());
        if mode == IpMode::Static {
            let addr = addr
                .as_deref()
                .ok_or_else(|| format!("{family} static mode needs an address"))?;
            let (host, prefix) = addr
                .split_once('/')
                .ok_or_else(|| format!("{family} address {addr:?} is not CIDR"))?;
            host.parse::<IpAddr>()
                .map_err(|_| format!("{family} address {addr:?} is invalid"))?;
            let max = if family == "ipv4" { 32 } else { 128 };
            if prefix.parse::<u32>().map(|p| p > max).unwrap_or(true) {
                return Err(format!("{family} prefix in {addr:?} is out of range"));
            }
            args.push(format!("{family}.addresses"));
            args.push(addr.into());
            if let Some(gw) = gw {
                gw.parse::<IpAddr>()
                    .map_err(|_| format!("{family} gateway {gw:?} is invalid"))?;
                args.push(format!("{family}.gateway"));
                args.push(gw.into());
            }
        } else {
            args.push(format!("{family}.addresses"));
            args.push(String::new());
            args.push(format!("{family}.gateway"));
            args.push(String::new());
        }
        Ok(())
    };
    if let Err(e) = push_family("ipv4", ip.v4_mode, &ip.v4_address, &ip.v4_gateway)
        .and_then(|()| push_family("ipv6", ip.v6_mode, &ip.v6_address, &ip.v6_gateway))
    {
        return BackendOutcome::new(BackendStatus::Refused, e, attempted.clone());
    }
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let mut out = nmcli_simple(
        runner,
        attempted,
        &refs,
        format!("IP settings applied to {name} (NetworkManager)"),
    );
    if out.applied() {
        match run_argv(runner, attempted, &["nmcli", "device", "reapply", &dev]) {
            Ok(rb) if rb.success => {
                out.message = format!("IP settings applied to {name} and reapplied on {dev}");
            }
            _ => {
                out.message = format!(
                    "IP settings written to {name}; live reapply on {dev} did not confirm (takes effect on reconnect)"
                );
            }
        }
        out.attempted = attempted.clone();
    }
    out
}

/// The real backend: apply one agent action through
/// NetworkManager/rfkill/resolvectl/gsettings with fallbacks and
/// read-back. Pure-preference actions report `StoredOnly`;
/// privileged firewall enforcement refuses (never sudo).
pub fn apply_agent_action_with(action: &AgentAction, runner: Runner<'_>) -> BackendOutcome {
    let mut attempted: Vec<Vec<String>> = Vec::new();
    let stored = |what: &str, attempted: Vec<Vec<String>>| {
        BackendOutcome::new(
            BackendStatus::StoredOnly,
            format!("{what} is a stored preference; no system change needed"),
            attempted,
        )
    };
    match action {
        AgentAction::SetWifiEnabled(on) => radio_apply(runner, &mut attempted, "wifi", *on),
        AgentAction::SetAirplaneMode(on) => {
            // Airplane on = radios off.
            radio_apply(runner, &mut attempted, "all", !*on)
        }
        AgentAction::SetEthernetEnabled(on) => {
            let eth = devices(runner, &mut attempted)
                .into_iter()
                .find(|(_, t, _)| t == "ethernet");
            match eth {
                Some((dev, _, _)) if valid_iface(&dev) => {
                    let verb = if *on { "connect" } else { "disconnect" };
                    let mut out = nmcli_simple(
                        runner,
                        &mut attempted,
                        &["nmcli", "device", verb, &dev],
                        format!("Ethernet {dev} {verb}ed via NetworkManager"),
                    );
                    if out.applied() {
                        let state = devices(runner, &mut attempted)
                            .into_iter()
                            .find(|(d, _, _)| d == &dev)
                            .map(|(_, _, s)| s)
                            .unwrap_or_default();
                        let connected = state.starts_with("connected");
                        if connected != *on && !state.is_empty() {
                            out.status = BackendStatus::Failed;
                            out.message = format!(
                                "Ethernet {verb} ran but {dev} read back as {state:?}; not claiming success"
                            );
                        }
                        out.attempted = attempted;
                    }
                    out
                }
                _ => BackendOutcome::new(
                    BackendStatus::Unavailable,
                    "no Ethernet device reported by NetworkManager; nothing changed".into(),
                    attempted,
                ),
            }
        }
        AgentAction::ConnectWifi { ssid } => {
            if !valid_ssid_arg(ssid) {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    format!("SSID {ssid:?} failed validation; nothing attempted"),
                    attempted,
                );
            }
            let mut out = nmcli_simple(
                runner,
                &mut attempted,
                &["nmcli", "device", "wifi", "connect", ssid],
                format!("Connected to {ssid} (NetworkManager)"),
            );
            if out.applied() {
                let active = active_connections(runner, &mut attempted);
                if !active.iter().any(|(name, _, _)| name == ssid) {
                    out.status = BackendStatus::Failed;
                    out.message = format!(
                        "connect to {ssid} ran but it is not the active connection on read-back; not claiming success"
                    );
                }
                out.attempted = attempted;
            } else if out.status == BackendStatus::Failed {
                out.message = format!(
                    "{} (a secured network with no saved profile needs its passphrase in a keyring prompt; Crabby collects none)",
                    out.message
                );
            }
            out
        }
        AgentAction::ForgetWifi { ssid } => {
            if !valid_ssid_arg(ssid) {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    "SSID failed validation; nothing attempted".into(),
                    attempted,
                );
            }
            nmcli_simple(
                runner,
                &mut attempted,
                &["nmcli", "connection", "delete", "id", ssid],
                format!("Forgot saved network {ssid} (NetworkManager profile deleted)"),
            )
        }
        AgentAction::SaveWifi(w) => {
            if !valid_ssid_arg(&w.ssid) {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    "SSID failed validation; nothing attempted".into(),
                    attempted,
                );
            }
            // Only tune an existing NM profile; creating one for a
            // secured network would need a passphrase we never hold.
            nmcli_simple(
                runner,
                &mut attempted,
                &[
                    "nmcli",
                    "connection",
                    "modify",
                    "id",
                    &w.ssid,
                    "connection.autoconnect",
                    if w.auto_connect { "yes" } else { "no" },
                    "connection.metered",
                    if w.metered { "yes" } else { "no" },
                ],
                format!(
                    "Saved-network preferences applied to existing profile {} (auto-connect {}, metered {})",
                    w.ssid, w.auto_connect, w.metered
                ),
            )
        }
        AgentAction::SetWifiAutoConnect(on) => {
            let wifi: Vec<String> = active_connections(runner, &mut attempted)
                .into_iter()
                .filter(|(_, t, _)| t.contains("wireless"))
                .map(|(name, _, _)| name)
                .collect();
            if wifi.is_empty() {
                return stored("Wi-Fi auto-connect (no active Wi-Fi profile to tune)", attempted);
            }
            let mut last = None;
            for name in &wifi {
                last = Some(nmcli_simple(
                    runner,
                    &mut attempted,
                    &[
                        "nmcli",
                        "connection",
                        "modify",
                        "id",
                        name,
                        "connection.autoconnect",
                        if *on { "yes" } else { "no" },
                    ],
                    format!("auto-connect {} for {name}", if *on { "on" } else { "off" }),
                ));
            }
            let mut out = last.unwrap();
            out.attempted = attempted;
            out
        }
        AgentAction::SetMacRandomization(mode) => {
            let (rand, cloned) = match mode {
                MacRandomization::Off => ("1", "permanent"),
                MacRandomization::On => ("2", "random"),
                MacRandomization::PerNetwork => ("2", "stable"),
            };
            let wifi: Vec<String> = active_connections(runner, &mut attempted)
                .into_iter()
                .filter(|(_, t, _)| t.contains("wireless"))
                .map(|(name, _, _)| name)
                .collect();
            if wifi.is_empty() {
                return stored(
                    "MAC randomization (no active Wi-Fi profile to tune)",
                    attempted,
                );
            }
            let mut last = None;
            for name in &wifi {
                last = Some(nmcli_simple(
                    runner,
                    &mut attempted,
                    &[
                        "nmcli",
                        "connection",
                        "modify",
                        "id",
                        name,
                        "802-11-wireless.mac-address-randomization",
                        rand,
                        "802-11-wireless.cloned-mac-address",
                        cloned,
                    ],
                    format!("MAC randomization {} for {name} (next connect)", mode.as_str()),
                ));
            }
            let mut out = last.unwrap();
            out.attempted = attempted;
            out
        }
        AgentAction::ConnectVpn { id } => {
            if !valid_profile_name(id) {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    "VPN profile id failed validation".into(),
                    attempted,
                );
            }
            let mut out = nmcli_simple(
                runner,
                &mut attempted,
                &["nmcli", "connection", "up", "id", id],
                format!("VPN {id} connected (NetworkManager)"),
            );
            if out.applied() {
                let active = active_connections(runner, &mut attempted);
                if !active.iter().any(|(name, _, _)| name == id) {
                    out.status = BackendStatus::Failed;
                    out.message = format!(
                        "VPN {id} up ran but is not active on read-back; not claiming success"
                    );
                }
                out.attempted = attempted;
            }
            out
        }
        AgentAction::DisconnectVpn => {
            let vpns: Vec<String> = active_connections(runner, &mut attempted)
                .into_iter()
                .filter(|(_, t, _)| t == "vpn" || t == "wireguard" || t == "tun")
                .map(|(name, _, _)| name)
                .collect();
            if vpns.is_empty() {
                return BackendOutcome::new(
                    BackendStatus::Applied,
                    "no active VPN connection to disconnect (read back from NetworkManager)".into(),
                    attempted,
                );
            }
            let mut last = None;
            for name in &vpns {
                last = Some(nmcli_simple(
                    runner,
                    &mut attempted,
                    &["nmcli", "connection", "down", "id", name],
                    format!("VPN {name} disconnected"),
                ));
            }
            let mut out = last.unwrap();
            out.attempted = attempted;
            out
        }
        AgentAction::SetProxy(p) => proxy_apply(runner, &mut attempted, p),
        AgentAction::SetDns(d) => dns_apply(runner, &mut attempted, d, None),
        AgentAction::SetIp(ip) => ip_apply(runner, &mut attempted, ip),
        AgentAction::SetFirewall(f) => BackendOutcome::new(
            BackendStatus::Refused,
            format!(
                "firewall enforcement (enabled={}, profile={}) needs a privileged nftables/ufw helper; Crabby never runs sudo from Settings, so this stays a stored preference",
                f.enabled,
                f.profile.as_str()
            ),
            attempted,
        ),
        AgentAction::SetHotspot(h) => {
            if !h.enabled {
                let mut out = nmcli_simple(
                    runner,
                    &mut attempted,
                    &["nmcli", "connection", "down", "id", "Hotspot"],
                    "Hotspot stopped (NetworkManager)".into(),
                );
                if !out.applied() {
                    out.message = format!(
                        "hotspot stop: {} (it may already be off)",
                        out.message
                    );
                }
                return out;
            }
            if h.security != WifiSecurity::Open {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    "secured hotspot needs a passphrase, which Crabby never stores or collects here; stored only (open hotspot can be started)".into(),
                    attempted,
                );
            }
            if !valid_ssid_arg(&h.ssid) {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    "hotspot SSID failed validation".into(),
                    attempted,
                );
            }
            let band = match h.band {
                HotspotBand::Band24 => "bg",
                HotspotBand::Band5 => "a",
                HotspotBand::Band6 => {
                    return BackendOutcome::new(
                        BackendStatus::Refused,
                        "NetworkManager hotspot does not expose 6 GHz band selection here; stored only".into(),
                        attempted,
                    )
                }
            };
            let mut argv: Vec<String> = vec![
                "nmcli".into(),
                "device".into(),
                "wifi".into(),
                "hotspot".into(),
                "ssid".into(),
                h.ssid.clone(),
                "band".into(),
                band.into(),
            ];
            if let Some(ch) = h.channel {
                argv.push("channel".into());
                argv.push(ch.to_string());
            }
            let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
            let mut out = nmcli_simple(
                runner,
                &mut attempted,
                &refs,
                format!("Open hotspot {} broadcasting (NetworkManager)", h.ssid),
            );
            if out.applied() {
                let active = active_connections(runner, &mut attempted);
                if !active
                    .iter()
                    .any(|(name, _, _)| name == "Hotspot" || name == &h.ssid)
                {
                    out.status = BackendStatus::Failed;
                    out.message =
                        "hotspot start ran but no hotspot connection is active on read-back; not claiming success"
                            .into();
                }
                out.attempted = attempted;
            }
            out
        }
        AgentAction::SetInterfaceMetered { interface, metered } => {
            if !valid_iface(interface) {
                return BackendOutcome::new(
                    BackendStatus::Refused,
                    "interface name failed validation".into(),
                    attempted,
                );
            }
            match active_connections(runner, &mut attempted)
                .into_iter()
                .find(|(_, _, dev)| dev == interface)
            {
                Some((name, _, _)) => nmcli_simple(
                    runner,
                    &mut attempted,
                    &[
                        "nmcli",
                        "connection",
                        "modify",
                        "id",
                        &name,
                        "connection.metered",
                        if *metered { "yes" } else { "no" },
                    ],
                    format!(
                        "{name} ({interface}) marked {}metered (NetworkManager)",
                        if *metered { "" } else { "not " }
                    ),
                ),
                None => stored(
                    "metered flag (no active connection on that interface)",
                    attempted,
                ),
            }
        }
        AgentAction::SetMeteredDefault(_)
        | AgentAction::SetDataLimit { .. }
        | AgentAction::ResetDataUsage { .. }
        | AgentAction::UpsertVpnProfile(_)
        | AgentAction::RemoveVpnProfile { .. } => stored(action.id(), attempted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_settings() -> NetworkSettings {
        let mut s = NetworkSettings {
            metered_interfaces: vec!["wlan0".into(), "eth0".into()],
            saved_wifi: vec![SavedWifi {
                ssid: "Home Net".into(),
                security: WifiSecurity::Wpa3,
                auto_connect: true,
                metered: false,
                hidden: false,
            }],
            vpn_profiles: vec![VpnProfile {
                id: "work".into(),
                name: "Work VPN".into(),
                kind: VpnKind::WireGuard,
                endpoint: "vpn.example.com:51820".into(),
                auto_connect: false,
                kill_switch: true,
                split_tunnel: false,
            }],
            desired_vpn: Some("work".into()),
            ..NetworkSettings::default()
        };
        s.proxy = ProxySettings {
            mode: ProxyMode::Manual,
            http: Some("proxy.example.com:8080".into()),
            https: None,
            socks: Some("[::1]:1080".into()),
            use_for_all: true,
            pac_url: None,
            bypass: vec!["localhost".into(), "*.example.com".into()],
        };
        s.dns = DnsSettings {
            mode: DnsMode::Manual,
            servers: vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()],
            search_domains: vec!["example.com".into()],
            encrypted_url: None,
        };
        s.ip = IpSettings {
            interface: Some("eth0".into()),
            v4_mode: IpMode::Static,
            v4_address: Some("192.168.1.10/24".into()),
            v4_gateway: Some("192.168.1.1".into()),
            v6_mode: IpMode::Dhcp,
            v6_address: None,
            v6_gateway: None,
        };
        s.hotspot.channel = Some(6);
        s.data_usage.limit_bytes = Some(10 * 1024 * 1024 * 1024);
        s.data_usage.baseline_rx_bytes = 12345;
        s.normalize();
        s
    }

    #[test]
    fn defaults_are_valid_and_safe() {
        let s = NetworkSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert!(s.wifi_enabled && !s.airplane_mode && !s.hotspot.enabled);
        assert_eq!(s.proxy.mode, ProxyMode::Off);
        assert_eq!(s.firewall.inbound_default, FirewallDefault::Deny);
    }

    #[test]
    fn config_round_trip_full() {
        let s = full_settings();
        assert!(s.is_valid(), "{:?}", s.validate());
        let text = s.serialize();
        let back = NetworkSettings::parse(&text).expect("round trip parses");
        assert_eq!(back, s);
        // Deterministic: serializing again is byte-identical.
        assert_eq!(back.serialize(), text);
        // Defaults round-trip too.
        let d = NetworkSettings::default();
        assert_eq!(NetworkSettings::parse(&d.serialize()).unwrap(), d);
    }

    #[test]
    fn config_rejects_secrets_unknowns_and_duplicates() {
        let secret = "[network]\nwifi_password = \"hunter2\"\n";
        let err = NetworkSettings::parse(secret).unwrap_err();
        assert!(err.iter().any(|e| e.message.contains("secret")));
        // The secret value must never be echoed in an error.
        assert!(!format!("{err:?}").contains("hunter2"));

        let unknown = "[network]\nwifi_enabled = true\nbogus_key = true\n";
        assert!(NetworkSettings::parse(unknown).is_err());
        let dup = "[network]\nwifi_enabled = true\nwifi_enabled = false\n";
        assert!(NetworkSettings::parse(dup).is_err());
        let bad_section = "[nope]\nx = true\n";
        assert!(NetworkSettings::parse(bad_section).is_err());
        let malformed = "[network]\nwifi_enabled true\n";
        assert!(NetworkSettings::parse(malformed).is_err());
    }

    #[test]
    fn config_lenient_never_fails_and_airplane_wins() {
        let text = "[network]\nairplane_mode = true\nwifi_enabled = true\nbogus = 1\n\
                    [hotspot]\nenabled = true\nssid = \"X\"\n";
        let (s, issues) = NetworkSettings::parse_lenient(text);
        assert!(s.airplane_mode && !s.wifi_enabled && !s.hotspot.enabled);
        assert!(!issues.is_empty());
        // Garbage in, defaults out, no panic.
        let (s, _) = NetworkSettings::parse_lenient("\u{0}not config at all {{{");
        assert_eq!(s.proxy.mode, ProxyMode::Off);
    }

    #[test]
    fn validation_catches_bad_values() {
        let mut s = NetworkSettings::default();
        s.proxy.mode = ProxyMode::Manual; // no host set
        s.proxy.http = Some("user:pass@proxy.example.com:8080".into()); // credentials
        s.dns.mode = DnsMode::Manual;
        s.dns.servers = vec!["not-an-ip".into()];
        s.ip.v4_mode = IpMode::Static;
        s.ip.v4_address = Some("192.168.1.10/33".into()); // bad prefix
        s.ip.v6_gateway = Some("192.168.1.1".into()); // wrong family
        s.hotspot.enabled = true;
        s.hotspot.security = WifiSecurity::Open; // weak + enabled
        s.hotspot.channel = Some(99); // no such 2.4 GHz channel
        s.data_usage.reset_day = 31;
        s.data_usage.warn_percent = 0;
        s.metered_interfaces = vec!["bad/name".into()];
        s.desired_vpn = Some("ghost".into());
        let fields: Vec<String> = s.validate().into_iter().map(|e| e.field).collect();
        for expected in [
            "proxy.http",
            "dns.servers",
            "ip.v4_address",
            "ip.v6_gateway",
            "hotspot.security",
            "hotspot.channel",
            "data_usage.reset_day",
            "data_usage.warn_percent",
            "network.metered_interfaces",
            "vpn.desired",
        ] {
            assert!(
                fields.iter().any(|f| f == expected),
                "missing {expected}: {fields:?}"
            );
        }
    }

    #[test]
    fn validators() {
        assert!(valid_ssid_arg("Home Net"));
        assert!(!valid_ssid_arg(""));
        assert!(!valid_ssid_arg(&"x".repeat(33)));
        assert!(!valid_ssid_arg(" padded "));
        assert!(valid_host_port("proxy.example.com:8080"));
        assert!(valid_host_port("[2606:4700::1]:3128"));
        assert!(!valid_host_port("proxy.example.com:0"));
        assert!(!valid_host_port("proxy.example.com:65536"));
        assert!(!valid_host_port("user@proxy.example.com:8080"));
        assert!(valid_http_url("https://example.com/proxy.pac"));
        assert!(!valid_http_url("https://user:pass@example.com/proxy.pac"));
        assert!(!valid_http_url("ftp://example.com/proxy.pac"));
        assert!(valid_cidr("10.0.0.5/8", false));
        assert!(!valid_cidr("10.0.0.5/8", true));
        assert!(valid_cidr("fd00::5/64", true));
        assert!(valid_mac("aa:bb:cc:dd:ee:ff"));
        assert!(!valid_mac("aa:bb:cc:dd:ee"));
        assert!(valid_interface_name("wlp3s0"));
        assert!(!valid_interface_name("a".repeat(16).as_str()));
        assert!(valid_hotspot_channel(HotspotBand::Band5, 149));
        assert!(!valid_hotspot_channel(HotspotBand::Band5, 150));
        assert!(valid_hotspot_channel(HotspotBand::Band6, 5));
        assert!(!valid_hotspot_channel(HotspotBand::Band6, 6));
    }

    #[test]
    fn proc_and_sys_parsers() {
        let dev = "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n\
                   eth0: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0\n\
                   lo: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n";
        let counters = parse_proc_net_dev(dev);
        assert_eq!(counters["eth0"].rx_bytes, 1000);
        assert_eq!(counters["eth0"].tx_dropped, 4);

        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
                     eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n\
                     eth0 0001A8C0 00000000 0001 0 0 0 00FFFFFF 0 0 0\n";
        assert_eq!(
            parse_default_gateway_v4(route),
            Some(("eth0".into(), "192.168.1.1".into()))
        );
        assert_eq!(parse_default_gateway_v4(""), None);

        // fe80::1 gateway: next-hop hex for fe80:0000:...:0001
        let route6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                      fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0\n";
        assert_eq!(parse_default_gateway_v6(route6).as_deref(), Some("fe80::1"));

        let inet6 = "fe800000000000000000000000000001 02 40 20 80 eth0\n\
                     00000000000000000000000000000001 01 80 10 80 lo\n";
        let addrs = parse_if_inet6(inet6);
        assert_eq!(addrs[0], ("eth0".into(), "fe80::1/64".into()));
        assert_eq!(addrs[1], ("lo".into(), "::1/128".into()));

        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.168.1.0\n        /24 link UNICAST\n\
                    |-- 192.168.1.10\n           /32 host LOCAL\n     |-- 127.0.0.1\n        /32 host LOCAL\n\
                    |-- 192.168.1.255\n           /32 link BROADCAST\n";
        assert_eq!(parse_fib_trie_local_ipv4(trie), vec!["192.168.1.10"]);

        let resolv = "# comment\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111 # inline\n\
                      nameserver bogus\nsearch example.com lan\n";
        let (servers, search) = parse_resolv_conf(resolv);
        assert_eq!(servers, vec!["1.1.1.1", "2606:4700:4700::1111"]);
        assert_eq!(search, vec!["example.com", "lan"]);

        let wireless = "Inter-| sta-| Quality\n face | tus | link level noise\n\
                        wlan0: 0000 54. -56. -256 0 0 0 0 0 0\n";
        assert_eq!(parse_proc_net_wireless(wireless)["wlan0"], -56);
    }

    #[test]
    fn proxy_redaction_and_helpers() {
        assert_eq!(
            redact_proxy_value("http://user:secret@proxy.example.com:8080/path?x=1").as_deref(),
            Some("http://proxy.example.com:8080")
        );
        assert_eq!(
            redact_proxy_value("socks5://127.0.0.1:1080").as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
        assert_eq!(redact_proxy_value(""), None);
        assert_eq!(redact_proxy_value("not a proxy !!"), None);
        assert_eq!(signal_percent(-50), 100);
        assert_eq!(signal_percent(-100), 0);
        assert_eq!(signal_percent(-75), 50);
        assert_eq!(channel_frequency_mhz(HotspotBand::Band24, 6), Some(2437));
        assert_eq!(channel_frequency_mhz(HotspotBand::Band5, 36), Some(5180));
        assert_eq!(channel_frequency_mhz(HotspotBand::Band24, 99), None);
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(10 * 1024 * 1024 * 1024), "10.0 GiB");
    }

    #[test]
    fn classify_interfaces() {
        use InterfaceKind::*;
        assert_eq!(classify_interface("lo", false, Some(772), None), Loopback);
        assert_eq!(
            classify_interface("wlan0", true, Some(1), Some("wlan")),
            Wifi
        );
        assert_eq!(classify_interface("wlp3s0", false, None, None), Wifi);
        assert_eq!(classify_interface("eth0", false, Some(1), None), Ethernet);
        assert_eq!(classify_interface("enp0s31f6", false, None, None), Ethernet);
        assert_eq!(classify_interface("wg0", false, Some(65534), None), Vpn);
        assert_eq!(classify_interface("tun0", false, None, None), Vpn);
        assert_eq!(classify_interface("docker0", false, Some(1), None), Bridge);
        assert_eq!(classify_interface("wwan0", false, None, None), Cellular);
        assert_eq!(classify_interface("mystery0", false, None, None), Unknown);
    }

    #[test]
    fn snapshot_smoke_and_usage_math() {
        // Environment-dependent content; assert invariants only.
        let snap = snapshot();
        for iface in &snap.interfaces {
            assert!(valid_interface_name(&iface.name));
            if let Some(mac) = &iface.mac {
                assert!(valid_mac(mac));
            }
        }
        assert_eq!(snap.firewall.capability, Capability::Unknown);
        assert_eq!(snap.firewall.enabled, None);
        let _ = snap.connectivity_summary();
        // Real scan now: without nmcli/iw it errors honestly; with
        // one it may list networks. Either way rows are well-formed.
        if let Ok(nets) = scan_wifi_networks() {
            assert!(nets.iter().all(|n| valid_ssid(&n.ssid)));
        }

        let totals = DataUsageTotals {
            rx_bytes: 900,
            tx_bytes: 100,
        };
        assert_eq!(totals.total(), 1000);
        assert_eq!(totals.percent_of(Some(2000)), Some(50));
        assert_eq!(totals.percent_of(None), None);
        assert_eq!(totals.percent_of(Some(0)), None);
        let since = totals.since_baseline(1000, 0); // counter reset: saturates
        assert_eq!(since.rx_bytes, 0);
    }

    #[test]
    fn every_section_has_rows_with_capabilities() {
        let s = full_settings();
        let snap = NetworkSnapshot::default();
        for section in Section::ALL {
            let r = rows(section, &s, &snap);
            assert!(r.len() >= 3, "{} has {} rows", section.label(), r.len());
            assert!(r.iter().all(|row| row.id.starts_with("network.")));
        }
        // Honesty spot-checks: scan is backend-applied, firewall
        // status is still unknown (no probe), neither is "live".
        let wifi = rows(Section::Wifi, &s, &snap);
        let scan = wifi.iter().find(|r| r.id == "network.wifi.scan").unwrap();
        assert_eq!(scan.capability, Capability::Backend);
        let fw = rows(Section::Firewall, &s, &snap);
        let status = fw
            .iter()
            .find(|r| r.id == "network.firewall.status")
            .unwrap();
        assert_eq!(status.capability, Capability::Unknown);
        assert!(!capabilities().is_empty());
    }

    #[test]
    fn agent_permissions_confirmation_and_audit() {
        let mut s = NetworkSettings::default();
        let mut audit = AuditLog::default();
        let agent = Actor::Agent("crabby".into());

        // Read-only agent cannot configure; no mutation, still audited.
        let before = s.clone();
        let out = apply_action(
            &mut s,
            &mut audit,
            &agent,
            PermissionSet::read_only(),
            &AgentAction::SetWifiEnabled(false),
            false,
            1000,
        );
        assert_eq!(
            out,
            ActionOutcome::Denied {
                permission: Permission::Configure
            }
        );
        assert_eq!(s, before);
        assert_eq!(audit.entries().len(), 1);

        // Configure-level agent can store prefs but not manage firewall.
        let out = apply_action(
            &mut s,
            &mut audit,
            &agent,
            PermissionSet::configure(),
            &AgentAction::SetMeteredDefault(true),
            false,
            1001,
        );
        assert_eq!(out, ActionOutcome::Stored);
        assert!(s.metered_default);
        let out = apply_action(
            &mut s,
            &mut audit,
            &agent,
            PermissionSet::configure(),
            &AgentAction::SetFirewall(FirewallSettings::default()),
            true,
            1002,
        );
        assert_eq!(
            out,
            ActionOutcome::Denied {
                permission: Permission::ManageFirewall
            }
        );

        // Admin still needs confirmation for high-risk firewall changes.
        let mut fw = FirewallSettings::default();
        fw.profile = FirewallProfile::Private;
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::admin(),
            &AgentAction::SetFirewall(fw.clone()),
            false,
            1003,
        );
        assert_eq!(out, ActionOutcome::NeedsConfirmation);
        assert_eq!(s.firewall.profile, FirewallProfile::Public);
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::admin(),
            &AgentAction::SetFirewall(fw),
            true,
            1004,
        );
        assert!(matches!(out, ActionOutcome::NeedsBackend { .. }));
        assert_eq!(s.firewall.profile, FirewallProfile::Private);

        // Audit: one entry per call, monotonic seq, no secrets anywhere.
        assert_eq!(audit.entries().len(), 5);
        assert!(audit.entries().windows(2).all(|w| w[1].seq == w[0].seq + 1));
        assert!(audit.to_text().contains("network.firewall.set"));
    }

    #[test]
    fn agent_airplane_cascade_and_honest_connect() {
        let mut s = NetworkSettings::default();
        s.hotspot.enabled = true;
        let mut audit = AuditLog::default();
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::SetAirplaneMode(true),
            false,
            10,
        );
        assert!(matches!(out, ActionOutcome::NeedsBackend { .. }));
        assert!(s.airplane_mode && !s.wifi_enabled && !s.hotspot.enabled);
        assert!(s.is_valid());

        // Connecting in airplane mode is invalid, not "needs backend".
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::ConnectWifi {
                ssid: "Home Net".into(),
            },
            false,
            11,
        );
        assert!(matches!(out, ActionOutcome::Invalid { .. }));

        // With radios on, connect is honestly backend-pending and does
        // not record a fake connection/saved network.
        apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::SetAirplaneMode(false),
            false,
            12,
        );
        apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::SetWifiEnabled(true),
            false,
            13,
        );
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::ConnectWifi {
                ssid: "Home Net".into(),
            },
            false,
            14,
        );
        assert!(matches!(out, ActionOutcome::NeedsBackend { .. }));
        assert!(s.saved_wifi.is_empty());
        assert!(StubBackend
            .apply(&AgentAction::ConnectWifi { ssid: "x".into() })
            .is_err());
        assert!(StubBackend
            .apply(&AgentAction::SetMeteredDefault(true))
            .is_ok());
    }

    #[test]
    fn agent_invalid_action_is_atomic() {
        let mut s = full_settings();
        let before = s.clone();
        let mut audit = AuditLog::default();
        let mut bad_proxy = ProxySettings::default();
        bad_proxy.mode = ProxyMode::Manual;
        bad_proxy.http = Some("user:pass@proxy.example.com:8080".into());
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::SetProxy(bad_proxy),
            false,
            42,
        );
        assert!(matches!(out, ActionOutcome::Invalid { .. }));
        assert_eq!(s, before, "invalid action must not mutate settings");
        // Summary in audit must not contain the credential.
        assert!(!audit.to_text().contains("pass@"));
    }

    #[test]
    fn agent_vpn_and_metered_flow() {
        let mut s = NetworkSettings::default();
        let mut audit = AuditLog::default();
        let profile = VpnProfile {
            id: "work".into(),
            name: "Work".into(),
            kind: VpnKind::OpenVpn,
            endpoint: "vpn.example.com".into(),
            auto_connect: false,
            kill_switch: false,
            split_tunnel: true,
        };
        // VPN management is its own permission.
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::UpsertVpnProfile(profile.clone()),
            false,
            1,
        );
        assert_eq!(
            out,
            ActionOutcome::Denied {
                permission: Permission::ManageVpn
            }
        );
        let mut perms = PermissionSet::configure();
        perms.grant(Permission::ManageVpn);
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            perms,
            &AgentAction::UpsertVpnProfile(profile),
            false,
            2,
        );
        assert_eq!(out, ActionOutcome::Stored);
        let out = apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            perms,
            &AgentAction::ConnectVpn { id: "work".into() },
            false,
            3,
        );
        assert!(matches!(out, ActionOutcome::NeedsBackend { .. }));
        assert_eq!(s.desired_vpn.as_deref(), Some("work"));
        // Removing the desired profile clears the desire (stays valid).
        apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            perms,
            &AgentAction::RemoveVpnProfile { id: "work".into() },
            false,
            4,
        );
        assert_eq!(s.desired_vpn, None);
        assert!(s.is_valid());

        apply_action(
            &mut s,
            &mut audit,
            &Actor::User,
            PermissionSet::configure(),
            &AgentAction::SetInterfaceMetered {
                interface: "wlan0".into(),
                metered: true,
            },
            false,
            5,
        );
        assert!(s.is_metered("wlan0"));
        assert!(!s.is_metered("eth0"));
    }

    #[test]
    fn audit_log_is_bounded() {
        let mut s = NetworkSettings::default();
        let mut audit = AuditLog {
            max_entries: 3,
            ..AuditLog::default()
        };
        for i in 0..6 {
            apply_action(
                &mut s,
                &mut audit,
                &Actor::System,
                PermissionSet::configure(),
                &AgentAction::SetMeteredDefault(i % 2 == 0),
                false,
                i,
            );
        }
        assert_eq!(audit.entries().len(), 3);
        assert_eq!(audit.entries()[0].seq, 4);
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn nmcli_wifi_parse_escapes_dedupes_sorts() {
        let out = "*:Home\\:Net:AA\\:BB\\:CC\\:DD\\:EE\\:FF:80:6:2437 MHz:WPA2\n\
                   :Home\\:Net:11\\:22:40:6:2437 MHz:WPA2\n\
                   :Cafe:22\\:33:90:36:5180 MHz:--\n\
                   :Corp:33\\:44:50:44:5220 MHz:WPA2 802.1X\n\
                   ::44\\:55:99:1:2412 MHz:WPA3\n";
        let nets = parse_nmcli_wifi_list(out);
        assert_eq!(nets.len(), 3);
        assert_eq!(nets[0].ssid, "Home:Net");
        assert!(nets[0].connected);
        assert_eq!(nets[0].bssid.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(nets[0].signal_dbm, Some(-60));
        assert_eq!(nets[0].band, Some(HotspotBand::Band24));
        assert_eq!(nets[1].ssid, "Cafe");
        assert_eq!(nets[1].security, WifiSecurity::Open);
        assert_eq!(nets[1].band, Some(HotspotBand::Band5));
        assert_eq!(nets[2].security, WifiSecurity::Wpa2Enterprise);
    }

    #[test]
    fn iw_scan_parse_real_dbm() {
        let out = "BSS aa:bb:cc:dd:ee:ff(on wlan0) -- associated\n\
                   \tfreq: 5180\n\tsignal: -52.00 dBm\n\tSSID: Home\n\
                   \tcapability: ESS Privacy ShortSlotTime (0x0411)\n\tRSN:\t * Version: 1\n\
                   BSS 11:22:33:44:55:66(on wlan0)\n\
                   \tfreq: 2412\n\tsignal: -80.00 dBm\n\tSSID: OpenNet\n\
                   \tcapability: ESS ShortSlotTime (0x0401)\n";
        let nets = parse_iw_scan(out);
        assert_eq!(nets.len(), 2);
        assert_eq!(nets[0].ssid, "Home");
        assert_eq!(nets[0].signal_dbm, Some(-52));
        assert!(nets[0].connected);
        assert_eq!(nets[0].security, WifiSecurity::Wpa2);
        assert_eq!(nets[1].security, WifiSecurity::Open);
    }

    #[test]
    fn scan_nmcli_then_saved_flags_and_iw_fallback() {
        let runner = MockRunner::new()
            .on(
                &[
                    "nmcli",
                    "-t",
                    "-f",
                    "IN-USE,SSID,BSSID,SIGNAL,CHAN,FREQ,SECURITY",
                    "device",
                    "wifi",
                    "list",
                    "--rescan",
                    "yes",
                ],
                CommandOutput::ok(":Home:AA\\:BB:70:6:2437 MHz:WPA3\n"),
            )
            .on(
                &["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"],
                CommandOutput::ok("Home:802-11-wireless\nWired:802-3-ethernet\n"),
            );
        let nets = scan_wifi_networks_with(&runner).unwrap();
        assert_eq!(nets.len(), 1);
        assert!(nets[0].saved);
        assert_eq!(nets[0].security, WifiSecurity::Wpa3);

        // nmcli absent -> iw fallback.
        let runner = MockRunner::new()
            .on(
                &["iw", "dev"],
                CommandOutput::ok("phy#0\n\tInterface wlan0\n"),
            )
            .on(
                &["iw", "dev", "wlan0", "scan"],
                CommandOutput::ok(
                    "BSS aa:bb(on wlan0)\n\tfreq: 2412\n\tsignal: -60.00 dBm\n\tSSID: X\n",
                ),
            );
        let nets = scan_wifi_networks_with(&runner).unwrap();
        assert_eq!(nets[0].ssid, "X");

        // Nothing works -> honest Err, not empty list.
        let err = scan_wifi_networks_with(&MockRunner::new()).unwrap_err();
        assert_eq!(err.status, BackendStatus::Unavailable);
    }

    #[test]
    fn wifi_radio_fallback_and_readback_mismatch() {
        // nmcli set fails, rfkill works, read-back agrees.
        let runner = MockRunner::new()
            .on(&["rfkill", "block", "wifi"], CommandOutput::ok(""))
            .on(&["nmcli", "radio", "wifi"], CommandOutput::ok("disabled\n"));
        let out = apply_agent_action_with(&AgentAction::SetWifiEnabled(false), &runner);
        assert!(out.applied(), "{}", out.message);
        // Read-back disagrees -> failure, never claimed.
        let runner = MockRunner::new()
            .on(&["nmcli", "radio", "wifi", "off"], CommandOutput::ok(""))
            .on(&["nmcli", "radio", "wifi"], CommandOutput::ok("enabled\n"));
        let out = apply_agent_action_with(&AgentAction::SetWifiEnabled(false), &runner);
        assert_eq!(out.status, BackendStatus::Failed);
        // Crafted SSID refused before any argv.
        let out = apply_agent_action_with(
            &AgentAction::ConnectWifi {
                ssid: "--help".into(),
            },
            &MockRunner::new(),
        );
        assert_eq!(out.status, BackendStatus::Refused);
        assert!(out.attempted.is_empty());
    }

    #[test]
    fn connect_vpn_proxy_dns_ip_hotspot_firewall() {
        let active = "Home:802-11-wireless:wlan0\nwork:vpn:tun0\n";
        let runner = MockRunner::new()
            .on(
                &["nmcli", "device", "wifi", "connect", "Home"],
                CommandOutput::ok("Device 'wlan0' successfully activated"),
            )
            .on(
                &[
                    "nmcli",
                    "-t",
                    "-f",
                    "NAME,TYPE,DEVICE",
                    "connection",
                    "show",
                    "--active",
                ],
                CommandOutput::ok(active),
            );
        assert!(apply_agent_action_with(
            &AgentAction::ConnectWifi {
                ssid: "Home".into()
            },
            &runner
        )
        .applied());

        let runner = MockRunner::new()
            .on(
                &["nmcli", "connection", "up", "id", "work"],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "nmcli",
                    "-t",
                    "-f",
                    "NAME,TYPE,DEVICE",
                    "connection",
                    "show",
                    "--active",
                ],
                CommandOutput::ok(active),
            );
        assert!(
            apply_agent_action_with(&AgentAction::ConnectVpn { id: "work".into() }, &runner)
                .applied()
        );

        let mut proxy = ProxySettings::default();
        proxy.mode = ProxyMode::Manual;
        proxy.http = Some("proxy.example.com:8080".into());
        proxy.bypass.clear();
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.system.proxy",
                    "mode",
                    "manual",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.system.proxy.http",
                    "host",
                    "proxy.example.com",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.system.proxy.http",
                    "port",
                    "8080",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &["gsettings", "get", "org.gnome.system.proxy", "mode"],
                CommandOutput::ok("'manual'\n"),
            );
        assert!(apply_agent_action_with(&AgentAction::SetProxy(proxy), &runner).applied());

        let dns = DnsSettings {
            mode: DnsMode::Manual,
            servers: vec!["1.1.1.1".into()],
            search_domains: vec![],
            encrypted_url: None,
        };
        let runner = MockRunner::new()
            .on(
                &["nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"],
                CommandOutput::ok("wlan0:wifi:connected\n"),
            )
            .on(
                &["resolvectl", "dns", "wlan0", "1.1.1.1"],
                CommandOutput::ok(""),
            )
            .on(
                &["resolvectl", "dns", "wlan0"],
                CommandOutput::ok("Link 2 (wlan0): 1.1.1.1\n"),
            );
        assert!(apply_agent_action_with(&AgentAction::SetDns(dns), &runner).applied());

        let mut ip = IpSettings::default();
        ip.v4_mode = IpMode::Static;
        ip.v4_address = Some("192.168.1.10/24".into());
        ip.v4_gateway = Some("192.168.1.1".into());
        let runner = MockRunner::new()
            .on(
                &[
                    "nmcli",
                    "-t",
                    "-f",
                    "NAME,TYPE,DEVICE",
                    "connection",
                    "show",
                    "--active",
                ],
                CommandOutput::ok(active),
            )
            .on(
                &[
                    "nmcli",
                    "connection",
                    "modify",
                    "id",
                    "Home",
                    "ipv4.method",
                    "manual",
                    "ipv4.addresses",
                    "192.168.1.10/24",
                    "ipv4.gateway",
                    "192.168.1.1",
                    "ipv6.method",
                    "auto",
                    "ipv6.addresses",
                    "",
                    "ipv6.gateway",
                    "",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &["nmcli", "device", "reapply", "wlan0"],
                CommandOutput::ok(""),
            );
        let out = apply_agent_action_with(&AgentAction::SetIp(ip), &runner);
        assert!(out.applied(), "{}", out.message);

        // Secured hotspot + firewall refuse honestly, no sudo argv.
        let mut hs = HotspotSettings::default();
        hs.enabled = true;
        let out = apply_agent_action_with(&AgentAction::SetHotspot(hs), &MockRunner::new());
        assert_eq!(out.status, BackendStatus::Refused);
        assert!(out.attempted.is_empty());
        let out = apply_agent_action_with(
            &AgentAction::SetFirewall(FirewallSettings::default()),
            &MockRunner::new(),
        );
        assert_eq!(out.status, BackendStatus::Refused);
        assert!(out.message.contains("never runs sudo"));
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    const HDR: &str = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";

    #[test]
    fn proof10_default_gateway_requires_real_default_route() {
        // Mask /32 + no flags: not a default route.
        let t = format!("{HDR}eth0 00000000 0101A8C0 0000 0 0 999 FFFFFFFF 0 0 0\n");
        assert_eq!(parse_default_gateway_v4(&t), None);
        // Short gateway hex is not a canonical address field.
        let t = format!("{HDR}eth0 00000000 1 0003 0 0 100 00000000 0 0 0\n");
        assert_eq!(parse_default_gateway_v4(&t), None);
        // Lowest metric wins, not first row.
        let t = format!(
            "{HDR}eth0 00000000 0101A8C0 0003 0 0 600 00000000 0 0 0\n\
             wlan0 00000000 0201A8C0 0003 0 0 100 00000000 0 0 0\n"
        );
        assert_eq!(
            parse_default_gateway_v4(&t),
            Some(("wlan0".to_string(), "192.168.1.2".to_string()))
        );
        // Headerless file: first data row is not eaten as a header,
        // and a header-looking junk row cannot become a gateway.
        let t = "eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
        assert_eq!(
            parse_default_gateway_v4(t),
            Some(("eth0".to_string(), "192.168.1.1".to_string()))
        );
    }
}

#[cfg(test)]
mod proof10b_tests {
    use super::*;
    #[test]
    fn proof10_ipv6_route_exact_shape() {
        let gw = "fe800000000000000000000000000001";
        let ok = format!(
            "{z} 00 {z} 00 {gw} 00000400 0 0 00000003 eth0\n",
            z = "0".repeat(32)
        );
        assert!(parse_default_gateway_v6(&ok).is_some(), "{ok}");
        // Short destination field is not the all-zero default.
        let short = format!(
            "0 00 {z} 00 {gw} 00000400 0 0 00000003 eth0\n",
            z = "0".repeat(32)
        );
        assert_eq!(parse_default_gateway_v6(&short), None);
        // Extra trailing field / non-hex metric.
        let extra = format!("{} junk\n", ok.trim_end());
        assert_eq!(parse_default_gateway_v6(&extra), None);
        // if_inet6 prefix beyond 128 is not an address row.
        let addr = "fe800000000000000000000000000001";
        assert!(parse_if_inet6(&format!("{addr} 02 40 20 80 eth0\n")).len() == 1);
        assert!(parse_if_inet6(&format!("{addr} 02 ff 20 80 eth0\n")).is_empty());
        assert!(parse_if_inet6(&format!("{addr} 02 40 20 80 eth0 junk\n")).is_empty());
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};
    #[test]
    fn proof24_radio_readback_exact_vocabulary() {
        for reported in ["enabled-ish", "enabled\njunk", "disabledx"] {
            let runner = MockRunner::new()
                .on(&["nmcli", "radio", "wifi", "on"], CommandOutput::ok(""))
                .on(
                    &["nmcli", "radio", "wifi"],
                    CommandOutput::ok(format!("{reported}\n")),
                );
            let out = apply_agent_action_with(&AgentAction::SetWifiEnabled(true), &runner);
            assert_eq!(
                out.status,
                BackendStatus::Failed,
                "read-back {reported:?} claimed applied: {}",
                out.message
            );
        }
    }
}
