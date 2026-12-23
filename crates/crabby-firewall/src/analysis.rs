//! Rule-set analysis: port-spec parsing, CIDR containment, first-match
//! evaluation, duplicate / shadowed / redundant / conflicting rule
//! detection, local reordering, and JSON import (the inverse of
//! [`crate::rule_to_json`]).
//!
//! Honesty notes: everything here is pure analysis of a rule list.
//! Reordering with [`move_rule`] changes only the local list order; it
//! does NOT change the operating system's firewall. Applying any of
//! this to a real backend still goes through the privileged,
//! confirmation-gated plan/execute path in the crate root, and no
//! function here claims a rule was applied.

use std::net::IpAddr;

use crate::{Action, Backend, Direction, Profile, Protocol, Rule};

// ------------------------------------------------------------ port specs

/// Parse one port spec: `"443"` or an inclusive range `"8000-8010"`.
/// Port 0 and backwards ranges are rejected, as is any non-digit junk
/// (so a spec can never smuggle backend argv syntax).
pub fn parse_port_spec(spec: &str) -> Result<(u16, u16), String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("port spec is empty".into());
    }
    // Outer padding is UI leniency; internal whitespace/format
    // chars ("8000 - 8010") are not a canonical port spec.
    if spec.chars().any(|c| {
        c.is_whitespace() || c.is_control() || crate::has_identity_format_char(&c.to_string())
    }) {
        return Err("port spec contains whitespace or format characters".into());
    }
    let parse_one = |s: &str| -> Result<u16, String> {
        let s = s.trim();
        // Strict decimal: no sign, no leading zeros, bounded length.
        // The error never echoes the (possibly huge) hostile input.
        if s.is_empty()
            || s.len() > 5
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err("not a port number (1-65535, no leading zeros)".into());
        }
        let n: u32 = s.parse().map_err(|_| "not a port number".to_string())?;
        if n == 0 || n > 65535 {
            return Err(format!("port {n} is out of range (1-65535)"));
        }
        Ok(n as u16)
    };
    match spec.split_once('-') {
        None => {
            let p = parse_one(spec)?;
            Ok((p, p))
        }
        Some((a, b)) => {
            let (a, b) = (parse_one(a)?, parse_one(b)?);
            if a > b {
                return Err(format!("port range {a}-{b} is backwards"));
            }
            Ok((a, b))
        }
    }
}

/// Parse a comma list such as `"80,443,8000-8010"` into ranges,
/// rejecting duplicates/overlaps so the UI can show one clear error.
/// Hard cap on port-list entries: overlap checking stays
/// O(n log n) (sort + adjacent scan), never quadratic in input size.
pub const MAX_PORT_LIST: usize = 1024;

pub fn parse_port_list(spec: &str) -> Result<Vec<(u16, u16)>, String> {
    if spec.matches(',').count() >= MAX_PORT_LIST {
        return Err(format!("port list has more than {MAX_PORT_LIST} entries"));
    }
    let mut out: Vec<(u16, u16)> = Vec::new();
    for part in spec.split(',') {
        out.push(parse_port_spec(part)?);
    }
    if out.is_empty() {
        return Err("port list is empty".into());
    }
    out.sort_unstable();
    for w in out.windows(2) {
        if w[1].0 <= w[0].1 {
            return Err(format!(
                "port range {}-{} overlaps an earlier entry",
                w[1].0, w[1].1
            ));
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ networks

/// Parse `addr[/prefix]` into (masked network address, prefix length).
/// A bare address is a host route (/32 or /128).
/// Strict CIDR prefix: decimal digits only, no sign, no leading
/// zeros (`+24` / `024` are garbage, not a prefix).
pub(crate) fn parse_prefix_strict(p: &str) -> Option<u32> {
    if p.is_empty()
        || p.len() > 3
        || !p.bytes().all(|b| b.is_ascii_digit())
        || (p.len() > 1 && p.starts_with('0'))
    {
        return None;
    }
    p.parse().ok()
}

pub fn parse_network(s: &str) -> Option<(IpAddr, u8)> {
    // Padded text is not a network spelling: trim leniency here
    // canonicalised spoofed backend text into a trusted remote.
    if s.is_empty()
        || s.trim() != s
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
        || crate::has_identity_format_char(s)
    {
        return None;
    }
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(u8::try_from(parse_prefix_strict(p)?).ok()?)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.unwrap_or(max);
    if prefix > max {
        return None;
    }
    Some((mask_ip(ip, prefix), prefix))
}

fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4((bits & mask).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6((bits & mask).into())
        }
    }
}

/// The canonical (host bits cleared) spelling, e.g.
/// `192.168.1.77/24` -> `192.168.1.0/24`. Backends disagree about
/// non-canonical CIDRs; the UI should show/store the canonical form.
pub fn canonical_remote(s: &str) -> Option<String> {
    let (net, prefix) = parse_network(s)?;
    let max = if net.is_ipv4() { 32 } else { 128 };
    if prefix == max {
        Some(net.to_string())
    } else {
        Some(format!("{net}/{prefix}"))
    }
}

pub fn is_canonical_remote(s: &str) -> bool {
    // Strict: padded text is not the canonical spelling.
    canonical_remote(s).is_some_and(|c| c == s)
}

/// Does network `outer` fully contain network `inner`?
/// `None` means "any address" and contains everything; a scoped
/// network never contains "any". IPv4 and IPv6 never contain each other.
pub fn remote_contains(outer: Option<&str>, inner: Option<&str>) -> bool {
    let Some(outer) = outer else { return true };
    let Some(inner) = inner else { return false };
    let (Some((onet, opfx)), Some((inet, ipfx))) = (parse_network(outer), parse_network(inner))
    else {
        return false;
    };
    if onet.is_ipv4() != inet.is_ipv4() || opfx > ipfx {
        return false;
    }
    mask_ip(inet, opfx) == onet
}

/// Do two remote scopes share at least one address?
pub fn remote_overlaps(a: Option<&str>, b: Option<&str>) -> bool {
    remote_contains(a, b) || remote_contains(b, a)
}

pub fn remote_contains_ip(remote: Option<&str>, ip: IpAddr) -> bool {
    match remote {
        None => true,
        Some(r) => match parse_network(r) {
            Some((net, pfx)) => net.is_ipv4() == ip.is_ipv4() && mask_ip(ip, pfx) == net,
            None => false,
        },
    }
}

// ------------------------------------------------------------ coverage

/// Does protocol `a` match every packet protocol `b` matches?
pub fn protocol_covers(a: Protocol, b: Protocol) -> bool {
    match a {
        Protocol::Any => true,
        Protocol::TcpUdp => matches!(b, Protocol::Tcp | Protocol::Udp | Protocol::TcpUdp),
        _ => a == b,
    }
}

pub fn protocol_overlaps(a: Protocol, b: Protocol) -> bool {
    protocol_covers(a, b) || protocol_covers(b, a)
}

fn profile_covers(a: Profile, b: Profile) -> bool {
    a == Profile::All || a == b
}

/// Profiles overlap when either is All or they are equal. (Conflict
/// detection needs overlap, not coverage: a Home rule and an
/// All-profiles rule do collide on Home.)
fn profile_overlaps(a: Profile, b: Profile) -> bool {
    a == Profile::All || b == Profile::All || a == b
}

/// Scope coverage, deliberately conservative: a port rule only covers
/// port rules, an app rule only covers the same app. Cross-scope
/// coverage (app rule vs port rule) depends on which process owns a
/// socket, which a static list cannot know, so it is never claimed.
/// App identity: exact, except Windows Defender rules where
/// paths are case-insensitive. Case-folding on Linux would
/// claim `/Bin/App` shadows the distinct `/bin/app`.
fn same_app(a: &Rule, b: &Rule, x: &str, y: &str) -> bool {
    if a.backend == Backend::WindowsDefender && b.backend == Backend::WindowsDefender {
        x.eq_ignore_ascii_case(y)
    } else {
        x == y
    }
}

fn scope_covers(a: &Rule, b: &Rule) -> bool {
    match (&a.app, &b.app) {
        (Some(x), Some(y)) => same_app(a, b, x, y),
        (None, None) => match (a.ports, b.ports) {
            (Some((a1, a2)), Some((b1, b2))) => a1 <= b1 && b2 <= a2,
            (None, _) => true,
            (Some(_), None) => false,
        },
        _ => false,
    }
}

fn scope_overlaps(a: &Rule, b: &Rule) -> bool {
    match (&a.app, &b.app) {
        (Some(x), Some(y)) => same_app(a, b, x, y),
        (None, None) => match (a.ports, b.ports) {
            (Some((a1, a2)), Some((b1, b2))) => a1 <= b2 && b1 <= a2,
            _ => true,
        },
        _ => false,
    }
}

/// A rule whose scope fields are mutually coherent and
/// representable. Incoherent rules (port 0, backwards range,
/// app+port, ICMP ports, invalid remote, no backend) match no
/// well-defined packet set, so they neither cover nor are covered.
fn coherent_rule(r: &Rule) -> bool {
    r.backend != Backend::None
        && !(r.app.is_some() && r.ports.is_some())
        && r.ports.is_none_or(|(a, b)| a >= 1 && a <= b)
        && !(r.protocol == Protocol::Icmp && r.ports.is_some())
        && r.app.as_deref().is_none_or(|app| {
            !app.is_empty()
                && app.trim() == app
                && !app.chars().any(|c| c.is_control() || c == '"')
                && !crate::has_identity_format_char(app)
        })
        && r.remote.as_deref().is_none_or(crate::valid_remote)
}

/// True when every packet `b` could match is already matched by `a`
/// (assuming `a` comes first). Direction must be identical: an inbound
/// rule never shadows an outbound one. Disabled and non-terminal
/// (`Log`) rules cover nothing.
pub fn rule_covers(a: &Rule, b: &Rule) -> bool {
    // Different backends are different enforcement planes.
    a.enabled
        && b.enabled
        && a.action != Action::Log
        && coherent_rule(a)
        && coherent_rule(b)
        && a.backend == b.backend
        && a.direction == b.direction
        && profile_covers(a.profile, b.profile)
        && protocol_covers(a.protocol, b.protocol)
        && scope_covers(a, b)
        && remote_contains(a.remote.as_deref(), b.remote.as_deref())
}

fn same_scope(a: &Rule, b: &Rule) -> bool {
    a.direction == b.direction
        && a.profile == b.profile
        && a.protocol == b.protocol
        && a.ports == b.ports
        && match (&a.app, &b.app) {
            (Some(x), Some(y)) => same_app(a, b, x, y),
            (None, None) => true,
            _ => false,
        }
        && match (&a.remote, &b.remote) {
            (Some(x), Some(y)) => {
                canonical_remote(x).is_some() && canonical_remote(x) == canonical_remote(y)
            }
            (None, None) => true,
            _ => false,
        }
}

// ------------------------------------------------------------ findings

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// Identical scope and verdict as an earlier enabled rule.
    Duplicate,
    /// Fully covered by an earlier rule with the same verdict:
    /// unreachable, but harmless.
    Redundant,
    /// Fully covered by an earlier rule with a different verdict:
    /// this rule can never take effect. Usually a mistake.
    Shadowed,
    /// Partially overlaps an earlier rule with a different verdict:
    /// the outcome depends on order for the overlapping traffic.
    Conflict,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            FindingKind::Duplicate => "Duplicate",
            FindingKind::Redundant => "Redundant",
            FindingKind::Shadowed => "Shadowed (never applies)",
            FindingKind::Conflict => "Order-dependent conflict",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleFinding {
    pub kind: FindingKind,
    /// Index of the earlier rule.
    pub earlier: usize,
    /// Index of the affected later rule.
    pub later: usize,
    pub message: String,
}

/// Pairwise analysis is inherently O(n^2); cap the work so a hostile
/// or merely huge ruleset cannot make analysis (called per UI frame)
/// unbounded. Rules past the cap are not analysed — callers that
/// surface findings must say so (see `bundle::analyze`).
pub const MAX_ANALYZE_RULES: usize = 4096;

/// Parsed remote scope: `None` = any, `Some(None)` = unparsable
/// (contains/overlaps nothing), `Some(Some(net))` = a network.
/// Precomputed once per rule so the pairwise loop never re-parses
/// CIDR strings O(n^2) times.
type ParsedRemote = Option<Option<(IpAddr, u8)>>;

fn contains_parsed(outer: ParsedRemote, inner: ParsedRemote) -> bool {
    let Some(outer) = outer else { return true };
    let Some(inner) = inner else { return false };
    let (Some((onet, opfx)), Some((inet, ipfx))) = (outer, inner) else {
        return false;
    };
    onet.is_ipv4() == inet.is_ipv4() && opfx <= ipfx && mask_ip(inet, opfx) == onet
}

/// Analyse an ordered rule list (first match wins, as in ufw/nft/
/// iptables/netsh). Disabled rules neither shadow nor are reported.
/// `Log` rules are non-terminal, so they never shadow anything.
/// At most one finding is reported per later rule (the earliest
/// covering rule wins; conflicts are only reported when nothing
/// fully covers the rule). At most [`MAX_ANALYZE_RULES`] rules are
/// analysed.
pub fn analyze_rules(rules: &[Rule]) -> Vec<RuleFinding> {
    let rules = &rules[..rules.len().min(MAX_ANALYZE_RULES)];
    let parsed: Vec<ParsedRemote> = rules
        .iter()
        .map(|r| r.remote.as_deref().map(parse_network))
        .collect();
    let mut findings = Vec::new();
    for (j, later) in rules.iter().enumerate() {
        if !later.enabled || !coherent_rule(later) {
            continue;
        }
        let mut conflict: Option<RuleFinding> = None;
        let mut covered = false;
        for (i, earlier) in rules.iter().enumerate().take(j) {
            if !earlier.enabled || earlier.action == Action::Log || !coherent_rule(earlier) {
                continue;
            }
            if earlier.backend == later.backend
                && earlier.direction == later.direction
                && profile_covers(earlier.profile, later.profile)
                && protocol_covers(earlier.protocol, later.protocol)
                && scope_covers(earlier, later)
                && contains_parsed(parsed[i], parsed[j])
            {
                let kind = if earlier.action == later.action {
                    if same_scope(earlier, later) {
                        FindingKind::Duplicate
                    } else {
                        FindingKind::Redundant
                    }
                } else {
                    FindingKind::Shadowed
                };
                findings.push(RuleFinding {
                    kind,
                    earlier: i,
                    later: j,
                    message: format!(
                        "'{}' ({}) is {} by earlier rule '{}' ({}): {}",
                        later.name,
                        later.action.label(),
                        match kind {
                            FindingKind::Duplicate => "a duplicate of",
                            FindingKind::Redundant => "already covered by",
                            _ => "shadowed",
                        },
                        earlier.name,
                        earlier.action.label(),
                        match kind {
                            FindingKind::Shadowed =>
                                "it can never take effect; move it above or remove it",
                            _ => "removing it changes nothing",
                        },
                    ),
                });
                covered = true;
                break;
            }
            if conflict.is_none()
                && earlier.action != later.action
                && earlier.backend == later.backend
                && earlier.direction == later.direction
                && profile_overlaps(earlier.profile, later.profile)
                && protocol_overlaps(earlier.protocol, later.protocol)
                && scope_overlaps(earlier, later)
                && (contains_parsed(parsed[i], parsed[j]) || contains_parsed(parsed[j], parsed[i]))
            {
                conflict = Some(RuleFinding {
                    kind: FindingKind::Conflict,
                    earlier: i,
                    later: j,
                    message: format!(
                        "'{}' ({}) partially overlaps earlier '{}' ({}); \
                         overlapping traffic follows the earlier rule",
                        later.name,
                        later.action.label(),
                        earlier.name,
                        earlier.action.label(),
                    ),
                });
            }
        }
        if !covered {
            if let Some(f) = conflict {
                findings.push(f);
            }
        }
    }
    findings
}

// ------------------------------------------------------------ evaluation

/// A packet/flow to test against a rule list ("would this be allowed?").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub direction: Direction,
    /// Concrete protocol: Tcp, Udp or Icmp (TcpUdp/Any never match).
    pub protocol: Protocol,
    pub port: Option<u16>,
    pub remote: Option<IpAddr>,
    pub profile: Profile,
}

/// First enabled, terminal rule matching `packet`, in list order.
/// App-scoped rules never match here: a packet alone does not say
/// which process owns it, and guessing would be dishonest.
/// `Log` rules are skipped (non-terminal). `None` means no rule
/// matched and the profile default policy decides.
pub fn effective_rule<'a>(rules: &'a [Rule], packet: &Packet) -> Option<&'a Rule> {
    if !matches!(
        packet.protocol,
        Protocol::Tcp | Protocol::Udp | Protocol::Icmp
    ) {
        return None; // a real packet has one concrete protocol
    }
    if packet.profile == Profile::All || packet.port == Some(0) {
        // Profile::All is a rule scope, not a concrete packet
        // profile, and port 0 is not a real packet port.
        return None;
    }
    // ICMP has no port; a TCP/UDP packet always has one. An
    // incoherent packet has no well-defined verdict.
    match packet.protocol {
        Protocol::Icmp if packet.port.is_some() => return None,
        Protocol::Tcp | Protocol::Udp if packet.port.is_none() => return None,
        _ => {}
    }
    // A mixed-backend list is two enforcement planes; there is no
    // single first-match verdict across them.
    let mut plane: Option<Backend> = None;
    for r in rules
        .iter()
        .filter(|r| r.enabled && r.action != Action::Log && r.app.is_none())
    {
        match plane {
            None => plane = Some(r.backend),
            Some(b) if b != r.backend => return None,
            _ => {}
        }
    }
    rules.iter().find(|r| {
        r.enabled
            && coherent_rule(r)
            && r.action != Action::Log
            && r.app.is_none()
            && r.direction == packet.direction
            && profile_covers(r.profile, packet.profile)
            && protocol_covers(r.protocol, packet.protocol)
            && match (r.ports, packet.port) {
                (Some((a, b)), Some(p)) => a <= p && p <= b,
                (Some(_), None) => false,
                (None, _) => true,
            }
            && match packet.remote {
                Some(ip) => remote_contains_ip(r.remote.as_deref(), ip),
                None => r.remote.is_none(),
            }
    })
}

// ------------------------------------------------------------ ordering

/// Move the rule at `from` to position `to` in the local list.
/// This is list editing only: it does not touch the OS firewall,
/// and backends that support reorder still need a privileged,
/// confirmed apply step before the new order means anything.
pub fn move_rule(rules: &mut Vec<Rule>, from: usize, to: usize) -> Result<(), String> {
    if from >= rules.len() || to >= rules.len() {
        return Err(format!(
            "cannot move rule {from} to {to}: list has {} rules",
            rules.len()
        ));
    }
    if from == to {
        return Ok(());
    }
    let rule = rules.remove(from);
    rules.insert(to, rule);
    Ok(())
}

// ------------------------------------------------------------ JSON import

/// Minimal JSON value reader for exactly the shape [`crate::rule_to_json`]
/// emits (flat object, string/bool/null/[u16,u16] values). Not a
/// general JSON parser; anything outside that shape is an error.
struct JsonReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonReader<'a> {
    fn ws(&mut self) {
        // JSON whitespace only: is_ascii_whitespace also
        // admits form feed, which is not JSON.
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.bytes.get(self.pos).copied()
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", b as char, self.pos))
        }
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or("unterminated JSON string")?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("short \\u escape")?;
                            let hex = std::str::from_utf8(hex).map_err(|_| "bad \\u escape")?;
                            let code =
                                u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape")?;
                            self.pos += 4;
                            if (0xD800..0xDC00).contains(&code) {
                                // High surrogate: a low-surrogate
                                // \u escape must follow.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("lone high surrogate in \\u escape".into());
                                }
                                let hex2 = self
                                    .bytes
                                    .get(self.pos + 2..self.pos + 6)
                                    .ok_or("short \\u escape")?;
                                let hex2 =
                                    std::str::from_utf8(hex2).map_err(|_| "bad \\u escape")?;
                                let low =
                                    u32::from_str_radix(hex2, 16).map_err(|_| "bad \\u escape")?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err("bad low surrogate in \\u escape".into());
                                }
                                self.pos += 6;
                                let c = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                out.push(char::from_u32(c).ok_or("bad \\u code point")?);
                            } else {
                                out.push(char::from_u32(code).ok_or("bad \\u code point")?);
                            }
                        }
                        _ => return Err("unknown JSON escape".into()),
                    }
                }
                b if b < 0x20 => return Err("raw control character in JSON string".into()),
                _ => {
                    // Reassemble UTF-8: copy the full char.
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    let s = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
    }
    fn literal(&mut self, lit: &str) -> Result<(), String> {
        self.ws();
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected {lit} at byte {}", self.pos))
        }
    }
    fn number(&mut self) -> Result<u32, String> {
        self.ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(format!("expected number at byte {start}"));
        }
        if self.pos - start > 1 && self.bytes[start] == b'0' {
            return Err("leading zeros are not valid JSON numbers".into());
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .parse()
            .map_err(|_| "number out of range".to_string())
    }
}

fn backend_from_label(s: &str) -> Option<Backend> {
    match s {
        "ufw" => Some(Backend::Ufw),
        "nftables" => Some(Backend::Nftables),
        "iptables" => Some(Backend::Iptables),
        "Windows Defender Firewall" => Some(Backend::WindowsDefender),
        "macOS pf" => Some(Backend::MacPf),
        "none detected" => Some(Backend::None),
        _ => None,
    }
}

/// Import one rule from [`crate::rule_to_json`] output. The imported
/// rule is validated with [`Rule::validate`]; backend handles/numbers
/// are not part of the JSON shape and come back as `None`, so an
/// imported rule is a new-rule template, never a claim about an
/// existing OS rule.
pub fn rule_from_json(text: &str) -> Result<Rule, String> {
    if text.len() > 64 * 1024 {
        return Err("rule JSON exceeds 64 KiB limit".into());
    }
    let mut r = JsonReader {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let mut id = None;
    let mut name = None;
    let mut enabled = None;
    let mut action = None;
    let mut direction = None;
    let mut protocol = None;
    let mut ports = None;
    let mut app = None;
    let mut remote = None;
    let mut profile = None;
    let mut backend = None;
    // Fields whose value may legitimately be null still must be
    // present: a truncated import must not default to an enabled,
    // all-profiles rule.
    let (mut seen_ports, mut seen_app, mut seen_remote) = (false, false, false);

    r.expect(b'{')?;
    if r.peek() == Some(b'}') {
        r.pos += 1;
    } else {
        let mut seen: Vec<String> = Vec::new();
        loop {
            let key = r.string()?;
            // Duplicate keys must never silently overwrite (a second
            // "action" flipping Allow->Block is exactly the attack).
            if seen.contains(&key) {
                return Err(format!("duplicate rule field {key:?}"));
            }
            seen.push(key.clone());
            r.expect(b':')?;
            match key.as_str() {
                "id" => id = Some(r.string()?),
                "name" => name = Some(r.string()?),
                "enabled" => {
                    if r.literal("true").is_ok() {
                        enabled = Some(true);
                    } else {
                        r.literal("false")?;
                        enabled = Some(false);
                    }
                }
                "action" => {
                    action = Some(match r.string()?.as_str() {
                        "Allow" => Action::Allow,
                        "Block" => Action::Block,
                        "Limit" => Action::Limit,
                        "Log" => Action::Log,
                        other => return Err(format!("unknown action {other:?}")),
                    })
                }
                "direction" => {
                    direction = Some(match r.string()?.as_str() {
                        "Inbound" => Direction::Inbound,
                        "Outbound" => Direction::Outbound,
                        "Forward" => Direction::Forward,
                        other => return Err(format!("unknown direction {other:?}")),
                    })
                }
                "protocol" => {
                    // Inverse of rule_to_json: exact label spellings
                    // only, like every other field. Protocol::parse
                    // leniency (padded/lowercase/aliases) is for
                    // backend tokens, not this JSON shape.
                    let s = r.string()?;
                    protocol = Some(match s.as_str() {
                        "TCP" => Protocol::Tcp,
                        "UDP" => Protocol::Udp,
                        "TCP+UDP" => Protocol::TcpUdp,
                        "ICMP" => Protocol::Icmp,
                        "Any" => Protocol::Any,
                        _ => return Err(format!("unknown protocol {s:?}")),
                    });
                }
                "ports" => {
                    seen_ports = true;
                    if r.literal("null").is_err() {
                        r.expect(b'[')?;
                        let a = r.number()?;
                        r.expect(b',')?;
                        let b = r.number()?;
                        r.expect(b']')?;
                        let conv =
                            |n: u32| u16::try_from(n).map_err(|_| format!("port {n} out of range"));
                        ports = Some((conv(a)?, conv(b)?));
                    }
                }
                "app" => {
                    seen_app = true;
                    if r.literal("null").is_err() {
                        app = Some(r.string()?);
                    }
                }
                "remote" => {
                    seen_remote = true;
                    if r.literal("null").is_err() {
                        remote = Some(r.string()?);
                    }
                }
                "profile" => {
                    profile = Some(match r.string()?.as_str() {
                        "Home" => Profile::Home,
                        "Public" => Profile::Public,
                        // Exact Profile::label() only, like
                        // protocol: the "All" alias is not
                        // the shape rule_to_json emits.
                        "All profiles" => Profile::All,
                        other => return Err(format!("unknown profile {other:?}")),
                    })
                }
                "backend" => {
                    let s = r.string()?;
                    backend = Some(
                        backend_from_label(&s).ok_or_else(|| format!("unknown backend {s:?}"))?,
                    );
                }
                other => return Err(format!("unknown rule field {other:?}")),
            }
            match r.peek() {
                Some(b',') => r.pos += 1,
                Some(b'}') => {
                    r.pos += 1;
                    break;
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", r.pos)),
            }
        }
    }
    if r.peek().is_some() {
        return Err("trailing data after rule JSON".into());
    }
    if let Some(id) = &id {
        if id.is_empty()
            || id.trim() != id.as_str()
            || id.len() > 256
            || id.chars().any(|c| c.is_control())
            || crate::has_identity_format_char(id)
        {
            return Err(
                "rule id is empty, padded, too long, or contains control/format characters".into(),
            );
        }
    }
    if !(seen_ports && seen_app && seen_remote) {
        return Err("rule JSON is missing ports/app/remote fields".into());
    }
    let name = name.ok_or("rule JSON has no name")?;
    let rule = Rule {
        id: id.ok_or("rule JSON has no id")?,
        name,
        enabled: enabled.ok_or("rule JSON has no enabled field")?,
        action: action.ok_or("rule JSON has no action")?,
        direction: direction.ok_or("rule JSON has no direction")?,
        protocol: protocol.ok_or("rule JSON has no protocol")?,
        ports,
        app,
        remote,
        profile: profile.ok_or("rule JSON has no profile")?,
        backend: match backend.ok_or("rule JSON has no backend")? {
            Backend::None => return Err("rule JSON backend is none detected".into()),
            b => b,
        },
        handle: None,
        number: None,
        raw: String::new(),
    };
    rule.validate().map_err(|errs| errs.join("; "))?;
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule_to_json;

    fn port_rule(name: &str, action: Action, ports: (u16, u16)) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            ports,
            Profile::All,
            Backend::Ufw,
        )
    }

    #[test]
    fn port_specs() {
        assert_eq!(parse_port_spec("443"), Ok((443, 443)));
        assert_eq!(parse_port_spec(" 8000-8010 "), Ok((8000, 8010)));
        assert!(parse_port_spec("0").is_err());
        assert!(parse_port_spec("65536").is_err());
        assert!(parse_port_spec("90-80").is_err());
        assert!(parse_port_spec("80; rm -rf /").is_err());
        assert!(parse_port_spec("").is_err());
        assert_eq!(
            parse_port_list("443,80,8000-8010").unwrap(),
            vec![(80, 80), (443, 443), (8000, 8010)]
        );
        assert!(parse_port_list("80-90,85").is_err());
    }

    #[test]
    fn cidr_containment_and_canonical() {
        assert!(remote_contains(
            Some("192.168.0.0/16"),
            Some("192.168.1.0/24")
        ));
        assert!(!remote_contains(
            Some("192.168.1.0/24"),
            Some("192.168.0.0/16")
        ));
        assert!(remote_contains(None, Some("10.0.0.1")));
        assert!(!remote_contains(Some("10.0.0.0/8"), None));
        assert!(remote_contains(
            Some("2001:db8::/32"),
            Some("2001:db8:1::1")
        ));
        assert!(!remote_contains(Some("0.0.0.0/0"), Some("::1")));
        assert_eq!(
            canonical_remote("192.168.1.77/24").as_deref(),
            Some("192.168.1.0/24")
        );
        assert!(is_canonical_remote("192.168.1.0/24"));
        assert!(!is_canonical_remote("192.168.1.77/24"));
        assert_eq!(canonical_remote("not-an-ip"), None);
    }

    #[test]
    fn shadowed_redundant_duplicate_conflict() {
        let rules = vec![
            port_rule("allow-web", Action::Allow, (80, 443)),
            port_rule("block-https", Action::Block, (443, 443)), // shadowed
            port_rule("allow-http", Action::Allow, (80, 80)),    // redundant
            port_rule("allow-web-2", Action::Allow, (80, 443)),  // duplicate
            port_rule("block-part", Action::Block, (400, 500)),  // conflict
        ];
        let f = analyze_rules(&rules);
        let kinds: Vec<(usize, FindingKind)> = f.iter().map(|x| (x.later, x.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                (1, FindingKind::Shadowed),
                (2, FindingKind::Redundant),
                (3, FindingKind::Duplicate),
                (4, FindingKind::Conflict),
            ]
        );
    }

    #[test]
    fn disabled_and_log_rules_do_not_shadow() {
        let mut off = port_rule("off-block", Action::Block, (1, 65535));
        off.enabled = false;
        let log = port_rule("log-all", Action::Log, (1, 65535));
        let allow = port_rule("allow-ssh", Action::Allow, (22, 22));
        assert!(analyze_rules(&[off, log, allow]).is_empty());
    }

    #[test]
    fn direction_and_profile_scope_coverage() {
        let mut out = port_rule("out-block", Action::Block, (1, 65535));
        out.direction = Direction::Outbound;
        let allow = port_rule("allow-ssh", Action::Allow, (22, 22));
        assert!(analyze_rules(&[out, allow.clone()]).is_empty());

        let mut home = port_rule("home-allow", Action::Allow, (1, 65535));
        home.profile = Profile::Home;
        let mut public_block = port_rule("public-block", Action::Block, (22, 22));
        public_block.profile = Profile::Public;
        assert!(analyze_rules(&[home, public_block]).is_empty());
    }

    #[test]
    fn proof48_app_scope_case_sensitive_off_windows() {
        let mut a = Rule::new_app(
            "a",
            Action::Block,
            Direction::Inbound,
            "/Bin/App",
            Profile::All,
            Backend::Ufw,
        );
        let mut b = Rule::new_app(
            "b",
            Action::Allow,
            Direction::Inbound,
            "/bin/app",
            Profile::All,
            Backend::Ufw,
        );
        assert!(!rule_covers(&a, &b), "distinct Linux paths must not shadow");
        a.backend = Backend::WindowsDefender;
        b.backend = Backend::WindowsDefender;
        a.app = Some("C:\\Bin\\App.exe".into());
        b.app = Some("c:\\bin\\app.exe".into());
        assert!(rule_covers(&a, &b), "Windows paths are case-insensitive");
    }

    #[test]
    fn effective_rule_first_match() {
        let mut lan = port_rule("lan-ssh", Action::Allow, (22, 22));
        lan.remote = Some("192.168.0.0/16".into());
        let block = port_rule("block-ssh", Action::Block, (22, 22));
        let rules = vec![lan, block];
        let pkt = |ip: &str| Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: Some(22),
            remote: Some(ip.parse().unwrap()),
            profile: Profile::Home,
        };
        assert_eq!(
            effective_rule(&rules, &pkt("192.168.1.5")).unwrap().name,
            "lan-ssh"
        );
        assert_eq!(
            effective_rule(&rules, &pkt("203.0.113.9")).unwrap().name,
            "block-ssh"
        );
        let udp = Packet {
            protocol: Protocol::Udp,
            ..pkt("192.168.1.5")
        };
        assert!(effective_rule(&rules, &udp).is_none());
    }

    #[test]
    fn move_rule_reorders_locally() {
        let mut rules = vec![
            port_rule("a", Action::Allow, (80, 80)),
            port_rule("b", Action::Block, (81, 81)),
            port_rule("c", Action::Allow, (82, 82)),
        ];
        move_rule(&mut rules, 2, 0).unwrap();
        let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["c", "a", "b"]);
        assert!(move_rule(&mut rules, 0, 9).is_err());
    }

    #[test]
    fn json_round_trip_port_and_app_rules() {
        let mut r = port_rule("allow-https", Action::Allow, (443, 443));
        r.remote = Some("192.168.0.0/16".into());
        r.profile = Profile::Home;
        let back = rule_from_json(&rule_to_json(&r)).unwrap();
        assert_eq!(back.name, r.name);
        assert_eq!(back.ports, r.ports);
        assert_eq!(back.remote, r.remote);
        assert_eq!(back.profile, Profile::Home);
        assert_eq!(back.backend, Backend::Ufw);
        assert_eq!(back.handle, None);

        let app = Rule::new_app(
            "browser",
            Action::Allow,
            Direction::Outbound,
            "/usr/bin/firefox",
            Profile::All,
            Backend::WindowsDefender,
        );
        let back = rule_from_json(&rule_to_json(&app)).unwrap();
        assert_eq!(back.app.as_deref(), Some("/usr/bin/firefox"));
        assert_eq!(back.backend, Backend::WindowsDefender);
    }

    #[test]
    fn json_import_rejects_junk_and_invalid_rules() {
        assert!(rule_from_json("not json").is_err());
        assert!(rule_from_json("{}").is_err());
        assert!(rule_from_json(
            r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[0,0],"app":null,"remote":null}"#
        )
        .is_err());
        assert!(rule_from_json(
            r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"app":null,"remote":"999.1.1.1"}"#
        )
        .is_err());
        assert!(rule_from_json(
            r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"evil":1}"#
        )
        .is_err());
    }

    #[test]
    fn hostile_port_and_network_parsing() {
        for bad in ["0443", "+443", "443-0444", "0x1bb"] {
            assert!(parse_port_spec(bad).is_err(), "{bad:?}");
        }
        let huge = "9".repeat(100_000);
        let err = parse_port_spec(&huge).unwrap_err();
        assert!(err.len() < 120, "error echoes hostile input: {}", err.len());
        let many = (1..=2000)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            parse_port_list(&many).is_err(),
            "unbounded port list accepted"
        );
        assert!(parse_port_list("80,80").is_err());
        for bad in ["10.0.0.0/+24", "10.0.0.0/024", "10.0.0.0/24x"] {
            assert_eq!(parse_network(bad), None, "{bad:?}");
        }
    }
    #[test]
    fn hostile_conflict_profile_overlap_and_packet_proto() {
        let mut earlier = port_rule("home-allow", Action::Allow, (80, 90));
        earlier.profile = Profile::Home;
        let later = port_rule("block-part", Action::Block, (85, 100));
        let f = analyze_rules(&[earlier, later]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Conflict);
        let rules = vec![port_rule("web", Action::Allow, (80, 80))];
        let pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::TcpUdp,
            port: Some(80),
            remote: None,
            profile: Profile::All,
        };
        assert!(
            effective_rule(&rules, &pkt).is_none(),
            "non-concrete packet protocol matched"
        );
    }
    #[test]
    fn hostile_json_duplicates_controls_and_surrogates() {
        assert!(rule_from_json(r#"{"name":"x","action":"Allow","action":"Block","direction":"Inbound","protocol":"TCP","ports":[80,80]}"#).is_err());
        assert!(rule_from_json(r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"ports":null}"#).is_err());
        assert!(rule_from_json(r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[080,80]}"#).is_err());
        let bad = format!("{{\"name\":\"x\",\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"Any\",\"app\":\"/bin/a{}b\"}}", '\u{1}');
        assert!(rule_from_json(&bad).is_err());
        assert!(rule_from_json(r#"{"id":"a\nb","name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80]}"#).is_err());
        let r = rule_from_json(r#"{"id":"i","name":"x","enabled":true,"action":"Allow","direction":"Inbound","protocol":"Any","ports":null,"app":"/bin/\ud83d\ude00","remote":null,"profile":"All profiles","backend":"ufw"}"#).unwrap();
        assert_eq!(r.app.as_deref(), Some("/bin/\u{1f600}"));
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_truncated_rule_json_does_not_default_enabled_all_profiles() {
        // Missing enabled/profile/backend/ports/app/remote must not
        // silently become an enabled, all-profiles rule.
        let truncated = r#"{"name":"x","action":"Allow","direction":"Inbound","protocol":"TCP"}"#;
        assert!(rule_from_json(truncated).is_err());
        let no_enabled = r#"{"id":"i","name":"x","action":"Allow","direction":"Inbound","protocol":"TCP","ports":[80,80],"app":null,"remote":null,"profile":"Home","backend":"ufw"}"#;
        assert!(rule_from_json(no_enabled).is_err());
    }
}

#[cfg(test)]
mod proof58_tests {
    use super::*;

    fn rule(name: &str, action: Action, backend: Backend) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            backend,
        )
    }

    #[test]
    fn proof58_canonical_remote_whitespace_not_canonical() {
        // Padded text is not the canonical spelling, even though the
        // lenient network parser trims before parsing.
        assert!(!is_canonical_remote(" 192.168.1.0/24"));
        assert!(!is_canonical_remote("192.168.1.0/24 "));
        assert!(!is_canonical_remote("\t192.168.1.1\n"));
        assert!(is_canonical_remote("192.168.1.0/24"));
    }

    #[test]
    fn proof58_effective_rule_nonconcrete_packet() {
        let mut home = rule("home-web", Action::Allow, Backend::Ufw);
        home.profile = Profile::Home;
        home.ports = Some((0, 80));
        let rules = vec![home];
        // Profile::All is a rule scope, not a concrete packet profile:
        // a Home-only rule must not decide an "all profiles" packet.
        let pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: Some(80),
            remote: None,
            profile: Profile::All,
        };
        assert!(effective_rule(&rules, &pkt).is_none());
        // Port 0 is not a real packet port.
        let pkt = Packet {
            profile: Profile::Home,
            port: Some(0),
            ..pkt
        };
        assert!(effective_rule(&rules, &pkt).is_none());
    }

    #[test]
    fn proof58_cross_backend_rules_do_not_shadow() {
        // Different backends are different enforcement planes: a ufw
        // allow does not make an nftables block unreachable.
        let a = rule("ufw-allow", Action::Allow, Backend::Ufw);
        let b = rule("nft-block", Action::Block, Backend::Nftables);
        assert!(!rule_covers(&a, &b));
        assert!(analyze_rules(&[a, b]).is_empty());
    }
}

#[cfg(test)]
mod proof74_tests {
    use super::*;

    fn rule(name: &str, action: Action, backend: Backend) -> Rule {
        Rule::new_port(
            name,
            action,
            Direction::Inbound,
            Protocol::Tcp,
            (80, 80),
            Profile::All,
            backend,
        )
    }

    #[test]
    fn proof74_padded_network_and_internal_port_space_refused() {
        // Trim leniency must not canonicalise padded backend text
        // into a trusted remote, nor accept spaced port ranges.
        assert_eq!(parse_network(" 192.168.1.0/24"), None);
        assert_eq!(parse_network("192.168.1.0/24\n"), None);
        assert_eq!(canonical_remote("\t192.168.1.1"), None);
        assert!(parse_port_spec("8000 - 8010").is_err());
        assert!(parse_port_spec("80\u{200b}").is_err());
        assert_eq!(parse_port_spec(" 443 "), Ok((443, 443)));
    }

    #[test]
    fn proof74_disabled_log_and_incoherent_rules_do_not_cover() {
        let later = rule("later", Action::Block, Backend::Ufw);
        let mut earlier = rule("earlier", Action::Allow, Backend::Ufw);
        earlier.enabled = false;
        assert!(!rule_covers(&earlier, &later), "disabled rule covers");
        earlier.enabled = true;
        earlier.action = Action::Log;
        assert!(!rule_covers(&earlier, &later), "non-terminal Log covers");
        earlier.action = Action::Allow;
        earlier.ports = Some((0, 80));
        assert!(!rule_covers(&earlier, &later), "port 0 scope covers");
        earlier.ports = Some((80, 80));
        earlier.app = Some("/bin/app".into());
        assert!(!rule_covers(&earlier, &later), "app+port scope covers");
        earlier.app = None;
        earlier.backend = Backend::None;
        let mut later_none = later.clone();
        later_none.backend = Backend::None;
        assert!(!rule_covers(&earlier, &later_none), "backend-less covers");
        // Analysis must not report an incoherent later rule as
        // shadowed, nor let an incoherent earlier rule shadow.
        let mut bad_later = rule("bad", Action::Block, Backend::Ufw);
        bad_later.ports = Some((90, 80));
        assert!(analyze_rules(&[rule("a", Action::Allow, Backend::Ufw), bad_later]).is_empty());
    }

    #[test]
    fn proof74_effective_rule_packet_and_plane_coherence() {
        let rules = vec![rule("web", Action::Allow, Backend::Ufw)];
        let pkt = |protocol, port| Packet {
            direction: Direction::Inbound,
            protocol,
            port,
            remote: None,
            profile: Profile::Home,
        };
        // ICMP has no port; TCP/UDP packets always have one.
        assert!(effective_rule(&rules, &pkt(Protocol::Icmp, Some(80))).is_none());
        assert!(effective_rule(&rules, &pkt(Protocol::Tcp, None)).is_none());
        assert!(effective_rule(&rules, &pkt(Protocol::Tcp, Some(80))).is_some());
        // A mixed-backend list is two enforcement planes: no single
        // first-match verdict is representable.
        let mixed = vec![
            rule("ufw-web", Action::Allow, Backend::Ufw),
            rule("nft-web", Action::Block, Backend::Nftables),
        ];
        assert!(effective_rule(&mixed, &pkt(Protocol::Tcp, Some(80))).is_none());
    }

    #[test]
    fn proof74_json_import_identity_and_backend_coherence() {
        let base = |id: &str, backend: &str| {
            format!(
                "{{\"id\":\"{id}\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":null,\"profile\":\"All profiles\",\"backend\":\"{backend}\"}}"
            )
        };
        assert!(
            rule_from_json(&base("", "ufw")).is_err(),
            "empty id imported"
        );
        assert!(
            rule_from_json(&base(" x ", "ufw")).is_err(),
            "padded id imported"
        );
        assert!(
            rule_from_json(&base("x\\u202e", "ufw")).is_err(),
            "bidi id imported"
        );
        assert!(
            rule_from_json(&base("x", "none detected")).is_err(),
            "backend-less rule imported as a template"
        );
        assert!(rule_from_json(&base("x", "ufw")).is_ok());
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_rule_json_protocol_canonical_label_only() {
        // rule_from_json is the inverse of rule_to_json, whose
        // protocol spellings are the labels; padded/lowercase/
        // alias spellings are not that shape (every other field
        // already requires its exact label).
        let base = |proto: &str| {
            // ICMP has no ports; scope it by app instead.
            let (ports, app) = if proto == "ICMP" {
                ("null", "\"/usr/bin/ping\"")
            } else {
                ("[80,80]", "null")
            };
            format!(
                "{{\"id\":\"x\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"{proto}\",\"ports\":{ports},\"app\":{app},\"remote\":null,\"profile\":\"All profiles\",\"backend\":\"ufw\"}}"
            )
        };
        for bad in [" tcp ", "tcp", "both", "all", "TCP/UDP", "icmpv6"] {
            assert!(rule_from_json(&base(bad)).is_err(), "{bad:?} imported");
        }
        for good in ["TCP", "UDP", "TCP+UDP", "ICMP", "Any"] {
            assert!(rule_from_json(&base(good)).is_ok(), "{good:?} refused");
        }
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_rule_json_profile_label_and_json_whitespace_exact() {
        // rule_to_json emits Profile::label() ("All profiles");
        // the "All" alias is not that shape. Form feed is not
        // JSON whitespace (space/tab/LF/CR only), so a document
        // padded with it is not JSON this importer may accept.
        let base = |profile: &str| {
            format!(
                "{{\"id\":\"x\",\"name\":\"x\",\"enabled\":true,\"action\":\"Allow\",\"direction\":\"Inbound\",\"protocol\":\"TCP\",\"ports\":[80,80],\"app\":null,\"remote\":null,\"profile\":\"{profile}\",\"backend\":\"ufw\"}}"
            )
        };
        assert!(rule_from_json(&base("All profiles")).is_ok());
        assert!(
            rule_from_json(&base("All")).is_err(),
            "alias profile imported"
        );
        let ff = format!("\u{c}{}", base("All profiles"));
        assert!(
            rule_from_json(&ff).is_err(),
            "form-feed padded JSON imported"
        );
        let pretty = format!("  {}\n", base("All profiles"));
        assert!(rule_from_json(&pretty).is_ok());
    }
}
