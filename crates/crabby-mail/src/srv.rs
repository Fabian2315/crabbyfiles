//! RFC 6186 SRV autodiscovery over a pure-Rust DNS wire
//! client (Leap-26). The foundation has no DNS resolver, so
//! this module speaks DNS itself: one UDP query per SRV name
//! to the system-configured resolver (`/etc/resolv.conf` on
//! Unix; a named refusal elsewhere rather than a guessed
//! public resolver), bounded parsing with compression-pointer
//! loop protection, transaction-id and question validation,
//! and no credential or address local-part ever sent - only
//! the `_imaps._tcp.<domain>` style name leaves the machine.
//!
//! Honest limits: UDP only (a truncated TC response is a
//! named refusal, not a silent TCP retry), no DNSSEC
//! validation (answers are unauthenticated DNS, exactly like
//! every other mail client's SRV lookup; the GUI shows the
//! resulting hosts for confirmation before saving), and
//! target `.` means "service not offered" per RFC 2782.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

pub const MAX_SRV_ANSWERS: usize = 32;
pub const MAX_DNS_PACKET: usize = 4096;
const TYPE_SRV: u16 = 33;
pub const TYPE_TXT: u16 = 16;
pub const MAX_TXT_ANSWERS: usize = 16;
pub const MAX_TXT_BYTES: usize = 8192;
const CLASS_IN: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    /// Target host; empty means the RFC 2782 "." (service
    /// explicitly not offered).
    pub target: String,
}

impl SrvRecord {
    pub fn offered(&self) -> bool {
        !self.target.is_empty() && self.port != 0
    }
}

/// Resolver seam: production uses [`SystemSrvResolver`];
/// tests script answers without any network.
pub trait SrvResolver {
    fn lookup_srv(&self, name: &str) -> Result<Vec<SrvRecord>, String>;
}

/// RFC 2782 selection order: lowest priority first; within a
/// priority, higher weight first (deterministic stand-in for
/// the weighted random draw - discovery fills a form the user
/// confirms, it does not load-balance connections).
pub fn sort_srv(records: &mut [SrvRecord]) {
    records.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then(b.weight.cmp(&a.weight))
            .then(a.target.cmp(&b.target))
    });
}

fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
    // At most one trailing root dot: "example.com.." is repair,
    // not a name (the empty final label refuses it below).
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err(format!("invalid DNS name {name:?}"));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in {name:?}"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("invalid DNS label in {name:?}"));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("invalid DNS label in {name:?}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

pub fn build_dns_query(name: &str, qtype: u16, txid: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    encode_name(name, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

pub fn build_srv_query(name: &str, txid: u16) -> Result<Vec<u8>, String> {
    build_dns_query(name, TYPE_SRV, txid)
}

pub fn build_txt_query(name: &str, txid: u16) -> Result<Vec<u8>, String> {
    build_dns_query(name, TYPE_TXT, txid)
}

/// Decode a (possibly compressed) DNS name at `offset`.
/// Returns the dotted name and the offset just past the name
/// in the original stream. Pointer loops, out-of-bounds
/// pointers, oversized labels/names are refused.
fn decode_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        let len = *packet.get(offset).ok_or("DNS name runs past the packet")? as usize;
        if len == 0 {
            if next.is_none() {
                next = Some(offset + 1);
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let second = *packet
                .get(offset + 1)
                .ok_or("truncated DNS compression pointer")? as usize;
            let pointer = ((len & 0x3F) << 8) | second;
            // RFC 1035 pointers reference a *prior* occurrence;
            // a forward/self pointer is crafted, not compression.
            if pointer >= offset {
                return Err("DNS compression pointer does not point backwards".into());
            }
            if next.is_none() {
                next = Some(offset + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return Err("DNS compression pointer loop".into());
            }
            offset = pointer;
            continue;
        }
        if len & 0xC0 != 0 || len > 63 {
            return Err("invalid DNS label length".into());
        }
        let start = offset + 1;
        let end = start + len;
        let bytes = packet
            .get(start..end)
            .ok_or("DNS label runs past the packet")?;
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err("DNS label has non-hostname bytes".into());
        }
        labels.push(String::from_utf8_lossy(bytes).into_owned());
        if labels.len() > 32 || labels.iter().map(|l| l.len() + 1).sum::<usize>() > 254 {
            return Err("DNS name too long".into());
        }
        offset = end;
    }
    Ok((labels.join("."), next.unwrap_or(offset + 1)))
}

fn u16_at(packet: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = packet
        .get(offset..offset + 2)
        .ok_or("truncated DNS packet")?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Parse and validate an SRV response for `name`/`txid`.
/// NXDOMAIN and NODATA are honest empty answers, not errors;
/// truncation, SERVFAIL, mismatched id/question, and
/// malformed records are named refusals.
pub fn parse_srv_response(packet: &[u8], name: &str, txid: u16) -> Result<Vec<SrvRecord>, String> {
    if packet.len() > MAX_DNS_PACKET {
        return Err("DNS response exceeds the size cap".into());
    }
    if packet.len() < 12 {
        return Err("truncated DNS response".into());
    }
    if u16_at(packet, 0)? != txid {
        return Err("DNS response transaction id mismatch; ignored".into());
    }
    let flags = u16_at(packet, 2)?;
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x0040 != 0 {
        return Err("DNS packet is not a standard response".into());
    }
    if flags & 0x0200 != 0 {
        return Err("DNS response truncated (TC); TCP retry not offered".into());
    }
    let rcode = flags & 0x000F;
    let qd = u16_at(packet, 4)? as usize;
    let an = u16_at(packet, 6)? as usize;
    if qd != 1 {
        return Err("DNS response question count is not 1".into());
    }
    if an > MAX_SRV_ANSWERS * 4 {
        return Err("DNS response has too many answers".into());
    }
    let (qname, mut offset) = decode_name(packet, 12)?;
    if !qname.eq_ignore_ascii_case(name.strip_suffix('.').unwrap_or(name)) {
        return Err("DNS response question does not match the query".into());
    }
    if u16_at(packet, offset)? != TYPE_SRV || u16_at(packet, offset + 2)? != CLASS_IN {
        return Err("DNS response question type/class mismatch".into());
    }
    offset += 4;
    // The question is validated before any rcode is honoured:
    // an NXDOMAIN for somebody else's question (matching txid
    // or not) is not an honest "not offered" for ours.
    let ns = u16_at(packet, 8)? as usize;
    let ar = u16_at(packet, 10)? as usize;
    if rcode == 3 {
        if an != 0 || (ns == 0 && ar == 0 && offset != packet.len()) {
            return Err("malformed NXDOMAIN response".into());
        }
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(format!("DNS resolver returned rcode {rcode}"));
    }
    let mut records = Vec::new();
    for _ in 0..an {
        let (owner, after) = decode_name(packet, offset)?;
        offset = after;
        let rtype = u16_at(packet, offset)?;
        let rclass = u16_at(packet, offset + 2)?;
        let rdlen = u16_at(packet, offset + 8)? as usize;
        let rdata = offset + 10;
        if rdata + rdlen > packet.len() {
            return Err("DNS answer runs past the packet".into());
        }
        if rtype == TYPE_SRV && rclass == CLASS_IN {
            if !owner.eq_ignore_ascii_case(&qname) {
                return Err("DNS SRV answer owner does not match the query".into());
            }
            if rdlen < 7 {
                return Err("malformed SRV record".into());
            }
            let priority = u16_at(packet, rdata)?;
            let weight = u16_at(packet, rdata + 2)?;
            let port = u16_at(packet, rdata + 4)?;
            let (target, tend) = decode_name(packet, rdata + 6)?;
            if tend != rdata + rdlen {
                return Err("malformed SRV record: target does not fill rdlen".into());
            }
            let rec = SrvRecord {
                priority,
                weight,
                port,
                target: target.to_ascii_lowercase(),
            };
            if !records.contains(&rec) {
                records.push(rec);
            }
            if records.len() > MAX_SRV_ANSWERS {
                return Err("too many SRV records".into());
            }
        }
        offset = rdata + rdlen;
    }
    if ns == 0 && ar == 0 && offset != packet.len() {
        return Err("DNS response has trailing bytes".into());
    }
    sort_srv(&mut records);
    Ok(records)
}

/// Parse and validate a TXT response (Leap-27, for DKIM key
/// lookup during ARC verification). Character-strings in one
/// record concatenate (RFC 1035); NXDOMAIN/NODATA are honest
/// empty answers. No DNSSEC: callers must label results as
/// unauthenticated DNS.
pub fn parse_txt_response(packet: &[u8], name: &str, txid: u16) -> Result<Vec<String>, String> {
    if packet.len() > MAX_DNS_PACKET {
        return Err("DNS response exceeds the size cap".into());
    }
    if packet.len() < 12 {
        return Err("truncated DNS response".into());
    }
    if u16_at(packet, 0)? != txid {
        return Err("DNS response transaction id mismatch; ignored".into());
    }
    let flags = u16_at(packet, 2)?;
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x0040 != 0 {
        return Err("DNS packet is not a standard response".into());
    }
    if flags & 0x0200 != 0 {
        return Err("DNS response truncated (TC); TCP retry not offered".into());
    }
    let rcode = flags & 0x000F;
    let qd = u16_at(packet, 4)? as usize;
    let an = u16_at(packet, 6)? as usize;
    if qd != 1 {
        return Err("DNS response question count is not 1".into());
    }
    if an > MAX_TXT_ANSWERS * 4 {
        return Err("DNS response has too many answers".into());
    }
    let (qname, mut offset) = decode_name(packet, 12)?;
    if !qname.eq_ignore_ascii_case(name.strip_suffix('.').unwrap_or(name)) {
        return Err("DNS response question does not match the query".into());
    }
    if u16_at(packet, offset)? != TYPE_TXT || u16_at(packet, offset + 2)? != CLASS_IN {
        return Err("DNS response question type/class mismatch".into());
    }
    offset += 4;
    // The question is validated before any rcode is honoured:
    // an NXDOMAIN for somebody else's question (matching txid
    // or not) is not an honest "not offered" for ours.
    let ns = u16_at(packet, 8)? as usize;
    let ar = u16_at(packet, 10)? as usize;
    if rcode == 3 {
        if an != 0 || (ns == 0 && ar == 0 && offset != packet.len()) {
            return Err("malformed NXDOMAIN response".into());
        }
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(format!("DNS resolver returned rcode {rcode}"));
    }
    let mut records = Vec::new();
    for _ in 0..an {
        let (owner, after) = decode_name(packet, offset)?;
        offset = after;
        let rtype = u16_at(packet, offset)?;
        let rclass = u16_at(packet, offset + 2)?;
        let rdlen = u16_at(packet, offset + 8)? as usize;
        let rdata = offset + 10;
        if rdata + rdlen > packet.len() {
            return Err("DNS answer runs past the packet".into());
        }
        if rtype == TYPE_TXT && rclass == CLASS_IN {
            if !owner.eq_ignore_ascii_case(&qname) {
                return Err("DNS TXT answer owner does not match the query".into());
            }
            if rdlen == 0 {
                return Err("malformed TXT record: empty".into());
            }
            let mut text = Vec::new();
            let mut pos = rdata;
            let end = rdata + rdlen;
            while pos < end {
                let len = packet[pos] as usize;
                pos += 1;
                if pos + len > end {
                    return Err("malformed TXT character-string".into());
                }
                text.extend_from_slice(&packet[pos..pos + len]);
                pos += len;
                if text.len() > MAX_TXT_BYTES {
                    return Err("TXT record exceeds the size cap".into());
                }
            }
            let text = String::from_utf8(text).map_err(|_| "TXT record is not valid UTF-8")?;
            if !records.contains(&text) {
                records.push(text);
            }
            if records.len() > MAX_TXT_ANSWERS {
                return Err("too many TXT records".into());
            }
        }
        offset = rdata + rdlen;
    }
    if ns == 0 && ar == 0 && offset != packet.len() {
        return Err("DNS response has trailing bytes".into());
    }
    Ok(records)
}

/// TXT resolver seam (DKIM keys for ARC verification).
pub trait TxtResolver {
    fn lookup_txt(&self, name: &str) -> Result<Vec<String>, String>;
}

impl TxtResolver for SystemSrvResolver {
    fn lookup_txt(&self, name: &str) -> Result<Vec<String>, String> {
        let resolv = std::fs::read_to_string("/etc/resolv.conf").map_err(|_| {
            "no system DNS resolver configuration found (/etc/resolv.conf); \
             TXT lookup unavailable on this platform"
                .to_string()
        })?;
        let servers = parse_resolv_conf(&resolv);
        if servers.is_empty() {
            return Err("no nameserver in /etc/resolv.conf; TXT lookup unavailable".into());
        }
        let txid = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
            ^ (std::process::id() << 11)) as u16;
        let query = build_txt_query(name, txid)?;
        let mut last_error = String::new();
        for server in servers {
            let bind: SocketAddr = if server.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let socket = match UdpSocket::bind(bind) {
                Ok(s) => s,
                Err(e) => {
                    last_error = format!("binding DNS socket: {e}");
                    continue;
                }
            };
            let dest = SocketAddr::new(server, 53);
            if socket.connect(dest).is_err()
                || socket.set_read_timeout(Some(self.timeout)).is_err()
                || socket.send(&query).is_err()
            {
                last_error = format!("querying DNS resolver {server} failed");
                continue;
            }
            let mut buf = [0u8; MAX_DNS_PACKET];
            match socket.recv(&mut buf) {
                Ok(n) => return parse_txt_response(&buf[..n], name, txid),
                Err(e) => last_error = format!("DNS resolver {server} did not answer: {e}"),
            }
        }
        Err(last_error)
    }
}

/// Nameservers from `/etc/resolv.conf` text (pure, testable).
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        // Control/format bytes (form feed included) poison the
        // line; tab is the only other separator besides space.
        if line
            .chars()
            .any(|c| (c.is_control() && c != '\t') || c == '\u{feff}')
        {
            continue;
        }
        // A comment marker counts only at line start or after a
        // separator: "1.1.1.1#junk" is a junk address, not an
        // address plus a comment.
        let mut end = line.len();
        for (i, c) in line.char_indices() {
            if (c == '#' || c == ';') && (i == 0 || matches!(line.as_bytes()[i - 1], b' ' | b'\t'))
            {
                end = i;
                break;
            }
        }
        let mut parts = line[..end]
            .split(|c| c == ' ' || c == '\t')
            .filter(|part| !part.is_empty());
        if parts.next() == Some("nameserver") {
            if let (Some(addr), None) = (parts.next(), parts.next()) {
                if let Ok(ip) = addr.parse::<IpAddr>() {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        if out.len() >= 3 {
            break;
        }
    }
    out
}

pub struct SystemSrvResolver {
    pub timeout: Duration,
}

impl Default for SystemSrvResolver {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
        }
    }
}

impl SrvResolver for SystemSrvResolver {
    fn lookup_srv(&self, name: &str) -> Result<Vec<SrvRecord>, String> {
        let resolv = std::fs::read_to_string("/etc/resolv.conf").map_err(|_| {
            "no system DNS resolver configuration found (/etc/resolv.conf); \
             SRV lookup unavailable on this platform"
                .to_string()
        })?;
        let servers = parse_resolv_conf(&resolv);
        if servers.is_empty() {
            return Err("no nameserver in /etc/resolv.conf; SRV lookup unavailable".into());
        }
        // Transaction id from the clock + pid: unpredictability
        // here only has to defeat blind off-path spoofing of a
        // form-fill hint the user confirms.
        let txid = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
            ^ (std::process::id() << 7)) as u16;
        let query = build_srv_query(name, txid)?;
        let mut last_error = String::new();
        for server in servers {
            let bind: SocketAddr = if server.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let socket = match UdpSocket::bind(bind) {
                Ok(s) => s,
                Err(e) => {
                    last_error = format!("binding DNS socket: {e}");
                    continue;
                }
            };
            let dest = SocketAddr::new(server, 53);
            if socket.connect(dest).is_err()
                || socket.set_read_timeout(Some(self.timeout)).is_err()
                || socket.send(&query).is_err()
            {
                last_error = format!("querying DNS resolver {server} failed");
                continue;
            }
            let mut buf = [0u8; MAX_DNS_PACKET];
            match socket.recv(&mut buf) {
                Ok(n) => return parse_srv_response(&buf[..n], name, txid),
                Err(e) => last_error = format!("DNS resolver {server} did not answer: {e}"),
            }
        }
        Err(last_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(name: &str, txid: u16, answers: &[(u16, u16, u16, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&txid.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        encode_name(name, &mut out).unwrap();
        out.extend_from_slice(&TYPE_SRV.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        for (priority, weight, port, target) in answers {
            out.extend_from_slice(&[0xC0, 0x0C]); // owner = question name
            out.extend_from_slice(&TYPE_SRV.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&3600u32.to_be_bytes());
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&priority.to_be_bytes());
            rdata.extend_from_slice(&weight.to_be_bytes());
            rdata.extend_from_slice(&port.to_be_bytes());
            if target.is_empty() {
                rdata.push(0);
            } else {
                encode_name(target, &mut rdata).unwrap();
            }
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        out
    }

    #[test]
    fn parses_and_orders_srv_answers() {
        let packet = response(
            "_imaps._tcp.example.com",
            0x1234,
            &[
                (10, 5, 993, "imap-b.example.com"),
                (0, 1, 993, "imap-a.example.com"),
                (10, 50, 993, "imap-c.example.com"),
            ],
        );
        let records = parse_srv_response(&packet, "_imaps._tcp.example.com", 0x1234).unwrap();
        let targets: Vec<&str> = records.iter().map(|r| r.target.as_str()).collect();
        assert_eq!(
            targets,
            [
                "imap-a.example.com",
                "imap-c.example.com",
                "imap-b.example.com"
            ]
        );
        assert!(records.iter().all(|r| r.offered()));
    }

    #[test]
    fn dot_target_means_not_offered_and_nxdomain_is_empty() {
        let packet = response("_imaps._tcp.example.com", 7, &[(0, 0, 0, "")]);
        let records = parse_srv_response(&packet, "_imaps._tcp.example.com", 7).unwrap();
        assert_eq!(records.len(), 1);
        assert!(!records[0].offered());
        let mut nx = response("_imaps._tcp.example.com", 7, &[]);
        nx[3] = 0x83; // rcode 3
        assert!(parse_srv_response(&nx, "_imaps._tcp.example.com", 7)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn rejects_spoofed_or_malformed_packets() {
        let packet = response(
            "_imaps._tcp.example.com",
            7,
            &[(0, 0, 993, "imap.example.com")],
        );
        assert!(parse_srv_response(&packet, "_imaps._tcp.example.com", 8).is_err());
        assert!(parse_srv_response(&packet, "_submission._tcp.example.com", 7).is_err());
        for cut in 0..packet.len() {
            let _ = parse_srv_response(&packet[..cut], "_imaps._tcp.example.com", 7);
        }
        // Pointer loop: owner points at itself.
        let mut evil = packet.clone();
        let qlen = build_srv_query("_imaps._tcp.example.com", 7).unwrap().len();
        evil[qlen] = 0xC0;
        evil[qlen + 1] = qlen as u8;
        assert!(parse_srv_response(&evil, "_imaps._tcp.example.com", 7).is_err());
    }

    #[test]
    fn txt_answers_concatenate_character_strings() {
        let name = "arc._domainkey.example.com";
        let mut packet = Vec::new();
        packet.extend_from_slice(&9u16.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        encode_name(name, &mut packet).unwrap();
        packet.extend_from_slice(&TYPE_TXT.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&[0xC0, 0x0C]);
        packet.extend_from_slice(&TYPE_TXT.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&3600u32.to_be_bytes());
        let mut rdata = Vec::new();
        for chunk in ["v=DKIM1; k=ed25519; ", "p=abc123"] {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk.as_bytes());
        }
        packet.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        packet.extend_from_slice(&rdata);
        let records = parse_txt_response(&packet, name, 9).unwrap();
        assert_eq!(records, ["v=DKIM1; k=ed25519; p=abc123"]);
        assert!(parse_txt_response(&packet, name, 10).is_err());
        for cut in 0..packet.len() {
            let _ = parse_txt_response(&packet[..cut], name, 9);
        }
    }

    #[test]
    fn resolv_conf_parsing_is_bounded() {
        let text = "# comment\nnameserver 1.1.1.1\nnameserver 2001:db8::1 ; v6\nsearch example.com\nnameserver bogus\nnameserver 1.1.1.1\n";
        let servers = parse_resolv_conf(text);
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].to_string(), "1.1.1.1");
    }

    #[test]
    fn query_encoding_refuses_bad_names() {
        assert!(build_srv_query("_imaps._tcp.example.com", 1).is_ok());
        assert!(build_srv_query("bad name.example.com", 1).is_err());
        assert!(build_srv_query("", 1).is_err());
        assert!(build_srv_query(&"a".repeat(64), 1).is_err());
    }
    #[test]
    fn proof59_owner_rdlen_opcode_and_resolv() {
        let name = "_imaps._tcp.example.com";
        let mut p = response(name, 7, &[(0, 0, 993, "imap.example.com")]);
        // Owner name unrelated to question must not be accepted as answer.
        let qlen = build_srv_query(name, 7).unwrap().len();
        let mut evil = p.clone();
        evil[qlen] = 0; // root owner
        assert!(parse_srv_response(&evil, name, 7).is_err());
        // Opcode nonzero (status/query confusion) refused.
        let mut evil = p.clone();
        evil[2] = 0x89;
        assert!(parse_srv_response(&evil, name, 7).is_err());
        // Trailing byte inside rdlen after target name refused.
        p.push(0);
        let rdpos = qlen + 2 + 2 + 2 + 4;
        let rd = u16::from_be_bytes([p[rdpos], p[rdpos + 1]]) + 1;
        p[rdpos..rdpos + 2].copy_from_slice(&rd.to_be_bytes());
        assert!(parse_srv_response(&p, name, 7).is_err());
        // Duplicate identical SRV records collapse.
        let dup = response(
            name,
            7,
            &[
                (0, 0, 993, "imap.example.com"),
                (0, 0, 993, "IMAP.example.com"),
            ],
        );
        assert_eq!(parse_srv_response(&dup, name, 7).unwrap().len(), 1);
        // resolv.conf: keyword must be whole word, trailing junk refused.
        assert!(
            parse_resolv_conf(
                "nameserverx 1.1.1.1\nnameserver 8.8.8.8 junk\nnameserver\t9.9.9.9\n"
            )
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
                == ["9.9.9.9"]
        );
    }

    #[test]
    fn proof133_nxdomain_question_trailing_and_names() {
        let name = "_imaps._tcp.example.com";
        // NXDOMAIN for a different question is not an honest empty
        // answer for ours, even with a matching transaction id.
        let mut nx = response("_submission._tcp.example.com", 7, &[]);
        nx[3] = 0x83;
        assert!(parse_srv_response(&nx, name, 7).is_err());
        // Matching NXDOMAIN still reads as empty.
        let mut nx = response(name, 7, &[]);
        nx[3] = 0x83;
        assert!(parse_srv_response(&nx, name, 7).unwrap().is_empty());
        // Trailing bytes with no authority/additional sections.
        let mut p = response(name, 7, &[(0, 0, 993, "imap.example.com")]);
        p.push(0);
        assert!(parse_srv_response(&p, name, 7).is_err());
        // Reserved Z flag bit must be zero.
        let mut p = response(name, 7, &[(0, 0, 993, "imap.example.com")]);
        p[3] |= 0x40;
        assert!(parse_srv_response(&p, name, 7).is_err());
        // Compression pointers point at a prior occurrence only.
        assert!(decode_name(&[0xC0, 0x02, 1, b'a', 0], 0).is_err());
        // One trailing root dot is canonical; repeated dots and
        // hyphen-edged labels are repair, not names.
        assert!(build_srv_query("example.com.", 1).is_ok());
        assert!(build_srv_query("example.com..", 1).is_err());
        assert!(build_srv_query("-imap.example.com", 1).is_err());
        assert!(build_srv_query("imap-.example.com", 1).is_err());
        // resolv.conf: a comment marker glued to the address and a
        // form-feed separator mint no nameserver; a separated
        // comment stays valid.
        assert_eq!(
            parse_resolv_conf(
                "nameserver 1.1.1.1#junk\nnameserver 8.8.8.8 ; ok\nnameserver\x0c9.9.9.9\n"
            )
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>(),
            ["8.8.8.8"]
        );
    }
}
