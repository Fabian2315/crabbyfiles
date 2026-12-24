//! Leap-16 depth: NTP/SNTP *wire* packets (RFC 5905 header
//! encode/decode, extension fields, Kiss-o'-Death and
//! reference-id decoding, 64-bit timestamp era resolution,
//! root-distance and dispersion growth — Leap-13 did the
//! four-timestamp estimator, not the packet); NMEA 0183
//! GNSS sentences (checksum framing, GGA/RMC/ZDA/GSA/GSV/
//! GLL/VTG parsing, coordinate conversion, GPS 10-bit week
//! rollover resolution); Quartz-style cron expressions
//! (seconds field, `?`, `L`, `LW`, `L-n`, `nW`, `xL`, `x#n`,
//! optional year — distinct from Leap-7's five-field cron
//! and Leap-15's systemd `OnCalendar`); Hindu panchanga
//! elements (tithi, nakshatra and pada, yoga, karana, vara,
//! Lahiri ayanamsa, tithi-end search); major meteor showers
//! (catalogue by peak solar longitude, activity profile,
//! radiant altitude, moon/limiting-magnitude rate estimate,
//! peak-instant search); and timing-policy algorithms
//! (token bucket, leaky bucket / GCRA, fixed and sliding
//! window limiters, jittered exponential backoff with a
//! seeded PRNG, retry schedules, and a circuit-breaker
//! timing state machine).
//!
//! Everything is pure and deterministic: callers pass bytes,
//! text, instants, and policy parameters in; hostile inputs
//! (oversized packets/text/slices, non-finite floats,
//! invalid dates, overflow-sized counts, instants near the
//! `i64` extremes — `unsigned_abs` bound checks so
//! `i64::MIN` is refused, never wrapped) are refused or
//! capped instead of panicking, arithmetic on
//! caller-controlled values is checked, widened to `i128`,
//! or saturating, and every list result is bounded by the
//! caps below. Honest limits: the NTP code is a codec and
//! sanity checker, not a clock discipline loop (Leap-13) and
//! it does not verify MACs or NTS cookies cryptographically;
//! NMEA parsing follows the widely published field layouts
//! and receivers vary in optional fields; Quartz cron is
//! evaluated at a fixed UTC offset (a named-zone rule whose
//! offset changes across DST is the caller's to re-anchor,
//! as in earlier leaps) and the day-of-month/day-of-week
//! `?` rule follows Quartz; panchanga elements inherit the
//! Leap-14 truncated Moon series and a linear Lahiri
//! ayanamsa, so tithi boundaries can be off by minutes and
//! regional sunrise-based day assignment is the caller's;
//! meteor rates are the standard ZHR correction model over
//! catalogue peaks that drift slightly year to year, not a
//! forecast; the limiters and breaker are stated policy
//! models over caller-supplied timestamps, not a network
//! stack.

use crate::analytics::sun_longitude_deg;
use crate::leap13::{equatorial_to_horizontal, Equatorial};
use crate::leap14::moon_state14;
use crate::planner::CivilDate;
use crate::time::{civil_from_days, days_from_civil};

/// Largest NTP packet accepted (48-byte header plus
/// extension fields / MAC trailer).
pub const MAX_NTP_PACKET16: usize = 2_048;
/// Most extension fields in one NTP packet.
pub const MAX_NTP_EXTENSIONS16: usize = 16;
/// Longest NMEA sentence accepted, characters. The NMEA
/// 0183 standard caps a sentence at 82; some receivers emit
/// longer GSV/GSA variants, so the cap here is looser.
pub const MAX_NMEA_CHARS16: usize = 512;
/// Most fields in one NMEA sentence.
pub const MAX_NMEA_FIELDS16: usize = 64;
/// Most satellites listed from one GSV sentence.
pub const MAX_GSV_SATS16: usize = 16;
/// Longest Quartz cron expression accepted.
pub const MAX_QUARTZ_CHARS16: usize = 256;
/// Most occurrences one Quartz query returns.
pub const MAX_QUARTZ_OCCURRENCES16: usize = 512;
/// Quartz next-fire search bound in days (just over ten
/// years, so a Feb-29-plus-weekday rule still resolves).
pub const MAX_QUARTZ_SEARCH_DAYS16: i64 = 3_700;
/// Most showers one activity query returns.
pub const MAX_METEOR_RESULTS16: usize = 32;
/// Most timestamps in a sliding-window limiter.
pub const MAX_WINDOW_EVENTS16: usize = 65_536;
/// Most attempts in one retry schedule.
pub const MAX_RETRY_ATTEMPTS16: usize = 1_024;
/// Instants with magnitude beyond this are refused by the
/// astronomy entry points (about ±31,700 years).
pub const MAX_UNIX_MAGNITUDE16: i64 = 1_000_000_000_000;
/// Seconds between the NTP epoch (1900-01-01) and the Unix
/// epoch (1970-01-01).
pub const NTP_UNIX_EPOCH_OFFSET16: i64 = 2_208_988_800;
/// GPS epoch (1980-01-06 00:00 GPS time) as Unix seconds,
/// before the GPS−UTC leap-second offset is applied.
pub const GPS_EPOCH_UNIX16: i64 = 315_964_800;

fn bounded_unix16(unix: i64) -> bool {
    unix.unsigned_abs() <= MAX_UNIX_MAGNITUDE16 as u64
}

fn finite_in16(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn norm360_16(deg: f64) -> f64 {
    let d = deg % 360.0;
    if d < 0.0 {
        d + 360.0
    } else {
        d
    }
}

/// Signed smallest angular difference `a - b`, degrees in
/// (-180, 180].
fn ang_diff16(a: f64, b: f64) -> f64 {
    let d = norm360_16(a - b);
    if d > 180.0 {
        d - 360.0
    } else {
        d
    }
}

// ---------------------------------------------------------------------
// 1. NTP / SNTP wire packets (RFC 5905)
// ---------------------------------------------------------------------

/// Leap indicator (top two bits of byte 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtpLeap16 {
    /// 0: no warning.
    NoWarning,
    /// 1: last minute of the day has 61 seconds.
    LastMinute61,
    /// 2: last minute of the day has 59 seconds.
    LastMinute59,
    /// 3: clock unsynchronised (alarm).
    Unsynchronised,
}

impl NtpLeap16 {
    pub fn code16(self) -> u8 {
        match self {
            Self::NoWarning => 0,
            Self::LastMinute61 => 1,
            Self::LastMinute59 => 2,
            Self::Unsynchronised => 3,
        }
    }
    pub fn from_code16(code: u8) -> Self {
        match code & 0b11 {
            0 => Self::NoWarning,
            1 => Self::LastMinute61,
            2 => Self::LastMinute59,
            _ => Self::Unsynchronised,
        }
    }
    pub fn label16(self) -> &'static str {
        match self {
            Self::NoWarning => "no warning",
            Self::LastMinute61 => "last minute has 61 seconds",
            Self::LastMinute59 => "last minute has 59 seconds",
            Self::Unsynchronised => "unsynchronised",
        }
    }
}

/// Association mode (low three bits of byte 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtpMode16 {
    Reserved,
    SymmetricActive,
    SymmetricPassive,
    Client,
    Server,
    Broadcast,
    /// 6: NTP control message (not a time packet).
    Control,
    /// 7: private use.
    Private,
}

impl NtpMode16 {
    pub fn code16(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::SymmetricActive => 1,
            Self::SymmetricPassive => 2,
            Self::Client => 3,
            Self::Server => 4,
            Self::Broadcast => 5,
            Self::Control => 6,
            Self::Private => 7,
        }
    }
    pub fn from_code16(code: u8) -> Self {
        match code & 0b111 {
            0 => Self::Reserved,
            1 => Self::SymmetricActive,
            2 => Self::SymmetricPassive,
            3 => Self::Client,
            4 => Self::Server,
            5 => Self::Broadcast,
            6 => Self::Control,
            _ => Self::Private,
        }
    }
    pub fn label16(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::SymmetricActive => "symmetric active",
            Self::SymmetricPassive => "symmetric passive",
            Self::Client => "client",
            Self::Server => "server",
            Self::Broadcast => "broadcast",
            Self::Control => "control",
            Self::Private => "private",
        }
    }
}

/// A 64-bit NTP timestamp: 32 bits of seconds since
/// 1900-01-01 (wrapping every 2^32 s, about 136 years) and
/// 32 bits of fraction. The all-zero value means
/// "unspecified / never".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NtpTimestamp16 {
    pub secs: u32,
    pub frac: u32,
}

impl NtpTimestamp16 {
    pub const ZERO: Self = Self { secs: 0, frac: 0 };

    pub fn is_zero16(self) -> bool {
        self.secs == 0 && self.frac == 0
    }

    /// Fraction of a second, 0.0..1.0 (2^-32 resolution).
    pub fn fraction16(self) -> f64 {
        self.frac as f64 / 4_294_967_296.0
    }

    /// Nanoseconds within the second, rounded to nearest.
    pub fn nanos16(self) -> u32 {
        // frac * 1e9 / 2^32, widened so nothing overflows.
        let ns = (self.frac as u64 * 1_000_000_000 + 2_147_483_648) >> 32;
        ns.min(999_999_999) as u32
    }

    /// Build from a Unix instant split as whole seconds plus
    /// nanoseconds. `None` for nanoseconds outside
    /// 0..1_000_000_000 or instants so extreme the era count
    /// would overflow.
    pub fn from_unix16(unix_secs: i64, nanos: u32) -> Option<Self> {
        if nanos >= 1_000_000_000 || !bounded_unix16(unix_secs) {
            return None;
        }
        let total = unix_secs.checked_add(NTP_UNIX_EPOCH_OFFSET16)?;
        let secs = total.rem_euclid(1i64 << 32) as u32;
        // nanos * 2^32 / 1e9, rounded; may round up to 2^32
        // for nanos very close to a second, which carries.
        let frac_wide = (nanos as u64 * 4_294_967_296 + 500_000_000) / 1_000_000_000;
        if frac_wide >= 4_294_967_296 {
            Some(Self {
                secs: secs.wrapping_add(1),
                frac: 0,
            })
        } else {
            Some(Self {
                secs,
                frac: frac_wide as u32,
            })
        }
    }

    /// Era number of this timestamp relative to a reference
    /// Unix instant: era 0 covers 1900..2036, era 1 starts
    /// 2036-02-07. The era whose instant is closest to the
    /// reference wins, which is the standard resolution
    /// (correct while the reference is within ±68 years).
    pub fn era_near16(self, reference_unix: i64) -> Option<i64> {
        if !bounded_unix16(reference_unix) {
            return None;
        }
        let ref_total = reference_unix as i128 + NTP_UNIX_EPOCH_OFFSET16 as i128;
        let era = (ref_total - self.secs as i128).div_euclid(1i128 << 32);
        // div_euclid floors; the nearest era is that or the
        // next one up. Compare distances.
        let base = era * (1i128 << 32) + self.secs as i128;
        let dist_here = (ref_total - base).abs();
        let dist_next = (ref_total - (base + (1i128 << 32))).abs();
        let chosen = if dist_next < dist_here { era + 1 } else { era };
        i64::try_from(chosen).ok()
    }

    /// Unix instant (whole seconds, nanoseconds) of this
    /// timestamp, era-resolved against `reference_unix`.
    /// `None` for the zero timestamp or a wild reference.
    pub fn to_unix_near16(self, reference_unix: i64) -> Option<(i64, u32)> {
        if self.is_zero16() {
            return None;
        }
        let era = self.era_near16(reference_unix)?;
        let total =
            era as i128 * (1i128 << 32) + self.secs as i128 - NTP_UNIX_EPOCH_OFFSET16 as i128;
        Some((i64::try_from(total).ok()?, self.nanos16()))
    }

    /// Signed difference `self - other` in seconds, taking
    /// the short way around the 2^32-second wrap. Exact for
    /// differences within ±68 years.
    pub fn diff_secs16(self, other: Self) -> f64 {
        let secs = self.secs.wrapping_sub(other.secs) as i32 as f64;
        secs + self.fraction16() - other.fraction16()
    }
}

/// One RFC 5905 extension field. `value` is the field body
/// after the 4-byte type/length header, without the zero
/// padding to a 4-byte boundary (padding is regenerated on
/// encode). Length on the wire includes the header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NtpExtension16 {
    pub field_type: u16,
    pub value: Vec<u8>,
}

impl NtpExtension16 {
    /// Wire length including header and padding.
    pub fn wire_len16(&self) -> usize {
        (4 + self.value.len()).div_ceil(4) * 4
    }
    /// Human label for the well-known field types.
    pub fn label16(&self) -> &'static str {
        match self.field_type {
            0x0104 => "autokey (deprecated)",
            0x0204 => "NTS unique identifier",
            0x0304 => "NTS cookie",
            0x0404 => "NTS cookie placeholder",
            0x0504 => "NTS authenticator",
            _ => "extension field",
        }
    }
}

/// A decoded NTP packet: the 48-byte header, any extension
/// fields, and an optional MAC trailer (key id + digest,
/// kept opaque — verification needs the key, which this
/// codec deliberately never holds).
#[derive(Clone, Debug, PartialEq)]
pub struct NtpPacket16 {
    pub leap: NtpLeap16,
    pub version: u8,
    pub mode: NtpMode16,
    pub stratum: u8,
    /// Poll exponent: nominal interval is 2^poll seconds.
    pub poll: i8,
    /// Precision exponent: resolution is 2^precision secs.
    pub precision: i8,
    /// Raw signed 16.16 fixed-point root delay.
    pub root_delay_raw: i32,
    /// Raw unsigned 16.16 fixed-point root dispersion.
    pub root_dispersion_raw: u32,
    pub reference_id: [u8; 4],
    pub reference_ts: NtpTimestamp16,
    pub origin_ts: NtpTimestamp16,
    pub receive_ts: NtpTimestamp16,
    pub transmit_ts: NtpTimestamp16,
    pub extensions: Vec<NtpExtension16>,
    pub mac: Option<Vec<u8>>,
}

impl Default for NtpPacket16 {
    fn default() -> Self {
        Self {
            leap: NtpLeap16::NoWarning,
            version: 4,
            mode: NtpMode16::Client,
            stratum: 0,
            poll: 6,
            precision: -20,
            root_delay_raw: 0,
            root_dispersion_raw: 0,
            reference_id: [0; 4],
            reference_ts: NtpTimestamp16::ZERO,
            origin_ts: NtpTimestamp16::ZERO,
            receive_ts: NtpTimestamp16::ZERO,
            transmit_ts: NtpTimestamp16::ZERO,
            extensions: Vec::new(),
            mac: None,
        }
    }
}

/// 16.16 fixed point to seconds.
pub fn ntp_fixed16_to_secs16(raw: i32) -> f64 {
    raw as f64 / 65_536.0
}

/// Seconds to signed 16.16 fixed point, saturating.
pub fn ntp_secs_to_fixed16(secs: f64) -> Option<i32> {
    if !finite_in16(secs, -32_768.0, 32_767.999_99) {
        return None;
    }
    Some((secs * 65_536.0).round() as i32)
}

/// Seconds to unsigned 16.16 fixed point (dispersion).
pub fn ntp_secs_to_ufixed16(secs: f64) -> Option<u32> {
    if !finite_in16(secs, 0.0, 65_535.999_99) {
        return None;
    }
    Some((secs * 65_536.0).round() as u32)
}

/// Nominal poll interval in seconds for a poll exponent,
/// clamped to the RFC 5905 range 4..=17 (16 s .. ~36 h).
pub fn ntp_poll_interval_secs16(poll: i8) -> f64 {
    2f64.powi(i32::from(poll).clamp(4, 17))
}

/// Clock precision in seconds for a precision exponent
/// (negative values are sub-second resolutions).
pub fn ntp_precision_secs16(precision: i8) -> f64 {
    2f64.powi(i32::from(precision).clamp(-32, 32))
}

/// Stratum classification.
pub fn ntp_stratum_label16(stratum: u8) -> &'static str {
    match stratum {
        0 => "unspecified / Kiss-o'-Death",
        1 => "primary reference",
        2..=15 => "secondary (via NTP)",
        16 => "unsynchronised",
        _ => "invalid (reserved)",
    }
}

/// Kiss-o'-Death code from a stratum-0 packet's reference
/// id, e.g. "RATE", "DENY", "RSTR". `None` when the packet
/// is not stratum 0 or the id is not printable ASCII.
pub fn ntp_kiss_code16(packet: &NtpPacket16) -> Option<String> {
    if packet.stratum != 0 {
        return None;
    }
    let text: String = packet
        .reference_id
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .trim_end_matches(['\0', ' '])
        .to_string();
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    Some(text)
}

/// What a Kiss-o'-Death code instructs the client to do.
pub fn ntp_kiss_meaning16(code: &str) -> &'static str {
    match code {
        "ACST" => "association belongs to a unicast server; do not retry as broadcast",
        "AUTH" => "server authentication failed",
        "AUTO" => "autokey sequence failed",
        "BCST" => "association belongs to a broadcast server",
        "CRYP" => "cryptographic authentication failed",
        "DENY" => "access denied; stop polling this server",
        "DROP" => "lost peer in symmetric mode; drop the association",
        "RSTR" => "access denied due to local policy; stop polling",
        "INIT" => "association not yet synchronised; retry later",
        "MCST" => "association belongs to a multicast server",
        "NKEY" => "no key found; authentication not possible",
        "RATE" => "rate exceeded; back off and poll less often",
        "RMOT" => "association altered from a remote host",
        "STEP" => "a step change in system time has occurred",
        _ => "unrecognised kiss code",
    }
}

/// Reference-id decoding by stratum: stratum 1 names the
/// reference clock ("GPS", "PPS", "DCFa", ...), stratum
/// 2..=15 carries the upstream server's IPv4 address (or a
/// hash of its IPv6 address, indistinguishable on the
/// wire), stratum 0 is a kiss code.
pub fn ntp_reference_id_label16(packet: &NtpPacket16) -> String {
    match packet.stratum {
        0 => match ntp_kiss_code16(packet) {
            Some(code) => format!("kiss code {code}"),
            None => "unspecified".to_string(),
        },
        1 => {
            let text: String = packet
                .reference_id
                .iter()
                .map(|&b| b as char)
                .collect::<String>()
                .trim_end_matches(['\0', ' '])
                .to_string();
            // Never echo control/format bytes from the wire
            // into a log/UI label (proof 23): the trimmed id
            // must be non-empty printable ASCII without
            // spaces, as the kiss-code path already required.
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_graphic()) {
                "primary reference (unnamed)".to_string()
            } else {
                format!("reference clock {text}")
            }
        }
        2..=15 => {
            let [a, b, c, d] = packet.reference_id;
            format!("upstream {a}.{b}.{c}.{d} (or IPv6 hash)")
        }
        _ => "unsynchronised".to_string(),
    }
}

fn read_ts16(bytes: &[u8], at: usize) -> NtpTimestamp16 {
    NtpTimestamp16 {
        secs: u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]),
        frac: u32::from_be_bytes([bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]]),
    }
}

/// Decode an NTP packet. `None` for anything shorter than
/// the 48-byte header, longer than the cap, or with a
/// malformed extension field. A trailing 20- or 24-byte
/// block that does not parse as a well-formed extension
/// field consuming exactly the remainder is taken as the
/// MAC trailer (the wire format is genuinely ambiguous
/// there; RFC 5905 resolves it by configuration, and this
/// heuristic is documented rather than hidden).
pub fn ntp_decode16(bytes: &[u8]) -> Option<NtpPacket16> {
    if bytes.len() < 48 || bytes.len() > MAX_NTP_PACKET16 {
        return None;
    }
    let mut packet = NtpPacket16 {
        leap: NtpLeap16::from_code16(bytes[0] >> 6),
        version: (bytes[0] >> 3) & 0b111,
        mode: NtpMode16::from_code16(bytes[0]),
        stratum: bytes[1],
        poll: bytes[2] as i8,
        precision: bytes[3] as i8,
        root_delay_raw: i32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        root_dispersion_raw: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        reference_id: [bytes[12], bytes[13], bytes[14], bytes[15]],
        reference_ts: read_ts16(bytes, 16),
        origin_ts: read_ts16(bytes, 24),
        receive_ts: read_ts16(bytes, 32),
        transmit_ts: read_ts16(bytes, 40),
        extensions: Vec::new(),
        mac: None,
    };
    // Parse the tail as extension fields, optionally with
    // the MAC trailer starting at `mac_at`. A MAC whose
    // first bytes look like a short extension field makes
    // the greedy parse fail partway; backtrack and retry
    // with the MAC at each position where a 20/24-byte
    // trailer fits, as the doc comment promises.
    let parse_tail = |mac_at: Option<usize>| -> Option<(Vec<NtpExtension16>, Option<Vec<u8>>)> {
        let mut extensions = Vec::new();
        let mut at = 48usize;
        loop {
            if Some(at) == mac_at {
                return Some((extensions, Some(bytes[at..].to_vec())));
            }
            if at >= bytes.len() {
                return (at == bytes.len()).then_some((extensions, None));
            }
            let remaining = bytes.len() - at;
            let field_type = if remaining >= 2 {
                u16::from_be_bytes([bytes[at], bytes[at + 1]])
            } else {
                0
            };
            let field_len = if remaining >= 4 {
                u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]) as usize
            } else {
                0
            };
            let limit = mac_at.map_or(remaining, |m| m.saturating_sub(at));
            let well_formed =
                remaining >= 4 && field_len >= 4 && field_len % 4 == 0 && field_len <= limit;
            if !well_formed {
                // MAC trailer: key id (4) + digest (16 or 20).
                if mac_at.is_none() && (remaining == 20 || remaining == 24) {
                    return Some((extensions, Some(bytes[at..].to_vec())));
                }
                return None;
            }
            if extensions.len() >= MAX_NTP_EXTENSIONS16 {
                return None;
            }
            // Strip at most the 0-3 alignment padding bytes:
            // trailing zeros beyond that are real value
            // bytes (cookie material), and stripping them
            // shrank the field on re-encode.
            let mut value = bytes[at + 4..at + field_len].to_vec();
            for _ in 0..3 {
                if value.last() == Some(&0) {
                    value.pop();
                } else {
                    break;
                }
            }
            extensions.push(NtpExtension16 { field_type, value });
            at += field_len;
        }
    };
    let (extensions, mac) = parse_tail(None).or_else(|| {
        [20usize, 24]
            .iter()
            .filter_map(|&mac_len| bytes.len().checked_sub(mac_len))
            .filter(|&mac_at| mac_at >= 48 && (mac_at - 48) % 4 == 0)
            .find_map(|mac_at| parse_tail(Some(mac_at)))
    })?;
    packet.extensions = extensions;
    packet.mac = mac;
    Some(packet)
}

/// Encode a packet. `None` when the result would exceed
/// the packet cap, the MAC trailer is not 20/24 bytes, or
/// the packet is structurally impossible (proof 23):
/// version outside 1..=4 (a future version is refused,
/// never emitted), stratum above 16, precision exponent
/// outside -32..=0, or a negative root delay — the same
/// fields `ntp_validate16` flags. Poll is not refused
/// here: decoded packets round-trip (proof 6).
pub fn ntp_encode16(packet: &NtpPacket16) -> Option<Vec<u8>> {
    if packet.extensions.len() > MAX_NTP_EXTENSIONS16
        || !(1..=4).contains(&packet.version)
        || packet.stratum > 16
        || !(-32..=0).contains(&packet.precision)
        || packet.root_delay_raw < 0
    {
        return None;
    }
    if let Some(mac) = &packet.mac {
        if mac.len() != 20 && mac.len() != 24 {
            return None;
        }
    }
    let total: usize = 48
        + packet
            .extensions
            .iter()
            .map(|e| e.wire_len16())
            .sum::<usize>()
        + packet.mac.as_ref().map_or(0, |m| m.len());
    if total > MAX_NTP_PACKET16 {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.push((packet.leap.code16() << 6) | ((packet.version & 0b111) << 3) | packet.mode.code16());
    out.push(packet.stratum);
    out.push(packet.poll as u8);
    out.push(packet.precision as u8);
    out.extend_from_slice(&packet.root_delay_raw.to_be_bytes());
    out.extend_from_slice(&packet.root_dispersion_raw.to_be_bytes());
    out.extend_from_slice(&packet.reference_id);
    for ts in [
        packet.reference_ts,
        packet.origin_ts,
        packet.receive_ts,
        packet.transmit_ts,
    ] {
        out.extend_from_slice(&ts.secs.to_be_bytes());
        out.extend_from_slice(&ts.frac.to_be_bytes());
    }
    for ext in &packet.extensions {
        let wire = ext.wire_len16();
        out.extend_from_slice(&ext.field_type.to_be_bytes());
        out.extend_from_slice(&(wire as u16).to_be_bytes());
        out.extend_from_slice(&ext.value);
        out.resize(out.len() + (wire - 4 - ext.value.len()), 0);
    }
    if let Some(mac) = &packet.mac {
        out.extend_from_slice(mac);
    }
    Some(out)
}

/// A client request packet (mode 3, version 4) carrying
/// only a transmit timestamp, as SNTP clients send.
pub fn ntp_client_request16(transmit: NtpTimestamp16, poll: i8) -> NtpPacket16 {
    NtpPacket16 {
        mode: NtpMode16::Client,
        poll,
        transmit_ts: transmit,
        ..NtpPacket16::default()
    }
}

/// Build a server response to a request: origin echoes the
/// request's transmit timestamp (the anti-spoofing check a
/// client performs), receive/transmit are the server's.
pub fn ntp_server_response16(
    request: &NtpPacket16,
    stratum: u8,
    reference_id: [u8; 4],
    reference_ts: NtpTimestamp16,
    receive_ts: NtpTimestamp16,
    transmit_ts: NtpTimestamp16,
) -> NtpPacket16 {
    NtpPacket16 {
        leap: NtpLeap16::NoWarning,
        version: request.version,
        mode: NtpMode16::Server,
        stratum,
        poll: request.poll,
        precision: -20,
        root_delay_raw: 0,
        root_dispersion_raw: 0,
        reference_id,
        reference_ts,
        origin_ts: request.transmit_ts,
        receive_ts,
        transmit_ts,
        extensions: Vec::new(),
        mac: None,
    }
}

/// One sanity problem found in a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtpIssue16 {
    /// Version 0 or above 4.
    BadVersion,
    /// Mode reserved/control/private in a time packet.
    BadMode,
    /// Stratum above 16.
    BadStratum,
    /// Leap indicator says unsynchronised but stratum
    /// claims a synchronised source (or vice versa).
    LeapStratumMismatch,
    /// Server/broadcast packet with a zero transmit time.
    ZeroTransmit,
    /// Receive timestamp after transmit timestamp.
    ReceiveAfterTransmit,
    /// Reference timestamp after receive timestamp.
    ReferenceAfterReceive,
    /// Negative root delay (physically impossible).
    NegativeRootDelay,
    /// Root dispersion implausibly large (> 16 s).
    HugeRootDispersion,
    /// Poll exponent outside 4..=17.
    PollOutOfRange,
    /// Precision exponent outside -32..=0.
    PrecisionOutOfRange,
    /// More extension fields than the encoder accepts.
    TooManyExtensions,
    /// MAC trailer not 20/24 bytes.
    BadMacLength,
}

impl NtpIssue16 {
    pub fn label16(self) -> &'static str {
        match self {
            Self::BadVersion => "version outside 1..=4",
            Self::BadMode => "mode is not a time-association mode",
            Self::BadStratum => "stratum above 16",
            Self::LeapStratumMismatch => "leap indicator and stratum disagree",
            Self::ZeroTransmit => "zero transmit timestamp",
            Self::ReceiveAfterTransmit => "receive time after transmit time",
            Self::ReferenceAfterReceive => "reference time after receive time",
            Self::NegativeRootDelay => "negative root delay",
            Self::HugeRootDispersion => "root dispersion over 16 seconds",
            Self::PollOutOfRange => "poll exponent outside 4..=17",
            Self::PrecisionOutOfRange => "precision exponent outside -32..=0",
            Self::TooManyExtensions => "more extension fields than the cap",
            Self::BadMacLength => "MAC trailer is not 20 or 24 bytes",
        }
    }
}

/// Sanity-check a decoded packet. An empty result means
/// the packet is structurally plausible; it says nothing
/// about whether the server is telling the truth (that is
/// Leap-13's intersection test).
pub fn ntp_validate16(packet: &NtpPacket16) -> Vec<NtpIssue16> {
    let mut issues = Vec::new();
    if packet.version == 0 || packet.version > 4 {
        issues.push(NtpIssue16::BadVersion);
    }
    if matches!(
        packet.mode,
        NtpMode16::Reserved | NtpMode16::Control | NtpMode16::Private
    ) {
        issues.push(NtpIssue16::BadMode);
    }
    if packet.stratum > 16 {
        issues.push(NtpIssue16::BadStratum);
    }
    let unsync_leap = packet.leap == NtpLeap16::Unsynchronised;
    let unsync_stratum = packet.stratum == 0 || packet.stratum >= 16;
    if unsync_leap != unsync_stratum
        && matches!(packet.mode, NtpMode16::Server | NtpMode16::Broadcast)
    {
        issues.push(NtpIssue16::LeapStratumMismatch);
    }
    if matches!(packet.mode, NtpMode16::Server | NtpMode16::Broadcast)
        && packet.transmit_ts.is_zero16()
    {
        issues.push(NtpIssue16::ZeroTransmit);
    }
    if !packet.receive_ts.is_zero16()
        && !packet.transmit_ts.is_zero16()
        && packet.receive_ts.diff_secs16(packet.transmit_ts) > 0.0
    {
        issues.push(NtpIssue16::ReceiveAfterTransmit);
    }
    if !packet.reference_ts.is_zero16()
        && !packet.receive_ts.is_zero16()
        && packet.reference_ts.diff_secs16(packet.receive_ts) > 0.0
    {
        issues.push(NtpIssue16::ReferenceAfterReceive);
    }
    if packet.root_delay_raw < 0 {
        issues.push(NtpIssue16::NegativeRootDelay);
    }
    if packet.root_dispersion_raw as f64 / 65_536.0 > 16.0 {
        issues.push(NtpIssue16::HugeRootDispersion);
    }
    if !(4..=17).contains(&packet.poll) {
        issues.push(NtpIssue16::PollOutOfRange);
    }
    // Precision/extensions/MAC were never inspected, so a
    // forged packet read as structurally plausible while
    // the encoder refused it (proof 23).
    if !(-32..=0).contains(&packet.precision) {
        issues.push(NtpIssue16::PrecisionOutOfRange);
    }
    if packet.extensions.len() > MAX_NTP_EXTENSIONS16 {
        issues.push(NtpIssue16::TooManyExtensions);
    }
    if packet
        .mac
        .as_ref()
        .is_some_and(|mac| mac.len() != 20 && mac.len() != 24)
    {
        issues.push(NtpIssue16::BadMacLength);
    }
    issues
}

/// Root distance: half the root delay plus root
/// dispersion — the RFC 5905 bound on total error from
/// the primary reference, seconds.
pub fn ntp_root_distance_secs16(packet: &NtpPacket16) -> f64 {
    ntp_fixed16_to_secs16(packet.root_delay_raw).abs() / 2.0
        + packet.root_dispersion_raw as f64 / 65_536.0
}

/// Dispersion growth: a dispersion figure ages at the
/// maximum frequency error `phi_ppm` (RFC 5905 uses
/// 15 ppm) over `age_secs` since the reference update.
pub fn ntp_dispersion_at16(dispersion_secs: f64, age_secs: f64, phi_ppm: f64) -> Option<f64> {
    if !finite_in16(dispersion_secs, 0.0, 65_536.0)
        || !finite_in16(age_secs, 0.0, 1.0e9)
        || !finite_in16(phi_ppm, 0.0, 1_000_000.0)
    {
        return None;
    }
    Some(dispersion_secs + age_secs * phi_ppm / 1_000_000.0)
}

/// Whether a response's origin timestamp echoes the
/// request's transmit timestamp exactly (the check that
/// ties a response to the request that provoked it).
pub fn ntp_origin_matches16(request: &NtpPacket16, response: &NtpPacket16) -> bool {
    !request.transmit_ts.is_zero16() && response.origin_ts == request.transmit_ts
}

// ---------------------------------------------------------------------
// 2. NMEA 0183 GNSS sentences
// ---------------------------------------------------------------------

/// NMEA checksum: XOR of every byte between `$` and `*`.
pub fn nmea_checksum16(body: &str) -> u8 {
    body.bytes().fold(0u8, |acc, b| acc ^ b)
}

/// Frame a sentence body as `$body*HH\r\n`. `None` for an
/// empty/oversized body or one containing framing
/// characters (`$`, `*`, CR, LF) or non-printable bytes.
pub fn nmea_build_sentence16(body: &str) -> Option<String> {
    if body.is_empty() || body.len() > MAX_NMEA_CHARS16 - 6 {
        return None;
    }
    if !body
        .bytes()
        .all(|b| (0x20..=0x7e).contains(&b) && b != b'$' && b != b'*')
    {
        return None;
    }
    Some(format!("${}*{:02X}\r\n", body, nmea_checksum16(body)))
}

/// A parsed NMEA sentence: two-letter talker id ("GP",
/// "GN", "GL", "GA", "GB", ...), three-letter sentence
/// type ("GGA", "RMC", ...), and the comma-separated
/// fields after the type. Proprietary sentences (`$P...`)
/// report talker "P" and the rest of the first field as
/// the type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NmeaSentence16 {
    pub talker: String,
    pub kind: String,
    pub fields: Vec<String>,
}

impl NmeaSentence16 {
    /// Field `index` (0-based after the type), `None` when
    /// absent or empty — NMEA uses empty fields for
    /// "no data", which callers must not read as zero.
    pub fn field16(&self, index: usize) -> Option<&str> {
        self.fields
            .get(index)
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
    }
}

/// Parse and checksum-verify one NMEA sentence. Leading/
/// trailing whitespace and the CRLF terminator are
/// tolerated; a missing or wrong checksum is refused
/// (a sentence without one is not NMEA 0183).
pub fn nmea_parse_sentence16(text: &str) -> Option<NmeaSentence16> {
    let text = text.trim();
    if text.len() > MAX_NMEA_CHARS16 || !text.starts_with('$') {
        return None;
    }
    let (body, checksum_text) = text[1..].rsplit_once('*')?;
    if checksum_text.len() != 2 {
        return None;
    }
    let expected = u8::from_str_radix(checksum_text, 16).ok()?;
    if nmea_checksum16(body) != expected {
        return None;
    }
    if body.is_empty()
        || !body
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'$' && b != b'*')
    {
        return None;
    }
    let mut parts = body.split(',');
    let head = parts.next()?;
    let fields: Vec<String> = parts.map(|s| s.to_string()).collect();
    if fields.len() > MAX_NMEA_FIELDS16 {
        return None;
    }
    let (talker, kind) = if let Some(rest) = head.strip_prefix('P') {
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        ("P".to_string(), rest.to_string())
    } else {
        if head.len() != 5 || !head.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        (head[..2].to_string(), head[2..].to_string())
    };
    Some(NmeaSentence16 {
        talker,
        kind,
        fields,
    })
}

/// Talker id meaning.
pub fn nmea_talker_label16(talker: &str) -> &'static str {
    match talker {
        "GP" => "GPS",
        "GL" => "GLONASS",
        "GA" => "Galileo",
        "GB" | "BD" => "BeiDou",
        "GQ" => "QZSS",
        "GI" => "NavIC",
        "GN" => "combined GNSS",
        "P" => "proprietary",
        _ => "unknown talker",
    }
}

/// Parse an NMEA time field `hhmmss` or `hhmmss.ss`
/// (UTC) to seconds of day plus fractional seconds.
pub fn nmea_parse_time16(field: &str) -> Option<(u32, f64)> {
    let (hms, frac) = match field.split_once('.') {
        Some((h, f)) => {
            if f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let scale = 10f64.powi(f.len() as i32);
            (h, f.parse::<f64>().ok()? / scale)
        }
        None => (field, 0.0),
    };
    if hms.len() != 6 || !hms.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: u32 = hms[0..2].parse().ok()?;
    let mm: u32 = hms[2..4].parse().ok()?;
    let ss: u32 = hms[4..6].parse().ok()?;
    // ss == 60 is a leap second, only ever 23:59:60;
    // receivers do emit that, but 12:00:60 is corrupt.
    if hh > 23 || mm > 59 || ss > 60 || (ss == 60 && (hh != 23 || mm != 59)) {
        return None;
    }
    Some((hh * 3_600 + mm * 60 + ss.min(59), frac))
}

/// Parse an NMEA date field `ddmmyy`. The two-digit year
/// is read in the GPS era window 1980..=2079.
pub fn nmea_parse_date16(field: &str) -> Option<CivilDate> {
    if field.len() != 6 || !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let day: u32 = field[0..2].parse().ok()?;
    let month: u32 = field[2..4].parse().ok()?;
    let yy: i64 = field[4..6].parse().ok()?;
    let year = if yy >= 80 { 1900 + yy } else { 2000 + yy };
    CivilDate::new(year, month, day)
}

/// Parse an NMEA coordinate: latitude `ddmm.mmmm` with
/// hemisphere N/S, longitude `dddmm.mmmm` with E/W.
/// Returns signed decimal degrees.
pub fn nmea_parse_coordinate16(field: &str, hemisphere: &str, is_latitude: bool) -> Option<f64> {
    let (whole, frac) = match field.split_once('.') {
        Some((w, f)) => {
            if f.is_empty() {
                return None;
            }
            (w, f)
        }
        None => (field, ""),
    };
    let degree_digits = if is_latitude { 2 } else { 3 };
    if whole.len() != degree_digits + 2
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || frac.len() > 8
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let degrees: f64 = whole[..degree_digits].parse().ok()?;
    let minutes_text = format!(
        "{}.{}",
        &whole[degree_digits..],
        if frac.is_empty() { "0" } else { frac }
    );
    let minutes: f64 = minutes_text.parse().ok()?;
    if minutes >= 60.0 {
        return None;
    }
    let limit = if is_latitude { 90.0 } else { 180.0 };
    let value = degrees + minutes / 60.0;
    if value > limit {
        return None;
    }
    let sign = match (is_latitude, hemisphere) {
        (true, "N") | (false, "E") => 1.0,
        (true, "S") | (false, "W") => -1.0,
        _ => return None,
    };
    Some(sign * value)
}

/// Format decimal degrees back to an NMEA coordinate field
/// plus hemisphere letter (4 fractional minute digits,
/// the common receiver precision).
pub fn nmea_format_coordinate16(degrees: f64, is_latitude: bool) -> Option<(String, &'static str)> {
    let limit = if is_latitude { 90.0 } else { 180.0 };
    if !finite_in16(degrees, -limit, limit) {
        return None;
    }
    let hemi = match (is_latitude, degrees < 0.0) {
        (true, false) => "N",
        (true, true) => "S",
        (false, false) => "E",
        (false, true) => "W",
    };
    let abs = degrees.abs();
    let whole = abs.floor();
    let mut minutes = (abs - whole) * 60.0;
    // Round to 4 dp; a 59.99996+ minute carries into degrees.
    minutes = (minutes * 10_000.0).round() / 10_000.0;
    let (whole, minutes) = if minutes >= 60.0 {
        (whole + 1.0, 0.0)
    } else {
        (whole, minutes)
    };
    if whole > limit {
        return None;
    }
    let width = if is_latitude { 2 } else { 3 };
    Some((
        format!("{:0width$}{:07.4}", whole as u32, minutes, width = width),
        hemi,
    ))
}

fn parse_f64_field16(sentence: &NmeaSentence16, index: usize) -> Option<f64> {
    let value: f64 = sentence.field16(index)?.parse().ok()?;
    value.is_finite().then_some(value)
}

fn parse_u32_field16(sentence: &NmeaSentence16, index: usize) -> Option<u32> {
    let field = sentence.field16(index)?;
    if !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

/// Optional numeric field: absent is `Some(None)`, but a
/// present field that does not parse (or is out of the
/// caller's range) refuses the whole sentence instead of
/// silently reading as "no data".
fn opt_f64_field16(
    sentence: &NmeaSentence16,
    index: usize,
    lo: f64,
    hi: f64,
) -> Option<Option<f64>> {
    match sentence.field16(index) {
        None => Some(None),
        Some(_) => parse_f64_field16(sentence, index)
            .filter(|v| (lo..=hi).contains(v))
            .map(Some),
    }
}

/// Coordinate + hemisphere pair: both absent is no
/// position; exactly one present is corrupt.
fn coord_pair16(
    sentence: &NmeaSentence16,
    value_index: usize,
    hemisphere_index: usize,
    is_latitude: bool,
) -> Option<Option<f64>> {
    match (
        sentence.field16(value_index),
        sentence.field16(hemisphere_index),
    ) {
        (None, None) => Some(None),
        (Some(v), Some(h)) => nmea_parse_coordinate16(v, h, is_latitude).map(Some),
        _ => None,
    }
}

/// A units/mode field, when present, must be exactly the
/// expected token.
fn expect_field16(sentence: &NmeaSentence16, index: usize, expected: &str) -> Option<()> {
    match sentence.field16(index) {
        None => Some(()),
        Some(value) if value == expected => Some(()),
        Some(_) => None,
    }
}

/// GGA fix quality label.
pub fn nmea_fix_quality_label16(quality: u32) -> &'static str {
    match quality {
        0 => "no fix",
        1 => "GPS fix (SPS)",
        2 => "DGPS fix",
        3 => "PPS fix",
        4 => "RTK fixed",
        5 => "RTK float",
        6 => "estimated (dead reckoning)",
        7 => "manual input",
        8 => "simulation",
        _ => "unknown quality",
    }
}

/// Dilution-of-precision rating (the usual published
/// bands; lower is better).
pub fn nmea_dop_rating16(dop: f64) -> Option<&'static str> {
    if !finite_in16(dop, 0.0, 1_000.0) {
        return None;
    }
    Some(match dop {
        d if d < 1.0 => "ideal",
        d if d < 2.0 => "excellent",
        d if d < 5.0 => "good",
        d if d < 10.0 => "moderate",
        d if d < 20.0 => "fair",
        _ => "poor",
    })
}

/// Parsed GGA (fix data).
#[derive(Clone, Debug, PartialEq)]
pub struct NmeaGga16 {
    /// UTC seconds of day (fraction separate).
    pub time_secs: u32,
    pub time_frac: f64,
    pub lat_deg: Option<f64>,
    pub lon_deg: Option<f64>,
    pub quality: u32,
    pub satellites: u32,
    pub hdop: Option<f64>,
    /// Antenna altitude above mean sea level, metres.
    pub altitude_m: Option<f64>,
    /// Geoid separation, metres.
    pub geoid_sep_m: Option<f64>,
}

pub fn nmea_parse_gga16(sentence: &NmeaSentence16) -> Option<NmeaGga16> {
    if sentence.kind != "GGA" {
        return None;
    }
    let (time_secs, time_frac) = nmea_parse_time16(sentence.field16(0)?)?;
    let lat_deg = coord_pair16(sentence, 1, 2, true)?;
    let lon_deg = coord_pair16(sentence, 3, 4, false)?;
    let quality = parse_u32_field16(sentence, 5)?;
    if quality > 8 {
        return None;
    }
    // Present-but-invalid satellites/HDOP/units refuse;
    // they used to fabricate 0 / drop to None / pass.
    let satellites = match sentence.field16(6) {
        None => 0,
        Some(_) => parse_u32_field16(sentence, 6)?,
    };
    expect_field16(sentence, 9, "M")?;
    expect_field16(sentence, 11, "M")?;
    Some(NmeaGga16 {
        time_secs,
        time_frac,
        lat_deg,
        lon_deg,
        quality,
        satellites,
        hdop: opt_f64_field16(sentence, 7, 0.0, 1_000.0)?,
        altitude_m: opt_f64_field16(sentence, 8, -1_000.0, 100_000.0)?,
        geoid_sep_m: opt_f64_field16(sentence, 10, -1_000.0, 1_000.0)?,
    })
}

/// Parsed RMC (recommended minimum: time, date, position,
/// ground speed/course).
#[derive(Clone, Debug, PartialEq)]
pub struct NmeaRmc16 {
    pub time_secs: u32,
    pub time_frac: f64,
    /// Status field: 'A' active, 'V' void.
    pub active: bool,
    pub lat_deg: Option<f64>,
    pub lon_deg: Option<f64>,
    /// Speed over ground, knots as transmitted.
    pub speed_knots: Option<f64>,
    /// Course over ground, degrees true.
    pub course_deg: Option<f64>,
    pub date: Option<CivilDate>,
    /// Mode indicator (NMEA 2.3+): A/D/E/N etc.
    pub mode: Option<char>,
}

impl NmeaRmc16 {
    /// Speed over ground in km/h; `None` for a forged
    /// speed outside the parser range (proof 23).
    pub fn speed_kmh16(&self) -> Option<f64> {
        self.speed_knots
            .filter(|kn| finite_in16(*kn, 0.0, 10_000.0))
            .map(|kn| kn * 1.852)
    }
    /// Full Unix instant from date + time, when both are
    /// present. This is the receiver's UTC, leap seconds
    /// already applied by the receiver. A forged date/time
    /// refuses instead of laundering through the epoch.
    pub fn unix16(&self) -> Option<i64> {
        let date = self.date?;
        if !date.is_valid()
            || self.time_secs >= 86_400
            || !finite_in16(self.time_frac, 0.0, 1.0)
            || self.time_frac >= 1.0
        {
            return None;
        }
        date.to_days()
            .checked_mul(86_400)?
            .checked_add(i64::from(self.time_secs))
    }
}

pub fn nmea_parse_rmc16(sentence: &NmeaSentence16) -> Option<NmeaRmc16> {
    if sentence.kind != "RMC" {
        return None;
    }
    let (time_secs, time_frac) = nmea_parse_time16(sentence.field16(0)?)?;
    let status = sentence.field16(1)?;
    if status != "A" && status != "V" {
        return None;
    }
    let lat_deg = coord_pair16(sentence, 2, 3, true)?;
    let lon_deg = coord_pair16(sentence, 4, 5, false)?;
    // A present-but-invalid date/mode refuses instead of
    // silently reading as absent; speed/course are
    // range-checked.
    let date = match sentence.field16(8) {
        None => None,
        Some(field) => Some(nmea_parse_date16(field)?),
    };
    let mode = match sentence.field16(11) {
        None => None,
        Some(field) => {
            let mut chars = field.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) if c.is_ascii_alphabetic() => Some(c),
                _ => return None,
            }
        }
    };
    Some(NmeaRmc16 {
        time_secs,
        time_frac,
        active: status == "A",
        lat_deg,
        lon_deg,
        speed_knots: opt_f64_field16(sentence, 6, 0.0, 10_000.0)?,
        course_deg: match opt_f64_field16(sentence, 7, 0.0, 360.0)? {
            Some(v) if v >= 360.0 => return None,
            other => other,
        },
        date,
        mode,
    })
}

/// Parsed ZDA (UTC date/time and local zone offset — the
/// sentence a clock actually wants from a receiver).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NmeaZda16 {
    pub time_secs: u32,
    pub date: CivilDate,
    /// Local zone hours offset as transmitted (often 0).
    pub zone_hours: i32,
    pub zone_minutes: i32,
}

impl NmeaZda16 {
    pub fn unix16(&self) -> Option<i64> {
        // Forged date/time/zone refuses (proof 23), at the
        // parser's ranges.
        if !self.date.is_valid()
            || self.time_secs >= 86_400
            || !(-13..=14).contains(&self.zone_hours)
            || !(0..=59).contains(&self.zone_minutes)
        {
            return None;
        }
        self.date
            .to_days()
            .checked_mul(86_400)?
            .checked_add(i64::from(self.time_secs))
    }
}

pub fn nmea_parse_zda16(sentence: &NmeaSentence16) -> Option<NmeaZda16> {
    if sentence.kind != "ZDA" {
        return None;
    }
    let (time_secs, _) = nmea_parse_time16(sentence.field16(0)?)?;
    let day = parse_u32_field16(sentence, 1)?;
    let month = parse_u32_field16(sentence, 2)?;
    let year_field = sentence.field16(3)?;
    if year_field.len() != 4 || !year_field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year_field.parse().ok()?;
    // Zone offset: absent reads as 0 (receivers omit
    // it), present-but-invalid or out of range refuses
    // instead of fabricating 0.
    let zone = |index: usize, lo: i32, hi: i32| -> Option<i32> {
        match sentence.field16(index) {
            None => Some(0),
            Some(field) => {
                let value: i32 = field.parse().ok()?;
                (lo..=hi).contains(&value).then_some(value)
            }
        }
    };
    Some(NmeaZda16 {
        time_secs,
        date: CivilDate::new(year, month, day)?,
        zone_hours: zone(4, -13, 14)?,
        zone_minutes: zone(5, 0, 59)?,
    })
}

/// Parsed GSA (DOP and active satellites).
#[derive(Clone, Debug, PartialEq)]
pub struct NmeaGsa16 {
    /// 'A' automatic / 'M' manual selection.
    pub selection: char,
    /// Fix type: 1 none, 2 = 2D, 3 = 3D.
    pub fix_type: u32,
    /// PRNs used in the solution (up to 12 slots).
    pub prns: Vec<u32>,
    pub pdop: Option<f64>,
    pub hdop: Option<f64>,
    pub vdop: Option<f64>,
}

pub fn nmea_parse_gsa16(sentence: &NmeaSentence16) -> Option<NmeaGsa16> {
    if sentence.kind != "GSA" {
        return None;
    }
    let selection_field = sentence.field16(0)?;
    if selection_field.len() != 1 {
        return None;
    }
    let selection = selection_field.chars().next()?;
    if selection != 'A' && selection != 'M' {
        return None;
    }
    let fix_type = parse_u32_field16(sentence, 1)?;
    if !(1..=3).contains(&fix_type) {
        return None;
    }
    let mut prns = Vec::new();
    for i in 2..14 {
        if sentence.field16(i).is_some() {
            // Present-but-invalid, zero, or duplicate PRNs
            // refuse; they used to be skipped silently.
            let prn = parse_u32_field16(sentence, i)?;
            if prn == 0 || prn > 999 || prns.contains(&prn) {
                return None;
            }
            prns.push(prn);
        }
    }
    Some(NmeaGsa16 {
        selection,
        fix_type,
        prns,
        pdop: opt_f64_field16(sentence, 14, 0.0, 1_000.0)?,
        hdop: opt_f64_field16(sentence, 15, 0.0, 1_000.0)?,
        vdop: opt_f64_field16(sentence, 16, 0.0, 1_000.0)?,
    })
}

/// One satellite from a GSV sentence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NmeaSatellite16 {
    pub prn: u32,
    pub elevation_deg: Option<u32>,
    pub azimuth_deg: Option<u32>,
    /// Signal-to-noise ratio, dB-Hz.
    pub snr_dbhz: Option<u32>,
}

/// Parsed GSV (satellites in view, one message of a set).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NmeaGsv16 {
    pub messages: u32,
    pub message_number: u32,
    pub sats_in_view: u32,
    pub satellites: Vec<NmeaSatellite16>,
}

pub fn nmea_parse_gsv16(sentence: &NmeaSentence16) -> Option<NmeaGsv16> {
    if sentence.kind != "GSV" {
        return None;
    }
    let messages = parse_u32_field16(sentence, 0)?;
    let message_number = parse_u32_field16(sentence, 1)?;
    let sats_in_view = parse_u32_field16(sentence, 2)?;
    if messages == 0 || message_number == 0 || message_number > messages {
        return None;
    }
    // Satellite groups of four fields; one trailing
    // field is the NMEA 4.1 signal id. A partial group
    // is corrupt, not ignorable.
    let group_fields = sentence.fields.len().saturating_sub(3);
    if group_fields % 4 > 1 {
        return None;
    }
    let mut satellites = Vec::new();
    let mut i = 3;
    while i + 3 < sentence.fields.len() + 1 && i + 3 <= 3 + group_fields - group_fields % 4 {
        if satellites.len() >= MAX_GSV_SATS16 {
            return None;
        }
        let present = (0..4).any(|k| sentence.field16(i + k).is_some());
        if present {
            // Out-of-range elevation/azimuth/SNR refuse;
            // they used to be nulled while the satellite
            // was still reported.
            let bounded = |index: usize, hi: u32| -> Option<Option<u32>> {
                match sentence.field16(index) {
                    None => Some(None),
                    Some(_) => parse_u32_field16(sentence, index)
                        .filter(|v| *v <= hi)
                        .map(Some),
                }
            };
            let prn = parse_u32_field16(sentence, i)?;
            if prn == 0 || prn > 999 || satellites.iter().any(|s: &NmeaSatellite16| s.prn == prn) {
                // Duplicate PRNs refuse, as in GSA.
                return None;
            }
            satellites.push(NmeaSatellite16 {
                prn,
                elevation_deg: bounded(i + 1, 90)?,
                azimuth_deg: bounded(i + 2, 359)?,
                snr_dbhz: bounded(i + 3, 99)?,
            });
        }
        i += 4;
    }
    if satellites.len() > sats_in_view as usize {
        return None;
    }
    Some(NmeaGsv16 {
        messages,
        message_number,
        sats_in_view,
        satellites,
    })
}

/// Parsed GLL (geographic position) / VTG (track and
/// ground speed) essentials.
#[derive(Clone, Debug, PartialEq)]
pub struct NmeaGll16 {
    pub lat_deg: Option<f64>,
    pub lon_deg: Option<f64>,
    pub time_secs: u32,
    pub active: bool,
}

pub fn nmea_parse_gll16(sentence: &NmeaSentence16) -> Option<NmeaGll16> {
    if sentence.kind != "GLL" {
        return None;
    }
    let lat_deg = coord_pair16(sentence, 0, 1, true)?;
    let lon_deg = coord_pair16(sentence, 2, 3, false)?;
    let (time_secs, _) = nmea_parse_time16(sentence.field16(4)?)?;
    // Status is required and must be A/V; missing or
    // invalid used to fabricate "inactive".
    let active = match sentence.field16(5) {
        Some("A") => true,
        Some("V") => false,
        _ => return None,
    };
    if let Some(mode) = sentence.field16(6) {
        if mode.len() != 1 || !mode.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
    }
    Some(NmeaGll16 {
        lat_deg,
        lon_deg,
        time_secs,
        active,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NmeaVtg16 {
    pub course_true_deg: Option<f64>,
    pub course_magnetic_deg: Option<f64>,
    pub speed_knots: Option<f64>,
    pub speed_kmh: Option<f64>,
}

pub fn nmea_parse_vtg16(sentence: &NmeaSentence16) -> Option<NmeaVtg16> {
    if sentence.kind != "VTG" {
        return None;
    }
    expect_field16(sentence, 1, "T")?;
    expect_field16(sentence, 3, "M")?;
    expect_field16(sentence, 5, "N")?;
    expect_field16(sentence, 7, "K")?;
    let course = |index: usize| -> Option<Option<f64>> {
        match opt_f64_field16(sentence, index, 0.0, 360.0)? {
            Some(v) if v >= 360.0 => None,
            other => Some(other),
        }
    };
    let parsed = NmeaVtg16 {
        course_true_deg: course(0)?,
        course_magnetic_deg: course(2)?,
        speed_knots: opt_f64_field16(sentence, 4, 0.0, 10_000.0)?,
        speed_kmh: opt_f64_field16(sentence, 6, 0.0, 20_000.0)?,
    };
    // An all-empty VTG is no reading at all.
    if parsed.course_true_deg.is_none()
        && parsed.course_magnetic_deg.is_none()
        && parsed.speed_knots.is_none()
        && parsed.speed_kmh.is_none()
    {
        return None;
    }
    Some(parsed)
}

/// Resolve a broadcast 10-bit GPS week number against a
/// reference Unix instant: returns the full week count
/// since the GPS epoch and the Unix instant of that
/// week's start (GPS time; subtract the current GPS−UTC
/// leap offset for UTC). Rollovers: week 0 began
/// 1980-01-06, 1024 at 1999-08-22, 2048 at 2019-04-07,
/// 3072 at 2038-11-21. The era nearest the reference
/// wins, so the reference must be within ±512 weeks
/// (about 9.8 years) of the truth.
pub fn gps_week_rollover16(week10: u32, reference_unix: i64) -> Option<(i64, i64)> {
    if week10 >= 1024 || !bounded_unix16(reference_unix) {
        return None;
    }
    let week_secs: i64 = 7 * 86_400;
    let ref_weeks = (reference_unix - GPS_EPOCH_UNIX16).div_euclid(week_secs);
    // Candidate eras around the reference era.
    let ref_era = ref_weeks.div_euclid(1024);
    let mut best: Option<(i64, i64)> = None;
    for era in ref_era - 1..=ref_era + 1 {
        let full_week = era.checked_mul(1024)?.checked_add(i64::from(week10))?;
        if full_week < 0 {
            continue;
        }
        let start = GPS_EPOCH_UNIX16.checked_add(full_week.checked_mul(week_secs)?)?;
        let dist = (start - reference_unix).unsigned_abs();
        if best.is_none_or(|(_, best_start)| dist < (best_start - reference_unix).unsigned_abs()) {
            best = Some((full_week, start));
        }
    }
    best
}

/// GPS time-of-week (seconds into the GPS week, which
/// starts Sunday 00:00 GPS time) for a Unix instant plus
/// the GPS−UTC leap offset in force.
pub fn gps_time_of_week16(unix: i64, gps_minus_utc_secs: i64) -> Option<(i64, i64)> {
    if !bounded_unix16(unix) || gps_minus_utc_secs.unsigned_abs() > 60 {
        return None;
    }
    let gps = unix.checked_add(gps_minus_utc_secs)?;
    let elapsed = gps.checked_sub(GPS_EPOCH_UNIX16)?;
    Some((
        elapsed.div_euclid(7 * 86_400),
        elapsed.rem_euclid(7 * 86_400),
    ))
}

// ---------------------------------------------------------------------
// 3. Quartz-style cron expressions
// ---------------------------------------------------------------------

/// Day-of-month specification in a Quartz expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuartzDom16 {
    /// `?` — no specific value (the other day field rules).
    Unspecified,
    /// `*` or an explicit list/range/step set of days.
    Days(Vec<u32>),
    /// `L` — last day of the month.
    LastDay,
    /// `LW` — last weekday (Mon–Fri) of the month.
    LastWeekday,
    /// `L-n` — n days before the last day.
    LastMinus(u32),
    /// `nW` — weekday (Mon–Fri) nearest to day n, never
    /// crossing into a neighbouring month.
    NearestWeekday(u32),
}

/// Day-of-week specification (Quartz numbering:
/// 1 = Sunday .. 7 = Saturday).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuartzDow16 {
    /// `?` — no specific value.
    Unspecified,
    /// `*` or an explicit set of weekdays (1..=7).
    Days(Vec<u32>),
    /// `xL` — last weekday x of the month.
    LastOfMonth(u32),
    /// `x#n` — n-th weekday x of the month (n in 1..=5;
    /// months without a fifth such weekday do not fire).
    NthOfMonth(u32, u32),
}

/// A parsed Quartz cron expression:
/// `seconds minutes hours day-of-month month day-of-week
/// [year]`, evaluated at a fixed UTC offset supplied by
/// the caller at query time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuartzCron16 {
    pub seconds: Vec<u32>,
    pub minutes: Vec<u32>,
    pub hours: Vec<u32>,
    pub dom: QuartzDom16,
    pub months: Vec<u32>,
    pub dow: QuartzDow16,
    /// `None` when the year field is absent or `*`.
    pub years: Option<Vec<i64>>,
}

const QUARTZ_MONTH_NAMES16: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const QUARTZ_DOW_NAMES16: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

fn quartz_uint16(token: &str) -> Option<u32> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

fn quartz_value16(token: &str, names: Option<&[&str]>, lo: u32, hi: u32) -> Option<u32> {
    let upper = token.to_ascii_uppercase();
    if let Some(names) = names {
        if let Some(pos) = names.iter().position(|n| *n == upper) {
            return Some(lo + pos as u32);
        }
    }
    let value: u32 = quartz_uint16(token)?;
    (lo..=hi).contains(&value).then_some(value)
}

/// Parse one Quartz field into a sorted value set:
/// `*`, lists, ranges `a-b`, steps `*/n`, `a-b/n`, `a/n`.
fn quartz_field16(field: &str, lo: u32, hi: u32, names: Option<&[&str]>) -> Option<Vec<u32>> {
    if field.is_empty() || field.len() > 128 {
        return None;
    }
    let mut values: Vec<u32> = Vec::new();
    for part in field.split(',') {
        if part.is_empty() {
            return None;
        }
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = quartz_uint16(s)?;
                if step == 0 || step > hi - lo + 1 {
                    return None;
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range_part.split_once('-') {
            (
                quartz_value16(a, names, lo, hi)?,
                quartz_value16(b, names, lo, hi)?,
            )
        } else {
            let single = quartz_value16(range_part, names, lo, hi)?;
            if part.contains('/') {
                (single, hi)
            } else {
                (single, single)
            }
        };
        if start > end {
            return None;
        }
        let mut value = start;
        while value <= end {
            if !values.contains(&value) {
                values.push(value);
            }
            value = value.checked_add(step)?;
        }
    }
    values.sort_unstable();
    if values.is_empty() || values.len() > 128 {
        return None;
    }
    Some(values)
}

fn quartz_parse_dom16(field: &str) -> Option<QuartzDom16> {
    let upper = field.to_ascii_uppercase();
    match upper.as_str() {
        "?" => return Some(QuartzDom16::Unspecified),
        "L" => return Some(QuartzDom16::LastDay),
        "LW" => return Some(QuartzDom16::LastWeekday),
        _ => {}
    }
    if let Some(rest) = upper.strip_prefix("L-") {
        let n: u32 = quartz_uint16(rest)?;
        return (n <= 30).then_some(QuartzDom16::LastMinus(n));
    }
    if let Some(rest) = upper.strip_suffix('W') {
        let n: u32 = quartz_uint16(rest)?;
        return (1..=31)
            .contains(&n)
            .then_some(QuartzDom16::NearestWeekday(n));
    }
    if upper.contains('L') || upper.contains('W') || upper.contains('?') {
        return None;
    }
    Some(QuartzDom16::Days(quartz_field16(field, 1, 31, None)?))
}

fn quartz_parse_dow16(field: &str) -> Option<QuartzDow16> {
    let upper = field.to_ascii_uppercase();
    if upper == "?" {
        return Some(QuartzDow16::Unspecified);
    }
    if upper == "L" {
        // Bare L in day-of-week means 7 (Saturday) in Quartz.
        return Some(QuartzDow16::Days(vec![7]));
    }
    if let Some((day, nth)) = upper.split_once('#') {
        let dow = quartz_value16(day, Some(&QUARTZ_DOW_NAMES16), 1, 7)?;
        let nth: u32 = quartz_uint16(nth)?;
        return (1..=5)
            .contains(&nth)
            .then_some(QuartzDow16::NthOfMonth(dow, nth));
    }
    if let Some(day) = upper.strip_suffix('L') {
        if !day.is_empty() && !day.contains(',') {
            let dow = quartz_value16(day, Some(&QUARTZ_DOW_NAMES16), 1, 7)?;
            return Some(QuartzDow16::LastOfMonth(dow));
        }
    }
    if upper.contains('L') || upper.contains('#') || upper.contains('?') {
        return None;
    }
    Some(QuartzDow16::Days(quartz_field16(
        field,
        1,
        7,
        Some(&QUARTZ_DOW_NAMES16),
    )?))
}

/// Parse a Quartz cron expression. Six fields, or seven
/// with a year (1970..=2099, Quartz's documented range).
/// Exactly one of day-of-month / day-of-week must be `?`
/// — Quartz does not support specifying both, and this
/// parser says so instead of guessing.
pub fn quartz_parse16(expression: &str) -> Option<QuartzCron16> {
    let expression = expression.trim();
    if expression.is_empty() || expression.len() > MAX_QUARTZ_CHARS16 {
        return None;
    }
    let fields: Vec<&str> = expression.split_whitespace().collect();
    if fields.len() != 6 && fields.len() != 7 {
        return None;
    }
    let seconds = quartz_field16(fields[0], 0, 59, None)?;
    let minutes = quartz_field16(fields[1], 0, 59, None)?;
    let hours = quartz_field16(fields[2], 0, 23, None)?;
    let dom = quartz_parse_dom16(fields[3])?;
    let months = quartz_field16(fields[4], 1, 12, Some(&QUARTZ_MONTH_NAMES16))?;
    let dow = quartz_parse_dow16(fields[5])?;
    let dom_unspecified = dom == QuartzDom16::Unspecified;
    let dow_unspecified = dow == QuartzDow16::Unspecified;
    if dom_unspecified == dow_unspecified {
        return None;
    }
    let years = if fields.len() == 7 && fields[6] != "*" {
        Some(
            quartz_field16(fields[6], 1970, 2099, None)?
                .into_iter()
                .map(i64::from)
                .collect(),
        )
    } else {
        None
    };
    Some(QuartzCron16 {
        seconds,
        minutes,
        hours,
        dom,
        months,
        dow,
        years,
    })
}

fn days_in_month16(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

impl QuartzCron16 {
    /// A forged expression (public fields) must satisfy
    /// the parser's invariants before any reader trusts
    /// it: bounded in-range value sets (so the
    /// hours x minutes x seconds cross product is at
    /// most one day), valid day-rule variants, and
    /// exactly one of dom/dow unspecified. Readers
    /// refuse (empty/false/None) rather than overflow,
    /// index a weekday table out of bounds, or allocate
    /// an unbounded cross product.
    fn valid16(&self) -> bool {
        let set_ok = |values: &[u32], lo: u32, hi: u32| {
            !values.is_empty()
                && values.len() <= (hi - lo + 1) as usize
                && values.iter().all(|v| (lo..=hi).contains(v))
        };
        if !set_ok(&self.seconds, 0, 59)
            || !set_ok(&self.minutes, 0, 59)
            || !set_ok(&self.hours, 0, 23)
            || !set_ok(&self.months, 1, 12)
        {
            return false;
        }
        if let Some(years) = &self.years {
            if years.is_empty()
                || years.len() > 130
                || years.iter().any(|y| !(1970..=2099).contains(y))
            {
                return false;
            }
        }
        let dom_ok = match &self.dom {
            QuartzDom16::Unspecified | QuartzDom16::LastDay | QuartzDom16::LastWeekday => true,
            QuartzDom16::Days(days) => set_ok(days, 1, 31),
            QuartzDom16::LastMinus(n) => *n <= 30,
            QuartzDom16::NearestWeekday(n) => (1..=31).contains(n),
        };
        let dow_ok = match &self.dow {
            QuartzDow16::Unspecified => true,
            QuartzDow16::Days(days) => set_ok(days, 1, 7),
            QuartzDow16::LastOfMonth(dow) => (1..=7).contains(dow),
            QuartzDow16::NthOfMonth(dow, nth) => (1..=7).contains(dow) && (1..=5).contains(nth),
        };
        dom_ok
            && dow_ok
            && (self.dom == QuartzDom16::Unspecified) != (self.dow == QuartzDow16::Unspecified)
    }

    /// Sorted seconds-of-day at which the expression fires
    /// on a matching day.
    pub fn times_of_day16(&self) -> Vec<u32> {
        if !self.valid16() {
            return Vec::new();
        }
        let mut times = Vec::new();
        for &h in &self.hours {
            for &m in &self.minutes {
                for &s in &self.seconds {
                    times.push(h * 3_600 + m * 60 + s);
                }
            }
        }
        times.sort_unstable();
        times.dedup();
        times
    }

    fn day_matches16(&self, date: CivilDate) -> bool {
        if !self.valid16() || !self.months.contains(&date.month) {
            return false;
        }
        if let Some(years) = &self.years {
            if !years.contains(&date.year) {
                return false;
            }
        }
        let last = days_in_month16(date.year, date.month);
        // CivilDate weekday: 0 = Sunday. Quartz: 1 = Sunday.
        let quartz_dow = date.weekday() + 1;
        let dom_ok = match &self.dom {
            QuartzDom16::Unspecified => true,
            QuartzDom16::Days(days) => days.contains(&date.day),
            QuartzDom16::LastDay => date.day == last,
            QuartzDom16::LastWeekday => {
                let mut day = last;
                loop {
                    let Some(candidate) = CivilDate::new(date.year, date.month, day) else {
                        return false;
                    };
                    if (1..=5).contains(&candidate.weekday()) {
                        break date.day == day;
                    }
                    day -= 1;
                }
            }
            QuartzDom16::LastMinus(n) => last.checked_sub(*n) == Some(date.day),
            QuartzDom16::NearestWeekday(n) => {
                if *n > last {
                    return false;
                }
                let Some(target) = CivilDate::new(date.year, date.month, *n) else {
                    return false;
                };
                let resolved = match target.weekday() {
                    // Saturday: Friday before, unless that is
                    // the previous month (the 1st), then
                    // Monday the 3rd.
                    6 => {
                        if *n == 1 {
                            3
                        } else {
                            n - 1
                        }
                    }
                    // Sunday: Monday after, unless that is
                    // the next month, then Friday before.
                    0 => {
                        if *n == last {
                            n - 2
                        } else {
                            n + 1
                        }
                    }
                    _ => *n,
                };
                date.day == resolved
            }
        };
        if !dom_ok {
            return false;
        }
        match &self.dow {
            QuartzDow16::Unspecified => true,
            QuartzDow16::Days(days) => days.contains(&quartz_dow),
            QuartzDow16::LastOfMonth(dow) => quartz_dow == *dow && date.day + 7 > last,
            QuartzDow16::NthOfMonth(dow, nth) => {
                quartz_dow == *dow && (date.day - 1) / 7 + 1 == *nth
            }
        }
    }

    /// Whether the expression fires at `unix` read at the
    /// fixed offset `offset_min` (minutes east of UTC).
    pub fn matches16(&self, unix: i64, offset_min: i32) -> bool {
        if !bounded_unix16(unix) || !(-12 * 60..=14 * 60).contains(&offset_min) {
            return false;
        }
        let local = unix + i64::from(offset_min) * 60;
        let days = local.div_euclid(86_400);
        let sod = local.rem_euclid(86_400) as u32;
        let Some(date) = CivilDate::from_days(days) else {
            return false;
        };
        self.day_matches16(date) && self.times_of_day16().binary_search(&sod).is_ok()
    }

    /// First fire instant strictly after `after_unix`, at
    /// the fixed offset. Searches day by day up to
    /// [`MAX_QUARTZ_SEARCH_DAYS16`]; `None` when nothing
    /// fires in that window (e.g. a year field in the
    /// past, or Feb 30).
    pub fn next_after16(&self, after_unix: i64, offset_min: i32) -> Option<i64> {
        if !bounded_unix16(after_unix) || !(-12 * 60..=14 * 60).contains(&offset_min) {
            return None;
        }
        let offset_secs = i64::from(offset_min) * 60;
        let local = after_unix.checked_add(offset_secs)?;
        let first_day = local.div_euclid(86_400);
        let start_sod = local.rem_euclid(86_400) as u32;
        let times = self.times_of_day16();
        for delta in 0..=MAX_QUARTZ_SEARCH_DAYS16 {
            let day = first_day.checked_add(delta)?;
            let Some(date) = CivilDate::from_days(day) else {
                continue;
            };
            if !self.day_matches16(date) {
                continue;
            }
            // Binary-search past today's elapsed times
            // instead of rescanning from midnight (a
            // per-second expression has 86,400 of them).
            let idx = if delta == 0 {
                times.partition_point(|&sod| sod <= start_sod)
            } else {
                0
            };
            if let Some(&sod) = times.get(idx) {
                let candidate = day
                    .checked_mul(86_400)?
                    .checked_add(i64::from(sod))?
                    .checked_sub(offset_secs)?;
                if candidate > after_unix {
                    return Some(candidate);
                }
            }
        }
        None
    }

    /// The next `count` fire instants after `after_unix`
    /// (capped at [`MAX_QUARTZ_OCCURRENCES16`]).
    pub fn next_n16(&self, after_unix: i64, offset_min: i32, count: usize) -> Vec<i64> {
        // Walk days once with the times-of-day computed
        // once. Delegating to `next_after16` per occurrence
        // rebuilt and re-sorted up to 86,400 times and
        // rescanned them from midnight each time, which is
        // quadratic in the occurrence count for dense
        // expressions. Semantics match repeated
        // `next_after16`: each next fire may lie up to
        // `MAX_QUARTZ_SEARCH_DAYS16` days past the previous.
        let target = count.min(MAX_QUARTZ_OCCURRENCES16);
        let mut out = Vec::new();
        if target == 0 || !bounded_unix16(after_unix) || !(-12 * 60..=14 * 60).contains(&offset_min)
        {
            return out;
        }
        let offset_secs = i64::from(offset_min) * 60;
        let Some(local) = after_unix.checked_add(offset_secs) else {
            return out;
        };
        let first_day = local.div_euclid(86_400);
        let start_sod = local.rem_euclid(86_400) as u32;
        let times = self.times_of_day16();
        if times.is_empty() {
            return out;
        }
        let mut day = first_day;
        let mut limit_day = first_day.saturating_add(MAX_QUARTZ_SEARCH_DAYS16);
        while out.len() < target && day <= limit_day {
            if let Some(date) = CivilDate::from_days(day) {
                if self.day_matches16(date) {
                    let idx = if day == first_day {
                        times.partition_point(|&sod| sod <= start_sod)
                    } else {
                        0
                    };
                    for &sod in &times[idx..] {
                        let Some(candidate) = day
                            .checked_mul(86_400)
                            .and_then(|v| v.checked_add(i64::from(sod)))
                            .and_then(|v| v.checked_sub(offset_secs))
                        else {
                            return out;
                        };
                        if candidate > after_unix {
                            out.push(candidate);
                            limit_day = day.saturating_add(MAX_QUARTZ_SEARCH_DAYS16);
                            if out.len() >= target {
                                break;
                            }
                        }
                    }
                }
            }
            let Some(next_day) = day.checked_add(1) else {
                break;
            };
            day = next_day;
        }
        out
    }

    /// Plain-English summary of the day rule (the part
    /// Quartz adds over five-field cron).
    pub fn describe_day_rule16(&self) -> String {
        if !self.valid16() {
            return "invalid day rule".to_string();
        }
        match (&self.dom, &self.dow) {
            (QuartzDom16::LastDay, _) => "on the last day of the month".to_string(),
            (QuartzDom16::LastWeekday, _) => "on the last weekday of the month".to_string(),
            (QuartzDom16::LastMinus(n), _) => {
                format!("{n} day(s) before the last day of the month")
            }
            (QuartzDom16::NearestWeekday(n), _) => {
                format!("on the weekday nearest day {n} of the month")
            }
            (_, QuartzDow16::LastOfMonth(dow)) => format!(
                "on the last {} of the month",
                QUARTZ_DOW_NAMES16[(*dow - 1) as usize]
            ),
            (_, QuartzDow16::NthOfMonth(dow, nth)) => format!(
                "on occurrence {nth} of {} in the month",
                QUARTZ_DOW_NAMES16[(*dow - 1) as usize]
            ),
            (QuartzDom16::Days(days), _) => format!("on day(s) {days:?} of the month"),
            (_, QuartzDow16::Days(days)) => {
                let names: Vec<&str> = days
                    .iter()
                    .map(|d| QUARTZ_DOW_NAMES16[(*d - 1) as usize])
                    .collect();
                format!("on {}", names.join(", "))
            }
            _ => "every day".to_string(),
        }
    }
}

/// Convenience: parse and find the next fire instant.
pub fn quartz_next16(expression: &str, after_unix: i64, offset_min: i32) -> Option<i64> {
    quartz_parse16(expression)?.next_after16(after_unix, offset_min)
}

// ---------------------------------------------------------------------
// 4. Hindu panchanga elements
// ---------------------------------------------------------------------

/// Tithi names, Shukla (bright) half then Krishna (dark)
/// half; index 14 is Purnima (full), 29 is Amavasya (new).
pub const TITHI_NAMES16: [&str; 30] = [
    "Pratipada",
    "Dwitiya",
    "Tritiya",
    "Chaturthi",
    "Panchami",
    "Shashthi",
    "Saptami",
    "Ashtami",
    "Navami",
    "Dashami",
    "Ekadashi",
    "Dwadashi",
    "Trayodashi",
    "Chaturdashi",
    "Purnima",
    "Pratipada",
    "Dwitiya",
    "Tritiya",
    "Chaturthi",
    "Panchami",
    "Shashthi",
    "Saptami",
    "Ashtami",
    "Navami",
    "Dashami",
    "Ekadashi",
    "Dwadashi",
    "Trayodashi",
    "Chaturdashi",
    "Amavasya",
];

/// The 27 nakshatras in order from 0° sidereal Aries.
pub const NAKSHATRA_NAMES16: [&str; 27] = [
    "Ashwini",
    "Bharani",
    "Krittika",
    "Rohini",
    "Mrigashira",
    "Ardra",
    "Punarvasu",
    "Pushya",
    "Ashlesha",
    "Magha",
    "Purva Phalguni",
    "Uttara Phalguni",
    "Hasta",
    "Chitra",
    "Swati",
    "Vishakha",
    "Anuradha",
    "Jyeshtha",
    "Mula",
    "Purva Ashadha",
    "Uttara Ashadha",
    "Shravana",
    "Dhanishta",
    "Shatabhisha",
    "Purva Bhadrapada",
    "Uttara Bhadrapada",
    "Revati",
];

/// The 27 yogas (Sun+Moon sidereal longitude in
/// 13°20′ steps).
pub const YOGA_NAMES16: [&str; 27] = [
    "Vishkumbha",
    "Priti",
    "Ayushman",
    "Saubhagya",
    "Shobhana",
    "Atiganda",
    "Sukarma",
    "Dhriti",
    "Shula",
    "Ganda",
    "Vriddhi",
    "Dhruva",
    "Vyaghata",
    "Harshana",
    "Vajra",
    "Siddhi",
    "Vyatipata",
    "Variyana",
    "Parigha",
    "Shiva",
    "Siddha",
    "Sadhya",
    "Shubha",
    "Shukla",
    "Brahma",
    "Indra",
    "Vaidhriti",
];

/// Karana names in cycle order. The seven movable
/// (chara) karanas repeat; Shakuni, Chatushpada, Naga,
/// and Kimstughna are the fixed ones around Amavasya.
pub const KARANA_MOVABLE16: [&str; 7] = [
    "Bava", "Balava", "Kaulava", "Taitila", "Garaja", "Vanija", "Vishti",
];

/// Vara (weekday) names, Sunday first.
pub const VARA_NAMES16: [&str; 7] = [
    "Ravivara",
    "Somavara",
    "Mangalavara",
    "Budhavara",
    "Guruvara",
    "Shukravara",
    "Shanivara",
];

/// Lahiri (Chitrapaksha) ayanamsa in degrees, linear
/// model: 23.853° at J2000 growing by about 50.29″/year.
/// Good to a few arcminutes over 1900..2100, which is
/// below the Moon-series error it feeds.
pub fn lahiri_ayanamsa16(unix: i64) -> Option<f64> {
    if !bounded_unix16(unix) {
        return None;
    }
    let years_since_j2000 = (unix as f64 - 946_728_000.0) / (365.25 * 86_400.0);
    Some(23.853 + years_since_j2000 * (50.29 / 3_600.0))
}

/// Panchanga elements at an instant. Longitudes are
/// sidereal (Lahiri); `tithi_index` 0..=29 counts from
/// the new moon, `paksha` is "Shukla" for 0..=14 and
/// "Krishna" for 15..=29.
#[derive(Clone, Debug, PartialEq)]
pub struct Panchanga16 {
    pub ayanamsa_deg: f64,
    pub sun_sidereal_deg: f64,
    pub moon_sidereal_deg: f64,
    /// Moon−Sun elongation, 0..360 (0 new, 180 full).
    pub elongation_deg: f64,
    pub tithi_index: u32,
    pub tithi_name: &'static str,
    pub paksha: &'static str,
    /// Fraction of the current tithi already elapsed, 0..1.
    pub tithi_fraction: f64,
    pub nakshatra_index: u32,
    pub nakshatra_name: &'static str,
    /// Pada (quarter) of the nakshatra, 1..=4.
    pub pada: u32,
    pub yoga_index: u32,
    pub yoga_name: &'static str,
    /// Karana index 0..=59 (half-tithis from new moon).
    pub karana_index: u32,
    pub karana_name: &'static str,
    /// Weekday at the fixed offset, 0 = Sunday.
    pub weekday: u32,
    pub vara_name: &'static str,
}

/// Karana name for a half-tithi index 0..=59. The first
/// half of Shukla Pratipada is the fixed Kimstughna; the
/// seven movable karanas then cycle eight times; the
/// last three half-tithis are Shakuni, Chatushpada, Naga.
pub fn karana_name16(index: u32) -> Option<&'static str> {
    match index {
        0 => Some("Kimstughna"),
        1..=56 => Some(KARANA_MOVABLE16[((index - 1) % 7) as usize]),
        57 => Some("Shakuni"),
        58 => Some("Chatushpada"),
        59 => Some("Naga"),
        _ => None,
    }
}

/// Panchanga at `unix`, with the weekday read at the
/// fixed offset `offset_min`. (Traditional panchanga
/// assigns the tithi prevailing at local sunrise; this
/// returns the elements at the instant itself and leaves
/// sunrise assignment to the caller, who has `solar`.)
pub fn panchanga16(unix: i64, offset_min: i32) -> Option<Panchanga16> {
    if !bounded_unix16(unix) || !(-12 * 60..=14 * 60).contains(&offset_min) {
        return None;
    }
    let moon = moon_state14(unix)?;
    let ayanamsa = lahiri_ayanamsa16(unix)?;
    let sun_sidereal = norm360_16(moon.sun_longitude_deg - ayanamsa);
    let moon_sidereal = norm360_16(moon.longitude_deg - ayanamsa);
    let elongation = norm360_16(moon_sidereal - sun_sidereal);
    let tithi_exact = elongation / 12.0;
    let tithi_index = (tithi_exact.floor() as u32).min(29);
    // Nakshatra: 13°20′ of sidereal Moon longitude each.
    let nak_exact = moon_sidereal / (360.0 / 27.0);
    let nakshatra_index = (nak_exact.floor() as u32).min(26);
    let pada = ((nak_exact.fract() * 4.0).floor() as u32).min(3) + 1;
    let yoga_exact = norm360_16(sun_sidereal + moon_sidereal) / (360.0 / 27.0);
    let yoga_index = (yoga_exact.floor() as u32).min(26);
    let karana_index = ((elongation / 6.0).floor() as u32).min(59);
    let local = unix + i64::from(offset_min) * 60;
    let days = local.div_euclid(86_400);
    // 1970-01-01 was a Thursday (weekday 4).
    let weekday = (days + 4).rem_euclid(7) as u32;
    Some(Panchanga16 {
        ayanamsa_deg: ayanamsa,
        sun_sidereal_deg: sun_sidereal,
        moon_sidereal_deg: moon_sidereal,
        elongation_deg: elongation,
        tithi_index,
        tithi_name: TITHI_NAMES16[tithi_index as usize],
        paksha: if tithi_index < 15 {
            "Shukla"
        } else {
            "Krishna"
        },
        tithi_fraction: tithi_exact.fract(),
        nakshatra_index,
        nakshatra_name: NAKSHATRA_NAMES16[nakshatra_index as usize],
        pada,
        yoga_index,
        yoga_name: YOGA_NAMES16[yoga_index as usize],
        karana_index,
        karana_name: karana_name16(karana_index)?,
        weekday,
        vara_name: VARA_NAMES16[weekday as usize],
    })
}

/// Approximate instant the current tithi ends, found by
/// stepping the elongation forward. A tithi lasts roughly
/// 19–26 hours; the search steps hourly then bisects.
/// Accuracy inherits the Moon model (minutes).
pub fn tithi_end16(unix: i64) -> Option<i64> {
    let start = panchanga16(unix, 0)?;
    let target = (f64::from(start.tithi_index) + 1.0) * 12.0;
    // Elongation increases monotonically at ~12.2°/day;
    // measure progress relative to the start so the wrap
    // at 360 needs no special case.
    let progress = |at: i64| -> Option<f64> {
        let p = panchanga16(at, 0)?;
        Some(norm360_16(p.elongation_deg - start.elongation_deg))
    };
    let needed = norm360_16(target - start.elongation_deg);
    let mut lo = unix;
    let mut hi = unix.checked_add(3_600)?;
    while progress(hi)? < needed {
        lo = hi;
        hi = hi.checked_add(3_600)?;
        if hi - unix > 48 * 3_600 {
            return None;
        }
    }
    for _ in 0..40 {
        let mid = lo + (hi - lo) / 2;
        if progress(mid)? < needed {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(hi)
}

/// Approximate instant the current nakshatra ends (the
/// Moon crosses the next 13°20′ sidereal boundary).
pub fn nakshatra_end16(unix: i64) -> Option<i64> {
    let start = panchanga16(unix, 0)?;
    let span = 360.0 / 27.0;
    let boundary = (f64::from(start.nakshatra_index) + 1.0) * span;
    let needed = norm360_16(boundary - start.moon_sidereal_deg);
    let progress = |at: i64| -> Option<f64> {
        let p = panchanga16(at, 0)?;
        Some(norm360_16(p.moon_sidereal_deg - start.moon_sidereal_deg))
    };
    let mut lo = unix;
    let mut hi = unix.checked_add(3_600)?;
    while progress(hi)? < needed {
        lo = hi;
        hi = hi.checked_add(3_600)?;
        if hi - unix > 48 * 3_600 {
            return None;
        }
    }
    for _ in 0..40 {
        let mid = lo + (hi - lo) / 2;
        if progress(mid)? < needed {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(hi)
}

// ---------------------------------------------------------------------
// 5. Major meteor showers
// ---------------------------------------------------------------------

/// One major meteor shower. The peak is pinned by solar
/// longitude (the stable definition — calendar dates
/// drift with the leap cycle), the activity window is
/// the usual visual range in solar-longitude degrees
/// either side of the peak, and ZHR is the zenithal
/// hourly rate under ideal conditions.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeteorShower16 {
    pub name: &'static str,
    pub peak_solar_longitude_deg: f64,
    /// Half-width of the activity window, degrees of
    /// solar longitude (about one day per degree).
    pub window_deg: f64,
    pub radiant_ra_deg: f64,
    pub radiant_dec_deg: f64,
    pub zhr: f64,
    /// Geocentric entry velocity, km/s.
    pub velocity_km_s: f64,
    pub parent: &'static str,
}

/// The major annual showers (IMO working list values,
/// rounded; ZHRs are typical maxima, variable showers
/// like the Draconids can outburst far beyond them).
pub const METEOR_SHOWERS16: &[MeteorShower16] = &[
    MeteorShower16 {
        name: "Quadrantids",
        peak_solar_longitude_deg: 283.16,
        window_deg: 6.0,
        radiant_ra_deg: 230.0,
        radiant_dec_deg: 49.0,
        zhr: 80.0,
        velocity_km_s: 41.0,
        parent: "2003 EH1",
    },
    MeteorShower16 {
        name: "Alpha Centaurids",
        peak_solar_longitude_deg: 319.2,
        window_deg: 8.0,
        radiant_ra_deg: 210.0,
        radiant_dec_deg: -59.0,
        zhr: 6.0,
        velocity_km_s: 56.0,
        parent: "unknown",
    },
    MeteorShower16 {
        name: "Lyrids",
        peak_solar_longitude_deg: 32.32,
        window_deg: 5.0,
        radiant_ra_deg: 271.0,
        radiant_dec_deg: 34.0,
        zhr: 18.0,
        velocity_km_s: 49.0,
        parent: "C/1861 G1 Thatcher",
    },
    MeteorShower16 {
        name: "Eta Aquariids",
        peak_solar_longitude_deg: 45.5,
        window_deg: 12.0,
        radiant_ra_deg: 338.0,
        radiant_dec_deg: -1.0,
        zhr: 50.0,
        velocity_km_s: 66.0,
        parent: "1P/Halley",
    },
    MeteorShower16 {
        name: "June Bootids",
        peak_solar_longitude_deg: 95.7,
        window_deg: 6.0,
        radiant_ra_deg: 224.0,
        radiant_dec_deg: 48.0,
        zhr: 5.0,
        velocity_km_s: 18.0,
        parent: "7P/Pons-Winnecke",
    },
    MeteorShower16 {
        name: "Southern Delta Aquariids",
        peak_solar_longitude_deg: 125.0,
        window_deg: 14.0,
        radiant_ra_deg: 340.0,
        radiant_dec_deg: -16.0,
        zhr: 25.0,
        velocity_km_s: 41.0,
        parent: "96P/Machholz",
    },
    MeteorShower16 {
        name: "Alpha Capricornids",
        peak_solar_longitude_deg: 127.0,
        window_deg: 12.0,
        radiant_ra_deg: 307.0,
        radiant_dec_deg: -10.0,
        zhr: 5.0,
        velocity_km_s: 23.0,
        parent: "169P/NEAT",
    },
    MeteorShower16 {
        name: "Perseids",
        peak_solar_longitude_deg: 140.0,
        window_deg: 16.0,
        radiant_ra_deg: 48.0,
        radiant_dec_deg: 58.0,
        zhr: 100.0,
        velocity_km_s: 59.0,
        parent: "109P/Swift-Tuttle",
    },
    MeteorShower16 {
        name: "Draconids",
        peak_solar_longitude_deg: 195.4,
        window_deg: 4.0,
        radiant_ra_deg: 262.0,
        radiant_dec_deg: 54.0,
        zhr: 10.0,
        velocity_km_s: 20.0,
        parent: "21P/Giacobini-Zinner",
    },
    MeteorShower16 {
        name: "Orionids",
        peak_solar_longitude_deg: 208.0,
        window_deg: 12.0,
        radiant_ra_deg: 95.0,
        radiant_dec_deg: 16.0,
        zhr: 20.0,
        velocity_km_s: 66.0,
        parent: "1P/Halley",
    },
    MeteorShower16 {
        name: "Southern Taurids",
        peak_solar_longitude_deg: 223.0,
        window_deg: 20.0,
        radiant_ra_deg: 52.0,
        radiant_dec_deg: 15.0,
        zhr: 5.0,
        velocity_km_s: 27.0,
        parent: "2P/Encke",
    },
    MeteorShower16 {
        name: "Northern Taurids",
        peak_solar_longitude_deg: 230.0,
        window_deg: 20.0,
        radiant_ra_deg: 58.0,
        radiant_dec_deg: 22.0,
        zhr: 5.0,
        velocity_km_s: 29.0,
        parent: "2P/Encke",
    },
    MeteorShower16 {
        name: "Leonids",
        peak_solar_longitude_deg: 235.27,
        window_deg: 8.0,
        radiant_ra_deg: 152.0,
        radiant_dec_deg: 22.0,
        zhr: 15.0,
        velocity_km_s: 71.0,
        parent: "55P/Tempel-Tuttle",
    },
    MeteorShower16 {
        name: "Geminids",
        peak_solar_longitude_deg: 262.2,
        window_deg: 10.0,
        radiant_ra_deg: 112.0,
        radiant_dec_deg: 33.0,
        zhr: 120.0,
        velocity_km_s: 35.0,
        parent: "3200 Phaethon",
    },
    MeteorShower16 {
        name: "Ursids",
        peak_solar_longitude_deg: 270.7,
        window_deg: 5.0,
        radiant_ra_deg: 217.0,
        radiant_dec_deg: 76.0,
        zhr: 10.0,
        velocity_km_s: 33.0,
        parent: "8P/Tuttle",
    },
];

/// Activity factor 0..=1 at a solar longitude: a
/// triangular profile peaking at the catalogue longitude
/// and reaching zero at the window edge. (Real profiles
/// are asymmetric; the triangle is the stated model.)
pub fn meteor_activity16(shower: &MeteorShower16, solar_longitude_deg: f64) -> f64 {
    if !solar_longitude_deg.is_finite()
        || !shower.window_deg.is_finite()
        || shower.window_deg <= 0.0
        || !shower.peak_solar_longitude_deg.is_finite()
    {
        return 0.0;
    }
    let distance = ang_diff16(solar_longitude_deg, shower.peak_solar_longitude_deg).abs();
    (1.0 - distance / shower.window_deg).clamp(0.0, 1.0)
}

/// A shower's state at an instant and place.
#[derive(Clone, Debug, PartialEq)]
pub struct MeteorOutlook16 {
    pub name: &'static str,
    /// Activity factor 0..=1 (1 at peak).
    pub activity: f64,
    /// Radiant altitude, degrees (negative: below horizon).
    pub radiant_altitude_deg: f64,
    pub radiant_azimuth_deg: f64,
    /// Estimated visible rate per hour under the stated
    /// corrections; 0 when the radiant is down.
    pub estimated_rate_per_hour: f64,
    pub zhr: f64,
    pub parent: &'static str,
}

/// Estimated visible rate: ZHR × activity × sin(radiant
/// altitude) × limiting-magnitude correction
/// (r^(6.5−LM) with population index r = 2.5) × a moon
/// penalty of (1 − 0.8 × illumination) when the Moon is
/// up. This is the standard visual-observer correction
/// shape with stated constants, not a promise.
pub fn meteor_rate_estimate16(
    shower: &MeteorShower16,
    activity: f64,
    radiant_altitude_deg: f64,
    limiting_magnitude: f64,
    moon_illumination: f64,
) -> Option<f64> {
    if !finite_in16(activity, 0.0, 1.0)
        || !finite_in16(radiant_altitude_deg, -90.0, 90.0)
        || !finite_in16(limiting_magnitude, 0.0, 8.0)
        || !finite_in16(moon_illumination, 0.0, 1.0)
        || !finite_in16(shower.zhr, 0.0, 1.0e6)
    {
        return None;
    }
    if radiant_altitude_deg <= 0.0 {
        return Some(0.0);
    }
    let altitude_factor = radiant_altitude_deg.to_radians().sin();
    let lm_factor = 2.5f64.powf(limiting_magnitude - 6.5);
    let moon_factor = 1.0 - 0.8 * moon_illumination;
    Some(shower.zhr * activity * altitude_factor * lm_factor * moon_factor)
}

/// Outlook for every catalogue shower active at `unix`
/// (activity > 0), best estimated rate first, for an
/// observer at lat/lon under a sky of the given limiting
/// magnitude. Moon illumination comes from the Leap-14
/// Moon model.
pub fn meteor_outlook16(
    unix: i64,
    lat_deg: f64,
    lon_deg: f64,
    limiting_magnitude: f64,
) -> Option<Vec<MeteorOutlook16>> {
    if !bounded_unix16(unix)
        || !finite_in16(lat_deg, -90.0, 90.0)
        || !finite_in16(lon_deg, -180.0, 180.0)
        || !finite_in16(limiting_magnitude, 0.0, 8.0)
    {
        return None;
    }
    let solar_longitude = sun_longitude_deg(unix)?;
    let moon_illumination = moon_state14(unix).map_or(0.0, |m| m.illumination);
    let mut out = Vec::new();
    for shower in METEOR_SHOWERS16 {
        let activity = meteor_activity16(shower, solar_longitude);
        if activity <= 0.0 {
            continue;
        }
        let horizontal = equatorial_to_horizontal(
            Equatorial {
                ra_deg: shower.radiant_ra_deg,
                dec_deg: shower.radiant_dec_deg,
            },
            lat_deg,
            lon_deg,
            unix,
        )?;
        let rate = meteor_rate_estimate16(
            shower,
            activity,
            horizontal.altitude_deg,
            limiting_magnitude,
            moon_illumination,
        )?;
        out.push(MeteorOutlook16 {
            name: shower.name,
            activity,
            radiant_altitude_deg: horizontal.altitude_deg,
            radiant_azimuth_deg: horizontal.azimuth_deg,
            estimated_rate_per_hour: rate,
            zhr: shower.zhr,
            parent: shower.parent,
        });
    }
    out.sort_by(|a, b| {
        b.estimated_rate_per_hour
            .partial_cmp(&a.estimated_rate_per_hour)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out.truncate(MAX_METEOR_RESULTS16);
    Some(out)
}

/// Instant in `year` when the Sun reaches a shower's peak
/// solar longitude, by bisection over the year. Peak
/// dates drift by hours across the leap cycle; this
/// resolves the actual crossing for the year asked.
pub fn meteor_peak_unix16(shower: &MeteorShower16, year: i64) -> Option<i64> {
    if !(1..=9999).contains(&year) {
        return None;
    }
    let start = days_from_civil(year, 1, 1).checked_mul(86_400)?;
    let end = days_from_civil(year + 1, 1, 1).checked_mul(86_400)?;
    // Scan in 6-hour steps for the upward crossing of the
    // signed angular difference, then bisect.
    let diff = |unix: i64| -> Option<f64> {
        Some(ang_diff16(
            sun_longitude_deg(unix)?,
            shower.peak_solar_longitude_deg,
        ))
    };
    let step = 6 * 3_600;
    let mut lo = start;
    let mut lo_diff = diff(lo)?;
    let mut cursor = start + step;
    while cursor <= end {
        let cursor_diff = diff(cursor)?;
        if lo_diff < 0.0 && cursor_diff >= 0.0 && cursor_diff - lo_diff < 10.0 {
            let (mut a, mut b) = (lo, cursor);
            for _ in 0..40 {
                let mid = a + (b - a) / 2;
                if diff(mid)? < 0.0 {
                    a = mid;
                } else {
                    b = mid;
                }
            }
            return Some(b);
        }
        lo = cursor;
        lo_diff = cursor_diff;
        cursor += step;
    }
    None
}

/// The next shower peak at or after `unix` (searching
/// this year and next), with the shower.
pub fn next_meteor_peak16(unix: i64) -> Option<(&'static MeteorShower16, i64)> {
    if !bounded_unix16(unix) {
        return None;
    }
    let (year, _, _) = civil_from_days(unix.div_euclid(86_400));
    let mut best: Option<(&'static MeteorShower16, i64)> = None;
    for candidate_year in [year, year + 1] {
        for shower in METEOR_SHOWERS16 {
            if let Some(peak) = meteor_peak_unix16(shower, candidate_year) {
                if peak >= unix && best.is_none_or(|(_, best_peak)| peak < best_peak) {
                    best = Some((shower, peak));
                }
            }
        }
        if best.is_some() {
            break;
        }
    }
    best
}

// ---------------------------------------------------------------------
// 6. Timing-policy algorithms: limiters, backoff, breaker
// ---------------------------------------------------------------------

/// Outcome of a limiter admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitDecision16 {
    pub allowed: bool,
    /// Milliseconds until a retry could succeed (0 when
    /// allowed).
    pub retry_after_ms: i64,
    /// Remaining allowance after this decision, in whole
    /// tokens/requests where the model has such a notion.
    pub remaining: i64,
}

fn valid_ms16(ms: i64) -> bool {
    ms.unsigned_abs() <= MAX_UNIX_MAGNITUDE16 as u64
}

/// Token bucket: `capacity` tokens, refilling
/// continuously at `refill_per_sec`. Tokens are tracked
/// in milli-tokens internally so fractional refill is
/// exact integer arithmetic. Timestamps are caller-
/// supplied milliseconds; a timestamp earlier than the
/// last refill is treated as no elapsed time (clock steps
/// backwards do not mint tokens).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBucket16 {
    capacity_milli: i64,
    refill_milli_per_sec: i64,
    tokens_milli: i64,
    /// Sub-milli-token refill numerator carried between
    /// polls, so polling faster than one milli-token per
    /// interval does not discard fractional progress.
    refill_remainder: i128,
    last_ms: Option<i64>,
}

impl TokenBucket16 {
    pub fn new16(capacity: u32, refill_per_sec: f64) -> Option<Self> {
        if capacity == 0 || capacity > 1_000_000 {
            return None;
        }
        if !finite_in16(refill_per_sec, 0.001, 1_000_000.0) {
            return None;
        }
        let refill_milli_per_sec = (refill_per_sec * 1_000.0).round() as i64;
        if refill_milli_per_sec <= 0 {
            return None;
        }
        Some(Self {
            capacity_milli: i64::from(capacity) * 1_000,
            refill_milli_per_sec,
            tokens_milli: i64::from(capacity) * 1_000,
            refill_remainder: 0,
            last_ms: None,
        })
    }

    fn refill16(&mut self, now_ms: i64) {
        if let Some(last) = self.last_ms {
            let elapsed = now_ms.saturating_sub(last);
            if elapsed > 0 {
                // milli-tokens gained = elapsed_ms *
                // refill_milli_per_sec / 1000, widened, with
                // the sub-milli remainder carried forward:
                // truncating it each poll starved slow
                // refills polled frequently. Once the bucket
                // is full the excess (and remainder) is
                // discarded, as refill while full is wasted.
                let numerator =
                    elapsed as i128 * self.refill_milli_per_sec as i128 + self.refill_remainder;
                let gained = numerator / 1_000;
                if i128::from(self.tokens_milli) + gained >= i128::from(self.capacity_milli) {
                    self.tokens_milli = self.capacity_milli;
                    self.refill_remainder = 0;
                } else {
                    self.tokens_milli += gained as i64;
                    self.refill_remainder = numerator % 1_000;
                }
            }
        }
        if self.last_ms.is_none_or(|last| now_ms > last) {
            self.last_ms = Some(now_ms);
        }
    }

    /// Tokens available at `now_ms` (fractional).
    pub fn available16(&mut self, now_ms: i64) -> Option<f64> {
        if !valid_ms16(now_ms) {
            return None;
        }
        self.refill16(now_ms);
        Some(self.tokens_milli as f64 / 1_000.0)
    }

    /// Try to take `cost` tokens at `now_ms`.
    pub fn try_acquire16(&mut self, now_ms: i64, cost: u32) -> Option<LimitDecision16> {
        if !valid_ms16(now_ms) || cost == 0 {
            return None;
        }
        self.refill16(now_ms);
        let cost_milli = i64::from(cost).checked_mul(1_000)?;
        if cost_milli > self.capacity_milli {
            // Can never succeed; retry_after is meaningless,
            // reported as -1 to say so.
            return Some(LimitDecision16 {
                allowed: false,
                retry_after_ms: -1,
                remaining: self.tokens_milli / 1_000,
            });
        }
        if self.tokens_milli >= cost_milli {
            self.tokens_milli -= cost_milli;
            Some(LimitDecision16 {
                allowed: true,
                retry_after_ms: 0,
                remaining: self.tokens_milli / 1_000,
            })
        } else {
            let deficit_milli = cost_milli - self.tokens_milli;
            // ms to refill the deficit, rounded up.
            let wait = (deficit_milli as i128 * 1_000 + self.refill_milli_per_sec as i128 - 1)
                / self.refill_milli_per_sec as i128;
            Some(LimitDecision16 {
                allowed: false,
                retry_after_ms: i64::try_from(wait).unwrap_or(i64::MAX),
                remaining: self.tokens_milli / 1_000,
            })
        }
    }
}

/// GCRA (generic cell rate algorithm) leaky bucket, as
/// used by ATM traffic shaping and many API limiters:
/// emissions every interval with a burst tolerance.
/// State is one theoretical arrival time (TAT), tracked
/// in microseconds so the full accepted rate range
/// (to 1e6/s) is representable: a millisecond interval
/// rounded to 0 above 2000/s and silently halved the
/// rate at exactly 2000/s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gcra16 {
    interval_us: i64,
    tolerance_us: i64,
    tat_us: Option<i64>,
}

impl Gcra16 {
    /// `rate_per_sec` sustained rate, `burst` requests of
    /// instantaneous burst allowed beyond the rate.
    pub fn new16(rate_per_sec: f64, burst: u32) -> Option<Self> {
        if !finite_in16(rate_per_sec, 0.001, 1_000_000.0) || burst > 1_000_000 {
            return None;
        }
        let interval_us = (1_000_000.0 / rate_per_sec).round() as i64;
        if interval_us <= 0 {
            return None;
        }
        Some(Self {
            interval_us,
            tolerance_us: interval_us.checked_mul(i64::from(burst))?,
            tat_us: None,
        })
    }

    pub fn try_acquire16(&mut self, now_ms: i64) -> Option<LimitDecision16> {
        if !valid_ms16(now_ms) {
            return None;
        }
        let now_us = now_ms.checked_mul(1_000)?;
        let tat = self.tat_us.unwrap_or(now_us);
        // Admit when now >= TAT - tolerance.
        let earliest = tat.saturating_sub(self.tolerance_us);
        if now_us >= earliest {
            self.tat_us = Some(tat.max(now_us).saturating_add(self.interval_us));
            let headroom = self.tolerance_us - (tat.max(now_us) - now_us);
            Some(LimitDecision16 {
                allowed: true,
                retry_after_ms: 0,
                remaining: (headroom / self.interval_us).max(0),
            })
        } else {
            Some(LimitDecision16 {
                allowed: false,
                // Whole milliseconds to wait, rounded up.
                retry_after_ms: (earliest - now_us + 999) / 1_000,
                remaining: 0,
            })
        }
    }
}

/// Fixed-window counter: at most `limit` admissions per
/// aligned `window_ms` window. Simple, with the known
/// boundary double-burst behaviour (documented, and the
/// sliding window below exists for when that matters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixedWindow16 {
    limit: u32,
    window_ms: i64,
    window_start_ms: Option<i64>,
    count: u32,
}

impl FixedWindow16 {
    pub fn new16(limit: u32, window_ms: i64) -> Option<Self> {
        if limit == 0 || !(1..=86_400_000).contains(&window_ms) {
            return None;
        }
        Some(Self {
            limit,
            window_ms,
            window_start_ms: None,
            count: 0,
        })
    }

    pub fn try_acquire16(&mut self, now_ms: i64) -> Option<LimitDecision16> {
        if !valid_ms16(now_ms) || now_ms < 0 {
            return None;
        }
        let start = now_ms - now_ms.rem_euclid(self.window_ms);
        if let Some(current) = self.window_start_ms {
            if start < current {
                // Clock oscillation must not reset the
                // window and mint a fresh allowance.
                return Some(LimitDecision16 {
                    allowed: false,
                    retry_after_ms: current + self.window_ms - now_ms,
                    remaining: 0,
                });
            }
        }
        if self.window_start_ms != Some(start) {
            self.window_start_ms = Some(start);
            self.count = 0;
        }
        if self.count < self.limit {
            self.count += 1;
            Some(LimitDecision16 {
                allowed: true,
                retry_after_ms: 0,
                remaining: i64::from(self.limit - self.count),
            })
        } else {
            Some(LimitDecision16 {
                allowed: false,
                retry_after_ms: start + self.window_ms - now_ms,
                remaining: 0,
            })
        }
    }
}

/// Sliding-window log limiter: exact count of admissions
/// in the trailing `window_ms`. Memory is the log,
/// capped at [`MAX_WINDOW_EVENTS16`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlidingWindow16 {
    limit: u32,
    window_ms: i64,
    events_ms: Vec<i64>,
}

impl SlidingWindow16 {
    pub fn new16(limit: u32, window_ms: i64) -> Option<Self> {
        if limit == 0
            || limit as usize > MAX_WINDOW_EVENTS16
            || !(1..=86_400_000).contains(&window_ms)
        {
            return None;
        }
        Some(Self {
            limit,
            window_ms,
            events_ms: Vec::new(),
        })
    }

    fn prune16(&mut self, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        // Only aged-out events drop. A backwards timestamp
        // must not prune events recorded "in the future"
        // relative to it, or clock oscillation mints a
        // fresh allowance.
        self.events_ms.retain(|&at| at > cutoff);
    }

    /// Admissions in the trailing window at `now_ms`.
    pub fn count16(&mut self, now_ms: i64) -> Option<u32> {
        if !valid_ms16(now_ms) {
            return None;
        }
        self.prune16(now_ms);
        // Count only admissions at or before now_ms;
        // later-stamped events stay in the log (they still
        // occupy the limiter) but are not counted here.
        Some(self.events_ms.iter().filter(|&&at| at <= now_ms).count() as u32)
    }

    pub fn try_acquire16(&mut self, now_ms: i64) -> Option<LimitDecision16> {
        if !valid_ms16(now_ms) {
            return None;
        }
        self.prune16(now_ms);
        if (self.events_ms.len() as u32) < self.limit {
            self.events_ms.push(now_ms);
            Some(LimitDecision16 {
                allowed: true,
                retry_after_ms: 0,
                remaining: i64::from(self.limit) - self.events_ms.len() as i64,
            })
        } else {
            let oldest = *self.events_ms.iter().min()?;
            Some(LimitDecision16 {
                allowed: false,
                retry_after_ms: (oldest + self.window_ms - now_ms).max(1),
                remaining: 0,
            })
        }
    }
}

/// Jitter strategy for exponential backoff (the AWS
/// Architecture Blog taxonomy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Jitter16 {
    /// No jitter: delay = min(cap, base × 2^attempt).
    None,
    /// Full jitter: uniform in [0, temp].
    Full,
    /// Equal jitter: temp/2 + uniform in [0, temp/2].
    Equal,
    /// Decorrelated jitter: uniform in
    /// [base, prev × 3], capped. Stateful across calls.
    Decorrelated,
}

/// Deterministic xorshift64* PRNG so backoff schedules
/// are reproducible under test and in logs. Not
/// cryptographic; jitter does not need it to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackoffRng16 {
    state: u64,
}

impl BackoffRng16 {
    pub fn new16(seed: u64) -> Self {
        // xorshift cannot start from zero.
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    pub fn next_u64_16(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform value in [0, bound_ms]. `bound_ms` <= 0
    /// yields 0.
    pub fn below_ms16(&mut self, bound_ms: i64) -> i64 {
        if bound_ms <= 0 {
            return 0;
        }
        (self.next_u64_16() % (bound_ms as u64 + 1)) as i64
    }
}

/// Exponential-backoff policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff16 {
    pub base_ms: i64,
    pub cap_ms: i64,
    pub jitter: Jitter16,
}

impl Backoff16 {
    pub fn new16(base_ms: i64, cap_ms: i64, jitter: Jitter16) -> Option<Self> {
        if !(1..=86_400_000).contains(&base_ms)
            || !(1..=86_400_000).contains(&cap_ms)
            || cap_ms < base_ms
        {
            return None;
        }
        Some(Self {
            base_ms,
            cap_ms,
            jitter,
        })
    }

    /// The un-jittered ceiling for `attempt` (0-based):
    /// min(cap, base × 2^attempt), overflow-safe.
    fn valid16(&self) -> bool {
        (1..=86_400_000).contains(&self.base_ms)
            && (1..=86_400_000).contains(&self.cap_ms)
            && self.cap_ms >= self.base_ms
    }

    pub fn ceiling_ms16(&self, attempt: u32) -> i64 {
        if !self.valid16() {
            return 0;
        }
        let shift = attempt.min(40);
        let scaled = (self.base_ms as i128)
            .checked_shl(shift)
            .unwrap_or(i128::MAX);
        scaled.min(i128::from(self.cap_ms)) as i64
    }

    /// Delay before retry `attempt` (0-based), drawing
    /// jitter from `rng`. `prev_ms` is the previous delay
    /// (only decorrelated jitter reads it).
    pub fn delay_ms16(&self, attempt: u32, prev_ms: i64, rng: &mut BackoffRng16) -> i64 {
        // Decorrelated jitter recomputed from raw base/cap
        // without the validity gate ceiling_ms16 applies,
        // yielding negative/over-cap delays (proof 23).
        if !self.valid16() {
            return 0;
        }
        let temp = self.ceiling_ms16(attempt);
        match self.jitter {
            Jitter16::None => temp,
            Jitter16::Full => rng.below_ms16(temp),
            Jitter16::Equal => temp / 2 + rng.below_ms16(temp / 2),
            Jitter16::Decorrelated => {
                let hi = prev_ms.max(self.base_ms).saturating_mul(3).min(self.cap_ms);
                if hi <= self.base_ms {
                    self.base_ms
                } else {
                    self.base_ms + rng.below_ms16(hi - self.base_ms)
                }
            }
        }
    }
}

/// A full retry schedule: delays before each retry and
/// the cumulative elapsed time, stopping at whichever of
/// `max_attempts` / `max_elapsed_ms` binds first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetrySchedule16 {
    pub delays_ms: Vec<i64>,
    pub total_ms: i64,
    /// True when the elapsed budget stopped the schedule
    /// before the attempt budget did.
    pub stopped_by_elapsed: bool,
}

pub fn retry_schedule16(
    policy: &Backoff16,
    max_attempts: usize,
    max_elapsed_ms: i64,
    seed: u64,
) -> Option<RetrySchedule16> {
    if max_attempts == 0 || max_attempts > MAX_RETRY_ATTEMPTS16 {
        return None;
    }
    if !(0..=31_536_000_000).contains(&max_elapsed_ms) || !policy.valid16() {
        return None;
    }
    let mut rng = BackoffRng16::new16(seed);
    let mut delays = Vec::new();
    let mut total: i64 = 0;
    let mut prev = policy.base_ms;
    let mut stopped_by_elapsed = false;
    for attempt in 0..max_attempts {
        let delay = policy.delay_ms16(attempt as u32, prev, &mut rng);
        if max_elapsed_ms > 0 && total.saturating_add(delay) > max_elapsed_ms {
            stopped_by_elapsed = true;
            break;
        }
        delays.push(delay);
        total = total.saturating_add(delay);
        prev = delay;
    }
    Some(RetrySchedule16 {
        delays_ms: delays,
        total_ms: total,
        stopped_by_elapsed,
    })
}

/// Circuit-breaker state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState16 {
    Closed,
    Open,
    HalfOpen,
}

/// Circuit breaker timing model: opens after
/// `failure_threshold` consecutive failures, stays open
/// for `reset_timeout_ms`, then admits up to
/// `half_open_probes` trial calls; a probe success
/// closes it, a probe failure re-opens it. All times are
/// caller-supplied milliseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitBreaker16 {
    failure_threshold: u32,
    reset_timeout_ms: i64,
    half_open_probes: u32,
    state: BreakerState16,
    consecutive_failures: u32,
    opened_at_ms: Option<i64>,
    probes_in_flight: u32,
    total_openings: u64,
}

impl CircuitBreaker16 {
    pub fn new16(
        failure_threshold: u32,
        reset_timeout_ms: i64,
        half_open_probes: u32,
    ) -> Option<Self> {
        if failure_threshold == 0
            || failure_threshold > 100_000
            || !(1..=86_400_000).contains(&reset_timeout_ms)
            || half_open_probes == 0
            || half_open_probes > 1_000
        {
            return None;
        }
        Some(Self {
            failure_threshold,
            reset_timeout_ms,
            half_open_probes,
            state: BreakerState16::Closed,
            consecutive_failures: 0,
            opened_at_ms: None,
            probes_in_flight: 0,
            total_openings: 0,
        })
    }

    /// State at `now_ms`, advancing Open → HalfOpen when
    /// the reset timeout has elapsed.
    pub fn state16(&mut self, now_ms: i64) -> Option<BreakerState16> {
        if !valid_ms16(now_ms) {
            return None;
        }
        if self.state == BreakerState16::Open {
            if let Some(opened) = self.opened_at_ms {
                if now_ms.saturating_sub(opened) >= self.reset_timeout_ms {
                    self.state = BreakerState16::HalfOpen;
                    self.probes_in_flight = 0;
                }
            }
        }
        Some(self.state)
    }

    /// Whether a call may proceed at `now_ms`. In
    /// HalfOpen this consumes a probe slot; the caller
    /// must report the outcome.
    pub fn allow16(&mut self, now_ms: i64) -> Option<LimitDecision16> {
        match self.state16(now_ms)? {
            BreakerState16::Closed => Some(LimitDecision16 {
                allowed: true,
                retry_after_ms: 0,
                remaining: i64::from(self.failure_threshold - self.consecutive_failures),
            }),
            BreakerState16::Open => {
                let opened = self.opened_at_ms.unwrap_or(now_ms);
                Some(LimitDecision16 {
                    allowed: false,
                    retry_after_ms: (opened + self.reset_timeout_ms - now_ms).max(1),
                    remaining: 0,
                })
            }
            BreakerState16::HalfOpen => {
                if self.probes_in_flight < self.half_open_probes {
                    self.probes_in_flight += 1;
                    Some(LimitDecision16 {
                        allowed: true,
                        retry_after_ms: 0,
                        remaining: i64::from(self.half_open_probes - self.probes_in_flight),
                    })
                } else {
                    Some(LimitDecision16 {
                        allowed: false,
                        retry_after_ms: 1,
                        remaining: 0,
                    })
                }
            }
        }
    }

    pub fn record_success16(&mut self, now_ms: i64) -> Option<()> {
        self.state16(now_ms)?;
        match self.state {
            BreakerState16::Closed => self.consecutive_failures = 0,
            BreakerState16::HalfOpen if self.probes_in_flight > 0 => {
                self.consecutive_failures = 0;
                self.state = BreakerState16::Closed;
                self.probes_in_flight = 0;
                self.opened_at_ms = None;
            }
            // Open, or HalfOpen with no probe admitted: a
            // stray outcome drives no transition.
            _ => {}
        }
        Some(())
    }

    pub fn record_failure16(&mut self, now_ms: i64) -> Option<()> {
        self.state16(now_ms)?;
        match self.state {
            BreakerState16::Closed => {
                self.consecutive_failures += 1;
                if self.consecutive_failures >= self.failure_threshold {
                    self.open16(now_ms);
                }
            }
            BreakerState16::HalfOpen if self.probes_in_flight > 0 => self.open16(now_ms),
            BreakerState16::HalfOpen => {}
            BreakerState16::Open => {}
        }
        Some(())
    }

    fn open16(&mut self, now_ms: i64) {
        self.state = BreakerState16::Open;
        self.opened_at_ms = Some(now_ms);
        self.probes_in_flight = 0;
        self.consecutive_failures = 0;
        self.total_openings += 1;
    }

    pub fn total_openings16(&self) -> u64 {
        self.total_openings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- NTP wire ----

    #[test]
    fn ntp_timestamp_epoch_and_fraction() {
        let ts = NtpTimestamp16::from_unix16(0, 0).unwrap();
        assert_eq!(ts.secs, 2_208_988_800);
        assert_eq!(ts.frac, 0);
        assert_eq!(ts.to_unix_near16(0), Some((0, 0)));
        let half = NtpTimestamp16::from_unix16(1_700_000_000, 500_000_000).unwrap();
        assert_eq!(half.frac, 0x8000_0000);
        assert_eq!(half.nanos16(), 500_000_000);
        assert_eq!(
            half.to_unix_near16(1_700_000_000),
            Some((1_700_000_000, 500_000_000))
        );
        assert!(NtpTimestamp16::from_unix16(0, 1_000_000_000).is_none());
        assert!(NtpTimestamp16::from_unix16(i64::MIN, 0).is_none());
        assert_eq!(NtpTimestamp16::ZERO.to_unix_near16(0), None);
    }

    #[test]
    fn ntp_timestamp_era_wrap_2036() {
        // Era 1 begins 2036-02-07 06:28:16 UTC.
        let wrap_unix = (1i64 << 32) - NTP_UNIX_EPOCH_OFFSET16;
        let just_after = NtpTimestamp16::from_unix16(wrap_unix + 60, 0).unwrap();
        assert_eq!(just_after.secs, 60);
        assert_eq!(just_after.era_near16(wrap_unix + 60), Some(1));
        assert_eq!(
            just_after.to_unix_near16(wrap_unix + 60),
            Some((wrap_unix + 60, 0))
        );
        // The same wire value read against a 1950 reference
        // resolves to era 0 (1900), which is exactly why
        // the reference must be within ±68 years of truth.
        let (era0_unix, _) = just_after.to_unix_near16(-631_152_000).unwrap();
        assert!(era0_unix < 0);
        // Difference across the wrap takes the short way.
        let before = NtpTimestamp16::from_unix16(wrap_unix - 30, 0).unwrap();
        assert!((just_after.diff_secs16(before) - 90.0).abs() < 1e-9);
    }

    #[test]
    fn ntp_packet_round_trip_with_extension_and_mac() {
        let mut packet = ntp_client_request16(
            NtpTimestamp16::from_unix16(1_700_000_000, 250_000_000).unwrap(),
            6,
        );
        packet.extensions.push(NtpExtension16 {
            field_type: 0x0204,
            value: vec![1, 2, 3, 4, 5, 6, 7, 8],
        });
        packet.mac = Some(vec![0xAA; 20]);
        let wire = ntp_encode16(&packet).unwrap();
        assert_eq!(wire.len(), 48 + 12 + 20);
        assert_eq!(wire[0], (4 << 3) | 3); // version 4, client
        let decoded = ntp_decode16(&wire).unwrap();
        assert_eq!(decoded, packet);
        assert_eq!(decoded.extensions[0].label16(), "NTS unique identifier");
        // Truncation and garbage are refused, not panicked on.
        assert!(ntp_decode16(&wire[..47]).is_none());
        assert!(ntp_decode16(&[]).is_none());
        let mut bad = wire.clone();
        bad.truncate(50);
        assert!(ntp_decode16(&bad).is_none());
        assert!(ntp_decode16(&vec![0u8; MAX_NTP_PACKET16 + 1]).is_none());
    }

    #[test]
    fn ntp_server_response_and_origin_check() {
        let request =
            ntp_client_request16(NtpTimestamp16::from_unix16(1_700_000_000, 0).unwrap(), 6);
        let response = ntp_server_response16(
            &request,
            2,
            [192, 0, 2, 1],
            NtpTimestamp16::from_unix16(1_699_999_900, 0).unwrap(),
            NtpTimestamp16::from_unix16(1_700_000_000, 10_000_000).unwrap(),
            NtpTimestamp16::from_unix16(1_700_000_000, 12_000_000).unwrap(),
        );
        assert!(ntp_origin_matches16(&request, &response));
        assert_eq!(ntp_validate16(&response), Vec::new());
        assert!(ntp_reference_id_label16(&response).contains("192.0.2.1"));
        assert_eq!(ntp_stratum_label16(1), "primary reference");
        assert_eq!(ntp_stratum_label16(16), "unsynchronised");
        // A spoofed response with a wrong origin fails.
        let mut spoofed = response.clone();
        spoofed.origin_ts = NtpTimestamp16::from_unix16(1_600_000_000, 0).unwrap();
        assert!(!ntp_origin_matches16(&request, &spoofed));
    }

    #[test]
    fn ntp_kiss_of_death() {
        let mut packet = NtpPacket16 {
            mode: NtpMode16::Server,
            stratum: 0,
            leap: NtpLeap16::Unsynchronised,
            reference_id: *b"RATE",
            transmit_ts: NtpTimestamp16::from_unix16(1_700_000_000, 0).unwrap(),
            ..NtpPacket16::default()
        };
        assert_eq!(ntp_kiss_code16(&packet).as_deref(), Some("RATE"));
        assert!(ntp_kiss_meaning16("RATE").contains("back off"));
        assert!(ntp_kiss_meaning16("DENY").contains("stop polling"));
        packet.stratum = 2;
        assert_eq!(ntp_kiss_code16(&packet), None);
        // Stratum 1 reference clock naming.
        packet.stratum = 1;
        packet.reference_id = *b"GPS\0";
        assert!(ntp_reference_id_label16(&packet).contains("GPS"));
    }

    #[test]
    fn ntp_validation_flags_nonsense() {
        let packet = NtpPacket16 {
            version: 7,
            mode: NtpMode16::Server,
            stratum: 20,
            poll: 30,
            root_delay_raw: -65_536,
            root_dispersion_raw: 100 * 65_536,
            receive_ts: NtpTimestamp16::from_unix16(1_700_000_100, 0).unwrap(),
            transmit_ts: NtpTimestamp16::from_unix16(1_700_000_000, 0).unwrap(),
            ..NtpPacket16::default()
        };
        let issues = ntp_validate16(&packet);
        for expected in [
            NtpIssue16::BadVersion,
            NtpIssue16::BadStratum,
            NtpIssue16::ReceiveAfterTransmit,
            NtpIssue16::NegativeRootDelay,
            NtpIssue16::HugeRootDispersion,
            NtpIssue16::PollOutOfRange,
        ] {
            assert!(issues.contains(&expected), "{expected:?}");
        }
        // Fixed-point helpers.
        assert_eq!(ntp_secs_to_fixed16(1.5), Some(98_304));
        assert_eq!(ntp_fixed16_to_secs16(98_304), 1.5);
        assert!(ntp_secs_to_fixed16(f64::NAN).is_none());
        assert_eq!(ntp_poll_interval_secs16(6), 64.0);
        assert_eq!(ntp_poll_interval_secs16(99), 131_072.0);
        assert!((ntp_precision_secs16(-20) - 9.536_743e-7).abs() < 1e-12);
        // Root distance and dispersion growth.
        let mut p = NtpPacket16::default();
        p.root_delay_raw = ntp_secs_to_fixed16(0.02).unwrap();
        p.root_dispersion_raw = ntp_secs_to_ufixed16(0.005).unwrap();
        assert!((ntp_root_distance_secs16(&p) - 0.015).abs() < 1e-4);
        let aged = ntp_dispersion_at16(0.005, 3_600.0, 15.0).unwrap();
        assert!((aged - (0.005 + 0.054)).abs() < 1e-9);
        assert!(ntp_dispersion_at16(-1.0, 0.0, 15.0).is_none());
    }

    // ---- NMEA ----

    #[test]
    fn nmea_checksum_and_framing() {
        let sentence = nmea_build_sentence16("GPZDA,123519,23,03,1994,00,00").unwrap();
        let parsed = nmea_parse_sentence16(&sentence).unwrap();
        assert_eq!(parsed.talker, "GP");
        assert_eq!(parsed.kind, "ZDA");
        let zda = nmea_parse_zda16(&parsed).unwrap();
        assert_eq!(zda.date, CivilDate::new(1994, 3, 23).unwrap());
        assert_eq!(zda.time_secs, 12 * 3_600 + 35 * 60 + 19);
        assert_eq!(
            zda.unix16(),
            Some(CivilDate::new(1994, 3, 23).unwrap().to_days() * 86_400 + 45_319)
        );
        // Corrupted checksum refused.
        let mut bad = sentence.clone();
        bad.replace_range(bad.len() - 4..bad.len() - 3, "0");
        if bad != sentence {
            assert!(nmea_parse_sentence16(&bad).is_none());
        }
        assert!(nmea_build_sentence16("GP,has$dollar").is_none());
        assert!(nmea_parse_sentence16("no framing").is_none());
        assert_eq!(nmea_talker_label16("GN"), "combined GNSS");
    }

    #[test]
    fn nmea_gga_rmc_classic_sentences() {
        let gga = nmea_parse_sentence16(
            "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47",
        )
        .unwrap();
        let gga = nmea_parse_gga16(&gga).unwrap();
        assert_eq!(gga.quality, 1);
        assert_eq!(gga.satellites, 8);
        assert!((gga.lat_deg.unwrap() - 48.1173).abs() < 1e-4);
        assert!((gga.lon_deg.unwrap() - 11.516_667).abs() < 1e-4);
        assert_eq!(gga.altitude_m, Some(545.4));
        assert_eq!(nmea_fix_quality_label16(4), "RTK fixed");
        assert_eq!(nmea_dop_rating16(0.9), Some("ideal"));
        assert_eq!(nmea_dop_rating16(25.0), Some("poor"));

        let rmc = nmea_parse_sentence16(
            "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A",
        )
        .unwrap();
        let rmc = nmea_parse_rmc16(&rmc).unwrap();
        assert!(rmc.active);
        assert_eq!(rmc.date, CivilDate::new(1994, 3, 23));
        assert!((rmc.speed_kmh16().unwrap() - 41.4848).abs() < 1e-3);
        assert!(rmc.unix16().is_some());
    }

    #[test]
    fn nmea_gsa_gsv_gll_vtg() {
        let gsa = nmea_parse_sentence16("$GPGSA,A,3,04,05,,09,12,,,24,,,,,2.5,1.3,2.1*39").unwrap();
        let gsa = nmea_parse_gsa16(&gsa).unwrap();
        assert_eq!(gsa.fix_type, 3);
        assert_eq!(gsa.prns, vec![4, 5, 9, 12, 24]);
        assert_eq!(gsa.pdop, Some(2.5));

        let gsv = nmea_parse_sentence16(
            "$GPGSV,2,1,08,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75",
        )
        .unwrap();
        let gsv = nmea_parse_gsv16(&gsv).unwrap();
        assert_eq!(gsv.sats_in_view, 8);
        assert_eq!(gsv.satellites.len(), 4);
        assert_eq!(gsv.satellites[0].prn, 1);
        assert_eq!(gsv.satellites[0].snr_dbhz, Some(46));

        let gll_body = "GNGLL,4916.45,N,12311.12,W,225444,A,A";
        let gll = nmea_parse_sentence16(&nmea_build_sentence16(gll_body).unwrap()).unwrap();
        let gll = nmea_parse_gll16(&gll).unwrap();
        assert!(gll.active);
        assert!((gll.lat_deg.unwrap() - 49.274_167).abs() < 1e-4);
        assert!(gll.lon_deg.unwrap() < 0.0);

        let vtg_body = "GNVTG,054.7,T,034.4,M,005.5,N,010.2,K,A";
        let vtg = nmea_parse_sentence16(&nmea_build_sentence16(vtg_body).unwrap()).unwrap();
        let vtg = nmea_parse_vtg16(&vtg).unwrap();
        assert_eq!(vtg.speed_kmh, Some(10.2));
    }

    #[test]
    fn nmea_coordinate_round_trip_and_rejects() {
        let (field, hemi) = nmea_format_coordinate16(48.1173, true).unwrap();
        assert_eq!(hemi, "N");
        let back = nmea_parse_coordinate16(&field, hemi, true).unwrap();
        assert!((back - 48.1173).abs() < 1e-5);
        let (field, hemi) = nmea_format_coordinate16(-0.1276, false).unwrap();
        assert_eq!(hemi, "W");
        assert!((nmea_parse_coordinate16(&field, hemi, false).unwrap() + 0.1276).abs() < 1e-5);
        // Minutes of 60, wrong hemisphere, wild values.
        assert!(nmea_parse_coordinate16("4860.000", "N", true).is_none());
        assert!(nmea_parse_coordinate16("4807.038", "E", true).is_none());
        assert!(nmea_parse_coordinate16("9100.000", "N", true).is_none());
        assert!(nmea_format_coordinate16(91.0, true).is_none());
        assert!(nmea_format_coordinate16(f64::NAN, true).is_none());
        // Time/date field edges, including a leap second.
        assert_eq!(nmea_parse_time16("235960.5").unwrap().0, 86_399);
        assert!(nmea_parse_time16("246000").is_none());
        assert_eq!(nmea_parse_date16("010180"), CivilDate::new(1980, 1, 1));
        assert_eq!(nmea_parse_date16("010179"), CivilDate::new(2079, 1, 1));
    }

    #[test]
    fn gps_week_rollover_resolution() {
        // Week 2048 began 2019-04-07 (GPS time).
        let reference = CivilDate::new(2019, 4, 8).unwrap().to_days() * 86_400;
        let (full, start) = gps_week_rollover16(0, reference).unwrap();
        assert_eq!(full, 2048);
        assert_eq!(start, GPS_EPOCH_UNIX16 + 2048 * 7 * 86_400);
        // Same broadcast week against a 2005 reference is
        // the 1024 era.
        let reference_2005 = CivilDate::new(2005, 6, 1).unwrap().to_days() * 86_400;
        let (full_2005, _) = gps_week_rollover16(700, reference_2005).unwrap();
        assert_eq!(full_2005, 1024 + 700);
        assert!(gps_week_rollover16(1024, reference).is_none());
        assert!(gps_week_rollover16(0, i64::MIN).is_none());
        // Time of week: GPS epoch itself is week 0, second 0.
        assert_eq!(gps_time_of_week16(GPS_EPOCH_UNIX16, 0), Some((0, 0)));
        let (week, tow) = gps_time_of_week16(reference, 18).unwrap();
        assert_eq!(week, 2048);
        assert!((0..7 * 86_400).contains(&tow));
    }

    // ---- Quartz cron ----

    fn unix_utc16(year: i64, month: u32, day: u32, h: i64, m: i64, s: i64) -> i64 {
        CivilDate::new(year, month, day).unwrap().to_days() * 86_400 + h * 3_600 + m * 60 + s
    }

    #[test]
    fn quartz_daily_and_weekday_rules() {
        // Noon every day.
        let next = quartz_next16("0 0 12 * * ?", unix_utc16(2026, 12, 19, 0, 0, 0), 0).unwrap();
        assert_eq!(next, unix_utc16(2026, 12, 19, 12, 0, 0));
        // Weekday mornings: 2026-12-19 is a Saturday, so a
        // MON-FRI rule fires Monday 2026-12-21.
        let cron = quartz_parse16("0 15 10 ? * MON-FRI").unwrap();
        let next = cron
            .next_after16(unix_utc16(2026, 12, 19, 0, 0, 0), 0)
            .unwrap();
        assert_eq!(next, unix_utc16(2026, 12, 21, 10, 15, 0));
        assert!(cron.matches16(next, 0));
        assert!(!cron.matches16(next + 60, 0));
        // Steps and lists.
        let cron = quartz_parse16("0 0/15 9-17 * * ?").unwrap();
        let fires = cron.next_n16(unix_utc16(2026, 12, 19, 8, 59, 0), 0, 3);
        assert_eq!(
            fires,
            vec![
                unix_utc16(2026, 12, 19, 9, 0, 0),
                unix_utc16(2026, 12, 19, 9, 15, 0),
                unix_utc16(2026, 12, 19, 9, 30, 0),
            ]
        );
        // Fixed offset: noon at UTC+1 is 11:00 UTC.
        let next = quartz_next16("0 0 12 * * ?", unix_utc16(2026, 12, 19, 0, 0, 0), 60).unwrap();
        assert_eq!(next, unix_utc16(2026, 12, 19, 11, 0, 0));
    }

    #[test]
    fn quartz_last_and_nth_weekday() {
        // Third Friday of Dec 2026 is the 18th.
        let cron = quartz_parse16("0 0 12 ? * 6#3").unwrap();
        let next = cron
            .next_after16(unix_utc16(2026, 12, 1, 0, 0, 0), 0)
            .unwrap();
        assert_eq!(next, unix_utc16(2026, 12, 18, 12, 0, 0));
        assert!(cron.describe_day_rule16().contains("occurrence 3"));
        // Last Friday via FRI L spelling.
        let cron = quartz_parse16("0 0 12 ? * FRIL").unwrap();
        let next = cron
            .next_after16(unix_utc16(2026, 12, 1, 0, 0, 0), 0)
            .unwrap();
        assert_eq!(next, unix_utc16(2026, 12, 25, 12, 0, 0));
        // Last day / last weekday / L-2 of Feb 2028 (leap).
        let last = quartz_next16("0 0 0 L 2 ? 2028", unix_utc16(2028, 1, 1, 0, 0, 0), 0).unwrap();
        assert_eq!(last, unix_utc16(2028, 2, 29, 0, 0, 0));
        let minus =
            quartz_next16("0 0 0 L-2 2 ? 2028", unix_utc16(2028, 1, 1, 0, 0, 0), 0).unwrap();
        assert_eq!(minus, unix_utc16(2028, 2, 27, 0, 0, 0));
        // Feb 29 2028 is a Tuesday, so LW is the 29th too;
        // Dec 2026 ends Thursday 31st.
        let lw = quartz_next16("0 0 0 LW 12 ? 2026", unix_utc16(2026, 12, 1, 0, 0, 0), 0).unwrap();
        assert_eq!(lw, unix_utc16(2026, 12, 31, 0, 0, 0));
    }

    #[test]
    fn quartz_nearest_weekday_never_crosses_month() {
        // 2025-03-15 is a Saturday: 15W fires Friday 14th.
        let next =
            quartz_next16("0 0 12 15W 3 ? 2025", unix_utc16(2025, 3, 1, 0, 0, 0), 0).unwrap();
        assert_eq!(next, unix_utc16(2025, 3, 14, 12, 0, 0));
        // 2025-03-01 is a Saturday: 1W fires Monday 3rd,
        // not Friday Feb 28.
        let next = quartz_next16("0 0 12 1W 3 ? 2025", unix_utc16(2025, 2, 1, 0, 0, 0), 0).unwrap();
        assert_eq!(next, unix_utc16(2025, 3, 3, 12, 0, 0));
        // 2025-08-31 is a Sunday: 31W fires Friday 29th.
        let next =
            quartz_next16("0 0 12 31W 8 ? 2025", unix_utc16(2025, 8, 1, 0, 0, 0), 0).unwrap();
        assert_eq!(next, unix_utc16(2025, 8, 29, 12, 0, 0));
    }

    #[test]
    fn quartz_rejects_bad_expressions() {
        // Both day fields specified (or both ?): Quartz
        // refuses, and so do we.
        assert!(quartz_parse16("0 0 12 15 * MON").is_none());
        assert!(quartz_parse16("0 0 12 ? * ?").is_none());
        assert!(quartz_parse16("0 0 12 * * *").is_none());
        // Five-field cron is not Quartz.
        assert!(quartz_parse16("0 12 * * ?").is_none());
        assert!(quartz_parse16("60 0 12 * * ?").is_none());
        assert!(quartz_parse16("0 0 12 * FOO ?").is_none());
        assert!(quartz_parse16("0 0 12 ? * 6#6").is_none());
        assert!(quartz_parse16("0 0 12 32W * ?").is_none());
        assert!(quartz_parse16("").is_none());
        // A year in the past parses but never fires.
        let cron = quartz_parse16("0 0 12 1 1 ? 2020").unwrap();
        assert_eq!(cron.next_after16(unix_utc16(2026, 1, 1, 0, 0, 0), 0), None);
        // Month names and year ranges.
        let cron = quartz_parse16("0 0 0 1 JAN ? 2027-2028").unwrap();
        assert_eq!(
            cron.next_after16(unix_utc16(2026, 6, 1, 0, 0, 0), 0),
            Some(unix_utc16(2027, 1, 1, 0, 0, 0))
        );
    }

    // ---- Panchanga ----

    #[test]
    fn panchanga_at_new_and_full_moon() {
        // Solar eclipse / new moon 2024-04-08 ~18:21 UTC.
        let new_moon = unix_utc16(2024, 4, 8, 18, 21, 0);
        let p = panchanga16(new_moon, 0).unwrap();
        assert!(
            p.elongation_deg < 6.0 || p.elongation_deg > 354.0,
            "elongation {}",
            p.elongation_deg
        );
        assert!(p.tithi_index == 29 || p.tithi_index == 0);
        // Full moon 2024-04-23 ~23:49 UTC: Purnima.
        let full_moon = unix_utc16(2024, 4, 23, 23, 49, 0);
        let p = panchanga16(full_moon, 0).unwrap();
        assert!((p.elongation_deg - 180.0).abs() < 8.0);
        assert!(p.tithi_index == 14 || p.tithi_index == 15);
        assert!(p.ayanamsa_deg > 24.0 && p.ayanamsa_deg < 24.4);
        assert!((1..=4).contains(&p.pada));
        assert_eq!(p.vara_name, VARA_NAMES16[p.weekday as usize]);
        // Hostile inputs.
        assert!(panchanga16(i64::MIN, 0).is_none());
        assert!(panchanga16(new_moon, 10_000).is_none());
        assert!(lahiri_ayanamsa16(i64::MAX).is_none());
    }

    #[test]
    fn panchanga_karana_cycle_and_tithi_end() {
        assert_eq!(karana_name16(0), Some("Kimstughna"));
        assert_eq!(karana_name16(1), Some("Bava"));
        assert_eq!(karana_name16(7), Some("Vishti"));
        assert_eq!(karana_name16(8), Some("Bava"));
        assert_eq!(karana_name16(57), Some("Shakuni"));
        assert_eq!(karana_name16(59), Some("Naga"));
        assert_eq!(karana_name16(60), None);
        let start = unix_utc16(2026, 12, 19, 0, 0, 0);
        let end = tithi_end16(start).unwrap();
        assert!(end > start && end - start <= 30 * 3_600);
        let before = panchanga16(start, 0).unwrap();
        let after = panchanga16(end + 60, 0).unwrap();
        assert_eq!(
            after.tithi_index,
            (before.tithi_index + 1) % 30,
            "tithi should advance across its end"
        );
        let nak_end = nakshatra_end16(start).unwrap();
        assert!(nak_end > start && nak_end - start <= 36 * 3_600);
    }

    // ---- Meteor showers ----

    #[test]
    fn meteor_activity_profile() {
        let perseids = METEOR_SHOWERS16
            .iter()
            .find(|s| s.name == "Perseids")
            .unwrap();
        assert_eq!(meteor_activity16(perseids, 140.0), 1.0);
        assert_eq!(meteor_activity16(perseids, 140.0 + 16.0), 0.0);
        assert!((meteor_activity16(perseids, 148.0) - 0.5).abs() < 1e-9);
        // Wrap-around: Quadrantids peak at 283.16, activity
        // is symmetric across 360 for a January longitude.
        let quadrantids = &METEOR_SHOWERS16[0];
        assert!(meteor_activity16(quadrantids, 283.16) == 1.0);
        assert_eq!(meteor_activity16(perseids, f64::NAN), 0.0);
    }

    #[test]
    fn meteor_peak_dates_and_outlook() {
        let perseids = METEOR_SHOWERS16
            .iter()
            .find(|s| s.name == "Perseids")
            .unwrap();
        let peak = meteor_peak_unix16(perseids, 2026).unwrap();
        let (year, month, day) = civil_from_days(peak.div_euclid(86_400));
        assert_eq!((year, month), (2026, 8));
        assert!((11..=14).contains(&day), "Perseid peak day {day}");
        let geminids = METEOR_SHOWERS16
            .iter()
            .find(|s| s.name == "Geminids")
            .unwrap();
        let peak = meteor_peak_unix16(geminids, 2026).unwrap();
        let (_, month, day) = civil_from_days(peak.div_euclid(86_400));
        assert_eq!(month, 12);
        assert!((12..=16).contains(&day), "Geminid peak day {day}");
        // Next peak after 2026-12-19 is the Ursids (Dec 22)
        // or Quadrantids (Jan 3).
        let (shower, when) = next_meteor_peak16(unix_utc16(2026, 12, 19, 0, 0, 0)).unwrap();
        assert!(when >= unix_utc16(2026, 12, 19, 0, 0, 0));
        assert!(["Ursids", "Quadrantids"].contains(&shower.name));
        // Outlook at the Perseid peak lists the Perseids.
        let peak = meteor_peak_unix16(perseids, 2026).unwrap();
        let outlook = meteor_outlook16(peak, 45.0, 0.0, 6.5).unwrap();
        assert!(outlook.iter().any(|o| o.name == "Perseids"));
        assert!(outlook.iter().all(|o| o.estimated_rate_per_hour >= 0.0));
        assert!(meteor_outlook16(peak, 91.0, 0.0, 6.5).is_none());
        // Rate model: radiant down means zero; full moon
        // and bright sky both cut the rate.
        let ideal = meteor_rate_estimate16(perseids, 1.0, 90.0, 6.5, 0.0).unwrap();
        assert!((ideal - 100.0).abs() < 1e-9);
        assert_eq!(
            meteor_rate_estimate16(perseids, 1.0, -5.0, 6.5, 0.0),
            Some(0.0)
        );
        let moonlit = meteor_rate_estimate16(perseids, 1.0, 90.0, 6.5, 1.0).unwrap();
        assert!(moonlit < ideal * 0.25);
    }

    // ---- Limiters, backoff, breaker ----

    #[test]
    fn token_bucket_refill_and_wait() {
        let mut bucket = TokenBucket16::new16(10, 1.0).unwrap();
        assert!(bucket.try_acquire16(0, 10).unwrap().allowed);
        let denied = bucket.try_acquire16(0, 1).unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.retry_after_ms, 1_000);
        // Half a second later: still short; a full second: ok.
        assert!(!bucket.try_acquire16(500, 1).unwrap().allowed);
        assert!(bucket.try_acquire16(1_000, 1).unwrap().allowed);
        // Refill caps at capacity.
        assert_eq!(bucket.available16(1_000_000).unwrap(), 10.0);
        // Cost above capacity can never succeed.
        assert_eq!(
            bucket.try_acquire16(1_000_000, 11).unwrap().retry_after_ms,
            -1
        );
        // Clock stepping backwards mints nothing.
        let mut bucket = TokenBucket16::new16(5, 1.0).unwrap();
        assert!(bucket.try_acquire16(10_000, 5).unwrap().allowed);
        assert!(!bucket.try_acquire16(0, 1).unwrap().allowed);
        assert!(TokenBucket16::new16(0, 1.0).is_none());
        assert!(TokenBucket16::new16(5, f64::NAN).is_none());
    }

    #[test]
    fn gcra_burst_and_rate() {
        // 10/s with burst 2: three instant admissions
        // (the on-time one plus two of tolerance), then a
        // wait of one interval.
        let mut gcra = Gcra16::new16(10.0, 2).unwrap();
        assert!(gcra.try_acquire16(0).unwrap().allowed);
        assert!(gcra.try_acquire16(0).unwrap().allowed);
        assert!(gcra.try_acquire16(0).unwrap().allowed);
        let denied = gcra.try_acquire16(0).unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.retry_after_ms, 100);
        assert!(gcra.try_acquire16(100).unwrap().allowed);
        assert!(Gcra16::new16(0.0, 1).is_none());
    }

    #[test]
    fn fixed_and_sliding_windows() {
        let mut fixed = FixedWindow16::new16(2, 60_000).unwrap();
        assert!(fixed.try_acquire16(1_000).unwrap().allowed);
        assert!(fixed.try_acquire16(2_000).unwrap().allowed);
        let denied = fixed.try_acquire16(3_000).unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.retry_after_ms, 57_000);
        assert!(fixed.try_acquire16(60_000).unwrap().allowed);

        let mut sliding = SlidingWindow16::new16(2, 60_000).unwrap();
        assert!(sliding.try_acquire16(0).unwrap().allowed);
        assert!(sliding.try_acquire16(30_000).unwrap().allowed);
        let denied = sliding.try_acquire16(31_000).unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.retry_after_ms, 29_000);
        // At 60_001 the first admission has aged out.
        assert!(sliding.try_acquire16(60_001).unwrap().allowed);
        assert_eq!(sliding.count16(60_001).unwrap(), 2);
        assert!(SlidingWindow16::new16(0, 1_000).is_none());
    }

    #[test]
    fn backoff_strategies_and_schedule() {
        let plain = Backoff16::new16(100, 10_000, Jitter16::None).unwrap();
        let mut rng = BackoffRng16::new16(42);
        let delays: Vec<i64> = (0..8).map(|a| plain.delay_ms16(a, 100, &mut rng)).collect();
        assert_eq!(
            delays,
            vec![100, 200, 400, 800, 1_600, 3_200, 6_400, 10_000]
        );
        // Full jitter stays within the ceiling and is
        // reproducible for a seed.
        let full = Backoff16::new16(100, 10_000, Jitter16::Full).unwrap();
        let schedule_a = retry_schedule16(&full, 10, 0, 7).unwrap();
        let schedule_b = retry_schedule16(&full, 10, 0, 7).unwrap();
        assert_eq!(schedule_a, schedule_b);
        for (attempt, delay) in schedule_a.delays_ms.iter().enumerate() {
            assert!(*delay >= 0 && *delay <= full.ceiling_ms16(attempt as u32));
        }
        // Equal jitter keeps at least half the ceiling.
        let equal = Backoff16::new16(100, 10_000, Jitter16::Equal).unwrap();
        let mut rng = BackoffRng16::new16(1);
        for attempt in 0..6 {
            let delay = equal.delay_ms16(attempt, 100, &mut rng);
            let ceiling = equal.ceiling_ms16(attempt);
            assert!(delay >= ceiling / 2 && delay <= ceiling);
        }
        // Decorrelated jitter stays in [base, cap].
        let decorr = Backoff16::new16(100, 5_000, Jitter16::Decorrelated).unwrap();
        let schedule = retry_schedule16(&decorr, 50, 0, 99).unwrap();
        assert!(schedule.delays_ms.iter().all(|d| (100..=5_000).contains(d)));
        // Elapsed budget stops the schedule.
        let capped = retry_schedule16(&plain, 100, 1_000, 0).unwrap();
        assert!(capped.stopped_by_elapsed);
        assert!(capped.total_ms <= 1_000);
        assert_eq!(capped.delays_ms, vec![100, 200, 400]);
        assert!(Backoff16::new16(1_000, 100, Jitter16::None).is_none());
        assert!(retry_schedule16(&plain, 0, 0, 0).is_none());
    }

    #[test]
    fn circuit_breaker_lifecycle() {
        let mut breaker = CircuitBreaker16::new16(3, 30_000, 1).unwrap();
        assert!(breaker.allow16(0).unwrap().allowed);
        breaker.record_failure16(0).unwrap();
        breaker.record_failure16(1_000).unwrap();
        // A success resets the consecutive count.
        breaker.record_success16(2_000).unwrap();
        breaker.record_failure16(3_000).unwrap();
        breaker.record_failure16(4_000).unwrap();
        assert_eq!(breaker.state16(4_000).unwrap(), BreakerState16::Closed);
        breaker.record_failure16(5_000).unwrap();
        assert_eq!(breaker.state16(5_000).unwrap(), BreakerState16::Open);
        let denied = breaker.allow16(6_000).unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.retry_after_ms, 29_000);
        // After the reset timeout one probe is admitted.
        assert_eq!(breaker.state16(35_000).unwrap(), BreakerState16::HalfOpen);
        assert!(breaker.allow16(35_000).unwrap().allowed);
        assert!(!breaker.allow16(35_000).unwrap().allowed);
        // Probe failure re-opens.
        breaker.record_failure16(35_100).unwrap();
        assert_eq!(breaker.state16(35_100).unwrap(), BreakerState16::Open);
        assert_eq!(breaker.total_openings16(), 2);
        // Next probe succeeds and closes.
        assert!(breaker.allow16(65_100).unwrap().allowed);
        breaker.record_success16(65_200).unwrap();
        assert_eq!(breaker.state16(65_200).unwrap(), BreakerState16::Closed);
        assert!(CircuitBreaker16::new16(0, 1_000, 1).is_none());
        assert!(breaker.allow16(i64::MIN).is_none());
    }
}
