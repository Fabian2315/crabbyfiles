//! Weather via Open-Meteo (no API key): geocode the configured
//! place, then fetch current conditions, over the foundation
//! TLS 1.3 client with a hand-written, bounded HTTP/1.1 GET.
//!
//! Honesty rules: a reading always carries its source and fetch
//! time; a failed refresh serves the cached reading labelled
//! stale (never as fresh), or `Unavailable` with the reason
//! when there is no usable cache; an empty place is
//! `NotConnected` and no network call is made; demo/render
//! never fetches (the binary constructs the labelled demo
//! state directly). Nothing is invented: hourly forecasts and
//! alerts are not fetched and the card says so.
//!
//! Hostile-input posture: response headers/body, JSON depth,
//! node count and string sizes are all capped; numbers are
//! range/finite-checked; place names from the wire are
//! sanitized (control/bidi stripped) and capped; redirects
//! are followed only to the same host, at most three.

use std::io::{Read, Write};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const GEOCODING_HOST: &str = "geocoding-api.open-meteo.com";
pub const FORECAST_HOST: &str = "api.open-meteo.com";
pub const WEATHER_SOURCE: &str = "Open-Meteo";
/// How long a cached reading may be served (labelled stale)
/// after a failed refresh before it is too old to show.
pub const MAX_STALE_SECS: i64 = 24 * 3600;
/// Duplicate widgets asking in the same tick share one fetch.
const DEDUPE_SECS: i64 = 60;
const MAX_CACHE_ENTRIES: usize = 8;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_REDIRECTS: usize = 3;
const MAX_JSON_DEPTH: usize = 24;
const MAX_JSON_NODES: usize = 4096;
const MAX_JSON_STRING: usize = 4096;
const MAX_PLACE_CHARS: usize = 80;
const MAX_REASON_CHARS: usize = 200;

/// Canonical invisible/format set (proof106-115 parity):
/// Egyptian format controls, specials, plane noncharacters
/// included. One predicate for display sanitizing, redirect
/// refusal, and HTTP head/trailer refusal.
fn is_invisible_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}'
                | '\u{fff0}'..='\u{fff8}'
        )
}

/// Strip control/bidi characters, collapse whitespace, cap.
pub fn sanitize_weather_text(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut last_space = true; // also trims leading space
    for c in text.chars() {
        let invisible = is_invisible_format_char(c);
        // Directional/line-separator controls separate words
        // ("Evil\u{202e}Town" -> "Evil Town"); other invisible
        // format characters join ("Os\u{200b}lo" -> "Oslo").
        let separator = matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if invisible && !separator {
            continue;
        }
        if c.is_control() || c.is_whitespace() || separator {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if out.chars().count() >= max_chars {
            break;
        }
        out.push(c);
        last_space = false;
    }
    out.trim().to_string()
}

/// A single observation from a provider.
#[derive(Clone, Debug, PartialEq)]
pub struct WeatherReading {
    pub location: String,
    /// Air temperature in degrees Celsius (storage unit;
    /// display converts per widget config).
    pub temp_c: f32,
    pub condition: String,
    /// WMO weather code, when the provider reported one.
    pub weather_code: Option<i32>,
    pub humidity_percent: Option<u8>,
    pub wind_kmh: Option<f32>,
    /// Provider attribution, e.g. "Open-Meteo". Required:
    /// a reading without a source is not displayable.
    pub source: String,
    pub fetched_unix: i64,
}

impl WeatherReading {
    pub fn validate(&self) -> Result<(), String> {
        // Invisible/format-only text is no text: a location
        // of zero-width joiners would render as a blank card
        // that still claims a place and a source.
        if sanitize_weather_text(&self.location, MAX_PLACE_CHARS).is_empty() {
            return Err("weather reading has no location".into());
        }
        if sanitize_weather_text(&self.source, MAX_PLACE_CHARS).is_empty() {
            return Err("weather reading has no source attribution".into());
        }
        if sanitize_weather_text(&self.condition, MAX_PLACE_CHARS).is_empty() {
            return Err("weather reading has no condition".into());
        }
        if !self.temp_c.is_finite() || !(-90.0..=60.0).contains(&self.temp_c) {
            return Err(format!("implausible temperature {} C", self.temp_c));
        }
        if let Some(w) = self.wind_kmh {
            if !w.is_finite() || !(0.0..=500.0).contains(&w) {
                return Err(format!("implausible wind {w} km/h"));
            }
        }
        if let Some(h) = self.humidity_percent {
            if h > 100 {
                return Err("humidity over 100%".into());
            }
        }
        if let Some(code) = self.weather_code {
            if !(0..=99).contains(&code) {
                return Err(format!("implausible WMO weather code {code}"));
            }
        }
        Ok(())
    }

    /// Readings older than an hour are stale and must be
    /// labelled as such.
    pub fn is_stale(&self, now_unix: i64) -> bool {
        // Future-dated beyond small skew (clock skew beyond
        // a few minutes, or a forged cache) is stale, not
        // fresh forever until wall time catches up.
        self.fetched_unix > now_unix.saturating_add(300)
            || now_unix.saturating_sub(self.fetched_unix) > 3600
    }

    pub fn age_secs(&self, now_unix: i64) -> i64 {
        now_unix.saturating_sub(self.fetched_unix).max(0)
    }

    /// "Updated 12m ago" / "Stale · updated 3h ago".
    pub fn freshness_label(&self, now_unix: i64) -> String {
        if self.fetched_unix > now_unix.saturating_add(300) {
            return "Stale \u{b7} timestamp in future".into();
        }
        let age = self.age_secs(now_unix);
        let ago = if age < 60 {
            format!("{age}s ago")
        } else if age < 3600 {
            format!("{}m ago", age / 60)
        } else if age < 86_400 {
            format!("{}h ago", age / 3600)
        } else {
            format!("{}d ago", age / 86_400)
        };
        if self.is_stale(now_unix) {
            format!("Stale · updated {ago}")
        } else {
            format!("Updated {ago}")
        }
    }

    pub fn temp_label(&self, celsius: bool) -> String {
        format_temp(self.temp_c, celsius)
    }
}

pub fn format_temp(temp_c: f32, celsius: bool) -> String {
    if !temp_c.is_finite() || !(-90.0..=60.0).contains(&temp_c) {
        return if celsius {
            "--°C".into()
        } else {
            "--°F".into()
        };
    }
    if celsius {
        format!("{temp_c:.0}°C")
    } else {
        format!("{:.0}°F", temp_c * 9.0 / 5.0 + 32.0)
    }
}

/// WMO weather-code interpretation (Open-Meteo `weather_code`).
/// Unknown in-range codes are labelled unknown, never guessed.
pub fn wmo_condition(code: i32) -> String {
    let text = match code {
        0 => "Clear sky",
        1 => "Mainly clear",
        2 => "Partly cloudy",
        3 => "Overcast",
        45 => "Fog",
        48 => "Depositing rime fog",
        51 => "Light drizzle",
        53 => "Moderate drizzle",
        55 => "Dense drizzle",
        56 => "Light freezing drizzle",
        57 => "Dense freezing drizzle",
        61 => "Slight rain",
        63 => "Moderate rain",
        65 => "Heavy rain",
        66 => "Light freezing rain",
        67 => "Heavy freezing rain",
        71 => "Slight snow",
        73 => "Moderate snow",
        75 => "Heavy snow",
        77 => "Snow grains",
        80 => "Slight rain showers",
        81 => "Moderate rain showers",
        82 => "Violent rain showers",
        85 => "Slight snow showers",
        86 => "Heavy snow showers",
        95 => "Thunderstorm",
        96 => "Thunderstorm with slight hail",
        99 => "Thunderstorm with heavy hail",
        _ => return format!("Unknown conditions (code {code})"),
    };
    text.to_string()
}

/// What the weather widget can show right now.
#[derive(Clone, Debug, PartialEq)]
pub enum WeatherState {
    /// No place set, or demo/render (which never fetches).
    /// `detail` says which, plainly.
    NotConnected { location: String, detail: String },
    /// A fetch is in flight; nothing read yet.
    Loading { location: String },
    /// A provider returned a reading.
    Reading(WeatherReading),
    /// Refresh failed; this cached reading is shown labelled
    /// stale with the failure reason, never as fresh.
    Stale {
        reading: WeatherReading,
        reason: String,
    },
    /// Fetch failed and no usable cache exists; the error is
    /// shown, never papered over with invented numbers.
    Unavailable { location: String, reason: String },
}

impl WeatherState {
    pub fn no_place() -> Self {
        WeatherState::NotConnected {
            location: String::new(),
            detail: "No place is set. Add a place and current conditions \
                     come from Open-Meteo (no API key). Crabby Widgets \
                     will not invent a forecast."
                .into(),
        }
    }

    /// Demo/render state: labelled, and no fetch was made.
    pub fn demo(location: &str) -> Self {
        WeatherState::NotConnected {
            location: location.trim().to_string(),
            detail: "Demo board: weather is not fetched in demo/render \
                     mode, so no conditions are shown. Outside demo, \
                     current conditions come from Open-Meteo."
                .into(),
        }
    }

    pub fn headline(&self) -> String {
        match self {
            WeatherState::NotConnected { location, .. } => {
                if location.trim().is_empty() {
                    "No place set".into()
                } else {
                    "Not connected".into()
                }
            }
            WeatherState::Loading { .. } => "Fetching…".into(),
            WeatherState::Reading(r) => r.condition.clone(),
            WeatherState::Stale { reading, .. } => format!("{} (stale)", reading.condition),
            WeatherState::Unavailable { .. } => "Unavailable".into(),
        }
    }

    pub fn detail(&self) -> String {
        match self {
            WeatherState::NotConnected { detail, .. } => detail.clone(),
            WeatherState::Loading { location } => {
                format!("Fetching current conditions for {location} from Open-Meteo…")
            }
            WeatherState::Reading(r) => format!("{} via {}", r.location, r.source),
            WeatherState::Stale { reading, reason } => format!(
                "Stale cached reading for {} via {}; refresh failed: {reason}",
                reading.location, reading.source
            ),
            WeatherState::Unavailable { location, reason } => {
                format!("Could not fetch weather for {location}: {reason}")
            }
        }
    }

    /// The reading to display, fresh or stale.
    pub fn reading(&self) -> Option<&WeatherReading> {
        match self {
            WeatherState::Reading(r) => Some(r),
            WeatherState::Stale { reading, .. } => Some(reading),
            _ => None,
        }
    }

    pub fn is_stale(&self) -> bool {
        matches!(self, WeatherState::Stale { .. })
    }

    /// Whether the scheduler should record success. Stale and
    /// Unavailable are failures (backoff applies); NotConnected
    /// (no place / demo) is a settled answer, not a failure.
    pub fn refresh_ok(&self) -> bool {
        matches!(
            self,
            WeatherState::Reading(_) | WeatherState::NotConnected { .. }
        )
    }

    pub fn failure_reason(&self) -> Option<String> {
        match self {
            WeatherState::Stale { reason, .. } => Some(reason.clone()),
            WeatherState::Unavailable { reason, .. } => Some(reason.clone()),
            _ => None,
        }
    }
}

/// Provider seam. Implementations must return
/// `NotConnected`/`Unavailable`/`Stale` rather than
/// fabricating a reading. `fetch` may serve a just-fetched
/// cached reading (duplicate widgets); `fetch_forced` always
/// goes to the provider (manual refresh).
pub trait WeatherProvider {
    fn fetch(&self, location: &str, now_unix: i64) -> WeatherState;
    fn fetch_forced(&self, location: &str, now_unix: i64) -> WeatherState {
        self.fetch(location, now_unix)
    }
}

// ---------- URL encoding + request paths ----------

/// RFC 3986 percent-encoding for a query value: unreserved
/// characters pass, everything else (including space, `&`,
/// `=`, `#`, non-ASCII UTF-8 bytes) is `%XX`.
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn geocode_path(place: &str) -> String {
    format!(
        "/v1/search?name={}&count=1&language=en&format=json",
        percent_encode(place.trim())
    )
}

pub fn forecast_path(latitude: f64, longitude: f64) -> String {
    format!(
        "/v1/forecast?latitude={latitude:.5}&longitude={longitude:.5}\
         &current=temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m\
         &temperature_unit=celsius&wind_speed_unit=kmh"
    )
}

// ---------- bounded HTTP/1.1 ----------

#[derive(Clone, Debug, PartialEq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

enum HttpParse {
    Complete(HttpResponse),
    Incomplete,
    Invalid(String),
}

/// Parse one complete HTTP/1.x response. Trailing bytes after
/// the body are rejected: with `Connection: close` there is
/// no pipelining to account for.
pub fn parse_http_response(bytes: &[u8]) -> Result<HttpResponse, String> {
    match parse_http_inner(bytes, true) {
        HttpParse::Complete(r) => Ok(r),
        HttpParse::Incomplete => Err("incomplete HTTP response".into()),
        HttpParse::Invalid(e) => Err(e),
    }
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Strip at most one trailing CR from a `\n`-split line.
/// A doubled CR (or a bare CR inside the line) is a second
/// line-ending spelling, not a line this parser accepts.
fn strip_one_cr(line: &str) -> Option<&str> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.contains('\r') {
        None
    } else {
        Some(line)
    }
}

/// Header/trailer field value after OWS (SP/HTAB only, never
/// Unicode whitespace) trimming: no control, no invisible
/// format, no whitespace other than plain spaces.
fn clean_field_value(raw: &str) -> Option<&str> {
    let value = raw.trim_matches([' ', '\t']);
    if value
        .chars()
        .any(|c| c.is_control() || is_invisible_format_char(c) || (c.is_whitespace() && c != ' '))
    {
        None
    } else {
        Some(value)
    }
}

fn parse_http_inner(bytes: &[u8], eof: bool) -> HttpParse {
    let invalid = |m: &str| HttpParse::Invalid(m.to_string());
    // Header block ends at CRLFCRLF (bare LFLF tolerated).
    let (head_end, body_start) = match find_header_end(bytes) {
        Some(v) => v,
        None => {
            if bytes.len() > MAX_HEADER_BYTES {
                return invalid("HTTP headers exceed size cap");
            }
            return if eof {
                invalid("HTTP response has no header terminator")
            } else {
                HttpParse::Incomplete
            };
        }
    };
    if head_end > MAX_HEADER_BYTES {
        return invalid("HTTP headers exceed size cap");
    }
    let head = match std::str::from_utf8(&bytes[..head_end]) {
        Ok(h) => h,
        Err(_) => return invalid("HTTP headers are not UTF-8"),
    };
    let mut raw_lines = head.split('\n');
    let Some(status_line) = raw_lines.next().and_then(strip_one_cr) else {
        return invalid("malformed HTTP status line ending");
    };
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return invalid("not an HTTP/1.x response");
    }
    if status_line.chars().any(|c| c.is_control()) {
        return invalid("control character in HTTP status line");
    }
    let code = parts.next();
    // Reason phrase is optional, but when present it is one
    // non-empty, unpadded, visible-text field: a control or
    // bidi/format character there is a smuggled second
    // spelling of the status line, not a reason.
    if let Some(reason) = parts.next() {
        if reason.is_empty()
            || reason != reason.trim_matches(' ')
            || reason.chars().any(|c| {
                c.is_control() || is_invisible_format_char(c) || (c.is_whitespace() && c != ' ')
            })
        {
            return invalid("malformed HTTP reason phrase");
        }
    }
    let status: u16 = match code.and_then(|s| {
        if s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u16>().ok().filter(|v| (100..=599).contains(v))
        } else {
            None
        }
    }) {
        Some(s) => s,
        None => return invalid("malformed HTTP status code"),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for raw_line in raw_lines {
        let Some(line) = strip_one_cr(raw_line) else {
            return invalid("malformed HTTP header line ending");
        };
        if line.is_empty() {
            return invalid("blank line inside HTTP header block");
        }
        if line.starts_with([' ', '\t']) {
            return invalid("folded HTTP header rejected");
        }
        let Some((name, value)) = line.split_once(':') else {
            return invalid("malformed HTTP header line");
        };
        // No trimming: `Location : /x` (space before colon)
        // is malformed, and trimming minted a second
        // Location other parsers would not see.
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return invalid("malformed HTTP header name");
        }
        if !is_http_token(name) {
            return invalid("malformed HTTP header name");
        }
        let Some(value) = clean_field_value(value) else {
            return invalid("control or format character in HTTP header value");
        };
        if headers.len() >= MAX_HEADERS {
            return invalid("too many HTTP headers");
        }
        // Location is a singleton: duplicates would let two
        // readers follow different redirect targets.
        if name.eq_ignore_ascii_case("location")
            && headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("location"))
        {
            return invalid("duplicate Location header");
        }
        headers.push((name.to_string(), value.to_string()));
    }
    // Singleton headers: duplicates are ambiguous evidence
    // (two Locations, first same-host, second evil).
    for singleton in ["location", "content-type", "transfer-encoding", "host"] {
        if headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(singleton))
            .count()
            > 1
        {
            return invalid("duplicate singleton HTTP header");
        }
    }
    let get_all = |name: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    };
    let body_bytes = &bytes[body_start..];
    // 1xx / 204 / 304 carry no body.
    if (100..200).contains(&status) || status == 204 || status == 304 {
        if !body_bytes.is_empty() {
            return invalid("body present on a no-body HTTP status");
        }
        return HttpParse::Complete(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }
    let transfer = get_all("transfer-encoding");
    let lengths = get_all("content-length");
    // Codings apply in list order: chunked is only framing
    // when it is the final coding, and no coding repeats.
    // `chunked, identity` or `chunked, chunked` would leave
    // two readers disagreeing about where the body ends.
    let codings: Vec<String> = transfer
        .iter()
        .flat_map(|v| v.split(','))
        .map(|t| t.trim_matches([' ', '\t']).to_ascii_lowercase())
        .collect();
    if codings.iter().any(|t| t != "chunked" && t != "identity")
        || codings.iter().filter(|t| *t == "chunked").count() > 1
        || codings.iter().filter(|t| *t == "identity").count() > 1
        || codings
            .iter()
            .position(|t| t == "chunked")
            .is_some_and(|i| i + 1 != codings.len())
    {
        return invalid("unsupported Transfer-Encoding");
    }
    let chunked = codings.iter().any(|t| t == "chunked");
    if chunked && !lengths.is_empty() {
        // Ambiguous framing is a smuggling vector; refuse.
        return invalid("both Content-Length and chunked encoding");
    }
    let body = if chunked {
        match decode_chunked(body_bytes, eof) {
            Ok(Some(b)) => b,
            Ok(None) => return HttpParse::Incomplete,
            Err(e) => return HttpParse::Invalid(e),
        }
    } else if !lengths.is_empty() {
        let mut len: Option<usize> = None;
        for v in &lengths {
            for piece in v.split(',') {
                // Canonical decimal only: signed/leading-zero
                // lengths are a second spelling of the framing;
                // only space/tab OWS may pad a list piece.
                let piece = piece.trim_matches([' ', '\t']);
                if piece.is_empty()
                    || !piece.bytes().all(|b| b.is_ascii_digit())
                    || (piece.len() > 1 && piece.starts_with('0'))
                {
                    return invalid("malformed Content-Length");
                }
                let parsed: usize = match piece.parse() {
                    Ok(n) => n,
                    Err(_) => return invalid("malformed Content-Length"),
                };
                if len.is_some_and(|l| l != parsed) {
                    return invalid("conflicting Content-Length headers");
                }
                len = Some(parsed);
            }
        }
        let len = len.unwrap_or(0);
        if len > MAX_BODY_BYTES {
            return invalid("HTTP body exceeds size cap");
        }
        if body_bytes.len() < len {
            return if eof {
                invalid("HTTP body shorter than Content-Length")
            } else {
                HttpParse::Incomplete
            };
        }
        if body_bytes.len() > len {
            return invalid("trailing bytes after HTTP body");
        }
        body_bytes.to_vec()
    } else {
        // Close-delimited body: complete only at EOF.
        if body_bytes.len() > MAX_BODY_BYTES {
            return invalid("HTTP body exceeds size cap");
        }
        if !eof {
            return HttpParse::Incomplete;
        }
        body_bytes.to_vec()
    };
    if body.len() > MAX_BODY_BYTES {
        return invalid("HTTP body exceeds size cap");
    }
    HttpParse::Complete(HttpResponse {
        status,
        headers,
        body,
    })
}

fn find_header_end(bytes: &[u8]) -> Option<(usize, usize)> {
    let crlf = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, i + 4));
    let lf = bytes
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|i| (i, i + 2));
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn valid_chunk_extension(ext: &str) -> bool {
    let (name, value) = match ext.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (ext, None),
    };
    if !is_http_token(name) {
        return false;
    }
    match value {
        None => true,
        Some(v) if is_http_token(v) => true,
        Some(v) => {
            // Quoted-string: printable/space/tab inside,
            // `"` and `\\` only as quoted pairs.
            let Some(inner) = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
                return false;
            };
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => match chars.next() {
                        Some(q) if q == '\t' || q == ' ' || ('!'..='~').contains(&q) => {}
                        _ => return false,
                    },
                    '"' => return false,
                    c if c == '\t' || c == ' ' || ('!'..='~').contains(&c) => {}
                    _ => return false,
                }
            }
            true
        }
    }
}

/// `Ok(None)` = need more bytes (only when `!eof`).
fn decode_chunked(bytes: &[u8], eof: bool) -> Result<Option<Vec<u8>>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    loop {
        // Chunk-size line; extensions after ';' must be
        // well-formed token[=token] pairs, never ignored
        // wholesale (a control char hid there, proof13).
        let Some(nl) = bytes[pos..].iter().position(|b| *b == b'\n') else {
            if bytes.len() - pos > 1024 {
                return Err("chunk-size line too long".into());
            }
            return if eof {
                Err("truncated chunked body".into())
            } else {
                Ok(None)
            };
        };
        let line = std::str::from_utf8(&bytes[pos..pos + nl])
            .map_err(|_| "chunk-size line is not UTF-8".to_string())?;
        let Some(line) = strip_one_cr(line) else {
            return Err("malformed chunk-size line ending".into());
        };
        if line.chars().any(|c| c.is_control()) {
            return Err("control character in chunk-size line".into());
        }
        // Canonical size spelling (no padding, no leading
        // zeros) and a real extension grammar: `;name` or
        // `;name=token` / `;name="quoted"`, nothing else.
        let mut fields = line.split(';');
        let size_text = fields.next().unwrap_or("");
        if size_text.is_empty()
            || size_text.len() > 8
            || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
            || (size_text.len() > 1 && size_text.starts_with('0'))
            || !fields.all(valid_chunk_extension)
        {
            return Err("malformed chunk size".into());
        }
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| "malformed chunk size".to_string())?;
        pos += nl + 1;
        if size == 0 {
            // Optional trailers, then a blank line.
            let mut trailer_count = 0usize;
            loop {
                let Some(nl) = bytes[pos..].iter().position(|b| *b == b'\n') else {
                    return if eof {
                        Err("truncated chunked trailers".into())
                    } else {
                        Ok(None)
                    };
                };
                let trailer = &bytes[pos..pos + nl];
                pos += nl + 1;
                let text = std::str::from_utf8(trailer)
                    .map_err(|_| "chunked trailer is not UTF-8".to_string())?;
                let Some(text) = strip_one_cr(text) else {
                    return Err("malformed chunked trailer line ending".into());
                };
                if !text.is_empty() {
                    // Trailers are headers: same shape rules,
                    // same count cap, and never framing,
                    // routing, or representation fields — a
                    // trailer must not restate how the body
                    // was framed or what it is.
                    trailer_count += 1;
                    let Some((tname, tvalue)) = text.split_once(':') else {
                        return Err("malformed chunked trailer".into());
                    };
                    const FORBIDDEN_TRAILERS: [&str; 8] = [
                        "content-length",
                        "transfer-encoding",
                        "trailer",
                        "host",
                        "content-type",
                        "content-encoding",
                        "content-language",
                        "content-location",
                    ];
                    if trailer_count > MAX_HEADERS
                        || !is_http_token(tname)
                        || FORBIDDEN_TRAILERS
                            .iter()
                            .any(|f| tname.eq_ignore_ascii_case(f))
                        || clean_field_value(tvalue).is_none()
                    {
                        return Err("malformed chunked trailer".into());
                    }
                }
                if text.is_empty() {
                    if pos != bytes.len() {
                        return Err("trailing bytes after chunked body".into());
                    }
                    return Ok(Some(out));
                }
                if pos > MAX_HEADER_BYTES + MAX_BODY_BYTES {
                    return Err("chunked trailers exceed size cap".into());
                }
                // Trailers get header grammar, and framing
                // fields are forbidden there (a trailer
                // Content-Length is a smuggling second opinion).
                let trailer = std::str::from_utf8(trailer)
                    .map_err(|_| "chunked trailer is not UTF-8".to_string())?
                    .trim_end_matches('\r');
                let (name, value) = trailer
                    .split_once(':')
                    .ok_or_else(|| "malformed chunked trailer".to_string())?;
                if name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                    || value.chars().any(|c| c.is_control())
                    || ["content-length", "transfer-encoding", "trailer", "host"]
                        .iter()
                        .any(|f| name.eq_ignore_ascii_case(f))
                {
                    return Err("malformed or framing chunked trailer".into());
                }
            }
        }
        if out.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err("HTTP body exceeds size cap".into());
        }
        if bytes.len() < pos + size + 2 {
            // Chunk data plus its trailing CRLF not all here.
            // A lone trailing '\n' is tolerated below.
            if bytes.len() >= pos + size + 1 && bytes[pos + size] == b'\n' {
                // fall through to the LF check
            } else {
                return if eof {
                    Err("truncated chunk data".into())
                } else {
                    Ok(None)
                };
            }
        }
        out.extend_from_slice(&bytes[pos..pos + size]);
        pos += size;
        if bytes[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if bytes.get(pos) == Some(&b'\n') {
            pos += 1;
        } else {
            return Err("chunk data not followed by CRLF".into());
        }
    }
}

/// Resolve a redirect `Location` against the current host.
/// Only same-host HTTPS (or path-absolute) targets are
/// followed; anything else is refused, not chased.
pub fn redirect_path(host: &str, location: &str) -> Result<String, String> {
    // Judged whole: header OWS was already stripped by the
    // field parser, so any remaining padding (ASCII or
    // Unicode) is a second spelling, not to be trimmed away.
    let location = location;
    if location.is_empty()
        || location.chars().any(|c| {
            c.is_control() || c.is_whitespace() || c == '\\' || is_invisible_format_char(c)
        })
        || location.len() > 2048
    {
        return Err("refusing malformed redirect".into());
    }
    let path = if let Some(rest) = location.strip_prefix('/') {
        if rest.starts_with('/') {
            return Err("refusing protocol-relative redirect".into());
        }
        location.to_string()
    } else if let Some(rest) = location
        .strip_prefix("https://")
        .or_else(|| location.strip_prefix("HTTPS://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err("refusing redirect with userinfo".into());
        }
        let (redir_host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if !redir_host.eq_ignore_ascii_case(host) {
            return Err(format!(
                "refusing redirect to another host ({})",
                sanitize_weather_text(redir_host, 60)
            ));
        }
        if port.is_some_and(|p| p != "443") {
            return Err("refusing redirect to a non-443 port".into());
        }
        path.to_string()
    } else {
        return Err("refusing non-HTTPS or relative redirect".into());
    };
    // Fragments are never sent to a server.
    Ok(path.split('#').next().unwrap_or("/").to_string())
}

// ---------- bounded JSON (provider payloads only) ----------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_num(&self) -> Option<f64> {
        match self {
            Json::Num(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn err(&self, what: &str) -> String {
        format!("invalid provider JSON at byte {}: {what}", self.pos)
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.skip_ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| self.err("unexpected end"))
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek()? == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err("unexpected character"))
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err("bad literal"))
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err("short unicode escape"))?;
        if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.err("bad unicode escape"));
        }
        let text = std::str::from_utf8(slice).map_err(|_| self.err("bad unicode escape"))?;
        let value = u32::from_str_radix(text, 16).map_err(|_| self.err("bad unicode escape"))?;
        self.pos += 4;
        Ok(value)
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| self.err("unterminated string"))?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xd800..0xdc00).contains(&hi) {
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if (0xdc00..0xe000).contains(&lo) {
                                        let cp = 0x1_0000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                                        out.push(
                                            char::from_u32(cp)
                                                .ok_or_else(|| self.err("bad surrogate pair"))?,
                                        );
                                    } else {
                                        return Err(self.err("bad low surrogate"));
                                    }
                                } else {
                                    return Err(self.err("lone high surrogate"));
                                }
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                out.push(
                                    char::from_u32(hi)
                                        .ok_or_else(|| self.err("bad unicode escape"))?,
                                );
                            }
                        }
                        _ => return Err(self.err("unknown escape")),
                    }
                }
                0x00..=0x1f => return Err(self.err("control character in string")),
                _ => {
                    let len = if b < 0x80 {
                        1
                    } else if b >= 0xf0 {
                        4
                    } else if b >= 0xe0 {
                        3
                    } else {
                        2
                    };
                    let end = (self.pos + len).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[self.pos..end]) {
                        Ok(s) => {
                            out.push_str(s);
                            self.pos = end;
                        }
                        Err(_) => return Err(self.err("invalid UTF-8 in string")),
                    }
                }
            }
            if out.len() > MAX_JSON_STRING {
                return Err(self.err("string exceeds size cap"));
            }
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        self.skip_ws();
        let start = self.pos;
        let digit = |p: &JsonParser, at: usize| p.bytes.get(at).is_some_and(|b| b.is_ascii_digit());
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while digit(self, self.pos) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("bad number")),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !digit(self, self.pos) {
                return Err(self.err("bad number"));
            }
            while digit(self, self.pos) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !digit(self, self.pos) {
                return Err(self.err("bad number"));
            }
            while digit(self, self.pos) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("bad number"))?;
        let value: f64 = text.parse().map_err(|_| self.err("bad number"))?;
        if !value.is_finite() {
            return Err(self.err("number out of range"));
        }
        Ok(Json::Num(value))
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(self.err("too many JSON values"));
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut pairs: Vec<(String, Json)> = Vec::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    let key = self.string()?;
                    if pairs.iter().any(|(k, _)| *k == key) {
                        return Err(self.err("duplicate key"));
                    }
                    self.expect(b':')?;
                    let value = self.value(depth + 1)?;
                    pairs.push((key, value));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(pairs));
                        }
                        _ => return Err(self.err("expected ',' or '}'")),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(self.err("expected ',' or ']'")),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(self.err("unexpected character")),
        }
    }
}

fn parse_json(bytes: &[u8]) -> Result<Json, String> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err("provider response exceeds size cap".into());
    }
    let mut parser = JsonParser {
        bytes,
        pos: 0,
        nodes: 0,
    };
    let value = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing data"));
    }
    Ok(value)
}

/// Open-Meteo error envelope: `{"error":true,"reason":"..."}`.
fn provider_error(json: &Json) -> Option<String> {
    // A present-but-non-boolean `error` flag is a malformed
    // envelope, not a success to read results from.
    if matches!(json.get("error"), Some(v) if !matches!(v, Json::Bool(_))) {
        return Some("provider returned a malformed error envelope".into());
    }
    if json.get("error") == Some(&Json::Bool(true)) {
        let reason = json
            .get("reason")
            .and_then(Json::as_str)
            .map(|r| sanitize_weather_text(r, MAX_REASON_CHARS))
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "provider reported an error".into());
        Some(reason)
    } else {
        None
    }
}

/// A geocoded place: coordinates plus the resolved label the
/// card shows (so a fuzzy match is visible, not silent).
#[derive(Clone, Debug, PartialEq)]
pub struct GeoPlace {
    pub label: String,
    pub latitude: f64,
    pub longitude: f64,
}

pub fn parse_geocode(bytes: &[u8]) -> Result<GeoPlace, String> {
    let json = parse_json(bytes)?;
    if let Some(e) = provider_error(&json) {
        return Err(e);
    }
    let results = json
        .get("results")
        .and_then(Json::as_arr)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| "place not found by Open-Meteo geocoding".to_string())?;
    let first = &results[0];
    let name = first
        .get("name")
        .and_then(Json::as_str)
        .map(|n| sanitize_weather_text(n, MAX_PLACE_CHARS))
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "geocoding result has no place name".to_string())?;
    let latitude = first
        .get("latitude")
        .and_then(Json::as_num)
        .filter(|v| (-90.0..=90.0).contains(v))
        .ok_or_else(|| "geocoding result has implausible latitude".to_string())?;
    let longitude = first
        .get("longitude")
        .and_then(Json::as_num)
        .filter(|v| (-180.0..=180.0).contains(v))
        .ok_or_else(|| "geocoding result has implausible longitude".to_string())?;
    let mut parts = vec![name];
    for key in ["admin1", "country"] {
        // Present-but-wrong-typed (or invisible-only) label
        // parts are malformed, not silently dropped from the
        // place the card claims was resolved.
        match first.get(key) {
            None | Some(Json::Null) => {}
            Some(v) => {
                let part = v
                    .as_str()
                    .map(|p| sanitize_weather_text(p, MAX_PLACE_CHARS))
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| format!("geocoding result has malformed {key}"))?;
                if !parts.contains(&part) {
                    parts.push(part);
                }
            }
        }
    }
    Ok(GeoPlace {
        label: sanitize_weather_text(&parts.join(", "), MAX_PLACE_CHARS * 2),
        latitude,
        longitude,
    })
}

/// Exact Open-Meteo `current.time` shape `YYYY-MM-DDTHH:MM`
/// with a valid civil date/time (proof155).
fn valid_provider_time(t: &str) -> bool {
    let b = t.as_bytes();
    if b.len() != 16 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return false;
    }
    let num = |from: usize, len: usize| -> Option<u32> {
        let part = &t[from..from + len];
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute)) =
        (num(0, 4), num(5, 2), num(8, 2), num(11, 2), num(14, 2))
    else {
        return false;
    };
    (1..=12).contains(&month)
        && day >= 1
        && day <= crate::time::days_in_month(i64::from(year), month)
        && hour <= 23
        && minute <= 59
}

/// Strict `YYYY-MM-DDTHH:MM` (optional `:SS`) civil time to
/// unix seconds as if UTC; caller subtracts the response's
/// UTC offset. Real calendar dates only. (proof6; the exact
/// provider shape without seconds is additionally enforced by
/// `valid_provider_time` in `parse_forecast`.)
fn parse_observation_unix(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if !(b.len() == 16 || b.len() == 19)
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || (b.len() == 19 && b[16] != b':')
    {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        let mut n: i64 = 0;
        for &c in &b[range] {
            if !c.is_ascii_digit() {
                return None;
            }
            n = n * 10 + i64::from(c - b'0');
        }
        Some(n)
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute) = (num(11..13)?, num(14..16)?);
    let second = if b.len() == 19 { num(17..19)? } else { 0 };
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    if day < 1 || day > month_days {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

pub fn parse_forecast(
    bytes: &[u8],
    place_label: &str,
    fetched_unix: i64,
) -> Result<WeatherReading, String> {
    let json = parse_json(bytes)?;
    if let Some(e) = provider_error(&json) {
        return Err(e);
    }
    let current = json
        .get("current")
        .filter(|c| matches!(c, Json::Obj(_)))
        .ok_or_else(|| "forecast response has no current conditions".to_string())?;
    // Units must be the ones requested (celsius, km/h): a
    // payload echoing \u{b0}F / mp/h read as \u{b0}C / km/h is a
    // fabricated reading, and a missing units block cannot
    // prove otherwise. (proof6)
    let units = json
        .get("current_units")
        .filter(|c| matches!(c, Json::Obj(_)))
        .ok_or_else(|| "forecast response has no current_units".to_string())?;
    let temp_unit = units.get("temperature_2m").and_then(Json::as_str);
    if !matches!(temp_unit, Some("\u{b0}C") | Some("celsius")) {
        return Err(format!(
            "forecast temperature unit {temp_unit:?} is not celsius; refusing to relabel it"
        ));
    }
    if current
        .get("relative_humidity_2m")
        .is_some_and(|v| !matches!(v, Json::Null))
    {
        // Humidity unit checked like wind (proof16): a
        // fraction 0.85 read as percent is a fabricated 1%.
        let humidity_unit = units.get("relative_humidity_2m").and_then(Json::as_str);
        if humidity_unit != Some("%") {
            return Err(format!(
                "forecast humidity unit {humidity_unit:?} is not %; refusing to relabel it"
            ));
        }
    }
    if current
        .get("wind_speed_10m")
        .is_some_and(|v| !matches!(v, Json::Null))
    {
        let wind_unit = units.get("wind_speed_10m").and_then(Json::as_str);
        if !matches!(wind_unit, Some("km/h") | Some("kmh")) {
            return Err(format!(
                "forecast wind unit {wind_unit:?} is not km/h; refusing to relabel it"
            ));
        }
    }
    // Observation time must be present, parseable, and fresh:
    // stamping fetched_unix=now on a years-old observation
    // labelled it fresh. (proof6; supersedes proof155's
    // optional-time rule, whose exact-shape check below still
    // applies to the now-mandatory field.)
    let observed = current
        .get("time")
        .and_then(Json::as_str)
        .and_then(parse_observation_unix)
        .ok_or_else(|| "forecast observation time missing or malformed".to_string())?;
    let offset = json
        .get("utc_offset_seconds")
        .and_then(Json::as_num)
        .filter(|v| v.fract() == 0.0 && (-64_800.0..=64_800.0).contains(v))
        .ok_or_else(|| "forecast utc_offset_seconds missing or implausible".to_string())?
        as i64;
    let observed_unix = observed - offset;
    // Checked arithmetic (proof14): extreme fetched_unix
    // overflowed the freshness subtraction.
    let stale = fetched_unix
        .checked_sub(observed_unix)
        .is_none_or(|d| d > 2 * 3600);
    // Future observation beyond small skew is refused
    // (proof24), matching is_stale's 300s allowance.
    let future = observed_unix
        .checked_sub(fetched_unix)
        .is_none_or(|d| d > 300);
    if stale || future {
        return Err(format!(
            "forecast observation at {observed_unix} is stale or future-dated for fetch at {fetched_unix}; refusing to label it fresh"
        ));
    }
    let temp = current
        .get("temperature_2m")
        .and_then(Json::as_num)
        .filter(|v| (-90.0..=60.0).contains(v))
        .ok_or_else(|| "forecast temperature missing or implausible".to_string())?;
    // Present time/interval are judged whole (proof155):
    // exact provider shape, valid civil time, integral
    // positive interval seconds.
    match current.get("time") {
        None | Some(Json::Null) => {}
        Some(v) => {
            let t = v.as_str().filter(|t| valid_provider_time(t));
            if t.is_none() {
                return Err("forecast current time malformed".into());
            }
        }
    }
    match current.get("interval") {
        None | Some(Json::Null) => {}
        Some(v) => {
            let ok = v
                .as_num()
                .is_some_and(|n| n.fract() == 0.0 && (1.0..=86_400.0).contains(&n));
            if !ok {
                return Err("forecast interval malformed".into());
            }
        }
    }
    let code_num = current
        .get("weather_code")
        .and_then(Json::as_num)
        .filter(|v| {
            v.fract() == 0.0
                && matches!(
                    *v as i32,
                    0 | 1
                        | 2
                        | 3
                        | 45
                        | 48
                        | 51
                        | 53
                        | 55
                        | 56
                        | 57
                        | 61
                        | 63
                        | 65
                        | 66
                        | 67
                        | 71
                        | 73
                        | 75
                        | 77
                        | 80
                        | 81
                        | 82
                        | 85
                        | 86
                        | 95
                        | 96
                        | 99
                )
        })
        .ok_or_else(|| "forecast weather code missing or implausible".to_string())?;
    let weather_code = code_num as i32;
    // Optional fields: present-but-implausible is an error,
    // absent is simply not shown.
    let humidity = match current.get("relative_humidity_2m") {
        None | Some(Json::Null) => None,
        Some(v) => {
            let h = v
                .as_num()
                .filter(|h| h.fract() == 0.0 && (0.0..=100.0).contains(h))
                .ok_or_else(|| "forecast humidity implausible".to_string())?;
            Some(h.round() as u8)
        }
    };
    let wind = match current.get("wind_speed_10m") {
        None | Some(Json::Null) => None,
        Some(v) => {
            let w = v
                .as_num()
                .filter(|w| (0.0..=500.0).contains(w))
                .ok_or_else(|| "forecast wind implausible".to_string())?;
            Some(w as f32)
        }
    };
    let reading = WeatherReading {
        location: sanitize_weather_text(place_label, MAX_PLACE_CHARS * 2),
        temp_c: temp as f32,
        condition: wmo_condition(weather_code),
        weather_code: Some(weather_code),
        humidity_percent: humidity,
        wind_kmh: wind,
        source: WEATHER_SOURCE.into(),
        // Age is observation age (proof24): stamping fetch
        // time laundered a 90-minute-old observation into
        // "Updated 0s ago" for another hour.
        fetched_unix: observed_unix.min(fetched_unix),
    };
    reading.validate()?;
    Ok(reading)
}

// ---------- HTTPS transport (foundation TLS) ----------

/// One bounded HTTPS GET returning the body bytes. Follows at
/// most [`MAX_REDIRECTS`] same-host redirects; non-200 is an
/// error carrying the provider's reason when it sent one.
fn https_get(host: &str, path: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let mut path = path.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let response = https_get_once(host, &path, timeout)?;
        match response.status {
            200 => return Ok(response.body),
            301 | 302 | 303 | 307 | 308 => {
                let location = response
                    .header("location")
                    .ok_or_else(|| "redirect without a Location header".to_string())?;
                path = redirect_path(host, location)?;
            }
            status => {
                let reason = parse_json(&response.body)
                    .ok()
                    .and_then(|j| provider_error(&j));
                return Err(match reason {
                    Some(r) => format!("Open-Meteo HTTP {status}: {r}"),
                    None => format!("Open-Meteo HTTP {status}"),
                });
            }
        }
    }
    Err("too many redirects from Open-Meteo".into())
}

fn https_get_once(host: &str, path: &str, timeout: Duration) -> Result<HttpResponse, String> {
    use foundation::tls_client::{RootStore, TlsConnectConfig, TlsStream};
    let roots =
        RootStore::system_cached().map_err(|e| format!("no system CA bundle for TLS: {e}"))?;
    let mut config = TlsConnectConfig::new(roots);
    config.timeout = Some(timeout);
    let deadline = Instant::now() + timeout.saturating_mul(2);
    let mut stream = TlsStream::connect(host, 443, &config)
        .map_err(|e| format!("could not reach {host}: {e}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n\
         User-Agent: CrabbyWidgets/0.2\r\nAccept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("sending request to {host} failed: {e}"))?;
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match parse_http_inner(&raw, false) {
            HttpParse::Complete(r) => return Ok(r),
            HttpParse::Invalid(e) => return Err(e),
            HttpParse::Incomplete => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("timed out reading from {host}"));
        }
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        match stream.read(&mut chunk) {
            Ok(0) => {
                return match parse_http_inner(&raw, true) {
                    HttpParse::Complete(r) => Ok(r),
                    HttpParse::Invalid(e) => Err(e),
                    HttpParse::Incomplete => Err("incomplete HTTP response".into()),
                };
            }
            Ok(n) => {
                if raw.len() + n > MAX_HEADER_BYTES + MAX_BODY_BYTES + 64 * 1024 {
                    return Err("HTTP response exceeds size cap".into());
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(e) => return Err(format!("reading from {host} failed: {e}")),
        }
    }
}

// ---------- Open-Meteo provider with stale cache ----------

#[derive(Clone)]
struct CacheEntry {
    key: String,
    place: GeoPlace,
    reading: WeatherReading,
    /// When the reading was fetched (dedupe/cache age);
    /// the reading's own timestamp is observation time.
    fetched_at: i64,
}

#[derive(Default)]
struct WeatherCache {
    entries: Vec<CacheEntry>,
}

impl WeatherCache {
    fn get(&self, key: &str) -> Option<&CacheEntry> {
        self.entries.iter().find(|e| e.key == key)
    }
    fn put(&mut self, entry: CacheEntry) {
        self.entries.retain(|e| e.key != entry.key);
        self.entries.push(entry);
        while self.entries.len() > MAX_CACHE_ENTRIES {
            self.entries.remove(0);
        }
    }
}

fn cache_key(location: &str) -> String {
    // The sanitised prefix alone collided for long
    // locations sharing it (proof19): bind the key to the
    // full location text as well.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in location.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!(
        "{}#{}:{hash:016x}",
        sanitize_weather_text(location, MAX_PLACE_CHARS * 2).to_lowercase(),
        location.len()
    )
}

/// Real provider: Open-Meteo geocoding + forecast, no API
/// key. Blocking (bounded timeouts); the binary calls it on
/// a worker thread. Cache is interior so `&self` fetches from
/// several widgets share readings and the stale fallback.
pub struct OpenMeteoProvider {
    cache: Mutex<WeatherCache>,
    timeout: Duration,
}

impl Default for OpenMeteoProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenMeteoProvider {
    pub fn new() -> Self {
        OpenMeteoProvider {
            cache: Mutex::new(WeatherCache::default()),
            timeout: Duration::from_secs(6),
        }
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        OpenMeteoProvider {
            cache: Mutex::new(WeatherCache::default()),
            timeout,
        }
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, WeatherCache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Transport-injected core so cache/staleness behaviour is
    /// testable without a network. `transport(host, path)`
    /// returns body bytes or an error reason.
    fn fetch_via<F>(
        &self,
        location: &str,
        now_unix: i64,
        forced: bool,
        transport: &F,
    ) -> WeatherState
    where
        F: Fn(&str, &str) -> Result<Vec<u8>, String>,
    {
        let place_query = sanitize_weather_text(location, MAX_PLACE_CHARS * 2);
        if place_query.is_empty() {
            return WeatherState::no_place();
        }
        let key = cache_key(location);
        // Dedupe: a reading fetched moments ago (another
        // widget, same tick) is served without a second call.
        if !forced {
            if let Some(entry) = self.lock_cache().get(&key) {
                if now_unix.saturating_sub(entry.fetched_at).max(0) <= DEDUPE_SECS
                    && now_unix >= entry.fetched_at
                {
                    return WeatherState::Reading(entry.reading.clone());
                }
            }
        }
        match self.fetch_fresh(&place_query, now_unix, transport) {
            Ok((place, reading)) => {
                self.lock_cache().put(CacheEntry {
                    key,
                    place,
                    reading: reading.clone(),
                    fetched_at: now_unix,
                });
                WeatherState::Reading(reading)
            }
            Err(reason) => {
                let reason = sanitize_weather_text(&reason, MAX_REASON_CHARS);
                // Serve the cache labelled stale, if it is
                // young enough to still mean something.
                if let Some(entry) = self.lock_cache().get(&key) {
                    if entry.fetched_at <= now_unix.saturating_add(300)
                        && now_unix.saturating_sub(entry.fetched_at).max(0) <= MAX_STALE_SECS
                    {
                        return WeatherState::Stale {
                            reading: entry.reading.clone(),
                            reason,
                        };
                    }
                }
                WeatherState::Unavailable {
                    location: place_query,
                    reason,
                }
            }
        }
    }

    fn fetch_fresh<F>(
        &self,
        place_query: &str,
        now_unix: i64,
        transport: &F,
    ) -> Result<(GeoPlace, WeatherReading), String>
    where
        F: Fn(&str, &str) -> Result<Vec<u8>, String>,
    {
        // Reuse the geocoded place for a known query: one
        // request per refresh instead of two, and the label
        // stays stable. (Cache is keyed by the query text.)
        let key = cache_key(place_query);
        let cached_place = self.lock_cache().get(&key).map(|e| e.place.clone());
        let place = match cached_place {
            Some(p) => p,
            None => {
                let body = transport(GEOCODING_HOST, &geocode_path(place_query))?;
                match parse_geocode(&body) {
                    Ok(p) => p,
                    Err(e) => {
                        // "Bethlehem, PA" may not match as a
                        // whole; retry the first segment. The
                        // resolved label is shown on the card,
                        // so a different Bethlehem is visible.
                        let first = place_query.split(',').next().unwrap_or("").trim();
                        if first.is_empty() || first == place_query {
                            return Err(e);
                        }
                        let body = transport(GEOCODING_HOST, &geocode_path(first))?;
                        parse_geocode(&body)?
                    }
                }
            }
        };
        let body = transport(
            FORECAST_HOST,
            &forecast_path(place.latitude, place.longitude),
        )?;
        let reading = parse_forecast(&body, &place.label, now_unix)?;
        Ok((place, reading))
    }
}

impl WeatherProvider for OpenMeteoProvider {
    fn fetch(&self, location: &str, now_unix: i64) -> WeatherState {
        let timeout = self.timeout;
        self.fetch_via(location, now_unix, false, &|host, path| {
            https_get(host, path, timeout)
        })
    }
    fn fetch_forced(&self, location: &str, now_unix: i64) -> WeatherState {
        let timeout = self.timeout;
        self.fetch_via(location, now_unix, true, &|host, path| {
            https_get(host, path, timeout)
        })
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_future_dated_reading_is_stale() {
        let mut r = WeatherReading {
            location: "Berlin".into(),
            temp_c: 20.0,
            condition: "Clear".into(),
            weather_code: Some(0),
            humidity_percent: Some(50),
            wind_kmh: Some(5.0),
            source: "Open-Meteo".into(),
            fetched_unix: 4_000_000_000,
        };
        assert!(r.is_stale(1_700_000_000));
        assert!(r.freshness_label(1_700_000_000).starts_with("Stale"));
        r.fetched_unix = 1_700_000_000;
        assert!(!r.is_stale(1_700_000_060));
    }
    use super::*;
    use std::cell::Cell;

    const GEOCODE: &[u8] = br#"{"results":[{"id":5183975,"name":"Bethlehem","latitude":40.62593,"longitude":-75.37046,"admin1":"Pennsylvania","country":"United States","population":75781}],"generationtime_ms":0.5}"#;
    const FORECAST: &[u8] = br#"{"latitude":40.63,"longitude":-75.37,"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","relative_humidity_2m":"%","wind_speed_10m":"km/h"},"current":{"time":"1970-01-01T00:10","interval":900,"temperature_2m":4.2,"relative_humidity_2m":55,"weather_code":2,"wind_speed_10m":12.5}}"#;

    #[test]
    fn percent_encoding_and_paths() {
        assert_eq!(percent_encode("Bethlehem, PA"), "Bethlehem%2C%20PA");
        assert_eq!(percent_encode("a&b=c#d/e?f"), "a%26b%3Dc%23d%2Fe%3Ff");
        assert_eq!(percent_encode("Zürich"), "Z%C3%BCrich");
        assert_eq!(percent_encode("~ok-._"), "~ok-._");
        assert_eq!(
            geocode_path("San José"),
            "/v1/search?name=San%20Jos%C3%A9&count=1&language=en&format=json"
        );
        let p = forecast_path(40.62593, -75.37046);
        assert!(p.contains("latitude=40.62593&longitude=-75.37046"));
        assert!(
            p.contains("current=temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m")
        );
    }

    #[test]
    fn wmo_codes_known_and_unknown() {
        assert_eq!(wmo_condition(0), "Clear sky");
        assert_eq!(wmo_condition(3), "Overcast");
        assert_eq!(wmo_condition(45), "Fog");
        assert_eq!(wmo_condition(65), "Heavy rain");
        assert_eq!(wmo_condition(75), "Heavy snow");
        assert_eq!(wmo_condition(95), "Thunderstorm");
        assert_eq!(wmo_condition(99), "Thunderstorm with heavy hail");
        assert_eq!(wmo_condition(4), "Unknown conditions (code 4)");
        assert_eq!(wmo_condition(100), "Unknown conditions (code 100)");
    }

    #[test]
    fn geocode_and_forecast_fixtures() {
        let place = parse_geocode(GEOCODE).unwrap();
        assert_eq!(place.label, "Bethlehem, Pennsylvania, United States");
        assert!((place.latitude - 40.62593).abs() < 1e-9);
        let r = parse_forecast(FORECAST, &place.label, 1_000).unwrap();
        assert_eq!(r.temp_c, 4.2);
        assert_eq!(r.condition, "Partly cloudy");
        assert_eq!(r.weather_code, Some(2));
        assert_eq!(r.humidity_percent, Some(55));
        assert_eq!(r.wind_kmh, Some(12.5));
        assert_eq!(r.source, "Open-Meteo");
        // Observation time (proof24), not fetch time 1_000.
        assert_eq!(r.fetched_unix, 600);
        assert!(r.validate().is_ok());
        // Optional fields may be absent.
        let minimal = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C"},"current":{"time":"1970-01-01T00:00","temperature_2m":-3,"weather_code":71}}"#;
        let r = parse_forecast(minimal, "X", 0).unwrap();
        assert_eq!(r.humidity_percent, None);
        assert_eq!(r.wind_kmh, None);
        assert_eq!(r.condition, "Slight snow");
    }

    #[test]
    fn hostile_provider_payloads_rejected() {
        for bad in [
            &b"{}"[..],
            br#"{"results":[]}"#,
            br#"{"results":[{"name":"X","latitude":999,"longitude":0}]}"#,
            br#"{"results":[{"name":"X","latitude":0,"longitude":-999}]}"#,
            br#"{"results":[{"name":"","latitude":0,"longitude":0}]}"#,
            br#"{"error":true,"reason":"bad place"}"#,
            br#"{"results":[{"name":"X","name":"Y","latitude":0,"longitude":0}]}"#,
            b"not json",
            br#"{"results":[{"name":"X","latitude":1e999,"longitude":0}]}"#,
        ] {
            assert!(
                parse_geocode(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(
            parse_geocode(br#"{"error":true,"reason":"bad place"}"#).unwrap_err(),
            "bad place"
        );
        for bad in [
            &b"{}"[..],
            br#"{"current":{"temperature_2m":500,"weather_code":0}}"#,
            br#"{"current":{"temperature_2m":4,"weather_code":100}}"#,
            br#"{"current":{"temperature_2m":4,"weather_code":1.5}}"#,
            br#"{"current":{"temperature_2m":4,"weather_code":0,"relative_humidity_2m":101}}"#,
            br#"{"current":{"temperature_2m":4,"weather_code":0,"wind_speed_10m":-2}}"#,
            br#"{"current":{"temperature_2m":"4","weather_code":0}}"#,
            br#"{"error":true,"reason":"nope"}"#,
        ] {
            assert!(
                parse_forecast(bad, "X", 0).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // Deep nesting / node flood / huge string caps.
        let deep = format!("{{\"a\":{}}}", "[".repeat(100));
        assert!(parse_geocode(deep.as_bytes()).is_err());
        let flood = format!("[{}]", vec!["0"; 5000].join(","));
        assert!(parse_geocode(flood.as_bytes()).is_err());
        let big = format!(
            "{{\"results\":[{{\"name\":\"{}\",\"latitude\":0,\"longitude\":0}}]}}",
            "x".repeat(5000)
        );
        assert!(parse_geocode(big.as_bytes()).is_err());
        // Bidi/control in a place name is stripped, not shown.
        let evil =
            "{\"results\":[{\"name\":\"Evil\\u202eTown\\u0007\",\"latitude\":0,\"longitude\":0}]}";
        let place = parse_geocode(evil.as_bytes()).unwrap();
        assert_eq!(place.label, "Evil Town");
    }

    #[test]
    fn http_response_parser_framing() {
        let ok = parse_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, b"{}");
        assert_eq!(ok.header("content-type"), Some("application/json"));
        // Chunked with extensions and trailers.
        let chunked = parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(chunked.body, b"hello world");
        // Close-delimited.
        let close = parse_http_response(b"HTTP/1.0 200 OK\r\n\r\nbody").unwrap();
        assert_eq!(close.body, b"body");
        // Redirect status + Location survive for the caller.
        let redir = parse_http_response(
            b"HTTP/1.1 302 Found\r\nLocation: /v1/search\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(redir.status, 302);
        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}"[..], // short
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}extra", // trailing
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
            b"HTTP/9.9 200 OK\r\n\r\n{}",
            b"HTTP/1.1 20 OK\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\n folded\r\n\r\n{}",
            b"garbage",
        ] {
            assert!(
                parse_http_response(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // Oversized declared body refused without reading it.
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert!(parse_http_response(huge.as_bytes()).is_err());
    }

    #[test]
    fn redirect_rules_same_host_only() {
        assert_eq!(
            redirect_path(FORECAST_HOST, "/v1/forecast?x=1").unwrap(),
            "/v1/forecast?x=1"
        );
        assert_eq!(
            redirect_path(FORECAST_HOST, "https://api.open-meteo.com/v1/forecast#frag").unwrap(),
            "/v1/forecast"
        );
        assert_eq!(
            redirect_path(FORECAST_HOST, "https://api.open-meteo.com:443/v1").unwrap(),
            "/v1"
        );
        for bad in [
            "https://evil.example/v1",
            "http://api.open-meteo.com/v1",
            "//evil.example/v1",
            "https://user@api.open-meteo.com/v1",
            "https://api.open-meteo.com:8443/v1",
            "relative/path",
            "/v1 /forecast",
            "",
        ] {
            assert!(redirect_path(FORECAST_HOST, bad).is_err(), "{bad}");
        }
    }

    fn ok_transport<'a>(
        calls: &'a Cell<usize>,
    ) -> impl Fn(&str, &str) -> Result<Vec<u8>, String> + 'a {
        move |host, _path| {
            calls.set(calls.get() + 1);
            if host == GEOCODING_HOST {
                Ok(GEOCODE.to_vec())
            } else {
                Ok(FORECAST.to_vec())
            }
        }
    }

    #[test]
    fn provider_fetch_cache_stale_and_unavailable() {
        let provider = OpenMeteoProvider::new();
        let calls = Cell::new(0);
        // Empty place: no network at all.
        let state = provider.fetch_via("   ", 1_000, false, &ok_transport(&calls));
        assert!(matches!(state, WeatherState::NotConnected { .. }));
        assert_eq!(state.headline(), "No place set");
        assert_eq!(calls.get(), 0);
        // Real fetch: geocode + forecast.
        let state = provider.fetch_via("Bethlehem, PA", 1_000, false, &ok_transport(&calls));
        let WeatherState::Reading(r) = &state else {
            panic!("{state:?}")
        };
        assert_eq!(r.location, "Bethlehem, Pennsylvania, United States");
        assert_eq!(calls.get(), 2);
        assert!(state.refresh_ok());
        // Dedupe window: no second fetch.
        let state = provider.fetch_via("Bethlehem, PA", 1_030, false, &ok_transport(&calls));
        assert!(matches!(state, WeatherState::Reading(_)));
        assert_eq!(calls.get(), 2);
        // Forced refresh reuses the geocoded place (1 call).
        let state = provider.fetch_via("Bethlehem, PA", 1_040, true, &ok_transport(&calls));
        assert!(matches!(state, WeatherState::Reading(_)));
        assert_eq!(calls.get(), 3);
        // Failure with cache: stale, labelled, reason kept.
        let down = |_: &str, _: &str| Err("network unreachable".to_string());
        let state = provider.fetch_via("Bethlehem, PA", 2_000, true, &down);
        let WeatherState::Stale { reading, reason } = &state else {
            panic!("{state:?}")
        };
        // Observation time (proof24), not fetch time 1_040.
        assert_eq!(reading.fetched_unix, 600);
        assert_eq!(reason, "network unreachable");
        assert!(state.headline().contains("(stale)"));
        assert!(state.detail().contains("Stale cached reading"));
        assert!(!state.refresh_ok());
        // Cache too old to serve: Unavailable, no numbers.
        let state = provider.fetch_via("Bethlehem, PA", 1_040 + MAX_STALE_SECS + 1, true, &down);
        assert!(matches!(state, WeatherState::Unavailable { .. }));
        assert!(state.reading().is_none());
        // Failure with no cache at all.
        let fresh = OpenMeteoProvider::new();
        let state = fresh.fetch_via("Nowhere", 0, false, &down);
        assert!(matches!(state, WeatherState::Unavailable { .. }));
        assert!(state.detail().contains("network unreachable"));
    }

    #[test]
    fn provider_geocode_segment_fallback() {
        // Whole "Bethlehem, PA" not found; first segment is.
        let provider = OpenMeteoProvider::new();
        let transport = |host: &str, path: &str| -> Result<Vec<u8>, String> {
            if host == FORECAST_HOST {
                return Ok(FORECAST.to_vec());
            }
            if path.contains("Bethlehem%2C") {
                Ok(br#"{"generationtime_ms":0.1}"#.to_vec())
            } else {
                Ok(GEOCODE.to_vec())
            }
        };
        let state = provider.fetch_via("Bethlehem, PA", 5_000, false, &transport);
        let WeatherState::Reading(r) = &state else {
            panic!("{state:?}")
        };
        assert!(r.location.starts_with("Bethlehem, Pennsylvania"));
    }

    #[test]
    fn demo_state_is_labelled_and_unfetched() {
        let state = WeatherState::demo("Bethlehem, PA");
        assert_eq!(state.headline(), "Not connected");
        assert!(state.detail().contains("not fetched in demo"));
        assert!(state.reading().is_none());
        assert!(!state.detail().contains('°'));
    }

    #[test]
    fn reading_validation_staleness_and_labels() {
        let mut r = WeatherReading {
            location: "Bethlehem, PA".into(),
            temp_c: 4.0,
            condition: "Clear".into(),
            weather_code: Some(0),
            humidity_percent: Some(40),
            wind_kmh: Some(12.0),
            source: "Open-Meteo".into(),
            fetched_unix: 1_000_000,
        };
        assert!(r.validate().is_ok());
        assert!(!r.is_stale(1_000_000 + 1800));
        assert!(r.is_stale(1_000_000 + 3601));
        assert_eq!(r.temp_label(true), "4°C");
        assert_eq!(r.temp_label(false), "39°F");
        assert_eq!(r.freshness_label(1_000_000 + 720), "Updated 12m ago");
        assert_eq!(
            r.freshness_label(1_000_000 + 7200),
            "Stale · updated 2h ago"
        );
        r.source = String::new();
        assert!(r.validate().is_err());
        r.source = "Open-Meteo".into();
        r.temp_c = f32::NAN;
        assert!(r.validate().is_err());
        assert_eq!(r.temp_label(true), "--°C");
        r.temp_c = 4.0;
        r.weather_code = Some(100);
        assert!(r.validate().is_err());
        r.weather_code = Some(0);
        r.fetched_unix = i64::MIN;
        assert!(r.is_stale(i64::MAX));
        r.fetched_unix = i64::MAX;
        assert!(
            r.is_stale(i64::MIN),
            "future-dated is stale, not fresh forever"
        );
        assert_eq!(r.age_secs(i64::MIN), 0);
    }

    #[test]
    fn proof53_http_and_redirect_strict() {
        for bad in [
            &b"HTTP/1.1 099 Weird\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 999 Weird\r\nContent-Length: 0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 00\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\njunk-trailer\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;\x01x\r\na\r\n0\r\n\r\n"[..],
        ] {
            assert!(
                parse_http_response(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-T: 1\r\n\r\n"
        )
        .is_ok());
        for bad in [
            "/\\evil.example/x",
            "/v1/\u{200b}x",
            "/v1/\u{a0}x",
            "https://api.open-meteo.com/\\x",
        ] {
            assert!(redirect_path(FORECAST_HOST, bad).is_err(), "{bad:?}");
        }
    }
    #[test]
    fn proof120_http_framing_canonical() {
        // Pins: identity coding, chunked last, quoted chunk
        // extension, ordinary trailer, LF-only head.
        for good in [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nContent-Length: 2\r\n\r\n{}"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\r\n2\r\n{}\r\n0\r\nX-T: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=\"a b\"\r\n{}\r\n0;done\r\n\r\n",
            b"HTTP/1.1 200 OK\nContent-Length: 2\n\n{}",
        ] {
            assert!(parse_http_response(good).is_ok(), "{:?}", String::from_utf8_lossy(good));
        }
        let mut bad: Vec<Vec<u8>> = vec![
            // Doubled CR is a second line-ending spelling.
            b"HTTP/1.1 200 OK\r\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nX-A: b\r\r\nContent-Length: 0\r\n\r\n".to_vec(),
            // Reason phrase: control, doubled space, trailing space.
            b"HTTP/1.1 200 O\x0bK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200  OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n".to_vec(),
            // Transfer-Encoding: chunked must be final and unique.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, identity\r\nContent-Length: 0\r\n\r\n".to_vec(),
            // Chunk-size canonical spelling + extension grammar.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n02\r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 2\r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2 \r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;\r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2; ext=1\r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=\r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;=x\r\n{}\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=a b\r\n{}\r\n0\r\n\r\n".to_vec(),
            // Framing/routing/representation trailers are refused.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 5\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nTransfer-Encoding: identity\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nHost: evil.example\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Type: text/html\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: 1\r\r\n\r\n".to_vec(),
        ];
        // Invisible format characters in reason/header/trailer.
        bad.push(format!("HTTP/1.1 200 O\u{202e}K\r\nContent-Length: 0\r\n\r\n").into_bytes());
        bad.push(
            format!("HTTP/1.1 200 OK\r\nLocation: /v1\u{13430}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes(),
        );
        bad.push(
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: \u{202e}1\r\n\r\n"
            )
            .into_bytes(),
        );
        // Trailer count is capped like the header count.
        let mut many = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            many.extend_from_slice(format!("X-T{i}: 1\r\n").as_bytes());
        }
        many.extend_from_slice(b"\r\n");
        bad.push(many);
        for case in &bad {
            assert!(
                parse_http_response(case).is_err(),
                "{:?}",
                String::from_utf8_lossy(case)
            );
        }
    }
    #[test]
    fn proof63_weather_invisible_future_and_implausible() {
        assert_eq!(
            sanitize_weather_text("Os\u{200b}lo\u{2060} \u{2800}Norway\u{fe0f}", 80),
            "Oslo Norway"
        );
        assert_eq!(sanitize_weather_text("\u{115f}\u{3164}\u{00ad}", 80), "");
        let mut r = WeatherReading {
            location: "\u{200b}\u{2060}".into(),
            temp_c: 10.0,
            condition: "Clear".into(),
            weather_code: Some(0),
            humidity_percent: None,
            wind_kmh: None,
            source: "Open-Meteo".into(),
            fetched_unix: 1_000,
        };
        assert!(r.validate().is_err(), "invisible-only location");
        r.location = "Oslo".into();
        r.condition = "\u{2800}".into();
        assert!(r.validate().is_err(), "invisible-only condition");
        r.condition = "Clear".into();
        assert!(r.validate().is_ok());
        // A reading timestamped far in the future is not fresh.
        assert!(r.is_stale(0), "future fetched");
        assert!(!r.is_stale(1_000));
        assert!(
            r.freshness_label(0).starts_with("Stale"),
            "{}",
            r.freshness_label(0)
        );
        assert_eq!(format_temp(1.0e30, true), "--\u{b0}C");
        assert_eq!(format_temp(-500.0, false), "--\u{b0}F");
    }
    #[test]
    fn proof93_redirect_extended_format_refused() {
        for bad in [
            "/path\u{61c}",
            "/path\u{180b}",
            "https://example.com/a\u{e0041}b",
            "/a\u{3164}b",
        ] {
            assert!(redirect_path("example.com", bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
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
            assert_eq!(
                sanitize_weather_text(&format!("a{c}b"), 80),
                "ab",
                "{c:?} kept"
            );
            assert!(
                redirect_path("example.com", &format!("/a{c}b")).is_err(),
                "{c:?} redirect accepted"
            );
        }
    }
}

#[cfg(test)]
mod proof137_tests {
    use super::*;
    #[test]
    fn proof137_weather_http_redirect_and_provider_shapes() {
        // Content-Length OWS is SP/HTAB only, never NBSP.
        let bad = "HTTP/1.1 200 OK\r\nContent-Length: 2\u{a0}\r\n\r\n{}".as_bytes();
        assert!(parse_http_response(bad).is_err());
        let bad2 = "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\u{a0}\r\n\r\n{}".as_bytes();
        assert!(parse_http_response(bad2).is_err());
        // Duplicate Location: two readers could follow different targets.
        let dup =
            b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_response(dup).is_err());
        // Redirect value is judged whole: no Unicode/ASCII padding repair.
        assert!(redirect_path("api.open-meteo.com", "\u{a0}/v1/forecast").is_err());
        assert!(redirect_path("api.open-meteo.com", " /v1/forecast").is_err());
        assert!(redirect_path("api.open-meteo.com", "/v1/forecast ").is_err());
        assert_eq!(
            redirect_path("api.open-meteo.com", "/v1/forecast").unwrap(),
            "/v1/forecast"
        );
        // Provider envelope: a non-boolean error flag is not success.
        let geo =
            br#"{"error":"true","results":[{"name":"Oslo","latitude":59.9,"longitude":10.7}]}"#;
        assert!(parse_geocode(geo).is_err());
        // Present-but-wrong-typed label parts are not silently dropped.
        let geo2 = br#"{"results":[{"name":"Oslo","admin1":42,"latitude":59.9,"longitude":10.7}]}"#;
        assert!(parse_geocode(geo2).is_err());
        let geo3 = "{\"results\":[{\"name\":\"Oslo\",\"country\":\"\\u200b\",\"latitude\":59.9,\"longitude\":10.7}]}";
        assert!(parse_geocode(geo3.as_bytes()).is_err());
    }
}

#[cfg(test)]
mod proof155_tests {
    use super::*;
    #[test]
    fn proof155_forecast_provider_shapes_exact() {
        // Humidity is an integer percent as sent; a fractional
        // value must not be rounded into a clean reading.
        let bad =
            br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C"},"current":{"time":"1970-01-01T00:00","temperature_2m":4,"weather_code":0,"relative_humidity_2m":55.5}}"#;
        assert!(parse_forecast(bad, "X", 0).is_err());
        // A weather code outside the WMO table is malformed,
        // not "Unknown conditions" presented as a reading.
        for code in [4, 50, 98] {
            let bad = format!(
                "{{\"utc_offset_seconds\":0,\"current_units\":{{\"temperature_2m\":\"\\u00b0C\"}},\"current\":{{\"time\":\"1970-01-01T00:00\",\"temperature_2m\":4,\"weather_code\":{code}}}}}"
            );
            assert!(parse_forecast(bad.as_bytes(), "X", 0).is_err(), "{code}");
        }
        // Present current.time/interval are judged whole:
        // exact provider shape, valid civil time, positive
        // canonical interval seconds.
        for current in [
            r#"{"time":"2026-13-19T11:00","interval":900,"temperature_2m":4,"weather_code":0}"#,
            r#"{"time":"2026-12-19 11:00","interval":900,"temperature_2m":4,"weather_code":0}"#,
            r#"{"time":"2026-12-19T24:00","interval":900,"temperature_2m":4,"weather_code":0}"#,
            r#"{"time":42,"interval":900,"temperature_2m":4,"weather_code":0}"#,
            r#"{"time":"2026-12-19T11:00","interval":0,"temperature_2m":4,"weather_code":0}"#,
            r#"{"time":"2026-12-19T11:00","interval":900.5,"temperature_2m":4,"weather_code":0}"#,
            r#"{"time":"2026-12-19T11:00","interval":"900","temperature_2m":4,"weather_code":0}"#,
        ] {
            let bad = format!(
                "{{\"utc_offset_seconds\":0,\"current_units\":{{\"temperature_2m\":\"\\u00b0C\"}},\"current\":{current}}}"
            );
            // Fetched at the fixture's observation time
            // (2026-12-19T11:00Z) so freshness (proof6) does
            // not mask the shape/interval judgement.
            assert!(
                parse_forecast(bad.as_bytes(), "X", 1_797_678_000).is_err(),
                "{current}"
            );
        }
        // Humidity present, so its unit is declared "%"
        // (proof16: undeclared humidity unit is refused).
        let ok = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","relative_humidity_2m":"%"},"current":{"time":"2026-12-19T11:00","interval":900,"temperature_2m":4,"weather_code":0,"relative_humidity_2m":55}}"#;
        assert!(parse_forecast(ok, "X", 1_797_678_000).is_ok());
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;

    #[test]
    fn proof6_forecast_rejects_wrong_units_and_stale_observation() {
        let wrong_units = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0F","wind_speed_10m":"mp/h"},"current":{"time":"1970-01-01T00:10","temperature_2m":50,"weather_code":0,"wind_speed_10m":100}}"#;
        assert!(
            parse_forecast(wrong_units, "X", 1000).is_err(),
            "F/mph read as C/kmh"
        );
        let stale = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","wind_speed_10m":"km/h"},"current":{"time":"2020-01-01T00:00","temperature_2m":4,"weather_code":0,"wind_speed_10m":10}}"#;
        assert!(
            parse_forecast(stale, "X", 1_800_000_000).is_err(),
            "years-old obs labelled fresh"
        );
        let future = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","wind_speed_10m":"km/h"},"current":{"time":"2030-01-01T00:00","temperature_2m":4,"weather_code":0}}"#;
        assert!(parse_forecast(future, "X", 1_800_000_000).is_err());
        let fresh = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","wind_speed_10m":"km/h"},"current":{"time":"1970-01-01T00:10","temperature_2m":4,"weather_code":0,"wind_speed_10m":10}}"#;
        assert!(parse_forecast(fresh, "X", 1000).is_ok());
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_http_content_length_canonical() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert!(parse_http_response(ok).is_ok());
        let signed = b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello";
        assert!(parse_http_response(signed).is_err(), "signed CL");
        let padded = b"HTTP/1.1 200 OK\r\nContent-Length: 005\r\n\r\nhello";
        assert!(parse_http_response(padded).is_err(), "leading-zero CL");
        let ctrl = b"HTTP/1.1 200 O\x01K\r\nContent-Length: 0\r\n\r\n";
        assert!(
            parse_http_response(ctrl).is_err(),
            "control in reason phrase"
        );
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_http_duplicate_location_space_colon_status_trailer_refused() {
        for raw in [
            &b"HTTP/1.1 302 Found\r\nLocation : /v1/search\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n"[..],
            b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 099 Weird\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 999\r\n\r\n",
        ] {
            assert!(parse_http_response(raw).is_err(), "accepted: {:?}", String::from_utf8_lossy(raw));
        }
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_http_chunk_extensions_and_duplicate_te_refused() {
        let mut accepted = Vec::new();
        for raw in [
            // Control char smuggled in an ignored chunk extension.
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5; x=\x01evil\r\nhello\r\n0\r\n\r\n"[..],
            // Non-canonical leading-zero chunk size.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n005\r\nhello\r\n0\r\n\r\n",
            // Duplicate/conflicting transfer codings.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
            // Main superseded the single-coding rule: codings
            // apply in order and chunked-final (identity,
            // chunked) is valid framing; chunked-not-final
            // and repeats stay refused.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n",
        ] {
            if parse_http_response(raw).is_ok() {
                accepted.push(String::from_utf8_lossy(raw).into_owned());
            }
        }
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_forecast_freshness_extreme_fetch_time_refused() {
        let payload: &[u8] = br#"{"latitude":40.63,"longitude":-75.37,"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","wind_speed_10m":"km/h"},"current":{"time":"1970-01-01T00:10","temperature_2m":4.2,"weather_code":2,"wind_speed_10m":12.5}}"#;
        assert!(parse_forecast(payload, "X", i64::MIN).is_err());
        assert!(parse_forecast(payload, "X", i64::MAX).is_err());
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_humidity_fraction_unit_refused_not_read_as_percent() {
        let fraction: &[u8] = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","relative_humidity_2m":"fraction"},"current":{"time":"1970-01-01T00:10","temperature_2m":4,"weather_code":0,"relative_humidity_2m":0.85}}"#;
        assert!(
            parse_forecast(fraction, "X", 1000).is_err(),
            "0.85 fraction read as 1 percent"
        );
        let percent: &[u8] = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","relative_humidity_2m":"%"},"current":{"time":"1970-01-01T00:10","temperature_2m":4,"weather_code":0,"relative_humidity_2m":85}}"#;
        let r = parse_forecast(percent, "X", 1000).expect("percent humidity");
        assert_eq!(r.humidity_percent, Some(85));
    }

    #[test]
    fn proof16_sanitize_weather_text_strips_invisible_spoof_chars() {
        assert_eq!(
            sanitize_weather_text("Par\u{200b}is\u{e0041}\u{115f}", 80),
            "Paris",
            "invisible payload survived into place label"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_cache_key_long_locations_do_not_collide() {
        // The key truncated at 160 chars: two different long
        // locations sharing that prefix served each other's
        // cached reading.
        let prefix = "a".repeat(200);
        let one = format!("{prefix} Berlin");
        let two = format!("{prefix} Paris");
        assert_ne!(cache_key(&one), cache_key(&two));
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_observation_age_not_laundered_by_fetch_time() {
        // Observation 90 minutes before fetch: honest age is
        // 90m and the reading is already stale, not "0s ago".
        let body = br#"{"utc_offset_seconds":0,"current_units":{"temperature_2m":"\u00b0C","relative_humidity_2m":"%","wind_speed_10m":"km/h"},"current":{"time":"1970-01-01T00:00","temperature_2m":4.2,"relative_humidity_2m":55,"weather_code":2,"wind_speed_10m":12.5}}"#;
        let r = parse_forecast(body, "Bethlehem, PA", 5_400).unwrap();
        assert!(
            r.is_stale(5_400),
            "90m-old observation claimed fresh: {}",
            r.freshness_label(5_400)
        );
        assert!(
            r.freshness_label(5_400).contains("1h ago"),
            "{}",
            r.freshness_label(5_400)
        );
        // Observation an hour in the future is refused, not
        // labelled updated now.
        assert!(parse_forecast(body, "Bethlehem, PA", -3_600).is_err());
    }
}
