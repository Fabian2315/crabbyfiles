//! Settings complete-OS depth: Phone and Modem — dialing
//! location and modem inventory model.
//!
//! The classic Phone and Modem applet (`telephon.cpl`) edits
//! dialing locations (country/area code, outside-line and
//! long-distance prefixes, tone vs pulse, call-waiting disable
//! code) and lists installed modems. It is honestly obsolete
//! for most machines, and this module says so rather than
//! pretending otherwise: it is the pure model an editor page
//! drives, it performs no I/O, and it never probes modem
//! hardware — the modem inventory is supplied by the backend
//! from real devices and is empty until it does. Nothing here
//! dials, and no location invents a phone line that may not
//! exist.

pub const MAX_LOCATIONS: usize = 32;
pub const MAX_MODEMS: usize = 16;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_COUNTRY_CODE_LEN: usize = 3;
pub const MAX_AREA_CODE_LEN: usize = 10;
pub const MAX_PREFIX_LEN: usize = 8;
pub const MAX_PORT_LEN: usize = 32;
pub const MAX_DRIVER_VERSION_LEN: usize = 64;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Fastest modem speed the model accepts, in bits per second.
/// Anything faster is not a dial-up modem and is refused as
/// bad inventory data rather than displayed as fact.
pub const MAX_MODEM_SPEED_BPS: u32 = 10_000_000;

/// How a location dials, derived from `tone_dialing`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialMode {
    Tone,
    Pulse,
}

impl DialMode {
    pub fn slug(self) -> &'static str {
        match self {
            DialMode::Tone => "tone",
            DialMode::Pulse => "pulse",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DialMode::Tone => "Tone dialing",
            DialMode::Pulse => "Pulse dialing",
        }
    }
    pub fn from_slug(s: &str) -> Option<DialMode> {
        match s {
            "tone" => Some(DialMode::Tone),
            "pulse" => Some(DialMode::Pulse),
            _ => None,
        }
    }
    pub fn from_tone_dialing(tone: bool) -> DialMode {
        if tone {
            DialMode::Tone
        } else {
            DialMode::Pulse
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PhoneModemError {
    InvalidLocationName(String),
    DuplicateLocation(String),
    UnknownLocation(String),
    TooManyLocations,
    InvalidCountryCode(String),
    InvalidAreaCode(String),
    InvalidPrefix { field: &'static str, value: String },
    InvalidModem(String),
    DuplicateModem(String),
    TooManyModems,
    TextTooLong(usize),
}

impl std::fmt::Display for PhoneModemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PhoneModemError::InvalidLocationName(n) => {
                write!(f, "invalid dialing location name: {n:?}")
            }
            PhoneModemError::DuplicateLocation(n) => {
                write!(f, "dialing location {n} already exists")
            }
            PhoneModemError::UnknownLocation(n) => {
                write!(f, "no such dialing location: {n}")
            }
            PhoneModemError::TooManyLocations => {
                write!(f, "at most {MAX_LOCATIONS} dialing locations")
            }
            PhoneModemError::InvalidCountryCode(c) => {
                write!(
                    f,
                    "invalid country code: {c:?} (1..={MAX_COUNTRY_CODE_LEN} digits)"
                )
            }
            PhoneModemError::InvalidAreaCode(c) => {
                write!(
                    f,
                    "invalid area code: {c:?} (digits, max {MAX_AREA_CODE_LEN})"
                )
            }
            PhoneModemError::InvalidPrefix { field, value } => {
                write!(f, "invalid {field}: {value:?}")
            }
            PhoneModemError::InvalidModem(n) => write!(f, "invalid modem entry: {n:?}"),
            PhoneModemError::DuplicateModem(n) => write!(f, "modem {n} is already listed"),
            PhoneModemError::TooManyModems => write!(f, "at most {MAX_MODEMS} modems"),
            PhoneModemError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for PhoneModemError {}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .chars()
            .all(|c| !c.is_control() && c != '=' && c != ':')
        && !name.starts_with(' ')
        && !name.ends_with(' ')
}

fn digits_only(s: &str, max_len: usize) -> bool {
    s.len() <= max_len && s.chars().all(|c| c.is_ascii_digit())
}

/// Dial prefixes and disable codes: digits plus the DTMF
/// symbols `*` and `#`, nothing else.
fn valid_dial_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PREFIX_LEN
        && s.chars()
            .all(|c| c.is_ascii_digit() || c == '*' || c == '#')
}

/// One dialing location, as in the classic applet's Locations
/// list. Codes are stored as typed; the model does not claim
/// they reach a real line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialingLocation {
    pub name: String,
    /// Digits only, 1..=3 (e.g. "1", "44").
    pub country_code: String,
    /// Digits only, may be empty where area codes are not used.
    pub area_code: String,
    /// Prefix for an outside line (e.g. "9"), if any.
    pub outside_line_prefix: Option<String>,
    /// Prefix dialed before long-distance numbers (e.g. "1");
    /// may be empty.
    pub long_distance_prefix: String,
    pub tone_dialing: bool,
    /// Code that disables call waiting for one call (e.g.
    /// "*70"), if the line supports it.
    pub call_waiting_disable_code: Option<String>,
}

impl Default for DialingLocation {
    fn default() -> Self {
        DialingLocation {
            name: "Default".into(),
            country_code: "1".into(),
            area_code: String::new(),
            outside_line_prefix: None,
            long_distance_prefix: "1".into(),
            tone_dialing: true,
            call_waiting_disable_code: None,
        }
    }
}

impl DialingLocation {
    pub fn dial_mode(&self) -> DialMode {
        DialMode::from_tone_dialing(self.tone_dialing)
    }

    pub fn validate(&self) -> Result<(), PhoneModemError> {
        if !valid_name(&self.name) {
            return Err(PhoneModemError::InvalidLocationName(self.name.clone()));
        }
        if self.country_code.is_empty() || !digits_only(&self.country_code, MAX_COUNTRY_CODE_LEN) {
            return Err(PhoneModemError::InvalidCountryCode(
                self.country_code.clone(),
            ));
        }
        if !digits_only(&self.area_code, MAX_AREA_CODE_LEN) {
            return Err(PhoneModemError::InvalidAreaCode(self.area_code.clone()));
        }
        if let Some(prefix) = &self.outside_line_prefix {
            if !valid_dial_code(prefix) {
                return Err(PhoneModemError::InvalidPrefix {
                    field: "outside line prefix",
                    value: prefix.clone(),
                });
            }
        }
        if !self.long_distance_prefix.is_empty() && !valid_dial_code(&self.long_distance_prefix) {
            return Err(PhoneModemError::InvalidPrefix {
                field: "long distance prefix",
                value: self.long_distance_prefix.clone(),
            });
        }
        if let Some(code) = &self.call_waiting_disable_code {
            if !valid_dial_code(code) {
                return Err(PhoneModemError::InvalidPrefix {
                    field: "call waiting disable code",
                    value: code.clone(),
                });
            }
        }
        Ok(())
    }
}

/// One modem as reported by the backend. The model never
/// probes for these; an empty inventory is the honest default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModemDevice {
    pub name: String,
    /// Port the backend reported it on, e.g. "COM3" or
    /// "/dev/ttyACM0".
    pub port: String,
    /// Maximum speed in bits per second; 0 means the backend
    /// did not report one.
    pub max_speed_bps: u32,
    /// Driver version as reported; may be empty if unknown.
    pub driver_version: String,
}

impl ModemDevice {
    pub fn validate(&self) -> Result<(), PhoneModemError> {
        if !valid_name(&self.name)
            || self.port.is_empty()
            || self.port.len() > MAX_PORT_LEN
            || self
                .port
                .chars()
                .any(|c| c.is_control() || c == ':' || c == '=')
            || self.driver_version.len() > MAX_DRIVER_VERSION_LEN
            || self.driver_version.chars().any(|c| c.is_control())
            || self.max_speed_bps > MAX_MODEM_SPEED_BPS
        {
            return Err(PhoneModemError::InvalidModem(self.name.clone()));
        }
        Ok(())
    }
}

/// Page preferences rendered as the Phone and Modem rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneModemSettings {
    pub locations: Vec<DialingLocation>,
    /// Name of the location in use; `None` when there is none.
    pub current_location: Option<String>,
    /// Backend-supplied modem inventory; empty by default.
    pub modems: Vec<ModemDevice>,
}

impl Default for PhoneModemSettings {
    fn default() -> Self {
        PhoneModemSettings {
            locations: vec![DialingLocation::default()],
            current_location: Some("Default".into()),
            modems: Vec::new(),
        }
    }
}

impl PhoneModemSettings {
    pub fn location(&self, name: &str) -> Option<&DialingLocation> {
        self.locations.iter().find(|l| l.name == name)
    }

    pub fn current(&self) -> Option<&DialingLocation> {
        self.current_location
            .as_deref()
            .and_then(|name| self.location(name))
    }

    pub fn add_location(&mut self, location: DialingLocation) -> Result<(), PhoneModemError> {
        location.validate()?;
        if self
            .locations
            .iter()
            .any(|l| l.name.eq_ignore_ascii_case(&location.name))
        {
            return Err(PhoneModemError::DuplicateLocation(location.name));
        }
        if self.locations.len() >= MAX_LOCATIONS {
            return Err(PhoneModemError::TooManyLocations);
        }
        self.locations.push(location);
        Ok(())
    }

    pub fn remove_location(&mut self, name: &str) -> Result<DialingLocation, PhoneModemError> {
        let idx = self
            .locations
            .iter()
            .position(|l| l.name == name)
            .ok_or_else(|| PhoneModemError::UnknownLocation(name.into()))?;
        let removed = self.locations.remove(idx);
        if self.current_location.as_deref() == Some(name) {
            self.current_location = self.locations.first().map(|l| l.name.clone());
        }
        Ok(removed)
    }

    pub fn set_current_location(&mut self, name: &str) -> Result<(), PhoneModemError> {
        if self.location(name).is_none() {
            return Err(PhoneModemError::UnknownLocation(name.into()));
        }
        self.current_location = Some(name.to_string());
        Ok(())
    }

    /// Record one modem the backend reported. This is the only
    /// way modems enter the model — nothing is probed here.
    pub fn record_modem(&mut self, modem: ModemDevice) -> Result<(), PhoneModemError> {
        modem.validate()?;
        if self.modems.iter().any(|m| m.name == modem.name) {
            return Err(PhoneModemError::DuplicateModem(modem.name));
        }
        // One port is one modem (proof16): a second name on
        // the same port is conflicting inventory.
        if self
            .modems
            .iter()
            .any(|m| m.port.eq_ignore_ascii_case(&modem.port))
        {
            return Err(PhoneModemError::DuplicateModem(modem.name));
        }
        if self.modems.len() >= MAX_MODEMS {
            return Err(PhoneModemError::TooManyModems);
        }
        self.modems.push(modem);
        Ok(())
    }

    pub fn validate(&self) -> Result<(), PhoneModemError> {
        if self.locations.len() > MAX_LOCATIONS {
            return Err(PhoneModemError::TooManyLocations);
        }
        if self.modems.len() > MAX_MODEMS {
            return Err(PhoneModemError::TooManyModems);
        }
        for (i, location) in self.locations.iter().enumerate() {
            location.validate()?;
            if self.locations[..i]
                .iter()
                .any(|l| l.name.eq_ignore_ascii_case(&location.name))
            {
                return Err(PhoneModemError::DuplicateLocation(location.name.clone()));
            }
        }
        if let Some(current) = &self.current_location {
            if self.location(current).is_none() {
                return Err(PhoneModemError::UnknownLocation(current.clone()));
            }
        }
        for (i, modem) in self.modems.iter().enumerate() {
            modem.validate()?;
            if self.modems[..i]
                .iter()
                .any(|m| m.name == modem.name || m.port.eq_ignore_ascii_case(&modem.port))
            {
                return Err(PhoneModemError::DuplicateModem(modem.name.clone()));
            }
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        // Canonical export (proof25): only validate-clean,
        // first-twin, capped entries are written, so forged
        // fields cannot inject lines into the policy text.
        let mut locations: Vec<&DialingLocation> = Vec::new();
        for l in &self.locations {
            if l.validate().is_ok()
                && locations.len() < MAX_LOCATIONS
                && !locations
                    .iter()
                    .any(|o| o.name.eq_ignore_ascii_case(&l.name))
            {
                locations.push(l);
            }
        }
        let mut modems: Vec<&ModemDevice> = Vec::new();
        for m in &self.modems {
            if m.validate().is_ok()
                && modems.len() < MAX_MODEMS
                && !modems
                    .iter()
                    .any(|o| o.name == m.name || o.port.eq_ignore_ascii_case(&m.port))
            {
                modems.push(m);
            }
        }
        let current = self
            .current_location
            .as_deref()
            .filter(|name| locations.iter().any(|l| l.name == *name));
        let mut lines = vec![
            "# Phone and Modem: modem inventory is supplied by the backend; \
             no modem hardware is probed by this model."
                .to_string(),
            format!(
                "phone.current_location={}",
                current.map(esc).unwrap_or_default()
            ),
        ];
        for l in locations {
            lines.push(format!(
                "phone.location.{}={}:{}:{}:{}:{}:{}",
                esc(&l.name),
                l.country_code,
                l.area_code,
                l.outside_line_prefix.as_deref().unwrap_or(""),
                l.long_distance_prefix,
                l.dial_mode().slug(),
                l.call_waiting_disable_code.as_deref().unwrap_or(""),
            ));
        }
        for m in modems {
            lines.push(format!(
                "phone.modem.{}={}:{}:{}",
                esc(&m.name),
                esc(&m.port),
                m.max_speed_bps,
                esc(&m.driver_version),
            ));
        }
        bounded(lines)
    }

    pub fn from_text(text: &str) -> Result<(PhoneModemSettings, usize), PhoneModemError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(PhoneModemError::TextTooLong(text.len()));
        }
        let mut s = PhoneModemSettings {
            locations: Vec::new(),
            current_location: None,
            modems: Vec::new(),
        };
        let mut skipped = 0usize;
        let mut seen_current = false;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                if key == "phone.current_location" {
                    if seen_current {
                        return None;
                    }
                    seen_current = true;
                    s.current_location = if value.is_empty() {
                        None
                    } else {
                        Some(unesc(value))
                    };
                    return Some(());
                }
                if let Some(name) = key.strip_prefix("phone.location.") {
                    let mut it = value.split(':');
                    let location = DialingLocation {
                        name: unesc(name),
                        country_code: it.next()?.to_string(),
                        area_code: it.next()?.to_string(),
                        outside_line_prefix: opt_field(it.next()?),
                        long_distance_prefix: it.next()?.to_string(),
                        tone_dialing: match DialMode::from_slug(it.next()?)? {
                            DialMode::Tone => true,
                            DialMode::Pulse => false,
                        },
                        call_waiting_disable_code: opt_field(it.next()?),
                    };
                    if it.next().is_some() {
                        return None;
                    }
                    s.add_location(location).ok()?;
                    return Some(());
                }
                if let Some(name) = key.strip_prefix("phone.modem.") {
                    let mut it = value.split(':');
                    let modem = ModemDevice {
                        name: unesc(name),
                        port: unesc(it.next()?),
                        max_speed_bps: it.next()?.parse().ok()?,
                        driver_version: unesc(it.next()?),
                    };
                    if it.next().is_some() {
                        return None;
                    }
                    s.record_modem(modem).ok()?;
                    return Some(());
                }
                None
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        s.validate()?;
        Ok((s, skipped))
    }
}

fn opt_field(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Join lines without exceeding `MAX_TEXT_BYTES`; whole lines
/// are dropped rather than cut mid-line.
fn bounded(lines: Vec<String>) -> String {
    let mut out = String::new();
    for line in lines {
        let extra = if out.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if out.len() + extra > MAX_TEXT_BYTES {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(s: &str) -> String {
    s.replace("%0D", "\r")
        .replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3A", ":")
        .replace("%25", "%")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn office() -> DialingLocation {
        DialingLocation {
            name: "Office".into(),
            country_code: "44".into(),
            area_code: "20".into(),
            outside_line_prefix: Some("9".into()),
            long_distance_prefix: "0".into(),
            tone_dialing: true,
            call_waiting_disable_code: Some("*70".into()),
        }
    }

    #[test]
    fn defaults_have_one_location_and_no_modems() {
        let s = PhoneModemSettings::default();
        assert_eq!(s.locations.len(), 1);
        assert_eq!(s.current().map(|l| l.name.as_str()), Some("Default"));
        assert!(s.modems.is_empty());
        assert!(s.validate().is_ok());
        assert_eq!(DialMode::from_slug("pulse"), Some(DialMode::Pulse));
        assert!(s.to_text().contains("no modem hardware is probed"));
    }

    #[test]
    fn validation_refusals() {
        let mut s = PhoneModemSettings::default();
        let mut bad = office();
        bad.country_code = "4a".into();
        assert!(matches!(
            s.add_location(bad),
            Err(PhoneModemError::InvalidCountryCode(_))
        ));
        let mut bad = office();
        bad.area_code = "20-7946".into();
        assert!(matches!(
            s.add_location(bad),
            Err(PhoneModemError::InvalidAreaCode(_))
        ));
        let mut bad = office();
        bad.outside_line_prefix = Some("nine".into());
        assert!(matches!(
            s.add_location(bad),
            Err(PhoneModemError::InvalidPrefix { .. })
        ));
        s.add_location(office()).unwrap();
        let mut dup = office();
        dup.name = "office".into();
        assert!(matches!(
            s.add_location(dup),
            Err(PhoneModemError::DuplicateLocation(_))
        ));
        assert!(matches!(
            s.set_current_location("Nowhere"),
            Err(PhoneModemError::UnknownLocation(_))
        ));
        let modem = ModemDevice {
            name: "USB Modem".into(),
            port: "COM3".into(),
            max_speed_bps: MAX_MODEM_SPEED_BPS + 1,
            driver_version: "1.0".into(),
        };
        assert!(matches!(
            s.record_modem(modem),
            Err(PhoneModemError::InvalidModem(_))
        ));
    }

    #[test]
    fn text_round_trip_and_current_fallback() {
        let mut s = PhoneModemSettings::default();
        s.add_location(office()).unwrap();
        s.set_current_location("Office").unwrap();
        s.record_modem(ModemDevice {
            name: "USB Modem".into(),
            port: "/dev/ttyACM0".into(),
            max_speed_bps: 56_000,
            driver_version: "2.1".into(),
        })
        .unwrap();
        let (parsed, skipped) = PhoneModemSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(parsed, s);
        assert_eq!(skipped, 0);
        // Removing the current location falls back to the first.
        s.remove_location("Office").unwrap();
        assert_eq!(s.current_location.as_deref(), Some("Default"));
        let (_, skipped) =
            PhoneModemSettings::from_text("phone.current_location=\ngarbage").unwrap();
        assert_eq!(skipped, 1);
        assert!(PhoneModemSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(s.to_text().len() <= MAX_TEXT_BYTES);
    }
}

// ------------------------------------------------------------ native rows

impl PhoneModemSettings {
    /// Native Settings rows. The current-location id matches the
    /// serialized text key. Dial-up is honestly obsolete: the
    /// model keeps locations for completeness and no modem is
    /// invented when the backend reports none.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::row_info;
        let mut rows = vec![
            row_info(
                "phone.current_location",
                "Dialing location",
                "Location whose dialing rules apply",
                self.current_location
                    .clone()
                    .unwrap_or_else(|| "None".into()),
            ),
            row_info(
                "phone.location_count",
                "Dialing locations",
                "Saved country/area-code and prefix rules",
                format!("{} locations", self.locations.len()),
            ),
            row_info(
                "phone.modem_count",
                "Modems",
                "Backend-reported modem inventory; empty when none is attached",
                format!("{} modems", self.modems.len()),
            ),
        ];
        for modem in self.modems.iter().take(16) {
            rows.push(row_info(
                &format!("phone.modem.{}", modem.port),
                &modem.name,
                &modem.port,
                if modem.max_speed_bps == 0 {
                    "Speed not reported".into()
                } else {
                    format!("{} bps", modem.max_speed_bps)
                },
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = PhoneModemSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "phone.current_location"));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_trailing_fields_and_duplicate_current_refused() {
        let (s, skipped) =
            PhoneModemSettings::from_text("phone.location.Office=44::9:1:tone:*70:EXTRA:JUNK\n")
                .unwrap();
        assert!(
            s.locations.is_empty() && skipped >= 1,
            "trailing location fields ignored"
        );
        let (s, skipped) =
            PhoneModemSettings::from_text("phone.modem.M=/dev/ttyACM0:115200:1.0:extra\n").unwrap();
        assert!(
            s.modems.is_empty() && skipped >= 1,
            "trailing modem fields ignored"
        );
        let (s, skipped) = PhoneModemSettings::from_text("phone.location.Home=44::9:1:tone:*70\nphone.location.Office=44::9:1:tone:*70\nphone.current_location=Home\nphone.current_location=Office\n").unwrap();
        assert_eq!(s.current_location.as_deref(), Some("Home"));
        assert!(
            skipped >= 1,
            "duplicate current_location last-won uncounted"
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    fn modem(name: &str, port: &str) -> ModemDevice {
        ModemDevice {
            name: name.into(),
            port: port.into(),
            max_speed_bps: 0,
            driver_version: String::new(),
        }
    }

    #[test]
    fn proof16_same_port_cannot_be_two_modems() {
        let mut s = PhoneModemSettings::default();
        s.record_modem(modem("Modem A", "COM3")).unwrap();
        assert!(
            s.record_modem(modem("Modem B", "com3")).is_err(),
            "same port recorded as second modem"
        );
        let mut forged = PhoneModemSettings::default();
        forged.modems = vec![modem("Modem A", "COM3"), modem("Modem B", "com3")];
        assert!(
            forged.validate().is_err(),
            "forged duplicate port validated"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_export_no_injection_from_forged_fields() {
        let mut s = PhoneModemSettings::default();
        s.locations.push(DialingLocation {
            name: "Evil".into(),
            country_code: "44\nphone.modem.evil=/dev/x:56000:1".into(),
            area_code: "20".into(),
            outside_line_prefix: None,
            long_distance_prefix: "0".into(),
            tone_dialing: true,
            call_waiting_disable_code: None,
        });
        // Case-twin duplicate of the default location.
        let mut twin = s.locations[0].clone();
        twin.name = twin.name.to_uppercase();
        s.locations.push(twin);
        s.modems.push(ModemDevice {
            name: "m".into(),
            port: "/dev/x".into(),
            max_speed_bps: 56_000,
            driver_version: "1\rphone.modem.evil2=/dev/y:1:1".into(),
        });
        let text = s.to_text();
        assert!(!text.contains("phone.modem.evil"), "{text}");
        assert!(!text.contains('\r'), "{text}");
        let (back, skipped) = PhoneModemSettings::from_text(&text).unwrap();
        assert_eq!(skipped, 0, "{text}");
        assert_eq!(back.locations.len(), 1);
        assert!(back.modems.is_empty());
        assert!(back.validate().is_ok());
    }
}
