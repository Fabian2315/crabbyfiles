//! Settings complete-OS depth: Speech Recognition —
//! profile model with no bundled engine.
//!
//! The classic Speech Recognition applet manages recognizer
//! profiles per language and microphone, microphone
//! calibration, and voice training, and toggles dictation
//! and voice commands. This module is the pure model:
//! profiles, calibration state as reported by the backend,
//! training progress, validation, and bounded text
//! serialization. It performs no I/O and contains no
//! recognition engine — the engine is supplied by the
//! backend and is absent by default, the microphone is
//! never probed here, and calibration or training state is
//! only ever what the backend reported, never invented.

pub const MAX_PROFILES: usize = 16;
pub const MAX_NAME_LEN: usize = 64;
/// Simple language tags only: `xx` or `xx-XX`.
pub const MAX_LANGUAGE_TAG_LEN: usize = 5;
pub const MAX_MICROPHONE_NAME_LEN: usize = 128;
pub const MAX_TRAINING_SESSIONS: u32 = 10_000;
pub const MAX_TRAINING_PROGRESS_PCT: u8 = 100;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibrationState {
    NotCalibrated,
    Calibrated,
    NeedsRecalibration,
}

impl CalibrationState {
    pub fn slug(self) -> &'static str {
        match self {
            CalibrationState::NotCalibrated => "not-calibrated",
            CalibrationState::Calibrated => "calibrated",
            CalibrationState::NeedsRecalibration => "needs-recalibration",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            CalibrationState::NotCalibrated => "Not calibrated",
            CalibrationState::Calibrated => "Calibrated",
            CalibrationState::NeedsRecalibration => "Needs recalibration",
        }
    }
    pub fn from_slug(s: &str) -> Option<CalibrationState> {
        match s {
            "not-calibrated" => Some(CalibrationState::NotCalibrated),
            "calibrated" => Some(CalibrationState::Calibrated),
            "needs-recalibration" => Some(CalibrationState::NeedsRecalibration),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpeechError {
    InvalidName(String),
    InvalidLanguageTag(String),
    InvalidMicrophoneName(String),
    CalibrationWithoutMicrophone(String),
    InvalidTrainingProgress(u8),
    TooManyTrainingSessions(u32),
    DuplicateProfile(String),
    UnknownProfile(String),
    ProfilesFull,
    NoActiveProfile,
    ActiveProfileNotCalibrated(String),
    TextTooLong(usize),
}

impl std::fmt::Display for SpeechError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpeechError::InvalidName(n) => write!(f, "invalid speech profile name: {n:?}"),
            SpeechError::InvalidLanguageTag(t) => {
                write!(f, "invalid language tag: {t:?} (expected xx or xx-XX)")
            }
            SpeechError::InvalidMicrophoneName(n) => {
                write!(f, "invalid microphone name: {n:?}")
            }
            SpeechError::CalibrationWithoutMicrophone(n) => {
                write!(f, "profile {n} claims calibration without a microphone")
            }
            SpeechError::InvalidTrainingProgress(p) => {
                write!(f, "invalid training progress: {p}% (0..=100)")
            }
            SpeechError::TooManyTrainingSessions(n) => {
                write!(f, "training sessions {n} exceed the model cap")
            }
            SpeechError::DuplicateProfile(n) => write!(f, "speech profile already exists: {n}"),
            SpeechError::UnknownProfile(n) => write!(f, "no such speech profile: {n}"),
            SpeechError::ProfilesFull => {
                write!(f, "speech settings hold at most {MAX_PROFILES} profiles")
            }
            SpeechError::NoActiveProfile => {
                write!(
                    f,
                    "speech recognition needs an active profile before it can be enabled"
                )
            }
            SpeechError::ActiveProfileNotCalibrated(n) => {
                write!(f, "active profile {n} has no calibrated microphone")
            }
            SpeechError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for SpeechError {}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.chars().all(|c| {
            !c.is_control()
                && c != '='
                && c != ':'
                && !crate::settings_bundle::is_bidi_or_zero_width(c)
        })
        && !name.starts_with(' ')
        && !name.ends_with(' ')
}

/// Simple `xx` or `xx-XX` shape: a lowercase two-letter
/// language, optionally followed by an uppercase two-letter
/// region. The backend normalizes richer tags before
/// supplying them; the model does not guess at them.
fn valid_language_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    let language_ok =
        bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase();
    match bytes.len() {
        2 => language_ok,
        5 => {
            language_ok
                && bytes[2] == b'-'
                && bytes[3].is_ascii_uppercase()
                && bytes[4].is_ascii_uppercase()
        }
        _ => false,
    }
}

fn valid_microphone_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MICROPHONE_NAME_LEN
        && name
            .chars()
            .all(|c| !c.is_control() && !crate::settings_bundle::is_bidi_or_zero_width(c))
        && !name.starts_with(' ')
        && !name.ends_with(' ')
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpeechProfile {
    pub name: String,
    /// Simple language tag, `xx` or `xx-XX` (e.g. `en`,
    /// `en-US`).
    pub language_tag: String,
    /// Microphone the backend assigned to this profile;
    /// `None` until one is chosen.
    pub microphone_name: Option<String>,
    pub calibration: CalibrationState,
    pub training_sessions_completed: u32,
    /// 0..=100, as reported by the backend's training flow.
    pub training_progress_pct: u8,
}

impl SpeechProfile {
    /// A new profile with no microphone, no calibration, and
    /// no training — the honest starting state.
    pub fn new(name: &str, language_tag: &str) -> Result<SpeechProfile, SpeechError> {
        let profile = SpeechProfile {
            name: name.to_string(),
            language_tag: language_tag.to_string(),
            microphone_name: None,
            calibration: CalibrationState::NotCalibrated,
            training_sessions_completed: 0,
            training_progress_pct: 0,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), SpeechError> {
        if !valid_name(&self.name) {
            return Err(SpeechError::InvalidName(self.name.clone()));
        }
        if self.language_tag.len() > MAX_LANGUAGE_TAG_LEN || !valid_language_tag(&self.language_tag)
        {
            return Err(SpeechError::InvalidLanguageTag(self.language_tag.clone()));
        }
        if let Some(mic) = &self.microphone_name {
            if !valid_microphone_name(mic) {
                return Err(SpeechError::InvalidMicrophoneName(mic.clone()));
            }
        }
        // Calibration is a property of a real microphone the
        // backend measured; it cannot exist without one.
        if self.calibration != CalibrationState::NotCalibrated && self.microphone_name.is_none() {
            return Err(SpeechError::CalibrationWithoutMicrophone(self.name.clone()));
        }
        if self.training_sessions_completed > MAX_TRAINING_SESSIONS {
            return Err(SpeechError::TooManyTrainingSessions(
                self.training_sessions_completed,
            ));
        }
        if self.training_progress_pct > MAX_TRAINING_PROGRESS_PCT {
            return Err(SpeechError::InvalidTrainingProgress(
                self.training_progress_pct,
            ));
        }
        Ok(())
    }

    /// Whether this profile could drive recognition if the
    /// backend supplies an engine: a chosen microphone that
    /// the backend reports as calibrated.
    pub fn has_calibrated_microphone(&self) -> bool {
        // An empty/invalid microphone name (forged pub-field
        // state) is not a calibrated microphone, however the
        // calibration is labelled.
        // The whole profile must validate (proof25): a
        // calibrated label on an invalid profile is not ready.
        self.validate().is_ok()
            && self
                .microphone_name
                .as_deref()
                .is_some_and(valid_microphone_name)
            && self.calibration == CalibrationState::Calibrated
    }
}

/// Page preferences rendered as the Speech Recognition rows.
/// Dictation and voice commands are preferences that only
/// take effect while recognition is enabled and the backend
/// supplies an engine; both default off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpeechSettings {
    pub enabled: bool,
    pub profiles: Vec<SpeechProfile>,
    pub active_profile: Option<String>,
    pub dictation_enabled: bool,
    pub voice_commands_enabled: bool,
    pub start_on_login: bool,
    pub push_to_talk: bool,
}

impl Default for SpeechSettings {
    fn default() -> Self {
        SpeechSettings {
            enabled: false,
            profiles: Vec::new(),
            active_profile: None,
            dictation_enabled: false,
            voice_commands_enabled: false,
            start_on_login: false,
            push_to_talk: true,
        }
    }
}

impl SpeechSettings {
    pub fn validate(&self) -> Result<(), SpeechError> {
        if self.profiles.len() > MAX_PROFILES {
            return Err(SpeechError::ProfilesFull);
        }
        for (i, profile) in self.profiles.iter().enumerate() {
            profile.validate()?;
            if self.profiles[..i]
                .iter()
                .any(|p| p.name.to_lowercase() == profile.name.to_lowercase())
            {
                return Err(SpeechError::DuplicateProfile(profile.name.clone()));
            }
        }
        if let Some(active) = &self.active_profile {
            let profile = self
                .profile(active)
                .ok_or_else(|| SpeechError::UnknownProfile(active.clone()))?;
            if self.enabled && !profile.has_calibrated_microphone() {
                return Err(SpeechError::ActiveProfileNotCalibrated(active.clone()));
            }
        } else if self.enabled {
            return Err(SpeechError::NoActiveProfile);
        }
        Ok(())
    }

    /// Profile names are unique case-insensitively.
    pub fn add_profile(&mut self, profile: SpeechProfile) -> Result<(), SpeechError> {
        profile.validate()?;
        if self
            .profiles
            .iter()
            .any(|p| p.name.to_lowercase() == profile.name.to_lowercase())
        {
            return Err(SpeechError::DuplicateProfile(profile.name));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(SpeechError::ProfilesFull);
        }
        self.profiles.push(profile);
        Ok(())
    }

    /// Removing the active profile clears the selection and
    /// disables recognition, so the settings never claim to
    /// be enabled with nothing to recognize through.
    pub fn remove_profile(&mut self, name: &str) -> Result<SpeechProfile, SpeechError> {
        // Lookup matches uniqueness (case-insensitive), as in
        // `profile` below.
        let idx = self
            .profiles
            .iter()
            .position(|p| p.name.to_lowercase() == name.to_lowercase())
            .ok_or_else(|| SpeechError::UnknownProfile(name.into()))?;
        let removed = self.profiles.remove(idx);
        // Consume forged case-insensitive twins (proof23).
        self.profiles
            .retain(|p| p.name.to_lowercase() != removed.name.to_lowercase());
        if self
            .active_profile
            .as_deref()
            .is_some_and(|a| a.to_lowercase() == removed.name.to_lowercase())
        {
            self.active_profile = None;
            self.enabled = false;
        }
        Ok(removed)
    }

    pub fn profile(&self, name: &str) -> Option<&SpeechProfile> {
        // Names are unique case-insensitively, so lookup is
        // too: "sam" must find the profile stored as "Sam".
        self.profiles
            .iter()
            .find(|p| p.name.to_lowercase() == name.to_lowercase())
    }

    pub fn active(&self) -> Option<&SpeechProfile> {
        self.active_profile
            .as_deref()
            .and_then(|name| self.profile(name))
    }

    /// Choose the active profile. While recognition is
    /// enabled, switching to a profile without a calibrated
    /// microphone (or to none) is refused rather than
    /// silently breaking the enabled state.
    pub fn set_active_profile(&mut self, name: Option<&str>) -> Result<(), SpeechError> {
        // Store the canonical spelling of the profile that
        // actually exists, not the caller's case variant.
        let canonical = match name {
            Some(name) => {
                let profile = self
                    .profile(name)
                    .ok_or_else(|| SpeechError::UnknownProfile(name.into()))?;
                if self.enabled && !profile.has_calibrated_microphone() {
                    return Err(SpeechError::ActiveProfileNotCalibrated(name.into()));
                }
                Some(profile.name.clone())
            }
            None => {
                if self.enabled {
                    return Err(SpeechError::NoActiveProfile);
                }
                None
            }
        };
        self.active_profile = canonical;
        Ok(())
    }

    /// Enabling requires an active profile with a calibrated
    /// microphone; disabling always succeeds. Even enabled,
    /// recognition only runs if the backend supplies an
    /// engine — this model has none.
    pub fn set_enabled(&mut self, enabled: bool) -> Result<(), SpeechError> {
        if enabled {
            let active = self
                .active_profile
                .clone()
                .ok_or(SpeechError::NoActiveProfile)?;
            let profile = self
                .profile(&active)
                .ok_or_else(|| SpeechError::UnknownProfile(active.clone()))?;
            if !profile.has_calibrated_microphone() {
                return Err(SpeechError::ActiveProfileNotCalibrated(active));
            }
        }
        self.enabled = enabled;
        Ok(())
    }

    /// Bounded by the caps above: the largest valid settings
    /// serialize well under `MAX_TEXT_BYTES`.
    pub fn to_text(&self) -> String {
        let mut lines = vec![
            "# speech recognition engine: supplied by backend; absent by default".to_string(),
            format!("speech.enabled={}", self.enabled),
            format!("speech.dictation_enabled={}", self.dictation_enabled),
            format!(
                "speech.voice_commands_enabled={}",
                self.voice_commands_enabled
            ),
            format!("speech.start_on_login={}", self.start_on_login),
            format!("speech.push_to_talk={}", self.push_to_talk),
            format!(
                "speech.active_profile={}",
                self.active_profile.as_deref().map(esc).unwrap_or_default()
            ),
        ];
        // Only validate-clean, first-copy profiles are
        // written (proof23): a forged language tag must not
        // inject a second profile line.
        let mut seen_profiles: Vec<String> = Vec::new();
        for profile in self.profiles.iter().filter(|p| {
            p.validate().is_ok() && !seen_profiles.contains(&p.name.to_lowercase()) && {
                seen_profiles.push(p.name.to_lowercase());
                true
            }
        }) {
            lines.push(format!(
                "speech.profile={}:{}:{}:{}:{}:{}",
                esc(&profile.name),
                profile.language_tag,
                profile
                    .microphone_name
                    .as_deref()
                    .map(esc)
                    .unwrap_or_default(),
                profile.calibration.slug(),
                profile.training_sessions_completed,
                profile.training_progress_pct
            ));
        }
        lines.join("\n")
    }

    pub fn from_text(text: &str) -> Result<(SpeechSettings, usize), SpeechError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(SpeechError::TextTooLong(text.len()));
        }
        let mut settings = SpeechSettings::default();
        let mut skipped = 0usize;
        // Applied after the loop so line order cannot matter:
        // the active profile and the enabled flag are checked
        // against the profiles actually present.
        let mut pending_active: Option<String> = None;
        let mut pending_enabled = false;
        // Duplicate scalars: the first occurrence claims the
        // key, even if its value then fails to parse, so a
        // later duplicate can never override it; later ones
        // are counted (proof14: appended duplicates weakened
        // push-to-talk / dictation privacy). HashSet: unknown
        // keys are claimed too, and a Vec scan was quadratic
        // over tens of thousands of short lines.
        let mut seen_scalars: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                if key != "speech.profile" && !seen_scalars.insert(key) {
                    return None;
                }
                match key {
                    "speech.enabled" => pending_enabled = parse_bool(value)?,
                    "speech.dictation_enabled" => settings.dictation_enabled = parse_bool(value)?,
                    "speech.voice_commands_enabled" => {
                        settings.voice_commands_enabled = parse_bool(value)?
                    }
                    "speech.start_on_login" => settings.start_on_login = parse_bool(value)?,
                    "speech.push_to_talk" => settings.push_to_talk = parse_bool(value)?,
                    "speech.active_profile" => {
                        pending_active = if value.is_empty() {
                            None
                        } else {
                            Some(unesc(value))
                        };
                    }
                    "speech.profile" => {
                        let parts: Vec<&str> = value.split(':').collect();
                        if parts.len() != 6 {
                            return None;
                        }
                        let profile = SpeechProfile {
                            name: unesc(parts[0]),
                            language_tag: parts[1].to_string(),
                            microphone_name: if parts[2].is_empty() {
                                None
                            } else {
                                Some(unesc(parts[2]))
                            },
                            calibration: CalibrationState::from_slug(parts[3])?,
                            training_sessions_completed: parts[4].parse().ok()?,
                            training_progress_pct: parts[5].parse().ok()?,
                        };
                        settings.add_profile(profile).ok()?;
                    }
                    _ => return None,
                }
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        if let Some(active) = pending_active {
            if settings.set_active_profile(Some(&active)).is_err() {
                skipped += 1;
            }
        }
        // An enabled flag with no calibrated active profile
        // is not honoured: recognition stays off rather than
        // claiming to run.
        if pending_enabled && settings.set_enabled(true).is_err() {
            skipped += 1;
        }
        Ok((settings, skipped))
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3A", ":")
        .replace("%25", "%")
}

// ---------------------------------------------------------------------
// Host executor round 2: Speech settings -> host
// ---------------------------------------------------------------------
// Dictation/voice-command profiles are Crabby speech-engine state
// with no host writer. The real host legs are the platform screen
// reader switches: GNOME a11y applications schema (read back) and
// macOS VoiceOver defaults. Windows Narrator auto-start values are
// undocumented binary/identity-keyed state and are refused rather
// than guessed.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_speech_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &SpeechSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "screen reader",
                "org.gnome.desktop.a11y.applications",
                "screen-reader-enabled",
                s.enabled,
            );
            if s.start_on_login != s.enabled {
                a.leg_refused("screen reader start-on-login split",
                    "GNOME screen-reader-enabled is both the switch and its autostart; no separate leg exists");
            }
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "VoiceOver",
                "com.apple.universalaccess",
                "voiceOverOnOffKey",
                s.enabled,
            );
        }
        OsKind::Windows => {
            a.leg_refused("Narrator",
                "Narrator auto-start state is undocumented identity-keyed registry data; not guessing it");
        }
        OsKind::Other => {
            a.leg_refused(
                "speech settings",
                "no host speech backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        if s.dictation_enabled {
            a.leg_refused("dictation",
                "dictation is the Crabby speech engine; host dictation has no stock settings writer");
        }
        if s.voice_commands_enabled {
            a.leg_refused(
                "voice commands",
                "voice commands are Crabby-shell policy with no host equivalent",
            );
        }
        if !s.profiles.is_empty() {
            a.leg_refused(
                "speech profiles and calibration",
                "profiles belong to the Crabby speech engine; no host profile store is written",
            );
        }
        if s.push_to_talk {
            a.leg_refused(
                "push-to-talk",
                "Crabby-shell input policy with no host setting",
            );
        }
    }
    a.finish("Speech")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn speech_screen_reader_legs_and_refusals() {
        let mut s = SpeechSettings::default();
        s.enabled = true;
        s.dictation_enabled = true;
        let probe = apply_speech_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_speech_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 1, "{}", out.message);
        assert!(out.message.contains("dictation"), "{}", out.message);
        let out = apply_speech_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Refused);
        let out = apply_speech_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calibrated_profile() -> SpeechProfile {
        let mut profile = SpeechProfile::new("Sam", "en-US").unwrap();
        profile.microphone_name = Some("Headset Mic".into());
        profile.calibration = CalibrationState::Calibrated;
        profile.training_sessions_completed = 3;
        profile.training_progress_pct = 60;
        profile
    }

    #[test]
    fn defaults_disabled_and_no_engine() {
        let settings = SpeechSettings::default();
        assert!(!settings.enabled);
        assert!(settings.profiles.is_empty());
        assert_eq!(settings.active_profile, None);
        assert!(!settings.dictation_enabled);
        assert!(!settings.voice_commands_enabled);
        assert!(!settings.start_on_login);
        assert!(settings.push_to_talk);
        assert!(settings.to_text().contains("absent by default"));
        let profile = SpeechProfile::new("Sam", "en").unwrap();
        assert_eq!(profile.microphone_name, None);
        assert_eq!(profile.calibration, CalibrationState::NotCalibrated);
        assert!(!profile.has_calibrated_microphone());
    }

    #[test]
    fn validation_refusals() {
        for tag in ["", "e", "eng", "EN", "en-us", "en_US", "e1", "en-USA"] {
            assert!(
                matches!(
                    SpeechProfile::new("Sam", tag),
                    Err(SpeechError::InvalidLanguageTag(_))
                ),
                "tag {tag:?} must be refused"
            );
        }
        assert!(SpeechProfile::new("Sam", "fr").is_ok());
        assert!(SpeechProfile::new("Sam", "fr-FR").is_ok());
        assert!(matches!(
            SpeechProfile::new("", "en"),
            Err(SpeechError::InvalidName(_))
        ));
        let mut settings = SpeechSettings::default();
        let mut no_mic = SpeechProfile::new("Sam", "en").unwrap();
        no_mic.calibration = CalibrationState::Calibrated;
        assert!(matches!(
            settings.add_profile(no_mic),
            Err(SpeechError::CalibrationWithoutMicrophone(_))
        ));
        let mut over = calibrated_profile();
        over.training_progress_pct = 101;
        assert!(matches!(
            settings.add_profile(over),
            Err(SpeechError::InvalidTrainingProgress(101))
        ));
        settings.add_profile(calibrated_profile()).unwrap();
        assert!(matches!(
            settings.add_profile(SpeechProfile::new("sam", "en").unwrap()),
            Err(SpeechError::DuplicateProfile(_))
        ));
        assert!(matches!(
            settings.remove_profile("Jo"),
            Err(SpeechError::UnknownProfile(_))
        ));
    }

    #[test]
    fn enabling_requires_calibrated_active_profile() {
        let mut settings = SpeechSettings::default();
        assert!(matches!(
            settings.set_enabled(true),
            Err(SpeechError::NoActiveProfile)
        ));
        settings
            .add_profile(SpeechProfile::new("Sam", "en-US").unwrap())
            .unwrap();
        settings.set_active_profile(Some("Sam")).unwrap();
        assert!(matches!(
            settings.set_enabled(true),
            Err(SpeechError::ActiveProfileNotCalibrated(_))
        ));
        assert!(!settings.enabled);
        settings.remove_profile("Sam").unwrap();
        settings.add_profile(calibrated_profile()).unwrap();
        settings.set_active_profile(Some("Sam")).unwrap();
        settings.set_enabled(true).unwrap();
        assert!(settings.enabled);
        // While enabled, the active profile cannot be
        // dropped out from under recognition.
        assert!(settings.set_active_profile(None).is_err());
        settings
            .add_profile(SpeechProfile::new("Jo", "en").unwrap())
            .unwrap();
        assert!(settings.set_active_profile(Some("Jo")).is_err());
        // Removing the active profile disables recognition.
        settings.remove_profile("Sam").unwrap();
        assert!(!settings.enabled);
        assert_eq!(settings.active_profile, None);
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut settings = SpeechSettings::default();
        settings.add_profile(calibrated_profile()).unwrap();
        settings.set_active_profile(Some("Sam")).unwrap();
        settings.set_enabled(true).unwrap();
        settings.dictation_enabled = true;
        let (parsed, skipped) = SpeechSettings::from_text(&settings.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, settings);
        // Enabled in text but nothing calibrated: stays off.
        let (parsed, skipped) = SpeechSettings::from_text("speech.enabled=true\ngarbage").unwrap();
        assert!(!parsed.enabled);
        assert_eq!(skipped, 2);
        assert!(SpeechSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl SpeechSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys. The recognition engine is honestly absent:
    /// profiles and calibration state exist, dictation does not
    /// run until a backend provides it.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let mut rows = vec![
            row_toggle(
                "speech.enabled",
                "Speech recognition",
                "Master switch; stored preference — no recognition engine is bundled yet",
                self.enabled,
            ),
            row_toggle(
                "speech.dictation_enabled",
                "Dictation",
                "Type by speaking; needs a recognition backend",
                self.dictation_enabled,
            ),
            row_toggle(
                "speech.voice_commands_enabled",
                "Voice commands",
                "Control the shell by voice; needs a recognition backend",
                self.voice_commands_enabled,
            ),
            row_toggle(
                "speech.start_on_login",
                "Start on login",
                "Start speech services at sign-in; stored preference",
                self.start_on_login,
            ),
            row_toggle(
                "speech.push_to_talk",
                "Push to talk",
                "Only listen while the talk key is held; stored preference",
                self.push_to_talk,
            ),
            row_info(
                "speech.active_profile",
                "Active profile",
                "Speaker profile used for recognition",
                self.active_profile.clone().unwrap_or_else(|| "None".into()),
            ),
            row_info(
                "speech.profile_count",
                "Speaker profiles",
                "Profiles with language and calibration state",
                format!("{} profiles", self.profiles.len()),
            ),
        ];
        for profile in self.profiles.iter().take(16) {
            rows.push(row_info(
                &format!("speech.profile.{}", profile.name),
                &profile.name,
                &profile.language_tag,
                if self.active_profile.as_deref() == Some(profile.name.as_str()) {
                    "Active".into()
                } else {
                    "Inactive".into()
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
    fn rows_keep_text_keys() {
        let rows = SpeechSettings::default().rows();
        for id in [
            "speech.enabled",
            "speech.dictation_enabled",
            "speech.active_profile",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_duplicate_scalars_cannot_weaken_mic_privacy() {
        let (s, skipped) = SpeechSettings::from_text("speech.push_to_talk=true\nspeech.dictation_enabled=false\nspeech.push_to_talk=false\nspeech.dictation_enabled=true\nspeech.voice_commands_enabled=true\nspeech.voice_commands_enabled=false\n").unwrap();
        assert!(
            s.push_to_talk && !s.dictation_enabled && s.voice_commands_enabled,
            "{s:?}"
        );
        assert!(skipped >= 3, "duplicates not counted: {skipped}");
    }

    #[test]
    fn proof15_invalid_first_scalar_still_claims_key() {
        // Fail-safe pin: a malformed first value claims the
        // key, so the later well-formed duplicate that would
        // drop push-to-talk is still refused and the
        // protective default stands.
        let (s, skipped) =
            SpeechSettings::from_text("speech.push_to_talk=junk\nspeech.push_to_talk=false\n")
                .unwrap();
        assert!(s.push_to_talk, "{s:?}");
        assert!(skipped >= 2, "both lines not counted: {skipped}");
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_profile_lookup_case_insensitive_and_empty_mic_not_calibrated() {
        // Profile names are unique case-insensitively, so
        // lookup/selection must be too, storing the canonical
        // spelling of the profile that actually exists.
        let mut sam = SpeechProfile::new("Sam", "en-US").unwrap();
        sam.microphone_name = Some("Desk Mic".into());
        sam.calibration = CalibrationState::Calibrated;
        let mut s = SpeechSettings::default();
        s.add_profile(sam).unwrap();
        assert!(s.profile("sam").is_some(), "profile lookup missed on case");
        s.set_active_profile(Some("SAM"))
            .expect("set_active_profile missed on case");
        assert_eq!(
            s.active_profile.as_deref(),
            Some("Sam"),
            "active profile not stored canonically"
        );
        // Forged pub-field state: an empty microphone name is
        // not a calibrated microphone, however calibration is
        // labelled.
        let mut forged = SpeechProfile::new("Jo", "en-US").unwrap();
        forged.microphone_name = Some(String::new());
        forged.calibration = CalibrationState::Calibrated;
        assert!(
            !forged.has_calibrated_microphone(),
            "empty microphone counted as calibrated"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_speech_bidi_name_and_microphone_refused() {
        assert!(SpeechProfile::new("Sam\u{202e}evil", "en").is_err());
        let mut p = SpeechProfile::new("Sam", "en").unwrap();
        p.microphone_name = Some("Mic\u{200b}Spoof".into());
        p.calibration = CalibrationState::Calibrated;
        assert!(p.validate().is_err(), "bidi microphone validated");
        assert!(
            !p.has_calibrated_microphone(),
            "bidi microphone claimed calibrated"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_remove_consumes_twin_and_tag_cannot_inject() {
        let mut s = SpeechSettings::default();
        s.profiles = vec![
            SpeechProfile::new("Sam", "en").unwrap(),
            SpeechProfile::new("sam", "en").unwrap(),
        ];
        s.remove_profile("sam").unwrap();
        assert!(s.profile("sam").is_none(), "duplicate profile resurrected");
        let mut forged = SpeechProfile::new("Eve", "en").unwrap();
        forged.language_tag = "en\nspeech.profile=Evil:en:mic:calibrated:0:100".into();
        let mut s = SpeechSettings::default();
        s.profiles = vec![forged];
        let (back, _) = SpeechSettings::from_text(&s.to_text()).unwrap();
        assert!(
            back.profiles.iter().all(|p| p.name != "Evil"),
            "language tag injected a profile: {:?}",
            back.profiles
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_enable_requires_valid_profile_and_invalid_first_scalar_claims() {
        let profile = SpeechProfile {
            name: "Sam".into(),
            language_tag: "EN".into(),
            microphone_name: Some("Mic".into()),
            calibration: CalibrationState::Calibrated,
            training_sessions_completed: 0,
            training_progress_pct: 0,
        };
        assert!(profile.validate().is_err());
        assert!(
            !profile.has_calibrated_microphone(),
            "invalid profile is not ready"
        );
        let mut s = SpeechSettings::default();
        s.profiles.push(profile);
        s.active_profile = Some("Sam".into());
        assert!(s.set_enabled(true).is_err());
        assert!(!s.enabled);
        // Landing chief-call: main's proof14/15 fail-safe
        // supersedes proof25 first-valid-wins — an invalid
        // first scalar still claims the key, so the later
        // duplicate cannot drop push-to-talk and the
        // protective default stands.
        let (parsed, skipped) =
            SpeechSettings::from_text("speech.push_to_talk=banana\nspeech.push_to_talk=false\n")
                .unwrap();
        assert!(parsed.push_to_talk);
        assert_eq!(skipped, 2);
    }
}
