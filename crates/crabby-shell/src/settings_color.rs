//! Settings complete-OS depth: Color Management — ICC profile
//! assignment model.
//!
//! The classic Color Management applet lists installed ICC
//! profiles per device class (display / printer / scanner),
//! assigns a default profile per device, and picks a rendering
//! intent. This module is the pure model: profile inventory
//! with validation, per-device assignment with class defaults,
//! intent descriptions, and bounded text serialization. It
//! performs no I/O and does not transform pixels — profile
//! files are read by the display backend, and a profile whose
//! class does not match the device is refused here so the UI
//! cannot offer a printer profile for a monitor.

pub const MAX_PROFILES: usize = 256;
pub const MAX_DEVICES: usize = 64;
pub const MAX_NAME_LEN: usize = 96;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceClass {
    Display,
    Printer,
    Scanner,
}

impl DeviceClass {
    pub fn slug(self) -> &'static str {
        match self {
            DeviceClass::Display => "display",
            DeviceClass::Printer => "printer",
            DeviceClass::Scanner => "scanner",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DeviceClass::Display => "Display",
            DeviceClass::Printer => "Printer",
            DeviceClass::Scanner => "Scanner",
        }
    }
    pub fn from_slug(s: &str) -> Option<DeviceClass> {
        match s {
            "display" => Some(DeviceClass::Display),
            "printer" => Some(DeviceClass::Printer),
            "scanner" => Some(DeviceClass::Scanner),
            _ => None,
        }
    }
}

/// ICC rendering intents, with the user-visible tradeoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderingIntent {
    Perceptual,
    RelativeColorimetric,
    Saturation,
    AbsoluteColorimetric,
}

impl RenderingIntent {
    pub fn slug(self) -> &'static str {
        match self {
            RenderingIntent::Perceptual => "perceptual",
            RenderingIntent::RelativeColorimetric => "relative",
            RenderingIntent::Saturation => "saturation",
            RenderingIntent::AbsoluteColorimetric => "absolute",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RenderingIntent::Perceptual => "Perceptual (photos)",
            RenderingIntent::RelativeColorimetric => "Relative colorimetric (general)",
            RenderingIntent::Saturation => "Saturation (charts and graphics)",
            RenderingIntent::AbsoluteColorimetric => "Absolute colorimetric (proofing)",
        }
    }
    pub fn from_slug(s: &str) -> Option<RenderingIntent> {
        match s {
            "perceptual" => Some(RenderingIntent::Perceptual),
            "relative" => Some(RenderingIntent::RelativeColorimetric),
            "saturation" => Some(RenderingIntent::Saturation),
            "absolute" => Some(RenderingIntent::AbsoluteColorimetric),
            _ => None,
        }
    }
    pub const ALL: [RenderingIntent; 4] = [
        RenderingIntent::Perceptual,
        RenderingIntent::RelativeColorimetric,
        RenderingIntent::Saturation,
        RenderingIntent::AbsoluteColorimetric,
    ];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IccProfile {
    /// File name as installed, e.g. `sRGB.icc`.
    pub file: String,
    /// Human description from the profile header.
    pub description: String,
    pub class: DeviceClass,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ColorError {
    InvalidName(String),
    DuplicateProfile(String),
    UnknownProfile(String),
    ClassMismatch {
        profile: String,
        profile_class: DeviceClass,
        device_class: DeviceClass,
    },
    InventoryFull,
    TextTooLong(usize),
}

impl std::fmt::Display for ColorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ColorError::InvalidName(n) => write!(f, "invalid profile name: {n:?}"),
            ColorError::DuplicateProfile(n) => write!(f, "profile {n} is already installed"),
            ColorError::UnknownProfile(n) => write!(f, "unknown profile: {n}"),
            ColorError::ClassMismatch {
                profile,
                profile_class,
                device_class,
            } => write!(
                f,
                "profile {profile} is a {} profile and cannot be assigned to a {}",
                profile_class.label(),
                device_class.label()
            ),
            ColorError::InventoryFull => write!(f, "profile inventory is full"),
            ColorError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for ColorError {}

fn spoof_free(s: &str) -> bool {
    s.chars()
        .all(|c| !c.is_control() && !crate::settings_bundle::is_bidi_or_zero_width(c))
}

fn valid_profile_file(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    (lower.ends_with(".icc") || lower.ends_with(".icm"))
        && file.len() <= MAX_NAME_LEN
        && !file.contains(['/', '\\', '=', ':'])
        && spoof_free(file)
        && file.len() > 4
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColorSettings {
    pub profiles: Vec<IccProfile>,
    /// (device id, device class, assigned profile file).
    pub assignments: Vec<(String, DeviceClass, String)>,
    /// Default profile file per class, used for new devices.
    pub class_defaults: Vec<(DeviceClass, String)>,
    pub intent: RenderingIntent,
}

impl Default for RenderingIntent {
    fn default() -> Self {
        RenderingIntent::RelativeColorimetric
    }
}

impl ColorSettings {
    pub fn install(&mut self, profile: IccProfile) -> Result<(), ColorError> {
        if !valid_profile_file(&profile.file)
            || profile.description.len() > MAX_NAME_LEN
            || !spoof_free(&profile.description)
        {
            return Err(ColorError::InvalidName(profile.file));
        }
        // Case-insensitive: "sRGB.icc" and "SRGB.ICC" are the same
        // file on case-insensitive filesystems and would make
        // assignment lookup ambiguous.
        if self
            .profiles
            .iter()
            .any(|p| p.file.eq_ignore_ascii_case(&profile.file))
        {
            return Err(ColorError::DuplicateProfile(profile.file));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(ColorError::InventoryFull);
        }
        self.profiles.push(profile);
        Ok(())
    }

    /// Removing a profile also clears assignments and class
    /// defaults pointing at it, so no device is left assigned
    /// to a profile that no longer exists.
    pub fn remove(&mut self, file: &str) -> Result<IccProfile, ColorError> {
        // Case-insensitive, matching install's uniqueness:
        // "SRGB.ICC" is the installed "sRGB.icc". Assignments
        // and defaults pointing at it under any case clear too.
        let idx = self
            .profiles
            .iter()
            .position(|p| p.file.eq_ignore_ascii_case(file))
            .ok_or_else(|| ColorError::UnknownProfile(file.into()))?;
        let removed = self.profiles.remove(idx);
        self.assignments
            .retain(|(_, _, f)| !f.eq_ignore_ascii_case(&removed.file));
        self.class_defaults
            .retain(|(_, f)| !f.eq_ignore_ascii_case(&removed.file));
        Ok(removed)
    }

    pub fn profiles_for(&self, class: DeviceClass) -> Vec<&IccProfile> {
        self.profiles.iter().filter(|p| p.class == class).collect()
    }

    pub fn assign(
        &mut self,
        device: &str,
        class: DeviceClass,
        file: &str,
    ) -> Result<(), ColorError> {
        if device.is_empty()
            || device.len() > MAX_NAME_LEN
            || device.chars().any(|c| c == '=')
            || !spoof_free(device)
        {
            return Err(ColorError::InvalidName(device.into()));
        }
        let profile = self
            .profiles
            .iter()
            .find(|p| p.file.eq_ignore_ascii_case(file))
            .ok_or_else(|| ColorError::UnknownProfile(file.into()))?;
        if profile.class != class {
            return Err(ColorError::ClassMismatch {
                profile: file.into(),
                profile_class: profile.class,
                device_class: class,
            });
        }
        // Store the installed spelling, not the caller's case.
        let canonical_file = profile.file.clone();
        // Capacity check BEFORE mutating: a failed assign must
        // not destroy the device's prior assignment.
        let existing = self
            .assignments
            .iter()
            .filter(|(d, _, _)| d == device)
            .count();
        if self.assignments.len() - existing + 1 > MAX_DEVICES {
            return Err(ColorError::InventoryFull);
        }
        self.assignments.retain(|(d, _, _)| d != device);
        self.assignments
            .push((device.to_string(), class, canonical_file));
        Ok(())
    }

    pub fn set_class_default(&mut self, class: DeviceClass, file: &str) -> Result<(), ColorError> {
        let profile = self
            .profiles
            .iter()
            .find(|p| p.file.eq_ignore_ascii_case(file))
            .ok_or_else(|| ColorError::UnknownProfile(file.into()))?;
        if profile.class != class {
            return Err(ColorError::ClassMismatch {
                profile: file.into(),
                profile_class: profile.class,
                device_class: class,
            });
        }
        let canonical_file = profile.file.clone();
        self.class_defaults.retain(|(c, _)| *c != class);
        self.class_defaults.push((class, canonical_file));
        Ok(())
    }

    /// Effective profile for a device: explicit assignment,
    /// else the class default, else none (system sRGB assumed
    /// by the backend and the UI says so).
    pub fn effective_profile(&self, device: &str, class: DeviceClass) -> Option<&str> {
        // The stored class must match the query: a display
        // assignment must not serve a printer query for the
        // same device id (class mismatch by the back door).
        // Re-validate at use (proof16): forged pub-field
        // assignments/defaults bypass assign()'s checks, so
        // the referenced profile must exist and match the
        // class; conflicting duplicates are ambiguous and
        // serve nothing.
        let valid = |file: &str| {
            // Exactly one profile with this identity
            // (proof24): a duplicate under another class
            // makes the identity ambiguous.
            let mut matches = self
                .profiles
                .iter()
                .filter(|p| p.file.eq_ignore_ascii_case(file));
            match (matches.next(), matches.next()) {
                (Some(p), None) => p.file == file && p.class == class,
                _ => false,
            }
        };
        let mut assigned: Vec<&str> = self
            .assignments
            .iter()
            .filter(|(d, c, _)| d == device && *c == class)
            .map(|(_, _, f)| f.as_str())
            .collect();
        assigned.sort_unstable();
        assigned.dedup();
        if assigned.len() > 1 {
            return None;
        }
        if let Some(file) = assigned.first() {
            if valid(file) {
                return Some(file);
            }
        }
        let mut defaults: Vec<&str> = self
            .class_defaults
            .iter()
            .filter(|(c, _)| *c == class)
            .map(|(_, f)| f.as_str())
            .collect();
        defaults.sort_unstable();
        defaults.dedup();
        if defaults.len() > 1 {
            return None;
        }
        defaults.first().copied().filter(|f| valid(f))
    }

    pub fn to_text(&self) -> String {
        // Re-validate at serialization (proof20): forged
        // pub-field entries must not inject lines or grant
        // assignments install/assign would refuse. Only
        // entries that round-trip honestly are emitted.
        let mut lines = vec![format!("color.intent={}", self.intent.slug())];
        let mut profiles: Vec<&IccProfile> = Vec::new();
        for p in &self.profiles {
            if profiles.len() >= MAX_PROFILES
                || !valid_profile_file(&p.file)
                || p.description.len() > MAX_NAME_LEN
                || p.description.chars().any(|c| c.is_control())
                || profiles
                    .iter()
                    .any(|q| q.file.eq_ignore_ascii_case(&p.file))
            {
                continue;
            }
            profiles.push(p);
            lines.push(format!(
                "color.profile.{}={}:{}",
                p.file,
                p.class.slug(),
                esc(&p.description)
            ));
        }
        let installed = |class: DeviceClass, file: &str| {
            profiles.iter().any(|p| p.file == file && p.class == class)
        };
        let mut seen_devices: Vec<&str> = Vec::new();
        for (device, class, file) in &self.assignments {
            if seen_devices.len() >= MAX_DEVICES
                || device.is_empty()
                || device.len() > MAX_NAME_LEN
                || device.chars().any(|c| c.is_control() || c == '=')
                || seen_devices.contains(&device.as_str())
                || !installed(*class, file)
            {
                continue;
            }
            seen_devices.push(device);
            lines.push(format!(
                "color.assign.{}={}:{}",
                esc(device),
                class.slug(),
                file
            ));
        }
        let mut seen_defaults: Vec<DeviceClass> = Vec::new();
        for (class, file) in &self.class_defaults {
            if seen_defaults.contains(class) || !installed(*class, file) {
                continue;
            }
            seen_defaults.push(*class);
            lines.push(format!("color.default.{}={file}", class.slug()));
        }
        lines.join("\n")
    }

    pub fn from_text(text: &str) -> Result<(ColorSettings, usize), ColorError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(ColorError::TextTooLong(text.len()));
        }
        let mut s = ColorSettings::default();
        let mut skipped = 0usize;
        // Duplicate intent/assign/default lines: first valid
        // wins, later copies counted instead of silently
        // re-pointing the intent, device or class default.
        let mut seen_intent = false;
        let mut seen_assigns: Vec<String> = Vec::new();
        let mut seen_defaults: Vec<DeviceClass> = Vec::new();
        // Profiles first so assignments validate against them.
        for pass in 0..2 {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let is_profile = line.starts_with("color.profile.");
                if (pass == 0) != is_profile {
                    continue;
                }
                let ok = (|| {
                    let (key, value) = line.split_once('=')?;
                    if let Some(file) = key.strip_prefix("color.profile.") {
                        let (class, desc) = value.split_once(':')?;
                        s.install(IccProfile {
                            file: file.to_string(),
                            description: unesc(desc),
                            class: DeviceClass::from_slug(class)?,
                        })
                        .ok()?;
                    } else if let Some(device) = key.strip_prefix("color.assign.") {
                        let (class, file) = value.split_once(':')?;
                        let device = unesc(device);
                        if seen_assigns.contains(&device) {
                            return None;
                        }
                        s.assign(&device, DeviceClass::from_slug(class)?, file)
                            .ok()?;
                        seen_assigns.push(device);
                    } else if let Some(class) = key.strip_prefix("color.default.") {
                        let class = DeviceClass::from_slug(class)?;
                        if seen_defaults.contains(&class) {
                            return None;
                        }
                        s.set_class_default(class, value).ok()?;
                        seen_defaults.push(class);
                    } else if key == "color.intent" {
                        if seen_intent {
                            return None;
                        }
                        s.intent = RenderingIntent::from_slug(value)?;
                        seen_intent = true;
                    } else {
                        return None;
                    }
                    Some(())
                })();
                if ok.is_none() {
                    skipped += 1;
                }
            }
        }
        Ok((s, skipped))
    }
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('.', "%2E")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%2E", ".")
        .replace("%25", "%")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: file.trim_end_matches(".icc").into(),
            class,
        }
    }

    #[test]
    fn assignment_class_rules_and_defaults() {
        let mut s = ColorSettings::default();
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        s.install(profile("CMYK.icc", DeviceClass::Printer))
            .unwrap();
        assert!(matches!(
            s.assign("Monitor 1", DeviceClass::Display, "CMYK.icc"),
            Err(ColorError::ClassMismatch { .. })
        ));
        assert!(matches!(
            s.assign("Monitor 1", DeviceClass::Display, "nope.icc"),
            Err(ColorError::UnknownProfile(_))
        ));
        s.set_class_default(DeviceClass::Display, "sRGB.icc")
            .unwrap();
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            Some("sRGB.icc")
        );
        s.assign("Monitor 1", DeviceClass::Display, "sRGB.icc")
            .unwrap();
        // Removing the profile clears assignment and default.
        s.remove("sRGB.icc").unwrap();
        assert_eq!(s.effective_profile("Monitor 1", DeviceClass::Display), None);
        assert!(matches!(
            s.install(profile("evil.exe", DeviceClass::Display)),
            Err(ColorError::InvalidName(_))
        ));
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = ColorSettings::default();
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        s.assign("DELL U2723QE", DeviceClass::Display, "sRGB.icc")
            .unwrap();
        s.intent = RenderingIntent::Perceptual;
        let (parsed, skipped) = ColorSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, s);
        let (_, skipped) =
            ColorSettings::from_text("color.intent=wat\ngarbage\ncolor.profile.x.icc=display:X")
                .unwrap();
        assert_eq!(skipped, 2);
        assert!(ColorSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl ColorSettings {
    /// Native Settings rows. The intent id matches the
    /// serialized text key; profile/assignment rows state the
    /// device class so a mismatched assignment is visible.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_choice, row_info};
        let mut rows = vec![
            row_choice(
                "color.intent",
                "Rendering intent",
                "How out-of-gamut colors are mapped; stored preference",
                &[
                    ("perceptual", "Perceptual"),
                    ("relative", "Relative colorimetric"),
                    ("saturation", "Saturation"),
                    ("absolute", "Absolute colorimetric"),
                ],
                self.intent.slug(),
            ),
            row_info(
                "color.profile_count",
                "Installed profiles",
                "ICC profiles available for assignment",
                format!("{} profiles", self.profiles.len()),
            ),
        ];
        for (device, class, file) in self.assignments.iter().take(32) {
            rows.push(row_info(
                &format!("color.assignment.{device}"),
                device,
                class.label(),
                file.clone(),
            ));
        }
        for (class, file) in self.class_defaults.iter().take(16) {
            rows.push(row_info(
                &format!("color.default.{}", class.slug()),
                &format!("{} default", class.label()),
                "Profile used for new devices of this class",
                file.clone(),
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key_and_intent_options() {
        let rows = ColorSettings::default().rows();
        let intent = rows.iter().find(|r| r.id == "color.intent").unwrap();
        match &intent.kind {
            crate::settings::RowKind::Choice { options, .. } => {
                assert_eq!(options.len(), 4);
            }
            other => panic!("intent must be a choice, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: "d".into(),
            class,
        }
    }
    #[test]
    fn proof7_failed_assign_keeps_prior_assignment() {
        let mut s = ColorSettings::default();
        s.install(profile("a.icc", DeviceClass::Display)).unwrap();
        // Forge a full assignment table including our device, so
        // the capacity check fires after the retain() removal.
        for i in 0..MAX_DEVICES {
            s.assignments
                .push((format!("dev{i}"), DeviceClass::Display, "a.icc".into()));
        }
        s.assignments
            .push(("mine".into(), DeviceClass::Display, "a.icc".into()));
        let before = s.assignments.clone();
        assert!(s.assign("mine", DeviceClass::Display, "a.icc").is_err());
        assert_eq!(s.assignments, before, "failed assign destroyed prior state");
    }
    #[test]
    fn proof7_effective_profile_respects_device_class() {
        let mut s = ColorSettings::default();
        s.install(profile("disp.icc", DeviceClass::Display))
            .unwrap();
        s.assign("Monitor 1", DeviceClass::Display, "disp.icc")
            .unwrap();
        // Same device id queried as a printer must not inherit a
        // display profile (class mismatch by the back door).
        assert_eq!(s.effective_profile("Monitor 1", DeviceClass::Printer), None);
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            Some("disp.icc")
        );
    }
    #[test]
    fn proof7_profile_file_with_equals_round_trips_or_rejected() {
        let mut s = ColorSettings::default();
        // '=' in the file name breaks the key=value text format;
        // install must refuse it rather than emit unparseable text.
        assert!(s.install(profile("a=b.icc", DeviceClass::Display)).is_err());
        assert!(s.install(profile("a:b.icc", DeviceClass::Display)).is_err());
        // Case-insensitive duplicate: same file on a
        // case-insensitive filesystem, ambiguous assignment.
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        assert!(s
            .install(profile("SRGB.ICC", DeviceClass::Printer))
            .is_err());
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_forged_assignment_and_default_revalidated_at_use() {
        let mut s = ColorSettings::default();
        s.install(IccProfile {
            file: "CMYK.icc".into(),
            description: "CMYK".into(),
            class: DeviceClass::Printer,
        })
        .unwrap();
        // Forged pub-field state bypassing assign()'s checks.
        s.assignments
            .push(("Monitor 1".into(), DeviceClass::Display, "CMYK.icc".into()));
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "printer profile served for display"
        );
        s.assignments.clear();
        s.class_defaults
            .push((DeviceClass::Display, "missing.icc".into()));
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "missing default profile served"
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    // Same shape as the `tests` module helper (private there).
    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: file.trim_end_matches(".icc").into(),
            class,
        }
    }

    #[test]
    fn proof17_duplicate_intent_assign_first_wins_and_remove_case_insensitive() {
        // Duplicate color.intent / color.assign lines: first
        // wins and later copies are counted, instead of the
        // second line silently re-pointing the device/intent.
        let (s, skipped) = ColorSettings::from_text(
            "color.profile.sRGB.icc=display:sRGB\n\
             color.profile.Adobe.icc=display:Adobe\n\
             color.intent=perceptual\n\
             color.intent=saturation\n\
             color.assign.Monitor 1=display:sRGB.icc\n\
             color.assign.Monitor 1=display:Adobe.icc\n",
        )
        .unwrap();
        assert_eq!(
            s.intent,
            RenderingIntent::Perceptual,
            "duplicate intent last-won"
        );
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            Some("sRGB.icc"),
            "duplicate assign last-won"
        );
        assert!(skipped >= 1, "duplicates not counted: {skipped}");
        // Install already treats file names case-insensitively;
        // remove must find the same profile under another case
        // (and clear assignments pointing at it).
        let mut s = ColorSettings::default();
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        s.assign("Monitor 1", DeviceClass::Display, "sRGB.icc")
            .unwrap();
        s.remove("SRGB.ICC")
            .expect("remove missed installed profile on case");
        assert!(s.profiles.is_empty(), "profile not removed");
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "assignment survived profile removal"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_color_to_text_forged_assignment_cannot_inject_line() {
        let mut s = ColorSettings::default();
        s.install(IccProfile {
            file: "Adobe.icc".into(),
            description: "d".into(),
            class: DeviceClass::Display,
        })
        .unwrap();
        s.assignments.push((
            "Monitor 1".into(),
            DeviceClass::Display,
            "missing.icc\ncolor.assign.Monitor 1=display:Adobe.icc".into(),
        ));
        assert_eq!(s.effective_profile("Monitor 1", DeviceClass::Display), None);
        let (back, _) = ColorSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(
            back.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "round-trip granted injected assignment"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: "d".into(),
            class,
        }
    }
    #[test]
    fn proof24_duplicate_profile_identity_ambiguous_and_spoof_refused() {
        let mut s = ColorSettings::default();
        s.profiles = vec![
            proof24_profile("sRGB.icc", DeviceClass::Display),
            proof24_profile("sRGB.icc", DeviceClass::Printer),
        ];
        s.assignments = vec![("mon".into(), DeviceClass::Display, "sRGB.icc".into())];
        assert_eq!(
            s.effective_profile("mon", DeviceClass::Display),
            None,
            "ambiguous profile served"
        );
        assert!(s
            .install(proof24_profile("sRGB\u{202e}icc.icc", DeviceClass::Display))
            .is_err());
        let mut s = ColorSettings::default();
        s.install(proof24_profile("ok.icc", DeviceClass::Display))
            .unwrap();
        assert!(
            s.assign("mon\u{202e}", DeviceClass::Display, "ok.icc")
                .is_err(),
            "spoof device accepted"
        );
    }
}
