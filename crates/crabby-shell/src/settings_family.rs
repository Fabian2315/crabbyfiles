//! Settings complete-OS depth: Family Safety — local-only
//! child profile model.
//!
//! The classic Family Safety applet manages child accounts,
//! screen-time limits, bedtime windows, allowed apps, blocked
//! web categories, and activity reporting. This module is the
//! pure model: child profiles and their limits, validation,
//! remaining-time and bedtime helpers, and bounded text
//! serialization. It performs no I/O, has no cloud account,
//! and never probes usage or enforces anything — the settings
//! backend supplies real usage figures, applies limits, and
//! stores activity locally; the model never invents state
//! about what a child actually did.

pub const MAX_CHILDREN: usize = 16;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_ALLOWED_APPS: usize = 64;
pub const MAX_BLOCKED_CATEGORIES: usize = 32;
pub const MAX_ENTRY_LEN: usize = 96;
/// A daily limit cannot exceed the minutes in a day.
pub const MAX_SCREEN_TIME_MINS: u32 = 24 * 60;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgeBand {
    Under13,
    Teen,
}

impl AgeBand {
    pub fn slug(self) -> &'static str {
        match self {
            AgeBand::Under13 => "under-13",
            AgeBand::Teen => "teen",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AgeBand::Under13 => "Under 13",
            AgeBand::Teen => "Teen",
        }
    }
    pub fn from_slug(s: &str) -> Option<AgeBand> {
        match s {
            "under-13" => Some(AgeBand::Under13),
            "teen" => Some(AgeBand::Teen),
            _ => None,
        }
    }
}

/// A daily bedtime window in whole hours, `[start, end)`.
/// `start > end` wraps past midnight (21 to 7 is the usual
/// case); `start == end` is an empty window that never
/// matches, not a full day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BedtimeWindow {
    pub start_hour: u8,
    pub end_hour: u8,
}

impl BedtimeWindow {
    pub fn new(start_hour: u8, end_hour: u8) -> Result<BedtimeWindow, FamilyError> {
        let window = BedtimeWindow {
            start_hour,
            end_hour,
        };
        window.validate()?;
        Ok(window)
    }

    pub fn validate(&self) -> Result<(), FamilyError> {
        if self.start_hour > 23 {
            return Err(FamilyError::InvalidHour(self.start_hour));
        }
        if self.end_hour > 23 {
            return Err(FamilyError::InvalidHour(self.end_hour));
        }
        Ok(())
    }

    /// Whether `hour` (0..=23) falls inside the window,
    /// handling the overnight wrap. An out-of-range hour is
    /// never inside.
    pub fn is_within(&self, hour: u8) -> bool {
        // Forged invalid hours never match (proof24): the
        // wrap branch made {200,201} always-bedtime.
        if hour > 23
            || self.start_hour > 23
            || self.end_hour > 23
            || self.start_hour == self.end_hour
        {
            return false;
        }
        if self.start_hour < self.end_hour {
            hour >= self.start_hour && hour < self.end_hour
        } else {
            hour >= self.start_hour || hour < self.end_hour
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FamilyError {
    InvalidName(String),
    InvalidHour(u8),
    InvalidScreenTime(u32),
    InvalidEntry(String),
    DuplicateEntry(String),
    DuplicateChild(String),
    UnknownChild(String),
    TooManyChildren,
    ListFull(&'static str),
    TextTooLong(usize),
}

impl std::fmt::Display for FamilyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FamilyError::InvalidName(n) => write!(f, "invalid child name: {n:?}"),
            FamilyError::InvalidHour(h) => write!(f, "invalid hour: {h} (0..=23)"),
            FamilyError::InvalidScreenTime(m) => {
                write!(
                    f,
                    "invalid screen-time limit: {m} minutes (0..={MAX_SCREEN_TIME_MINS})"
                )
            }
            FamilyError::InvalidEntry(e) => write!(f, "invalid list entry: {e:?}"),
            FamilyError::DuplicateEntry(e) => write!(f, "duplicate list entry: {e}"),
            FamilyError::DuplicateChild(n) => write!(f, "child already exists: {n}"),
            FamilyError::UnknownChild(n) => write!(f, "no such child: {n}"),
            FamilyError::TooManyChildren => {
                write!(f, "family settings hold at most {MAX_CHILDREN} children")
            }
            FamilyError::ListFull(what) => write!(f, "{what} list is full"),
            FamilyError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for FamilyError {}

/// Unicode format/bidi characters: a blocked category or
/// child name carrying one renders as a different string
/// than the one matched, so the restriction never fires
/// (proof19).
pub(crate) fn is_format_spoof(c: char) -> bool {
    // Bundle-wide set (proof24): U+034F, interlinear
    // annotation and tag characters included.
    crate::settings_bundle::is_bidi_or_zero_width(c)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .chars()
            .all(|c| !c.is_control() && !is_format_spoof(c) && c != '=' && c != ':')
        && !name.starts_with(' ')
        && !name.ends_with(' ')
}

fn valid_entry(entry: &str) -> bool {
    !entry.is_empty()
        && entry.len() <= MAX_ENTRY_LEN
        && entry
            .chars()
            .all(|c| !c.is_control() && !is_format_spoof(c))
        && !entry.starts_with(' ')
        && !entry.ends_with(' ')
}

fn validate_list(list: &[String], cap: usize, what: &'static str) -> Result<(), FamilyError> {
    if list.len() > cap {
        return Err(FamilyError::ListFull(what));
    }
    for (i, entry) in list.iter().enumerate() {
        if !valid_entry(entry) {
            return Err(FamilyError::InvalidEntry(entry.clone()));
        }
        if list[..i].contains(entry) {
            return Err(FamilyError::DuplicateEntry(entry.clone()));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildProfile {
    pub name: String,
    pub age_band: AgeBand,
    /// Daily screen-time limit in minutes; `None` is
    /// unlimited. Usage itself is supplied by the backend.
    pub screen_time_daily_limit_mins: Option<u32>,
    pub bedtime: Option<BedtimeWindow>,
    /// Apps the child may use. The model records the list;
    /// whether an empty list means "all" or "none" is an
    /// enforcement decision for the backend, not invented
    /// here.
    pub allowed_apps: Vec<String>,
    pub blocked_categories: Vec<String>,
    pub web_filter_enabled: bool,
    pub activity_reporting: bool,
}

impl ChildProfile {
    /// A new profile with the safe defaults: web filter and
    /// local activity reporting on, no limits set yet.
    pub fn new(name: &str, age_band: AgeBand) -> Result<ChildProfile, FamilyError> {
        let child = ChildProfile {
            name: name.to_string(),
            age_band,
            screen_time_daily_limit_mins: None,
            bedtime: None,
            allowed_apps: Vec::new(),
            blocked_categories: Vec::new(),
            web_filter_enabled: true,
            activity_reporting: true,
        };
        child.validate()?;
        Ok(child)
    }

    pub fn validate(&self) -> Result<(), FamilyError> {
        if !valid_name(&self.name) {
            return Err(FamilyError::InvalidName(self.name.clone()));
        }
        if let Some(limit) = self.screen_time_daily_limit_mins {
            if limit > MAX_SCREEN_TIME_MINS {
                return Err(FamilyError::InvalidScreenTime(limit));
            }
        }
        if let Some(bedtime) = self.bedtime {
            bedtime.validate()?;
        }
        validate_list(&self.allowed_apps, MAX_ALLOWED_APPS, "allowed apps")?;
        validate_list(
            &self.blocked_categories,
            MAX_BLOCKED_CATEGORIES,
            "blocked categories",
        )?;
        Ok(())
    }

    /// Minutes left today given backend-supplied usage;
    /// `None` when no daily limit is set. Never negative:
    /// over-limit usage reports zero remaining.
    pub fn remaining_minutes(&self, used_mins: u32) -> Option<u32> {
        self.screen_time_daily_limit_mins
            .map(|limit| limit.min(MAX_SCREEN_TIME_MINS).saturating_sub(used_mins))
    }

    /// Whether `hour` (0..=23) is inside this child's
    /// bedtime window; `false` when no bedtime is set.
    pub fn is_within_bedtime(&self, hour: u8) -> bool {
        self.bedtime.map(|b| b.is_within(hour)).unwrap_or(false)
    }

    pub fn is_category_blocked(&self, category: &str) -> bool {
        // Case-insensitive: a category recorded as "Gambling"
        // still blocks the lowercase spelling a store/backend
        // reports (a case miss would unblock it).
        // Spoof chars stripped both sides (proof24):
        // "gambling\u{034f}" is gambling.
        let strip = |s: &str| -> String {
            s.chars()
                .filter(|c| !is_format_spoof(*c))
                .collect::<String>()
                .trim()
                .to_lowercase()
        };
        let category = strip(category);
        !category.is_empty() && self.blocked_categories.iter().any(|c| strip(c) == category)
    }

    /// Whether `app` may launch for this child. An empty
    /// allowed-apps list is documented as *unrestricted*
    /// (no allowlist recorded); a non-empty list is an
    /// exact-match allowlist and everything else is refused.
    pub fn is_app_allowed(&self, app: &str) -> bool {
        self.allowed_apps.is_empty() || self.allowed_apps.iter().any(|a| a == app)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilySettings {
    pub children: Vec<ChildProfile>,
    pub require_parent_approval_for_purchases: bool,
}

impl Default for FamilySettings {
    fn default() -> Self {
        FamilySettings {
            children: Vec::new(),
            require_parent_approval_for_purchases: true,
        }
    }
}

impl FamilySettings {
    pub fn validate(&self) -> Result<(), FamilyError> {
        if self.children.len() > MAX_CHILDREN {
            return Err(FamilyError::TooManyChildren);
        }
        for (i, child) in self.children.iter().enumerate() {
            child.validate()?;
            if self.children[..i]
                .iter()
                .any(|c| c.name.to_lowercase() == child.name.to_lowercase())
            {
                return Err(FamilyError::DuplicateChild(child.name.clone()));
            }
        }
        Ok(())
    }

    /// Child names are unique case-insensitively, so "Sam"
    /// and "sam" cannot become two confusing profiles.
    pub fn add_child(&mut self, child: ChildProfile) -> Result<(), FamilyError> {
        child.validate()?;
        if self
            .children
            .iter()
            .any(|c| c.name.to_lowercase() == child.name.to_lowercase())
        {
            return Err(FamilyError::DuplicateChild(child.name));
        }
        if self.children.len() >= MAX_CHILDREN {
            return Err(FamilyError::TooManyChildren);
        }
        self.children.push(child);
        Ok(())
    }

    pub fn remove_child(&mut self, name: &str) -> Result<ChildProfile, FamilyError> {
        // Lookup matches uniqueness: names are unique
        // case-insensitively, so lookup is too — an exact-case
        // miss read as "no profile" for a limited child.
        let idx = self
            .children
            .iter()
            .position(|c| c.name.to_lowercase() == name.to_lowercase())
            .ok_or_else(|| FamilyError::UnknownChild(name.into()))?;
        Ok(self.children.remove(idx))
    }

    pub fn child(&self, name: &str) -> Option<&ChildProfile> {
        self.children
            .iter()
            .find(|c| c.name.to_lowercase() == name.to_lowercase())
    }

    /// Minutes left today for the named child given
    /// backend-supplied usage; the inner `None` means the
    /// child has no daily limit.
    pub fn remaining_minutes(
        &self,
        name: &str,
        used_mins: u32,
    ) -> Result<Option<u32>, FamilyError> {
        let child = self
            .child(name)
            .ok_or_else(|| FamilyError::UnknownChild(name.into()))?;
        Ok(child.remaining_minutes(used_mins))
    }

    /// Bounded by the caps above: the largest valid settings
    /// serialize well under `MAX_TEXT_BYTES`.
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "family.require_parent_approval_for_purchases={}",
            self.require_parent_approval_for_purchases
        )];
        for child in &self.children {
            let limit = child
                .screen_time_daily_limit_mins
                .map(|m| m.to_string())
                .unwrap_or_else(|| "-".into());
            let bedtime = child
                .bedtime
                .map(|b| format!("{}-{}", b.start_hour, b.end_hour))
                .unwrap_or_else(|| "-".into());
            let allowed = child
                .allowed_apps
                .iter()
                .map(|a| esc(a))
                .collect::<Vec<_>>()
                .join(";");
            let blocked = child
                .blocked_categories
                .iter()
                .map(|c| esc(c))
                .collect::<Vec<_>>()
                .join(";");
            lines.push(format!(
                "family.child={}:{}:{}:{}:{}:{}:{}:{}",
                esc(&child.name),
                child.age_band.slug(),
                limit,
                bedtime,
                child.web_filter_enabled,
                child.activity_reporting,
                allowed,
                blocked
            ));
        }
        lines.join("\n")
    }

    pub fn from_text(text: &str) -> Result<(FamilySettings, usize), FamilyError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(FamilyError::TextTooLong(text.len()));
        }
        let mut settings = FamilySettings::default();
        let mut skipped = 0usize;
        // Duplicate approval scalar: first valid wins, later
        // copies counted (an appended line must not turn
        // parent approval off).
        let mut seen_approval = false;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                match key {
                    "family.require_parent_approval_for_purchases" => {
                        if seen_approval {
                            return None;
                        }
                        settings.require_parent_approval_for_purchases = parse_bool(value)?;
                        seen_approval = true;
                        Some(())
                    }
                    "family.child" => {
                        let parts: Vec<&str> = value.split(':').collect();
                        if parts.len() != 8 {
                            return None;
                        }
                        let bedtime = if parts[3] == "-" {
                            None
                        } else {
                            let (start, end) = parts[3].split_once('-')?;
                            Some(BedtimeWindow::new(start.parse().ok()?, end.parse().ok()?).ok()?)
                        };
                        let child = ChildProfile {
                            name: unesc(parts[0]),
                            age_band: AgeBand::from_slug(parts[1])?,
                            screen_time_daily_limit_mins: if parts[2] == "-" {
                                None
                            } else {
                                Some(parts[2].parse().ok()?)
                            },
                            bedtime,
                            allowed_apps: parse_list(parts[6]),
                            blocked_categories: parse_list(parts[7]),
                            web_filter_enabled: parse_bool(parts[4])?,
                            activity_reporting: parse_bool(parts[5])?,
                        };
                        settings.add_child(child).ok()?;
                        Some(())
                    }
                    _ => None,
                }
            })();
            if ok.is_none() {
                skipped += 1;
            }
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

fn parse_list(s: &str) -> Vec<String> {
    if s.is_empty() {
        Vec::new()
    } else {
        s.split(';').map(unesc).collect()
    }
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace(';', "%3B")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3B", ";")
        .replace("%3A", ":")
        .replace("%25", "%")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(name: &str) -> ChildProfile {
        ChildProfile::new(name, AgeBand::Under13).unwrap()
    }

    #[test]
    fn defaults_are_safe() {
        let settings = FamilySettings::default();
        assert!(settings.children.is_empty());
        assert!(settings.require_parent_approval_for_purchases);
        let c = child("Sam");
        assert!(c.web_filter_enabled);
        assert!(c.activity_reporting);
        assert_eq!(c.screen_time_daily_limit_mins, None);
        assert_eq!(c.bedtime, None);
        assert_eq!(
            AgeBand::from_slug(AgeBand::Teen.slug()),
            Some(AgeBand::Teen)
        );
        assert_eq!(AgeBand::from_slug("adult"), None);
    }

    #[test]
    fn validation_refusals() {
        assert!(matches!(
            ChildProfile::new("", AgeBand::Teen),
            Err(FamilyError::InvalidName(_))
        ));
        assert!(matches!(
            ChildProfile::new(&"x".repeat(MAX_NAME_LEN + 1), AgeBand::Teen),
            Err(FamilyError::InvalidName(_))
        ));
        assert!(matches!(
            BedtimeWindow::new(24, 7),
            Err(FamilyError::InvalidHour(24))
        ));
        assert!(matches!(
            BedtimeWindow::new(21, 24),
            Err(FamilyError::InvalidHour(24))
        ));
        let mut settings = FamilySettings::default();
        settings.add_child(child("Sam")).unwrap();
        assert!(matches!(
            settings.add_child(child("sam")),
            Err(FamilyError::DuplicateChild(_))
        ));
        assert!(matches!(
            settings.remove_child("Jo"),
            Err(FamilyError::UnknownChild(_))
        ));
        let mut over = child("Jo");
        over.screen_time_daily_limit_mins = Some(MAX_SCREEN_TIME_MINS + 1);
        assert!(matches!(
            settings.add_child(over),
            Err(FamilyError::InvalidScreenTime(_))
        ));
        let mut dup = child("Jo");
        dup.allowed_apps = vec!["Paint".into(), "Paint".into()];
        assert!(matches!(
            settings.add_child(dup),
            Err(FamilyError::DuplicateEntry(_))
        ));
        let mut many = child("Jo");
        many.blocked_categories = (0..=MAX_BLOCKED_CATEGORIES)
            .map(|i| format!("cat{i}"))
            .collect();
        assert!(matches!(
            settings.add_child(many),
            Err(FamilyError::ListFull(_))
        ));
    }

    #[test]
    fn bedtime_wrap_and_remaining_minutes() {
        let mut c = child("Sam");
        c.bedtime = Some(BedtimeWindow::new(21, 7).unwrap());
        assert!(c.is_within_bedtime(21));
        assert!(c.is_within_bedtime(23));
        assert!(c.is_within_bedtime(0));
        assert!(c.is_within_bedtime(6));
        assert!(!c.is_within_bedtime(7));
        assert!(!c.is_within_bedtime(12));
        assert!(!c.is_within_bedtime(20));
        assert!(!c.is_within_bedtime(24));
        let nap = BedtimeWindow::new(13, 15).unwrap();
        assert!(nap.is_within(14));
        assert!(!nap.is_within(15));
        assert!(!BedtimeWindow::new(21, 21).unwrap().is_within(21));

        assert_eq!(c.remaining_minutes(30), None);
        c.screen_time_daily_limit_mins = Some(120);
        assert_eq!(c.remaining_minutes(45), Some(75));
        assert_eq!(c.remaining_minutes(200), Some(0));
        let mut settings = FamilySettings::default();
        settings.add_child(c).unwrap();
        assert_eq!(settings.remaining_minutes("Sam", 45).unwrap(), Some(75));
        assert!(settings.remaining_minutes("Jo", 0).is_err());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut settings = FamilySettings::default();
        let mut c = child("Sam");
        c.screen_time_daily_limit_mins = Some(120);
        c.bedtime = Some(BedtimeWindow::new(21, 7).unwrap());
        c.allowed_apps = vec!["Paint".into(), "Reader: Kids".into()];
        c.blocked_categories = vec!["gambling".into()];
        settings.add_child(c).unwrap();
        settings
            .add_child(ChildProfile::new("Jo", AgeBand::Teen).unwrap())
            .unwrap();
        let (parsed, skipped) = FamilySettings::from_text(&settings.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, settings);
        let (parsed, skipped) =
            FamilySettings::from_text("family.child=Sam:under-13:-:-:true:true::\ngarbage")
                .unwrap();
        assert_eq!(parsed.children.len(), 1);
        assert_eq!(skipped, 1);
        assert!(FamilySettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl FamilySettings {
    /// Native Settings rows. The approval id matches the
    /// serialized text key. Family settings are local-only:
    /// no account, no sync, no telemetry.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let mut rows = vec![
            row_toggle(
                "family.require_parent_approval_for_purchases",
                "Parent approval for purchases",
                "Ask a parent before a child profile can buy anything; local-only, stored preference",
                self.require_parent_approval_for_purchases,
            ),
            row_info(
                "family.child_count",
                "Child profiles",
                "Local profiles with screen-time and bedtime limits",
                format!("{} profiles", self.children.len()),
            ),
        ];
        for child in self.children.iter().take(16) {
            let limit = child
                .screen_time_daily_limit_mins
                .map(|m| format!("{m} min/day"))
                .unwrap_or_else(|| "Unlimited".into());
            rows.push(row_info(
                &format!("family.child.{}", child.name),
                &child.name,
                child.age_band.label(),
                limit,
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
        let rows = FamilySettings::default().rows();
        assert!(rows
            .iter()
            .any(|r| r.id == "family.require_parent_approval_for_purchases"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn allowed_apps_empty_unrestricted_nonempty_allowlist() {
        let mut kid = ChildProfile::new("Kid", AgeBand::Under13).unwrap();
        assert!(kid.is_app_allowed("Anything"));
        kid.allowed_apps = vec!["Paint".into(), "Reader".into()];
        assert!(kid.is_app_allowed("Paint"));
        assert!(!kid.is_app_allowed("Browser"));
        assert!(!kid.is_app_allowed("paint"), "exact match only");
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_child_lookup_case_insensitive_like_uniqueness() {
        let mut f = FamilySettings::default();
        let mut sam = ChildProfile::new("Sam", AgeBand::Teen).unwrap();
        sam.screen_time_daily_limit_mins = Some(60);
        f.add_child(sam).unwrap();
        assert!(f.child("sam").is_some());
        assert_eq!(f.remaining_minutes("sam", 15).unwrap(), Some(45));
        assert!(f.remove_child("SAM").is_ok());
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_duplicate_approval_first_wins_and_blocked_category_case() {
        // Duplicate approval lines: first wins and the later
        // copy is counted, instead of a second line silently
        // turning parent approval off.
        let (s, skipped) = FamilySettings::from_text(
            "family.require_parent_approval_for_purchases=true\n\
             family.require_parent_approval_for_purchases=false\n",
        )
        .unwrap();
        assert!(
            s.require_parent_approval_for_purchases,
            "duplicate approval line last-won"
        );
        assert!(skipped >= 1, "duplicate approval not counted: {skipped}");
        // Blocked-category matching is case-insensitive: a
        // category recorded as "Gambling" still blocks the
        // lowercase spelling a store/backend reports.
        let mut child = ChildProfile::new("Sam", AgeBand::Under13).unwrap();
        child.blocked_categories = vec!["Gambling".into()];
        assert!(
            child.is_category_blocked("gambling"),
            "blocked category missed on case"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_bidi_format_char_in_blocked_category_rejected() {
        // A bidi override in a blocked category passed
        // validation and then never matched, so the stored
        // restriction silently never fired.
        let mut child = ChildProfile::new("Kid", AgeBand::Teen).unwrap();
        child.blocked_categories = vec!["gambling\u{202e}".into()];
        assert!(child.validate().is_err(), "bidi category validated");
        child.blocked_categories = vec!["gambling".into()];
        child.name = "Kid\u{200b}".into();
        assert!(child.validate().is_err(), "zero-width name validated");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_forged_bedtime_limit_and_spoof_names_fail_closed() {
        let mut c = ChildProfile::new("Sam", AgeBand::Under13).unwrap();
        c.bedtime = Some(BedtimeWindow {
            start_hour: 200,
            end_hour: 201,
        });
        assert!(!c.is_within_bedtime(12), "invalid window always blocks");
        c.screen_time_daily_limit_mins = Some(u32::MAX);
        assert_eq!(c.remaining_minutes(0), Some(MAX_SCREEN_TIME_MINS));
        assert!(
            ChildProfile::new("Sam\u{034f}", AgeBand::Under13).is_err(),
            "U+034F name accepted"
        );
        assert!(
            ChildProfile::new("Sam\u{fff9}", AgeBand::Under13).is_err(),
            "U+FFF9 name accepted"
        );
        let mut c = ChildProfile::new("Sam", AgeBand::Under13).unwrap();
        c.blocked_categories = vec!["gambling".into()];
        assert!(
            c.is_category_blocked("gambling\u{034f}"),
            "spoofed category bypassed block"
        );
        assert!(c.is_category_blocked("gambling\u{fff9}"));
    }
}
