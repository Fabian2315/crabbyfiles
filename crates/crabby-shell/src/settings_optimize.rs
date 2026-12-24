//! Settings complete-OS depth: Defragment and Optimize Drives
//! model.
//!
//! The classic `dfrgui.exe` surface as a pure model: which
//! action (if any) is appropriate per drive media kind, the
//! optimization schedule, due computation, and run history.
//! Honesty rules are the point: SSDs get TRIM, never defrag;
//! spinning disks get defrag; removable/network/unknown media
//! get no automatic action with the reason stated. The model
//! plans; the integrator runs the actual trim/defrag through
//! the privileged helper and reports results back into history.
//! Dates are days since 1970-01-01 (the scheduler module owns
//! civil-date conversion).

pub const MAX_DRIVES: usize = 64;
pub const MAX_HISTORY: usize = 128;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Drive ids are mount points / volume ids; labels are
/// display names. Both are length- and control-bounded so a
/// hostile state file cannot smuggle terminal escapes or
/// unbounded strings into rows/unit text.
pub const MAX_DRIVE_ID_LEN: usize = 512;
pub const MAX_DRIVE_LABEL_LEN: usize = 128;

pub fn valid_drive_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_DRIVE_ID_LEN && !id.chars().any(|c| c.is_control())
}

pub fn valid_drive_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_DRIVE_LABEL_LEN
        && !label.chars().any(|c| c.is_control())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    Ssd,
    Hdd,
    Removable,
    Network,
    Unknown,
}

impl MediaKind {
    pub fn slug(self) -> &'static str {
        match self {
            MediaKind::Ssd => "ssd",
            MediaKind::Hdd => "hdd",
            MediaKind::Removable => "removable",
            MediaKind::Network => "network",
            MediaKind::Unknown => "unknown",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            MediaKind::Ssd => "Solid state drive",
            MediaKind::Hdd => "Hard disk drive",
            MediaKind::Removable => "Removable drive",
            MediaKind::Network => "Network drive",
            MediaKind::Unknown => "Unknown media",
        }
    }
    pub fn from_slug(s: &str) -> Option<MediaKind> {
        match s {
            "ssd" => Some(MediaKind::Ssd),
            "hdd" => Some(MediaKind::Hdd),
            "removable" => Some(MediaKind::Removable),
            "network" => Some(MediaKind::Network),
            "unknown" => Some(MediaKind::Unknown),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptimizeAction {
    /// SSD: discard unused blocks. Never defragment an SSD.
    Trim,
    /// HDD: consolidate fragmented files.
    Defrag,
    /// No automatic action; reason is user-visible.
    None(&'static str),
}

impl OptimizeAction {
    pub fn label(self) -> &'static str {
        match self {
            OptimizeAction::Trim => "Trim",
            OptimizeAction::Defrag => "Defragment",
            OptimizeAction::None(_) => "No action",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drive {
    /// Mount point or stable volume id.
    pub id: String,
    pub label: String,
    pub media: MediaKind,
    pub size_bytes: u64,
    /// Days since epoch of the last completed optimization.
    pub last_optimized_day: Option<i64>,
    /// Fragmentation percent when analyzed (HDD only); `None`
    /// means not analyzed — never invented.
    pub fragmentation_pct: Option<u8>,
    /// User opted this drive out of scheduled optimization.
    pub excluded: bool,
}

impl Drive {
    pub fn action(&self) -> OptimizeAction {
        match self.media {
            MediaKind::Ssd => OptimizeAction::Trim,
            MediaKind::Hdd => OptimizeAction::Defrag,
            MediaKind::Removable => {
                OptimizeAction::None("removable media is not optimized automatically")
            }
            MediaKind::Network => {
                OptimizeAction::None("network storage is optimized by its server")
            }
            MediaKind::Unknown => {
                OptimizeAction::None("media kind unknown; refusing to guess trim vs defrag")
            }
        }
    }

    /// Whether a manual "Optimize now" may be offered.
    pub fn manual_action(&self) -> OptimizeAction {
        self.action()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cadence {
    Weekly,
    Monthly,
}

impl Cadence {
    pub fn slug(self) -> &'static str {
        match self {
            Cadence::Weekly => "weekly",
            Cadence::Monthly => "monthly",
        }
    }
    pub fn from_slug(s: &str) -> Option<Cadence> {
        match s {
            "weekly" => Some(Cadence::Weekly),
            "monthly" => Some(Cadence::Monthly),
            _ => None,
        }
    }
    pub fn period_days(self) -> i64 {
        match self {
            Cadence::Weekly => 7,
            Cadence::Monthly => 30,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptimizeSchedule {
    pub enabled: bool,
    pub cadence: Cadence,
    /// HDDs below this fragmentation are skipped on schedule
    /// (manual optimize still allowed).
    pub defrag_min_fragmentation_pct: u8,
}

impl Default for OptimizeSchedule {
    fn default() -> Self {
        OptimizeSchedule {
            enabled: true,
            cadence: Cadence::Weekly,
            defrag_min_fragmentation_pct: 5,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DueDecision {
    Due(OptimizeAction),
    NotDue(&'static str),
}

/// Scheduled-optimization decision for one drive on `today`
/// (days since epoch).
fn drive_valid(drive: &Drive) -> bool {
    valid_drive_id(&drive.id)
        && valid_drive_label(&drive.label)
        && drive.size_bytes > 0
        && drive.fragmentation_pct.is_none_or(|p| p <= 100)
        && drive
            .last_optimized_day
            .is_none_or(|d| (-1_000_000..=1_000_000).contains(&d))
}

pub fn due_decision(drive: &Drive, schedule: &OptimizeSchedule, today: i64) -> DueDecision {
    // Revalidate forged public fields (proof24).
    if !drive_valid(drive)
        || schedule.defrag_min_fragmentation_pct > 100
        || !(-1_000_000..=1_000_000).contains(&today)
    {
        return DueDecision::NotDue("drive or schedule data is invalid");
    }
    if !schedule.enabled {
        return DueDecision::NotDue("scheduled optimization is off");
    }
    if drive.excluded {
        return DueDecision::NotDue("drive excluded by user");
    }
    let action = drive.action();
    if let OptimizeAction::None(reason) = action {
        return DueDecision::NotDue(reason);
    }
    if action == OptimizeAction::Defrag {
        if let Some(pct) = drive.fragmentation_pct {
            if pct < schedule.defrag_min_fragmentation_pct {
                return DueDecision::NotDue("fragmentation below threshold");
            }
        }
    }
    match drive.last_optimized_day {
        None => DueDecision::Due(action),
        // A future last-optimized day is a clock/record
        // problem, flagged distinctly instead of being
        // silently read as "optimized recently" forever.
        Some(last) if last > today => {
            DueDecision::NotDue("last optimized day is in the future; check the clock or record")
        }
        Some(last) if today.saturating_sub(last) >= schedule.cadence.period_days() => {
            DueDecision::Due(action)
        }
        Some(_) => DueDecision::NotDue("optimized recently"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub drive_id: String,
    pub day: i64,
    pub action: OptimizeAction,
    pub success: bool,
    /// Bytes trimmed / files moved, as reported by the helper;
    /// `None` when the helper did not report a figure.
    pub bytes_affected: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OptimizeSettings {
    pub schedule: OptimizeSchedule,
    pub drives: Vec<Drive>,
    pub history: Vec<HistoryEntry>,
}

impl OptimizeSettings {
    /// The scheduled plan for `today`: only drives that are due,
    /// with the action each would get.
    pub fn plan(&self, today: i64) -> Vec<(&Drive, OptimizeAction)> {
        let mut seen: Vec<&str> = Vec::new();
        self.drives
            .iter()
            .filter(|d| {
                // Duplicate ids plan once, first wins.
                if seen.contains(&d.id.as_str()) {
                    false
                } else {
                    seen.push(&d.id);
                    true
                }
            })
            .filter_map(|d| match due_decision(d, &self.schedule, today) {
                DueDecision::Due(action) => Some((d, action)),
                DueDecision::NotDue(_) => None,
            })
            .collect()
    }

    pub fn record(&mut self, entry: HistoryEntry) {
        // Entries with an invalid drive id are dropped, not
        // stored: they could never match a drive and would
        // poison the serialized history.
        if !valid_drive_id(&entry.drive_id) || !(-1_000_000..=1_000_000).contains(&entry.day) {
            return;
        }
        if entry.success {
            // All duplicate twins update (proof24).
            for d in self.drives.iter_mut().filter(|d| d.id == entry.drive_id) {
                // Only the media-appropriate action, not stale
                // (proof14): a Defrag/None success on an SSD, or
                // an older entry, rewrote readiness/fragmentation.
                let appropriate =
                    entry.action == d.action() && !matches!(entry.action, OptimizeAction::None(_));
                let fresh = d.last_optimized_day.is_none_or(|last| entry.day >= last);
                if appropriate && fresh {
                    d.last_optimized_day = Some(entry.day);
                    if entry.action == OptimizeAction::Defrag {
                        d.fragmentation_pct = Some(0);
                    }
                }
            }
        }
        self.history.push(entry);
        if self.history.len() > MAX_HISTORY {
            let excess = self.history.len() - MAX_HISTORY;
            self.history.drain(..excess);
        }
    }

    pub fn upsert_drive(&mut self, drive: Drive) -> bool {
        if !valid_drive_id(&drive.id)
            || !valid_drive_label(&drive.label)
            || drive.fragmentation_pct.is_some_and(|p| p > 100)
            // Zero-size is not a drive (proof21): from_text
            // already refused it, upsert/plan did not.
            || drive.size_bytes == 0
            || drive
                .last_optimized_day
                .is_some_and(|d| !(-1_000_000..=1_000_000).contains(&d))
        {
            return false;
        }
        if let Some(d) = self.drives.iter_mut().find(|d| d.id == drive.id) {
            *d = drive;
            return true;
        }
        if self.drives.len() >= MAX_DRIVES {
            return false;
        }
        self.drives.push(drive);
        true
    }

    // -------------------------------------------------- text form

    pub fn to_text(&self) -> String {
        let mut lines = vec![
            format!("optimize.enabled={}", self.schedule.enabled),
            format!("optimize.cadence={}", self.schedule.cadence.slug()),
            format!(
                "optimize.defrag_min_fragmentation_pct={}",
                self.schedule.defrag_min_fragmentation_pct
            ),
        ];
        for d in &self.drives {
            lines.push(format!("drive.{}.media={}", esc_id(&d.id), d.media.slug()));
            lines.push(format!("drive.{}.label={}", esc_id(&d.id), esc(&d.label)));
            lines.push(format!(
                "drive.{}.size_bytes={}",
                esc_id(&d.id),
                d.size_bytes
            ));
            lines.push(format!("drive.{}.excluded={}", esc_id(&d.id), d.excluded));
            if let Some(day) = d.last_optimized_day {
                lines.push(format!("drive.{}.last_optimized_day={day}", esc_id(&d.id)));
            }
            if let Some(pct) = d.fragmentation_pct {
                lines.push(format!("drive.{}.fragmentation_pct={pct}", esc_id(&d.id)));
            }
        }
        // Run history is part of the persisted state; it was
        // previously dropped on every save/load round-trip.
        for (i, h) in self.history.iter().enumerate() {
            let (action, reason) = match h.action {
                OptimizeAction::Trim => ("trim", "-".to_string()),
                OptimizeAction::Defrag => ("defrag", "-".to_string()),
                OptimizeAction::None(r) => ("none", esc(r)),
            };
            lines.push(format!(
                "optimize.history{i}={}:{}:{}:{}:{}:{}",
                esc_id(&h.drive_id),
                h.day,
                action,
                h.success,
                h.bytes_affected
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "-".into()),
                reason
            ));
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is
    /// an error (never silently defaults), invalid booleans/
    /// numbers/enums and unknown lines are skipped-and-
    /// counted, and a drive with any corrupt field is
    /// dropped whole rather than half-guessed.
    pub fn from_text_counted(text: &str) -> Result<(OptimizeSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(format!(
                "optimize settings text is {} bytes (max {MAX_TEXT_BYTES})",
                text.len()
            ));
        }
        let mut s = OptimizeSettings::default();
        let mut skipped = 0usize;
        let mut seen_scalars: Vec<&str> = Vec::new();
        let mut order: Vec<String> = Vec::new();
        let mut fields: Vec<(String, String, String)> = Vec::new();
        let mut history: Vec<(usize, HistoryEntry)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                skipped += 1;
                continue;
            };
            match key {
                // Duplicate schedule scalars: first valid
                // wins and duplicates are counted (proof16),
                // like drive/history fields already were.
                "optimize.enabled" => match parse_bool(value.trim()) {
                    Some(b) if !seen_scalars.contains(&"enabled") => {
                        seen_scalars.push("enabled");
                        s.schedule.enabled = b;
                    }
                    _ => skipped += 1,
                },
                "optimize.cadence" => match Cadence::from_slug(value.trim()) {
                    Some(c) if !seen_scalars.contains(&"cadence") => {
                        seen_scalars.push("cadence");
                        s.schedule.cadence = c;
                    }
                    _ => skipped += 1,
                },
                "optimize.defrag_min_fragmentation_pct" => match value.trim().parse::<u8>() {
                    Ok(n) if n <= 100 && !seen_scalars.contains(&"defrag") => {
                        seen_scalars.push("defrag");
                        s.schedule.defrag_min_fragmentation_pct = n;
                    }
                    _ => skipped += 1,
                },
                _ if key.starts_with("optimize.history") => match parse_history_line(key, value) {
                    Some(entry) => history.push(entry),
                    None => skipped += 1,
                },
                _ => {
                    let parsed = key.strip_prefix("drive.").and_then(|rest| {
                        rest.rsplit_once('.')
                            .map(|(id, field)| (unesc(id), field.to_string(), unesc(value)))
                    });
                    match parsed {
                        Some((id, field, v))
                            if matches!(
                                field.as_str(),
                                "media"
                                    | "label"
                                    | "size_bytes"
                                    | "excluded"
                                    | "last_optimized_day"
                                    | "fragmentation_pct"
                            ) && !fields.iter().any(|(i, f, _)| *i == id && *f == field) =>
                        {
                            if !order.contains(&id) {
                                order.push(id.clone());
                            }
                            fields.push((id, field, v));
                        }
                        _ => skipped += 1,
                    }
                }
            }
        }
        for id in order {
            let get = |field: &str| {
                fields
                    .iter()
                    .find(|(i, f, _)| *i == id && f == field)
                    .map(|(_, _, v)| v.clone())
            };
            let drive = (|| {
                let media = MediaKind::from_slug(&get("media")?)?;
                // media+label+size_bytes+excluded are the
                // record: a partial drive must not be guessed
                // into a due TRIM/defrag target with invented
                // label/size/exclusion.
                let label = get("label")?;
                if label.is_empty() || label.chars().count() > MAX_DRIVE_LABEL_LEN {
                    return None;
                }
                let size_bytes: u64 = get("size_bytes")?.parse().ok()?;
                if size_bytes == 0 {
                    return None;
                }
                let last_optimized_day = match get("last_optimized_day") {
                    Some(v) => Some(v.parse::<i64>().ok()?),
                    None => None,
                };
                let fragmentation_pct = match get("fragmentation_pct") {
                    Some(v) => {
                        let n = v.parse::<u8>().ok()?;
                        if n > 100 {
                            return None;
                        }
                        Some(n)
                    }
                    None => None,
                };
                let excluded = parse_bool(&get("excluded")?)?;
                Some(Drive {
                    label,
                    id: id.clone(),
                    media,
                    size_bytes,
                    last_optimized_day,
                    fragmentation_pct,
                    excluded,
                })
            })();
            match drive {
                Some(d) => {
                    if !s.upsert_drive(d) {
                        skipped += 1;
                    }
                }
                None => skipped += 1,
            }
        }
        history.sort_by_key(|(i, _)| *i);
        let mut seen_idx: Vec<usize> = Vec::new();
        for (i, entry) in history {
            if seen_idx.contains(&i) {
                skipped += 1;
                continue;
            }
            seen_idx.push(i);
            s.history.push(entry);
        }
        if s.history.len() > MAX_HISTORY {
            let excess = s.history.len() - MAX_HISTORY;
            s.history.drain(..excess);
            skipped += excess;
        }
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> OptimizeSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_history_line(key: &str, value: &str) -> Option<(usize, HistoryEntry)> {
    let idx: usize = key.strip_prefix("optimize.history")?.parse().ok()?;
    if idx >= MAX_HISTORY {
        return None;
    }
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let drive_id = unesc(parts[0]);
    if !valid_drive_id(&drive_id) {
        return None;
    }
    let action = match parts[2] {
        "trim" => OptimizeAction::Trim,
        "defrag" => OptimizeAction::Defrag,
        // The reason is a &'static str in the model; the
        // serialized reason is validated for shape but the
        // canonical placeholder is used on load.
        "none" => OptimizeAction::None("no action recorded"),
        _ => return None,
    };
    Some((
        idx,
        HistoryEntry {
            drive_id,
            day: {
                let day: i64 = parts[1].parse().ok()?;
                if !(-1_000_000..=1_000_000).contains(&day) {
                    return None;
                }
                day
            },
            action,
            success: parse_bool(parts[3])?,
            bytes_affected: if parts[4] == "-" {
                None
            } else {
                Some(parts[4].parse().ok()?)
            },
        },
    ))
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('\t', "%09")
        .replace('=', "%3D")
}

/// Drive ids are mount paths; dots in them would break the
/// `drive.<id>.<field>` key shape, so escape dots too.
fn esc_id(s: &str) -> String {
    esc(s).replace('.', "%2E")
}

fn unesc(s: &str) -> String {
    s.replace("%3A", ":")
        .replace("%2E", ".")
        .replace("%3D", "=")
        .replace("%09", "\t")
        .replace("%0D", "\r")
        .replace("%0A", "\n")
        .replace("%25", "%")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(id: &str, media: MediaKind) -> Drive {
        Drive {
            id: id.into(),
            label: id.into(),
            media,
            size_bytes: 500_000_000_000,
            last_optimized_day: None,
            fragmentation_pct: None,
            excluded: false,
        }
    }

    #[test]
    fn action_by_media_kind_is_honest() {
        assert_eq!(drive("/", MediaKind::Ssd).action(), OptimizeAction::Trim);
        assert_eq!(
            drive("/data", MediaKind::Hdd).action(),
            OptimizeAction::Defrag
        );
        for media in [MediaKind::Removable, MediaKind::Network, MediaKind::Unknown] {
            assert!(matches!(
                drive("/x", media).action(),
                OptimizeAction::None(_)
            ));
        }
    }

    #[test]
    fn due_decisions() {
        let schedule = OptimizeSchedule::default();
        let today = 20_000;
        // Never optimized SSD is due for trim.
        assert_eq!(
            due_decision(&drive("/", MediaKind::Ssd), &schedule, today),
            DueDecision::Due(OptimizeAction::Trim)
        );
        // Optimized yesterday: not due on weekly cadence.
        let mut recent = drive("/", MediaKind::Ssd);
        recent.last_optimized_day = Some(today - 1);
        assert!(matches!(
            due_decision(&recent, &schedule, today),
            DueDecision::NotDue(_)
        ));
        // HDD under fragmentation threshold skipped on schedule.
        let mut hdd = drive("/data", MediaKind::Hdd);
        hdd.fragmentation_pct = Some(2);
        assert_eq!(
            due_decision(&hdd, &schedule, today),
            DueDecision::NotDue("fragmentation below threshold")
        );
        hdd.fragmentation_pct = Some(40);
        assert_eq!(
            due_decision(&hdd, &schedule, today),
            DueDecision::Due(OptimizeAction::Defrag)
        );
        // Excluded and schedule-off both win over due.
        let mut excluded = drive("/", MediaKind::Ssd);
        excluded.excluded = true;
        assert!(matches!(
            due_decision(&excluded, &schedule, today),
            DueDecision::NotDue(_)
        ));
        let off = OptimizeSchedule {
            enabled: false,
            ..schedule
        };
        assert!(matches!(
            due_decision(&drive("/", MediaKind::Ssd), &off, today),
            DueDecision::NotDue(_)
        ));
    }

    #[test]
    fn record_updates_drive_and_bounds_history() {
        let mut s = OptimizeSettings::default();
        s.upsert_drive(drive("/data", MediaKind::Hdd));
        s.record(HistoryEntry {
            drive_id: "/data".into(),
            day: 20_000,
            action: OptimizeAction::Defrag,
            success: true,
            bytes_affected: Some(1234),
        });
        assert_eq!(s.drives[0].last_optimized_day, Some(20_000));
        assert_eq!(s.drives[0].fragmentation_pct, Some(0));
        for i in 0..(MAX_HISTORY + 10) {
            s.record(HistoryEntry {
                drive_id: "/data".into(),
                day: 20_000 + i as i64,
                action: OptimizeAction::Defrag,
                success: false,
                bytes_affected: None,
            });
        }
        assert_eq!(s.history.len(), MAX_HISTORY);
    }

    #[test]
    fn text_round_trip_with_dotted_mount() {
        let mut s = OptimizeSettings::default();
        let mut d = drive("/mnt/data.disk", MediaKind::Ssd);
        d.label = "Data = fast".into();
        d.last_optimized_day = Some(19_999);
        s.upsert_drive(d);
        s.schedule.cadence = Cadence::Monthly;
        let back = OptimizeSettings::from_text(&s.to_text());
        assert_eq!(back.schedule, s.schedule);
        assert_eq!(back.drives, s.drives);
        assert!(!OptimizeSettings::default().to_text().is_empty());
    }
}

// ------------------------------------------------------------ native rows

impl OptimizeSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys; drives render with the honest per-media action
    /// (SSD = TRIM, HDD = defrag, other media = no action with
    /// the reason).
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_choice, row_info, row_stepper_pct, row_toggle};
        let mut rows = vec![
            row_toggle(
                "optimize.enabled",
                "Scheduled optimization",
                "Optimize drives on a schedule; stored preference until the privileged helper runs it",
                self.schedule.enabled,
            ),
            row_choice(
                "optimize.cadence",
                "Frequency",
                "How often scheduled optimization runs; stored preference",
                &[("weekly", "Weekly"), ("monthly", "Monthly")],
                self.schedule.cadence.slug(),
            ),
            row_stepper_pct(
                "optimize.defrag_min_fragmentation_pct",
                "Defragment threshold",
                "Hard disks below this fragmentation are skipped on schedule; stored preference",
                u16::from(self.schedule.defrag_min_fragmentation_pct),
            ),
            row_info(
                "optimize.drive_count",
                "Drives",
                "SSDs get TRIM, never defrag; removable/network/unknown media get no automatic action",
                format!("{} known", self.drives.len()),
            ),
        ];
        for drive in self.drives.iter().take(32) {
            let action = match drive.action() {
                OptimizeAction::Trim => "TRIM".to_string(),
                OptimizeAction::Defrag => match drive.fragmentation_pct {
                    Some(p) => format!("Defrag ({p}% fragmented)"),
                    None => "Defrag (not analyzed)".to_string(),
                },
                OptimizeAction::None(reason) => format!("No action: {reason}"),
            };
            rows.push(row_info(
                &format!("optimize.drive.{}", drive.id),
                &drive.label,
                drive.media.label(),
                if drive.excluded {
                    format!("{action}; excluded")
                } else {
                    action
                },
            ));
        }
        rows.push(row_info(
            "optimize.history_count",
            "Optimization history",
            "Completed runs reported back by the integrator",
            format!("{} runs", self.history.len()),
        ));
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys() {
        let rows = OptimizeSettings::default().rows();
        for id in [
            "optimize.enabled",
            "optimize.cadence",
            "optimize.defrag_min_fragmentation_pct",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    fn drive(id: &str, label: &str) -> Drive {
        Drive {
            id: id.into(),
            label: label.into(),
            media: MediaKind::Ssd,
            size_bytes: 1,
            last_optimized_day: None,
            fragmentation_pct: None,
            excluded: false,
        }
    }

    #[test]
    fn counted_parse_garbage_and_oversize() {
        let (s, skipped) = OptimizeSettings::from_text_counted(
            "optimize.enabled=banana\noptimize.cadence=yearly\n\
             optimize.defrag_min_fragmentation_pct=250\nunknown.key=1\n",
        )
        .unwrap();
        assert_eq!(skipped, 4);
        assert!(s.schedule.enabled);
        assert_eq!(s.schedule.defrag_min_fragmentation_pct, 5);
        assert!(OptimizeSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }

    #[test]
    fn drive_id_label_validation() {
        let mut s = OptimizeSettings::default();
        assert!(!s.upsert_drive(drive("", "x")));
        assert!(!s.upsert_drive(drive(&"x".repeat(MAX_DRIVE_ID_LEN + 1), "x")));
        assert!(!s.upsert_drive(drive("/ok", "bad\u{7}label")));
        assert!(!s.upsert_drive(drive("/ok", &"x".repeat(MAX_DRIVE_LABEL_LEN + 1))));
        let mut bad_pct = drive("/ok", "ok");
        bad_pct.fragmentation_pct = Some(101);
        assert!(!s.upsert_drive(bad_pct));
        assert!(s.upsert_drive(drive("/ok", "ok")));
        assert_eq!(s.drives.len(), 1);
    }

    #[test]
    fn history_round_trips_and_future_day_flagged() {
        let mut s = OptimizeSettings::default();
        s.upsert_drive(drive("/data", "Data"));
        s.record(HistoryEntry {
            drive_id: "/data".into(),
            day: 20_000,
            action: OptimizeAction::Trim,
            success: true,
            bytes_affected: Some(42),
        });
        s.record(HistoryEntry {
            drive_id: "/data".into(),
            day: 20_001,
            action: OptimizeAction::Defrag,
            success: false,
            bytes_affected: None,
        });
        let (back, skipped) = OptimizeSettings::from_text_counted(&s.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back.history, s.history);
        assert_eq!(back.drives, s.drives);
        // Future last-optimized is flagged, not "recent".
        let mut future = drive("/data", "Data");
        future.last_optimized_day = Some(30_000);
        assert_eq!(
            due_decision(&future, &OptimizeSchedule::default(), 20_000),
            DueDecision::NotDue("last optimized day is in the future; check the clock or record")
        );
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_incomplete_drive_not_planned() {
        let (s, skipped) =
            OptimizeSettings::from_text_counted("drive./dev/sda.media=ssd\n").unwrap();
        assert!(
            s.drives.is_empty(),
            "incomplete drive guessed into plan: {:?}",
            s.drives
        );
        assert!(skipped >= 1);
        let (s, _) = OptimizeSettings::from_text_counted("drive./dev/sda.media=ssd\ndrive./dev/sda.label=SSD\ndrive./dev/sda.size_bytes=0\ndrive./dev/sda.excluded=false\n").unwrap();
        assert!(s.drives.is_empty(), "zero-size drive accepted");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_wrong_or_stale_success_does_not_rewrite_readiness() {
        let mut s = OptimizeSettings::default();
        assert!(s.upsert_drive(Drive {
            id: "/dev/sda".into(),
            label: "SSD".into(),
            media: MediaKind::Ssd,
            size_bytes: 1 << 30,
            last_optimized_day: Some(100),
            fragmentation_pct: Some(80),
            excluded: false
        }));
        for (day, action) in [
            (10, OptimizeAction::Defrag),
            (200, OptimizeAction::None("nope")),
            (50, OptimizeAction::Trim),
        ] {
            s.record(HistoryEntry {
                drive_id: "/dev/sda".into(),
                day,
                action,
                success: true,
                bytes_affected: None,
            });
        }
        let d = &s.drives[0];
        assert_eq!(
            d.last_optimized_day,
            Some(100),
            "wrong/stale success rewrote day"
        );
        assert_eq!(
            d.fragmentation_pct,
            Some(80),
            "defrag-on-SSD zeroed fragmentation"
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_optimize_duplicate_scalars_first_wins() {
        let (s, skipped) = OptimizeSettings::from_text_counted(
            "optimize.enabled=true\noptimize.enabled=false\n\
             optimize.defrag_min_fragmentation_pct=5\n\
             optimize.defrag_min_fragmentation_pct=100\n",
        )
        .unwrap();
        assert!(s.schedule.enabled, "duplicate enabled last-won");
        assert_eq!(s.schedule.defrag_min_fragmentation_pct, 5);
        assert_eq!(skipped, 2, "duplicates not counted");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_zero_size_drive_not_upserted_or_planned() {
        let mut s = OptimizeSettings::default();
        let d = Drive {
            id: "/".into(),
            label: "root".into(),
            media: MediaKind::Ssd,
            size_bytes: 0,
            last_optimized_day: None,
            fragmentation_pct: None,
            excluded: false,
        };
        assert!(!s.upsert_drive(d), "zero-size drive accepted");
        assert!(s.plan(20_000).is_empty());
    }
    #[test]
    fn proof21_absurd_last_optimized_day_drops_drive() {
        let text = "optimize.enabled=true\ndrive./.media=ssd\ndrive./.label=root\ndrive./.size_bytes=1000\ndrive./.excluded=false\ndrive./.last_optimized_day=-999999999\n";
        let (s, skipped) = OptimizeSettings::from_text_counted(text).unwrap();
        assert!(
            s.drives.is_empty() && skipped > 0,
            "absurd day kept: {:?} skipped={skipped}",
            s.drives
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_drive(id: &str) -> Drive {
        Drive {
            id: id.into(),
            label: id.into(),
            media: MediaKind::Ssd,
            size_bytes: 1 << 40,
            last_optimized_day: None,
            fragmentation_pct: None,
            excluded: false,
        }
    }
    #[test]
    fn proof24_plan_revalidates_and_record_bounds_and_twins() {
        let mut s = OptimizeSettings::default();
        let mut bad = proof24_drive("bad");
        bad.size_bytes = 0;
        bad.fragmentation_pct = Some(255);
        s.drives.push(bad);
        assert!(s.plan(20_000).is_empty(), "forged drive planned");
        // Duplicate twins: record applies to both; future day refused.
        let mut s = OptimizeSettings::default();
        s.drives = vec![proof24_drive("d0"), proof24_drive("d0")];
        s.record(HistoryEntry {
            drive_id: "d0".into(),
            day: i64::MAX,
            action: OptimizeAction::Trim,
            success: true,
            bytes_affected: None,
        });
        assert!(
            s.drives.iter().all(|d| d.last_optimized_day.is_none()),
            "future day recorded"
        );
        s.record(HistoryEntry {
            drive_id: "d0".into(),
            day: 20_000,
            action: OptimizeAction::Trim,
            success: true,
            bytes_affected: None,
        });
        assert!(
            s.drives
                .iter()
                .all(|d| d.last_optimized_day == Some(20_000)),
            "twin left due after record"
        );
        assert_eq!(s.plan(20_000).len(), 0, "duplicate drive still planned");
    }
}
