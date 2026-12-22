//! Note model and in-memory store: notebooks, tags, pin / archive /
//! trash lifecycle, checklist state, attachment metadata and
//! revision history (see [`NoteRevision`]).
//!
//! Timestamps are Unix seconds (`i64`) supplied by the caller, so
//! the core stays deterministic and unit-testable; the GUI passes
//! the wall clock. IDs are monotonically increasing `u64`s shared
//! across notebooks, notes and attachments (never reused).

use crate::markdown;

pub type Id = u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notebook {
    pub id: Id,
    pub name: String,
    /// RGB accent for the sidebar dot, `0xRRGGBB`.
    pub color_rgb: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub id: Id,
    pub file_name: String,
    pub mime: String,
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 when known (integrity / dedupe).
    pub sha256_hex: Option<String>,
    /// Path relative to the store's attachment folder.
    pub relative_path: String,
}

impl Attachment {
    /// Best-effort MIME guess from the file extension.
    pub fn guess_mime(file_name: &str) -> &'static str {
        let ext = file_name
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "gif" => "image/gif",
            "webp" => "image/webp",
            "svg" => "image/svg+xml",
            "pdf" => "application/pdf",
            "md" | "markdown" => "text/markdown",
            "txt" => "text/plain",
            "mp3" => "audio/mpeg",
            "mp4" => "video/mp4",
            "zip" => "application/zip",
            _ => "application/octet-stream",
        }
    }

    pub fn is_image(&self) -> bool {
        self.mime.starts_with("image/")
    }

    /// Human size: `812 B`, `34 KB`, `2.4 MB`.
    pub fn size_label(&self) -> String {
        human_size(self.size_bytes)
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 || (value.fract()).abs() < 0.05 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A per-note reminder: when it comes due (Unix seconds) and
/// whether the user has marked it done. One reminder per note
/// (setting a new one replaces it); done reminders stay on the
/// note so the history of "I dealt with this" is visible and
/// undoable, but they leave the Reminders view and never count
/// as overdue. While the window is closed, the headless
/// reminder daemon (`reminder_daemon`, `--reminders-daemon` /
/// `--reminders-once`) delivers due occurrences into the
/// shared Crabby Notifications store; without it running,
/// overdue reminders surface in the Reminders view, the
/// sidebar badge and the note card on next launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reminder {
    pub at: i64,
    pub done: bool,
    /// Recurrence (swoop): marking a recurring reminder done
    /// advances it to the next future occurrence instead of
    /// finishing it, until `remaining`/`until` run out.
    pub repeat: Option<ReminderRepeat>,
}

impl Reminder {
    pub fn once(at: i64) -> Reminder {
        Reminder {
            at,
            done: false,
            repeat: None,
        }
    }
    pub fn is_repeating(&self) -> bool {
        self.repeat.is_some() && !self.done
    }
}

/// How often a reminder repeats. Times are UTC (the app has no
/// timezone database), so a daily 09:00 UTC reminder stays
/// 09:00 UTC across DST changes elsewhere — labelled as such.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReminderFreq {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

impl ReminderFreq {
    pub fn label(self) -> &'static str {
        match self {
            ReminderFreq::Daily => "daily",
            ReminderFreq::Weekly => "weekly",
            ReminderFreq::Monthly => "monthly",
            ReminderFreq::Yearly => "yearly",
        }
    }
    pub fn parse(s: &str) -> Option<ReminderFreq> {
        match s.trim().to_ascii_lowercase().as_str() {
            "daily" | "day" => Some(ReminderFreq::Daily),
            "weekly" | "week" => Some(ReminderFreq::Weekly),
            "monthly" | "month" => Some(ReminderFreq::Monthly),
            "yearly" | "year" | "annual" => Some(ReminderFreq::Yearly),
            _ => None,
        }
    }
    /// Next frequency in the GUI cycle (None handled by caller).
    pub fn next(self) -> Option<ReminderFreq> {
        match self {
            ReminderFreq::Daily => Some(ReminderFreq::Weekly),
            ReminderFreq::Weekly => Some(ReminderFreq::Monthly),
            ReminderFreq::Monthly => Some(ReminderFreq::Yearly),
            ReminderFreq::Yearly => None,
        }
    }
}

pub const MAX_REMINDER_INTERVAL: u16 = 366;
pub const MAX_REMINDER_REMAINING: u32 = 10_000;

/// A reminder recurrence rule. `remaining` counts further
/// occurrences after the current one (`Some(0)` = this is the
/// last); `until` is the last allowed occurrence instant.
/// `anchor_day` preserves e.g. the 31st across short months
/// (Jan 31 -> Feb 28 -> Mar 31, not Mar 28) and Feb 29 across
/// non-leap years.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReminderRepeat {
    pub freq: ReminderFreq,
    pub interval: u16,
    pub remaining: Option<u32>,
    pub until: Option<i64>,
    pub anchor_day: u8,
}

impl ReminderRepeat {
    pub fn new(freq: ReminderFreq, interval: u16, first_at: i64) -> ReminderRepeat {
        ReminderRepeat {
            freq,
            interval: interval.max(1),
            remaining: None,
            until: None,
            anchor_day: civil_from_unix(first_at).2,
        }
    }
    pub fn is_valid(&self, at: i64) -> bool {
        (1..=MAX_REMINDER_INTERVAL).contains(&self.interval)
            && (1..=31).contains(&self.anchor_day)
            && self.remaining.is_none_or(|r| r <= MAX_REMINDER_REMAINING)
            && self.until.is_none_or(|u| valid_reminder_at(u) && u >= at)
    }
    pub fn label(&self) -> String {
        let unit = match (self.freq, self.interval) {
            (ReminderFreq::Daily, 1) => "daily".to_string(),
            (ReminderFreq::Weekly, 1) => "weekly".to_string(),
            (ReminderFreq::Monthly, 1) => "monthly".to_string(),
            (ReminderFreq::Yearly, 1) => "yearly".to_string(),
            (ReminderFreq::Daily, n) => format!("every {n} days"),
            (ReminderFreq::Weekly, n) => format!("every {n} weeks"),
            (ReminderFreq::Monthly, n) => format!("every {n} months"),
            (ReminderFreq::Yearly, n) => format!("every {n} years"),
        };
        match (self.remaining, self.until) {
            (Some(0), _) => format!("{unit}, last one"),
            (Some(r), _) => format!("{unit}, {r} more"),
            (None, Some(_)) => format!("{unit}, until set date"),
            (None, None) => unit,
        }
    }
    /// Compact wire form `freq:interval:remaining:until:anchor`
    /// (`-` for absent), shared by store/export/sync records.
    pub fn encode(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.freq.label(),
            self.interval,
            self.remaining
                .map(|r| r.to_string())
                .unwrap_or_else(|| "-".into()),
            self.until
                .map(|u| u.to_string())
                .unwrap_or_else(|| "-".into()),
            self.anchor_day
        )
    }
    pub fn decode(text: &str) -> Option<ReminderRepeat> {
        let f: Vec<&str> = text.trim().split(':').collect();
        if f.len() != 5 {
            return None;
        }
        let repeat = ReminderRepeat {
            freq: ReminderFreq::parse(f[0])?,
            interval: f[1].parse().ok()?,
            remaining: if f[2] == "-" {
                None
            } else {
                Some(f[2].parse().ok()?)
            },
            until: if f[3] == "-" {
                None
            } else {
                Some(f[3].parse().ok()?)
            },
            anchor_day: f[4].parse().ok()?,
        };
        // Range-check independent of a concrete `at`.
        (repeat.is_valid(0) || repeat.until.is_some_and(|u| u >= 0 && repeat.is_valid(u)))
            .then_some(repeat)
    }
    /// The occurrence after `at`, or `None` past the sane range.
    pub fn next_after(&self, at: i64) -> Option<i64> {
        let interval = i64::from(self.interval.max(1));
        let next = match self.freq {
            ReminderFreq::Daily => at.checked_add(interval * 86_400)?,
            ReminderFreq::Weekly => at.checked_add(interval * 7 * 86_400)?,
            ReminderFreq::Monthly | ReminderFreq::Yearly => {
                let (year, month, _day, secs) = civil_from_unix(at);
                let months = if self.freq == ReminderFreq::Monthly {
                    interval
                } else {
                    interval * 12
                };
                let total = (year * 12 + i64::from(month) - 1).checked_add(months)?;
                let (y, m) = (total.div_euclid(12), (total.rem_euclid(12) + 1) as u32);
                let day = u32::from(self.anchor_day).min(days_in_month(y, m));
                unix_from_civil(y, m, day, secs)?
            }
        };
        valid_reminder_at(next).then_some(next)
    }
}

/// `(year, month, day, seconds_of_day)` in UTC for a Unix time.
pub fn civil_from_unix(at: i64) -> (i64, u32, u8, i64) {
    let days = at.div_euclid(86_400);
    let secs = at.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day, secs)
}

pub fn unix_from_civil(year: i64, month: u32, day: u32, secs: i64) -> Option<i64> {
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || !(0..86_400).contains(&secs)
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 {
        i64::from(month) - 3
    } else {
        i64::from(month) + 9
    };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468)
        .checked_mul(86_400)?
        .checked_add(secs)
}

pub fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

/// Where a note's reminder stands relative to `now`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReminderState {
    None,
    /// Pending and due in the future.
    Upcoming,
    /// Pending and due within the next 24 hours (includes due
    /// earlier today): the "act soon" band.
    DueSoon,
    /// Pending and past due by more than the due-soon band's
    /// start, i.e. `at <= now` outside today. Precisely:
    /// `at < now` and not DueSoon.
    Overdue,
    Done,
}

/// Sane reminder range: 1970-01-01 ..= 2100-01-01 UTC. Anything
/// outside is a corrupt record / hostile input, not a reminder.
pub const MAX_REMINDER_AT: i64 = 4_102_444_800;

pub fn valid_reminder_at(at: i64) -> bool {
    (0..=MAX_REMINDER_AT).contains(&at)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub id: Id,
    pub title: String,
    /// Markdown source; the single source of truth for content and
    /// checklist state.
    pub body: String,
    pub notebook_id: Option<Id>,
    /// Normalised tags (lowercase, no leading `#`, deduped, sorted).
    pub tags: Vec<String>,
    pub pinned: bool,
    pub archived: bool,
    pub trashed: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub attachments: Vec<Attachment>,
    pub reminder: Option<Reminder>,
}

impl Note {
    pub fn display_title(&self) -> &str {
        if self.title.trim().is_empty() {
            "Untitled note"
        } else {
            self.title.trim()
        }
    }

    pub fn excerpt(&self, max_chars: usize) -> String {
        markdown::excerpt(&self.body, max_chars)
    }

    /// `(done, total)` checklist progress.
    pub fn checklist_progress(&self) -> (usize, usize) {
        let boxes = markdown::checklist(&self.body);
        (boxes.iter().filter(|b| **b).count(), boxes.len())
    }

    pub fn word_count(&self) -> usize {
        markdown::word_count(&self.body)
    }

    pub fn reminder_state(&self, now: i64) -> ReminderState {
        match self.reminder {
            None => ReminderState::None,
            Some(r) if r.done => ReminderState::Done,
            Some(r) if r.at < now && r.at.div_euclid(86_400) < now.div_euclid(86_400) => {
                ReminderState::Overdue
            }
            Some(r) if r.at <= now + 86_400 => ReminderState::DueSoon,
            Some(_) => ReminderState::Upcoming,
        }
    }

    /// True when a pending reminder is past due (due-soon band
    /// included once the instant has passed).
    pub fn reminder_overdue(&self, now: i64) -> bool {
        matches!(self.reminder, Some(r) if !r.done && r.at < now)
    }
}

/// Most revisions kept per note; older ones are pruned on snapshot.
pub const MAX_REVISIONS_PER_NOTE: usize = 50;

/// Edits closer together than this (seconds) are one edit session:
/// only the state before the session is snapshotted, so typing in
/// the editor does not mint a revision per keystroke.
pub const REVISION_COALESCE_SECONDS: i64 = 120;

/// A point-in-time copy of a note's content (title, body, notebook,
/// tags and attachment records), taken before an edit session or
/// explicitly via [`Store::snapshot_revision`]. Pin/archive/trash
/// state is lifecycle, not content, and is not versioned.
/// Attachment records keep their original ids inside a revision:
/// the id names the file record, so restoring brings back the
/// exact records that were snapshotted (files themselves live
/// beside the store and are never copied by a snapshot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteRevision {
    pub id: Id,
    pub note_id: Id,
    pub title: String,
    pub body: String,
    pub notebook_id: Option<Id>,
    pub tags: Vec<String>,
    /// Attachment metadata as it was at snapshot time.
    pub attachments: Vec<Attachment>,
    pub saved_at: i64,
    /// User-given name ("Before the rewrite"); labelled revisions
    /// are the ones worth finding again in a long history.
    pub label: Option<String>,
    /// Pinned revisions are exempt from the per-note prune cap.
    pub pinned: bool,
}

impl NoteRevision {
    pub fn word_count(&self) -> usize {
        markdown::word_count(&self.body)
    }
    /// History-list label: the user label when set, else a
    /// generated summary.
    pub fn display_label(&self) -> String {
        match &self.label {
            Some(l) if !l.trim().is_empty() => l.clone(),
            _ => format!("{} words", self.word_count()),
        }
    }
}

/// Line-level difference between a revision body and the current
/// body (or any two bodies via [`diff_bodies`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevisionDiff {
    pub title_changed: bool,
    /// Attachment records differ (added, removed or replaced).
    pub attachments_changed: bool,
    /// Lines present in the newer body but not the older, in order.
    pub added: Vec<String>,
    /// Lines present in the older body but not the newer, in order.
    pub removed: Vec<String>,
    pub unchanged: usize,
}

impl RevisionDiff {
    pub fn is_empty(&self) -> bool {
        !self.title_changed
            && !self.attachments_changed
            && self.added.is_empty()
            && self.removed.is_empty()
    }
    /// `+3 -1 lines` style one-liner for a history list.
    pub fn summary(&self) -> String {
        if self.attachments_changed {
            format!(
                "+{} -{} lines, attachments changed",
                self.added.len(),
                self.removed.len()
            )
        } else {
            format!("+{} -{} lines", self.added.len(), self.removed.len())
        }
    }
}

/// Line diff (LCS-based, so moved/edited lines show as remove+add).
/// Common prefix/suffix are trimmed first; if the differing middle
/// is huge the middle is reported wholesale (still a correct diff,
/// just not minimal) rather than allocating a giant DP table.
pub fn diff_bodies(old: &str, new: &str) -> RevisionDiff {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < old_lines.len() - prefix
        && suffix < new_lines.len() - prefix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];
    let mut diff = RevisionDiff {
        title_changed: false,
        attachments_changed: false,
        added: Vec::new(),
        removed: Vec::new(),
        unchanged: prefix + suffix,
    };
    const MAX_DP_CELLS: usize = 4_000_000;
    if old_mid.len().saturating_mul(new_mid.len()) > MAX_DP_CELLS {
        diff.removed = old_mid.iter().map(|l| l.to_string()).collect();
        diff.added = new_mid.iter().map(|l| l.to_string()).collect();
        return diff;
    }
    // LCS lengths table over the middles.
    let (n, m) = (old_mid.len(), new_mid.len());
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_mid[i] == new_mid[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old_mid[i] == new_mid[j] {
            diff.unchanged += 1;
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            diff.removed.push(old_mid[i].to_string());
            i += 1;
        } else {
            diff.added.push(new_mid[j].to_string());
            j += 1;
        }
    }
    diff.removed
        .extend(old_mid[i..].iter().map(|l| l.to_string()));
    diff.added
        .extend(new_mid[j..].iter().map(|l| l.to_string()));
    diff
}

/// Normalise a user-typed tag: trim, strip `#`, lowercase, collapse
/// inner whitespace to `-`. Empty result means "not a tag".
pub fn normalize_tag(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('#')
        .trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
}

/// Which slice of the store the note list shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View {
    All,
    Pinned,
    /// Live notes with a pending reminder, soonest due first.
    Reminders,
    Unfiled,
    Notebook(Id),
    Tag(String),
    Archived,
    Trash,
}

impl View {
    pub fn label(&self, store: &Store) -> String {
        match self {
            View::All => "All Notes".into(),
            View::Pinned => "Pinned".into(),
            View::Reminders => "Reminders".into(),
            View::Unfiled => "Unfiled".into(),
            View::Notebook(id) => store
                .notebook(*id)
                .map(|n| n.name.clone())
                .unwrap_or_else(|| "Notebook".into()),
            View::Tag(tag) => format!("#{tag}"),
            View::Archived => "Archived".into(),
            View::Trash => "Trash".into(),
        }
    }

    fn includes(&self, note: &Note) -> bool {
        match self {
            View::Trash => note.trashed,
            View::Archived => note.archived && !note.trashed,
            _ if note.trashed || note.archived => false,
            View::All => true,
            View::Pinned => note.pinned,
            View::Reminders => matches!(note.reminder, Some(r) if !r.done),
            View::Unfiled => note.notebook_id.is_none(),
            View::Notebook(id) => note.notebook_id == Some(*id),
            View::Tag(tag) => note.tags.iter().any(|t| t == tag),
        }
    }
}

/// List ordering for a view. Pinned notes stay first in every
/// order (that is what pinning means); the order decides the rest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortOrder {
    #[default]
    UpdatedDesc,
    CreatedDesc,
    TitleAsc,
    WordsDesc,
}

impl SortOrder {
    pub fn all() -> [SortOrder; 4] {
        [
            SortOrder::UpdatedDesc,
            SortOrder::CreatedDesc,
            SortOrder::TitleAsc,
            SortOrder::WordsDesc,
        ]
    }
    pub fn id(self) -> &'static str {
        match self {
            SortOrder::UpdatedDesc => "updated",
            SortOrder::CreatedDesc => "created",
            SortOrder::TitleAsc => "title",
            SortOrder::WordsDesc => "words",
        }
    }
    pub fn parse(s: &str) -> Option<SortOrder> {
        SortOrder::all()
            .into_iter()
            .find(|o| o.id() == s.trim().to_ascii_lowercase())
    }
    pub fn label(self) -> &'static str {
        match self {
            SortOrder::UpdatedDesc => "Recently edited",
            SortOrder::CreatedDesc => "Recently created",
            SortOrder::TitleAsc => "Title A-Z",
            SortOrder::WordsDesc => "Longest first",
        }
    }
    pub fn next(self) -> SortOrder {
        let all = SortOrder::all();
        let i = all.iter().position(|o| *o == self).unwrap_or(0);
        all[(i + 1) % all.len()]
    }
}

/// Built-in note templates. Bodies are plain markdown with a
/// `{date}` placeholder the caller fills with its date label;
/// templates create ordinary notes (no template lock-in, tags
/// are ordinary tags the user can remove).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteTemplate {
    Meeting,
    DailyJournal,
    Project,
    Reading,
}

impl NoteTemplate {
    pub fn all() -> [NoteTemplate; 4] {
        [
            NoteTemplate::Meeting,
            NoteTemplate::DailyJournal,
            NoteTemplate::Project,
            NoteTemplate::Reading,
        ]
    }
    pub fn id(self) -> &'static str {
        match self {
            NoteTemplate::Meeting => "meeting",
            NoteTemplate::DailyJournal => "daily-journal",
            NoteTemplate::Project => "project",
            NoteTemplate::Reading => "reading",
        }
    }
    pub fn parse(s: &str) -> Option<NoteTemplate> {
        NoteTemplate::all()
            .into_iter()
            .find(|t| t.id() == s.trim().to_ascii_lowercase())
    }
    pub fn label(self) -> &'static str {
        match self {
            NoteTemplate::Meeting => "Meeting notes",
            NoteTemplate::DailyJournal => "Daily journal",
            NoteTemplate::Project => "Project plan",
            NoteTemplate::Reading => "Reading notes",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            NoteTemplate::Meeting => "meeting",
            NoteTemplate::DailyJournal => "journal",
            NoteTemplate::Project => "project",
            NoteTemplate::Reading => "reading",
        }
    }
    fn title_and_body(self, date_label: &str) -> (String, String) {
        let d = if date_label.trim().is_empty() {
            "today"
        } else {
            date_label.trim()
        };
        match self {
            NoteTemplate::Meeting => (
                format!("Meeting {d}"),
                format!("# Meeting {d}\n\nAttendees:\n\n## Agenda\n\n- \n\n## Decisions\n\n- \n\n## Action items\n\n- [ ] \n"),
            ),
            NoteTemplate::DailyJournal => (
                format!("Journal {d}"),
                format!("# Journal {d}\n\n## Today\n\n- [ ] \n\n## Notes\n\n\n## Tomorrow\n\n- [ ] \n"),
            ),
            NoteTemplate::Project => (
                "Project plan".into(),
                format!("# Project plan\n\nStarted {d}.\n\n## Goal\n\n\n## Milestones\n\n- [ ] \n- [ ] \n\n## Risks\n\n- \n\n## Links\n\n- \n"),
            ),
            NoteTemplate::Reading => (
                "Reading notes".into(),
                format!("# Reading notes\n\nSource:\nRead {d}.\n\n## Summary\n\n\n## Quotes\n\n> \n\n## Follow-ups\n\n- [ ] \n"),
            ),
        }
    }
}

/// Outcome of a store-wide tag rename/delete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TagChangeReport {
    /// Notes whose tag list changed.
    pub notes_changed: usize,
    /// Notes that already carried the new tag (rename merged).
    pub merged: usize,
}

/// Aggregate library counts for the Library panel / agent health.
/// Word and checklist totals count live+archived notes (trash is
/// excluded: it is on its way out, not part of the library).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LibraryStats {
    pub live: usize,
    pub pinned: usize,
    pub archived: usize,
    pub trashed: usize,
    pub unfiled: usize,
    pub notebooks: usize,
    pub tags: usize,
    pub words: usize,
    pub checklist_done: usize,
    pub checklist_total: usize,
    pub attachments: usize,
    pub attachment_bytes: u64,
    pub revisions: usize,
    /// Live notes with a pending / done reminder.
    pub reminders_pending: usize,
    pub reminders_done: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Store {
    pub notebooks: Vec<Notebook>,
    pub notes: Vec<Note>,
    pub revisions: Vec<NoteRevision>,
    pub next_id: Id,
}

impl Store {
    pub fn new() -> Self {
        Self {
            notebooks: Vec::new(),
            notes: Vec::new(),
            revisions: Vec::new(),
            next_id: 1,
        }
    }

    fn alloc_id(&mut self) -> Id {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        id
    }

    // ----- notebooks -----
    pub fn create_notebook(&mut self, name: &str, color_rgb: u32) -> Id {
        let id = self.alloc_id();
        self.notebooks.push(Notebook {
            id,
            name: name.trim().to_string(),
            color_rgb,
        });
        id
    }

    pub fn notebook(&self, id: Id) -> Option<&Notebook> {
        self.notebooks.iter().find(|n| n.id == id)
    }

    pub fn rename_notebook(&mut self, id: Id, name: &str) -> bool {
        match self.notebooks.iter_mut().find(|n| n.id == id) {
            Some(nb) if !name.trim().is_empty() => {
                nb.name = name.trim().to_string();
                true
            }
            _ => false,
        }
    }

    /// Delete a notebook; its notes become Unfiled (never deleted).
    pub fn delete_notebook(&mut self, id: Id) -> bool {
        let before = self.notebooks.len();
        self.notebooks.retain(|n| n.id != id);
        if self.notebooks.len() == before {
            return false;
        }
        for note in &mut self.notes {
            if note.notebook_id == Some(id) {
                note.notebook_id = None;
            }
        }
        for revision in &mut self.revisions {
            if revision.notebook_id == Some(id) {
                revision.notebook_id = None;
            }
        }
        true
    }

    /// Sidebar badge for a notebook: exactly the Notebook view's
    /// list length (archived/trashed notes excluded).
    pub fn notebook_note_count(&self, id: Id) -> usize {
        self.count(&View::Notebook(id))
    }

    // ----- notes -----
    pub fn create_note(
        &mut self,
        title: &str,
        body: &str,
        notebook_id: Option<Id>,
        now: i64,
    ) -> Id {
        let id = self.alloc_id();
        let notebook_id = notebook_id.filter(|nb| self.notebook(*nb).is_some());
        self.notes.push(Note {
            id,
            title: title.trim().to_string(),
            body: body.to_string(),
            notebook_id,
            tags: Vec::new(),
            pinned: false,
            archived: false,
            trashed: false,
            created_at: now,
            updated_at: now,
            attachments: Vec::new(),
            reminder: None,
        });
        id
    }

    pub fn note(&self, id: Id) -> Option<&Note> {
        self.notes.iter().find(|n| n.id == id)
    }

    pub fn note_mut(&mut self, id: Id) -> Option<&mut Note> {
        self.notes.iter_mut().find(|n| n.id == id)
    }

    pub fn set_title(&mut self, id: Id, title: &str, now: i64) -> bool {
        let Some(note) = self.note(id) else {
            return false;
        };
        if note.title != title.trim() {
            self.maybe_snapshot_before_edit(id, now);
        }
        match self.note_mut(id) {
            Some(n) => {
                n.title = title.trim().to_string();
                n.updated_at = now;
                true
            }
            None => false,
        }
    }

    pub fn set_body(&mut self, id: Id, body: &str, now: i64) -> bool {
        let Some(note) = self.note(id) else {
            return false;
        };
        if note.body != body {
            self.maybe_snapshot_before_edit(id, now);
        }
        match self.note_mut(id) {
            Some(n) => {
                n.body = body.to_string();
                n.updated_at = now;
                true
            }
            None => false,
        }
    }

    // ----- revision history -----

    /// Snapshot the note's current content as a revision, unless it
    /// is identical to the newest existing revision. Returns the
    /// revision id, or `None` for a missing note / no-op snapshot.
    /// Prunes to [`MAX_REVISIONS_PER_NOTE`] per note (oldest first).
    pub fn snapshot_revision(&mut self, note_id: Id, now: i64) -> Option<Id> {
        let note = self.note(note_id)?.clone();
        if let Some(latest) = self
            .revisions
            .iter()
            .filter(|r| r.note_id == note_id)
            .max_by_key(|r| r.id)
        {
            if latest.title == note.title
                && latest.body == note.body
                && latest.notebook_id == note.notebook_id
                && latest.tags == note.tags
                && latest.attachments == note.attachments
            {
                return None;
            }
        }
        let id = self.alloc_id();
        self.revisions.push(NoteRevision {
            id,
            note_id,
            title: note.title,
            body: note.body,
            notebook_id: note.notebook_id,
            tags: note.tags,
            attachments: note.attachments,
            saved_at: now,
            label: None,
            pinned: false,
        });
        // Prune oldest *unpinned* beyond the cap for this note;
        // pinned revisions are kept however old they are.
        let mut mine: Vec<Id> = self
            .revisions
            .iter()
            .filter(|r| r.note_id == note_id && !r.pinned)
            .map(|r| r.id)
            .collect();
        if mine.len() > MAX_REVISIONS_PER_NOTE {
            mine.sort_unstable();
            let drop: Vec<Id> = mine[..mine.len() - MAX_REVISIONS_PER_NOTE].to_vec();
            self.revisions.retain(|r| !drop.contains(&r.id));
        }
        Some(id)
    }

    /// Batch form of [`Store::snapshot_revision`] with identical
    /// per-note semantics (identical-to-newest is a no-op, ids
    /// allocated in input order, unpinned prune to
    /// [`MAX_REVISIONS_PER_NOTE`]), for callers snapshotting many
    /// notes at once — a wiki-link rename rewrite over a large
    /// vault. Calling `snapshot_revision` per note rescans every
    /// revision (and `note()` rescans every note) each time, so
    /// snapshotting N touched notes was O(N x (notes+revisions));
    /// this is one pass over notes and revisions plus the clones
    /// themselves. Duplicate/missing ids in `note_ids` are
    /// ignored after their first occurrence.
    pub(crate) fn snapshot_revisions_batch(&mut self, note_ids: &[Id], now: i64) {
        use std::collections::{HashMap, HashSet};
        let mut wanted: HashSet<Id> = HashSet::new();
        let ordered: Vec<Id> = note_ids
            .iter()
            .copied()
            .filter(|id| wanted.insert(*id))
            .collect();
        if ordered.is_empty() {
            return;
        }
        // Newest existing revision per wanted note (by id, as in
        // `snapshot_revision`), in one pass.
        let mut latest: HashMap<Id, &NoteRevision> = HashMap::new();
        for revision in &self.revisions {
            if wanted.contains(&revision.note_id) {
                latest
                    .entry(revision.note_id)
                    .and_modify(|cur| {
                        if revision.id > cur.id {
                            *cur = revision;
                        }
                    })
                    .or_insert(revision);
            }
        }
        let notes_by_id: HashMap<Id, &Note> = self
            .notes
            .iter()
            .filter(|n| wanted.contains(&n.id))
            .map(|n| (n.id, n))
            .collect();
        let mut fresh: Vec<NoteRevision> = Vec::new();
        for note_id in &ordered {
            let Some(note) = notes_by_id.get(note_id) else {
                continue;
            };
            if let Some(prev) = latest.get(note_id) {
                if prev.title == note.title
                    && prev.body == note.body
                    && prev.notebook_id == note.notebook_id
                    && prev.tags == note.tags
                    && prev.attachments == note.attachments
                {
                    continue;
                }
            }
            fresh.push(NoteRevision {
                id: 0, // allocated below, in input order
                note_id: *note_id,
                title: note.title.clone(),
                body: note.body.clone(),
                notebook_id: note.notebook_id,
                tags: note.tags.clone(),
                attachments: note.attachments.clone(),
                saved_at: now,
                label: None,
                pinned: false,
            });
        }
        if fresh.is_empty() {
            return;
        }
        for revision in &mut fresh {
            revision.id = self.alloc_id();
        }
        self.revisions.extend(fresh);
        // Prune oldest unpinned beyond the cap, per wanted note,
        // with a single retain.
        let mut unpinned: HashMap<Id, Vec<Id>> = HashMap::new();
        for revision in &self.revisions {
            if wanted.contains(&revision.note_id) && !revision.pinned {
                unpinned
                    .entry(revision.note_id)
                    .or_default()
                    .push(revision.id);
            }
        }
        let mut drop: HashSet<Id> = HashSet::new();
        for ids in unpinned.values_mut() {
            if ids.len() > MAX_REVISIONS_PER_NOTE {
                ids.sort_unstable();
                drop.extend(&ids[..ids.len() - MAX_REVISIONS_PER_NOTE]);
            }
        }
        if !drop.is_empty() {
            self.revisions.retain(|r| !drop.contains(&r.id));
        }
    }

    /// Pre-edit auto-snapshot, coalesced per edit session (see
    /// [`REVISION_COALESCE_SECONDS`]).
    fn maybe_snapshot_before_edit(&mut self, note_id: Id, now: i64) {
        let latest_saved = self
            .revisions
            .iter()
            .filter(|r| r.note_id == note_id)
            .map(|r| r.saved_at)
            .max();
        let in_same_session =
            latest_saved.is_some_and(|t| now >= t && now - t < REVISION_COALESCE_SECONDS);
        if !in_same_session {
            self.snapshot_revision(note_id, now);
        }
    }

    /// Revisions of a note, newest first.
    pub fn revisions_for(&self, note_id: Id) -> Vec<&NoteRevision> {
        let mut out: Vec<&NoteRevision> = self
            .revisions
            .iter()
            .filter(|r| r.note_id == note_id)
            .collect();
        out.sort_by(|a, b| b.saved_at.cmp(&a.saved_at).then(b.id.cmp(&a.id)));
        out
    }

    pub fn revision(&self, revision_id: Id) -> Option<&NoteRevision> {
        self.revisions.iter().find(|r| r.id == revision_id)
    }

    /// Restore a note's content from one of its revisions. The
    /// pre-restore state is snapshotted first (forced, not
    /// coalesced), so a restore is itself undoable. A revision
    /// whose notebook has since been deleted restores as Unfiled.
    pub fn restore_revision(&mut self, note_id: Id, revision_id: Id, now: i64) -> bool {
        let Some(revision) = self.revision(revision_id).cloned() else {
            return false;
        };
        if revision.note_id != note_id || self.note(note_id).is_none() {
            return false;
        }
        self.snapshot_revision(note_id, now);
        let notebook_id = revision
            .notebook_id
            .filter(|nb| self.notebook(*nb).is_some());
        let Some(note) = self.note_mut(note_id) else {
            return false;
        };
        note.title = revision.title;
        note.body = revision.body;
        note.tags = revision.tags;
        note.attachments = revision.attachments;
        note.notebook_id = notebook_id;
        note.updated_at = now;
        true
    }

    /// What changed between a revision and the note's current
    /// content. `None` if the revision is not this note's.
    pub fn diff_revision(&self, note_id: Id, revision_id: Id) -> Option<RevisionDiff> {
        let revision = self.revision(revision_id)?;
        let note = self.note(note_id)?;
        if revision.note_id != note_id {
            return None;
        }
        let mut diff = diff_bodies(&revision.body, &note.body);
        diff.title_changed = revision.title != note.title;
        diff.attachments_changed = revision.attachments != note.attachments;
        Some(diff)
    }

    /// Snapshot with a user label. If the current content is
    /// identical to the newest revision, the label is applied to
    /// that revision instead of minting a duplicate.
    pub fn snapshot_labeled(&mut self, note_id: Id, label: &str, now: i64) -> Option<Id> {
        let label = label.trim().to_string();
        if label.is_empty() {
            return self.snapshot_revision(note_id, now);
        }
        match self.snapshot_revision(note_id, now) {
            Some(id) => {
                if let Some(rev) = self.revisions.iter_mut().find(|r| r.id == id) {
                    rev.label = Some(label);
                }
                Some(id)
            }
            None => {
                // No-op snapshot: label the newest existing revision.
                let latest_id = self
                    .revisions
                    .iter()
                    .filter(|r| r.note_id == note_id)
                    .max_by_key(|r| r.id)
                    .map(|r| r.id)?;
                if let Some(rev) = self.revisions.iter_mut().find(|r| r.id == latest_id) {
                    rev.label = Some(label);
                }
                Some(latest_id)
            }
        }
    }

    /// Pin/unpin a revision (pinned = exempt from pruning).
    pub fn set_revision_pinned(&mut self, revision_id: Id, pinned: bool) -> bool {
        match self.revisions.iter_mut().find(|r| r.id == revision_id) {
            Some(rev) => {
                rev.pinned = pinned;
                true
            }
            None => false,
        }
    }

    /// Restore a revision as a *new* note, leaving the current
    /// note untouched (the "branch this old draft" path).
    pub fn restore_revision_as_new_note(
        &mut self,
        note_id: Id,
        revision_id: Id,
        now: i64,
    ) -> Option<Id> {
        let revision = self.revision(revision_id)?.clone();
        if revision.note_id != note_id {
            return None;
        }
        let title = format!("{} (restored)", revision.title);
        let new_id = self.create_note(&title, &revision.body, revision.notebook_id, now);
        if let Some(note) = self.note_mut(new_id) {
            note.tags = revision.tags.clone();
            // Fresh attachment ids: the restored copy must never
            // share an attachment identity with the source note.
            note.attachments = revision.attachments.clone();
        }
        let fresh: Vec<Id> = (0..revision.attachments.len())
            .map(|_| self.alloc_id())
            .collect();
        if let Some(note) = self.note_mut(new_id) {
            for (att, id) in note.attachments.iter_mut().zip(fresh) {
                att.id = id;
            }
        }
        Some(new_id)
    }

    pub fn set_notebook(&mut self, id: Id, notebook_id: Option<Id>, now: i64) -> bool {
        if let Some(nb) = notebook_id {
            if self.notebook(nb).is_none() {
                return false;
            }
        }
        match self.note_mut(id) {
            Some(n) => {
                n.notebook_id = notebook_id;
                n.updated_at = now;
                true
            }
            None => false,
        }
    }

    pub fn add_tag(&mut self, id: Id, raw: &str, now: i64) -> bool {
        let tag = normalize_tag(raw);
        if tag.is_empty() {
            return false;
        }
        match self.note_mut(id) {
            Some(n) => {
                if !n.tags.contains(&tag) {
                    n.tags.push(tag);
                    n.tags.sort();
                }
                n.updated_at = now;
                true
            }
            None => false,
        }
    }

    pub fn remove_tag(&mut self, id: Id, raw: &str, now: i64) -> bool {
        let tag = normalize_tag(raw);
        match self.note_mut(id) {
            Some(n) => {
                let before = n.tags.len();
                n.tags.retain(|t| t != &tag);
                n.updated_at = now;
                n.tags.len() != before
            }
            None => false,
        }
    }

    /// All tags in use with sidebar badge counts, sorted by name.
    /// Counts match the Tag view's list exactly: archived and
    /// trashed notes are excluded, so a tag carried only by such
    /// notes does not appear at all.
    pub fn tag_counts(&self) -> Vec<(String, usize)> {
        let mut counts: Vec<(String, usize)> = Vec::new();
        for note in self.notes.iter().filter(|n| !n.trashed && !n.archived) {
            for tag in &note.tags {
                match counts.iter_mut().find(|(t, _)| t == tag) {
                    Some((_, c)) => *c += 1,
                    None => counts.push((tag.clone(), 1)),
                }
            }
        }
        counts.sort();
        counts
    }

    pub fn set_pinned(&mut self, id: Id, pinned: bool) -> bool {
        match self.note_mut(id) {
            Some(n) => {
                n.pinned = pinned;
                true
            }
            None => false,
        }
    }

    pub fn set_archived(&mut self, id: Id, archived: bool, now: i64) -> bool {
        match self.note_mut(id) {
            Some(n) => {
                n.archived = archived;
                if archived {
                    n.trashed = false;
                }
                n.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Move to Trash (soft delete). Pin state is kept so a restore
    /// returns the note exactly as it was.
    pub fn trash(&mut self, id: Id, now: i64) -> bool {
        match self.note_mut(id) {
            Some(n) => {
                n.trashed = true;
                n.archived = false;
                n.updated_at = now;
                true
            }
            None => false,
        }
    }

    pub fn restore(&mut self, id: Id, now: i64) -> bool {
        match self.note_mut(id) {
            Some(n) => {
                n.trashed = false;
                n.archived = false;
                n.updated_at = now;
                true
            }
            None => false,
        }
    }

    /// Permanently delete one trashed note. Refuses live notes so
    /// callers cannot bypass the Trash step by accident.
    pub fn purge(&mut self, id: Id) -> bool {
        let before = self.notes.len();
        self.notes.retain(|n| !(n.id == id && n.trashed));
        if self.notes.len() == before {
            return false;
        }
        self.revisions.retain(|r| r.note_id != id);
        true
    }

    pub fn empty_trash(&mut self) -> usize {
        let purged: Vec<Id> = self
            .notes
            .iter()
            .filter(|n| n.trashed)
            .map(|n| n.id)
            .collect();
        self.notes.retain(|n| !n.trashed);
        self.revisions.retain(|r| !purged.contains(&r.note_id));
        purged.len()
    }

    /// Duplicate a note's current content. Revision history is not
    /// copied: the duplicate starts with a clean history.
    pub fn duplicate_note(&mut self, id: Id, now: i64) -> Option<Id> {
        let mut copy = self.note(id)?.clone();
        copy.id = self.alloc_id();
        copy.title = format!("{} copy", copy.display_title());
        copy.pinned = false;
        copy.trashed = false;
        // A duplicate must not double-fire the same reminder.
        copy.reminder = None;
        copy.created_at = now;
        copy.updated_at = now;
        // Attachment metadata is copied; ids are re-allocated so the
        // two notes never share an attachment identity.
        for att in &mut copy.attachments {
            att.id = self.alloc_id();
        }
        let new_id = copy.id;
        self.notes.push(copy);
        Some(new_id)
    }

    // ----- reminders -----

    /// Set (or replace) a note's reminder. Refused for a
    /// missing/trashed note or an out-of-range instant; a fresh
    /// reminder is always pending. Does not snapshot a revision:
    /// a reminder is scheduling metadata, not content (like pin).
    pub fn set_reminder(&mut self, id: Id, at: i64, now: i64) -> bool {
        if !valid_reminder_at(at) {
            return false;
        }
        match self.note_mut(id) {
            Some(n) if !n.trashed => {
                n.reminder = Some(Reminder::once(at));
                n.updated_at = now;
                true
            }
            _ => false,
        }
    }

    /// Remove a note's reminder entirely. False when there was
    /// none (so callers can report honestly).
    pub fn clear_reminder(&mut self, id: Id, now: i64) -> bool {
        match self.note_mut(id) {
            Some(n) if n.reminder.is_some() => {
                n.reminder = None;
                n.updated_at = now;
                true
            }
            _ => false,
        }
    }

    /// Mark a reminder done / not done. False when the note has
    /// no reminder or is already in that state.
    pub fn set_reminder_done(&mut self, id: Id, done: bool, now: i64) -> bool {
        let Some(n) = self.note_mut(id) else {
            return false;
        };
        let Some(r) = n.reminder.filter(|r| r.done != done) else {
            return false;
        };
        if done {
            if let Some(repeat) = r.repeat {
                // Advance to the next future occurrence, skipping
                // (and consuming) missed ones; exhausted rules
                // finish as an ordinary done reminder.
                let mut candidate = r.at;
                let mut steps: u32 = 0;
                let advanced = loop {
                    steps += 1;
                    if repeat.remaining.is_some_and(|left| steps > left) {
                        break None;
                    }
                    let Some(next) = repeat.next_after(candidate) else {
                        break None;
                    };
                    if repeat.until.is_some_and(|u| next > u) {
                        break None;
                    }
                    candidate = next;
                    if candidate > now {
                        break Some(candidate);
                    }
                    if steps > MAX_REMINDER_REMAINING {
                        break None;
                    }
                };
                n.reminder = Some(match advanced {
                    Some(at) => Reminder {
                        at,
                        done: false,
                        repeat: Some(ReminderRepeat {
                            remaining: repeat.remaining.map(|left| left - steps),
                            ..repeat
                        }),
                    },
                    None => Reminder {
                        at: r.at,
                        done: true,
                        repeat: None,
                    },
                });
                n.updated_at = now;
                return true;
            }
        }
        n.reminder = Some(Reminder { done, ..r });
        n.updated_at = now;
        true
    }

    /// Set a recurring reminder (replaces any existing one).
    pub fn set_recurring_reminder(
        &mut self,
        id: Id,
        at: i64,
        repeat: ReminderRepeat,
        now: i64,
    ) -> bool {
        if !valid_reminder_at(at) || !repeat.is_valid(at) {
            return false;
        }
        match self.note_mut(id) {
            Some(n) if !n.trashed => {
                n.reminder = Some(Reminder {
                    at,
                    done: false,
                    repeat: Some(repeat),
                });
                n.updated_at = now;
                true
            }
            _ => false,
        }
    }

    /// Change/clear the recurrence of an existing pending
    /// reminder without moving its due instant (GUI cycle).
    pub fn set_reminder_repeat(
        &mut self,
        id: Id,
        repeat: Option<ReminderRepeat>,
        now: i64,
    ) -> bool {
        let Some(n) = self.note_mut(id) else {
            return false;
        };
        let Some(r) = n.reminder.filter(|r| !r.done) else {
            return false;
        };
        if repeat.is_some_and(|rep| !rep.is_valid(r.at)) {
            return false;
        }
        if r.repeat == repeat {
            return false;
        }
        n.reminder = Some(Reminder { repeat, ..r });
        n.updated_at = now;
        true
    }

    /// Pending repeating reminders on live notes.
    pub fn repeating_reminders(&self) -> usize {
        self.notes
            .iter()
            .filter(|n| !n.trashed && n.reminder.is_some_and(|r| r.is_repeating()))
            .count()
    }

    /// Push a pending reminder `seconds` later, counted from
    /// whichever is later of its due time and `now` (snoozing an
    /// overdue reminder by a day means tomorrow, not yesterday
    /// plus a day). Returns the new due instant.
    pub fn snooze_reminder(&mut self, id: Id, seconds: i64, now: i64) -> Option<i64> {
        if seconds <= 0 {
            return None;
        }
        let note = self.note_mut(id)?;
        let r = note.reminder.filter(|r| !r.done)?;
        let at = r.at.max(now).saturating_add(seconds);
        if !valid_reminder_at(at) {
            return None;
        }
        note.reminder = Some(Reminder {
            at,
            done: false,
            repeat: r.repeat,
        });
        note.updated_at = now;
        Some(at)
    }

    /// Pending reminders on live notes, soonest due first:
    /// `(note, state)` pairs for the Reminders view / agent list.
    pub fn pending_reminders(&self, now: i64) -> Vec<(&Note, ReminderState)> {
        self.list(&View::Reminders)
            .into_iter()
            .map(|n| (n, n.reminder_state(now)))
            .collect()
    }

    /// `(overdue, due_soon, upcoming)` pending-reminder counts
    /// on live notes, for the sidebar badge / health line.
    pub fn reminder_counts(&self, now: i64) -> (usize, usize, usize) {
        let (mut overdue, mut soon, mut upcoming) = (0, 0, 0);
        for (note, state) in self.pending_reminders(now) {
            match state {
                ReminderState::Overdue => overdue += 1,
                ReminderState::DueSoon => {
                    if note.reminder_overdue(now) {
                        overdue += 1;
                    } else {
                        soon += 1;
                    }
                }
                ReminderState::Upcoming => upcoming += 1,
                _ => {}
            }
        }
        (overdue, soon, upcoming)
    }

    /// Flip a checklist item inside the note body.
    pub fn toggle_checkbox(&mut self, id: Id, index: usize, now: i64) -> bool {
        let Some(note) = self.note(id) else {
            return false;
        };
        let Some(body) = markdown::toggle_checkbox_in_source(&note.body, index) else {
            return false;
        };
        self.set_body(id, &body, now)
    }

    pub fn add_attachment(
        &mut self,
        note_id: Id,
        file_name: &str,
        size_bytes: u64,
        sha256_hex: Option<String>,
        relative_path: &str,
        now: i64,
    ) -> Option<Id> {
        if self.note(note_id).is_none() {
            return None;
        }
        let att_id = self.alloc_id();
        let note = self.note_mut(note_id)?;
        note.attachments.push(Attachment {
            id: att_id,
            file_name: file_name.to_string(),
            mime: Attachment::guess_mime(file_name).to_string(),
            size_bytes,
            sha256_hex,
            relative_path: relative_path.to_string(),
        });
        note.updated_at = now;
        Some(att_id)
    }

    pub fn remove_attachment(&mut self, note_id: Id, attachment_id: Id, now: i64) -> bool {
        match self.note_mut(note_id) {
            Some(n) => {
                let before = n.attachments.len();
                n.attachments.retain(|a| a.id != attachment_id);
                n.updated_at = now;
                n.attachments.len() != before
            }
            None => false,
        }
    }

    /// Rename a tag on every note that carries it (live, archived
    /// and trashed alike, so a restore cannot resurrect the old
    /// spelling). Revision history is *not* rewritten: restoring
    /// an old revision brings back the tag as it was then.
    /// Renaming onto an existing tag merges (no duplicates).
    pub fn rename_tag(&mut self, old: &str, new: &str, now: i64) -> TagChangeReport {
        let old = normalize_tag(old);
        let new = normalize_tag(new);
        let mut report = TagChangeReport::default();
        if old.is_empty() || new.is_empty() || old == new {
            return report;
        }
        for note in &mut self.notes {
            if !note.tags.contains(&old) {
                continue;
            }
            if note.tags.contains(&new) {
                report.merged += 1;
            }
            note.tags.retain(|t| t != &old);
            if !note.tags.contains(&new) {
                note.tags.push(new.clone());
                note.tags.sort();
            }
            note.updated_at = now;
            report.notes_changed += 1;
        }
        report
    }

    /// Remove a tag from every note. Notes themselves are kept;
    /// revision history is untouched (see [`Store::rename_tag`]).
    pub fn delete_tag(&mut self, tag: &str, now: i64) -> TagChangeReport {
        let tag = normalize_tag(tag);
        let mut report = TagChangeReport::default();
        if tag.is_empty() {
            return report;
        }
        for note in &mut self.notes {
            let before = note.tags.len();
            note.tags.retain(|t| t != &tag);
            if note.tags.len() != before {
                note.updated_at = now;
                report.notes_changed += 1;
            }
        }
        report
    }

    /// Ids of notes carrying `tag` (any lifecycle state); the
    /// agent facade uses this to build an undo for delete_tag.
    pub fn notes_with_tag(&self, tag: &str) -> Vec<Id> {
        let tag = normalize_tag(tag);
        self.notes
            .iter()
            .filter(|n| n.tags.contains(&tag))
            .map(|n| n.id)
            .collect()
    }

    /// Create a note from a built-in template in `notebook_id`
    /// (invalid notebook ids file as Unfiled, like create_note).
    pub fn create_from_template(
        &mut self,
        template: NoteTemplate,
        notebook_id: Option<Id>,
        date_label: &str,
        now: i64,
    ) -> Id {
        let (title, body) = template.title_and_body(date_label);
        let id = self.create_note(&title, &body, notebook_id, now);
        self.add_tag(id, template.tag(), now);
        id
    }

    pub fn stats(&self) -> LibraryStats {
        let mut stats = LibraryStats {
            notebooks: self.notebooks.len(),
            tags: self.tag_counts().len(),
            revisions: self.revisions.len(),
            ..LibraryStats::default()
        };
        for note in &self.notes {
            if note.trashed {
                stats.trashed += 1;
                continue;
            }
            if note.archived {
                stats.archived += 1;
            } else {
                stats.live += 1;
                if note.pinned {
                    stats.pinned += 1;
                }
                if note.notebook_id.is_none() {
                    stats.unfiled += 1;
                }
                match note.reminder {
                    Some(r) if r.done => stats.reminders_done += 1,
                    Some(_) => stats.reminders_pending += 1,
                    None => {}
                }
            }
            stats.words += note.word_count();
            let (done, total) = note.checklist_progress();
            stats.checklist_done += done;
            stats.checklist_total += total;
            stats.attachments += note.attachments.len();
            stats.attachment_bytes = stats
                .attachment_bytes
                .saturating_add(note.attachments.iter().map(|a| a.size_bytes).sum::<u64>());
        }
        stats
    }

    /// Notes for a view, pinned first, then most recently updated
    /// (title breaks ties so ordering is stable).
    pub fn list(&self, view: &View) -> Vec<&Note> {
        self.list_sorted(view, SortOrder::UpdatedDesc)
    }

    /// Notes for a view in `order` (pinned first in every order;
    /// title/id break ties so ordering is always stable).
    pub fn list_sorted(&self, view: &View, order: SortOrder) -> Vec<&Note> {
        let mut out: Vec<&Note> = self.notes.iter().filter(|n| view.includes(n)).collect();
        // Word counts are computed once, not per comparison.
        let words: std::collections::HashMap<Id, usize> = if order == SortOrder::WordsDesc {
            out.iter().map(|n| (n.id, n.word_count())).collect()
        } else {
            Default::default()
        };
        if matches!(view, View::Reminders) {
            // Due order is the point of this view; the Organize
            // sort order and pinning do not reorder it.
            out.sort_by(|a, b| {
                a.reminder
                    .map(|r| r.at)
                    .unwrap_or(i64::MAX)
                    .cmp(&b.reminder.map(|r| r.at).unwrap_or(i64::MAX))
                    .then(a.display_title().cmp(b.display_title()))
                    .then(a.id.cmp(&b.id))
            });
            return out;
        }
        out.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then(match order {
                    SortOrder::UpdatedDesc => b.updated_at.cmp(&a.updated_at),
                    SortOrder::CreatedDesc => b.created_at.cmp(&a.created_at),
                    SortOrder::TitleAsc => a
                        .display_title()
                        .to_lowercase()
                        .cmp(&b.display_title().to_lowercase()),
                    SortOrder::WordsDesc => words[&b.id].cmp(&words[&a.id]),
                })
                .then(a.display_title().cmp(b.display_title()))
                .then(a.id.cmp(&b.id))
        });
        out
    }

    pub fn count(&self, view: &View) -> usize {
        self.notes.iter().filter(|n| view.includes(n)).count()
    }
}

/// Seeded sample content for first run / screenshot QA. Every note
/// is explicitly labelled demo data.
pub fn demo_store(now: i64) -> Store {
    let mut s = Store::new();
    let personal = s.create_notebook("Personal", 0xf06423);
    let work = s.create_notebook("Work", 0x2f6fed);
    let ideas = s.create_notebook("Ideas", 0x1f9d6b);

    let welcome = s.create_note(
        "Welcome to Crabby Notes (demo)",
        "# Welcome to Crabby Notes\n\nThis is **demo data** so you can see the three-pane layout. \
         Notes are plain *markdown* underneath, stored locally.\n\n## Try it\n\n- [x] Open a note from the list\n- [ ] Tick a checkbox in this note\n- [ ] Search for `markdown` in the search box\n- [ ] Pin, archive or trash a note from the toolbar\n\n| Surface | State |\n|:---|:---:|\n| Markdown tables | live |\n| Images and autolinks | live |\n\n> Your real notes never leave this machine unless you export them.\n\nSee [CrabbyFiles](https://crabbyfiles.com) for the rest of the suite.\n\nLinked notes: [[Weekend groceries (demo)]] and [[Release checklist (demo)]].\n",
        Some(personal),
        now - 3_600,
    );
    s.set_pinned(welcome, true);
    s.add_tag(welcome, "getting-started", now - 3_600);
    s.add_tag(welcome, "demo", now - 3_600);
    // Seeded revision history for the History panel: a pinned
    // first draft, then an edit session that added and removed a
    // scratch line (final body is the original again).
    if let Some(draft) = s.snapshot_labeled(welcome, "First draft", now - 7_200) {
        s.set_revision_pinned(draft, true);
    }
    let welcome_body = s.note(welcome).unwrap().body.clone();
    s.set_body(
        welcome,
        &format!("{welcome_body}\nScratch line removed before sharing.\n"),
        now - 5_400,
    );
    s.set_body(welcome, &welcome_body, now - 3_600);
    s.add_attachment(
        welcome,
        "welcome-card.png",
        48_213,
        None,
        "attachments/welcome-card.png",
        now - 3_600,
    );

    let groceries = s.create_note(
        "Weekend groceries (demo)",
        "# Weekend groceries\n\n- [x] Coffee beans\n- [x] Oat milk\n- [ ] Sourdough\n- [ ] Tomatoes\n- [ ] Basil\n\nMarket closes at **2 pm** on Saturday. Back to [[Welcome to Crabby Notes (demo)]].\n",
        Some(personal),
        now - 7_200,
    );
    s.add_tag(groceries, "home", now - 7_200);
    s.add_tag(groceries, "demo", now - 7_200);
    // Demo reminders: one overdue, one due soon, one upcoming,
    // so the Reminders view/badge show every state.
    s.set_reminder(groceries, now - 86_400, now - 7_200);

    let meeting = s.create_note(
        "Release checklist (demo)",
        "# Release checklist\n\n1. Freeze the branch\n2. Run the full test suite\n3. Tag and publish\n\n```sh\ncargo test -p crabby-notes\n```\n\nOwner: release captain. Rollback plan is in the runbook.\n",
        Some(work),
        now - 86_400,
    );
    s.add_tag(meeting, "release", now - 86_400);
    s.add_tag(meeting, "demo", now - 86_400);
    s.set_reminder(meeting, now + 3 * 3_600, now - 86_400);

    let idea = s.create_note(
        "Idea: reading queue (demo)",
        "# Reading queue\n\nA small list of papers and posts to work through on quiet evenings.\n\n- Local-first sync patterns\n- Markdown as a storage format\n- Keyboard-first note taking\n\nSee also [[Sync patterns (demo)]] for later.\n",
        Some(ideas),
        now - 172_800,
    );
    s.add_tag(idea, "reading", now - 172_800);
    s.add_tag(idea, "demo", now - 172_800);
    s.set_reminder(idea, now + 3 * 86_400, now - 172_800);

    let archived = s.create_note(
        "Old packing list (demo)",
        "# Packing list\n\n- [x] Passport\n- [x] Charger\n- [x] Notebook\n",
        Some(personal),
        now - 2_592_000,
    );
    s.add_tag(archived, "demo", now - 2_592_000);
    s.set_archived(archived, true, now - 2_592_000);

    let trashed = s.create_note(
        "Scratch (demo)",
        "Rough numbers, superseded.\n",
        None,
        now - 2_678_400,
    );
    s.add_tag(trashed, "demo", now - 2_678_400);
    s.trash(trashed, now - 2_678_400);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> (Store, Id, Id, Id) {
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 0x2f6fed);
        let a = s.create_note("Alpha", "- [ ] one\n- [x] two\n", Some(nb), 100);
        let b = s.create_note("Beta", "body", None, 200);
        (s, nb, a, b)
    }

    #[test]
    fn lifecycle_views_and_ordering() {
        let (mut s, nb, a, b) = seeded();
        // Beta is newer, so it sorts first until Alpha is pinned.
        assert_eq!(s.list(&View::All)[0].id, b);
        s.set_pinned(a, true);
        assert_eq!(s.list(&View::All)[0].id, a);
        assert_eq!(s.count(&View::Pinned), 1);
        assert_eq!(s.count(&View::Notebook(nb)), 1);
        assert_eq!(s.count(&View::Unfiled), 1);

        s.set_archived(a, true, 300);
        assert_eq!(s.count(&View::All), 1);
        assert_eq!(s.count(&View::Archived), 1);
        s.restore(a, 400);
        assert_eq!(s.count(&View::All), 2);

        s.trash(b, 500);
        assert_eq!(s.count(&View::Trash), 1);
        assert!(!s.purge(a), "live notes cannot be purged");
        assert!(s.purge(b));
        assert_eq!(s.count(&View::Trash), 0);
    }

    #[test]
    fn notebook_delete_unfiles_notes() {
        let (mut s, nb, a, _) = seeded();
        assert!(s.delete_notebook(nb));
        assert_eq!(s.note(a).unwrap().notebook_id, None);
        assert!(!s.delete_notebook(nb));
        // Unknown notebook ids are rejected, not stored.
        assert!(!s.set_notebook(a, Some(9999), 1));
    }

    #[test]
    fn tags_normalise_and_count() {
        let (mut s, _, a, b) = seeded();
        s.add_tag(a, "  #Deep Work ", 1);
        s.add_tag(a, "deep-work", 2);
        s.add_tag(b, "deep-work", 3);
        assert_eq!(s.note(a).unwrap().tags, vec!["deep-work".to_string()]);
        assert_eq!(s.tag_counts(), vec![("deep-work".to_string(), 2)]);
        assert_eq!(s.count(&View::Tag("deep-work".into())), 2);
        assert!(s.remove_tag(a, "#Deep Work", 4));
        assert!(!s.add_tag(a, "   ", 5));
    }

    #[test]
    fn sidebar_badges_match_live_lists() {
        // Every sidebar badge must equal the length of the list it
        // opens, with archived/trashed notes in play on every
        // surface (All/Pinned/Unfiled/notebook/tag/Archived/Trash).
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 0x2f6fed);
        let live_nb = s.create_note("Live filed", "b", Some(nb), 100);
        let live_unfiled = s.create_note("Live unfiled", "b", None, 200);
        let archived = s.create_note("Archived", "b", Some(nb), 300);
        let trashed = s.create_note("Trashed", "b", None, 400);
        for id in [live_nb, live_unfiled, archived, trashed] {
            s.add_tag(id, "demo", 500);
        }
        s.add_tag(archived, "archived-only", 500);
        s.add_tag(trashed, "trashed-only", 500);
        s.set_pinned(live_nb, true);
        s.set_pinned(archived, true);
        s.set_pinned(trashed, true);
        s.set_archived(archived, true, 600);
        s.trash(trashed, 700);

        for view in [
            View::All,
            View::Pinned,
            View::Unfiled,
            View::Notebook(nb),
            View::Tag("demo".into()),
            View::Archived,
            View::Trash,
        ] {
            assert_eq!(s.count(&view), s.list(&view).len(), "{view:?} badge");
        }
        assert_eq!(s.count(&View::All), 2);
        assert_eq!(s.count(&View::Pinned), 1);
        assert_eq!(s.count(&View::Unfiled), 1);
        assert_eq!(s.count(&View::Archived), 1);
        assert_eq!(s.count(&View::Trash), 1);
        // Notebook and tag badges use their own helpers in the UI.
        assert_eq!(s.notebook_note_count(nb), s.list(&View::Notebook(nb)).len());
        assert_eq!(s.notebook_note_count(nb), 1);
        assert_eq!(s.tag_counts(), vec![("demo".to_string(), 2)]);
        assert_eq!(s.tag_counts()[0].1, s.list(&View::Tag("demo".into())).len());

        // Demo seed: the #demo badge must match the tag-view list
        // (an archived and a trashed note also carry #demo).
        let demo = demo_store(1_000_000);
        let demo_tag = demo
            .tag_counts()
            .into_iter()
            .find(|(t, _)| t == "demo")
            .map(|(_, c)| c);
        assert_eq!(demo_tag, Some(demo.list(&View::Tag("demo".into())).len()));
        for nb in &demo.notebooks {
            assert_eq!(
                demo.notebook_note_count(nb.id),
                demo.list(&View::Notebook(nb.id)).len(),
                "demo notebook {} badge",
                nb.name
            );
        }
    }

    #[test]
    fn checklist_toggle_and_progress() {
        let (mut s, _, a, _) = seeded();
        assert_eq!(s.note(a).unwrap().checklist_progress(), (1, 2));
        assert!(s.toggle_checkbox(a, 0, 999));
        assert_eq!(s.note(a).unwrap().checklist_progress(), (2, 2));
        assert_eq!(s.note(a).unwrap().updated_at, 999);
        assert!(!s.toggle_checkbox(a, 7, 1000));
    }

    #[test]
    fn attachments_and_duplicate() {
        let (mut s, _, a, _) = seeded();
        let att = s
            .add_attachment(a, "photo.JPG", 2_500_000, None, "attachments/photo.jpg", 10)
            .unwrap();
        let note = s.note(a).unwrap();
        assert_eq!(note.attachments[0].mime, "image/jpeg");
        assert!(note.attachments[0].is_image());
        assert_eq!(note.attachments[0].size_label(), "2.4 MB");
        let copy = s.duplicate_note(a, 20).unwrap();
        assert_ne!(copy, a);
        assert_eq!(s.note(copy).unwrap().title, "Alpha copy");
        assert_ne!(s.note(copy).unwrap().attachments[0].id, att);
        assert!(s.remove_attachment(a, att, 30));
        assert!(s.note(a).unwrap().attachments.is_empty());
    }

    #[test]
    fn demo_store_is_labelled_and_complete() {
        let s = demo_store(1_700_000_000);
        assert_eq!(s.notebooks.len(), 3);
        assert!(s.notes.iter().all(|n| n.title.contains("(demo)")));
        assert!(s.count(&View::All) >= 4);
        assert_eq!(s.count(&View::Archived), 1);
        assert_eq!(s.count(&View::Trash), 1);
        assert_eq!(s.count(&View::Pinned), 1);
        // History panel seed: pinned first draft + scratch edit.
        let welcome = s.list(&View::Pinned)[0].id;
        let revs = s.revisions_for(welcome);
        assert_eq!(revs.len(), 2);
        assert!(revs
            .iter()
            .any(|r| r.pinned && r.label.as_deref() == Some("First draft")));
    }

    #[test]
    fn revision_history_sessions_restore_and_diff() {
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 0x2f6fed);
        let id = s.create_note("Draft", "alpha\nbeta\n", Some(nb), 1_000);
        s.add_tag(id, "x", 1_000);

        // First edit session snapshots the original; rapid follow-up
        // edits inside the coalesce window do not mint more.
        s.set_body(id, "alpha\ngamma\n", 1_010);
        s.set_body(id, "alpha\ngamma\ndelta\n", 1_020);
        s.set_title(id, "Draft v2", 1_030);
        let revs = s.revisions_for(id);
        assert_eq!(revs.len(), 1);
        assert_eq!(revs[0].body, "alpha\nbeta\n");
        assert_eq!(revs[0].title, "Draft");
        assert_eq!(revs[0].tags, vec!["x".to_string()]);
        let original = revs[0].id;

        // A later session snapshots the state before it.
        s.set_body(id, "rewritten\n", 1_000 + REVISION_COALESCE_SECONDS + 500);
        assert_eq!(s.revisions_for(id).len(), 2);
        assert_eq!(s.revisions_for(id)[0].body, "alpha\ngamma\ndelta\n");

        // Diff revision -> current.
        let diff = s.diff_revision(id, original).unwrap();
        assert!(diff.title_changed);
        assert_eq!(diff.removed, vec!["alpha".to_string(), "beta".to_string()]);
        assert_eq!(diff.added, vec!["rewritten".to_string()]);
        assert_eq!(diff.summary(), "+1 -2 lines");

        // Restore is undoable: pre-restore state is snapshotted.
        assert!(s.restore_revision(id, original, 5_000));
        assert_eq!(s.note(id).unwrap().body, "alpha\nbeta\n");
        assert_eq!(s.note(id).unwrap().title, "Draft");
        assert_eq!(s.revisions_for(id)[0].body, "rewritten\n");
        // Restoring another note's revision is refused.
        let other = s.create_note("Other", "x", None, 5_100);
        assert!(!s.restore_revision(other, original, 5_200));
        assert!(s.diff_revision(other, original).is_none());
    }

    #[test]
    fn revision_snapshot_dedupes_prunes_and_purges() {
        let mut s = Store::new();
        let id = s.create_note("N", "v0", None, 0);
        assert!(s.snapshot_revision(id, 10).is_some());
        assert!(s.snapshot_revision(id, 20).is_none(), "identical snapshot");
        assert!(s.snapshot_revision(9999, 20).is_none(), "missing note");
        for i in 1..=(MAX_REVISIONS_PER_NOTE + 5) {
            // Bypass coalescing by spacing sessions out.
            s.set_body(id, &format!("v{i}"), (i as i64) * 1_000);
        }
        assert_eq!(s.revisions_for(id).len(), MAX_REVISIONS_PER_NOTE);
        // Purging the note drops its history; live notes keep theirs.
        s.trash(id, 999_999);
        assert!(s.purge(id));
        assert!(s.revisions_for(id).is_empty());
        assert!(s.revisions.is_empty());
    }

    #[test]
    fn diff_bodies_cases() {
        assert!(diff_bodies("a\nb\n", "a\nb\n").is_empty());
        let d = diff_bodies("a\nb\nc\n", "a\nx\nc\nd\n");
        assert_eq!(d.removed, vec!["b".to_string()]);
        assert_eq!(d.added, vec!["x".to_string(), "d".to_string()]);
        assert_eq!(d.unchanged, 2);
        let d = diff_bodies("", "new\n");
        assert_eq!(d.added, vec!["new".to_string()]);
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_size(812), "812 B");
        assert_eq!(human_size(34_816), "34 KB");
        assert_eq!(human_size(2_500_000), "2.4 MB");
    }
    #[test]
    fn labeled_pinned_revisions_and_restore_as_new() {
        let (mut s, _nb, a, _b) = seeded();
        s.set_body(a, "draft one", 1_000);
        let rev = s.snapshot_labeled(a, "First draft", 1_100).unwrap();
        assert_eq!(
            s.revision(rev).unwrap().label.as_deref(),
            Some("First draft")
        );
        // Labelling identical content reuses the newest revision.
        let again = s.snapshot_labeled(a, "First draft v2", 1_200).unwrap();
        assert_eq!(again, rev);
        assert_eq!(
            s.revision(rev).unwrap().label.as_deref(),
            Some("First draft v2")
        );
        assert!(s.set_revision_pinned(rev, true));
        // Flood past the cap: pinned survives, unpinned prune.
        for i in 0..(MAX_REVISIONS_PER_NOTE + 10) {
            s.set_body(a, &format!("edit {i}"), 2_000 + i as i64 * 1_000);
            s.snapshot_revision(a, 2_500 + i as i64 * 1_000);
        }
        assert!(s.revision(rev).is_some(), "pinned exempt from prune");
        let unpinned = s.revisions_for(a).iter().filter(|r| !r.pinned).count();
        assert!(unpinned <= MAX_REVISIONS_PER_NOTE);
        // Restore as new note leaves the current note alone.
        let current = s.note(a).unwrap().body.clone();
        let restored = s.restore_revision_as_new_note(a, rev, 999_999).unwrap();
        assert_eq!(s.note(restored).unwrap().body, "draft one");
        assert!(s.note(restored).unwrap().title.contains("(restored)"));
        assert_eq!(s.note(a).unwrap().body, current);
        // Wrong-note revision is rejected.
        assert!(s.restore_revision_as_new_note(restored, rev, 1).is_none());
    }

    #[test]
    fn revision_snapshots_carry_attachment_records() {
        let mut s = Store::new();
        let a = s.create_note("With file", "body", None, 100);
        let att = s
            .add_attachment(a, "chart.png", 1234, None, "attachments/chart.png", 110)
            .unwrap();
        let rev = s.snapshot_labeled(a, "With chart", 120).unwrap();
        assert_eq!(s.revision(rev).unwrap().attachments.len(), 1);
        assert_eq!(s.revision(rev).unwrap().attachments[0].id, att);
        // Removing the attachment is a content change: a new
        // snapshot is minted and the diff flags attachments.
        assert!(s.remove_attachment(a, att, 130));
        let diff = s.diff_revision(a, rev).unwrap();
        assert!(diff.attachments_changed);
        assert!(!diff.is_empty());
        assert!(diff.summary().contains("attachments changed"));
        // Restore brings the exact record back (same id).
        assert!(s.restore_revision(a, rev, 140));
        assert_eq!(s.note(a).unwrap().attachments.len(), 1);
        assert_eq!(s.note(a).unwrap().attachments[0].id, att);
        // Restore-as-new gets fresh attachment ids.
        let copy = s.restore_revision_as_new_note(a, rev, 150).unwrap();
        assert_eq!(s.note(copy).unwrap().attachments.len(), 1);
        assert_ne!(s.note(copy).unwrap().attachments[0].id, att);
        // Identical content incl. attachments dedupes.
        assert!(
            s.snapshot_revision(a, 160).is_none() || {
                // Pre-restore snapshot at 140 may differ; second call dedupes.
                s.snapshot_revision(a, 161).is_none()
            }
        );
    }

    #[test]
    fn sort_orders_keep_pinned_first_and_are_stable() {
        let mut s = Store::new();
        let a = s.create_note("banana", "one two three four", None, 100);
        let b = s.create_note("Apple", "one", None, 300);
        let c = s.create_note("cherry", "one two", None, 200);
        s.set_body(a, "one two three four", 400);
        fn ids(s: &Store, o: SortOrder) -> Vec<Id> {
            s.list_sorted(&View::All, o).iter().map(|n| n.id).collect()
        }
        assert_eq!(ids(&s, SortOrder::UpdatedDesc), vec![a, b, c]);
        assert_eq!(ids(&s, SortOrder::CreatedDesc), vec![b, c, a]);
        assert_eq!(ids(&s, SortOrder::TitleAsc), vec![b, a, c]);
        assert_eq!(ids(&s, SortOrder::WordsDesc), vec![a, c, b]);
        s.set_pinned(c, true);
        for order in SortOrder::all() {
            assert_eq!(ids(&s, order)[0], c, "pinned first in {order:?}");
            assert_eq!(SortOrder::parse(order.id()), Some(order));
        }
        assert_eq!(SortOrder::UpdatedDesc.next(), SortOrder::CreatedDesc);
        assert_eq!(SortOrder::WordsDesc.next(), SortOrder::UpdatedDesc);
        assert_eq!(s.list(&View::All)[0].id, c, "default list is UpdatedDesc");
    }

    #[test]
    fn tag_rename_merges_and_delete_is_store_wide() {
        let mut s = Store::new();
        let a = s.create_note("A", "", None, 100);
        let b = s.create_note("B", "", None, 100);
        let c = s.create_note("C", "", None, 100);
        s.add_tag(a, "wip", 100);
        s.add_tag(b, "wip", 100);
        s.add_tag(b, "done", 100);
        s.add_tag(c, "wip", 100);
        s.trash(c, 110);
        let report = s.rename_tag("#WIP", "done", 200);
        assert_eq!(report.notes_changed, 3, "trashed notes rename too");
        assert_eq!(report.merged, 1);
        assert_eq!(s.note(b).unwrap().tags, vec!["done".to_string()]);
        assert_eq!(s.notes_with_tag("done").len(), 3);
        // No-op renames change nothing.
        assert_eq!(s.rename_tag("done", "done", 300).notes_changed, 0);
        assert_eq!(s.rename_tag("", "x", 300).notes_changed, 0);
        assert_eq!(s.delete_tag("done", 400).notes_changed, 3);
        assert!(s.tag_counts().is_empty());
        assert_eq!(s.delete_tag("done", 500).notes_changed, 0);
    }

    #[test]
    fn templates_and_stats() {
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 1);
        for template in NoteTemplate::all() {
            assert_eq!(NoteTemplate::parse(template.id()), Some(template));
            let id = s.create_from_template(template, Some(nb), "2026-12-17", 100);
            let note = s.note(id).unwrap();
            assert_eq!(note.notebook_id, Some(nb));
            assert!(note.tags.contains(&template.tag().to_string()));
            assert!(
                note.body.contains("2026-12-17"),
                "{template:?} body dates itself"
            );
            assert!(
                note.checklist_progress().1 > 0,
                "{template:?} has a checklist"
            );
        }
        let loose = s.create_note("Loose", "hello world", None, 100);
        s.set_pinned(loose, true);
        let gone = s.create_note("Gone", "trash words here", None, 100);
        s.trash(gone, 110);
        let stats = s.stats();
        assert_eq!(stats.live, 5);
        assert_eq!(stats.pinned, 1);
        assert_eq!(stats.trashed, 1);
        assert_eq!(stats.unfiled, 1);
        assert_eq!(stats.notebooks, 1);
        assert!(stats.words > 0);
        assert!(stats.checklist_total >= 4);
    }

    #[test]
    fn recurring_reminders_advance_skip_and_exhaust() {
        // 2026-01-31 09:00 UTC; monthly anchor day 31 clamps
        // Feb to 28 then returns to Mar 31.
        let jan31 = unix_from_civil(2026, 1, 31, 9 * 3_600).unwrap();
        let mut s = Store::new();
        let id = s.create_note("Rent", "x", None, jan31);
        let mut rep = ReminderRepeat::new(ReminderFreq::Monthly, 1, jan31);
        assert_eq!(rep.anchor_day, 31);
        assert_eq!(
            civil_from_unix(rep.next_after(jan31).unwrap()),
            (2026, 2, 28, 9 * 3_600)
        );
        let feb28 = rep.next_after(jan31).unwrap();
        assert_eq!(
            civil_from_unix(rep.next_after(feb28).unwrap()),
            (2026, 3, 31, 9 * 3_600)
        );
        // Feb 29 yearly anchor returns in leap years.
        let leap = unix_from_civil(2028, 2, 29, 0).unwrap();
        let yearly = ReminderRepeat::new(ReminderFreq::Yearly, 1, leap);
        let y29 = yearly.next_after(leap).unwrap();
        assert_eq!(civil_from_unix(y29), (2029, 2, 28, 0));
        assert_eq!(
            civil_from_unix(yearly.next_after(y29).unwrap()),
            (2030, 2, 28, 0)
        );
        // remaining=2: two advances, third done finishes.
        rep.remaining = Some(2);
        assert!(s.set_recurring_reminder(id, jan31, rep, jan31));
        assert_eq!(s.repeating_reminders(), 1);
        assert!(s.set_reminder_done(id, true, jan31));
        let r = s.note(id).unwrap().reminder.unwrap();
        assert!(!r.done && civil_from_unix(r.at).1 == 2);
        assert_eq!(r.repeat.unwrap().remaining, Some(1));
        // Marking done long after several missed occurrences
        // skips them (consuming remaining) instead of landing
        // in the past: daily, remaining 10, 5 days late.
        let daily = ReminderRepeat {
            remaining: Some(10),
            ..ReminderRepeat::new(ReminderFreq::Daily, 1, jan31)
        };
        assert!(s.set_recurring_reminder(id, jan31, daily, jan31));
        assert!(s.set_reminder_done(id, true, jan31 + 5 * 86_400));
        let r = s.note(id).unwrap().reminder.unwrap();
        assert_eq!(r.at, jan31 + 6 * 86_400);
        assert_eq!(r.repeat.unwrap().remaining, Some(4));
        // until before the next occurrence exhausts the rule.
        let mut bounded = ReminderRepeat::new(ReminderFreq::Weekly, 2, jan31);
        bounded.until = Some(jan31 + 7 * 86_400);
        assert!(s.set_recurring_reminder(id, jan31, bounded, jan31));
        assert!(s.set_reminder_done(id, true, jan31));
        let r = s.note(id).unwrap().reminder.unwrap();
        assert!(
            r.done && r.repeat.is_none(),
            "exhausted rule finishes plainly"
        );
        // Invalid rules refused; encode/decode round-trips.
        let bad = ReminderRepeat {
            interval: 0,
            ..bounded
        };
        assert!(!s.set_recurring_reminder(id, jan31, bad, jan31));
        assert_eq!(ReminderRepeat::decode(&bounded.encode()), Some(bounded));
        assert_eq!(ReminderRepeat::decode("daily:0:-:-:1"), None);
        assert_eq!(ReminderRepeat::decode("hourly:1:-:-:1"), None);
        // Snooze preserves the rule.
        assert!(s.set_recurring_reminder(id, jan31, daily, jan31));
        assert!(s.snooze_reminder(id, 86_400, jan31).is_some());
        assert!(s.note(id).unwrap().reminder.unwrap().repeat.is_some());
        // Civil conversion round-trips across the sane range.
        for at in [0, 86_400, jan31, MAX_REMINDER_AT] {
            let (y, m, d, secs) = civil_from_unix(at);
            assert_eq!(unix_from_civil(y, m, u32::from(d), secs), Some(at));
        }
    }

    #[test]
    fn reminders_lifecycle_view_and_counts() {
        let now = 1_767_744_000; // 2026-12-15 12:00 UTC-ish
        let mut s = Store::new();
        let a = s.create_note("Overdue", "x", None, now);
        let b = s.create_note("Soon", "x", None, now);
        let c = s.create_note("Later", "x", None, now);
        let d = s.create_note("Done", "x", None, now);
        assert!(s.set_reminder(a, now - 2 * 86_400, now));
        assert!(s.set_reminder(b, now + 3_600, now));
        assert!(s.set_reminder(c, now + 5 * 86_400, now));
        assert!(s.set_reminder(d, now - 86_400, now));
        assert!(s.set_reminder_done(d, true, now));
        assert!(!s.set_reminder_done(d, true, now), "already done");
        // Due order, done excluded, pinned does not reorder.
        s.set_pinned(c, true);
        let ids: Vec<Id> = s.list(&View::Reminders).iter().map(|n| n.id).collect();
        assert_eq!(ids, vec![a, b, c]);
        assert_eq!(s.reminder_counts(now), (1, 1, 1));
        assert_eq!(
            s.note(a).unwrap().reminder_state(now),
            ReminderState::Overdue
        );
        assert_eq!(
            s.note(b).unwrap().reminder_state(now),
            ReminderState::DueSoon
        );
        assert_eq!(
            s.note(c).unwrap().reminder_state(now),
            ReminderState::Upcoming
        );
        assert_eq!(s.note(d).unwrap().reminder_state(now), ReminderState::Done);
        // Snooze overdue counts from now; done cannot snooze.
        assert_eq!(s.snooze_reminder(a, 86_400, now), Some(now + 86_400));
        assert_eq!(s.snooze_reminder(d, 86_400, now), None);
        // Range + trash guards; duplicate drops the reminder.
        assert!(!s.set_reminder(a, -1, now));
        assert!(!s.set_reminder(a, MAX_REMINDER_AT + 1, now));
        let copy = s.duplicate_note(b, now).unwrap();
        assert_eq!(s.note(copy).unwrap().reminder, None);
        s.trash(b, now);
        assert!(!s.set_reminder(b, now + 60, now), "trashed refused");
        assert!(s.clear_reminder(c, now));
        assert!(!s.clear_reminder(c, now), "nothing to clear");
        let stats = s.stats();
        assert_eq!(stats.reminders_pending, 1); // a (b trashed, c cleared)
        assert_eq!(stats.reminders_done, 1);
    }

    #[test]
    fn snapshot_revisions_batch_matches_single_semantics() {
        let mut s = Store::new();
        let a = s.create_note("A", "a0", None, 0);
        let b = s.create_note("B", "b0", None, 0);
        // Duplicate and missing ids are ignored; order is input order.
        s.snapshot_revisions_batch(&[b, a, b, 9999], 10);
        assert_eq!(s.revisions_for(a).len(), 1);
        assert_eq!(s.revisions_for(b).len(), 1);
        assert!(
            s.revisions_for(b)[0].id < s.revisions_for(a)[0].id,
            "ids allocated in input order"
        );
        // Identical-to-newest is a no-op, as in snapshot_revision.
        s.snapshot_revisions_batch(&[a, b], 20);
        assert_eq!(s.revisions.len(), 2);
        // Prune to the unpinned cap per note in one batch.
        for i in 1..=(MAX_REVISIONS_PER_NOTE + 5) {
            s.set_body(a, &format!("a{i}"), (i as i64) * 1_000);
        }
        assert_eq!(s.revisions_for(a).len(), MAX_REVISIONS_PER_NOTE);
        s.set_body(a, "final", 999_000);
        s.snapshot_revisions_batch(&[a], 999_100);
        assert_eq!(s.revisions_for(a).len(), MAX_REVISIONS_PER_NOTE);
        assert_eq!(s.revisions_for(a)[0].body, "final");
    }
}
