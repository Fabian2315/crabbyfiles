//! Explorer "Group by" depth, multi-key sorting, structured in-folder
//! filtering, and selection summaries (Leap-4).
//!
//! Pure model code over [`Entry`] slices: no filesystem access, no clock
//! reads (callers pass `now_unix` and the local UTC offset), so every
//! bucket boundary is deterministic and unit-testable. The app layer
//! renders group headers from [`EntryGroup`] and persists collapsed
//! groups via [`CollapsedGroups`] serialization.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::entry::{natural_cmp, Entry, Kind, SortKey};

// ---------------------------------------------------------------------
// Civil date helpers (proleptic Gregorian, Howard Hinnant's algorithm)
// ---------------------------------------------------------------------

/// Days since 1970-01-01 for a civil date. Valid for any year.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64; // Mar=0..Feb=11
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil (year, month, day) for days since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0..Feb=11
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Local day number (days since epoch in the caller's timezone) for a
/// Unix timestamp and a UTC offset in minutes (e.g. -300 for EST).
pub fn local_day(unix: i64, offset_minutes: i32) -> i64 {
    (unix + i64::from(offset_minutes) * 60).div_euclid(86_400)
}

/// Weekday of a day number: 0 = Monday .. 6 = Sunday.
/// 1970-01-01 was a Thursday.
pub fn weekday_mon0(day: i64) -> i64 {
    (day + 3).rem_euclid(7)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse a strict `YYYY-MM-DD` date to a day number, rejecting
/// impossible dates (2026-02-30) rather than rolling over.
pub fn parse_date(s: &str) -> Option<i64> {
    // Strict YYYY-MM-DD: exactly 4-2-2 ASCII digits. Signed,
    // unpadded, or over-wide fields are not this format, and an
    // unbounded year must not overflow the civil-date arithmetic.
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !b
        .iter()
        .enumerate()
        .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return None;
    }
    let y: i64 = s[..4].parse().ok()?;
    let m: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    if y == 0 || !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

// ---------------------------------------------------------------------
// Grouping
// ---------------------------------------------------------------------

/// What a listing is grouped by (Explorer's "Group by" menu).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GroupKey {
    #[default]
    None,
    Name,
    Type,
    Size,
    Modified,
    Extension,
}

impl GroupKey {
    pub fn label(self) -> &'static str {
        match self {
            GroupKey::None => "None",
            GroupKey::Name => "Name",
            GroupKey::Type => "Type",
            GroupKey::Size => "Size",
            GroupKey::Modified => "Date modified",
            GroupKey::Extension => "Extension",
        }
    }

    pub fn from_str(s: &str) -> Option<GroupKey> {
        match s.to_ascii_lowercase().as_str() {
            "none" | "off" => Some(GroupKey::None),
            "name" => Some(GroupKey::Name),
            "type" | "kind" => Some(GroupKey::Type),
            "size" => Some(GroupKey::Size),
            "modified" | "date" => Some(GroupKey::Modified),
            "extension" | "ext" => Some(GroupKey::Extension),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GroupKey::None => "none",
            GroupKey::Name => "name",
            GroupKey::Type => "type",
            GroupKey::Size => "size",
            GroupKey::Modified => "modified",
            GroupKey::Extension => "extension",
        }
    }
}

/// One rendered group: a header label plus the indices (into the
/// caller's entry slice) that belong to it, in display order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryGroup {
    /// Stable identity for collapse persistence (never localized).
    pub id: String,
    pub label: String,
    pub indices: Vec<usize>,
    /// Sum of file sizes in the group (folders count 0).
    pub total_size: u64,
    pub folder_count: usize,
}

impl EntryGroup {
    pub fn count(&self) -> usize {
        self.indices.len()
    }
}

/// Explorer-style relative date bucket for a modification day, given
/// today's local day. Returns (stable id, label, rank) where rank
/// orders buckets newest-first when ascending is false.
pub fn date_bucket(modified_day: i64, today: i64) -> (&'static str, &'static str, i64) {
    if modified_day > today {
        return ("future", "Future", 0);
    }
    if modified_day == today {
        return ("today", "Today", 1);
    }
    if modified_day == today - 1 {
        return ("yesterday", "Yesterday", 2);
    }
    // Weeks start Monday, matching Explorer's This week / Last week.
    let this_week_start = today - weekday_mon0(today);
    if modified_day >= this_week_start {
        return ("this-week", "This week", 3);
    }
    if modified_day >= this_week_start - 7 {
        return ("last-week", "Last week", 4);
    }
    let (ty, tm, _) = civil_from_days(today);
    let (my, mm, _) = civil_from_days(modified_day);
    if my == ty && mm == tm {
        return ("this-month", "This month", 5);
    }
    let (py, pm) = if tm == 1 { (ty - 1, 12) } else { (ty, tm - 1) };
    if my == py && mm == pm {
        return ("last-month", "Last month", 6);
    }
    if my == ty {
        return ("earlier-this-year", "Earlier this year", 7);
    }
    if my == ty - 1 {
        return ("last-year", "Last year", 8);
    }
    ("long-ago", "A long time ago", 9)
}

/// Explorer size buckets: (id, label, rank, exclusive upper bound).
const SIZE_BUCKETS: &[(&str, &str, u64)] = &[
    ("empty", "Empty (0 KB)", 1),
    ("tiny", "Tiny (0 - 16 KB)", 16 * 1024),
    ("small", "Small (16 KB - 1 MB)", 1024 * 1024),
    ("medium", "Medium (1 - 128 MB)", 128 * 1024 * 1024),
    ("large", "Large (128 MB - 1 GB)", 1024 * 1024 * 1024),
    ("huge", "Huge (1 - 4 GB)", 4 * 1024 * 1024 * 1024),
    ("gigantic", "Gigantic (> 4 GB)", u64::MAX),
];

pub fn size_bucket(size: u64) -> (&'static str, &'static str, i64) {
    for (i, (id, label, upper)) in SIZE_BUCKETS.iter().enumerate() {
        if size < *upper {
            return (id, label, i as i64);
        }
    }
    let last = SIZE_BUCKETS.len() - 1;
    (SIZE_BUCKETS[last].0, SIZE_BUCKETS[last].1, last as i64)
}

/// Explorer name buckets: A-H, I-P, Q-Z, 0-9, Other.
pub fn name_bucket(name: &str) -> (&'static str, &'static str, i64) {
    match name.chars().next() {
        Some(c) if c.is_ascii_digit() => ("0-9", "0 - 9", 0),
        Some(c) => match c.to_ascii_uppercase() {
            'A'..='H' => ("a-h", "A - H", 1),
            'I'..='P' => ("i-p", "I - P", 2),
            'Q'..='Z' => ("q-z", "Q - Z", 3),
            _ => ("other", "Other", 4),
        },
        None => ("other", "Other", 4),
    }
}

struct Bucket {
    id: String,
    label: String,
    rank: i64,
    sort_text: String,
}

fn bucket_for(e: &Entry, key: GroupKey, today: i64, offset_minutes: i32) -> Bucket {
    match key {
        GroupKey::None => Bucket {
            id: "all".into(),
            label: "All items".into(),
            rank: 0,
            sort_text: String::new(),
        },
        GroupKey::Name => {
            let (id, label, rank) = name_bucket(&e.name);
            Bucket {
                id: id.into(),
                label: label.into(),
                rank,
                sort_text: id.into(),
            }
        }
        GroupKey::Type => Bucket {
            id: format!("type:{}", e.kind.label().to_ascii_lowercase()),
            label: e.kind.label().into(),
            rank: 0,
            sort_text: e.kind.label().to_ascii_lowercase(),
        },
        GroupKey::Size => {
            if e.is_dir {
                // Folders have no meaningful size bucket; Explorer
                // keeps them together ahead of sized files.
                Bucket {
                    id: "folders".into(),
                    label: "Folders".into(),
                    rank: -1,
                    sort_text: String::new(),
                }
            } else {
                let (id, label, rank) = size_bucket(e.size);
                Bucket {
                    id: id.into(),
                    label: label.into(),
                    rank,
                    sort_text: id.into(),
                }
            }
        }
        GroupKey::Modified => {
            if e.modified_unix <= 0 {
                Bucket {
                    id: "unknown-date".into(),
                    label: "Unknown date".into(),
                    rank: 10,
                    sort_text: String::new(),
                }
            } else {
                let day = local_day(e.modified_unix, offset_minutes);
                let (id, label, rank) = date_bucket(day, today);
                // date_bucket ranks newest-first; group order wants
                // ascending = chronological (oldest bucket first),
                // unknown date (rank 10 above) last.
                Bucket {
                    id: id.into(),
                    label: label.into(),
                    rank: 9 - rank,
                    sort_text: id.into(),
                }
            }
        }
        GroupKey::Extension => {
            if e.is_dir {
                Bucket {
                    id: "folders".into(),
                    label: "Folders".into(),
                    rank: -1,
                    sort_text: String::new(),
                }
            } else if e.extension.is_empty() {
                Bucket {
                    id: "ext:none".into(),
                    label: "No extension".into(),
                    rank: 1,
                    sort_text: "\u{10ffff}".into(),
                }
            } else {
                Bucket {
                    id: format!("ext:{}", e.extension),
                    label: format!(".{}", e.extension),
                    rank: 0,
                    sort_text: e.extension.clone(),
                }
            }
        }
    }
}

/// Group entries for display. Input order is preserved inside each
/// group (callers sort first); groups are ordered by bucket rank
/// (then label) ascending, or fully reversed when `ascending` is
/// false — except the Folders group, which stays first in both
/// directions, matching folders-on-top sorting. Empty groups are
/// never emitted; `GroupKey::None` yields a single "All items" group
/// (or no group at all for an empty listing).
pub fn group_entries(
    entries: &[Entry],
    key: GroupKey,
    ascending: bool,
    now_unix: i64,
    offset_minutes: i32,
) -> Vec<EntryGroup> {
    group_indexed(
        entries.iter().enumerate().map(|(i, e)| (i, e)),
        key,
        ascending,
        now_unix,
        offset_minutes,
    )
}

/// Group a subset of a listing (the filtered visible indices, in
/// display order) without cloning entries. Returned group indices
/// are the caller's original indices, so a filtered + grouped view
/// maps straight back into the full entry list.
fn group_indexed<'a>(
    items: impl Iterator<Item = (usize, &'a Entry)>,
    key: GroupKey,
    ascending: bool,
    now_unix: i64,
    offset_minutes: i32,
) -> Vec<EntryGroup> {
    let today = local_day(now_unix, offset_minutes);
    // Preserve first-seen bucket order while collecting, then sort.
    let mut buckets: Vec<(Bucket, EntryGroup)> = Vec::new();
    for (i, e) in items {
        let b = bucket_for(e, key, today, offset_minutes);
        let pos = match buckets.iter().position(|(existing, _)| existing.id == b.id) {
            Some(p) => p,
            None => {
                buckets.push((
                    Bucket {
                        id: b.id.clone(),
                        label: b.label.clone(),
                        rank: b.rank,
                        sort_text: b.sort_text.clone(),
                    },
                    EntryGroup {
                        id: b.id.clone(),
                        label: b.label.clone(),
                        indices: Vec::new(),
                        total_size: 0,
                        folder_count: 0,
                    },
                ));
                buckets.len() - 1
            }
        };
        let group = &mut buckets[pos].1;
        group.indices.push(i);
        if e.is_dir {
            group.folder_count += 1;
        } else {
            group.total_size = group.total_size.saturating_add(e.size);
        }
    }
    buckets.sort_by(|(a, _), (b, _)| {
        // Folders group pinned first regardless of direction.
        let a_folders = a.id == "folders";
        let b_folders = b.id == "folders";
        if a_folders != b_folders {
            return if a_folders {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        let ord = a
            .rank
            .cmp(&b.rank)
            .then_with(|| natural_cmp(&a.sort_text, &b.sort_text));
        if ascending {
            ord
        } else {
            ord.reverse()
        }
    });
    buckets.into_iter().map(|(_, g)| g).collect()
}

/// Collapsed-group state, persisted per folder by the app layer.
/// Serializes as one group id per line; unknown ids are kept (a group
/// may reappear when files change) but bounded to avoid unbounded
/// growth from a corrupt file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollapsedGroups {
    ids: BTreeSet<String>,
}

pub const MAX_COLLAPSED_GROUPS: usize = 256;

impl CollapsedGroups {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_collapsed(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    /// Toggle one group; returns the new collapsed state.
    pub fn toggle(&mut self, id: &str) -> bool {
        if self.ids.remove(id) {
            false
        } else {
            if self.ids.len() < MAX_COLLAPSED_GROUPS {
                self.ids.insert(id.to_string());
            }
            true
        }
    }

    pub fn set(&mut self, id: &str, collapsed: bool) {
        if collapsed {
            if self.ids.len() < MAX_COLLAPSED_GROUPS {
                self.ids.insert(id.to_string());
            }
        } else {
            self.ids.remove(id);
        }
    }

    pub fn collapse_all(&mut self, groups: &[EntryGroup]) {
        for g in groups {
            self.set(&g.id, true);
        }
    }

    pub fn expand_all(&mut self) {
        self.ids.clear();
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Collapsed group ids in sorted order (for array-form stores
    /// such as the session / per-folder view sidecars).
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.ids.iter().map(|s| s.as_str())
    }

    pub fn serialize(&self) -> String {
        self.ids.iter().cloned().collect::<Vec<_>>().join("\n")
    }

    pub fn parse(text: &str) -> CollapsedGroups {
        let mut out = CollapsedGroups::new();
        for line in text.lines() {
            let id = line.trim();
            if !id.is_empty() && id.len() <= 128 {
                out.set(id, true);
            }
        }
        out
    }

    /// Visible row count for a grouped listing: one header row per
    /// group plus member rows of expanded groups. Drives the
    /// virtualized viewport height.
    pub fn visible_rows(&self, groups: &[EntryGroup]) -> usize {
        groups
            .iter()
            .map(|g| {
                1 + if self.is_collapsed(&g.id) {
                    0
                } else {
                    g.count()
                }
            })
            .sum()
    }
}

// ---------------------------------------------------------------------
// Multi-key sorting
// ---------------------------------------------------------------------

// ---------------------------------------------------------------------
// Grouped visible order (app wiring): filtered indices -> display
// order with header bands and collapsed groups removed.
// ---------------------------------------------------------------------

/// One group header band in a grouped listing. `at` is the position
/// in the display order the band renders before; a collapsed group
/// contributes no rows, so its band sits at the position its first
/// row would have occupied (several bands may share one `at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupHeader {
    pub at: usize,
    pub id: String,
    pub label: String,
    pub count: usize,
    pub total_size: u64,
    pub folder_count: usize,
    pub collapsed: bool,
}

/// Result of applying group-by to a filtered visible index list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupedVisible {
    /// Entry indices in display order, collapsed groups excluded.
    pub order: Vec<usize>,
    /// Header bands in display order (empty when grouping is off).
    pub headers: Vec<GroupHeader>,
    pub group_count: usize,
    /// Rows hidden because their group is collapsed.
    pub hidden_by_collapse: usize,
}

/// Apply group-by to the filtered `visible` indices of `entries`.
/// Input order is preserved inside each group (callers sort first);
/// `GroupKey::None` is a passthrough with no headers. Out-of-range
/// visible indices are skipped rather than panicking, so a stale
/// filter result can never crash the listing.
pub fn grouped_visible_order(
    entries: &[Entry],
    visible: &[usize],
    key: GroupKey,
    ascending: bool,
    now_unix: i64,
    offset_minutes: i32,
    collapsed: &CollapsedGroups,
) -> GroupedVisible {
    if key == GroupKey::None {
        return GroupedVisible {
            order: visible
                .iter()
                .copied()
                .filter(|&i| i < entries.len())
                .collect(),
            headers: Vec::new(),
            group_count: 0,
            hidden_by_collapse: 0,
        };
    }
    let groups = group_indexed(
        visible
            .iter()
            .filter_map(|&i| entries.get(i).map(|e| (i, e))),
        key,
        ascending,
        now_unix,
        offset_minutes,
    );
    let mut out = GroupedVisible {
        group_count: groups.len(),
        ..Default::default()
    };
    for g in groups {
        let is_collapsed = collapsed.is_collapsed(&g.id);
        out.headers.push(GroupHeader {
            at: out.order.len(),
            id: g.id,
            label: g.label,
            count: g.indices.len(),
            total_size: g.total_size,
            folder_count: g.folder_count,
            collapsed: is_collapsed,
        });
        if is_collapsed {
            out.hidden_by_collapse += g.indices.len();
        } else {
            out.order.extend(g.indices);
        }
    }
    out
}

/// What a y offset inside grouped list content hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupedHit {
    Header(usize),
    Row(usize),
    None,
}

/// Total scrollable height of a grouped list: rows plus header bands.
pub fn grouped_content_height(
    visible_len: usize,
    header_count: usize,
    row_h: f32,
    band_h: f32,
) -> f32 {
    visible_len as f32 * row_h + header_count as f32 * band_h
}

/// Y offset (from content top, before scroll) of display row `vi`.
/// O(log groups): headers are in display order (`at` non-decreasing),
/// so the band count is a binary search, not a scan — paint calls
/// this per visible row and a huge folder grouped by extension can
/// have thousands of groups.
pub fn grouped_row_top(vi: usize, headers: &[GroupHeader], row_h: f32, band_h: f32) -> f32 {
    let bands = headers.partition_point(|h| h.at <= vi);
    vi as f32 * row_h + bands as f32 * band_h
}

/// Index of the group owning display row `vi` (last header at or
/// before it; a collapsed group shares its `at` with the next, so
/// the last such header is the expanded owner). O(log groups).
fn grouped_owner(vi: usize, headers: &[GroupHeader]) -> usize {
    headers.partition_point(|h| h.at <= vi).saturating_sub(1)
}

/// Y offset of header band `index` (headers are in display order).
pub fn grouped_header_top(index: usize, headers: &[GroupHeader], row_h: f32, band_h: f32) -> f32 {
    match headers.get(index) {
        Some(h) => h.at as f32 * row_h + index as f32 * band_h,
        None => 0.0,
    }
}

/// Inverse of the row/band layout: map a content y offset (scroll
/// already added) to the header band or display row under it.
pub fn grouped_hit(
    content_y: f32,
    visible_len: usize,
    headers: &[GroupHeader],
    row_h: f32,
    band_h: f32,
) -> GroupedHit {
    if content_y < 0.0 || row_h <= 0.0 {
        return GroupedHit::None;
    }
    let mut pos = 0.0f32;
    let mut row = 0usize;
    for (hi, h) in headers.iter().enumerate() {
        let rows_before = h.at.saturating_sub(row);
        let rows_h = rows_before as f32 * row_h;
        if content_y < pos + rows_h {
            let vi = row + ((content_y - pos) / row_h) as usize;
            return if vi < visible_len {
                GroupedHit::Row(vi)
            } else {
                GroupedHit::None
            };
        }
        pos += rows_h;
        row = h.at;
        if content_y < pos + band_h {
            return GroupedHit::Header(hi);
        }
        pos += band_h;
    }
    let vi = row + ((content_y - pos) / row_h) as usize;
    if vi < visible_len {
        GroupedHit::Row(vi)
    } else {
        GroupedHit::None
    }
}

// ---------------------------------------------------------------------
// Grouped grid geometry: header bands span the full grid width and
// each group starts on a fresh cell row (Explorer grid group-by).
// Draw, click hit-testing, wheel clamp, and keyboard scroll all
// share these so a band can never render where a click misses it.
// ---------------------------------------------------------------------

/// Visible rows owned by header `index`: from its `at` to the next
/// header's `at` (or the end of the display order). A collapsed
/// group owns zero visible rows.
fn grouped_segment_len(index: usize, visible_len: usize, headers: &[GroupHeader]) -> usize {
    let start = headers[index].at.min(visible_len);
    let end = headers
        .get(index + 1)
        .map(|h| h.at.min(visible_len))
        .unwrap_or(visible_len);
    end.saturating_sub(start)
}

fn grid_rows_for(count: usize, cols: usize) -> usize {
    count.div_ceil(cols.max(1))
}

/// Total scrollable height of a grouped grid: one band per group
/// plus each group's cell rows. Without headers this is the plain
/// grid height.
pub fn grouped_grid_content_height(
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    if headers.is_empty() {
        return grid_rows_for(visible_len, cols) as f32 * cell_h;
    }
    headers
        .iter()
        .enumerate()
        .map(|(i, _)| {
            band_h
                + grid_rows_for(grouped_segment_len(i, visible_len, headers), cols) as f32 * cell_h
        })
        .sum()
}

/// Y offset (from content top, before scroll) of header band
/// `index` in a grouped grid.
pub fn grouped_grid_header_top(
    index: usize,
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    let mut y = 0.0f32;
    for i in 0..index.min(headers.len()) {
        y += band_h
            + grid_rows_for(grouped_segment_len(i, visible_len, headers), cols) as f32 * cell_h;
    }
    y
}

/// Y offset of the cell row holding display index `vi` in a grouped
/// grid (the column is `vi`'s offset within its group, modulo
/// `cols` — see [`grouped_grid_col`]).
pub fn grouped_grid_cell_top(
    vi: usize,
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    if headers.is_empty() {
        return (vi / cols.max(1)) as f32 * cell_h;
    }
    let owner = grouped_owner(vi, headers);
    let within = vi.saturating_sub(headers[owner].at);
    grouped_grid_header_top(owner, visible_len, headers, cols, cell_h, band_h)
        + band_h
        + (within / cols.max(1)) as f32 * cell_h
}

/// Header-band tops for every group in a grouped grid, in one
/// O(groups) pass. Paint must use this (plus
/// [`grouped_grid_cell_top_with_tops`]) instead of calling
/// [`grouped_grid_header_top`] per band/cell, which is O(groups)
/// each and O(groups^2) per frame on extension-grouped huge
/// folders.
pub fn grouped_grid_header_tops(
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> Vec<f32> {
    let mut tops = Vec::with_capacity(headers.len());
    let mut y = 0.0f32;
    for i in 0..headers.len() {
        tops.push(y);
        y += band_h
            + grid_rows_for(grouped_segment_len(i, visible_len, headers), cols) as f32 * cell_h;
    }
    tops
}

/// [`grouped_grid_cell_top`] with precomputed header tops:
/// O(log groups) per cell.
pub fn grouped_grid_cell_top_with_tops(
    vi: usize,
    headers: &[GroupHeader],
    header_tops: &[f32],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> f32 {
    if headers.is_empty() {
        return (vi / cols.max(1)) as f32 * cell_h;
    }
    let owner = grouped_owner(vi, headers);
    let within = vi.saturating_sub(headers[owner].at);
    header_tops.get(owner).copied().unwrap_or(0.0) + band_h + (within / cols.max(1)) as f32 * cell_h
}

/// Column of display index `vi` within its group row.
pub fn grouped_grid_col(vi: usize, headers: &[GroupHeader], cols: usize) -> usize {
    let cols = cols.max(1);
    if headers.is_empty() {
        return vi % cols;
    }
    let owner = grouped_owner(vi, headers);
    vi.saturating_sub(headers[owner].at) % cols
}

/// Inverse of the grouped-grid layout: map a content y offset
/// (scroll already added) to a header band or to the first display
/// index of the cell row under it (add the column for the cell).
pub fn grouped_grid_hit(
    content_y: f32,
    visible_len: usize,
    headers: &[GroupHeader],
    cols: usize,
    cell_h: f32,
    band_h: f32,
) -> GroupedHit {
    if content_y < 0.0 || cell_h <= 0.0 {
        return GroupedHit::None;
    }
    if headers.is_empty() {
        let vi = (content_y / cell_h) as usize * cols.max(1);
        return if vi < visible_len {
            GroupedHit::Row(vi)
        } else {
            GroupedHit::None
        };
    }
    let mut pos = 0.0f32;
    for (hi, h) in headers.iter().enumerate() {
        if content_y < pos + band_h {
            return GroupedHit::Header(hi);
        }
        pos += band_h;
        let seg = grouped_segment_len(hi, visible_len, headers);
        let rows_h = grid_rows_for(seg, cols) as f32 * cell_h;
        if content_y < pos + rows_h {
            let row = ((content_y - pos) / cell_h) as usize;
            let vi = h.at + row * cols.max(1);
            return if vi < visible_len && vi < h.at + seg {
                GroupedHit::Row(vi)
            } else {
                GroupedHit::None
            };
        }
        pos += rows_h;
    }
    GroupedHit::None
}

// ---------------------------------------------------------------------
// Local UTC offset (Modified buckets / structured-filter dates use
// the local day, not the UTC day; trash DeletionDate is local time
// per the freedesktop spec). The TZif/POSIX parsers below are pure;
// `local_utc_offset_minutes` is the one resolver that reads the TZ
// environment / zoneinfo files on Unix and the Win32 timezone bias
// on Windows, so every caller agrees on what "local" means.
// ---------------------------------------------------------------------

/// UTC offset in minutes from TZif file bytes (`/etc/localtime`)
/// at `unix`. Handles TZif v1 and v2/v3/v4 (64-bit transition
/// block preferred). Returns None on any malformed/truncated input
/// rather than guessing an offset.
pub fn tzif_utc_offset_minutes(bytes: &[u8], unix: i64) -> Option<i32> {
    fn be32(b: &[u8], at: usize) -> Option<i64> {
        let s = b.get(at..at + 4)?;
        Some(i32::from_be_bytes([s[0], s[1], s[2], s[3]]) as i64)
    }
    // One TZif block: header (44 bytes) + transitions + type
    // indices + local-time types + abbreviations + leap records +
    // std/wall and UT indicators. Returns (offset, block_len).
    fn block(
        bytes: &[u8],
        start: usize,
        wide: bool,
    ) -> Option<(Option<i32>, usize, Vec<(i64, i32)>)> {
        if bytes.get(start..start + 4)? != b"TZif" {
            return None;
        }
        let isutcnt = be32(bytes, start + 20)? as usize;
        let isstdcnt = be32(bytes, start + 24)? as usize;
        let leapcnt = be32(bytes, start + 28)? as usize;
        let timecnt = be32(bytes, start + 32)? as usize;
        let typecnt = be32(bytes, start + 36)? as usize;
        let charcnt = be32(bytes, start + 40)? as usize;
        if typecnt == 0 || typecnt > 256 || timecnt > 100_000 {
            return None;
        }
        let trans_size = if wide { 8 } else { 4 };
        let mut at = start + 44;
        let mut transitions = Vec::with_capacity(timecnt);
        for _ in 0..timecnt {
            let t = if wide {
                let s = bytes.get(at..at + 8)?;
                i64::from_be_bytes(s.try_into().ok()?)
            } else {
                be32(bytes, at)?
            };
            transitions.push(t);
            at += trans_size;
        }
        let indices: Vec<usize> = (0..timecnt)
            .map(|i| bytes.get(at + i).map(|b| *b as usize))
            .collect::<Option<Vec<_>>>()?;
        at += timecnt;
        // Local-time types: gmtoff (i32 secs), isdst, abbr index.
        let mut offsets = Vec::with_capacity(typecnt);
        for i in 0..typecnt {
            let gmtoff = be32(bytes, at + i * 6)?;
            if !(-86_400..=86_400).contains(&gmtoff) {
                return None;
            }
            offsets.push((gmtoff / 60) as i32);
        }
        at += typecnt * 6 + charcnt;
        at += leapcnt * (trans_size + 4) + isstdcnt + isutcnt;
        if at > bytes.len() {
            return None;
        }
        let mut timeline: Vec<(i64, i32)> = Vec::with_capacity(timecnt);
        for (t, idx) in transitions.into_iter().zip(indices) {
            timeline.push((t, *offsets.get(idx)?));
        }
        // Before the first transition the first non-DST type (or
        // simply the first type) applies, per tzfile(5) guidance.
        let initial = offsets.first().copied();
        Some((initial, at - start, timeline))
    }
    let version = *bytes.get(4)?;
    let (initial, len, timeline) = block(bytes, 0, false)?;
    let (initial, timeline) = if version >= b'2' {
        // Skip the v1 block; the second header starts a 64-bit one.
        match block(bytes, len, true) {
            Some((init2, _, tl2)) => (init2.or(initial), tl2),
            None => (initial, timeline),
        }
    } else {
        (initial, timeline)
    };
    let mut offset = initial?;
    for (t, off) in timeline {
        if unix >= t {
            offset = off;
        } else {
            break;
        }
    }
    Some(offset)
}

/// UTC offset in minutes from a POSIX `TZ` value with a fixed
/// offset, e.g. `EST5` (UTC-5), `CST-8` (UTC+8), `<+05:30>-5:30`.
/// POSIX offsets are what you add to local time to get UTC, so the
/// sign flips. DST rule suffixes (`EST5EDT,M3.2.0/2,...`) are not
/// evaluated — the standard-time offset is returned and the caller
/// prefers TZif data when available. Zone names (`America/New_York`,
/// `:Europe/Berlin`) return None: resolve those via TZif instead.
pub fn posix_tz_utc_offset_minutes(tz: &str) -> Option<i32> {
    let tz = tz.trim().trim_start_matches(':');
    // Skip the zone abbreviation: letters, or <...> quoted.
    let rest = if let Some(stripped) = tz.strip_prefix('<') {
        let end = stripped.find('>')?;
        &stripped[end + 1..]
    } else {
        let n = tz.chars().take_while(|c| c.is_ascii_alphabetic()).count();
        if n < 3 {
            return None;
        }
        &tz[n..]
    };
    // Offset: [+-]hh[:mm[:ss]] — required in POSIX form.
    let (sign, rest) = match rest.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1i64, rest.strip_prefix('+').unwrap_or(rest)),
    };
    // Hours are leading digits; a DST abbreviation or rule may
    // follow directly (`EST5EDT,...`), so stop at non-digits.
    let hour_digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if hour_digits == 0 {
        return None;
    }
    let hours: i64 = rest[..hour_digits].parse().ok()?;
    let minutes: i64 = match rest[hour_digits..].strip_prefix(':') {
        Some(m) => {
            let digits: usize = m.chars().take_while(|c| c.is_ascii_digit()).count();
            if digits == 0 {
                return None;
            }
            m[..digits].parse().ok()?
        }
        None => 0,
    };
    if hours > 24 || minutes > 59 {
        return None;
    }
    // POSIX: local + offset = UTC, so UTC offset = -offset.
    Some((-sign * (hours * 60 + minutes)) as i32)
}

/// Local UTC offset in minutes at `unix`. Unix: `TZ` fixed-offset
/// form first, then its zoneinfo TZif file for a zone name
/// (`America/New_York`, path escapes refused), then
/// `/etc/localtime`. Windows: `GetTimeZoneInformation` bias + DST
/// bias for the *current* rules — a historical timestamp across a
/// DST change can be off by the DST delta there (no tz database
/// walk); Unix resolves the offset at `unix` exactly. Falls back
/// to 0 (UTC) when no source answers — never guesses. Zone files
/// are cached; `TZ` is re-read per call so a changed environment
/// is honoured.
pub fn local_utc_offset_minutes(unix: i64) -> i32 {
    #[cfg(windows)]
    {
        if let Some(offset) = windows_utc_offset_minutes() {
            return offset;
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(tz) = std::env::var("TZ") {
            if let Some(offset) = posix_tz_utc_offset_minutes(&tz) {
                return offset;
            }
            // Zone name: read its TZif file (reject path escapes).
            let name = tz.trim().trim_start_matches(':');
            if !name.is_empty()
                && !name.contains("..")
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+' | '.'))
            {
                if let Some(bytes) = zoneinfo_bytes(name) {
                    if let Some(offset) = tzif_utc_offset_minutes(&bytes, unix) {
                        return offset;
                    }
                }
            }
        }
        if let Some(bytes) = localtime_bytes() {
            if let Some(offset) = tzif_utc_offset_minutes(bytes, unix) {
                return offset;
            }
        }
    }
    let _ = unix;
    0
}

#[cfg(not(windows))]
fn localtime_bytes() -> Option<&'static [u8]> {
    static CACHE: std::sync::OnceLock<Option<Vec<u8>>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| std::fs::read("/etc/localtime").ok())
        .as_deref()
}

#[cfg(not(windows))]
fn zoneinfo_bytes(name: &str) -> Option<Vec<u8>> {
    static CACHE: std::sync::Mutex<Option<(String, Vec<u8>)>> = std::sync::Mutex::new(None);
    if let Ok(cache) = CACHE.lock() {
        if let Some((cached_name, bytes)) = &*cache {
            if cached_name == name {
                return Some(bytes.clone());
            }
        }
    }
    for base in ["/usr/share/zoneinfo", "/usr/share/lib/zoneinfo"] {
        if let Ok(bytes) = std::fs::read(format!("{base}/{name}")) {
            if let Ok(mut cache) = CACHE.lock() {
                *cache = Some((name.to_string(), bytes.clone()));
            }
            return Some(bytes);
        }
    }
    None
}

#[cfg(windows)]
fn windows_utc_offset_minutes() -> Option<i32> {
    // TIME_ZONE_INFORMATION: LONG bias, WCHAR[32] standard name,
    // SYSTEMTIME (8 x WORD) standard date, LONG standard bias,
    // WCHAR[32] daylight name, SYSTEMTIME daylight date, LONG
    // daylight bias = 172 bytes. Returns 1 = standard, 2 =
    // daylight, 0xFFFF_FFFF = failure. UTC = local + bias, so the
    // UTC offset is the negated effective bias.
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTimeZoneInformation(info: *mut u8) -> u32;
    }
    let mut info = [0u8; 172];
    let rc = unsafe { GetTimeZoneInformation(info.as_mut_ptr()) };
    if rc == 0xFFFF_FFFF {
        return None;
    }
    let long_at = |at: usize| i32::from_ne_bytes(info[at..at + 4].try_into().ok()?);
    let bias = long_at(0);
    let extra = if rc == 2 { long_at(168) } else { long_at(84) };
    Some(-(bias + extra))
}

/// Where folders sit relative to files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderPlacement {
    First,
    Last,
    /// Interleaved purely by the sort keys.
    Mixed,
}

/// One level of a multi-key sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortLevel {
    pub key: SortKey,
    pub ascending: bool,
}

/// A full sort specification: ordered levels plus folder placement.
/// Serializes as `modified:desc,name:asc;folders=first` so per-folder
/// view settings round-trip through a plain text store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortSpec {
    pub levels: Vec<SortLevel>,
    pub folders: FolderPlacement,
}

impl Default for SortSpec {
    fn default() -> Self {
        SortSpec {
            levels: vec![SortLevel {
                key: SortKey::Name,
                ascending: true,
            }],
            folders: FolderPlacement::First,
        }
    }
}

impl SortSpec {
    pub fn single(key: SortKey, ascending: bool) -> SortSpec {
        SortSpec {
            levels: vec![SortLevel { key, ascending }],
            folders: FolderPlacement::First,
        }
    }

    /// Clicking a column header: same key flips direction and becomes
    /// primary; a new key becomes primary ascending, demoting the old
    /// primary to tie-breaker (Explorer shift-click behavior, capped
    /// at 3 levels, duplicates removed).
    pub fn click_column(&mut self, key: SortKey) {
        if let Some(first) = self.levels.first_mut() {
            if first.key == key {
                first.ascending = !first.ascending;
                return;
            }
        }
        self.levels.retain(|l| l.key != key);
        self.levels.insert(
            0,
            SortLevel {
                key,
                ascending: true,
            },
        );
        self.levels.truncate(3);
    }

    pub fn serialize(&self) -> String {
        let mut parts: Vec<String> = self
            .levels
            .iter()
            .map(|l| {
                let k = match l.key {
                    SortKey::Name => "name",
                    SortKey::Type => "type",
                    SortKey::Size => "size",
                    SortKey::Modified => "modified",
                    SortKey::Extension => "extension",
                };
                format!("{}:{}", k, if l.ascending { "asc" } else { "desc" })
            })
            .collect();
        parts.push(
            match self.folders {
                FolderPlacement::First => "folders=first",
                FolderPlacement::Last => "folders=last",
                FolderPlacement::Mixed => "folders=mixed",
            }
            .to_string(),
        );
        parts.join(",")
    }

    /// Parse a serialized spec. Unknown tokens are skipped rather
    /// than failing the whole view restore; an empty result falls
    /// back to the default name-ascending spec.
    pub fn parse(text: &str) -> SortSpec {
        let mut spec = SortSpec {
            levels: Vec::new(),
            folders: FolderPlacement::First,
        };
        for token in text.split([',', ';']) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if let Some(v) = token.strip_prefix("folders=") {
                spec.folders = match v {
                    "last" => FolderPlacement::Last,
                    "mixed" => FolderPlacement::Mixed,
                    _ => FolderPlacement::First,
                };
                continue;
            }
            let (k, dir) = match token.split_once(':') {
                Some((k, d)) => (k, d),
                None => (token, "asc"),
            };
            if let Some(key) = SortKey::from_str(k) {
                if !spec.levels.iter().any(|l| l.key == key) && spec.levels.len() < 3 {
                    spec.levels.push(SortLevel {
                        key,
                        ascending: !matches!(dir, "desc" | "descending" | "-"),
                    });
                }
            }
        }
        if spec.levels.is_empty() {
            spec.levels.push(SortLevel {
                key: SortKey::Name,
                ascending: true,
            });
        }
        spec
    }
}

fn compare_level(a: &Entry, b: &Entry, level: SortLevel) -> Ordering {
    let ord = match level.key {
        SortKey::Name => natural_cmp(&a.name, &b.name),
        SortKey::Type => a
            .kind
            .label()
            .cmp(b.kind.label())
            .then_with(|| natural_cmp(&a.extension, &b.extension)),
        SortKey::Size => a.size.cmp(&b.size),
        SortKey::Modified => a.modified_unix.cmp(&b.modified_unix),
        SortKey::Extension => natural_cmp(&a.extension, &b.extension),
    };
    if level.ascending {
        ord
    } else {
        ord.reverse()
    }
}

/// Sort with a full [`SortSpec`]. Name (natural, ascending) is always
/// the final tie-breaker so ordering is total and stable across
/// reloads even when every level ties.
pub fn sort_entries_spec(entries: &mut [Entry], spec: &SortSpec) {
    entries.sort_unstable_by(|a, b| {
        if spec.folders != FolderPlacement::Mixed && a.is_dir != b.is_dir {
            let folders_first = spec.folders == FolderPlacement::First;
            return if a.is_dir == folders_first {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        for level in &spec.levels {
            let ord = compare_level(a, b, *level);
            if ord != Ordering::Equal {
                return ord;
            }
        }
        natural_cmp(&a.name, &b.name)
    });
}

// ---------------------------------------------------------------------
// Structured in-folder filtering
// ---------------------------------------------------------------------

/// Case-insensitive wildcard match: `*` matches any run, `?` one
/// character. Iterative two-pointer with backtracking (no recursion,
/// no exponential blowup on adversarial patterns).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let t: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Parse a human size: `1024`, `16kb`, `1.5mb`, `2gib`, `4GB`.
/// Decimal suffixes (KB/MB/GB) are powers of 1000, binary (KiB/MiB/
/// GiB, or a bare K/M/G) powers of 1024 — matching how Explorer and
/// `ls -h` label them. Returns None on garbage or overflow.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let Some(split) = s.find(|c: char| c.is_ascii_alphabetic()) else {
        // Bare byte count: canonical digits only (no sign).
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return s.parse::<u64>().ok();
    };
    if split == 0 {
        return None;
    }
    let (num, unit) = (&s[..split], &s[split..]);
    // Documented decimal form only: digits with an optional
    // fractional part. Scientific notation, signs, "inf"/"nan",
    // and bare-dot forms are garbage here, not sizes.
    let (int_part, frac_part) = match num.split_once('.') {
        Some((i, f)) => (i, f),
        None => (num, ""),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || frac_part.len() > 18
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
        || (num.contains('.') && frac_part.is_empty())
    {
        return None;
    }
    let mult: u128 = match unit.to_ascii_lowercase().as_str() {
        "b" => 1,
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "tb" => 1_000_000_000_000,
        "k" | "kib" => 1024,
        "m" | "mib" => 1024u128.pow(2),
        "g" | "gib" => 1024u128.pow(3),
        "t" | "tib" => 1024u128.pow(4),
        _ => return None,
    };
    // Exact integer arithmetic: a float round-trip saturates
    // overflow to u64::MAX and loses low bits above 2^53, both of
    // which would report a size the input never named.
    let int_value: u128 = int_part.parse().ok()?;
    let mut bytes = int_value.checked_mul(mult)?;
    if !frac_part.is_empty() {
        let frac_value: u128 = frac_part.parse().ok()?;
        let denom = 10u128.pow(frac_part.len() as u32);
        bytes = bytes.checked_add((frac_value * mult + denom / 2) / denom)?;
    }
    u64::try_from(bytes).ok()
}

/// A structured filter over a folder listing. All set fields must
/// match (AND); within `extensions`/`kinds` any one matches (OR).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EntryFilter {
    /// Wildcard pattern matched against the name (no wildcards =
    /// substring match).
    pub name_pattern: Option<String>,
    pub extensions: Vec<String>,
    pub kinds: Vec<Kind>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    /// Inclusive local-day bounds on modification date.
    pub modified_from_day: Option<i64>,
    pub modified_to_day: Option<i64>,
    pub folders_only: bool,
    pub files_only: bool,
    /// `None` keeps the caller's hidden policy; `Some(false)` hides
    /// hidden entries even if the listing shows them, and vice versa.
    pub include_hidden: Option<bool>,
}

impl EntryFilter {
    pub fn is_empty(&self) -> bool {
        *self == EntryFilter::default()
    }

    pub fn matches(&self, e: &Entry, offset_minutes: i32) -> bool {
        if self.folders_only && !e.is_dir {
            return false;
        }
        if self.files_only && e.is_dir {
            return false;
        }
        if let Some(include) = self.include_hidden {
            if e.is_hidden && !include {
                return false;
            }
        }
        if let Some(pattern) = &self.name_pattern {
            let ok = if pattern.contains(['*', '?']) {
                wildcard_match(pattern, &e.name)
            } else {
                e.name.to_lowercase().contains(&pattern.to_lowercase())
            };
            if !ok {
                return false;
            }
        }
        if !self.extensions.is_empty() && !self.extensions.iter().any(|x| x == &e.extension) {
            return false;
        }
        if !self.kinds.is_empty() && !self.kinds.contains(&e.kind) {
            return false;
        }
        // Size bounds apply to files; folders pass unless folders are
        // excluded, since their size is not yet computed.
        if !e.is_dir {
            if let Some(min) = self.min_size {
                if e.size < min {
                    return false;
                }
            }
            if let Some(max) = self.max_size {
                if e.size > max {
                    return false;
                }
            }
        }
        if self.modified_from_day.is_some() || self.modified_to_day.is_some() {
            if e.modified_unix <= 0 {
                return false;
            }
            let day = local_day(e.modified_unix, offset_minutes);
            if let Some(from) = self.modified_from_day {
                if day < from {
                    return false;
                }
            }
            if let Some(to) = self.modified_to_day {
                if day > to {
                    return false;
                }
            }
        }
        true
    }

    /// Indices of matching entries, in listing order.
    pub fn apply(&self, entries: &[Entry], offset_minutes: i32) -> Vec<usize> {
        entries
            .iter()
            .enumerate()
            .filter(|(_, e)| self.matches(e, offset_minutes))
            .map(|(i, _)| i)
            .collect()
    }
}

/// Why a filter query failed to parse; carries the offending token so
/// the UI can point at it instead of silently filtering wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterParseError {
    pub token: String,
    pub reason: &'static str,
}

fn kind_from_str(s: &str) -> Option<Kind> {
    match s.to_ascii_lowercase().as_str() {
        "folder" | "folders" | "dir" => Some(Kind::Folder),
        "image" | "images" | "picture" | "pictures" => Some(Kind::Image),
        "video" | "videos" | "movie" | "movies" => Some(Kind::Video),
        "audio" | "music" | "sound" => Some(Kind::Audio),
        "document" | "documents" | "doc" | "docs" => Some(Kind::Document),
        "spreadsheet" | "spreadsheets" | "sheet" | "sheets" => Some(Kind::Spreadsheet),
        "presentation" | "presentations" | "slides" => Some(Kind::Presentation),
        "archive" | "archives" | "zip" => Some(Kind::Archive),
        "code" | "source" => Some(Kind::Code),
        "text" => Some(Kind::Text),
        "executable" | "program" | "programs" | "app" | "apps" => Some(Kind::Executable),
        "link" | "links" | "shortcut" | "shortcuts" => Some(Kind::Link),
        "other" | "file" | "files" => Some(Kind::Other),
        _ => None,
    }
}

/// Parse a filter-bar query. Grammar (space-separated, AND):
/// - bare word or `*.ext` pattern: name substring / wildcard
/// - `ext:png,jpg` (leading dot optional)
/// - `kind:image,video`
/// - `size:>1mb`, `size:<16kb`, `size:1mb..128mb`
/// - `modified:>2026-01-01`, `modified:<2026-12-31`,
///   `modified:2026-01-01..2026-06-30`, `modified:today|yesterday|week|month`
///   (relative forms need `today`, the caller's local day)
/// - `folders` / `files` / `hidden:yes|no`
///
/// Unknown `key:value` tokens are an error, never silently treated as
/// a name search — a typo must not produce a mysteriously empty list.
/// Whether a filter-bar query should be parsed as a structured
/// filter (see [`parse_filter_query`]) rather than a plain name
/// substring search. True only when a token uses a known
/// `key:value` key, so ordinary searches containing a colon
/// (e.g. a file named `notes: draft`) and bare words like
/// `files` keep their existing substring meaning.
pub fn is_structured_filter_query(query: &str) -> bool {
    query.split_whitespace().any(|token| {
        token.split_once(':').is_some_and(|(key, _)| {
            matches!(
                key.to_ascii_lowercase().as_str(),
                "ext" | "extension" | "kind" | "type" | "size" | "modified" | "hidden"
            )
        })
    })
}

pub fn parse_filter_query(query: &str, today: i64) -> Result<EntryFilter, FilterParseError> {
    let mut f = EntryFilter::default();
    let err = |token: &str, reason: &'static str| FilterParseError {
        token: token.to_string(),
        reason,
    };
    for token in query.split_whitespace() {
        match token.to_ascii_lowercase().as_str() {
            "folders" | "folder" => {
                f.folders_only = true;
                continue;
            }
            "files" => {
                f.files_only = true;
                continue;
            }
            _ => {}
        }
        let Some((key, value)) = token.split_once(':') else {
            // Bare name term; multiple terms join into one substring
            // search only if no wildcards are involved.
            match &mut f.name_pattern {
                None => f.name_pattern = Some(token.to_string()),
                Some(existing) => {
                    existing.push(' ');
                    existing.push_str(token);
                }
            }
            continue;
        };
        match key.to_ascii_lowercase().as_str() {
            "ext" | "extension" => {
                for part in value.split(',') {
                    let ext = part.trim().trim_start_matches('.').to_ascii_lowercase();
                    if ext.is_empty() {
                        return Err(err(token, "empty extension"));
                    }
                    if !f.extensions.contains(&ext) {
                        f.extensions.push(ext);
                    }
                }
            }
            "kind" | "type" => {
                for part in value.split(',') {
                    match kind_from_str(part.trim()) {
                        Some(k) => {
                            if !f.kinds.contains(&k) {
                                f.kinds.push(k);
                            }
                        }
                        None => return Err(err(token, "unknown kind")),
                    }
                }
            }
            "size" => {
                if let Some((lo, hi)) = value.split_once("..") {
                    f.min_size = Some(parse_size_or_raw(lo).ok_or_else(|| err(token, "bad size"))?);
                    f.max_size = Some(parse_size_or_raw(hi).ok_or_else(|| err(token, "bad size"))?);
                } else if let Some(v) = value.strip_prefix(">=") {
                    f.min_size = Some(parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?);
                } else if let Some(v) = value.strip_prefix("<=") {
                    f.max_size = Some(parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?);
                } else if let Some(v) = value.strip_prefix('>') {
                    // Strictly greater: store min as bound + 1.
                    let n = parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?;
                    f.min_size = Some(n.saturating_add(1));
                } else if let Some(v) = value.strip_prefix('<') {
                    let n = parse_size_or_raw(v).ok_or_else(|| err(token, "bad size"))?;
                    f.max_size = Some(n.saturating_sub(1));
                } else {
                    return Err(err(token, "size needs >, <, >=, <=, or a..b"));
                }
                if let (Some(lo), Some(hi)) = (f.min_size, f.max_size) {
                    if lo > hi {
                        return Err(err(token, "size range is empty"));
                    }
                }
            }
            "modified" | "date" => {
                let v = value.to_ascii_lowercase();
                match v.as_str() {
                    "today" => {
                        f.modified_from_day = Some(today);
                        f.modified_to_day = Some(today);
                    }
                    "yesterday" => {
                        f.modified_from_day = Some(today - 1);
                        f.modified_to_day = Some(today - 1);
                    }
                    "week" => {
                        f.modified_from_day = Some(today - weekday_mon0(today));
                        f.modified_to_day = Some(today);
                    }
                    "month" => {
                        let (y, m, _) = civil_from_days(today);
                        f.modified_from_day = Some(days_from_civil(y, m, 1));
                        f.modified_to_day = Some(today);
                    }
                    _ => {
                        if let Some((lo, hi)) = v.split_once("..") {
                            f.modified_from_day =
                                Some(parse_date(lo).ok_or_else(|| err(token, "bad date"))?);
                            f.modified_to_day =
                                Some(parse_date(hi).ok_or_else(|| err(token, "bad date"))?);
                        } else if let Some(d) = v.strip_prefix('>') {
                            let day = parse_date(d).ok_or_else(|| err(token, "bad date"))?;
                            f.modified_from_day = Some(day + 1);
                        } else if let Some(d) = v.strip_prefix('<') {
                            let day = parse_date(d).ok_or_else(|| err(token, "bad date"))?;
                            f.modified_to_day = Some(day - 1);
                        } else if let Some(day) = parse_date(&v) {
                            f.modified_from_day = Some(day);
                            f.modified_to_day = Some(day);
                        } else {
                            return Err(err(token, "bad date"));
                        }
                        if let (Some(lo), Some(hi)) = (f.modified_from_day, f.modified_to_day) {
                            if lo > hi {
                                return Err(err(token, "date range is empty"));
                            }
                        }
                    }
                }
            }
            "hidden" => {
                f.include_hidden = Some(match value.to_ascii_lowercase().as_str() {
                    "yes" | "true" | "show" => true,
                    "no" | "false" | "hide" => false,
                    _ => return Err(err(token, "hidden needs yes or no")),
                });
            }
            "name" => {
                f.name_pattern = Some(value.to_string());
            }
            _ => return Err(err(token, "unknown filter key")),
        }
    }
    if f.folders_only && f.files_only {
        return Err(FilterParseError {
            token: query.to_string(),
            reason: "folders and files are mutually exclusive",
        });
    }
    Ok(f)
}

fn parse_size_or_raw(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    parse_size(s)
}

// ---------------------------------------------------------------------
// Selection summary (status bar / properties header)
// ---------------------------------------------------------------------

/// Aggregate facts about a selection, for the status bar and the
/// multi-select properties header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionSummary {
    pub count: usize,
    pub folder_count: usize,
    pub file_count: usize,
    pub hidden_count: usize,
    pub symlink_count: usize,
    /// Sum of file sizes (folders excluded; their size is separate).
    pub total_size: u64,
    pub largest: Option<(String, u64)>,
    pub oldest_unix: Option<i64>,
    pub newest_unix: Option<i64>,
    /// (kind label, count), most frequent first, label breaks ties.
    pub kinds: Vec<(&'static str, usize)>,
    /// (extension, count) for files, most frequent first, capped.
    pub extensions: Vec<(String, usize)>,
}

pub fn summarize_selection<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> SelectionSummary {
    let mut s = SelectionSummary::default();
    let mut kind_counts: Vec<(&'static str, usize)> = Vec::new();
    let mut ext_counts: Vec<(String, usize)> = Vec::new();
    for e in entries {
        s.count += 1;
        if e.is_dir {
            s.folder_count += 1;
        } else {
            s.file_count += 1;
            s.total_size = s.total_size.saturating_add(e.size);
            if s.largest.as_ref().map(|(_, n)| e.size > *n).unwrap_or(true) {
                s.largest = Some((e.name.clone(), e.size));
            }
            let key = if e.extension.is_empty() {
                "(none)".to_string()
            } else {
                e.extension.clone()
            };
            match ext_counts.iter_mut().find(|(x, _)| *x == key) {
                Some((_, n)) => *n += 1,
                None => ext_counts.push((key, 1)),
            }
        }
        if e.is_hidden {
            s.hidden_count += 1;
        }
        if e.is_symlink {
            s.symlink_count += 1;
        }
        if e.modified_unix > 0 {
            s.oldest_unix = Some(
                s.oldest_unix
                    .map_or(e.modified_unix, |o| o.min(e.modified_unix)),
            );
            s.newest_unix = Some(
                s.newest_unix
                    .map_or(e.modified_unix, |n| n.max(e.modified_unix)),
            );
        }
        match kind_counts.iter_mut().find(|(k, _)| *k == e.kind.label()) {
            Some((_, n)) => *n += 1,
            None => kind_counts.push((e.kind.label(), 1)),
        }
    }
    kind_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    ext_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ext_counts.truncate(8);
    s.kinds = kind_counts;
    s.extensions = ext_counts;
    s
}

impl SelectionSummary {
    /// One-line status-bar text, e.g.
    /// `12 items selected (3 folders, 9 files), 1.4 MB`.
    pub fn status_line(&self) -> String {
        if self.count == 0 {
            return "No items selected".to_string();
        }
        let noun = if self.count == 1 { "item" } else { "items" };
        let mut out = format!("{} {} selected", self.count, noun);
        if self.folder_count > 0 && self.file_count > 0 {
            out.push_str(&format!(
                " ({} {}, {} {})",
                self.folder_count,
                if self.folder_count == 1 {
                    "folder"
                } else {
                    "folders"
                },
                self.file_count,
                if self.file_count == 1 {
                    "file"
                } else {
                    "files"
                },
            ));
        }
        if self.file_count > 0 {
            out.push_str(&format!(", {}", crate::entry::format_size(self.total_size)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn entry(name: &str, is_dir: bool, size: u64, modified_unix: i64) -> Entry {
        let extension = match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && !is_dir => {
                ext.to_ascii_lowercase()
            }
            _ => String::new(),
        };
        Entry {
            name: name.to_string(),
            path: PathBuf::from(format!("/tmp/{name}")),
            is_dir,
            is_symlink: false,
            is_hidden: name.starts_with('.'),
            size: if is_dir { 0 } else { size },
            modified_unix,
            kind: if is_dir {
                Kind::Folder
            } else {
                Kind::from_extension(&extension)
            },
            extension,
        }
    }

    fn unix(y: i64, m: u32, d: u32) -> i64 {
        days_from_civil(y, m, d) * 86_400 + 43_200 // noon UTC
    }

    #[test]
    fn civil_round_trip_and_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(weekday_mon0(0), 3); // Thursday
        for (y, m, d) in [
            (2026, 12, 17),
            (2024, 2, 29),
            (2000, 2, 29),
            (1900, 3, 1),
            (2038, 1, 19),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        // 2026-12-17 is a Thursday.
        assert_eq!(weekday_mon0(days_from_civil(2026, 12, 17)), 3);
        assert_eq!(parse_date("2026-02-29"), None); // 2026 not leap
        assert_eq!(parse_date("2024-02-29"), Some(days_from_civil(2024, 2, 29)));
        assert_eq!(parse_date("2026-13-01"), None);
        assert_eq!(parse_date("junk"), None);
    }

    #[test]
    fn local_day_respects_offset() {
        // 2026-12-17 02:00 UTC is still 2026-12-16 in EST (-300).
        let t = days_from_civil(2026, 12, 17) * 86_400 + 7_200;
        assert_eq!(local_day(t, 0), days_from_civil(2026, 12, 17));
        assert_eq!(local_day(t, -300), days_from_civil(2026, 12, 16));
        assert_eq!(local_day(t, 600), days_from_civil(2026, 12, 17));
    }

    #[test]
    fn date_buckets_cover_explorer_ranges() {
        // Today: Thursday 2026-12-17. Week starts Mon 2026-12-14.
        let today = days_from_civil(2026, 12, 17);
        let b = |y, m, d| date_bucket(days_from_civil(y, m, d), today).0;
        assert_eq!(b(2026, 12, 18), "future");
        assert_eq!(b(2026, 12, 17), "today");
        assert_eq!(b(2026, 12, 16), "yesterday");
        assert_eq!(b(2026, 12, 14), "this-week");
        assert_eq!(b(2026, 12, 13), "last-week");
        assert_eq!(b(2026, 12, 7), "last-week");
        assert_eq!(b(2026, 12, 6), "this-month");
        assert_eq!(b(2026, 12, 1), "this-month");
        assert_eq!(b(2026, 11, 30), "last-month");
        assert_eq!(b(2026, 11, 1), "last-month");
        assert_eq!(b(2026, 10, 31), "earlier-this-year");
        assert_eq!(b(2026, 1, 1), "earlier-this-year");
        assert_eq!(b(2025, 12, 31), "last-year");
        assert_eq!(b(2024, 6, 1), "long-ago");
        // January edge: last month is December of the prior year, and
        // it must win over last-year.
        let jan = days_from_civil(2027, 1, 15);
        assert_eq!(
            date_bucket(days_from_civil(2026, 12, 20), jan).0,
            "last-month"
        );
        assert_eq!(date_bucket(days_from_civil(2026, 6, 1), jan).0, "last-year");
    }

    #[test]
    fn size_and_name_buckets() {
        assert_eq!(size_bucket(0).0, "empty");
        assert_eq!(size_bucket(1).0, "tiny");
        assert_eq!(size_bucket(16 * 1024 - 1).0, "tiny");
        assert_eq!(size_bucket(16 * 1024).0, "small");
        assert_eq!(size_bucket(1024 * 1024).0, "medium");
        assert_eq!(size_bucket(128 * 1024 * 1024).0, "large");
        assert_eq!(size_bucket(5 * 1024 * 1024 * 1024).0, "gigantic");
        assert_eq!(name_bucket("apple.txt").0, "a-h");
        assert_eq!(name_bucket("Zebra").0, "q-z");
        assert_eq!(name_bucket("9lives").0, "0-9");
        assert_eq!(name_bucket(".hidden").0, "other");
        assert_eq!(name_bucket("").0, "other");
    }

    #[test]
    fn group_by_modified_orders_newest_last_when_ascending() {
        let now = unix(2026, 12, 17);
        let entries = vec![
            entry("old.txt", false, 10, unix(2020, 1, 1)),
            entry("new.txt", false, 20, unix(2026, 12, 17)),
            entry("mid.txt", false, 30, unix(2026, 12, 16)),
            entry("nodate.txt", false, 40, 0),
        ];
        let groups = group_entries(&entries, GroupKey::Modified, true, now, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        // Ascending = oldest bucket first, unknown date last.
        assert_eq!(ids, ["long-ago", "yesterday", "today", "unknown-date"]);
        let groups = group_entries(&entries, GroupKey::Modified, false, now, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["unknown-date", "today", "yesterday", "long-ago"]);
        assert_eq!(groups[1].indices, [1]);
        assert_eq!(groups[1].total_size, 20);
    }

    #[test]
    fn group_by_size_pins_folders_first_both_directions() {
        let entries = vec![
            entry("big.bin", false, 2_000_000_000, 1),
            entry("Docs", true, 0, 1),
            entry("tiny.txt", false, 5, 1),
        ];
        for ascending in [true, false] {
            let groups = group_entries(&entries, GroupKey::Size, ascending, unix(2026, 1, 1), 0);
            assert_eq!(groups[0].id, "folders", "ascending={ascending}");
            assert_eq!(groups[0].folder_count, 1);
        }
        let groups = group_entries(&entries, GroupKey::Size, true, unix(2026, 1, 1), 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["folders", "tiny", "huge"]);
    }

    #[test]
    fn group_by_type_extension_name_and_none() {
        let entries = vec![
            entry("b.png", false, 1, 1),
            entry("a.png", false, 1, 1),
            entry("c.txt", false, 1, 1),
            entry("README", false, 1, 1),
            entry("Zoo", true, 0, 1),
        ];
        let groups = group_entries(&entries, GroupKey::Type, true, 0, 0);
        let labels: Vec<&str> = groups.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(labels, ["File", "Folder", "Image", "Text"]);
        // Input order preserved within a group.
        assert_eq!(groups[2].indices, [0, 1]);

        let groups = group_entries(&entries, GroupKey::Extension, true, 0, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["folders", "ext:png", "ext:txt", "ext:none"]);

        let groups = group_entries(&entries, GroupKey::Name, true, 0, 0);
        let ids: Vec<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["a-h", "q-z"]); // b,a,c,README in A-H; Zoo in Q-Z

        let groups = group_entries(&entries, GroupKey::None, true, 0, 0);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count(), 5);
        assert!(group_entries(&[], GroupKey::Name, true, 0, 0).is_empty());
        assert_eq!(GroupKey::from_str("date"), Some(GroupKey::Modified));
        assert_eq!(GroupKey::from_str("bogus"), None);
    }

    #[test]
    fn collapsed_groups_round_trip_and_visible_rows() {
        let entries = vec![entry("a.txt", false, 1, 1), entry("b.png", false, 1, 1)];
        let groups = group_entries(&entries, GroupKey::Type, true, 0, 0);
        let mut collapsed = CollapsedGroups::new();
        assert_eq!(collapsed.visible_rows(&groups), 4); // 2 headers + 2 rows
        assert!(collapsed.toggle("type:image"));
        assert!(collapsed.is_collapsed("type:image"));
        assert_eq!(collapsed.visible_rows(&groups), 3);
        assert!(!collapsed.toggle("type:image"));
        collapsed.collapse_all(&groups);
        assert_eq!(collapsed.visible_rows(&groups), 2);
        let text = collapsed.serialize();
        assert_eq!(CollapsedGroups::parse(&text), collapsed);
        collapsed.expand_all();
        assert!(collapsed.is_empty());
        // Corrupt input is bounded, not fatal.
        let junk = "x\n".repeat(1000);
        assert!(CollapsedGroups::parse(&junk).len() <= MAX_COLLAPSED_GROUPS);
    }

    #[test]
    fn sort_spec_multi_key_and_folder_placement() {
        let mut entries = vec![
            entry("b.txt", false, 100, unix(2026, 1, 2)),
            entry("a.txt", false, 100, unix(2026, 1, 3)),
            entry("c.txt", false, 50, unix(2026, 1, 1)),
            entry("Folder", true, 0, unix(2026, 1, 9)),
        ];
        // Size asc, then modified desc: c(50), a(100,newer), b(100,older).
        let spec = SortSpec::parse("size:asc,modified:desc,folders=first");
        sort_entries_spec(&mut entries, &spec);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Folder", "c.txt", "a.txt", "b.txt"]);

        let spec = SortSpec::parse("name:asc,folders=last");
        sort_entries_spec(&mut entries, &spec);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a.txt", "b.txt", "c.txt", "Folder"]);

        // Mixed: folder interleaves by name.
        let spec = SortSpec::parse("name:asc,folders=mixed");
        sort_entries_spec(&mut entries, &spec);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a.txt", "b.txt", "c.txt", "Folder"]);
    }

    #[test]
    fn sort_spec_serialize_parse_and_column_clicks() {
        let mut spec = SortSpec::default();
        assert_eq!(spec.serialize(), "name:asc,folders=first");
        spec.click_column(SortKey::Name); // flip
        assert_eq!(spec.serialize(), "name:desc,folders=first");
        spec.click_column(SortKey::Size); // new primary, name demoted
        assert_eq!(spec.serialize(), "size:asc,name:desc,folders=first");
        spec.click_column(SortKey::Modified);
        spec.click_column(SortKey::Type); // capped at 3 levels
        assert_eq!(spec.levels.len(), 3);
        assert_eq!(spec.levels[0].key, SortKey::Type);
        assert_eq!(SortSpec::parse(&spec.serialize()), spec);
        // Garbage falls back to a usable spec.
        assert_eq!(SortSpec::parse("nonsense,,").levels[0].key, SortKey::Name);
        assert_eq!(SortSpec::parse("").folders, FolderPlacement::First);
    }

    #[test]
    fn wildcard_matching() {
        assert!(wildcard_match("*.txt", "notes.TXT"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("a?c", "ac"));
        assert!(wildcard_match("*report*2026*", "Q4-Report-final-2026.pdf"));
        assert!(!wildcard_match("*.png", "photo.png.bak"));
        assert!(wildcard_match("*", ""));
        assert!(!wildcard_match("?", ""));
        // Adversarial backtracking stays fast.
        assert!(!wildcard_match("*a*a*a*a*a*a*a*b", &"a".repeat(200)));
    }

    #[test]
    fn proof68_date_and_size_hostile() {
        for bad in [
            "2026-1-01",
            "2026-01-1",
            "+2026-01-01",
            "2026-+1-01",
            "02026-01-01",
            "0000-01-01",
            "999999999999999999-01-01",
            "2026-02-30",
            " 2026-01-01",
            "2026-01-01 ",
        ] {
            assert_eq!(parse_date(bad), None, "accepted {bad:?}");
        }
        assert!(parse_date("2026-01-01").is_some());
        // Overflow must be None, not saturation to u64::MAX; only the
        // documented decimal forms, no scientific/sign/plus forms.
        for bad in [
            "18446744073709551616b",
            "18446744073709551616",
            "99999999999999999999tb",
            "1e3kb",
            "+5kb",
            "+5",
            "5.kb",
            ".5kb",
            "infkb",
            "nankb",
            "0x10kb",
        ] {
            assert_eq!(parse_size(bad), None, "accepted {bad:?}");
        }
        assert_eq!(parse_size("1.5kb"), Some(1500));
    }

    #[test]
    fn parse_sizes() {
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("16kb"), Some(16_000));
        assert_eq!(parse_size("16kib"), Some(16_384));
        assert_eq!(parse_size("1.5mb"), Some(1_500_000));
        assert_eq!(parse_size("2g"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("0"), Some(0));
        assert_eq!(parse_size("kb"), None);
        assert_eq!(parse_size("-5mb"), None);
        assert_eq!(parse_size("5xb"), None);
        assert_eq!(parse_size("999999999999999999999tb"), None);
    }

    #[test]
    fn filter_query_end_to_end() {
        let today = days_from_civil(2026, 12, 17);
        let entries = vec![
            entry("photo.png", false, 2_000_000, unix(2026, 12, 17)),
            entry("photo.jpg", false, 500, unix(2026, 12, 17)),
            entry("notes.txt", false, 2_000_000, unix(2026, 12, 17)),
            entry("old.png", false, 2_000_000, unix(2020, 1, 1)),
            entry("Pics", true, 0, unix(2026, 12, 17)),
        ];
        let f = parse_filter_query("ext:png,jpg size:>1mb modified:today", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0]);
        let f = parse_filter_query("kind:image", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1, 3]);
        let f = parse_filter_query("photo", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1]);
        let f = parse_filter_query("*.png", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 3]);
        let f = parse_filter_query("folders", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [4]);
        let f = parse_filter_query("size:1kb..3mb", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 2, 3, 4]); // folder passes size
        let f = parse_filter_query("modified:2026-12-01..2026-12-31 files", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1, 2]);
        let f = parse_filter_query("modified:week", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1, 2, 4]);
        assert!(parse_filter_query("", today).unwrap().is_empty());
    }

    #[test]
    fn filter_query_errors_are_explicit() {
        let today = days_from_civil(2026, 12, 17);
        assert_eq!(
            parse_filter_query("bogus:1", today).unwrap_err().token,
            "bogus:1"
        );
        assert!(parse_filter_query("size:>lots", today).is_err());
        assert!(parse_filter_query("size:5mb..1mb", today).is_err());
        assert!(parse_filter_query("modified:2026-02-30", today).is_err());
        assert!(parse_filter_query("kind:banana", today).is_err());
        assert!(parse_filter_query("folders files", today).is_err());
        assert!(parse_filter_query("ext:", today).is_err());
        // >= and <= must not be eaten by the > / < arms.
        let f = parse_filter_query("size:>=1mb size:<=2mb", today).unwrap();
        assert_eq!(f.min_size, Some(1_000_000));
        assert_eq!(f.max_size, Some(2_000_000));
    }

    #[test]
    fn filter_hidden_policy() {
        let entries = vec![
            entry(".secret.txt", false, 1, 1),
            entry("open.txt", false, 1, 1),
        ];
        let today = days_from_civil(2026, 12, 17);
        let f = parse_filter_query("hidden:no", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [1]);
        let f = parse_filter_query("hidden:yes", today).unwrap();
        assert_eq!(f.apply(&entries, 0), [0, 1]);
    }

    #[test]
    fn selection_summary_and_status_line() {
        let entries = vec![
            entry("a.png", false, 1000, unix(2026, 1, 1)),
            entry("b.png", false, 3000, unix(2026, 6, 1)),
            entry("c.txt", false, 500, unix(2026, 3, 1)),
            entry("Docs", true, 0, unix(2026, 2, 1)),
        ];
        let s = summarize_selection(entries.iter());
        assert_eq!(s.count, 4);
        assert_eq!(s.folder_count, 1);
        assert_eq!(s.file_count, 3);
        assert_eq!(s.total_size, 4500);
        assert_eq!(s.largest, Some(("b.png".to_string(), 3000)));
        assert_eq!(s.oldest_unix, Some(unix(2026, 1, 1)));
        assert_eq!(s.newest_unix, Some(unix(2026, 6, 1)));
        assert_eq!(s.kinds[0], ("Image", 2));
        assert_eq!(s.extensions[0], ("png".to_string(), 2));
        assert!(s
            .status_line()
            .starts_with("4 items selected (1 folder, 3 files), "));
        assert_eq!(
            summarize_selection([] as [&Entry; 0]).status_line(),
            "No items selected"
        );
        let one = summarize_selection(entries[..1].iter());
        assert!(one.status_line().starts_with("1 item selected, "));
    }

    #[test]
    fn structured_query_gate_keeps_plain_search_plain() {
        assert!(is_structured_filter_query("ext:png"));
        assert!(is_structured_filter_query("report size:>1mb"));
        assert!(is_structured_filter_query("KIND:image modified:today"));
        assert!(is_structured_filter_query("hidden:yes"));
        assert!(!is_structured_filter_query("report"));
        assert!(!is_structured_filter_query("files"));
        assert!(!is_structured_filter_query("notes: draft"));
        assert!(!is_structured_filter_query(""));
        assert!(!is_structured_filter_query("12:30 meeting"));
    }
    #[test]
    fn grouped_visible_order_groups_filtered_subset_and_collapse() {
        let entries = vec![
            entry("b.txt", false, 10, 0),
            entry("a.md", false, 20, 0),
            entry("docs", true, 0, 0),
            entry("c.txt", false, 30, 0),
            entry("README", false, 5, 0),
        ];
        // Filtered subset (README excluded), input order preserved
        // inside groups; Folders pinned first, then ext alphabetical.
        let visible = vec![0, 1, 2, 3];
        let g = grouped_visible_order(
            &entries,
            &visible,
            GroupKey::Extension,
            true,
            0,
            0,
            &CollapsedGroups::new(),
        );
        assert_eq!(g.group_count, 3);
        assert_eq!(g.order, vec![2, 1, 0, 3]);
        assert_eq!(
            g.headers
                .iter()
                .map(|h| (h.at, h.label.as_str(), h.count))
                .collect::<Vec<_>>(),
            vec![(0, "Folders", 1), (1, ".md", 1), (2, ".txt", 2)]
        );
        assert_eq!(g.headers[2].total_size, 40);
        assert_eq!(g.hidden_by_collapse, 0);

        // Collapsing .txt hides its rows; its band stays at the
        // position the rows would have occupied.
        let mut collapsed = CollapsedGroups::new();
        collapsed.set("ext:txt", true);
        let g = grouped_visible_order(
            &entries,
            &visible,
            GroupKey::Extension,
            true,
            0,
            0,
            &collapsed,
        );
        assert_eq!(g.order, vec![2, 1]);
        assert_eq!(g.hidden_by_collapse, 2);
        assert_eq!(g.headers[2].at, 2);
        assert!(g.headers[2].collapsed);

        // None is a passthrough; stale indices are dropped, not fatal.
        let g = grouped_visible_order(
            &entries,
            &[3, 99, 0],
            GroupKey::None,
            true,
            0,
            0,
            &CollapsedGroups::new(),
        );
        assert_eq!(g.order, vec![3, 0]);
        assert!(g.headers.is_empty());
        assert_eq!(g.group_count, 0);
    }

    #[test]
    fn grouped_geometry_hit_inverts_row_and_band_layout() {
        let entries = vec![
            entry("a.txt", false, 1, 0),
            entry("b.md", false, 1, 0),
            entry("c.txt", false, 1, 0),
        ];
        let g = grouped_visible_order(
            &entries,
            &[0, 1, 2],
            GroupKey::Extension,
            true,
            0,
            0,
            &CollapsedGroups::new(),
        );
        // order: b.md (1), a.txt (0), c.txt (2); headers at 0 and 1.
        assert_eq!(g.order, vec![1, 0, 2]);
        let (row_h, band_h) = (36.0f32, 26.0f32);
        assert_eq!(grouped_content_height(3, 2, row_h, band_h), 160.0);
        assert_eq!(grouped_header_top(0, &g.headers, row_h, band_h), 0.0);
        assert_eq!(grouped_header_top(1, &g.headers, row_h, band_h), 62.0);
        assert_eq!(grouped_row_top(0, &g.headers, row_h, band_h), 26.0);
        assert_eq!(grouped_row_top(1, &g.headers, row_h, band_h), 88.0);
        assert_eq!(grouped_row_top(2, &g.headers, row_h, band_h), 124.0);
        let hit = |y: f32| grouped_hit(y, g.order.len(), &g.headers, row_h, band_h);
        assert_eq!(hit(0.0), GroupedHit::Header(0));
        assert_eq!(hit(25.9), GroupedHit::Header(0));
        assert_eq!(hit(26.0), GroupedHit::Row(0));
        assert_eq!(hit(61.9), GroupedHit::Row(0));
        assert_eq!(hit(62.0), GroupedHit::Header(1));
        assert_eq!(hit(88.0), GroupedHit::Row(1));
        assert_eq!(hit(159.9), GroupedHit::Row(2));
        assert_eq!(hit(160.0), GroupedHit::None);
        assert_eq!(hit(-1.0), GroupedHit::None);
        // No headers: plain row math.
        assert_eq!(grouped_hit(72.0, 3, &[], row_h, band_h), GroupedHit::Row(2));
        assert_eq!(grouped_row_top(2, &[], row_h, band_h), 72.0);
    }

    #[test]
    fn grouped_grid_geometry_bands_start_fresh_rows() {
        // Groups of 5, 3 (collapsed), 2 visible in a 4-column grid:
        // headers at 0, 5, 5 (collapsed owns no visible rows).
        let headers = vec![
            GroupHeader {
                at: 0,
                id: "a".into(),
                label: "A".into(),
                count: 5,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            },
            GroupHeader {
                at: 5,
                id: "b".into(),
                label: "B".into(),
                count: 3,
                total_size: 0,
                folder_count: 0,
                collapsed: true,
            },
            GroupHeader {
                at: 5,
                id: "c".into(),
                label: "C".into(),
                count: 2,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            },
        ];
        let (cols, cell_h, band_h) = (4usize, 100.0f32, 26.0f32);
        let visible = 7;
        // A: band + 2 rows, B: band only, C: band + 1 row.
        assert_eq!(
            grouped_grid_content_height(visible, &headers, cols, cell_h, band_h),
            26.0 + 200.0 + 26.0 + 26.0 + 100.0
        );
        assert_eq!(
            grouped_grid_header_top(0, visible, &headers, cols, cell_h, band_h),
            0.0
        );
        assert_eq!(
            grouped_grid_header_top(1, visible, &headers, cols, cell_h, band_h),
            226.0
        );
        assert_eq!(
            grouped_grid_header_top(2, visible, &headers, cols, cell_h, band_h),
            252.0
        );
        assert_eq!(
            grouped_grid_cell_top(0, visible, &headers, cols, cell_h, band_h),
            26.0
        );
        assert_eq!(
            grouped_grid_cell_top(4, visible, &headers, cols, cell_h, band_h),
            126.0
        );
        assert_eq!(grouped_grid_col(4, &headers, cols), 0);
        // First C cell sits below both bands; its column resets.
        assert_eq!(
            grouped_grid_cell_top(5, visible, &headers, cols, cell_h, band_h),
            278.0
        );
        assert_eq!(grouped_grid_col(6, &headers, cols), 1);
        let hit = |y: f32| grouped_grid_hit(y, visible, &headers, cols, cell_h, band_h);
        assert_eq!(hit(0.0), GroupedHit::Header(0));
        assert_eq!(hit(26.0), GroupedHit::Row(0));
        assert_eq!(hit(126.0), GroupedHit::Row(4));
        assert_eq!(hit(226.0), GroupedHit::Header(1));
        assert_eq!(hit(252.0), GroupedHit::Header(2));
        assert_eq!(hit(278.0), GroupedHit::Row(5));
        assert_eq!(hit(377.9), GroupedHit::Row(5));
        assert_eq!(hit(378.0), GroupedHit::None);
        assert_eq!(hit(-1.0), GroupedHit::None);
        // No headers: plain grid math.
        assert_eq!(
            grouped_grid_content_height(7, &[], cols, cell_h, band_h),
            200.0
        );
        assert_eq!(
            grouped_grid_cell_top(5, 7, &[], cols, cell_h, band_h),
            100.0
        );
        assert_eq!(grouped_grid_col(5, &[], cols), 1);
        assert_eq!(
            grouped_grid_hit(100.0, 7, &[], cols, cell_h, band_h),
            GroupedHit::Row(4)
        );
    }

    #[test]
    fn grouped_geometry_at_100k_items_5k_groups() {
        // Huge-folder proof: 100k display rows in 5,000 groups
        // (extension grouping). Row tops, owners, header tops and
        // hit-testing must agree, and the tops-prefix path must
        // match the direct formulas exactly.
        let visible = 100_000usize;
        let headers: Vec<GroupHeader> = (0..5_000)
            .map(|i| GroupHeader {
                at: i * 20,
                id: format!("ext{i}"),
                label: format!("ext{i}"),
                count: 20,
                total_size: 0,
                folder_count: 0,
                collapsed: false,
            })
            .collect();
        let (row_h, band_h, cell_h, cols) = (28.0f32, 30.0f32, 110.0f32, 6usize);
        for &vi in &[0usize, 1, 19, 20, 21, 50_000, 99_999] {
            let top = grouped_row_top(vi, &headers, row_h, band_h);
            // Inverse: hit at the row's middle returns the row.
            assert_eq!(
                grouped_hit(top + row_h / 2.0, visible, &headers, row_h, band_h),
                GroupedHit::Row(vi),
                "vi {vi}"
            );
            assert_eq!(grouped_grid_col(vi, &headers, cols), (vi % 20) % cols);
        }
        let tops = grouped_grid_header_tops(visible, &headers, cols, cell_h, band_h);
        assert_eq!(tops.len(), headers.len());
        assert!(tops.windows(2).all(|w| w[1] > w[0]), "tops monotonic");
        for &hi in &[0usize, 1, 2_500, 4_999] {
            assert_eq!(
                tops[hi],
                grouped_grid_header_top(hi, visible, &headers, cols, cell_h, band_h)
            );
        }
        for &vi in &[0usize, 20, 50_001, 99_999] {
            assert_eq!(
                grouped_grid_cell_top_with_tops(vi, &headers, &tops, cols, cell_h, band_h),
                grouped_grid_cell_top(vi, visible, &headers, cols, cell_h, band_h),
                "vi {vi}"
            );
        }
        // Collapsed groups share `at`; owner is the expanded one.
        let mut collapsed = headers[..3].to_vec();
        collapsed[1].collapsed = true;
        collapsed[1].at = collapsed[2].at;
        assert_eq!(grouped_grid_col(collapsed[2].at, &collapsed, cols), 0);
    }

    #[test]
    fn tzif_and_posix_offsets() {
        // Synthetic TZif v1: two types (EST -5h, EDT -4h), one
        // transition at unix 1_000_000 to EDT.
        let mut tz = Vec::new();
        tz.extend_from_slice(b"TZif");
        tz.push(0); // version 1
        tz.extend_from_slice(&[0u8; 15]);
        for n in [0u32, 0, 0, 1, 2, 8] {
            tz.extend_from_slice(&n.to_be_bytes());
        }
        tz.extend_from_slice(&1_000_000i32.to_be_bytes()); // transition
        tz.push(1); // -> type 1 (EDT)
        tz.extend_from_slice(&(-5 * 3600i32).to_be_bytes());
        tz.extend_from_slice(&[0, 0]); // std, abbr 0
        tz.extend_from_slice(&(-4 * 3600i32).to_be_bytes());
        tz.extend_from_slice(&[1, 4]); // dst, abbr 4
        tz.extend_from_slice(b"EST\0EDT\0");
        assert_eq!(tzif_utc_offset_minutes(&tz, 0), Some(-300));
        assert_eq!(tzif_utc_offset_minutes(&tz, 999_999), Some(-300));
        assert_eq!(tzif_utc_offset_minutes(&tz, 1_000_000), Some(-240));
        assert_eq!(tzif_utc_offset_minutes(b"junk", 0), None);
        assert_eq!(tzif_utc_offset_minutes(&tz[..20], 0), None);
        // POSIX fixed offsets (sign flips vs UTC offset).
        assert_eq!(posix_tz_utc_offset_minutes("EST5"), Some(-300));
        assert_eq!(posix_tz_utc_offset_minutes("CST-8"), Some(480));
        assert_eq!(posix_tz_utc_offset_minutes("<+05:30>-5:30"), Some(330));
        assert_eq!(posix_tz_utc_offset_minutes("EST5EDT,M3.2.0/2"), Some(-300));
        assert_eq!(posix_tz_utc_offset_minutes("America/New_York"), None);
        assert_eq!(posix_tz_utc_offset_minutes(":Europe/Berlin"), None);
        assert_eq!(posix_tz_utc_offset_minutes("UTC0"), Some(0));
        assert_eq!(posix_tz_utc_offset_minutes(""), None);
    }
}
