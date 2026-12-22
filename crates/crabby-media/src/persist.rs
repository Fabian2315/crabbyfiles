//! Local session persistence for Crabby Media: playlists, recently
//! played (with counts), queue + position, volume/mute, shuffle and
//! repeat survive restarts. Tracks are referenced by path because
//! library ids are only stable within one scan; entries whose files
//! are not in the current library are dropped on restore and counted
//! so the UI can say so honestly instead of silently losing them.
//!
//! Format is a small line-based text file (no new dependencies):
//! tab-separated fields, `\t`/`\n`/`\\` escaped in names and paths.
//! Saving is atomic: an unpredictable `create_new` temp file
//! (0600 on Unix) is synced and renamed over the destination,
//! then the parent directory is synced, so a planted temp or
//! destination symlink is never followed and a crash leaves
//! the previous file intact. Loading is capped (4 MiB, entry
//! caps below) so a planted/corrupt state file cannot exhaust
//! memory or stall restore. Parsing is strict for lines this
//! build knows: a malformed known line (bad number, missing
//! or extra field, duplicate scalar, invalid escape, empty
//! path) fails the whole load instead of half-applying as a
//! near-empty session that the next save would cement over
//! the original. Lines this build does not know (a newer
//! build's additions, incl. unknown `setting` keys) are
//! preserved verbatim in [`MediaState::unknown_lines`] and
//! written back on save, so downgrading never silently
//! deletes a newer build's state. Capture/serialize apply the same
//! entry caps plus the 4 MiB byte cap, so a huge library can
//! never write a state file that the next load would refuse:
//! scalars/settings are written first, each real bulk
//! section gets a guaranteed byte budget (first entries
//! win; recent is most-recent-first, so the oldest
//! history drops first), leftover bytes fill
//! playlist-first, preserved unknown lines are fill-only
//! (they use only bytes left after every real section,
//! with no guaranteed share, so they can never crowd out
//! user data in a huge state; normal-size states still
//! preserve them whole), and entries that
//! cannot round-trip (empty/non-UTF-8/NUL paths, NUL names,
//! single lines over [`MAX_STATE_LINE_BYTES`]) are skipped
//! rather than written corrupt or lossy. Every drop is
//! counted in [`SerializeReport`] so callers surface the
//! truncation instead of it being silent. If the
//! saved state was unreadable
//! at startup, saves are refused ([`save_after_load`]) so the
//! original file is never clobbered by a fresh empty session.
//! Nothing here touches the network; the file is local-only.

use std::path::{Path, PathBuf};

use crate::library::Library;
use crate::player::{Player, RepeatMode};
use crate::playlist::{Playlist, RecentlyPlayed};
use crate::settings::MediaSettings;

pub const STATE_HEADER: &str = "crabby-media-state v1";

/// Hard cap on the state file size accepted by [`load`].
pub const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
/// Entry caps applied by [`deserialize`]: excess entries are
/// dropped (first entries win), never an unbounded allocation
/// or an O(n*m) restore from a flooded file.
pub const MAX_PLAYLISTS: usize = 512;
pub const MAX_PLAYLIST_TRACKS_TOTAL: usize = 100_000;
pub const MAX_QUEUE_ENTRIES: usize = 10_000;
pub const MAX_RECENT_ENTRIES: usize = 10_000;
pub const MAX_BOOKMARKS: usize = 10_000;
/// Cap on preserved unknown (future-build) lines.
pub const MAX_UNKNOWN_LINES: usize = 1024;
/// Serialize-side cap on any single state line. Real paths
/// are far below this; it stops one pathological name/path/
/// preserved line from starving every other section or
/// forcing a giant escape allocation. Such entries are
/// skipped and counted in [`SerializeReport`], never
/// truncated mid-line.
pub const MAX_STATE_LINE_BYTES: usize = 64 * 1024;
/// Volume used when a saved/player value is not finite.
pub const DEFAULT_VOLUME: f32 = 0.8;

/// Everything restored at startup / saved on change and exit.
#[derive(Clone, Debug, PartialEq)]
pub struct MediaState {
    pub volume: f32,
    pub muted: bool,
    pub shuffle: bool,
    pub repeat: RepeatMode,
    /// (playlist name, track paths in order)
    pub playlists: Vec<(String, Vec<PathBuf>)>,
    /// (track path, last played unix secs, play count), MRU first.
    pub recent: Vec<(PathBuf, u64, u32)>,
    /// Queue in play order (paths), current track path, position.
    pub queue: Vec<PathBuf>,
    pub current: Option<PathBuf>,
    pub position_secs: f64,
    /// Leap-3 settings (additive `setting` lines; old state
    /// files load with defaults).
    pub settings: MediaSettings,
    /// (track path, position secs, label) bookmarks.
    pub bookmarks: Vec<(PathBuf, f64, String)>,
    /// Raw lines this build does not understand, preserved
    /// verbatim across load/save (forward compatibility).
    pub unknown_lines: Vec<String>,
}

impl Default for MediaState {
    fn default() -> Self {
        Self {
            volume: DEFAULT_VOLUME,
            muted: false,
            shuffle: false,
            repeat: RepeatMode::Off,
            playlists: Vec::new(),
            recent: Vec::new(),
            queue: Vec::new(),
            current: None,
            position_secs: 0.0,
            settings: MediaSettings::default(),
            bookmarks: Vec::new(),
            unknown_lines: Vec::new(),
        }
    }
}

/// Snapshot the live app state against the current library.
pub fn capture(
    library: &Library,
    playlists: &[Playlist],
    recent: &RecentlyPlayed,
    player: &Player,
) -> MediaState {
    let path_of = |id: u64| library.get(id).map(|t| t.path.clone());
    MediaState {
        volume: player.volume,
        muted: player.muted,
        shuffle: player.shuffle,
        repeat: player.repeat,
        playlists: {
            let mut total = 0usize;
            playlists
                .iter()
                .take(MAX_PLAYLISTS)
                .map(|pl| {
                    let paths: Vec<PathBuf> = pl
                        .track_ids
                        .iter()
                        .filter_map(|id| path_of(*id))
                        .take(MAX_PLAYLIST_TRACKS_TOTAL.saturating_sub(total))
                        .collect();
                    total += paths.len();
                    (pl.name.clone(), paths)
                })
                .collect()
        },
        recent: recent
            .entries()
            .iter()
            .filter_map(|(id, ts, count)| path_of(*id).map(|p| (p, *ts, *count)))
            .take(MAX_RECENT_ENTRIES)
            .collect(),
        queue: player
            .queue_in_play_order()
            .iter()
            .filter_map(|id| path_of(*id))
            .take(MAX_QUEUE_ENTRIES)
            .collect(),
        current: player.current_id().and_then(path_of),
        position_secs: player.position_secs,
        settings: player.settings.clone().validated(),
        bookmarks: Vec::new(),
        unknown_lines: Vec::new(),
    }
}

/// Capture plus caller-held bookmarks (path-keyed, capped)
/// and the unknown lines preserved from the loaded state,
/// so a GUI save never drops either.
pub fn capture_with_bookmarks(
    library: &Library,
    playlists: &[Playlist],
    recent: &RecentlyPlayed,
    player: &Player,
    bookmarks: &[(PathBuf, f64, String)],
    unknown_lines: &[String],
) -> MediaState {
    let mut state = capture(library, playlists, recent, player);
    // Entry cap plus a cumulative byte cap, so caller-held
    // lines cannot make capture itself unbounded; serialize
    // applies the final budget and reports any drop.
    let mut unknown_bytes = 0usize;
    state.unknown_lines = unknown_lines
        .iter()
        .take(MAX_UNKNOWN_LINES)
        .take_while(|line| {
            unknown_bytes += line.len() + 1;
            unknown_bytes <= MAX_STATE_BYTES as usize
        })
        .cloned()
        .collect();
    state.bookmarks = bookmarks
        .iter()
        .filter(|(_, pos, _)| pos.is_finite() && *pos >= 0.0)
        .take(MAX_BOOKMARKS)
        .cloned()
        .collect();
    state
}

/// What a restore had to drop because files left the library.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub playlists: usize,
    pub playlist_tracks_dropped: usize,
    pub recent_dropped: usize,
    pub queue_dropped: usize,
}

/// Apply a saved state to fresh app objects. Playback restores
/// paused at the saved position when `resume_on_launch` is on
/// (the default); with it off the saved queue/position are
/// not restored (playlists/recent/settings still are).
/// Autoplay is the caller's step (`Player::start_restored`)
/// so this stays a pure restore. Returns counts of dropped
/// entries for an honest status line.
pub fn apply(
    state: &MediaState,
    library: &Library,
    playlists: &mut Vec<Playlist>,
    recent: &mut RecentlyPlayed,
    player: &mut Player,
) -> RestoreReport {
    // One hash-map build, then O(1) lookups: a linear scan
    // per saved path is O(library * saved) on restore.
    // First track wins for a duplicated path, matching the
    // old linear `find`.
    let mut id_by_path: std::collections::HashMap<&Path, u64> =
        std::collections::HashMap::with_capacity(library.tracks().len());
    for track in library.tracks() {
        id_by_path.entry(track.path.as_path()).or_insert(track.id);
    }
    let id_of = |path: &Path| id_by_path.get(path).copied();
    let mut report = RestoreReport::default();
    *playlists = state
        .playlists
        .iter()
        .map(|(name, paths)| {
            let mut pl = Playlist::new(name.clone());
            for path in paths {
                match id_of(path) {
                    Some(id) => {
                        pl.add(id, true);
                    }
                    None => report.playlist_tracks_dropped += 1,
                }
            }
            pl
        })
        .collect();
    report.playlists = playlists.len();
    let mut recent_entries = Vec::new();
    for (path, ts, count) in &state.recent {
        match id_of(path) {
            Some(id) => recent_entries.push((id, *ts, *count)),
            None => report.recent_dropped += 1,
        }
    }
    recent.restore(recent_entries);
    player.settings = state.settings.clone().validated();
    player.set_volume(state.volume);
    if state.muted && !player.muted {
        player.toggle_mute();
    }
    player.shuffle = state.shuffle;
    player.repeat = state.repeat;
    let queue: Vec<u64> = state
        .queue
        .iter()
        .filter_map(|path| match id_of(path) {
            Some(id) => Some(id),
            None => {
                report.queue_dropped += 1;
                None
            }
        })
        .collect();
    if !queue.is_empty() && player.settings.resume_on_launch {
        let current = state.current.as_deref().and_then(id_of);
        player.restore_queue(library, queue, current);
        // restore_queue pauses at 0; seek keeps it paused. Only
        // restore the position when the saved current track itself
        // survived, never onto a different track.
        if current.is_some() {
            player.seek(library, state.position_secs);
        }
    }
    report
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(escaped_len(s));
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Length of `esc(s)` without allocating, so an oversized
/// entry is rejected before any copy of it is made.
fn escaped_len(s: &str) -> usize {
    s.len()
        + s.bytes()
            .filter(|b| matches!(b, b'\\' | b'\t' | b'\n' | b'\r'))
            .count()
}

/// Inverse of [`esc`]. `None` on an invalid/dangling escape:
/// the writer only ever emits `\\t`/`\\n`/`\\r`/`\\\\`, so
/// anything else is corruption, not a name to guess at.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// A path is writable only if it round-trips exactly:
/// non-empty (deserialize rejects empty paths), valid UTF-8
/// (lossy conversion would silently point at a different
/// file), and NUL-free (deserialize rejects NUL bytes).
fn writable_path(path: &Path) -> Option<&str> {
    let s = path.to_str()?;
    if s.is_empty() || s.contains('\0') {
        None
    } else {
        Some(s)
    }
}

/// Names/labels round-trip through [`esc`] except NUL,
/// which deserialize rejects anywhere in the file.
fn writable_text(s: &str) -> bool {
    !s.contains('\0')
}

/// What [`serialize_with_report`] had to drop to keep the
/// written state loadable. Section counts cover entry-cap
/// and byte-cap drops; `invalid_dropped` is the subset
/// dropped because the entry itself cannot round-trip
/// (empty/non-UTF-8/NUL path, NUL name/label, non-finite
/// bookmark position, or a single line over
/// [`MAX_STATE_LINE_BYTES`]). Callers surface
/// [`SerializeReport::truncated`] honestly instead of the
/// truncation being silent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SerializeReport {
    pub bytes_written: usize,
    pub current_dropped: bool,
    pub queue_dropped: usize,
    pub recent_dropped: usize,
    pub bookmarks_dropped: usize,
    pub playlists_dropped: usize,
    pub playlist_tracks_dropped: usize,
    pub unknown_lines_dropped: usize,
    pub invalid_dropped: usize,
}

impl SerializeReport {
    pub fn dropped_total(&self) -> usize {
        usize::from(self.current_dropped)
            + self.queue_dropped
            + self.recent_dropped
            + self.bookmarks_dropped
            + self.playlists_dropped
            + self.playlist_tracks_dropped
            + self.unknown_lines_dropped
    }

    pub fn truncated(&self) -> bool {
        self.dropped_total() > 0
    }
}

/// One bulk section's write cursor, so the guaranteed-budget
/// pass and the fill pass resume where the previous stopped
/// and entry order is always preserved.
#[derive(Default)]
struct SectionCursor {
    next: usize,
    /// Playlist section only: header of playlist `next`
    /// already written, resuming at this track index.
    track_next: usize,
    header_written: bool,
    playlist_tracks_written: usize,
}

struct StateWriter {
    out: String,
    report: SerializeReport,
}

impl StateWriter {
    /// Append `line` if it fits within `ceiling` bytes.
    fn push(&mut self, line: &str, ceiling: usize) -> bool {
        if self.out.len() + line.len() > ceiling {
            return false;
        }
        self.out.push_str(line);
        true
    }
}

/// Serialize with a drop report. Degradation policy is
/// deterministic: scalars and (validated) settings first,
/// then each real bulk section gets a guaranteed byte
/// budget (queue 1/4, recent/bookmarks 1/8 each, playlists
/// 3/8 of the cap) so no real section can starve another,
/// then a fill pass spends any leftover playlist-first,
/// then queue, recent, bookmarks, and only then unknown
/// lines: preserved future-build lines are fill-only with
/// no guaranteed share, because real user data outranks
/// forward-compat lines when the cap binds (in a
/// normal-size state they still fit whole in the fill).
/// Within a section
/// first entries win (queue = play order, recent = most
/// recent first, playlists/bookmarks/unknown in stored
/// order); an entry that cannot round-trip or whose line
/// exceeds [`MAX_STATE_LINE_BYTES`] is skipped and counted
/// without blocking later entries. The result never
/// exceeds [`MAX_STATE_BYTES`], so it always reloads.
pub fn serialize_with_report(state: &MediaState) -> (String, SerializeReport) {
    let cap = MAX_STATE_BYTES as usize;
    let mut w = StateWriter {
        out: String::new(),
        report: SerializeReport::default(),
    };
    // Scalars + settings are small and high-value: they are
    // written before any bulk section can crowd them out.
    // Settings are validated first so a poisoned in-memory
    // value (NaN speed, megabyte subtitle language) can
    // never write a line deserialize would refuse.
    let volume = if state.volume.is_finite() {
        state.volume.clamp(0.0, 1.0)
    } else {
        DEFAULT_VOLUME
    };
    let position = if state.position_secs.is_finite() {
        state.position_secs.max(0.0)
    } else {
        0.0
    };
    w.push(&format!("{STATE_HEADER}\n"), cap);
    w.push(&format!("volume\t{volume:.4}\n"), cap);
    w.push(&format!("muted\t{}\n", u8::from(state.muted)), cap);
    w.push(&format!("shuffle\t{}\n", u8::from(state.shuffle)), cap);
    w.push(
        &format!(
            "repeat\t{}\n",
            match state.repeat {
                RepeatMode::Off => "off",
                RepeatMode::All => "all",
                RepeatMode::One => "one",
            }
        ),
        cap,
    );
    w.push(&format!("position\t{position:.3}\n"), cap);
    for (key, value) in state.settings.clone().validated().to_pairs() {
        w.push(&format!("setting\t{key}\t{}\n", esc(&value)), cap);
    }
    if let Some(current) = &state.current {
        let line = writable_path(current).map(|p| format!("current\t{}\n", esc(p)));
        match line {
            Some(line) if line.len() <= MAX_STATE_LINE_BYTES && w.push(&line, cap) => {}
            Some(_) => {
                w.report.current_dropped = true;
            }
            None => {
                w.report.current_dropped = true;
                w.report.invalid_dropped += 1;
            }
        }
    }

    let mut queue = SectionCursor::default();
    let mut recent = SectionCursor::default();
    let mut bookmarks = SectionCursor::default();
    let mut unknown = SectionCursor::default();
    let mut playlists = SectionCursor::default();
    // Guaranteed-budget pass (ceilings are cumulative, in
    // queue/recent/bookmarks/playlist order), then a fill
    // pass spending leftover bytes playlist-first
    // (user-curated data), then queue/recent/bookmarks,
    // and unknown lines last with whatever remains: they
    // get no guaranteed budget, so a huge playlist/queue
    // is never crowded out by preserved future-build
    // lines. Fill lines may follow the playlist section
    // in the file; deserialize is order-independent except
    // that `track` lines attach to the last `playlist`.
    write_queue(state, &mut w, &mut queue, cap / 4, false);
    write_recent(state, &mut w, &mut recent, cap * 3 / 8, false);
    write_bookmarks(state, &mut w, &mut bookmarks, cap / 2, false);
    write_playlists(state, &mut w, &mut playlists, cap * 7 / 8, false);
    write_playlists(state, &mut w, &mut playlists, cap, true);
    write_queue(state, &mut w, &mut queue, cap, true);
    write_recent(state, &mut w, &mut recent, cap, true);
    write_bookmarks(state, &mut w, &mut bookmarks, cap, true);
    write_unknown(state, &mut w, &mut unknown, cap, true);

    w.report.bytes_written = w.out.len();
    debug_assert!(w.out.len() <= cap);
    (w.out, w.report)
}

pub fn serialize(state: &MediaState) -> String {
    serialize_with_report(state).0
}

/// Shared bulk-section loop shape: entries past the entry
/// cap and invalid/oversized entries are counted and
/// skipped; a valid entry that does not fit the ceiling
/// stops the budget pass (order preserved for the fill
/// pass) and is skipped-and-counted in the fill pass so
/// later smaller entries still land.
fn write_queue(
    state: &MediaState,
    w: &mut StateWriter,
    cursor: &mut SectionCursor,
    ceiling: usize,
    final_pass: bool,
) {
    while cursor.next < state.queue.len() {
        let path = &state.queue[cursor.next];
        if cursor.next >= MAX_QUEUE_ENTRIES {
            w.report.queue_dropped += state.queue.len() - cursor.next;
            cursor.next = state.queue.len();
            break;
        }
        let line = match writable_path(path) {
            Some(p) if escaped_len(p) + 7 <= MAX_STATE_LINE_BYTES => {
                format!("queue\t{}\n", esc(p))
            }
            _ => {
                w.report.queue_dropped += 1;
                w.report.invalid_dropped += 1;
                cursor.next += 1;
                continue;
            }
        };
        if w.push(&line, ceiling) {
            cursor.next += 1;
        } else if final_pass {
            w.report.queue_dropped += 1;
            cursor.next += 1;
        } else {
            break;
        }
    }
}

fn write_recent(
    state: &MediaState,
    w: &mut StateWriter,
    cursor: &mut SectionCursor,
    ceiling: usize,
    final_pass: bool,
) {
    while cursor.next < state.recent.len() {
        let (path, ts, count) = &state.recent[cursor.next];
        if cursor.next >= MAX_RECENT_ENTRIES {
            w.report.recent_dropped += state.recent.len() - cursor.next;
            cursor.next = state.recent.len();
            break;
        }
        let line = match writable_path(path) {
            Some(p) if escaped_len(p) + 32 <= MAX_STATE_LINE_BYTES => {
                format!("recent\t{ts}\t{count}\t{}\n", esc(p))
            }
            _ => {
                w.report.recent_dropped += 1;
                w.report.invalid_dropped += 1;
                cursor.next += 1;
                continue;
            }
        };
        if w.push(&line, ceiling) {
            cursor.next += 1;
        } else if final_pass {
            w.report.recent_dropped += 1;
            cursor.next += 1;
        } else {
            break;
        }
    }
}

fn write_bookmarks(
    state: &MediaState,
    w: &mut StateWriter,
    cursor: &mut SectionCursor,
    ceiling: usize,
    final_pass: bool,
) {
    while cursor.next < state.bookmarks.len() {
        let (path, pos, label) = &state.bookmarks[cursor.next];
        if cursor.next >= MAX_BOOKMARKS {
            w.report.bookmarks_dropped += state.bookmarks.len() - cursor.next;
            cursor.next = state.bookmarks.len();
            break;
        }
        let line = match writable_path(path) {
            Some(p)
                if pos.is_finite()
                    && *pos >= 0.0
                    && writable_text(label)
                    && escaped_len(p) + escaped_len(label) + 32 <= MAX_STATE_LINE_BYTES =>
            {
                format!("bookmark\t{pos:.3}\t{}\t{}\n", esc(label), esc(p))
            }
            _ => {
                w.report.bookmarks_dropped += 1;
                w.report.invalid_dropped += 1;
                cursor.next += 1;
                continue;
            }
        };
        if w.push(&line, ceiling) {
            cursor.next += 1;
        } else if final_pass {
            w.report.bookmarks_dropped += 1;
            cursor.next += 1;
        } else {
            break;
        }
    }
}

fn write_unknown(
    state: &MediaState,
    w: &mut StateWriter,
    cursor: &mut SectionCursor,
    ceiling: usize,
    final_pass: bool,
) {
    while cursor.next < state.unknown_lines.len() {
        let line = &state.unknown_lines[cursor.next];
        if cursor.next >= MAX_UNKNOWN_LINES {
            w.report.unknown_lines_dropped += state.unknown_lines.len() - cursor.next;
            cursor.next = state.unknown_lines.len();
            break;
        }
        // Never let a preserved line masquerade as a known
        // record or break line framing on the way back out.
        let key = line.split('\t').next().unwrap_or("");
        // A preserved `setting` line is only legitimate for
        // a setting key this build does not know.
        let future_setting = key == "setting"
            && line
                .split('\t')
                .nth(1)
                .map(|k| !MediaSettings::is_known_key(k))
                .unwrap_or(false);
        if line.is_empty()
            || line.len() + 1 > MAX_STATE_LINE_BYTES
            || line.contains(['\n', '\r', '\0'])
            || (KNOWN_KEYS.contains(&key) && !future_setting)
        {
            w.report.unknown_lines_dropped += 1;
            w.report.invalid_dropped += 1;
            cursor.next += 1;
            continue;
        }
        if w.push(&format!("{line}\n"), ceiling) {
            cursor.next += 1;
        } else if final_pass {
            w.report.unknown_lines_dropped += 1;
            cursor.next += 1;
        } else {
            break;
        }
    }
}

fn write_playlists(
    state: &MediaState,
    w: &mut StateWriter,
    cursor: &mut SectionCursor,
    ceiling: usize,
    final_pass: bool,
) {
    while cursor.next < state.playlists.len() {
        let (name, paths) = &state.playlists[cursor.next];
        if cursor.next >= MAX_PLAYLISTS {
            w.report.playlists_dropped += state.playlists.len() - cursor.next;
            w.report.playlist_tracks_dropped += state.playlists[cursor.next..]
                .iter()
                .map(|(_, p)| p.len())
                .sum::<usize>();
            cursor.next = state.playlists.len();
            break;
        }
        if !cursor.header_written {
            let line = if writable_text(name) && escaped_len(name) + 10 <= MAX_STATE_LINE_BYTES {
                format!("playlist\t{}\n", esc(name))
            } else {
                // An unwritable name drops the whole playlist:
                // writing its tracks under the previous
                // playlist would silently merge them.
                w.report.playlists_dropped += 1;
                w.report.playlist_tracks_dropped += paths.len();
                w.report.invalid_dropped += 1;
                cursor.next += 1;
                cursor.track_next = 0;
                continue;
            };
            if w.push(&line, ceiling) {
                cursor.header_written = true;
                cursor.track_next = 0;
            } else if final_pass {
                w.report.playlists_dropped += 1;
                w.report.playlist_tracks_dropped += paths.len();
                cursor.next += 1;
                continue;
            } else {
                break;
            }
        }
        let mut deferred = false;
        while cursor.track_next < paths.len() {
            if cursor.playlist_tracks_written >= MAX_PLAYLIST_TRACKS_TOTAL {
                // Entry cap reached: count every remaining
                // track in this and later playlists once.
                w.report.playlist_tracks_dropped += paths.len() - cursor.track_next;
                for (_, rest) in &state.playlists[cursor.next + 1..] {
                    w.report.playlist_tracks_dropped += rest.len();
                }
                if cursor.next + 1 < state.playlists.len() {
                    // Later playlists still get headers only if
                    // already counted here; mark them dropped
                    // as playlists too so nothing is silent.
                    w.report.playlists_dropped += state.playlists.len() - (cursor.next + 1);
                }
                cursor.next = state.playlists.len();
                cursor.header_written = false;
                return;
            }
            let path = &paths[cursor.track_next];
            let line = match writable_path(path) {
                Some(p) if escaped_len(p) + 7 <= MAX_STATE_LINE_BYTES => {
                    format!("track\t{}\n", esc(p))
                }
                _ => {
                    w.report.playlist_tracks_dropped += 1;
                    w.report.invalid_dropped += 1;
                    cursor.track_next += 1;
                    continue;
                }
            };
            if w.push(&line, ceiling) {
                cursor.track_next += 1;
                cursor.playlist_tracks_written += 1;
            } else if final_pass {
                w.report.playlist_tracks_dropped += 1;
                cursor.track_next += 1;
            } else {
                deferred = true;
                break;
            }
        }
        if deferred {
            break;
        }
        cursor.next += 1;
        cursor.header_written = false;
        cursor.track_next = 0;
    }
}

/// Record keys this build writes; anything else in a state
/// file is a future build's line and is preserved verbatim.
const KNOWN_KEYS: &[&str] = &[
    "volume", "muted", "shuffle", "repeat", "position", "current", "queue", "recent", "playlist",
    "track", "setting", "bookmark",
];

/// The writer's numeric grammar: plain unsigned decimal
/// (`0`, `12`, `0.5000`), never a sign, exponent,
/// bare fraction or leading zeros. Rust's float/int
/// parsers accept all of those spellings; a state file
/// carrying them was not written by this build and must
/// not be repaired into a restored value.
fn plain_decimal(s: &str) -> bool {
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    plain_uint(int) && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
}

fn plain_uint(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

/// Parse a state file strictly (see module docs): unknown
/// lines are preserved, malformed known lines fail the load
/// so the caller disables saving and the original file is
/// never clobbered by a half-applied empty session. Entry
/// caps still drop excess entries (first wins) rather than
/// failing, matching the serialize-side caps.
pub fn deserialize(text: &str) -> Result<MediaState, String> {
    // Same byte cap as load, enforced here too so direct
    // callers cannot feed an unbounded text past the caps.
    if text.len() as u64 > MAX_STATE_BYTES {
        return Err("corrupt state file: too large".into());
    }
    if text.contains('\0') {
        return Err("corrupt state file: NUL byte".into());
    }
    let mut lines = text.lines();
    match lines.next() {
        Some(h) if h == STATE_HEADER => {}
        _ => return Err("not a crabby-media state file".into()),
    }
    let mut state = MediaState::default();
    let mut playlist_tracks_total = 0usize;
    // Whether the most recent `playlist` line was accepted;
    // tracks under a dropped (over-cap) playlist are dropped
    // too, never appended to the previous accepted playlist.
    let mut current_playlist_accepted = false;
    let mut seen_playlist = false;
    let mut seen_scalars: Vec<&str> = Vec::new();
    // Hash set, not a Vec scan: distinct future-build
    // setting keys are floodable within the byte cap, and
    // a linear duplicate scan per line was quadratic.
    let mut seen_settings: std::collections::HashSet<&str> = Default::default();
    for (idx, line) in lines.enumerate() {
        let lineno = idx + 2;
        let corrupt = |what: &str| format!("corrupt state file: line {lineno}: {what}");
        if line.is_empty() {
            return Err(corrupt("blank line"));
        }
        let mut parts = line.split('\t');
        let key = parts.next().unwrap_or("");
        // Exact field count for known records: names/paths are
        // escaped, so a stray tab is corruption, not data.
        let fields: Vec<&str> = parts.collect();
        let exact = |n: usize| -> Result<&Vec<&str>, String> {
            if fields.len() == n {
                Ok(&fields)
            } else {
                Err(corrupt("wrong field count"))
            }
        };
        let path_field = |raw: &str| -> Result<PathBuf, String> {
            let p = unesc(raw).ok_or_else(|| corrupt("invalid escape"))?;
            if p.is_empty() {
                return Err(corrupt("empty path"));
            }
            Ok(PathBuf::from(p))
        };
        match key {
            "volume" | "muted" | "shuffle" | "repeat" | "position" | "current" => {
                if seen_scalars.contains(&key) {
                    return Err(corrupt("duplicate scalar"));
                }
                seen_scalars.push(match key {
                    "volume" => "volume",
                    "muted" => "muted",
                    "shuffle" => "shuffle",
                    "repeat" => "repeat",
                    "position" => "position",
                    _ => "current",
                });
                let f = exact(1)?;
                match key {
                    "volume" => {
                        if !plain_decimal(f[0]) {
                            return Err(corrupt("bad volume"));
                        }
                        let v: f32 = f[0].parse().map_err(|_| corrupt("bad volume"))?;
                        if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                            return Err(corrupt("volume out of range"));
                        }
                        state.volume = v;
                    }
                    "muted" | "shuffle" => {
                        let v = match f[0] {
                            "0" => false,
                            "1" => true,
                            _ => return Err(corrupt("bad boolean")),
                        };
                        if key == "muted" {
                            state.muted = v;
                        } else {
                            state.shuffle = v;
                        }
                    }
                    "repeat" => {
                        state.repeat = match f[0] {
                            "off" => RepeatMode::Off,
                            "all" => RepeatMode::All,
                            "one" => RepeatMode::One,
                            _ => return Err(corrupt("bad repeat mode")),
                        }
                    }
                    "position" => {
                        if !plain_decimal(f[0]) {
                            return Err(corrupt("bad position"));
                        }
                        let v: f64 = f[0].parse().map_err(|_| corrupt("bad position"))?;
                        if !v.is_finite() || v < 0.0 {
                            return Err(corrupt("position out of range"));
                        }
                        state.position_secs = v;
                    }
                    _ => state.current = Some(path_field(f[0])?),
                }
            }
            "queue" => {
                let f = exact(1)?;
                let p = path_field(f[0])?;
                if state.queue.len() < MAX_QUEUE_ENTRIES {
                    state.queue.push(p);
                }
            }
            "recent" => {
                let f = exact(3)?;
                if !plain_uint(f[0]) || !plain_uint(f[1]) {
                    return Err(corrupt("bad recent number"));
                }
                let ts: u64 = f[0].parse().map_err(|_| corrupt("bad recent timestamp"))?;
                let count: u32 = f[1].parse().map_err(|_| corrupt("bad recent count"))?;
                let p = path_field(f[2])?;
                if state.recent.len() < MAX_RECENT_ENTRIES {
                    state.recent.push((p, ts, count));
                }
            }
            "playlist" => {
                let f = exact(1)?;
                let name = unesc(f[0]).ok_or_else(|| corrupt("invalid escape"))?;
                seen_playlist = true;
                current_playlist_accepted = state.playlists.len() < MAX_PLAYLISTS;
                if current_playlist_accepted {
                    state.playlists.push((name, Vec::new()));
                }
            }
            "track" => {
                let f = exact(1)?;
                let p = path_field(f[0])?;
                if !seen_playlist {
                    return Err(corrupt("track before any playlist"));
                }
                if current_playlist_accepted && playlist_tracks_total < MAX_PLAYLIST_TRACKS_TOTAL {
                    if let Some((_, paths)) = state.playlists.last_mut() {
                        paths.push(p);
                        playlist_tracks_total += 1;
                    }
                }
            }
            "setting" => {
                let f = exact(2)?;
                // One key, one value: a duplicate setting
                // (known or a future build's) is ambiguous
                // like a duplicate scalar, never last-wins.
                if !seen_settings.insert(f[0]) {
                    return Err(corrupt("duplicate setting"));
                }
                if MediaSettings::is_known_key(f[0]) {
                    let v = unesc(f[1]).ok_or_else(|| corrupt("invalid escape"))?;
                    if f[0] == "subtitle_lang" {
                        // Older builds wrote non-canonical tags
                        // ("enus", "xxxx...") from validated();
                        // canonicalise on load instead of
                        // refusing the whole state file. The
                        // agent path stays strict.
                        state.settings.subtitle_lang = v;
                        state.settings = state.settings.clone().validated();
                    } else {
                        state
                            .settings
                            .apply_pair(f[0], &v)
                            .map_err(|_| corrupt("invalid setting value"))?;
                    }
                } else if state.unknown_lines.len() < MAX_UNKNOWN_LINES {
                    // A newer build's setting: preserve verbatim.
                    state.unknown_lines.push(line.to_string());
                }
            }
            "bookmark" => {
                let f = exact(3)?;
                if !plain_decimal(f[0]) {
                    return Err(corrupt("bad bookmark position"));
                }
                let pos: f64 = f[0].parse().map_err(|_| corrupt("bad bookmark position"))?;
                if !pos.is_finite() || pos < 0.0 {
                    return Err(corrupt("bookmark position out of range"));
                }
                let label = unesc(f[1]).ok_or_else(|| corrupt("invalid escape"))?;
                let p = path_field(f[2])?;
                if state.bookmarks.len() < MAX_BOOKMARKS {
                    state.bookmarks.push((p, pos, label));
                }
            }
            _ => {
                if state.unknown_lines.len() < MAX_UNKNOWN_LINES {
                    state.unknown_lines.push(line.to_string());
                }
            }
        }
    }
    state.settings = state.settings.clone().validated();
    Ok(state)
}

/// Write `bytes` to `path` atomically, porting the
/// CrabbyFiles PDF `atomic_write` pattern: a sibling temp
/// file under an unpredictable name (pid + wall-clock nanos
/// + monotonic counter, retried on collision) created with
/// `create_new` and mode 0600 on Unix, synced, then renamed
/// over the destination, then the parent directory synced.
/// A predictable temp name opened with truncate would follow
/// a planted temp symlink and write through it; rename
/// replaces a symlinked destination itself instead of
/// following it. A crash mid-write leaves the previous file
/// intact instead of a truncated one.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_err = None;
    for _ in 0..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_name = path.as_os_str().to_os_string();
        tmp_name.push(format!(".tmp-{}-{nanos}-{seq}", std::process::id()));
        let tmp = PathBuf::from(tmp_name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        let result = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, path)?;
            // Sync the parent directory so the rename itself
            // is durable. Unix only: opening a directory as a
            // File is not portable to Windows.
            #[cfg(unix)]
            {
                let parent = match path.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
                std::fs::File::open(parent)?.sync_all()?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        return result;
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp name collision")
    }))
}

/// Atomic save of the session state (see [`atomic_write`]),
/// returning what serialize had to drop to keep the file
/// loadable so the caller can surface truncation honestly.
pub fn save_with_report(state: &MediaState, path: &Path) -> std::io::Result<SerializeReport> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let (text, report) = serialize_with_report(state);
    atomic_write(path, text.as_bytes())?;
    Ok(report)
}

/// Atomic save of the session state (see [`atomic_write`]).
pub fn save(state: &MediaState, path: &Path) -> std::io::Result<()> {
    save_with_report(state, path).map(|_| ())
}

/// Outcome of [`save_after_load`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved,
    /// The state file was unreadable at startup, so the save
    /// was refused and the original file left byte-identical
    /// for manual recovery instead of being clobbered by a
    /// fresh empty session.
    SkippedLoadFailed,
}

/// Save unless the startup load failed. Callers remember the
/// load-failed flag for the whole session (including the
/// exit save) and surface [`SaveOutcome::SkippedLoadFailed`]
/// honestly in the UI.
pub fn save_after_load(
    state: &MediaState,
    path: &Path,
    load_failed: bool,
) -> std::io::Result<SaveOutcome> {
    save_after_load_with_report(state, path, load_failed).map(|(outcome, _)| outcome)
}

/// [`save_after_load`] plus the serialize drop report
/// (default/empty when the save was skipped).
pub fn save_after_load_with_report(
    state: &MediaState,
    path: &Path,
    load_failed: bool,
) -> std::io::Result<(SaveOutcome, SerializeReport)> {
    if load_failed {
        return Ok((SaveOutcome::SkippedLoadFailed, SerializeReport::default()));
    }
    let report = save_with_report(state, path)?;
    Ok((SaveOutcome::Saved, report))
}

/// Load the state file, capped at [`MAX_STATE_BYTES`] and
/// refusing non-regular files.
pub fn load(path: &Path) -> Result<MediaState, String> {
    let text =
        crate::bounded::read_text_capped(path, MAX_STATE_BYTES).map_err(|e| e.to_string())?;
    deserialize(&text)
}

/// Default state path: `$CRABBY_MEDIA_STATE`, else
/// `$XDG_DATA_HOME/crabby-media/state.txt`, else
/// `~/.local/share/crabby-media/state.txt` (Windows/macOS fall back
/// to the same home-relative layout; no platform crates).
pub fn default_state_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CRABBY_MEDIA_STATE") {
        return Some(PathBuf::from(p));
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
        return Some(PathBuf::from(dir).join("crabby-media/state.txt"));
    }
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".local/share/crabby-media/state.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::track::Track;

    fn library_with(paths: &[&str]) -> (Library, Vec<u64>) {
        let mut lib = Library::new();
        let ids = paths
            .iter()
            .map(|p| {
                let mut t = Track::from_path(0, PathBuf::from(p), 1).unwrap();
                t.duration_secs = Some(300.0);
                lib.insert(t)
            })
            .collect();
        (lib, ids)
    }

    #[test]
    fn round_trip_escapes_and_values() {
        let state = MediaState {
            volume: 0.35,
            muted: true,
            shuffle: true,
            repeat: RepeatMode::One,
            playlists: vec![(
                "Late\tNight\nMix".into(),
                vec![PathBuf::from("/m/a\\b.mp3"), PathBuf::from("/m/c.mp3")],
            )],
            recent: vec![(PathBuf::from("/m/c.mp3"), 1_700_000_000, 7)],
            queue: vec![PathBuf::from("/m/a\\b.mp3"), PathBuf::from("/m/c.mp3")],
            current: Some(PathBuf::from("/m/c.mp3")),
            position_secs: 42.5,
            settings: {
                let mut s = MediaSettings::default();
                s.apply_pair("playback_speed", "1.25").unwrap();
                s.apply_pair("eq_preset", "jazz").unwrap();
                s
            },
            bookmarks: vec![(PathBuf::from("/m/c.mp3"), 12.5, "chorus\ttab".into())],
            unknown_lines: Vec::new(),
        };
        let back = deserialize(&serialize(&state)).unwrap();
        assert_eq!(back, state);
        assert!(deserialize("hello\nvolume\t0.5\n").is_err());
        // Unknown future lines are preserved verbatim, not
        // fatal and not dropped.
        let mut text = serialize(&state);
        text.push_str("future-thing\txyz\n");
        text.push_str("setting\tfuture_key\t1\n");
        let back = deserialize(&text).unwrap();
        assert_eq!(
            back.unknown_lines,
            vec!["future-thing\txyz", "setting\tfuture_key\t1"]
        );
        assert_eq!(deserialize(&serialize(&back)).unwrap(), back);
    }

    #[test]
    fn capture_apply_restores_paused_and_counts_drops() {
        let (lib, ids) = library_with(&["/m/a.mp3", "/m/b.mp3"]);
        let mut playlists = vec![Playlist::new("Mix")];
        playlists[0].add(ids[0], false);
        playlists[0].add(ids[1], false);
        let mut recent = RecentlyPlayed::default();
        recent.record(ids[1], 100);
        recent.record(ids[1], 200);
        let mut player = Player::new(7);
        player.set_volume(0.4);
        player.play_queue(&lib, ids.clone(), 1, &mut recent, 300);
        player.seek(&lib, 61.0);
        let state = capture(&lib, &playlists, &recent, &player);

        // Restore into a library missing b.mp3: drops are counted.
        let (lib2, ids2) = library_with(&["/m/a.mp3"]);
        let (mut pl2, mut rec2, mut player2) =
            (Vec::new(), RecentlyPlayed::default(), Player::new(9));
        let report = apply(&state, &lib2, &mut pl2, &mut rec2, &mut player2);
        assert_eq!(report.playlist_tracks_dropped, 1);
        assert_eq!(report.queue_dropped, 1);
        assert_eq!(pl2[0].track_ids, vec![ids2[0]]);
        assert_eq!(player2.volume, 0.4);
        // Current was b.mp3 (dropped): queue restores paused.
        assert_eq!(player2.state, crate::player::PlaybackState::Paused);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-media-persist-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn corrupt_known_lines_fail_load_instead_of_half_applying() {
        // Leap-5 strictness: a structurally invalid file must
        // fail load (caller disables saving, original kept),
        // never load as a near-empty session.
        for bad in [
            "volume\tNaN",
            "volume\tinf",
            "volume\t2.5",
            "volume\tloud",
            "volume",
            "volume\t0.5\textra",
            "muted\tyes",
            "repeat\tsometimes",
            "position\t-3",
            "position\tNaN",
            "queue\t",
            "queue\t/m/bad\\q.mp3",
            "recent\tx\t1\t/m/a.mp3",
            "track\t/m/a.mp3",
            "setting\tplayback_speed\tfast",
            "bookmark\t-1\tlabel\t/m/a.mp3",
            "",
        ] {
            let text = format!("{STATE_HEADER}\n{bad}\n");
            assert!(deserialize(&text).is_err(), "accepted {bad:?}");
        }
        // Duplicate scalar.
        let text = format!("{STATE_HEADER}\nvolume\t0.5\nvolume\t0.6\n");
        assert!(deserialize(&text).is_err());
        // Header must be exact; NUL anywhere is corruption.
        assert!(deserialize(&format!("{STATE_HEADER} \n")).is_err());
        assert!(deserialize(&format!("{STATE_HEADER}\nvolume\t0.5\0\n")).is_err());
        // Serializing a poisoned in-memory state stays safe.
        let poisoned = MediaState {
            volume: f32::NAN,
            position_secs: f64::INFINITY,
            ..MediaState::default()
        };
        let back = deserialize(&serialize(&poisoned)).unwrap();
        assert_eq!(back.volume, DEFAULT_VOLUME);
        assert_eq!(back.position_secs, 0.0);
    }

    #[test]
    fn deserialize_caps_flooded_entries() {
        let mut text = String::from(STATE_HEADER);
        text.push('\n');
        for i in 0..(MAX_QUEUE_ENTRIES + 5) {
            text.push_str(&format!("queue\t/m/q{i}.mp3\n"));
        }
        for i in 0..(MAX_RECENT_ENTRIES + 5) {
            text.push_str(&format!("recent\t{i}\t1\t/m/r{i}.mp3\n"));
        }
        for i in 0..(MAX_PLAYLISTS + 3) {
            text.push_str(&format!("playlist\tP{i}\ntrack\t/m/p{i}.mp3\n"));
        }
        let state = deserialize(&text).unwrap();
        assert_eq!(state.queue.len(), MAX_QUEUE_ENTRIES);
        assert_eq!(state.recent.len(), MAX_RECENT_ENTRIES);
        assert_eq!(state.playlists.len(), MAX_PLAYLISTS);
        // Tracks under dropped playlists are not appended to
        // the last accepted playlist.
        assert_eq!(state.playlists.last().unwrap().1.len(), 1);

        // Total playlist-track cap across playlists.
        let mut text = String::from(STATE_HEADER);
        text.push_str("\nplaylist\tBig\n");
        for i in 0..(MAX_PLAYLIST_TRACKS_TOTAL + 5) {
            text.push_str(&format!("track\t/m/t{i}.mp3\n"));
        }
        let state = deserialize(&text).unwrap();
        assert_eq!(state.playlists[0].1.len(), MAX_PLAYLIST_TRACKS_TOTAL);
    }

    #[test]
    fn load_rejects_oversized_state_file() {
        let dir = temp_dir("oversized");
        let path = dir.join("state.txt");
        // Sparse file one byte over the 4 MiB cap.
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(MAX_STATE_BYTES + 1).unwrap();
        drop(f);
        let err = load(&path).unwrap_err();
        assert!(err.contains("too large"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_state_is_not_clobbered_after_failed_load() {
        let dir = temp_dir("corrupt");
        let path = dir.join("state.txt");
        let corrupt = b"\x00\xff not a state file {{{";
        std::fs::write(&path, corrupt).unwrap();
        assert!(load(&path).is_err());
        // The exit/debounced save with the load-failed flag
        // set refuses and leaves the file byte-identical.
        let outcome = save_after_load(&MediaState::default(), &path, true).unwrap();
        assert_eq!(outcome, SaveOutcome::SkippedLoadFailed);
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);
        // Without the flag the same save goes through.
        let outcome = save_after_load(&MediaState::default(), &path, false).unwrap();
        assert_eq!(outcome, SaveOutcome::Saved);
        assert_eq!(load(&path).unwrap(), MediaState::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_save_never_follows_tmp_or_dest_symlinks_and_is_0600() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let dir = temp_dir("symlinks");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"original").unwrap();

        // Planted symlink at the old predictable temp name:
        // the unpredictable create_new temp must not write
        // through it.
        let path = dir.join("state.txt");
        symlink(&victim, path.with_extension("tmp")).unwrap();
        save(&MediaState::default(), &path).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        assert_eq!(load(&path).unwrap(), MediaState::default());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file mode {mode:o}");

        // Symlinked destination: rename replaces the link
        // itself, the target is untouched.
        let dest = dir.join("linked-state.txt");
        symlink(&victim, &dest).unwrap();
        save(&MediaState::default(), &dest).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        assert!(!std::fs::symlink_metadata(&dest)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(load(&dest).unwrap(), MediaState::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_load_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("crabby-media-state-{}", std::process::id()));
        let path = dir.join("state.txt");
        let state = MediaState {
            volume: 0.25,
            ..MediaState::default()
        };
        save(&state, &path).unwrap();
        assert_eq!(load(&path).unwrap(), state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serialize_never_exceeds_load_caps() {
        // Entry caps: more entries than deserialize accepts.
        let mut state = MediaState {
            queue: (0..MAX_QUEUE_ENTRIES + 50)
                .map(|i| PathBuf::from(format!("/music/q{i}.flac")))
                .collect(),
            recent: (0..MAX_RECENT_ENTRIES + 50)
                .map(|i| (PathBuf::from(format!("/music/r{i}.flac")), i as u64, 1))
                .collect(),
            playlists: (0..MAX_PLAYLISTS + 10)
                .map(|i| (format!("pl{i}"), vec![PathBuf::from("/music/a.flac")]))
                .collect(),
            ..MediaState::default()
        };
        let text = serialize(&state);
        assert!(text.len() as u64 <= MAX_STATE_BYTES);
        let back = deserialize(&text).unwrap();
        assert_eq!(back.queue.len(), MAX_QUEUE_ENTRIES);
        assert_eq!(back.recent.len(), MAX_RECENT_ENTRIES);
        assert_eq!(back.playlists.len(), MAX_PLAYLISTS);
        // Byte cap: individually huge paths/names must drop
        // whole lines, never truncate mid-line or exceed the
        // load cap, and scalars must survive.
        let huge = "x".repeat(1024 * 1024);
        state.queue = (0..16)
            .map(|i| PathBuf::from(format!("/music/{huge}{i}.flac")))
            .collect();
        state.recent.clear();
        state.playlists = vec![(huge.clone(), vec![PathBuf::from("/music/a.flac")])];
        state.current = Some(PathBuf::from(format!("/music/{huge}.flac")));
        let text = serialize(&state);
        assert!(text.len() as u64 <= MAX_STATE_BYTES, "{}", text.len());
        let back = deserialize(&text).unwrap();
        assert!(back.queue.len() < 16);
        assert!(back
            .queue
            .iter()
            .all(|p| p.to_string_lossy().ends_with(".flac")));
        // Playlist-track total cap across playlists.
        state.queue.clear();
        state.current = None;
        state.playlists = vec![
            (
                "a".into(),
                (0..60_000)
                    .map(|i| PathBuf::from(format!("/m/{i}.flac")))
                    .collect(),
            ),
            (
                "b".into(),
                (0..60_000)
                    .map(|i| PathBuf::from(format!("/m/{i}.flac")))
                    .collect(),
            ),
        ];
        let back = deserialize(&serialize(&state)).unwrap();
        let total: usize = back.playlists.iter().map(|(_, p)| p.len()).sum();
        assert_eq!(total, MAX_PLAYLIST_TRACKS_TOTAL);
    }

    #[test]
    fn oversized_library_save_always_reloads_with_report() {
        // Every bulk section far over the byte cap at once:
        // the saved file must load, stay bounded, keep a
        // guaranteed slice of each section (no starvation),
        // keep scalars/settings, and report the truncation.
        let long = |tag: &str, i: usize| {
            PathBuf::from(format!("/music/{tag}/{i:06}-{}.flac", "x".repeat(180)))
        };
        let mut settings = MediaSettings::default();
        settings.apply_pair("playback_speed", "1.5").unwrap();
        let state = MediaState {
            volume: 0.5,
            settings,
            queue: (0..MAX_QUEUE_ENTRIES).map(|i| long("q", i)).collect(),
            recent: (0..MAX_RECENT_ENTRIES)
                .map(|i| (long("r", i), 1_700_000_000 - i as u64, 1))
                .collect(),
            bookmarks: (0..MAX_BOOKMARKS)
                .map(|i| (long("b", i), 1.0, format!("mark {i}")))
                .collect(),
            unknown_lines: (0..MAX_UNKNOWN_LINES)
                .map(|i| format!("future-{i}\t{}", "y".repeat(600)))
                .collect(),
            playlists: (0..64)
                .map(|p| {
                    (
                        format!("Playlist {p}"),
                        (0..2_000).map(|i| long("p", p * 2_000 + i)).collect(),
                    )
                })
                .collect(),
            ..MediaState::default()
        };
        let (text, report) = serialize_with_report(&state);
        assert!(text.len() as u64 <= MAX_STATE_BYTES, "{}", text.len());
        assert_eq!(report.bytes_written, text.len());
        assert!(report.truncated());
        assert!(report.queue_dropped > 0);
        assert!(report.recent_dropped > 0);
        assert!(report.bookmarks_dropped > 0);
        assert!(report.unknown_lines_dropped > 0);
        assert!(report.playlist_tracks_dropped > 0);
        // Deterministic: same input, same bytes and report.
        assert_eq!(serialize_with_report(&state), (text.clone(), report));

        let back = deserialize(&text).unwrap();
        assert_eq!(back.volume, 0.5);
        assert_eq!(back.settings.playback_speed, 1.5);
        // Guaranteed budgets: every real section survives
        // in part, first entries win (recent keeps
        // most-recent first). Unknown lines are fill-only:
        // the playlist fill consumes the cap, so none of
        // the ~610-byte preserved lines fits the leftover
        // and all are dropped (and counted below).
        assert!(!back.queue.is_empty() && back.queue[0] == state.queue[0]);
        assert!(!back.recent.is_empty() && back.recent[0] == state.recent[0]);
        assert!(!back.bookmarks.is_empty());
        assert!(back.unknown_lines.is_empty());
        assert_eq!(report.unknown_lines_dropped, state.unknown_lines.len());
        assert!(!back.playlists.is_empty() && !back.playlists[0].1.is_empty());
        // Written + dropped accounts for every entry.
        assert_eq!(back.queue.len() + report.queue_dropped, state.queue.len());
        assert_eq!(
            back.recent.len() + report.recent_dropped,
            state.recent.len()
        );
        assert_eq!(
            back.bookmarks.len() + report.bookmarks_dropped,
            state.bookmarks.len()
        );
        assert_eq!(
            back.unknown_lines.len() + report.unknown_lines_dropped,
            state.unknown_lines.len()
        );
        let tracks: usize = back.playlists.iter().map(|(_, p)| p.len()).sum();
        assert_eq!(tracks + report.playlist_tracks_dropped, 64 * 2_000);

        // Same through the file path: save then load succeeds.
        let dir = temp_dir("oversized-round-trip");
        let path = dir.join("state.txt");
        let (outcome, file_report) = save_after_load_with_report(&state, &path, false).unwrap();
        assert_eq!(outcome, SaveOutcome::Saved);
        assert_eq!(file_report, report);
        assert!(std::fs::metadata(&path).unwrap().len() <= MAX_STATE_BYTES);
        assert_eq!(load(&path).unwrap(), back);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_lines_are_fill_only_never_crowding_real_sections() {
        // Normal-size state: preserved future-build lines
        // still round-trip whole (forward compatibility).
        let small = MediaState {
            queue: vec![PathBuf::from("/m/a.mp3")],
            playlists: vec![("Mix".into(), vec![PathBuf::from("/m/a.mp3")])],
            unknown_lines: vec!["future-thing\txyz".into(), "setting\tfuture_key\t1".into()],
            ..MediaState::default()
        };
        let (text, report) = serialize_with_report(&small);
        assert_eq!(report.unknown_lines_dropped, 0);
        assert_eq!(
            deserialize(&text).unwrap().unknown_lines,
            small.unknown_lines
        );

        // Huge playlists + huge unknown lines: unknown
        // lines get no guaranteed share, so playlists use
        // the bytes the old cap/8 unknown budget reserved
        // and every unknown line drops (counted, not
        // silent). Without the unknown lines the same
        // playlists write exactly as many tracks.
        let long = |i: usize| PathBuf::from(format!("/music/p/{i:06}-{}.flac", "x".repeat(180)));
        let playlists = vec![(
            "Huge".to_string(),
            (0..40_000).map(long).collect::<Vec<_>>(),
        )];
        let unknown_lines: Vec<String> = (0..MAX_UNKNOWN_LINES)
            .map(|i| format!("future-{i}\t{}", "y".repeat(600)))
            .collect();
        let with_unknown = MediaState {
            playlists: playlists.clone(),
            unknown_lines: unknown_lines.clone(),
            ..MediaState::default()
        };
        let without_unknown = MediaState {
            playlists,
            ..MediaState::default()
        };
        let (text, report) = serialize_with_report(&with_unknown);
        let back = deserialize(&text).unwrap();
        assert!(back.unknown_lines.is_empty());
        assert_eq!(report.unknown_lines_dropped, unknown_lines.len());
        let (_, bare_report) = serialize_with_report(&without_unknown);
        assert_eq!(
            report.playlist_tracks_dropped, bare_report.playlist_tracks_dropped,
            "unknown lines must not crowd playlist fill"
        );

        // Leftover after real sections: unknown lines fill
        // what remains, first lines win, rest counted.
        let leftover = MediaState {
            playlists: vec![("Mix".into(), vec![PathBuf::from("/m/a.mp3")])],
            unknown_lines: (0..MAX_UNKNOWN_LINES)
                .map(|i| format!("future-{i}\t{}", "y".repeat(8_000)))
                .collect(),
            ..MediaState::default()
        };
        let (text, report) = serialize_with_report(&leftover);
        let back = deserialize(&text).unwrap();
        assert!(!back.unknown_lines.is_empty());
        assert_eq!(back.unknown_lines[0], leftover.unknown_lines[0]);
        assert_eq!(
            back.unknown_lines.len() + report.unknown_lines_dropped,
            leftover.unknown_lines.len()
        );
        assert_eq!(back.playlists[0].1.len(), 1);
    }

    #[test]
    fn real_library_scale_state_writes_loadable_deterministic_capped_file() {
        // Proof at real-library scale: every section far
        // over both its entry cap and the 4 MiB byte cap at
        // once (logical size tens of MiB, bounded so the
        // test stays cheap). The capped write must land on
        // disk loadable, be byte-for-byte deterministic,
        // keep first entries, and account for every dropped
        // entry in the report.
        let long = |tag: &str, i: usize| {
            PathBuf::from(format!(
                "/music/library/{tag}/{i:06}-{}.flac",
                "x".repeat(140)
            ))
        };
        let state = MediaState {
            volume: 0.65,
            current: Some(long("q", 0)),
            queue: (0..MAX_QUEUE_ENTRIES + 2_000)
                .map(|i| long("q", i))
                .collect(),
            recent: (0..MAX_RECENT_ENTRIES + 2_000)
                .map(|i| (long("r", i), 1_700_000_000 - i as u64, 3))
                .collect(),
            bookmarks: (0..MAX_BOOKMARKS + 2_000)
                .map(|i| (long("b", i), i as f64, format!("mark {i}")))
                .collect(),
            unknown_lines: (0..MAX_UNKNOWN_LINES)
                .map(|i| format!("future-{i}\t{}", "y".repeat(600)))
                .collect(),
            playlists: (0..MAX_PLAYLISTS)
                .map(|pl| {
                    (
                        format!("Playlist {pl}"),
                        (0..300).map(|i| long("p", pl * 300 + i)).collect(),
                    )
                })
                .collect(),
            ..MediaState::default()
        };
        let input_tracks: usize = state.playlists.iter().map(|(_, p)| p.len()).sum();
        assert!(input_tracks > MAX_PLAYLIST_TRACKS_TOTAL);

        // Deterministic serialize, capped, fully accounted.
        let (text, report) = serialize_with_report(&state);
        assert_eq!(serialize_with_report(&state), (text.clone(), report));
        assert!(text.len() as u64 <= MAX_STATE_BYTES, "{}", text.len());
        assert_eq!(report.bytes_written, text.len());
        assert!(report.truncated() && !report.current_dropped);
        let back = deserialize(&text).unwrap();
        assert_eq!(back.queue.len() + report.queue_dropped, state.queue.len());
        assert_eq!(
            back.recent.len() + report.recent_dropped,
            state.recent.len()
        );
        assert_eq!(
            back.bookmarks.len() + report.bookmarks_dropped,
            state.bookmarks.len()
        );
        assert_eq!(
            back.unknown_lines.len() + report.unknown_lines_dropped,
            state.unknown_lines.len()
        );
        assert_eq!(
            back.playlists.len() + report.playlists_dropped,
            state.playlists.len()
        );
        let back_tracks: usize = back.playlists.iter().map(|(_, p)| p.len()).sum();
        assert_eq!(back_tracks + report.playlist_tracks_dropped, input_tracks);
        // First entries win in every section.
        assert_eq!(back.queue, state.queue[..back.queue.len()]);
        assert_eq!(back.recent, state.recent[..back.recent.len()]);
        assert_eq!(back.bookmarks, state.bookmarks[..back.bookmarks.len()]);
        assert_eq!(
            back.playlists[0].1,
            state.playlists[0].1[..back.playlists[0].1.len()]
        );
        assert_eq!(back.current, state.current);
        assert_eq!(back.volume, state.volume);

        // On disk: two saves are byte-identical, each file
        // is within the load cap, and load returns exactly
        // the capped state.
        let dir = temp_dir("real-library-scale");
        let path_a = dir.join("state-a.txt");
        let path_b = dir.join("state-b.txt");
        assert_eq!(save_with_report(&state, &path_a).unwrap(), report);
        assert_eq!(save_with_report(&state, &path_b).unwrap(), report);
        let bytes_a = std::fs::read(&path_a).unwrap();
        assert_eq!(bytes_a, std::fs::read(&path_b).unwrap());
        assert_eq!(bytes_a, text.as_bytes());
        assert!(bytes_a.len() as u64 <= MAX_STATE_BYTES);
        let loaded = load(&path_a).unwrap();
        assert_eq!(loaded, back);

        // Fixed point: re-saving the loaded (capped) state
        // drops nothing further and preserves every count,
        // so repeated saves cannot keep eating entries.
        let (_, report2) = serialize_with_report(&loaded);
        assert!(!report2.truncated(), "{report2:?}");
        let loaded2 = load(&path_b).unwrap();
        assert_eq!(loaded2, loaded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_entries_are_skipped_never_written_unloadable() {
        // Entries deserialize would refuse (empty/NUL path,
        // NUL name/label) or that would round-trip lossily
        // must be skipped and counted, not written; valid
        // neighbours survive. Poisoned settings are validated.
        let mut settings = MediaSettings::default();
        settings.playback_speed = f32::NAN;
        settings.subtitle_lang = "x".repeat(1_000_000);
        let state = MediaState {
            settings,
            current: Some(PathBuf::new()),
            queue: vec![
                PathBuf::new(),
                PathBuf::from("/m/nu\0l.mp3"),
                PathBuf::from("/m/good.mp3"),
                PathBuf::from(format!("/m/{}.mp3", "x".repeat(MAX_STATE_LINE_BYTES))),
                PathBuf::from("/m/also-good.mp3"),
            ],
            playlists: vec![
                ("bad\0name".into(), vec![PathBuf::from("/m/lost.mp3")]),
                ("Good".into(), vec![PathBuf::from("/m/kept.mp3")]),
            ],
            bookmarks: vec![
                (PathBuf::from("/m/good.mp3"), f64::NAN, "nan".into()),
                (PathBuf::from("/m/good.mp3"), 3.0, "bad\0label".into()),
                (PathBuf::from("/m/good.mp3"), 4.0, "fine".into()),
            ],
            ..MediaState::default()
        };
        let (text, report) = serialize_with_report(&state);
        let back = deserialize(&text).unwrap();
        assert!(back.current.is_none() && report.current_dropped);
        assert_eq!(
            back.queue,
            vec![
                PathBuf::from("/m/good.mp3"),
                PathBuf::from("/m/also-good.mp3")
            ]
        );
        assert_eq!(back.playlists.len(), 1);
        assert_eq!(back.playlists[0].1, vec![PathBuf::from("/m/kept.mp3")]);
        assert_eq!(back.bookmarks.len(), 1);
        assert_eq!(report.invalid_dropped, 1 + 3 + 1 + 2);
        assert!(back.settings.playback_speed.is_finite());
        assert!(back.settings.subtitle_lang.len() <= 16);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_path_is_dropped_not_lossy_rewritten() {
        use std::os::unix::ffi::OsStrExt as _;
        let bad = PathBuf::from(std::ffi::OsStr::from_bytes(b"/m/bad-\xff.mp3"));
        let state = MediaState {
            queue: vec![bad, PathBuf::from("/m/good.mp3")],
            ..MediaState::default()
        };
        let (text, report) = serialize_with_report(&state);
        assert_eq!(report.invalid_dropped, 1);
        assert_eq!(
            deserialize(&text).unwrap().queue,
            vec![PathBuf::from("/m/good.mp3")]
        );
    }

    #[test]
    fn near_cap_state_stays_bounded_and_whole_lines_only() {
        // Queue lines sized to overshoot the cap in total:
        // whole lines only, never split mid-line.
        let filler = "x".repeat(60_000);
        let mut state = MediaState::default();
        // Unknown lines are written after queue in the fill
        // order, so size the queue itself to approach the cap:
        // 64KiB-ish lines are over the line cap, use 60k ones.
        state.queue = (0..70)
            .map(|i| PathBuf::from(format!("/m/{filler}{i}.mp3")))
            .collect();
        let (text, report) = serialize_with_report(&state);
        assert!(text.len() as u64 <= MAX_STATE_BYTES);
        assert!(report.truncated());
        let back = deserialize(&text).unwrap();
        assert_eq!(back.queue.len() + report.queue_dropped, 70);
        assert!(back
            .queue
            .iter()
            .all(|p| p.to_string_lossy().ends_with(".mp3")));
        // deserialize enforces the same byte cap directly.
        let over = format!("{STATE_HEADER}\n{}", "x".repeat(MAX_STATE_BYTES as usize));
        assert!(deserialize(&over).is_err());
    }

    #[test]
    fn truncated_state_file_refused_and_not_clobbered() {
        let dir = temp_dir("truncated");
        let path = dir.join("state.txt");
        let state = MediaState {
            queue: vec![PathBuf::from("/m/a.mp3")],
            ..MediaState::default()
        };
        save(&state, &path).unwrap();
        // Append a torn final record (crash mid-write in a
        // foreign writer / truncated copy): load must fail
        // and the no-clobber save must keep the bytes.
        let mut torn = std::fs::read(&path).unwrap();
        torn.extend_from_slice(b"bookmark\t1.0\tlab");
        std::fs::write(&path, &torn).unwrap();
        assert!(load(&path).is_err());
        let (outcome, _) =
            save_after_load_with_report(&MediaState::default(), &path, true).unwrap();
        assert_eq!(outcome, SaveOutcome::SkippedLoadFailed);
        assert_eq!(std::fs::read(&path).unwrap(), torn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof174_tests {
    use super::*;

    #[test]
    fn proof174_duplicate_setting_lines_poison_load() {
        // Duplicate scalars already fail the load; a duplicate
        // setting was last-wins, so the value a reviewer sees
        // first need not be the one restored (autoplay here).
        for text in [
            format!(
                "{STATE_HEADER}\nsetting\tautoplay_on_launch\t0\nsetting\tautoplay_on_launch\t1\n"
            ),
            format!("{STATE_HEADER}\nsetting\tgapless\t1\nsetting\tgapless\t1\n"),
            format!("{STATE_HEADER}\nsetting\tsubtitle_lang\ten\nsetting\tsubtitle_lang\tfr\n"),
            // A future build's setting is still one key with
            // one value; two differing lines are ambiguous
            // however they are preserved.
            format!("{STATE_HEADER}\nsetting\tfuture_knob\ta\nsetting\tfuture_knob\tb\n"),
        ] {
            assert!(deserialize(&text).is_err(), "accepted {text:?}");
        }
        // Distinct settings still load.
        let ok = deserialize(&format!(
            "{STATE_HEADER}\nsetting\tgapless\t1\nsetting\tfuture_knob\ta\n"
        ))
        .unwrap();
        assert!(ok.settings.gapless);
        assert_eq!(ok.unknown_lines.len(), 1);
    }

    #[test]
    fn proof174_state_numeric_grammar_exact() {
        // The writer emits plain decimals/integers only.
        // Sign, exponent, bare-fraction and leading-zero
        // spellings are not that grammar and must not be
        // repaired into a restored volume/position/history.
        for bad in [
            "volume\t+0.5",
            "volume\t.5",
            "volume\t5e-1",
            "volume\t00.5",
            "volume\t0.5 ",
            "position\t1e3",
            "position\t+1",
            "position\t.5",
            "position\t01.0",
            "recent\t+1\t1\t/a.mp3",
            "recent\t001\t1\t/a.mp3",
            "recent\t1\t+1\t/a.mp3",
            "bookmark\t.5\tlab\t/a.mp3",
            "bookmark\t1e1\tlab\t/a.mp3",
        ] {
            let text = format!("{STATE_HEADER}\n{bad}\n");
            assert!(deserialize(&text).is_err(), "accepted {bad:?}");
        }
        let ok = deserialize(&format!(
            "{STATE_HEADER}\nvolume\t0.5000\nposition\t12.340\nrecent\t1\t2\t/a.mp3\nbookmark\t0.500\tlab\t/a.mp3\n"
        ))
        .unwrap();
        assert_eq!(ok.volume, 0.5);
        assert_eq!(ok.position_secs, 12.34);
    }
}

#[cfg(test)]
mod proof218b_tests {
    use super::*;

    #[test]
    fn proof218b_distinct_unknown_setting_flood_is_linear() {
        // Duplicate-setting detection linear-scanned every
        // seen key per line: a state file flooded with
        // distinct future-build setting keys (well under
        // the 4 MiB cap) was quadratic to load.
        let mut text = String::from(STATE_HEADER);
        text.push('\n');
        for i in 0..80_000 {
            text.push_str(&format!("setting\tfuture_{i:06}\t1\n"));
        }
        assert!((text.len() as u64) < MAX_STATE_BYTES);
        let start = std::time::Instant::now();
        let state = deserialize(&text).unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "setting flood took {elapsed:?}"
        );
        // Preserved unknown lines stay capped.
        assert_eq!(state.unknown_lines.len(), MAX_UNKNOWN_LINES);
        // A duplicate future setting is still refused.
        let dup = format!("{STATE_HEADER}\nsetting\tfuture_knob\ta\nsetting\tfuture_knob\tb\n");
        assert!(deserialize(&dup).is_err());
    }
}
