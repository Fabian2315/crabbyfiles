//! Playlists and recently-played history. Playlists reference track
//! ids (stable within a `Library`); dangling ids after a library
//! removal are skipped by consumers, never a panic.

use crate::library::Library;

/// Hard cap on entries in one playlist (matches the
/// persistence total across playlists): `add` past it
/// refuses instead of building state a save would drop.
pub const MAX_PLAYLIST_TRACKS: usize = 100_000;
/// Hard cap on recently-played capacity (matches the
/// persistence cap): a forged/restored capacity must not
/// retain unbounded history.
pub const MAX_RECENT_CAPACITY: usize = 10_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Playlist {
    pub name: String,
    pub track_ids: Vec<u64>,
}

impl Playlist {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            track_ids: Vec::new(),
        }
    }

    /// Append; returns false when already present and `allow_dupes`
    /// is false.
    pub fn add(&mut self, id: u64, allow_dupes: bool) -> bool {
        if self.track_ids.len() >= MAX_PLAYLIST_TRACKS {
            return false;
        }
        if !allow_dupes && self.track_ids.contains(&id) {
            return false;
        }
        self.track_ids.push(id);
        true
    }

    pub fn remove_at(&mut self, index: usize) -> Option<u64> {
        if index < self.track_ids.len() {
            Some(self.track_ids.remove(index))
        } else {
            None
        }
    }

    pub fn remove_all(&mut self, id: u64) -> usize {
        let before = self.track_ids.len();
        self.track_ids.retain(|t| *t != id);
        before - self.track_ids.len()
    }

    /// Move an entry; indices are clamped, out-of-range is a no-op.
    pub fn move_entry(&mut self, from: usize, to: usize) -> bool {
        if from >= self.track_ids.len() || self.track_ids.is_empty() {
            return false;
        }
        let to = to.min(self.track_ids.len() - 1);
        if to == from {
            return false; // clamped no-op is not a move
        }
        let id = self.track_ids.remove(from);
        self.track_ids.insert(to, id);
        true
    }

    pub fn clear(&mut self) {
        self.track_ids.clear();
    }

    /// Sum of known durations; unknown-duration tracks count as 0 and
    /// are reported separately so the UI can say "12 tracks, 48 min
    /// (+3 unknown)" instead of presenting a wrong total as exact.
    pub fn total_duration(&self, library: &Library) -> (f64, usize) {
        // Index once for a long playlist: library.get is a
        // linear scan, so ids x tracks was quadratic.
        let index: Option<std::collections::HashMap<u64, Option<f64>>> =
            (self.track_ids.len() > 32).then(|| {
                let mut map = std::collections::HashMap::new();
                for track in library.tracks() {
                    map.entry(track.id).or_insert(track.duration_secs);
                }
                map
            });
        let mut total = 0.0;
        let mut unknown = 0;
        for id in &self.track_ids {
            let duration = match &index {
                Some(map) => map.get(id).copied().flatten(),
                None => library.get(*id).and_then(|t| t.duration_secs),
            };
            match duration {
                // A non-finite/negative/implausible duration
                // (restored session, forged tag) is unknown,
                // not a poisoned total presented as exact:
                // two 1e308 "durations" summed to inf.
                Some(d) if d.is_finite() && (0.0..=7.0 * 24.0 * 3600.0).contains(&d) => total += d,
                _ => unknown += 1,
            }
        }
        (total, unknown)
    }
}

/// Most-recently-played list with play counts. Timestamps are
/// injected (`now_secs`, Unix seconds) so the model stays testable
/// and clock-free.
#[derive(Clone, Debug)]
pub struct RecentlyPlayed {
    capacity: usize,
    /// (track id, last played unix secs, play count), MRU first.
    entries: Vec<(u64, u64, u32)>,
}

impl RecentlyPlayed {
    pub fn new(capacity: usize) -> Self {
        Self {
            // Zero is a real capacity (no history retained),
            // not a request for one entry; only the upper
            // bound clamps.
            capacity: capacity.min(MAX_RECENT_CAPACITY),
            entries: Vec::new(),
        }
    }

    pub fn record(&mut self, id: u64, now_secs: u64) {
        if self.capacity == 0 {
            return;
        }
        let count = match self.entries.iter().position(|(t, _, _)| *t == id) {
            Some(pos) => {
                let (_, _, c) = self.entries.remove(pos);
                // Restored counts are producer text: saturate
                // instead of panicking at u32::MAX.
                c.saturating_add(1)
            }
            None => 1,
        };
        self.entries.insert(0, (id, now_secs, count));
        self.entries.truncate(self.capacity);
    }

    pub fn ids(&self) -> Vec<u64> {
        self.entries.iter().map(|(id, _, _)| *id).collect()
    }

    pub fn play_count(&self, id: u64) -> u32 {
        self.entries
            .iter()
            .find(|(t, _, _)| *t == id)
            .map(|(_, _, c)| *c)
            .unwrap_or(0)
    }

    pub fn last_played(&self, id: u64) -> Option<u64> {
        self.entries
            .iter()
            .find(|(t, _, _)| *t == id)
            .map(|(_, ts, _)| *ts)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Raw entries (id, last played, play count), MRU first, for
    /// session persistence.
    pub fn entries(&self) -> &[(u64, u64, u32)] {
        &self.entries
    }

    /// Replace history from persisted entries (MRU first), capped
    /// at capacity; duplicate ids keep their first (newest) entry.
    pub fn restore(&mut self, entries: Vec<(u64, u64, u32)>) {
        self.entries.clear();
        if self.capacity == 0 {
            return;
        }
        // Index seen ids once: the any() scan per entry made
        // restoring a duplicate-heavy history quadratic in
        // the input length.
        let mut seen = std::collections::HashSet::new();
        for entry in entries {
            if seen.insert(entry.0) {
                self.entries.push(entry);
            }
            if self.entries.len() >= self.capacity {
                break;
            }
        }
    }
}

impl Default for RecentlyPlayed {
    fn default() -> Self {
        Self::new(50)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::track::Track;
    use std::path::PathBuf;

    #[test]
    fn playlist_ops_and_duration() {
        let mut lib = Library::new();
        let mk = |lib: &mut Library, name: &str, dur: Option<f64>| {
            let mut t = Track::from_path(0, PathBuf::from(format!("/m/{name}.mp3")), 1).unwrap();
            t.duration_secs = dur;
            lib.insert(t)
        };
        let a = mk(&mut lib, "a", Some(100.0));
        let b = mk(&mut lib, "b", None);
        let c = mk(&mut lib, "c", Some(50.0));

        let mut pl = Playlist::new("Evening");
        assert!(pl.add(a, false));
        assert!(!pl.add(a, false));
        assert!(pl.add(b, false));
        assert!(pl.add(c, false));
        assert_eq!(pl.total_duration(&lib), (150.0, 1));
        assert!(pl.move_entry(2, 0));
        assert_eq!(pl.track_ids, vec![c, a, b]);
        assert_eq!(pl.remove_at(1), Some(a));
        assert_eq!(pl.remove_all(b), 1);
        assert_eq!(pl.track_ids, vec![c]);
    }

    #[test]
    fn recently_played_mru_counts_and_cap() {
        let mut recent = RecentlyPlayed::new(3);
        recent.record(1, 100);
        recent.record(2, 110);
        recent.record(1, 120);
        assert_eq!(recent.ids(), vec![1, 2]);
        assert_eq!(recent.play_count(1), 2);
        assert_eq!(recent.last_played(1), Some(120));
        recent.record(3, 130);
        recent.record(4, 140);
        assert_eq!(recent.ids(), vec![4, 3, 1]);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    use crate::track::Track;
    use std::path::PathBuf;

    #[test]
    fn proof13_total_duration_implausible_is_unknown_not_infinite() {
        let mut lib = Library::new();
        let mut mk = |dur: f64| {
            let mut t = Track::from_path(0, PathBuf::from("/m/a.mp3"), 1).unwrap();
            t.duration_secs = Some(dur);
            lib.insert(t)
        };
        let a = mk(1.0e308);
        let b = mk(1.0e308);
        let c = mk(60.0);
        let mut pl = Playlist::new("Mix");
        pl.track_ids = vec![a, b, c];
        let (total, unknown) = pl.total_duration(&lib);
        assert!(
            total.is_finite(),
            "forged durations poisoned total: {total}"
        );
        assert_eq!((total, unknown), (60.0, 2));
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_recent_capacity_is_capped() {
        let mut recent = RecentlyPlayed::new(usize::MAX);
        recent.restore((0..20_000u64).map(|i| (i, i, 1)).collect());
        assert!(
            recent.entries().len() <= 10_000,
            "forged capacity retained {} entries",
            recent.entries().len()
        );
    }

    #[test]
    fn proof19_playlist_add_is_capped() {
        let mut pl = Playlist::new("huge");
        pl.track_ids = (0..100_000u64).collect();
        assert!(
            !pl.add(999_999, true),
            "add past playlist cap claimed success"
        );
        assert_eq!(pl.track_ids.len(), 100_000);
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_move_entry_noop_reports_false() {
        let mut pl = Playlist::new("x");
        pl.track_ids = vec![1, 2, 3];
        assert!(!pl.move_entry(1, 1));
        assert!(!pl.move_entry(2, 99), "clamped to same slot is no move");
        assert_eq!(pl.track_ids, vec![1, 2, 3]);
        assert!(pl.move_entry(2, 0));
    }
}

#[cfg(test)]
mod proof178_tests {
    use super::*;

    #[test]
    fn proof178_recent_zero_capacity_retains_nothing() {
        // Capacity was clamped up to 1: a caller asking for
        // no history (capacity 0) still retained the most
        // recent track through both record and restore.
        let mut recent = RecentlyPlayed::new(0);
        recent.record(1, 100);
        recent.record(2, 110);
        assert!(
            recent.ids().is_empty(),
            "zero capacity recorded {:?}",
            recent.ids()
        );
        assert_eq!(recent.play_count(2), 0);
        recent.restore(vec![(1, 100, 3), (2, 110, 1)]);
        assert!(
            recent.entries().is_empty(),
            "zero capacity restored {:?}",
            recent.entries()
        );
        // Capacity 1 still retains exactly the newest entry.
        let mut recent = RecentlyPlayed::new(1);
        recent.record(1, 100);
        recent.record(2, 110);
        assert_eq!(recent.ids(), vec![2]);
    }
}
