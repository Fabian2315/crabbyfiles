//! Slideshow order + settings model (UI-free).
//!
//! Shuffle is a no-repeat permutation ("shuffle bag"): every
//! photo shows once per cycle, and a reshuffle never opens
//! with the photo that closed the previous cycle, so there
//! are no immediate repeats at cycle boundaries either.
//! Deterministic xorshift64* — no new dependency, and tests
//! (and screenshot render states) are reproducible.

/// One shuffle cycle over `0..len`, drawn without repeats.
#[derive(Clone, Debug)]
pub struct ShuffleBag {
    order: Vec<usize>,
    pos: usize,
    state: u64,
    /// Gallery length the current order was built for;
    /// checking staleness by scanning the whole order on
    /// every draw made a cycle quadratic.
    bag_len: usize,
}

impl ShuffleBag {
    pub fn new(seed: u64) -> Self {
        Self {
            order: Vec::new(),
            pos: 0,
            state: seed.max(1),
            bag_len: 0,
        }
    }

    fn next_rand(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1)
    }

    /// Fresh permutation of `0..len` excluding `current`
    /// (the photo on screen starts the cycle), so the next
    /// `len - 1` draws visit every other photo once.
    pub fn restart(&mut self, len: usize, current: usize) {
        // A forged gallery length must not size the
        // permutation allocation; the gallery caps here.
        let len = len.min(crate::gallery::MAX_GALLERY);
        self.order = (0..len).filter(|&i| i != current).collect();
        // Fisher-Yates with the local PRNG.
        for i in (1..self.order.len()).rev() {
            let j = (self.next_rand() % (i as u64 + 1)) as usize;
            self.order.swap(i, j);
        }
        self.pos = 0;
        self.bag_len = len;
    }

    /// Next photo index. `current`/`len` describe the show
    /// now; a stale bag (gallery size changed) restarts
    /// transparently. Returns `current` when there is
    /// nowhere to go.
    pub fn next(&mut self, len: usize, current: usize) -> usize {
        let len = len.min(crate::gallery::MAX_GALLERY);
        if len < 2 {
            // A shrink below 2 ends the cycle: remaining()
            // kept reporting the stale bag and a regrown
            // gallery resumed it as if nothing happened.
            if self.bag_len != len {
                self.order.clear();
                self.pos = 0;
                self.bag_len = len;
            }
            return current.min(len.saturating_sub(1));
        }
        // A current past the gallery end (stale selection)
        // used to fail the staleness check on every draw
        // and restart forever, repeating photos.
        let current = if current < len { current } else { usize::MAX };
        loop {
            if self.pos >= self.order.len() || self.bag_len != len {
                // New cycle: exclude current, which also
                // prevents an immediate repeat across the
                // boundary.
                self.restart(len, current);
            }
            let idx = self.order[self.pos];
            self.pos += 1;
            if idx != current {
                return idx;
            }
            // Manual navigation landed on the queued photo;
            // draw once more rather than repeat it.
        }
    }

    /// Photos left in this cycle (for status/tests).
    pub fn remaining(&self) -> usize {
        self.order.len().saturating_sub(self.pos)
    }
}

pub const MIN_INTERVAL_SECS: u64 = 1;
pub const MAX_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_INTERVAL_SECS: u64 = 3;

/// Persisted slideshow settings: interval / loop / shuffle
/// as a small `key=value` text file — human-editable,
/// unknown keys ignored, values clamped on load so a
/// hand-edited file cannot wedge the show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideshowSettings {
    pub interval_secs: u64,
    pub loop_on: bool,
    pub shuffle: bool,
    /// Unknown `key=value` lines preserved verbatim on save
    /// (see `ViewerPrefs::preserved`).
    pub preserved: Vec<String>,
}

impl Default for SlideshowSettings {
    fn default() -> Self {
        Self {
            interval_secs: DEFAULT_INTERVAL_SECS,
            loop_on: true,
            shuffle: false,
            preserved: Vec::new(),
        }
    }
}

impl SlideshowSettings {
    pub fn clamped(&self) -> Self {
        let mut s = self.clone();
        s.interval_secs = s.interval_secs.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS);
        s
    }

    pub fn to_text(&self) -> String {
        // Report/persist the clamped interval save() would
        // write, and never let a preserved line inject a
        // known key or extra lines on reload.
        let clamped = self.clamped();
        let mut out = format!(
            "# Crabby Image Viewer slideshow settings\ninterval_secs={}\nloop={}\nshuffle={}\n",
            clamped.interval_secs,
            if self.loop_on { "on" } else { "off" },
            if self.shuffle { "on" } else { "off" },
        );
        let mut seen_preserved: std::collections::HashSet<String> = Default::default();
        let mut emitted = 0usize;
        // No examination cap (see prefs): junk lines must
        // not silently drop a later valid preserved line.
        for line in self.preserved.iter() {
            if emitted >= 256 {
                break;
            }
            let line = line.trim();
            let Some((k, _)) = line.split_once('=') else {
                continue;
            };
            if line.contains(['\n', '\r'])
                || line.starts_with('#')
                || line.len() > 1024
                || line.chars().any(|c| {
                    c.is_control()
                        || matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
                })
                || seen_preserved.contains(&k.trim().to_ascii_lowercase())
                || matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "interval_secs" | "loop" | "shuffle"
                )
            {
                continue;
            }
            // Stay inside the bounded-load cap (see prefs).
            if out.len() + line.len() + 1 > crate::safeio::MAX_PREFS_BYTES as usize {
                continue;
            }
            seen_preserved.insert(k.trim().to_ascii_lowercase());
            emitted += 1;
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    pub fn from_text(text: &str) -> Self {
        if text.len() as u64 > crate::safeio::MAX_PREFS_BYTES {
            return Self::default();
        }
        let mut s = Self::default();
        let d = Self::default();
        // Duplicate keys are ambiguous (see ViewerPrefs):
        // repeated known key resets to default, repeated
        // preserved key keeps only its first line.
        let mut seen: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key_owned = k.trim().to_ascii_lowercase();
            let key = key_owned.as_str();
            let vl0 = v.trim().to_ascii_lowercase();
            // Canonical spelling: `on`/`true`, `03`/`3` are
            // one value, not a conflicting duplicate.
            let canon = match key {
                // Canonicalise after clamping: 31/99 are
                // one clamped interval, not a conflict.
                "interval_secs" => crate::prefs::parse_u64_saturating(v.trim())
                    .map(|n| n.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS).to_string())
                    .unwrap_or_else(|| vl0.clone()),
                "loop" | "shuffle" => parse_on_off(v.trim())
                    .map(|b| if b { "on" } else { "off" }.to_string())
                    .unwrap_or_else(|| vl0.clone()),
                _ => vl0.clone(),
            };
            let valid = match key {
                "interval_secs" => crate::prefs::parse_u64_saturating(v.trim()).is_some(),
                "loop" | "shuffle" => parse_on_off(v.trim()).is_some(),
                _ => false,
            };
            if let Some((_, first)) = seen.iter().find(|(x, _)| x == key) {
                if !(valid && *first != canon) {
                    continue;
                }
                match key {
                    "interval_secs" => s.interval_secs = d.interval_secs,
                    "loop" => s.loop_on = d.loop_on,
                    "shuffle" => s.shuffle = d.shuffle,
                    _ => {}
                }
                continue;
            }
            if valid {
                seen.push((key.to_string(), canon.clone()));
            }
            match (key, v.trim()) {
                ("interval_secs", v) => {
                    if let Some(n) = crate::prefs::parse_u64_saturating(v) {
                        s.interval_secs = n;
                    }
                }
                ("loop", v) => s.loop_on = parse_on_off(v).unwrap_or(s.loop_on),
                ("shuffle", v) => s.shuffle = parse_on_off(v).unwrap_or(s.shuffle),
                _ => {
                    if s.preserved.len() < 256
                        && line.len() <= 1024
                        && !line.chars().any(|c| {
                            c.is_control()
                                || matches!(
                                    c,
                                    '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                                )
                        })
                    {
                        seen.push((key.to_string(), canon.clone()));
                        s.preserved.push(line.to_string());
                    }
                }
            }
        }
        s.clamped()
    }

    pub fn load(path: &std::path::Path) -> Self {
        crate::safeio::read_text_bounded(path, crate::safeio::MAX_PREFS_BYTES, "slideshow settings")
            .map(|t| Self::from_text(&t))
            .unwrap_or_default()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        crate::safeio::write_prefs_atomic(path, &self.clamped().to_text())
    }

    /// Status fragment, e.g. `5s · loop off · shuffle on`.
    pub fn label(&self) -> String {
        format!(
            "{}s \u{b7} loop {} \u{b7} shuffle {}",
            self.clamped().interval_secs,
            if self.loop_on { "on" } else { "off" },
            if self.shuffle { "on" } else { "off" },
        )
    }
}

fn parse_on_off(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Some(true),
        "off" | "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

/// `$CRABBY_IMAGE_SLIDESHOW_SETTINGS` override (tests/QA),
/// else `~/.config/crabby/image-viewer-slideshow.txt`
/// beside the shared suite settings.
pub fn default_settings_path() -> Option<std::path::PathBuf> {
    // var_os: a non-UTF8 override is a valid Unix path,
    // not "unset" (env::var fell through to the default
    // file and loaded/saved the wrong one).
    if let Some(p) = std::env::var_os("CRABBY_IMAGE_SLIDESHOW_SETTINGS") {
        if !p.is_empty() {
            return Some(std::path::PathBuf::from(p));
        }
    }
    crate::safeio::home_config_path("image-viewer-slideshow.txt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffle_bag_visits_every_photo_once_per_cycle() {
        let mut bag = ShuffleBag::new(42);
        let len = 8;
        let mut current = 3usize;
        // Three full cycles: each block of len-1 draws plus
        // the starting photo covers every index once, and
        // no draw repeats the photo on screen (including
        // across cycle boundaries).
        for _cycle in 0..3 {
            let mut seen = vec![current];
            for _ in 0..len - 1 {
                let next = bag.next(len, current);
                assert_ne!(next, current, "immediate repeat");
                assert!(!seen.contains(&next), "repeat within cycle");
                seen.push(next);
                current = next;
            }
            seen.sort_unstable();
            assert_eq!(seen, (0..len).collect::<Vec<_>>());
        }
        assert_eq!(bag.remaining(), 0);
    }

    #[test]
    fn shuffle_bag_deterministic_and_edge_sizes() {
        let seq = |seed| {
            let mut bag = ShuffleBag::new(seed);
            let mut cur = 0;
            (0..12)
                .map(|_| {
                    cur = bag.next(6, cur);
                    cur
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(seq(7), seq(7));
        assert_ne!(seq(7), seq(8));
        let mut bag = ShuffleBag::new(1);
        assert_eq!(bag.next(1, 0), 0);
        assert_eq!(bag.next(0, 0), 0);
        // Two photos must alternate.
        let mut cur = 0;
        for _ in 0..6 {
            cur = bag.next(2, cur);
        }
        assert_eq!(cur, 0);
        // Gallery shrinks mid-cycle: stale bag restarts.
        let mut bag = ShuffleBag::new(9);
        let _ = bag.next(10, 0);
        let n = bag.next(3, 0);
        assert!(n < 3 && n != 0);
    }

    #[test]
    fn settings_round_trip_clamp_and_lenient_parse() {
        let s = SlideshowSettings {
            interval_secs: 5,
            loop_on: false,
            shuffle: true,
            preserved: Vec::new(),
        };
        // Unknown keys survive round trips.
        let future = SlideshowSettings::from_text("interval_secs=7\nfuture=zap\n");
        assert!(future.to_text().contains("future=zap\n"));
        assert_eq!(SlideshowSettings::from_text(&s.to_text()), s);
        assert_eq!(s.label(), "5s \u{b7} loop off \u{b7} shuffle on");
        let s = SlideshowSettings::from_text(
            "interval_secs=999\nloop=maybe\nshuffle=YES\nbogus=1\nno-equals\n",
        );
        assert_eq!(s.interval_secs, MAX_INTERVAL_SECS);
        assert!(s.loop_on, "bad loop value keeps default");
        assert!(s.shuffle);
        assert_eq!(
            SlideshowSettings::from_text("interval_secs=0").interval_secs,
            MIN_INTERVAL_SECS
        );
        assert_eq!(
            SlideshowSettings::from_text(""),
            SlideshowSettings::default()
        );
        let dir = std::env::temp_dir().join(format!(
            "crabby-viewer-slideshow-test-{}",
            std::process::id()
        ));
        let path = dir.join("settings.txt");
        s.save(&path).unwrap();
        assert_eq!(SlideshowSettings::load(&path), s);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            SlideshowSettings::load(&path),
            SlideshowSettings::default(),
            "missing file = defaults"
        );
    }
}
