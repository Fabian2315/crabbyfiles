//! Ranking depth for the launcher: frecency (frequency x recency
//! with exponential decay), fuzzy subsequence matching, acronym
//! matching and one-edit typo tolerance.
//!
//! Design notes (mirrors how real Start menus / Spotlight behave):
//! - Exact, prefix and substring matches always outrank fuzzy ones;
//!   fuzzy is a fallback tier so a sloppy query ("tsk mgr", "clok")
//!   still finds the app instead of an empty grid.
//! - Frecency decays with a 14-day half-life: an app launched 20
//!   times a year ago should not outrank one launched 3 times
//!   today. Launch count is log-scaled so heavy use saturates
//!   instead of permanently pinning an app to the top.
//! - Everything here is pure and deterministic given `now_unix`,
//!   so tests pin the clock instead of depending on wall time.

use crate::registry::Usage;

/// Half-life of the recency decay, in seconds (14 days).
pub const FRECENCY_HALF_LIFE_SECS: f64 = 14.0 * 86_400.0;

/// Frecency score for one app at `now_unix`. Zero for never-launched
/// apps. Future timestamps (clock skew, restored profile) clamp to
/// "just launched" rather than producing a score above the cap.
pub fn frecency_score(usage: &Usage, now_unix: i64) -> f64 {
    if usage.launches == 0 {
        return 0.0;
    }
    let age_secs = now_unix.saturating_sub(usage.last_launched_unix).max(0) as f64;
    let decay = 0.5f64.powf(age_secs / FRECENCY_HALF_LIFE_SECS);
    // log2(1+n): 1 launch -> 1, 7 -> 3, 31 -> 5, 255 -> 8.
    let frequency = (1.0 + usage.launches as f64).log2();
    frequency * decay
}

/// Small integer boost (0..=12) a frecency score contributes to
/// search ranking: enough to reorder near-ties toward the apps the
/// user actually opens, never enough to beat a better text match
/// (text tiers are 15+ points apart).
pub fn frecency_boost(usage: &Usage, now_unix: i64) -> i32 {
    (frecency_score(usage, now_unix) * 2.0)
        .round()
        .clamp(0.0, 12.0) as i32
}

/// Fuzzy subsequence score of `token` against `text` (both already
/// lower-cased), or `None` when the token's characters do not appear
/// in order. Rewards matches at word starts and consecutive runs,
/// penalises long gaps: "tm" scores higher on "task manager" than
/// on "text editor manager"-style sprawl. Score range roughly
/// 1..=30 for realistic inputs; callers scale it into their tiers.
pub fn fuzzy_subsequence_score(token: &str, text: &str) -> Option<i32> {
    let needle: Vec<char> = token.chars().collect();
    if needle.is_empty() {
        return Some(0);
    }
    // Short tokens fuzzy-match almost everything ("a" in any name);
    // the exact/substring tiers already cover them, so require 2+.
    if needle.len() < 2 {
        return None;
    }
    let hay: Vec<char> = text.chars().collect();
    let mut score = 0i32;
    let mut ni = 0usize;
    let mut prev_match: Option<usize> = None;
    for (hi, hc) in hay.iter().enumerate() {
        if ni >= needle.len() {
            break;
        }
        if *hc == needle[ni] {
            score += 4;
            if hi == 0 || hay[hi - 1] == ' ' || hay[hi - 1] == '-' {
                score += 6; // word-start bonus
            }
            if prev_match == Some(hi.wrapping_sub(1)) && hi > 0 {
                score += 3; // consecutive-run bonus
            }
            if let Some(p) = prev_match {
                score -= ((hi - p - 1) as i32).min(4); // gap penalty, capped
            }
            prev_match = Some(hi);
            ni += 1;
        }
    }
    if ni == needle.len() {
        // Prefer tighter overall spans / shorter names slightly.
        score -= (hay.len() as i32 / 12).min(3);
        Some(score.max(1))
    } else {
        None
    }
}

/// Acronym of a display name: first letter of each word, lower-case
/// ("Task Manager" -> "tm", "Disk Management" -> "dm"). Hyphens and
/// other separators split words too.
pub fn acronym(name: &str) -> String {
    name.split(|c: char| !c.is_alphanumeric() || crate::is_format_spoof(c))
        .filter(|w| !w.is_empty())
        .filter_map(|w| w.chars().next())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// True when `token` is within one edit (insert, delete, substitute
/// or adjacent transposition) of `word`. Only meaningful for tokens
/// of 4+ chars; shorter tokens are too ambiguous to typo-correct.
pub fn within_one_edit(token: &str, word: &str) -> bool {
    let a: Vec<char> = token.chars().collect();
    let b: Vec<char> = word.chars().collect();
    if a.len() < 4 || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    if a == b {
        return true;
    }
    // Adjacent transposition ("clokc" ~ "clock" is distance via swap
    // of the last two only when lengths match).
    if a.len() == b.len() {
        let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        if diff.len() == 1 {
            return true; // substitution
        }
        if diff.len() == 2 {
            let (i, j) = (diff[0], diff[1]);
            return j == i + 1 && a[i] == b[j] && a[j] == b[i];
        }
        return false;
    }
    // One insertion/deletion: walk both, allow a single skip in the
    // longer string.
    let (short, long) = if a.len() < b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let mut i = 0usize;
    let mut j = 0usize;
    let mut skipped = false;
    while i < short.len() && j < long.len() {
        if short[i] == long[j] {
            i += 1;
            j += 1;
        } else if !skipped {
            skipped = true;
            j += 1;
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    #[test]
    fn frecency_decays_with_half_life() {
        let now = 1_800_000_000;
        let fresh = Usage {
            launches: 7,
            last_launched_unix: now,
        };
        let two_weeks = Usage {
            launches: 7,
            last_launched_unix: now - 14 * DAY,
        };
        let month = Usage {
            launches: 7,
            last_launched_unix: now - 28 * DAY,
        };
        assert!((frecency_score(&fresh, now) - 3.0).abs() < 1e-9);
        assert!((frecency_score(&two_weeks, now) - 1.5).abs() < 1e-9);
        assert!((frecency_score(&month, now) - 0.75).abs() < 1e-9);
        // Never launched -> 0; future timestamp clamps, no blow-up.
        assert_eq!(frecency_score(&Usage::default(), now), 0.0);
        let future = Usage {
            launches: 7,
            last_launched_unix: now + 90 * DAY,
        };
        assert!((frecency_score(&future, now) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn frecency_recent_light_use_beats_ancient_heavy_use() {
        let now = 1_800_000_000;
        let ancient_heavy = Usage {
            launches: 200,
            last_launched_unix: now - 180 * DAY,
        };
        let recent_light = Usage {
            launches: 3,
            last_launched_unix: now - DAY,
        };
        assert!(frecency_score(&recent_light, now) > frecency_score(&ancient_heavy, now));
        // Boost is capped so it can only reorder near-ties.
        let huge = Usage {
            launches: u32::MAX,
            last_launched_unix: now,
        };
        assert_eq!(frecency_boost(&huge, now), 12);
        assert_eq!(frecency_boost(&Usage::default(), now), 0);
        // Extreme timestamps saturate instead of overflowing.
        let ancient = Usage {
            launches: 7,
            last_launched_unix: i64::MIN,
        };
        assert_eq!(frecency_score(&ancient, i64::MAX), 0.0);
        let future = Usage {
            launches: 7,
            last_launched_unix: i64::MAX,
        };
        assert!((frecency_score(&future, i64::MIN) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn fuzzy_subsequence_word_starts_and_gaps() {
        assert!(fuzzy_subsequence_score("tm", "task manager").is_some());
        assert!(fuzzy_subsequence_score("tskmgr", "task manager").is_some());
        assert!(fuzzy_subsequence_score("xyz", "task manager").is_none());
        assert!(fuzzy_subsequence_score("a", "task manager").is_none()); // too short
                                                                         // Word-start aligned beats scattered.
        let aligned = fuzzy_subsequence_score("dm", "disk management").unwrap();
        let scattered = fuzzy_subsequence_score("dm", "media player x").unwrap_or(0);
        assert!(aligned > scattered, "{aligned} vs {scattered}");
        // Consecutive beats gappy for the same letters.
        let tight = fuzzy_subsequence_score("cal", "calendar").unwrap();
        let gappy = fuzzy_subsequence_score("cal", "crabby mail").unwrap_or(0);
        assert!(tight > gappy, "{tight} vs {gappy}");
    }

    #[test]
    fn acronym_and_typo_tolerance() {
        assert_eq!(acronym("Task Manager"), "tm");
        assert_eq!(acronym("Disk-Management"), "dm");
        assert_eq!(acronym("CrabbyFiles"), "c");
        assert!(within_one_edit("clok", "clock")); // deletion
        assert!(within_one_edit("clockk", "clock")); // insertion
        assert!(within_one_edit("clack", "clock")); // substitution
        assert!(within_one_edit("clokc", "clock")); // transposition
        assert!(!within_one_edit("cl", "clock")); // too short to correct
        assert!(!within_one_edit("banana", "clock"));
        assert!(!within_one_edit("clocksx", "clock")); // two edits
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_acronym_unicode_lowercase() {
        assert_eq!(acronym("Éditeur Photo"), "ép");
        assert_eq!(acronym("Ärger Übung"), "äü");
    }
}
