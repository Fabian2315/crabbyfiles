//! Fuzzy matching depth (Leap-4): subsequence scoring for
//! quick-open / command-palette / symbol search, the way
//! VS Code and fzf rank candidates — word-boundary and
//! camelCase hits beat scattered ones, consecutive runs beat
//! gaps, and the matched character indices come back so the
//! view can highlight them.
//!
//! Rules:
//! - Smart case: an all-lowercase query matches
//!   case-insensitively; any uppercase in the query makes it
//!   case-sensitive.
//! - The alignment is optimal (dynamic programming), not
//!   greedy: `ab` against `aab` matches the second `a` so the
//!   run is consecutive.
//! - Hostile sizes are capped, never panicking: queries over
//!   [`MAX_QUERY_CHARS`] and candidates over
//!   [`MAX_CANDIDATE_CHARS`] simply do not match, and ranking
//!   considers at most [`MAX_RANK_CANDIDATES`] entries.

/// Longest query that will be scored.
pub const MAX_QUERY_CHARS: usize = 128;
/// Longest candidate that will be scored.
pub const MAX_CANDIDATE_CHARS: usize = 1_024;
/// Most candidates one `rank` call will consider.
pub const MAX_RANK_CANDIDATES: usize = 10_000;
/// Aggregate DP-cell budget for one `fuzzy_rank` call
/// (proof18: per-candidate caps alone allowed
/// 10_000 x 128 x 1_024 cells). Candidates past the budget
/// are not considered.
pub const MAX_RANK_DP_CELLS: usize = 4_000_000;

const SCORE_MATCH: i32 = 10;
const BONUS_BOUNDARY: i32 = 15;
const BONUS_CONSECUTIVE: i32 = 20;
const BONUS_EXACT_CASE: i32 = 1;
const PENALTY_GAP: i32 = 1;
const PENALTY_LEADING_GAP: i32 = 2;

/// A successful fuzzy match: total score (higher is better)
/// and the matched character indices in the candidate
/// (char indices, not bytes, so the view can map them onto
/// its own layout; use [`FuzzyMatch::byte_indices`] for
/// slicing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzyMatch {
    pub score: i32,
    pub char_indices: Vec<usize>,
}

impl FuzzyMatch {
    /// Matched positions as byte offsets into `candidate`.
    /// Indices that do not land in the string are dropped
    /// rather than panicking on a stale candidate.
    pub fn byte_indices(&self, candidate: &str) -> Vec<usize> {
        // A forged match (duplicate / out-of-order / stale /
        // over-cap indices) is refused whole: silently
        // dropping or keeping pieces highlighted the wrong
        // characters as if the match were real (proof11).
        if self.char_indices.len() > MAX_QUERY_CHARS
            || self.char_indices.iter().any(|&i| i >= MAX_CANDIDATE_CHARS)
            || self.char_indices.windows(2).any(|w| w[0] >= w[1])
        {
            return Vec::new();
        }
        // Resolve only the wanted indices in one scan; never
        // materialise a start offset for every char of a
        // (possibly forged, oversized) candidate.
        let wanted: std::collections::HashSet<usize> = self.char_indices.iter().copied().collect();
        let mut found: std::collections::HashMap<usize, usize> =
            std::collections::HashMap::with_capacity(wanted.len());
        for (ci, (byte, _)) in candidate.char_indices().enumerate() {
            if wanted.contains(&ci) {
                found.insert(ci, byte);
                if found.len() == wanted.len() {
                    break;
                }
            }
        }
        if found.len() != wanted.len() {
            return Vec::new();
        }
        self.char_indices
            .iter()
            .filter_map(|ci| found.get(ci).copied())
            .collect()
    }
}

fn is_boundary(prev: Option<char>, cur: char) -> bool {
    match prev {
        None => true,
        Some(p) => {
            !p.is_alphanumeric()
                || (p.is_lowercase() && cur.is_uppercase())
                || (p.is_alphabetic() && cur.is_ascii_digit())
                || (p.is_ascii_digit() && cur.is_alphabetic())
        }
    }
}

/// Score `query` against `candidate`; `None` when the query
/// is not a subsequence (or either side exceeds its cap).
/// An empty query matches everything with score 0 — the
/// quick-open "show all" case.
pub fn fuzzy_match(query: &str, candidate: &str) -> Option<FuzzyMatch> {
    // Cap-check with bounded scans first: collecting an
    // over-cap input would allocate 4 bytes per char before
    // refusing it.
    if query.chars().take(MAX_QUERY_CHARS + 1).count() > MAX_QUERY_CHARS
        || candidate.chars().take(MAX_CANDIDATE_CHARS + 1).count() > MAX_CANDIDATE_CHARS
    {
        return None;
    }
    let q: Vec<char> = query.chars().collect();
    let c: Vec<char> = candidate.chars().collect();
    if q.is_empty() {
        return Some(FuzzyMatch {
            score: 0,
            char_indices: Vec::new(),
        });
    }
    if q.len() > c.len() {
        return None;
    }
    let case_sensitive = q.iter().any(|ch| ch.is_uppercase());
    let eq = |a: char, b: char| {
        if case_sensitive || a == b {
            a == b
        } else if a.is_ascii() && b.is_ascii() {
            a.eq_ignore_ascii_case(&b)
        } else {
            a.to_lowercase().eq(b.to_lowercase())
        }
    };
    // DP over (query pos, candidate pos): best score matching
    // q[..i] within c[..j] with q[i-1] matched exactly at
    // c[j-1] (the "matched here" table), plus backpointers.
    // Gap penalties are charged when a match lands after
    // skipped candidate chars.
    let (n, m) = (q.len(), c.len());
    const NEG: i32 = i32::MIN / 2;
    // best[i][j]: q[..=i] matched, q[i] at c[j].
    // Flat tables: a Vec of Vecs allocated 2n rows per call,
    // which dominated ranking many candidates (proof18).
    let mut best = vec![NEG; n * m];
    let mut back = vec![usize::MAX; n * m];
    // Boundary-ness depends only on the candidate position;
    // computing it per DP cell (unicode property checks)
    // dominated ranking many candidates (proof18 landing).
    let boundary: Vec<bool> = (0..m)
        .map(|j| is_boundary(if j == 0 { None } else { Some(c[j - 1]) }, c[j]))
        .collect();
    for j in 0..m {
        if eq(q[0], c[j]) {
            let mut s = SCORE_MATCH - PENALTY_LEADING_GAP * j as i32;
            if boundary[j] {
                s += BONUS_BOUNDARY;
            }
            if q[0] == c[j] {
                s += BONUS_EXACT_CASE;
            }
            best[j] = s;
        }
    }
    for i in 1..n {
        // Running best of best[i-1][k] + gap penalty for
        // landing at j, so the inner loop stays O(1).
        let mut run_best = NEG;
        let mut run_arg = usize::MAX;
        for j in 0..m {
            // Candidate k = j-1 becomes available as the
            // previous match position for this j.
            if j >= 1 && best[(i - 1) * m + (j - 1)] != NEG {
                // Value if previous match is at j-1 and we
                // then skip (j-1-k) chars: maintain
                // run_best = max_k best[i-1][k] + PENALTY_GAP*k
                // so landing at j costs PENALTY_GAP*(j-1-k).
                let val = best[(i - 1) * m + (j - 1)] + PENALTY_GAP * (j as i32 - 1);
                if val > run_best {
                    run_best = val;
                    run_arg = j - 1;
                }
            }
            if !eq(q[i], c[j]) || run_best == NEG {
                continue;
            }
            // Two ways to land here: after a gap (run_best),
            // or immediately after the previous match, which
            // earns the consecutive bonus and can win even
            // when its raw predecessor score is lower.
            let mut s = run_best - PENALTY_GAP * (j as i32 - 1) + SCORE_MATCH;
            let mut arg = run_arg;
            if j >= 1 && best[(i - 1) * m + (j - 1)] != NEG {
                let consec = best[(i - 1) * m + (j - 1)] + SCORE_MATCH + BONUS_CONSECUTIVE;
                if consec > s {
                    s = consec;
                    arg = j - 1;
                }
            }
            if boundary[j] {
                s += BONUS_BOUNDARY;
            }
            if q[i] == c[j] {
                s += BONUS_EXACT_CASE;
            }
            best[i * m + j] = s;
            back[i * m + j] = arg;
        }
    }
    // Best ending position for the full query. Trailing
    // unmatched candidate chars cost nothing (a short query
    // against a long path should not be punished for the
    // path continuing), but ties prefer the earliest end,
    // which favours tighter matches.
    let mut end = usize::MAX;
    let mut score = NEG;
    for j in 0..m {
        if best[(n - 1) * m + j] > score {
            score = best[(n - 1) * m + j];
            end = j;
        }
    }
    if end == usize::MAX || score == NEG {
        return None;
    }
    let mut indices = vec![0usize; n];
    let mut j = end;
    for i in (0..n).rev() {
        indices[i] = j;
        if i > 0 {
            j = back[i * m + j];
            if j == usize::MAX {
                return None; // unreachable if DP is sound
            }
        }
    }
    Some(FuzzyMatch {
        score,
        char_indices: indices,
    })
}

/// Rank `candidates` against `query`, best first. Ties break
/// toward the shorter candidate, then original order (stable
/// for the view). At most `limit` results; non-matches are
/// dropped. Returns (original index, match) pairs so callers
/// keep their own candidate type.
pub fn fuzzy_rank(query: &str, candidates: &[String], limit: usize) -> Vec<(usize, FuzzyMatch)> {
    let query_chars = query.chars().take(MAX_QUERY_CHARS + 1).count();
    let mut cells = 0usize;
    let mut scored: Vec<(usize, FuzzyMatch, usize)> = Vec::new();
    for (i, cand) in candidates.iter().take(MAX_RANK_CANDIDATES).enumerate() {
        let cand_chars = cand.chars().take(MAX_CANDIDATE_CHARS + 1).count();
        cells = cells.saturating_add(query_chars.saturating_mul(cand_chars));
        if cells > MAX_RANK_DP_CELLS {
            break;
        }
        if let Some(m) = fuzzy_match(query, cand) {
            scored.push((i, m, cand_chars));
        }
    }
    scored.sort_by(|a, b| {
        b.1.score
            .cmp(&a.1.score)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    scored.truncate(limit);
    scored.into_iter().map(|(i, m, _)| (i, m)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsequence_and_non_match() {
        assert!(fuzzy_match("abc", "aXbXc").is_some());
        assert!(fuzzy_match("abc", "acb").is_none());
        assert!(fuzzy_match("abcd", "abc").is_none());
        assert_eq!(fuzzy_match("", "anything").unwrap().score, 0);
        assert!(fuzzy_match("a", "").is_none());
    }

    #[test]
    fn optimal_alignment_prefers_consecutive() {
        // Greedy would take the first 'a'; optimal takes the
        // second so "ab" is a consecutive run.
        let m = fuzzy_match("ab", "aab").unwrap();
        assert_eq!(m.char_indices, vec![1, 2]);
    }

    #[test]
    fn boundary_and_camel_beat_scattered() {
        let boundary = fuzzy_match("fb", "foo/bar").unwrap();
        let scattered = fuzzy_match("fb", "fxxxxxb").unwrap();
        assert!(boundary.score > scattered.score);
        let camel = fuzzy_match("fb", "fooBar").unwrap();
        assert!(camel.score > scattered.score);
        // Exact / prefix beats deep match.
        let exact = fuzzy_match("main", "main.rs").unwrap();
        let deep = fuzzy_match("main", "src/domain/main.rs").unwrap();
        assert!(exact.score > deep.score);
    }

    #[test]
    fn smart_case() {
        assert!(fuzzy_match("abc", "ABC").is_some());
        assert!(fuzzy_match("Abc", "abc").is_none());
        assert!(fuzzy_match("Abc", "Abc").is_some());
    }

    #[test]
    fn rank_orders_and_limits() {
        let cands: Vec<String> = ["src/main.rs", "main.rs", "domain.rs", "readme.md"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let ranked = fuzzy_rank("main", &cands, 10);
        let order: Vec<usize> = ranked.iter().map(|(i, _)| *i).collect();
        assert_eq!(order[0], 1); // main.rs first
        assert!(!order.contains(&3)); // readme.md: no match
        assert_eq!(fuzzy_rank("main", &cands, 1).len(), 1);
        assert_eq!(fuzzy_rank("", &cands, 2).len(), 2);
    }

    #[test]
    fn byte_indices_multibyte() {
        let m = fuzzy_match("éx", "aébx").unwrap();
        assert_eq!(m.char_indices, vec![1, 3]);
        assert_eq!(m.byte_indices("aébx"), vec![1, 4]);
        // Stale candidate: dropped, no panic.
        assert_eq!(m.byte_indices("a"), vec![]);
    }

    #[test]
    fn caps_and_hostile_input() {
        let long_q = "a".repeat(MAX_QUERY_CHARS + 1);
        assert!(fuzzy_match(&long_q, &long_q).is_none());
        let long_c = "a".repeat(MAX_CANDIDATE_CHARS + 1);
        assert!(fuzzy_match("a", &long_c).is_none());
        assert!(fuzzy_match("\0\u{202e}", "x\0y\u{202e}z").is_some());
        let many: Vec<String> = (0..MAX_RANK_CANDIDATES + 50)
            .map(|i| format!("file{i}.rs"))
            .collect();
        assert!(!fuzzy_rank("file", &many, 5).is_empty());
    }

    #[test]
    fn proof5_over_cap_inputs_refused_without_collecting() {
        // Collecting chars before the cap check allocated
        // 4 bytes/char for arbitrarily large inputs.
        let huge_q = "a".repeat(4_000_000);
        assert!(fuzzy_match(&huge_q, "abc").is_none());
        let huge_c = "a".repeat(4_000_000);
        assert!(fuzzy_match("a", &huge_c).is_none());
        // byte_indices on a huge candidate with one index.
        // proof11: a stale index refuses the whole match
        // instead of silently dropping to a partial highlight.
        let m = FuzzyMatch {
            score: 0,
            char_indices: vec![0, usize::MAX],
        };
        assert_eq!(m.byte_indices(&huge_c), Vec::<usize>::new());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_forged_match_indices_refused_whole() {
        let dup = FuzzyMatch {
            score: 1,
            char_indices: vec![0, 0, 1],
        };
        assert!(
            dup.byte_indices("abc").is_empty(),
            "duplicate indices silently kept"
        );
        let unsorted = FuzzyMatch {
            score: 1,
            char_indices: vec![2, 0],
        };
        assert!(
            unsorted.byte_indices("abc").is_empty(),
            "out-of-order indices silently kept"
        );
        let stale = FuzzyMatch {
            score: 1,
            char_indices: vec![0, 99],
        };
        assert!(
            stale.byte_indices("abc").is_empty(),
            "stale index silently dropped, partial highlight"
        );
        let huge = FuzzyMatch {
            score: 1,
            char_indices: (0..100_000).collect(),
        };
        assert!(huge.byte_indices("abc").is_empty());
        let ok = FuzzyMatch {
            score: 1,
            char_indices: vec![0, 2],
        };
        assert_eq!(ok.byte_indices("abc"), vec![0, 2]);
    }
}
