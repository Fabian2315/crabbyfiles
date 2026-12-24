//! Frecency ranking and paste prediction (Clipboard
//! Leap-11).
//!
//! Existing ordering is newest-first, pinned-first, or
//! most-copied (`model`), and search ranking
//! (`collections::ranked_search`, `query`) is
//! query-driven. Nothing answers the query-free
//! question a clipboard popup actually asks: *which
//! entries is the user most likely to paste next?*
//!
//! This module scores entries by recency (exponential
//! decay with a configurable half-life), frequency
//! (log-scaled copy count), pin state and a small kind
//! prior, with per-factor explanations that sum to the
//! score. On top of the raw ranking it provides:
//!
//! * diversity re-ranking (maximal-marginal-relevance
//!   style) so the top of the list is not five copies
//!   of the same URL with different query strings;
//! * profile comparison (overlap@k, Kendall tau over
//!   common ids, biggest movers) for tuning weights;
//! * staleness/archival candidates: old, never-copied,
//!   unpinned entries;
//! * rank projection: where today's ranking drifts in
//!   1/7/30 days if nothing new is copied.
//!
//! Scores are a planning heuristic over the metadata the
//! model actually tracks (creation time, copy count,
//! pin, kind). There is no last-paste timestamp in the
//! model, so "recency" is creation recency — labelled
//! as such wherever it matters, not dressed up as
//! usage recency.
//!
//! Privacy: sensitive entries are excluded from every
//! ranking, comparison, candidate list and projection,
//! and are not counted. Explanations carry factor
//! numbers only. Diversity similarity is computed over
//! bounded token sets of non-sensitive entries and only
//! ids/scores leave the module.
//!
//! Hostile-input bounds: considered entries, returned
//! ranks, token sets and comparison sizes are capped;
//! weights and half-lives are validated finite and in
//! range; age arithmetic saturates.

use crate::model::{Entry, EntryKind, History};
use std::collections::{HashMap, HashSet};

/// Entries considered by one ranking.
pub const MAX_FRECENCY_ENTRIES: usize = 5_000;
/// Ranks returned by one ranking call.
pub const MAX_FRECENCY_RANKS: usize = 512;
/// Tokens per entry in diversity similarity.
pub const MAX_SIMILARITY_TOKENS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FrecencyWeights {
    pub recency: f64,
    pub frequency: f64,
    pub pinned: f64,
    pub kind_prior: f64,
    /// Recency half-life in seconds.
    pub half_life_secs: f64,
}

impl FrecencyWeights {
    pub fn balanced() -> FrecencyWeights {
        FrecencyWeights {
            recency: 1.0,
            frequency: 0.8,
            pinned: 0.6,
            kind_prior: 0.15,
            half_life_secs: 3.0 * 86_400.0,
        }
    }
    pub fn recent_first() -> FrecencyWeights {
        FrecencyWeights {
            recency: 2.0,
            frequency: 0.3,
            pinned: 0.4,
            kind_prior: 0.1,
            half_life_secs: 12.0 * 3_600.0,
        }
    }
    pub fn frequent_first() -> FrecencyWeights {
        FrecencyWeights {
            recency: 0.4,
            frequency: 2.0,
            pinned: 0.8,
            kind_prior: 0.15,
            half_life_secs: 30.0 * 86_400.0,
        }
    }
    pub fn from_token(token: &str) -> Option<FrecencyWeights> {
        match token.to_ascii_lowercase().as_str() {
            "balanced" => Some(Self::balanced()),
            "recent-first" => Some(Self::recent_first()),
            "frequent-first" => Some(Self::frequent_first()),
            _ => None,
        }
    }
    fn validate(&self) -> Result<(), String> {
        for (name, v) in [
            ("recency", self.recency),
            ("frequency", self.frequency),
            ("pinned", self.pinned),
            ("kind_prior", self.kind_prior),
        ] {
            if !v.is_finite() || !(0.0..=100.0).contains(&v) {
                return Err(format!("weight {name}={v} outside 0..=100"));
            }
        }
        if !self.half_life_secs.is_finite()
            || self.half_life_secs < 60.0
            || self.half_life_secs > 10.0 * 365.0 * 86_400.0
        {
            return Err("half-life outside 60s..=10y".into());
        }
        Ok(())
    }
}

/// Small prior per kind: things people re-paste (URLs,
/// emails, colours, numbers) rank a touch above prose.
/// A heuristic, exposed so it can be argued with.
pub fn kind_prior(kind: EntryKind) -> f64 {
    match kind {
        EntryKind::Url => 1.0,
        EntryKind::Email => 0.9,
        EntryKind::Color => 0.8,
        EntryKind::Number => 0.7,
        EntryKind::Path => 0.6,
        EntryKind::Code => 0.5,
        EntryKind::Text => 0.3,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScoreFactors {
    pub recency: f64,
    pub frequency: f64,
    pub pinned: f64,
    pub kind_prior: f64,
}

impl ScoreFactors {
    pub fn total(&self) -> f64 {
        self.recency + self.frequency + self.pinned + self.kind_prior
    }
    /// Name of the largest contributing factor, for
    /// "why is this here?" UI copy.
    pub fn dominant(&self) -> &'static str {
        let mut best = ("recency", self.recency);
        for (name, v) in [
            ("frequency", self.frequency),
            ("pinned", self.pinned),
            ("kind-prior", self.kind_prior),
        ] {
            if v > best.1 {
                best = (name, v);
            }
        }
        best.0
    }
}

/// Score one entry. Sensitive entries score `None`:
/// they are never ranked, and callers must not treat a
/// missing score as zero-and-include.
pub fn score_entry(
    entry: &Entry,
    weights: &FrecencyWeights,
    now_unix: i64,
) -> Option<ScoreFactors> {
    if entry.is_sensitive() || weights.validate().is_err() {
        return None;
    }
    Some(score_factors(entry, weights, now_unix))
}

fn score_factors(entry: &Entry, weights: &FrecencyWeights, now_unix: i64) -> ScoreFactors {
    let age_secs = now_unix.saturating_sub(entry.created_unix).max(0) as f64;
    let recency = weights.recency * (-age_secs / weights.half_life_secs).exp2();
    // log1p copy count, normalised so ~20 copies ≈ 1.
    let frequency = weights.frequency * ((entry.copy_count as f64).ln_1p() / 21f64.ln()).min(1.5);
    let pinned = if entry.pinned { weights.pinned } else { 0.0 };
    let kind = weights.kind_prior * kind_prior(entry.kind);
    ScoreFactors {
        recency,
        frequency,
        pinned,
        kind_prior: kind,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RankedEntry {
    pub id: u64,
    pub rank: usize,
    pub score: f64,
    pub factors: ScoreFactors,
    pub kind: EntryKind,
    pub pinned: bool,
    pub copy_count: u32,
    pub age_secs: i64,
}

fn considered(history: &History) -> Vec<&Entry> {
    // Byte budget charged before the sensitivity scan:
    // filter-then-take let a forged history scan
    // megabytes before the entry cap tripped. The walk
    // stops at the budget (a prefix of the history, like
    // the other history scans).
    const MAX_FRECENCY_SCAN_BYTES: usize = 4 << 20;
    let mut charged = 0usize;
    let mut out = Vec::new();
    for entry in &history.entries {
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > crate::model::MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_FRECENCY_SCAN_BYTES
        {
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            continue;
        }
        out.push(entry);
        if out.len() >= MAX_FRECENCY_ENTRIES {
            break;
        }
    }
    out
}

fn rank_entries(
    entries: &[&Entry],
    weights: &FrecencyWeights,
    now_unix: i64,
    limit: usize,
) -> Vec<RankedEntry> {
    let mut scored: Vec<(&Entry, ScoreFactors)> = entries
        .iter()
        .map(|e| (*e, score_factors(e, weights, now_unix)))
        .collect();
    // Deterministic: score desc, then newest, then id.
    scored.sort_by(|a, b| {
        b.1.total()
            .partial_cmp(&a.1.total())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.0.created_unix.cmp(&a.0.created_unix))
            .then(b.0.id.cmp(&a.0.id))
    });
    scored
        .into_iter()
        .take(limit.min(MAX_FRECENCY_RANKS))
        .enumerate()
        .map(|(i, (entry, factors))| RankedEntry {
            id: entry.id,
            rank: i + 1,
            score: factors.total(),
            factors,
            kind: entry.kind,
            pinned: entry.pinned,
            copy_count: entry.copy_count,
            age_secs: now_unix.saturating_sub(entry.created_unix).max(0),
        })
        .collect()
}

/// Rank non-sensitive history by frecency.
pub fn rank_frecency(
    history: &History,
    weights: &FrecencyWeights,
    now_unix: i64,
    limit: usize,
) -> Result<Vec<RankedEntry>, String> {
    weights.validate()?;
    if limit == 0 {
        return Err("rank limit must be positive".into());
    }
    Ok(rank_entries(&considered(history), weights, now_unix, limit))
}

// ---------------------------------------------------------------------
// Diversity re-ranking (MMR-style)
// ---------------------------------------------------------------------

fn token_set(entry: &Entry) -> HashSet<String> {
    entry
        .text
        .split(|c: char| !c.is_alphanumeric())
        // Cap token bytes before lowercasing: one giant
        // token is not a word and must not be copied
        // whole into the similarity set.
        .filter(|t| (2..=64).contains(&t.len()))
        .take(MAX_SIMILARITY_TOKENS)
        .map(|t| t.to_ascii_lowercase())
        .collect()
}

fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    // Count the intersection from the smaller set and
    // derive the union arithmetically; building the
    // union set per call dominated rank_diverse at caps.
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let inter = small.iter().filter(|t| large.contains(*t)).count() as f64;
    let union = (a.len() + b.len()) as f64 - inter;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiverseRank {
    pub id: u64,
    pub rank: usize,
    /// Original frecency score.
    pub score: f64,
    /// MMR value at selection time.
    pub mmr: f64,
    /// Highest similarity to an already-selected entry
    /// (0 for the first pick).
    pub max_similarity: f64,
}

/// Re-rank the top `pool` frecency entries with maximal
/// marginal relevance: each pick maximises
/// `lambda * normalised_score - (1-lambda) * max_similarity`
/// to already-picked entries. `lambda` in 0..=1; 1 is
/// pure frecency order. Similarity blends token Jaccard
/// (0.75) with same-kind (0.25).
pub fn rank_diverse(
    history: &History,
    weights: &FrecencyWeights,
    now_unix: i64,
    limit: usize,
    pool: usize,
    lambda: f64,
) -> Result<Vec<DiverseRank>, String> {
    weights.validate()?;
    if limit == 0 || pool == 0 {
        return Err("rank limit and pool must be positive".into());
    }
    if !lambda.is_finite() || !(0.0..=1.0).contains(&lambda) {
        return Err("lambda outside 0..=1".into());
    }
    let entries = considered(history);
    let by_id: HashMap<u64, &Entry> = entries.iter().map(|e| (e.id, *e)).collect();
    let ranked = rank_entries(&entries, weights, now_unix, pool);
    let max_score = ranked
        .first()
        .map(|r| r.score)
        .unwrap_or(0.0)
        .max(f64::EPSILON);
    let tokens: HashMap<u64, HashSet<String>> = ranked
        .iter()
        .filter_map(|r| by_id.get(&r.id).map(|e| (r.id, token_set(e))))
        .collect();
    // Incremental max-similarity: each candidate's
    // similarity to the newest pick is folded in once,
    // so the whole re-rank is O(pool^2) Jaccard calls.
    // Recomputing against every picked entry per round
    // was cubic at the pool/limit caps.
    let similarity = |a_id: u64, b_id: u64| -> f64 {
        let token_sim = match (tokens.get(&a_id), tokens.get(&b_id)) {
            (Some(a), Some(b)) => jaccard(a, b),
            _ => 0.0,
        };
        let kind_sim = match (by_id.get(&a_id), by_id.get(&b_id)) {
            (Some(a), Some(b)) if a.kind == b.kind => 1.0,
            _ => 0.0,
        };
        0.75 * token_sim + 0.25 * kind_sim
    };
    let mut remaining: Vec<usize> = (0..ranked.len()).collect();
    let mut max_sims: Vec<f64> = vec![0.0; ranked.len()];
    let mut picked: Vec<DiverseRank> = Vec::new();
    while picked.len() < limit.min(MAX_FRECENCY_RANKS) && !remaining.is_empty() {
        let mut best: Option<(usize, f64)> = None; // position in remaining, mmr
        for (pos, &idx) in remaining.iter().enumerate() {
            let cand = &ranked[idx];
            let mmr = lambda * (cand.score / max_score) - (1.0 - lambda) * max_sims[idx];
            let better = match best {
                None => true,
                Some((_, best_mmr)) => mmr > best_mmr,
            };
            if better {
                best = Some((pos, mmr));
            }
        }
        let (pos, mmr) = best.expect("remaining non-empty");
        let idx = remaining.remove(pos);
        let cand = &ranked[idx];
        picked.push(DiverseRank {
            id: cand.id,
            rank: picked.len() + 1,
            score: cand.score,
            mmr,
            max_similarity: max_sims[idx],
        });
        for &other in &remaining {
            let sim = similarity(ranked[other].id, cand.id);
            if sim > max_sims[other] {
                max_sims[other] = sim;
            }
        }
    }
    Ok(picked)
}

// ---------------------------------------------------------------------
// Profile comparison
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct RankMover {
    pub id: u64,
    pub rank_before: usize,
    pub rank_after: usize,
    /// Positive = moved up under the second profile.
    pub delta: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProfileComparison {
    pub limit: usize,
    /// Ids present in both top-`limit` lists.
    pub overlap: usize,
    /// overlap / limit as permille (limit clamped to
    /// the smaller list length).
    pub overlap_permille: u32,
    /// Kendall tau over ids common to both full
    /// rankings, in -1..=1; 1 = identical order.
    pub kendall_tau: f64,
    /// Biggest movers within the union of both top
    /// lists, by absolute delta, at most 10.
    pub movers: Vec<RankMover>,
}

pub fn compare_profiles(
    history: &History,
    before: &FrecencyWeights,
    after: &FrecencyWeights,
    now_unix: i64,
    limit: usize,
) -> Result<ProfileComparison, String> {
    before.validate()?;
    after.validate()?;
    if limit == 0 {
        return Err("compare limit must be positive".into());
    }
    let entries = considered(history);
    let full_before = rank_entries(&entries, before, now_unix, MAX_FRECENCY_RANKS);
    let full_after = rank_entries(&entries, after, now_unix, MAX_FRECENCY_RANKS);
    let rank_of = |list: &[RankedEntry]| -> HashMap<u64, usize> {
        list.iter().map(|r| (r.id, r.rank)).collect()
    };
    let before_ranks = rank_of(&full_before);
    let after_ranks = rank_of(&full_after);
    let top_before: HashSet<u64> = full_before.iter().take(limit).map(|r| r.id).collect();
    let top_after: HashSet<u64> = full_after.iter().take(limit).map(|r| r.id).collect();
    let overlap = top_before.intersection(&top_after).count();
    let denom = limit.min(full_before.len()).min(full_after.len()).max(1);
    // Kendall tau over common ids. O(n^2) with n capped
    // by MAX_FRECENCY_RANKS (512) => ~131k pairs, fine.
    let common: Vec<u64> = before_ranks
        .keys()
        .filter(|id| after_ranks.contains_key(id))
        .copied()
        .collect();
    let (mut concordant, mut discordant) = (0u64, 0u64);
    for i in 0..common.len() {
        for j in (i + 1)..common.len() {
            let (a, b) = (common[i], common[j]);
            let before_order = before_ranks[&a].cmp(&before_ranks[&b]);
            let after_order = after_ranks[&a].cmp(&after_ranks[&b]);
            if before_order == after_order {
                concordant += 1;
            } else {
                discordant += 1;
            }
        }
    }
    let tau = if concordant + discordant == 0 {
        1.0
    } else {
        (concordant as f64 - discordant as f64) / (concordant + discordant) as f64
    };
    let mut movers: Vec<RankMover> = top_before
        .union(&top_after)
        .filter_map(|id| {
            let (rb, ra) = (before_ranks.get(id)?, after_ranks.get(id)?);
            Some(RankMover {
                id: *id,
                rank_before: *rb,
                rank_after: *ra,
                delta: *rb as i64 - *ra as i64,
            })
        })
        .filter(|m| m.delta != 0)
        .collect();
    movers.sort_by(|a, b| b.delta.abs().cmp(&a.delta.abs()).then(a.id.cmp(&b.id)));
    movers.truncate(10);
    Ok(ProfileComparison {
        limit,
        overlap,
        overlap_permille: ((overlap as u64 * 1000) / denom as u64).min(1000) as u32,
        kendall_tau: tau,
        movers,
    })
}

// ---------------------------------------------------------------------
// Staleness + projection
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct StaleCandidate {
    pub id: u64,
    pub age_secs: i64,
    pub bytes: usize,
    pub kind: EntryKind,
    /// Frecency score now (low is the point).
    pub score: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StalenessReport {
    pub candidates: Vec<StaleCandidate>,
    pub candidate_bytes: u64,
    /// Non-sensitive entries examined.
    pub examined: usize,
}

/// Archival candidates: unpinned, never copied, older
/// than `min_age_secs`. Pinned entries are never
/// candidates — a pin is an explicit keep. Sorted
/// oldest first, capped at [`MAX_FRECENCY_RANKS`].
pub fn staleness_report(
    history: &History,
    weights: &FrecencyWeights,
    now_unix: i64,
    min_age_secs: i64,
) -> Result<StalenessReport, String> {
    weights.validate()?;
    if min_age_secs < 0 {
        return Err("minimum stale age must not be negative".into());
    }
    let entries = considered(history);
    let examined = entries.len();
    let mut candidates: Vec<StaleCandidate> = entries
        .iter()
        .filter(|e| !e.pinned && e.copy_count == 0)
        .filter_map(|e| {
            let age = now_unix.saturating_sub(e.created_unix).max(0);
            if age >= min_age_secs {
                Some(StaleCandidate {
                    id: e.id,
                    age_secs: age,
                    bytes: e.text.len(),
                    kind: e.kind,
                    score: score_factors(e, weights, now_unix).total(),
                })
            } else {
                None
            }
        })
        .collect();
    candidates.sort_by(|a, b| b.age_secs.cmp(&a.age_secs).then(a.id.cmp(&b.id)));
    // Total over every candidate, not only the listed
    // page: truncating first silently under-reported
    // reclaimable bytes (proof19).
    let candidate_bytes = candidates.iter().map(|c| c.bytes as u64).sum();
    candidates.truncate(MAX_FRECENCY_RANKS);
    Ok(StalenessReport {
        candidates,
        candidate_bytes,
        examined,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct RankProjection {
    pub horizon_secs: i64,
    /// Top ids at that horizon, best first.
    pub top_ids: Vec<u64>,
    /// How many of today's top-`limit` survive there.
    pub survivors: usize,
}

/// Project the ranking forward: same entries, same copy
/// counts, clock advanced. Shows how fast recency decay
/// hands the top of the list to pinned/frequent entries.
pub fn project_ranking(
    history: &History,
    weights: &FrecencyWeights,
    now_unix: i64,
    horizons_secs: &[i64],
    limit: usize,
) -> Result<Vec<RankProjection>, String> {
    weights.validate()?;
    if limit == 0 {
        return Err("projection limit must be positive".into());
    }
    if horizons_secs.len() > 16 {
        return Err("at most 16 projection horizons".into());
    }
    let entries = considered(history);
    let today: HashSet<u64> = rank_entries(&entries, weights, now_unix, limit)
        .iter()
        .map(|r| r.id)
        .collect();
    let mut out = Vec::with_capacity(horizons_secs.len());
    for horizon in horizons_secs {
        if *horizon < 0 {
            return Err("projection horizon must not be negative".into());
        }
        let at = now_unix.saturating_add(*horizon);
        let top: Vec<u64> = rank_entries(&entries, weights, at, limit)
            .iter()
            .map(|r| r.id)
            .collect();
        let survivors = top.iter().filter(|id| today.contains(id)).count();
        out.push(RankProjection {
            horizon_secs: *horizon,
            top_ids: top,
            survivors,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_history, Source};

    fn secret() -> String {
        ["sk", "-1234567890abcdef1234567890"].concat()
    }

    fn build(items: &[(&str, i64, bool, u32)]) -> History {
        let mut h = History::new(500);
        for (text, at, pinned, copies) in items {
            if let crate::model::AddOutcome::Added(id) = h.add(text, Source::Manual, *at) {
                if *pinned {
                    h.toggle_pin(id);
                }
                if let Some(e) = h.entries.iter_mut().find(|e| e.id == id) {
                    e.copy_count = *copies;
                }
            }
        }
        h
    }

    #[test]
    fn recent_and_frequent_both_matter() {
        let now = 1_000_000;
        let h = build(&[
            ("fresh note", now - 60, false, 0),
            ("ancient favourite", now - 90 * 86_400, false, 40),
            ("ancient forgotten", now - 90 * 86_400, false, 0),
        ]);
        let ranked = rank_frecency(&h, &FrecencyWeights::balanced(), now, 10).unwrap();
        assert_eq!(ranked.len(), 3);
        let pos = |text: &str| {
            let id = h.entries.iter().find(|e| e.text == text).unwrap().id;
            ranked.iter().position(|r| r.id == id).unwrap()
        };
        assert!(pos("ancient forgotten") > pos("fresh note"));
        assert!(pos("ancient forgotten") > pos("ancient favourite"));
        // Factors sum to the score and name a dominant one.
        for r in &ranked {
            assert!((r.factors.total() - r.score).abs() < 1e-9);
            assert!(!r.factors.dominant().is_empty());
        }
        let fav = ranked.iter().find(|r| r.copy_count == 40).unwrap();
        assert_eq!(fav.factors.dominant(), "frequency");
    }

    #[test]
    fn profiles_change_the_winner() {
        let now = 1_000_000;
        let h = build(&[
            ("just copied this", now - 30, false, 0),
            ("old workhorse entry", now - 60 * 86_400, false, 60),
        ]);
        let recent = rank_frecency(&h, &FrecencyWeights::recent_first(), now, 2).unwrap();
        let frequent = rank_frecency(&h, &FrecencyWeights::frequent_first(), now, 2).unwrap();
        assert_ne!(recent[0].id, frequent[0].id);
        let cmp = compare_profiles(
            &h,
            &FrecencyWeights::recent_first(),
            &FrecencyWeights::frequent_first(),
            now,
            2,
        )
        .unwrap();
        assert_eq!(cmp.overlap, 2);
        assert!(cmp.kendall_tau < 0.0, "tau {}", cmp.kendall_tau);
        assert_eq!(cmp.movers.len(), 2);
        // Identical profiles: tau 1, no movers.
        let same = compare_profiles(
            &h,
            &FrecencyWeights::balanced(),
            &FrecencyWeights::balanced(),
            now,
            2,
        )
        .unwrap();
        assert_eq!(same.kendall_tau, 1.0);
        assert!(same.movers.is_empty());
        assert_eq!(same.overlap_permille, 1000);
    }

    #[test]
    fn sensitive_never_ranked_or_counted() {
        let now = 1_797_372_330;
        let mut h = demo_history(now);
        let before = rank_frecency(&h, &FrecencyWeights::balanced(), now, 50).unwrap();
        h.add(&secret(), Source::Manual, now + 5);
        let after = rank_frecency(&h, &FrecencyWeights::balanced(), now + 5, 50).unwrap();
        // Same ids ranked; the secret is absent. (Scores
        // shift trivially with the clock, ids must not.)
        let ids = |v: &[RankedEntry]| v.iter().map(|r| r.id).collect::<Vec<_>>();
        assert_eq!(ids(&before), ids(&after));
        let sec = h.entries.iter().find(|e| e.is_sensitive()).unwrap();
        assert!(score_entry(sec, &FrecencyWeights::balanced(), now).is_none());
        let stale = staleness_report(&h, &FrecencyWeights::balanced(), now, 0).unwrap();
        assert!(stale.candidates.iter().all(|c| c.id != sec.id));
    }

    #[test]
    fn pinned_boost_and_staleness_rules() {
        let now = 1_000_000;
        let h = build(&[
            ("old pinned keep", now - 100 * 86_400, true, 0),
            ("old unpinned never copied", now - 100 * 86_400, false, 0),
            ("old unpinned copied once", now - 100 * 86_400, false, 1),
            ("new unpinned", now - 60, false, 0),
        ]);
        let stale = staleness_report(&h, &FrecencyWeights::balanced(), now, 30 * 86_400).unwrap();
        assert_eq!(stale.candidates.len(), 1);
        assert_eq!(stale.examined, 4);
        let ranked = rank_frecency(&h, &FrecencyWeights::balanced(), now, 10).unwrap();
        let pinned_rank = ranked.iter().find(|r| r.pinned).unwrap().rank;
        let stale_id = stale.candidates[0].id;
        let stale_rank = ranked.iter().find(|r| r.id == stale_id).unwrap().rank;
        assert!(pinned_rank < stale_rank);
    }

    #[test]
    fn diversity_demotes_near_duplicates() {
        let now = 1_000_000;
        let h = build(&[
            ("https://example.com/report?version=one", now - 10, false, 5),
            ("https://example.com/report?version=two", now - 20, false, 5),
            (
                "https://example.com/report?version=three",
                now - 30,
                false,
                5,
            ),
            ("completely different shopping list", now - 40, false, 0),
        ]);
        let plain = rank_frecency(&h, &FrecencyWeights::balanced(), now, 4).unwrap();
        let diverse = rank_diverse(&h, &FrecencyWeights::balanced(), now, 4, 4, 0.5).unwrap();
        assert_eq!(diverse.len(), 4);
        assert_eq!(diverse[0].id, plain[0].id);
        // The odd one out should rise under diversity.
        let odd = h
            .entries
            .iter()
            .find(|e| e.text.contains("shopping"))
            .unwrap()
            .id;
        let plain_pos = plain.iter().position(|r| r.id == odd).unwrap();
        let diverse_pos = diverse.iter().position(|r| r.id == odd).unwrap();
        assert!(diverse_pos < plain_pos, "{diverse_pos} !< {plain_pos}");
        // lambda = 1 reproduces frecency order.
        let pure = rank_diverse(&h, &FrecencyWeights::balanced(), now, 4, 4, 1.0).unwrap();
        let pure_ids: Vec<u64> = pure.iter().map(|r| r.id).collect();
        let plain_ids: Vec<u64> = plain.iter().map(|r| r.id).collect();
        assert_eq!(pure_ids, plain_ids);
        assert!(rank_diverse(&h, &FrecencyWeights::balanced(), now, 4, 4, 1.5).is_err());
    }

    #[test]
    fn projection_shows_decay_handover() {
        let now = 1_000_000;
        let h = build(&[
            ("flash in the pan", now - 60, false, 0),
            ("pinned staple", now - 200 * 86_400, true, 2),
            ("frequent staple", now - 200 * 86_400, false, 30),
        ]);
        let projections = project_ranking(
            &h,
            &FrecencyWeights::balanced(),
            now,
            &[0, 7 * 86_400, 365 * 86_400],
            2,
        )
        .unwrap();
        assert_eq!(projections.len(), 3);
        assert_eq!(projections[0].survivors, 2);
        let flash = h
            .entries
            .iter()
            .find(|e| e.text == "flash in the pan")
            .unwrap()
            .id;
        assert!(projections[0].top_ids.contains(&flash));
        assert!(!projections[2].top_ids.contains(&flash));
        assert!(project_ranking(&h, &FrecencyWeights::balanced(), now, &[-1], 2).is_err());
    }

    #[test]
    fn weight_validation_and_limits() {
        let h = demo_history(1_797_372_330);
        let mut bad = FrecencyWeights::balanced();
        bad.recency = f64::NAN;
        assert!(rank_frecency(&h, &bad, 0, 5).is_err());
        bad = FrecencyWeights::balanced();
        bad.half_life_secs = 1.0;
        assert!(rank_frecency(&h, &bad, 0, 5).is_err());
        assert!(rank_frecency(&h, &FrecencyWeights::balanced(), 0, 0).is_err());
        assert!(FrecencyWeights::from_token("balanced").is_some());
        assert!(FrecencyWeights::from_token("nope").is_none());
        // Future-dated entries age zero, never negative.
        let future = build(&[("from tomorrow", 9_999_999, false, 0)]);
        let ranked = rank_frecency(&future, &FrecencyWeights::balanced(), 100, 5).unwrap();
        assert_eq!(ranked[0].age_secs, 0);
    }
}
