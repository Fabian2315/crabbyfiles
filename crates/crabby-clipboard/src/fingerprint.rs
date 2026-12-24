//! Leap-8 content-addressed dedupe index with fuzzy
//! near-duplicate detection: word shingling, SimHash and
//! MinHash signatures, LSH banding for candidate pairs
//! without O(n²) pairwise scoring (complementing
//! `insights::near_duplicates`, which scores exactly).
//!
//! Effective-sensitive entries are refused at build time
//! — never shingled or hashed, so no signature can be
//! probed against a guessed secret — and sensitive-
//! looking query text is refused for the same reason.
//! Reports carry ids, similarities and byte counts only.
//! Library `withheld` counts sensitive entries; the agent
//! facade pre-filters so agent callers see 0.
//!
//! Honest limits: hashes are non-cryptographic (dedupe
//! keys, not integrity proofs); MinHash is an estimate,
//! cluster edges are exact-Jaccard verified; very short
//! texts fall back to unigram shingles and compare
//! coarsely.

use crate::bundle::{crc32, fnv1a64};
use crate::model::{looks_sensitive, Entry, History};
use std::collections::{HashMap, HashSet};

/// Bound on entries indexed in one build.
pub const MAX_INDEX_ENTRIES: usize = 10_000;
/// Bound on tokens taken from one entry for shingling.
pub const MAX_TOKENS_PER_ENTRY: usize = 4_096;
/// Bound on distinct shingles kept per entry.
pub const MAX_SHINGLES_PER_ENTRY: usize = 4_096;
/// Default word-shingle width.
pub const DEFAULT_SHINGLE_WIDTH: usize = 3;
/// MinHash signature length (permutations).
pub const MINHASH_PERMUTATIONS: usize = 64;
/// LSH bands over the MinHash signature; bands × rows must
/// equal [`MINHASH_PERMUTATIONS`].
pub const LSH_BANDS: usize = 16;
pub const LSH_ROWS: usize = MINHASH_PERMUTATIONS / LSH_BANDS;
/// Default exact-Jaccard threshold for cluster membership.
pub const DEFAULT_CLUSTER_THRESHOLD: f64 = 0.70;
/// Caps on listed clusters/matches; totals stay exact.
pub const MAX_LISTED_CLUSTERS: usize = 256;
pub const MAX_LISTED_MATCHES: usize = 256;

/// A content address: length + two independent
/// non-cryptographic hashes of the exact text. Two entries
/// with the same address are treated as exact duplicates
/// for compaction planning; the length component keeps
/// trivial hash collisions between different sizes apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentAddress {
    pub byte_len: usize,
    pub fnv1a64: u64,
    pub crc32: u32,
}

impl ContentAddress {
    pub fn of(text: &str) -> Self {
        Self {
            byte_len: text.len(),
            fnv1a64: fnv1a64(text.as_bytes()),
            crc32: crc32(text.as_bytes()),
        }
    }
    /// Short stable rendering, e.g. `ca:1234:9f2c…:ab12cd34`.
    pub fn render(&self) -> String {
        format!(
            "ca:{}:{:016x}:{:08x}",
            self.byte_len, self.fnv1a64, self.crc32
        )
    }
}

/// Tokenise for shingling: lowercase alphanumeric runs.
/// Punctuation and whitespace are separators, so
/// `"Hello, world!"` and `"hello world"` shingle alike.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() {
            for lower in c.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
            if tokens.len() >= MAX_TOKENS_PER_ENTRY {
                return tokens;
            }
        }
    }
    if !current.is_empty() && tokens.len() < MAX_TOKENS_PER_ENTRY {
        tokens.push(current);
    }
    tokens
}

/// Hash one shingle (a token window). Tokens are joined
/// with a unit separator so `["ab", "c"]` and `["a", "bc"]`
/// cannot collide by concatenation.
pub fn shingle_hash(tokens: &[String]) -> u64 {
    let mut buf = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        if i > 0 {
            buf.push(0x1f);
        }
        buf.extend_from_slice(token.as_bytes());
    }
    fnv1a64(&buf)
}

/// The distinct shingle hashes of `text` at `width`
/// (valid range 1..=8; an invalid width yields an empty
/// set rather than a silently clamped one, matching
/// `DedupeIndex::build`). Texts with fewer tokens than
/// the width fall back to unigrams; empty/tokenless
/// texts yield an empty set.
pub fn shingle_set(text: &str, width: usize) -> HashSet<u64> {
    if !(1..=8).contains(&width) {
        return HashSet::new();
    }
    let tokens = tokenize(text);
    let mut set = HashSet::new();
    if tokens.is_empty() {
        return set;
    }
    if tokens.len() < width {
        for token in &tokens {
            set.insert(shingle_hash(std::slice::from_ref(token)));
            if set.len() >= MAX_SHINGLES_PER_ENTRY {
                break;
            }
        }
        return set;
    }
    for window in tokens.windows(width) {
        set.insert(shingle_hash(window));
        if set.len() >= MAX_SHINGLES_PER_ENTRY {
            break;
        }
    }
    set
}

/// SplitMix64 finaliser: spreads a 64-bit hash well enough
/// for SimHash weighting and the MinHash permutation family.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// SimHash-64 over a shingle set: each shingle votes ±1 on
/// every bit; the fingerprint bit is the majority sign.
/// Near-identical texts differ in few bits.
pub fn simhash(shingles: &HashSet<u64>) -> u64 {
    if shingles.is_empty() {
        return 0;
    }
    let mut votes = [0i64; 64];
    for &shingle in shingles {
        let mixed = splitmix64(shingle);
        for (bit, vote) in votes.iter_mut().enumerate() {
            if (mixed >> bit) & 1 == 1 {
                *vote += 1;
            } else {
                *vote -= 1;
            }
        }
    }
    let mut out = 0u64;
    for (bit, vote) in votes.iter().enumerate() {
        if *vote > 0 {
            out |= 1u64 << bit;
        }
    }
    out
}

/// Hamming distance between two SimHashes (0..=64).
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// MinHash signature: for each of [`MINHASH_PERMUTATIONS`]
/// seeded hash functions, the minimum hash over the
/// shingle set. The fraction of equal positions estimates
/// Jaccard similarity. Empty sets sign as all-`u64::MAX`.
pub fn minhash_signature(shingles: &HashSet<u64>) -> [u64; MINHASH_PERMUTATIONS] {
    let mut signature = [u64::MAX; MINHASH_PERMUTATIONS];
    for &shingle in shingles {
        for (i, slot) in signature.iter_mut().enumerate() {
            let hashed = splitmix64(shingle ^ splitmix64(i as u64));
            if hashed < *slot {
                *slot = hashed;
            }
        }
    }
    signature
}

/// Jaccard estimate from two MinHash signatures. Two empty
/// signatures estimate 1.0 (both tokenless); callers that
/// care distinguish emptiness via the shingle count.
pub fn minhash_estimate(a: &[u64; MINHASH_PERMUTATIONS], b: &[u64; MINHASH_PERMUTATIONS]) -> f64 {
    let equal = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    equal as f64 / MINHASH_PERMUTATIONS as f64
}

/// Exact Jaccard similarity of two shingle sets. Two empty
/// sets score 1.0; one empty scores 0.0.
pub fn jaccard(a: &HashSet<u64>, b: &HashSet<u64>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let intersection = small.iter().filter(|s| large.contains(s)).count();
    let union = a.len() + b.len() - intersection;
    intersection as f64 / union as f64
}

/// One indexed entry's signatures. Carries no text.
#[derive(Clone, Debug, PartialEq)]
pub struct IndexedEntry {
    pub id: u64,
    pub address: ContentAddress,
    pub simhash: u64,
    pub minhash: [u64; MINHASH_PERMUTATIONS],
    pub shingle_count: usize,
    pub byte_len: usize,
    pub pinned: bool,
    pub copy_count: u32,
    pub created_unix: i64,
}

/// A verified near-duplicate cluster.
#[derive(Clone, Debug, PartialEq)]
pub struct DedupeCluster {
    /// Member entry ids, keeper first.
    pub entry_ids: Vec<u64>,
    /// The member compaction should keep: pinned first,
    /// then most-copied, then newest, then lowest id.
    pub keeper_id: u64,
    /// Weakest exact-Jaccard edge that joined the cluster.
    pub min_similarity: f64,
    /// True when every member shares one content address.
    pub exact: bool,
    /// Bytes reclaimable by dropping every non-keeper.
    pub reclaimable_bytes: usize,
}

/// One query match against the index.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DedupeMatch {
    pub id: u64,
    /// Exact shingle-set Jaccard against the query.
    pub jaccard: f64,
    /// MinHash estimate (for comparison/diagnostics).
    pub minhash_estimate: f64,
    pub simhash_distance: u32,
    pub exact_address: bool,
}

/// The built index. Holds signatures and shingle sets of
/// non-sensitive entries only; sensitive entries were
/// refused before any hashing (see module docs).
#[derive(Clone, Debug)]
pub struct DedupeIndex {
    entries: Vec<IndexedEntry>,
    shingles: Vec<HashSet<u64>>,
    bands: HashMap<(usize, u64), Vec<usize>>,
    width: usize,
    pub withheld: usize,
    pub truncated: usize,
}

fn band_key(signature: &[u64; MINHASH_PERMUTATIONS], band: usize) -> u64 {
    let mut buf = Vec::with_capacity(LSH_ROWS * 8);
    for row in 0..LSH_ROWS {
        buf.extend_from_slice(&signature[band * LSH_ROWS + row].to_le_bytes());
    }
    fnv1a64(&buf)
}

impl DedupeIndex {
    /// Build an index over the non-sensitive entries of
    /// `history` at the given shingle width.
    pub fn build(history: &History, width: usize) -> DedupeIndex {
        // An invalid width is not clamped into a different
        // matching rule: the index stays empty and query
        // refuses (build has no Result to report through).
        if !(1..=8).contains(&width) {
            return DedupeIndex {
                entries: Vec::new(),
                shingles: Vec::new(),
                bands: HashMap::new(),
                width,
                withheld: 0,
                truncated: history.entries.len(),
            };
        }
        let mut index = DedupeIndex {
            entries: Vec::new(),
            shingles: Vec::new(),
            bands: HashMap::new(),
            width,
            withheld: 0,
            truncated: 0,
        };
        // Byte budget charged before the sensitivity
        // scan / shingling: entry-count caps alone let a
        // forged history hash megabytes. Flag-set
        // sensitive entries are O(1) and charged nothing;
        // over-cap entries truncate from length alone.
        // Truncation is counted, never silent.
        const MAX_INDEX_SCAN_BYTES: usize = 4 << 20;
        let mut charged = 0usize;
        for (position, entry) in history.entries.iter().enumerate() {
            if entry.sensitive {
                index.withheld += 1;
                continue;
            }
            if entry.text.len() > crate::model::MAX_ENTRY_BYTES
                || charged.saturating_add(entry.text.len()) > MAX_INDEX_SCAN_BYTES
            {
                index.truncated += history.entries.len() - position;
                break;
            }
            charged = charged.saturating_add(entry.text.len());
            if entry.is_sensitive() {
                index.withheld += 1;
                continue;
            }
            if index.entries.len() >= MAX_INDEX_ENTRIES {
                index.truncated += 1;
                continue;
            }
            index.push_entry(entry);
        }
        index
    }

    fn push_entry(&mut self, entry: &Entry) {
        let shingles = shingle_set(&entry.text, self.width);
        let signature = minhash_signature(&shingles);
        let position = self.entries.len();
        // Tokenless entries have the all-MAX signature and
        // would band-collide with each other; they can still
        // exact-match by content address, so skip banding.
        if !shingles.is_empty() {
            for band in 0..LSH_BANDS {
                self.bands
                    .entry((band, band_key(&signature, band)))
                    .or_default()
                    .push(position);
            }
        }
        self.entries.push(IndexedEntry {
            id: entry.id,
            address: ContentAddress::of(&entry.text),
            simhash: simhash(&shingles),
            minhash: signature,
            shingle_count: shingles.len(),
            byte_len: entry.text.len(),
            pinned: entry.pinned,
            copy_count: entry.copy_count,
            created_unix: entry.created_unix,
        });
        self.shingles.push(shingles);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn width(&self) -> usize {
        self.width
    }
    pub fn indexed(&self) -> &[IndexedEntry] {
        &self.entries
    }

    /// Candidate positions sharing at least one LSH band
    /// with `signature`, plus exact-address matches.
    fn candidates(
        &self,
        signature: &[u64; MINHASH_PERMUTATIONS],
        address: ContentAddress,
    ) -> Vec<usize> {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut out = Vec::new();
        for band in 0..LSH_BANDS {
            if let Some(positions) = self.bands.get(&(band, band_key(signature, band))) {
                for &position in positions {
                    if seen.insert(position) {
                        out.push(position);
                    }
                }
            }
        }
        for (position, entry) in self.entries.iter().enumerate() {
            if entry.address == address && seen.insert(position) {
                out.push(position);
            }
        }
        out.sort_unstable();
        out
    }

    /// Find indexed entries similar to `text` at or above
    /// `threshold` exact Jaccard. Sensitive-looking query
    /// text is refused: the index must not become a
    /// similarity oracle for guessed secrets.
    pub fn query(&self, text: &str, threshold: f64) -> Result<Vec<DedupeMatch>, String> {
        if looks_sensitive(text) {
            return Err("refused: sensitive-looking text is never fingerprinted or matched".into());
        }
        // Refuse, never clamp: a caller asking for an
        // impossible threshold must not silently get a
        // different matching rule.
        if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
            return Err(format!("threshold {threshold} outside 0..=1"));
        }
        if !(1..=8).contains(&self.width) {
            return Err(format!("shingle width {} outside 1..=8", self.width));
        }
        let shingles = shingle_set(text, self.width);
        let signature = minhash_signature(&shingles);
        let query_simhash = simhash(&shingles);
        let address = ContentAddress::of(text);
        let mut matches: Vec<DedupeMatch> = self
            .candidates(&signature, address)
            .into_iter()
            .filter_map(|position| {
                let entry = &self.entries[position];
                let exact_address = entry.address == address;
                let score = if exact_address {
                    1.0
                } else {
                    jaccard(&shingles, &self.shingles[position])
                };
                if score < threshold {
                    return None;
                }
                Some(DedupeMatch {
                    id: entry.id,
                    jaccard: score,
                    minhash_estimate: minhash_estimate(&signature, &entry.minhash),
                    simhash_distance: hamming_distance(query_simhash, entry.simhash),
                    exact_address,
                })
            })
            .collect();
        matches.sort_by(|a, b| {
            b.jaccard
                .partial_cmp(&a.jaccard)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.id.cmp(&b.id))
        });
        matches.truncate(MAX_LISTED_MATCHES);
        Ok(matches)
    }

    /// Verified near-duplicate clusters at or above
    /// `threshold` exact Jaccard. Candidate pairs come from
    /// LSH bands and shared content addresses; every
    /// reported edge is exact-Jaccard verified, so banding
    /// can only miss pairs, never invent them.
    pub fn clusters(&self, threshold: f64) -> ClusterReport {
        // No Result in this signature: an invalid
        // threshold yields an empty report rather than a
        // silently clamped clustering.
        if !threshold.is_finite() || !(0.5..=1.0).contains(&threshold) {
            return ClusterReport {
                indexed: self.entries.len(),
                withheld: self.withheld,
                truncated: self.truncated,
                candidate_pairs: 0,
                verified_pairs: 0,
                clusters: Vec::new(),
                clusters_total: 0,
                clustered_entries: 0,
                reclaimable_bytes: 0,
            };
        }
        let n = self.entries.len();
        let mut parent: Vec<usize> = (0..n).collect();
        fn find(parent: &mut [usize], mut i: usize) -> usize {
            while parent[i] != i {
                parent[i] = parent[parent[i]];
                i = parent[i];
            }
            i
        }
        let mut weakest: HashMap<usize, f64> = HashMap::new();
        let mut candidate_pairs = 0usize;
        let mut verified_pairs = 0usize;

        let mut consider =
            |a: usize, b: usize, parent: &mut Vec<usize>, weakest: &mut HashMap<usize, f64>| {
                candidate_pairs += 1;
                let score = if self.entries[a].address == self.entries[b].address {
                    1.0
                } else {
                    jaccard(&self.shingles[a], &self.shingles[b])
                };
                if score < threshold {
                    return;
                }
                verified_pairs += 1;
                let (ra, rb) = (find(parent, a), find(parent, b));
                if ra == rb {
                    let slot = weakest.entry(ra).or_insert(1.0);
                    *slot = slot.min(score);
                    return;
                }
                parent[rb] = ra;
                let merged = weakest
                    .remove(&rb)
                    .unwrap_or(1.0)
                    .min(weakest.get(&ra).copied().unwrap_or(1.0))
                    .min(score);
                weakest.insert(ra, merged);
            };

        // Pairs sharing an LSH band.
        let mut seen_pairs: HashSet<(usize, usize)> = HashSet::new();
        for positions in self.bands.values() {
            // A huge band (thousands of near-identical
            // entries) would propose O(k²) pairs; star-pair
            // against the first member instead — union-find
            // still clusters the band, and every proposed
            // edge is exact-verified as usual.
            let pair_range = if positions.len() > 64 {
                1
            } else {
                positions.len()
            };
            for i in 0..pair_range {
                for j in (i + 1)..positions.len() {
                    let pair = (
                        positions[i].min(positions[j]),
                        positions[i].max(positions[j]),
                    );
                    if seen_pairs.insert(pair) {
                        consider(pair.0, pair.1, &mut parent, &mut weakest);
                    }
                }
            }
        }
        // Pairs sharing a content address (covers tokenless
        // entries that were never banded).
        let mut by_address: HashMap<ContentAddress, Vec<usize>> = HashMap::new();
        for (position, entry) in self.entries.iter().enumerate() {
            by_address.entry(entry.address).or_default().push(position);
        }
        for positions in by_address.values() {
            // Same star-pairing guard as the LSH bands:
            // thousands of identical entries must not
            // propose O(k²) pairs (exact-address edges all
            // score 1.0, so the star clusters identically).
            let pair_range = if positions.len() > 64 {
                1
            } else {
                positions.len()
            };
            for i in 0..pair_range {
                for j in (i + 1)..positions.len() {
                    let pair = (
                        positions[i].min(positions[j]),
                        positions[i].max(positions[j]),
                    );
                    if seen_pairs.insert(pair) {
                        consider(pair.0, pair.1, &mut parent, &mut weakest);
                    }
                }
            }
        }

        let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
        for position in 0..n {
            let root = find(&mut parent, position);
            groups.entry(root).or_default().push(position);
        }
        let mut clusters: Vec<DedupeCluster> = Vec::new();
        for (root, members) in groups {
            if members.len() < 2 {
                continue;
            }
            // Keeper: pinned, then most-copied, then newest,
            // then lowest id — deterministic.
            let keeper = *members
                .iter()
                .max_by(|&&a, &&b| {
                    let (ea, eb) = (&self.entries[a], &self.entries[b]);
                    ea.pinned
                        .cmp(&eb.pinned)
                        .then(ea.copy_count.cmp(&eb.copy_count))
                        .then(ea.created_unix.cmp(&eb.created_unix))
                        .then(eb.id.cmp(&ea.id))
                })
                .unwrap();
            let exact = members
                .iter()
                .all(|&m| self.entries[m].address == self.entries[keeper].address);
            let reclaimable_bytes: usize = members
                .iter()
                .filter(|&&m| m != keeper)
                .map(|&m| self.entries[m].byte_len)
                .sum();
            let mut ordered = members.clone();
            ordered.sort_by(|&a, &b| {
                let (ea, eb) = (&self.entries[a], &self.entries[b]);
                (b == keeper)
                    .cmp(&(a == keeper))
                    .then(eb.created_unix.cmp(&ea.created_unix))
                    .then(ea.id.cmp(&eb.id))
            });
            clusters.push(DedupeCluster {
                entry_ids: ordered.iter().map(|&m| self.entries[m].id).collect(),
                keeper_id: self.entries[keeper].id,
                min_similarity: weakest.get(&root).copied().unwrap_or(1.0),
                exact,
                reclaimable_bytes,
            });
        }
        clusters.sort_by(|a, b| {
            b.reclaimable_bytes
                .cmp(&a.reclaimable_bytes)
                .then(a.keeper_id.cmp(&b.keeper_id))
        });
        let clusters_total = clusters.len();
        let reclaimable_bytes = clusters.iter().map(|c| c.reclaimable_bytes).sum();
        let clustered_entries = clusters.iter().map(|c| c.entry_ids.len()).sum();
        clusters.truncate(MAX_LISTED_CLUSTERS);
        ClusterReport {
            indexed: n,
            withheld: self.withheld,
            truncated: self.truncated,
            candidate_pairs,
            verified_pairs,
            clusters,
            clusters_total,
            clustered_entries,
            reclaimable_bytes,
        }
    }
}

/// Result of [`DedupeIndex::clusters`].
#[derive(Clone, Debug, PartialEq)]
pub struct ClusterReport {
    pub indexed: usize,
    /// Sensitive entries refused at build (library-level
    /// only; the agent facade pre-filters so this reads 0).
    pub withheld: usize,
    pub truncated: usize,
    /// Pairs LSH/address grouping proposed.
    pub candidate_pairs: usize,
    /// Pairs that passed exact-Jaccard verification.
    pub verified_pairs: usize,
    pub clusters: Vec<DedupeCluster>,
    pub clusters_total: usize,
    pub clustered_entries: usize,
    pub reclaimable_bytes: usize,
}

impl ClusterReport {
    pub fn summary(&self) -> String {
        format!(
            "dedupe: {} indexed, {} cluster{} covering {} entries, \
             {} reclaimable bytes ({} candidate pairs, {} verified)",
            self.indexed,
            self.clusters_total,
            if self.clusters_total == 1 { "" } else { "s" },
            self.clustered_entries,
            self.reclaimable_bytes,
            self.candidate_pairs,
            self.verified_pairs,
        )
    }
}

/// Convenience: build an index and cluster it in one call.
pub fn dedupe_clusters(history: &History, threshold: f64) -> ClusterReport {
    DedupeIndex::build(history, DEFAULT_SHINGLE_WIDTH).clusters(threshold)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    fn entry(id: u64, text: &str, created: i64) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned: false,
            created_unix: created,
            source: Source::Captured,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn history_of(entries: Vec<Entry>) -> History {
        let mut h = History::new(500);
        h.entries = entries;
        h
    }

    const LONG_A: &str = "the quick brown fox jumps over the lazy dog near the river bank today";
    const LONG_B: &str = "the quick brown fox jumps over the lazy dog near the river bank tomorrow";
    const LONG_C: &str =
        "quarterly revenue report shows growth in every region and product line overall";

    #[test]
    fn tokenize_lowercases_and_splits() {
        assert_eq!(
            tokenize("Hello, WORLD! foo-bar 42"),
            vec!["hello", "world", "foo", "bar", "42"]
        );
        assert!(tokenize("!!! ---").is_empty());
    }

    #[test]
    fn shingle_width_and_fallback() {
        assert_eq!(shingle_set("one two", 3).len(), 2); // unigram fallback
        assert_eq!(shingle_set("one two three four", 3).len(), 2);
        assert!(shingle_set("", 3).is_empty());
        assert_eq!(shingle_set("a a a a", 1).len(), 1);
    }

    #[test]
    fn content_address_stable_and_length_aware() {
        let a = ContentAddress::of("hello clipboard");
        assert_eq!(a, ContentAddress::of("hello clipboard"));
        assert_ne!(a, ContentAddress::of("hello clipboard!"));
        assert!(a.render().starts_with("ca:15:"));
    }

    #[test]
    fn simhash_near_texts_close_far_texts_far() {
        let a = simhash(&shingle_set(LONG_A, 3));
        let b = simhash(&shingle_set(LONG_B, 3));
        let c = simhash(&shingle_set(LONG_C, 3));
        assert_eq!(hamming_distance(a, a), 0);
        assert!(hamming_distance(a, b) < hamming_distance(a, c));
        assert!(hamming_distance(a, b) <= 16, "{}", hamming_distance(a, b));
    }

    #[test]
    fn minhash_estimate_tracks_jaccard() {
        let sa = shingle_set(LONG_A, 3);
        let sb = shingle_set(LONG_B, 3);
        let sc = shingle_set(LONG_C, 3);
        let estimate_ab = minhash_estimate(&minhash_signature(&sa), &minhash_signature(&sb));
        let exact_ab = jaccard(&sa, &sb);
        assert!(
            (estimate_ab - exact_ab).abs() < 0.25,
            "{estimate_ab} vs {exact_ab}"
        );
        let estimate_ac = minhash_estimate(&minhash_signature(&sa), &minhash_signature(&sc));
        assert!(estimate_ac < estimate_ab);
        assert_eq!(jaccard(&sa, &sa), 1.0);
        assert_eq!(jaccard(&sa, &HashSet::new()), 0.0);
    }

    #[test]
    fn clusters_find_near_duplicates_and_keeper() {
        let mut pinned = entry(2, LONG_B, 200);
        pinned.pinned = true;
        let h = history_of(vec![entry(1, LONG_A, 100), pinned, entry(3, LONG_C, 300)]);
        let report = dedupe_clusters(&h, 0.5);
        assert_eq!(report.clusters_total, 1);
        let cluster = &report.clusters[0];
        assert_eq!(cluster.keeper_id, 2); // pinned wins
        assert_eq!(cluster.entry_ids[0], 2);
        assert!(!cluster.exact);
        assert_eq!(cluster.reclaimable_bytes, LONG_A.len());
        assert!(cluster.min_similarity >= 0.5);
    }

    #[test]
    fn exact_duplicates_cluster_even_when_tokenless() {
        let h = history_of(vec![
            entry(1, "!!!", 100),
            entry(2, "!!!", 200),
            entry(3, "???", 300),
        ]);
        let report = dedupe_clusters(&h, 0.9);
        assert_eq!(report.clusters_total, 1);
        assert!(report.clusters[0].exact);
        assert_eq!(report.clusters[0].keeper_id, 2); // newest
    }

    #[test]
    fn sensitive_entries_never_indexed() {
        let secret = "ghp_1234567890abcdefghijklmnopqrstuv";
        let mut cleared = entry(2, secret, 200);
        cleared.sensitive = false;
        let h = history_of(vec![entry(1, LONG_A, 100), cleared, entry(3, secret, 300)]);
        let index = DedupeIndex::build(&h, 3);
        assert_eq!(index.len(), 1);
        assert_eq!(index.withheld, 2);
        let report = index.clusters(0.5);
        assert_eq!(report.clusters_total, 0);
        assert!(!format!("{report:?}").contains("ghp_"));
    }

    #[test]
    fn sensitive_query_refused() {
        let h = history_of(vec![entry(1, LONG_A, 100)]);
        let index = DedupeIndex::build(&h, 3);
        assert!(index
            .query("ghp_1234567890abcdefghijklmnopqrstuv", 0.5)
            .is_err());
    }

    #[test]
    fn query_finds_near_match_with_scores() {
        let h = history_of(vec![entry(1, LONG_A, 100), entry(2, LONG_C, 200)]);
        let index = DedupeIndex::build(&h, 3);
        let matches = index.query(LONG_B, 0.5).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].id, 1);
        assert!(matches[0].jaccard >= 0.5);
        assert!(!matches[0].exact_address);
        let exact = index.query(LONG_A, 0.99).unwrap();
        assert_eq!(exact.len(), 1);
        assert!(exact[0].exact_address);
        assert_eq!(exact[0].simhash_distance, 0);
    }

    #[test]
    fn keeper_prefers_copy_count_then_newest() {
        let mut popular = entry(1, LONG_A, 100);
        popular.copy_count = 9;
        let h = history_of(vec![popular, entry(2, LONG_A, 999)]);
        let report = dedupe_clusters(&h, 0.9);
        assert_eq!(report.clusters[0].keeper_id, 1);
    }
}
