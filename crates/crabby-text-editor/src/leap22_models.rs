//! Leap-22 probabilistic models and sketching structures (std only).
//! Markov chain (word/char/token, smoothing, perplexity, seeded
//! generation) and HMM (forward/backward, Viterbi, posterior,
//! Baum-Welch, sampling); Bloom/counting Bloom, Count-Min, HyperLogLog,
//! MinHash/LSH, SimHash, uniform/weighted reservoirs. Caller-seeded
//! splitmix64/FNV-1a only; caps (`MAX_*`) reject hostile inputs with
//! [`Leap22ModelsError`]. Serialized forms are private/versioned.
use std::collections::{HashMap, HashSet};
use std::fmt;
pub const MAX_INPUT_BYTES: usize = 1_000_000;
pub const MAX_TOKENS: usize = 200_000;
pub const MAX_SEQ_LEN: usize = 10_000;
pub const MAX_ITEMS: usize = 1_000_000;
const PHI: u64 = 0x9E37_79B9_7F4A_7C15;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leap22ModelsError {
    pub message: String,
    pub offset: Option<usize>,
}
impl Leap22ModelsError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            offset: None,
        }
    }
}
impl fmt::Display for Leap22ModelsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.offset {
            Some(o) => write!(f, "{} (at byte offset {o})", self.message),
            None => write!(f, "{}", self.message),
        }
    }
}
impl std::error::Error for Leap22ModelsError {}
type Result<T> = std::result::Result<T, Leap22ModelsError>;
type Matrix = Vec<Vec<f64>>;
type Pair = (usize, usize);
fn ensure(cond: bool, message: &str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(Leap22ModelsError::new(message))
    }
}
fn at_err(message: &str, offset: usize) -> Leap22ModelsError {
    Leap22ModelsError {
        message: message.into(),
        offset: Some(offset),
    }
}
fn capped(x: usize, max: usize) -> bool {
    (1..=max).contains(&x)
}
fn logsumexp(xs: &[f64]) -> f64 {
    let max = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if max.is_finite() {
        max + xs.iter().map(|x| (x - max).exp()).sum::<f64>().ln()
    } else {
        max
    }
}
fn sample_categorical(rng: &mut SeededRng, weights: &[f64]) -> usize {
    let total: f64 = weights.iter().sum();
    if !(total > 0.0 && total.is_finite()) {
        return 0;
    }
    let mut r = rng.next_f64() * total;
    for (i, w) in weights.iter().enumerate() {
        r -= w;
        if r < 0.0 {
            return i;
        }
    }
    weights.len() - 1
}
pub fn splitmix_finalizer(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
pub struct SeededRng(u64);
impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(PHI);
        splitmix_finalizer(self.0)
    }
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    pub fn next_below(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        let n = n as u64;
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let x = self.next_u64();
            if x < zone {
                return (x % n) as usize;
            }
        }
    }
}
pub fn fnv1a64(bytes: &[u8], seed: u64) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ splitmix_finalizer(seed);
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}
pub fn hash_bytes(bytes: &[u8], seed: u64) -> u64 {
    splitmix_finalizer(fnv1a64(bytes, seed) ^ (bytes.len() as u64).wrapping_mul(PHI))
}
pub fn tokenize_words(text: &str) -> Result<Vec<String>> {
    ensure(text.len() <= MAX_INPUT_BYTES, "byte cap")?;
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.extend(ch.to_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    ensure(out.len() <= MAX_TOKENS, "token cap")?;
    Ok(out)
}
pub struct MarkovChain {
    order: usize,
    alpha: f64,
    char_mode: bool,
    vocab: Vec<String>,
    index: HashMap<String, u32>,
    counts: HashMap<Vec<u32>, HashMap<u32, u64>>,
    /// Successor-count totals per context, maintained on
    /// train so scoring does not re-sum per token (proof25).
    totals: HashMap<Vec<u32>, u64>,
    trained_tokens: usize,
}
impl MarkovChain {
    pub fn new(order: usize, alpha: f64) -> Result<Self> {
        Self::make(order, alpha, false)
    }
    pub fn new_char(order: usize, alpha: f64) -> Result<Self> {
        Self::make(order, alpha, true)
    }
    fn make(order: usize, alpha: f64, char_mode: bool) -> Result<Self> {
        ensure(capped(order, 8), "order range")?;
        ensure(alpha.is_finite() && alpha > 0.0 && alpha <= 10.0, "alpha")?;
        let vocab: Vec<String> = vec!["<s>".into(), "</s>".into(), "<unk>".into()];
        let mut index = HashMap::new();
        for (i, t) in vocab.iter().enumerate() {
            index.insert(t.clone(), i as u32);
        }
        Ok(Self {
            order,
            alpha,
            char_mode,
            vocab,
            index,
            counts: HashMap::new(),
            totals: HashMap::new(),
            trained_tokens: 0,
        })
    }
    fn tokenize(&self, text: &str) -> Result<Vec<String>> {
        if !self.char_mode {
            return tokenize_words(text);
        }
        ensure(text.len() <= MAX_INPUT_BYTES, "byte cap")?;
        let out: Vec<String> = text.chars().map(|c| c.to_string()).collect();
        ensure(out.len() <= MAX_TOKENS, "token cap")?;
        Ok(out)
    }
    pub fn train_text(&mut self, text: &str) -> Result<()> {
        self.train_token_strings(&self.tokenize(text)?)
    }
    pub fn train_tokens(&mut self, tokens: &[&str]) -> Result<()> {
        ensure(tokens.len() <= MAX_TOKENS, "token cap")?;
        // Byte budget before cloning (proof25: refs to one
        // large string cloned into gigabytes).
        let bytes: usize = tokens.iter().map(|t| t.len()).sum();
        ensure(bytes <= MAX_INPUT_BYTES, "byte cap")?;
        let owned: Vec<String> = tokens.iter().map(|s| s.to_string()).collect();
        self.train_token_strings(&owned)
    }
    fn train_token_strings(&mut self, tokens: &[String]) -> Result<()> {
        ensure(!tokens.is_empty(), "empty sequence")?;
        // Reserved spellings collide with BOS/EOS/UNK ids:
        // training "<s>" made its probability exactly 0
        // despite smoothing (proof13).
        ensure(
            tokens
                .iter()
                .all(|t| !matches!(t.as_str(), "<s>" | "</s>" | "<unk>")),
            "reserved token",
        )?;
        ensure(tokens.len() <= MAX_TOKENS, "token cap")?;
        let total = self.trained_tokens + tokens.len();
        ensure(total <= MAX_TOKENS * 5, "training cap")?;
        let mut new_words = HashSet::new();
        for t in tokens {
            if !self.index.contains_key(t) {
                new_words.insert(t.as_str());
            }
        }
        ensure(self.vocab.len() + new_words.len() <= 50000, "vocab cap")?;
        let mut ids: Vec<u32> = vec![0; self.order];
        for t in tokens {
            let id = match self.index.get(t) {
                Some(&id) => id,
                None => {
                    let id = self.vocab.len() as u32;
                    self.vocab.push(t.clone());
                    self.index.insert(t.clone(), id);
                    id
                }
            };
            ids.push(id);
        }
        ids.push(1);
        for i in self.order..ids.len() {
            let ctx: Vec<u32> = ids[i - self.order..i].to_vec();
            *self.totals.entry(ctx.clone()).or_insert(0) += 1;
            let entry = self.counts.entry(ctx).or_default();
            *entry.entry(ids[i]).or_insert(0) += 1;
        }
        self.trained_tokens += tokens.len();
        Ok(())
    }
    fn context_ids(&self, context: &[&str]) -> Vec<u32> {
        let start = context.len().saturating_sub(self.order);
        let mut ids = vec![0u32; self.order - (context.len() - start)];
        for tok in &context[start..] {
            ids.push(self.index.get(*tok).copied().unwrap_or(2));
        }
        ids
    }
    fn count(&self, ctx: &[u32], next: u32) -> f64 {
        match self.counts.get(ctx) {
            Some(m) => m.get(&next).copied().unwrap_or(0) as f64,
            None => 0.0,
        }
    }
    fn prob_id(&self, ctx: &[u32], next: u32) -> f64 {
        if next == 0 {
            return 0.0;
        }
        let total: u64 = self.totals.get(ctx).copied().unwrap_or(0);
        self.prob_id_total(ctx, next, total)
    }
    fn prob_id_total(&self, ctx: &[u32], next: u32, total: u64) -> f64 {
        if next == 0 {
            return 0.0;
        }
        let denom = total as f64 + self.alpha * (self.vocab.len() - 1) as f64;
        (self.count(ctx, next) + self.alpha) / denom
    }
    pub fn top_next(&self, context: &[&str], n: usize) -> Vec<(String, f64)> {
        let ctx = self.context_ids(context);
        // Context total once, sort indices (proof17:
        // prob_id re-summed successors per vocab entry and
        // every vocab string was cloned before truncation).
        let total: u64 = self.totals.get(&ctx).copied().unwrap_or(0);
        let mut scored: Vec<(usize, f64)> = (1..self.vocab.len())
            .map(|i| (i, self.prob_id_total(&ctx, i as u32, total)))
            .collect();
        scored.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| self.vocab[a.0].cmp(&self.vocab[b.0]))
        });
        scored.truncate(n.min(self.vocab.len()));
        scored
            .into_iter()
            .map(|(i, p)| (self.vocab[i].clone(), p))
            .collect()
    }
    pub fn log_probability_tokens(&self, tokens: &[&str]) -> Result<f64> {
        ensure(!tokens.is_empty(), "empty scoring sequence")?;
        ensure(
            tokens
                .iter()
                .all(|t| !matches!(*t, "<s>" | "</s>" | "<unk>")),
            "reserved token",
        )?;
        ensure(tokens.len() <= MAX_TOKENS, "token cap")?;
        let mut ctx = vec![0u32; self.order];
        let mut ll = 0.0;
        for tok in tokens.iter().copied().chain(std::iter::once("</s>")) {
            let id = self.index.get(tok).copied().unwrap_or(2);
            ll += self.prob_id(&ctx, id).ln();
            ctx.remove(0);
            ctx.push(id);
        }
        Ok(ll)
    }
    pub fn perplexity_text(&self, text: &str) -> Result<f64> {
        let tokens = self.tokenize(text)?;
        let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
        let ll = self.log_probability_tokens(&refs)?;
        Ok((-ll / (refs.len() + 1) as f64).exp())
    }
    pub fn generate(&self, seed: u64, max: usize) -> Result<Vec<String>> {
        ensure(max <= MAX_SEQ_LEN, "max_tokens cap")?;
        ensure(self.trained_tokens > 0, "untrained chain")?;
        // Product budget (proof24): each generated token
        // scans the whole vocabulary (with a hash lookup
        // per entry), so vocab and max caps independently
        // allowed ~10M+ lookups in one call.
        ensure(
            self.vocab
                .len()
                .checked_mul(max)
                .is_some_and(|work| work <= 8_000_000),
            "generate work budget",
        )?;
        let mut rng = SeededRng::new(seed);
        let mut ctx = self.context_ids(&[]);
        let mut out = Vec::new();
        for _ in 0..max {
            let mut weights = Vec::new();
            for i in 1..self.vocab.len() {
                weights.push(self.count(&ctx, i as u32) + self.alpha);
            }
            let id = (sample_categorical(&mut rng, &weights) + 1) as u32;
            if id == 1 {
                break;
            }
            out.push(self.vocab[id as usize].clone());
            ctx.remove(0);
            ctx.push(id);
        }
        Ok(out)
    }
}
fn validate_prob_row(row: &[f64]) -> Result<()> {
    ensure(row.iter().all(|x| x.is_finite() && *x >= 0.0), "row values")?;
    ensure((row.iter().sum::<f64>() - 1.0).abs() <= 1e-4, "row sum")
}
pub struct BaumWelchReport {
    pub iterations: usize,
    pub log_likelihood_history: Vec<f64>,
}
pub struct Hmm {
    initial: Vec<f64>,
    transition: Matrix,
    emission: Matrix,
}
impl Hmm {
    pub fn new(initial: Vec<f64>, transition: Matrix, emission: Matrix) -> Result<Self> {
        let n = initial.len();
        ensure(capped(n, 64), "states")?;
        validate_prob_row(&initial)?;
        ensure(transition.len() == n, "transition shape")?;
        ensure(transition.iter().all(|r| r.len() == n), "transition shape")?;
        for row in &transition {
            validate_prob_row(row)?;
        }
        ensure(emission.len() == n, "emission shape")?;
        let m = emission.first().map_or(0, Vec::len);
        ensure(capped(m, 256), "symbols")?;
        for row in &emission {
            ensure(row.len() == m, "emission shape")?;
            validate_prob_row(row)?;
        }
        Ok(Self {
            initial,
            transition,
            emission,
        })
    }
    pub fn random(n_states: usize, n_symbols: usize, seed: u64) -> Result<Self> {
        ensure(capped(n_states, 64), "states")?;
        ensure(capped(n_symbols, 256), "symbols")?;
        let mut rng = SeededRng::new(seed);
        let mut row = |len: usize| -> Vec<f64> {
            let mut v: Vec<f64> = (0..len).map(|_| 0.1 + rng.next_f64()).collect();
            let s: f64 = v.iter().sum();
            v.iter_mut().for_each(|x| *x /= s);
            v
        };
        let initial = row(n_states);
        let transition = (0..n_states).map(|_| row(n_states)).collect();
        let emission = (0..n_states).map(|_| row(n_symbols)).collect();
        Self::new(initial, transition, emission)
    }
    fn check_obs(&self, obs: &[usize]) -> Result<()> {
        ensure(obs.len() <= MAX_SEQ_LEN, "sequence cap")?;
        ensure(obs.iter().all(|&o| o < self.emission[0].len()), "symbol")
    }
    fn logs(&self) -> (Vec<f64>, Matrix, Matrix) {
        let log = |m: &Matrix| -> Matrix {
            let mut out = Vec::new();
            for r in m {
                out.push(r.iter().map(|p| p.ln()).collect());
            }
            out
        };
        let li = self.initial.iter().map(|p| p.ln()).collect();
        (li, log(&self.transition), log(&self.emission))
    }
    pub fn forward(&self, obs: &[usize]) -> Result<(Matrix, f64)> {
        self.check_obs(obs)?;
        if obs.is_empty() {
            return Ok((Vec::new(), 0.0));
        }
        let (li, lt, le) = self.logs();
        let n = self.initial.len();
        let mut alpha: Matrix = vec![(0..n).map(|i| li[i] + le[i][obs[0]]).collect()];
        for t in 1..obs.len() {
            alpha.push(
                (0..n)
                    .map(|j| {
                        let terms: Vec<f64> = (0..n).map(|i| alpha[t - 1][i] + lt[i][j]).collect();
                        logsumexp(&terms) + le[j][obs[t]]
                    })
                    .collect(),
            );
        }
        let ll = logsumexp(alpha.last().unwrap());
        Ok((alpha, ll))
    }
    pub fn backward(&self, obs: &[usize]) -> Result<Matrix> {
        self.check_obs(obs)?;
        if obs.is_empty() {
            return Ok(Vec::new());
        }
        let (_, lt, le) = self.logs();
        let n = self.initial.len();
        let mut beta = vec![vec![0.0; n]; obs.len()];
        for t in (0..obs.len() - 1).rev() {
            for i in 0..n {
                let terms: Vec<f64> = (0..n)
                    .map(|j| lt[i][j] + le[j][obs[t + 1]] + beta[t + 1][j])
                    .collect();
                beta[t][i] = logsumexp(&terms);
            }
        }
        Ok(beta)
    }
    pub fn viterbi(&self, obs: &[usize]) -> Result<(Vec<usize>, f64)> {
        self.check_obs(obs)?;
        if obs.is_empty() {
            return Ok((Vec::new(), 0.0));
        }
        let (li, lt, le) = self.logs();
        let n = self.initial.len();
        let mut delta: Vec<f64> = (0..n).map(|i| li[i] + le[i][obs[0]]).collect();
        let mut back: Vec<Vec<usize>> = Vec::new();
        for t in 1..obs.len() {
            let mut next = vec![f64::NEG_INFINITY; n];
            let mut ptr = vec![0usize; n];
            for j in 0..n {
                for i in 0..n {
                    if delta[i] + lt[i][j] > next[j] {
                        next[j] = delta[i] + lt[i][j];
                        ptr[j] = i;
                    }
                }
                next[j] += le[j][obs[t]];
            }
            delta = next;
            back.push(ptr);
        }
        let mut state = (0..n)
            .max_by(|&a, &b| delta[a].total_cmp(&delta[b]))
            .unwrap();
        let best = delta[state];
        // Impossible observations returned an arbitrary path
        // at -inf as if it were the decode (proof16).
        ensure(best.is_finite(), "zero-probability observation sequence")?;
        let mut path = vec![state];
        for ptr in back.iter().rev() {
            state = ptr[state];
            path.push(state);
        }
        path.reverse();
        Ok((path, best))
    }
    pub fn posterior(&self, obs: &[usize]) -> Result<Matrix> {
        let (alpha, ll) = self.forward(obs)?;
        if obs.is_empty() {
            return Ok(Vec::new());
        }
        // Rows summing to 0 are not a posterior (proof16).
        ensure(ll.is_finite(), "zero-probability observation sequence")?;
        let beta = self.backward(obs)?;
        let mut out = Vec::new();
        for (a, b) in alpha.iter().zip(&beta) {
            if !ll.is_finite() {
                out.push(vec![0.0; self.initial.len()]);
                continue;
            }
            let mut row: Vec<f64> = Vec::new();
            for (x, y) in a.iter().zip(b) {
                row.push((x + y - ll).exp().clamp(0.0, 1.0));
            }
            let sum: f64 = row.iter().sum();
            if sum > 0.0 {
                row.iter_mut().for_each(|x| *x /= sum);
            }
            out.push(row);
        }
        Ok(out)
    }
    pub fn sample(&self, seed: u64, len: usize) -> Result<(Vec<usize>, Vec<usize>)> {
        ensure(len <= MAX_SEQ_LEN, "sample cap")?;
        let mut rng = SeededRng::new(seed);
        let mut states = Vec::with_capacity(len);
        let mut obs = Vec::with_capacity(len);
        let mut state = sample_categorical(&mut rng, &self.initial);
        for t in 0..len {
            if t > 0 {
                state = sample_categorical(&mut rng, &self.transition[state]);
            }
            states.push(state);
            obs.push(sample_categorical(&mut rng, &self.emission[state]));
        }
        Ok((states, obs))
    }
    // EM in place; stops when improvement < tol. Rows with no expected
    // counts keep prior values. History is non-decreasing up to fp noise.
    pub fn baum_welch(
        &mut self,
        seqs: &[Vec<usize>],
        iters: usize,
        tol: f64,
    ) -> Result<BaumWelchReport> {
        ensure(capped(seqs.len(), 1000), "seqs")?;
        ensure(capped(iters, 200), "iters")?;
        ensure(tol.is_finite() && (0.0..=1.0).contains(&tol), "tol")?;
        let total: usize = seqs.iter().map(Vec::len).sum();
        ensure(capped(total, MAX_TOKENS), "total obs")?;
        for s in seqs {
            ensure(!s.is_empty(), "empty sequence")?;
            self.check_obs(s)?;
        }
        let (n, m) = (self.initial.len(), self.emission[0].len());
        // Work is iters x obs x states^2 (the xi loop);
        // the caps were independent, so individually legal
        // parameters multiplied to ~1e11 operations
        // (proof16). Budget the product up front.
        let work = (iters as u128)
            .saturating_mul(total as u128)
            .saturating_mul((n as u128).saturating_mul(n as u128));
        ensure(work <= 64_000_000, "baum-welch work budget")?;
        let mut history = Vec::new();
        let (mut iterations, mut prev) = (0, None);
        for _ in 0..iters {
            let (_, lt, le) = self.logs();
            let mut ll_total = 0.0;
            let mut init_c = vec![0.0; n];
            let mut trans_c = vec![vec![0.0; n]; n];
            let mut emis_c = vec![vec![0.0; m]; n];
            for obs in seqs {
                let (alpha, ll) = self.forward(obs)?;
                ensure(ll.is_finite(), "zero prob")?;
                ll_total += ll;
                let beta = self.backward(obs)?;
                let mut gamma: Matrix = Vec::new();
                for (a, b) in alpha.iter().zip(&beta) {
                    let mut row = Vec::new();
                    for (x, y) in a.iter().zip(b) {
                        row.push((x + y - ll).exp().clamp(0.0, 1.0));
                    }
                    gamma.push(row);
                }
                for i in 0..n {
                    init_c[i] += gamma[0][i];
                    for (t, &o) in obs.iter().enumerate() {
                        emis_c[i][o] += gamma[t][i];
                    }
                    for t in 0..obs.len() - 1 {
                        for j in 0..n {
                            let xi =
                                alpha[t][i] + lt[i][j] + le[j][obs[t + 1]] + beta[t + 1][j] - ll;
                            trans_c[i][j] += xi.exp().clamp(0.0, 1.0);
                        }
                    }
                }
            }
            history.push(ll_total);
            if prev.is_some_and(|p| ll_total - p < tol) {
                break;
            }
            prev = Some(ll_total);
            let norm = |counts: &[f64], old: &[f64]| -> Vec<f64> {
                let s: f64 = counts.iter().sum();
                if s > 0.0 {
                    counts.iter().map(|c| c / s).collect()
                } else {
                    old.to_vec()
                }
            };
            self.initial = norm(&init_c, &self.initial.clone());
            for i in 0..n {
                self.transition[i] = norm(&trans_c[i], &self.transition[i].clone());
                self.emission[i] = norm(&emis_c[i], &self.emission[i].clone());
            }
            iterations += 1;
        }
        if iterations == iters {
            let mut ll = 0.0;
            for s in seqs {
                ll += self.forward(s)?.1;
            }
            history.push(ll);
        }
        Ok(BaumWelchReport {
            iterations,
            log_likelihood_history: history,
        })
    }
}
fn bloom_params(capacity: usize, fp_rate: f64) -> Result<(usize, usize)> {
    ensure((1..=MAX_ITEMS * 10).contains(&capacity), "capacity")?;
    ensure(
        fp_rate.is_finite() && fp_rate > 0.0 && fp_rate < 1.0,
        "fp_rate",
    )?;
    let ln2 = std::f64::consts::LN_2;
    let m = (-(capacity as f64) * fp_rate.ln() / (ln2 * ln2)).ceil();
    ensure(
        m.is_finite() && m >= 1.0 && m <= 16_777_216 as f64,
        "Bloom cap",
    )?;
    let m = m as usize;
    let k = ((m as f64 / capacity as f64) * ln2)
        .round()
        .clamp(1.0, 32 as f64);
    Ok((m, k as usize))
}
fn check_bloom_shape(m: usize, k: usize) -> Result<()> {
    ensure(capped(m, 16_777_216), "bits")?;
    ensure(capped(k, 32), "hashes")?;
    ensure(m.checked_mul(k).is_some(), "size overflow")
}
fn bloom_positions(item: &[u8], m: usize, k: usize, seed: u64) -> Vec<usize> {
    let h1 = hash_bytes(item, seed);
    let h2 = splitmix_finalizer(h1 ^ seed.wrapping_add(PHI)) | 1;
    (0..k)
        .map(|i| ((h1 as u128 + i as u128 * h2 as u128) % m as u128) as usize)
        .collect()
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloomFilter {
    bits: Vec<u64>,
    m: usize,
    k: usize,
    seed: u64,
}
impl BloomFilter {
    pub fn new(capacity: usize, fp_rate: f64) -> Result<Self> {
        let (m, k) = bloom_params(capacity, fp_rate)?;
        Self::with_params(m, k, 0)
    }
    pub fn with_params(m: usize, k: usize, seed: u64) -> Result<Self> {
        check_bloom_shape(m, k)?;
        Ok(Self {
            bits: vec![0; m.div_ceil(64)],
            m,
            k,
            seed,
        })
    }
    pub fn insert_str(&mut self, item: &str) {
        for p in bloom_positions(item.as_bytes(), self.m, self.k, self.seed) {
            self.bits[p / 64] |= 1u64 << (p % 64);
        }
    }
    pub fn contains_str(&self, item: &str) -> bool {
        let pos = bloom_positions(item.as_bytes(), self.m, self.k, self.seed);
        pos.iter().all(|&p| self.bits[p / 64] >> (p % 64) & 1 == 1)
    }
    pub fn estimated_count(&self) -> f64 {
        let set: u32 = self.bits.iter().map(|w| w.count_ones()).sum();
        let x = f64::from(set) / self.m as f64;
        if x >= 1.0 {
            f64::INFINITY
        } else {
            -(self.m as f64 / self.k as f64) * (1.0 - x).ln()
        }
    }
    fn combine(&self, other: &Self, union: bool) -> Result<Self> {
        ensure(self.m == other.m && self.k == other.k, "incompatible")?;
        ensure(self.seed == other.seed, "incompatible")?;
        let mut bits = Vec::new();
        for (a, b) in self.bits.iter().zip(&other.bits) {
            bits.push(if union { a | b } else { a & b });
        }
        Ok(Self {
            bits,
            ..self.clone()
        })
    }
    pub fn union(&self, other: &Self) -> Result<Self> {
        self.combine(other, true)
    }
    pub fn intersection(&self, other: &Self) -> Result<Self> {
        self.combine(other, false)
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.bits.len() * 8);
        out.extend_from_slice(b"CBF1");
        out.extend_from_slice(&(self.m as u64).to_le_bytes());
        out.extend_from_slice(&(self.k as u32).to_le_bytes());
        out.extend_from_slice(&self.seed.to_le_bytes());
        for w in &self.bits {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        // Cap at the largest serialization `with_params`
        // can produce (proof16: the generic 1 MB input cap
        // made large filters unable to round-trip their own
        // `to_bytes` output).
        ensure(bytes.len() <= 24 + (16_777_216 / 64) * 8, "byte cap")?;
        if bytes.len() < 24 {
            return Err(at_err("truncated Bloom header", bytes.len()));
        }
        if &bytes[0..4] != b"CBF1" {
            return Err(at_err("bad Bloom magic", 0));
        }
        let m = u64::from_le_bytes(bytes[4..12].try_into().unwrap()) as usize;
        let k = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let seed = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        check_bloom_shape(m, k)?;
        let words = m.div_ceil(64);
        if bytes.len() != 24 + words * 8 {
            let off = bytes.len().min(24 + words * 8);
            return Err(at_err("Bloom length mismatch", off));
        }
        let bits: Vec<u64> = (0..words)
            .map(|i| u64::from_le_bytes(bytes[24 + i * 8..32 + i * 8].try_into().unwrap()))
            .collect();
        let excess = words * 64 - m;
        if excess > 0 && bits[words - 1] >> (64 - excess) != 0 {
            return Err(at_err("excess bits set", bytes.len() - 1));
        }
        Ok(Self { bits, m, k, seed })
    }
}
pub struct CountingBloomFilter {
    counters: Vec<u16>,
    m: usize,
    k: usize,
    seed: u64,
}
impl CountingBloomFilter {
    pub fn with_params(m: usize, k: usize, seed: u64) -> Result<Self> {
        check_bloom_shape(m, k)?;
        Ok(Self {
            counters: vec![0; m],
            m,
            k,
            seed,
        })
    }
    pub fn insert_str(&mut self, item: &str) {
        for p in bloom_positions(item.as_bytes(), self.m, self.k, self.seed) {
            self.counters[p] = self.counters[p].saturating_add(1);
        }
    }
    pub fn remove_str(&mut self, item: &str) -> bool {
        let positions = bloom_positions(item.as_bytes(), self.m, self.k, self.seed);
        if positions.iter().any(|&p| self.counters[p] == 0) {
            return false;
        }
        for p in positions {
            self.counters[p] = self.counters[p].saturating_sub(1);
        }
        true
    }
    pub fn contains_str(&self, item: &str) -> bool {
        let pos = bloom_positions(item.as_bytes(), self.m, self.k, self.seed);
        pos.iter().all(|&p| self.counters[p] > 0)
    }
}
pub struct CountMinSketch {
    width: usize,
    depth: usize,
    counts: Vec<u64>,
    seed: u64,
}
impl CountMinSketch {
    pub fn new(width: usize, depth: usize, seed: u64) -> Result<Self> {
        ensure(capped(width, MAX_ITEMS), "width")?;
        ensure(capped(depth, 32), "depth")?;
        let cells = width.checked_mul(depth).filter(|&c| c <= 4_000_000);
        let cells = cells.ok_or_else(|| Leap22ModelsError::new("sketch cap"))?;
        Ok(Self {
            width,
            depth,
            counts: vec![0; cells],
            seed,
        })
    }
    pub fn with_epsilon_delta(epsilon: f64, delta: f64, seed: u64) -> Result<Self> {
        for x in [epsilon, delta] {
            ensure(x.is_finite() && x > 0.0 && x < 1.0, "epsilon/delta")?;
        }
        let width = (std::f64::consts::E / epsilon).ceil();
        let depth = (1.0 / delta).ln().ceil();
        ensure(width <= MAX_ITEMS as f64, "sketch cap")?;
        ensure(depth <= 32 as f64, "sketch cap")?;
        Self::new(width.max(1.0) as usize, depth.max(1.0) as usize, seed)
    }
    fn cell(&self, item: &[u8], row: usize) -> usize {
        let h = hash_bytes(item, self.seed ^ (row as u64).wrapping_mul(PHI));
        row * self.width + (h % self.width as u64) as usize
    }
    pub fn add_str(&mut self, item: &str, by: u64) {
        for row in 0..self.depth {
            let c = self.cell(item.as_bytes(), row);
            self.counts[c] = self.counts[c].saturating_add(by);
        }
    }
    pub fn estimate_str(&self, item: &str) -> u64 {
        let mut best = u64::MAX;
        for row in 0..self.depth {
            best = best.min(self.counts[self.cell(item.as_bytes(), row)]);
        }
        best
    }
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        let ok = self.width == other.width && self.depth == other.depth;
        ensure(ok && self.seed == other.seed, "incompatible")?;
        for (a, b) in self.counts.iter_mut().zip(&other.counts) {
            *a = a.saturating_add(*b);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperLogLog {
    precision: u8,
    registers: Vec<u8>,
    seed: u64,
}
impl HyperLogLog {
    pub fn new(precision: u8) -> Result<Self> {
        ensure((4..=18).contains(&precision), "precision")?;
        Ok(Self {
            precision,
            registers: vec![0; 1usize << precision],
            seed: 0,
        })
    }
    pub fn add_bytes(&mut self, item: &[u8]) {
        let hash = hash_bytes(item, self.seed);
        let p = u32::from(self.precision);
        let idx = (hash >> (64 - p)) as usize;
        let rho = ((hash << p).leading_zeros() + 1).min(64 - p + 1) as u8;
        self.registers[idx] = self.registers[idx].max(rho);
    }
    pub fn add_str(&mut self, item: &str) {
        self.add_bytes(item.as_bytes());
    }
    pub fn estimate(&self) -> f64 {
        let m = self.registers.len() as f64;
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let sum: f64 = self
            .registers
            .iter()
            .map(|&r| 2f64.powi(-i32::from(r)))
            .sum();
        let raw = alpha * m * m / sum;
        let zeros = self.registers.iter().filter(|&&r| r == 0).count() as f64;
        if raw <= 2.5 * m && zeros > 0.0 {
            return m * (m / zeros).ln();
        }
        let two64 = 18446744073709551616.0f64;
        if raw > two64 / 30.0 && raw < two64 {
            return -two64 * (1.0 - raw / two64).ln();
        }
        raw
    }
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        let ok = self.precision == other.precision && self.seed == other.seed;
        ensure(ok, "incompatible")?;
        for (a, b) in self.registers.iter_mut().zip(&other.registers) {
            *a = (*a).max(*b);
        }
        Ok(())
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(13 + self.registers.len());
        out.extend_from_slice(b"CHL1");
        out.push(self.precision);
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.registers);
        out
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure(bytes.len() <= MAX_INPUT_BYTES, "byte cap")?;
        if bytes.len() < 13 {
            return Err(at_err("truncated HLL header", bytes.len()));
        }
        if &bytes[0..4] != b"CHL1" {
            return Err(at_err("bad HLL magic", 0));
        }
        let seed = u64::from_le_bytes(bytes[5..13].try_into().unwrap());
        let mut hll = Self::new(bytes[4])?;
        hll.seed = seed;
        if bytes.len() != 13 + hll.registers.len() {
            let off = bytes.len().min(13 + hll.registers.len());
            return Err(at_err("HLL length mismatch", off));
        }
        let max_rho = 64 - hll.precision + 1;
        if let Some(pos) = bytes[13..].iter().position(|&r| r > max_rho) {
            return Err(at_err("HLL register range", 13 + pos));
        }
        hll.registers.copy_from_slice(&bytes[13..]);
        Ok(hll)
    }
}
pub struct MinHash {
    signature: Vec<u64>,
    seed: u64,
}
impl MinHash {
    pub fn from_shingles(shingles: &[String], k: usize, seed: u64) -> Result<Self> {
        ensure(capped(k, 1024), "k")?;
        ensure(!shingles.is_empty(), "empty shingles")?;
        ensure(shingles.len() <= MAX_ITEMS, "shingles cap")?;
        // Product budget (proof24): every shingle is hashed
        // once per signature slot, so shingles x k is the
        // real work; the independent caps allowed 1M x 1024.
        // 16M hash ops keeps e.g. 50k shingles x k=128 legal.
        ensure(
            shingles
                .len()
                .checked_mul(k)
                .is_some_and(|work| work <= 16_000_000),
            "minhash work budget",
        )?;
        // Byte work too (proof25): hashing is bytes x k, so
        // one 1 MiB shingle at k=1024 hashed ~1 GiB inside
        // the shingle-count budget.
        let shingle_bytes: usize = shingles.iter().map(|s| s.len()).sum();
        ensure(
            shingle_bytes
                .checked_mul(k)
                .is_some_and(|work| work <= 64_000_000),
            "minhash byte work budget",
        )?;
        let mut signature = vec![u64::MAX; k];
        for shingle in shingles {
            ensure(shingle.len() <= MAX_INPUT_BYTES, "byte cap")?;
            for (i, slot) in signature.iter_mut().enumerate() {
                let h = hash_bytes(shingle.as_bytes(), seed ^ (i as u64).wrapping_mul(PHI));
                *slot = (*slot).min(h);
            }
        }
        Ok(Self { signature, seed })
    }
    pub fn from_text(text: &str, k: usize, seed: u64, shingle_words: usize) -> Result<Self> {
        ensure(capped(shingle_words, 16), "shingle size")?;
        let tokens = tokenize_words(text)?;
        ensure(!tokens.is_empty(), "no tokens")?;
        let shingles: Vec<String> = if tokens.len() <= shingle_words {
            vec![tokens.join(" ")]
        } else {
            tokens.windows(shingle_words).map(|w| w.join(" ")).collect()
        };
        Self::from_shingles(&shingles, k, seed)
    }
    pub fn jaccard(&self, other: &Self) -> Result<f64> {
        let ok = self.signature.len() == other.signature.len();
        ensure(ok && self.seed == other.seed, "incompatible")?;
        let mut equal = 0;
        for (a, b) in self.signature.iter().zip(&other.signature) {
            if a == b {
                equal += 1;
            }
        }
        Ok(equal as f64 / self.signature.len() as f64)
    }
    pub fn band_hashes(&self, bands: usize, rows: usize) -> Result<Vec<u64>> {
        let ok = bands > 0 && bands.checked_mul(rows) == Some(self.signature.len());
        ensure(ok, "bands*rows")?;
        let mut out = Vec::new();
        for b in 0..bands {
            let mut h = self.seed ^ b as u64;
            for v in &self.signature[b * rows..(b + 1) * rows] {
                h = splitmix_finalizer(h ^ v);
            }
            out.push(h);
        }
        Ok(out)
    }
}
pub fn lsh_candidate_pairs(sigs: &[MinHash], bands: usize, rows: usize) -> Result<Vec<Pair>> {
    ensure(sigs.len() <= 5000, "signatures cap")?;
    if let Some(first) = sigs.first() {
        let ok = sigs
            .iter()
            .all(|s| s.signature.len() == first.signature.len() && s.seed == first.seed);
        ensure(ok, "incompatible")?;
    }
    let mut buckets: HashMap<(usize, u64), Vec<usize>> = HashMap::new();
    // Cumulative bucket-pair work budget (proof24): charge
    // each bucket insertion the pairs it creates (current
    // bucket size), so bands x identical-bucket pairs is
    // refused before the quadratic pair-insertion loop,
    // while sparse inputs (small buckets) stay legal.
    let mut pair_work = 0usize;
    for (idx, sig) in sigs.iter().enumerate() {
        for (band, hash) in sig.band_hashes(bands, rows)?.into_iter().enumerate() {
            let bucket = buckets.entry((band, hash)).or_default();
            pair_work = pair_work.saturating_add(bucket.len());
            ensure(pair_work <= 4_000_000, "lsh pair work budget")?;
            bucket.push(idx);
        }
    }
    let mut pairs: HashSet<Pair> = HashSet::new();
    for members in buckets.values() {
        for a in 0..members.len() {
            for b in a + 1..members.len() {
                pairs.insert((members[a], members[b]));
                ensure(pairs.len() <= MAX_ITEMS, "pairs cap")?;
            }
        }
    }
    let mut out: Vec<Pair> = pairs.into_iter().collect();
    out.sort_unstable();
    Ok(out)
}
pub fn simhash_weighted(features: &[(&str, f64)], seed: u64) -> Result<u64> {
    ensure(!features.is_empty(), "empty features")?;
    ensure(features.len() <= MAX_ITEMS, "features cap")?;
    // Total feature bytes (proof25): per-feature caps let
    // refs to one large string hash terabytes.
    let feature_bytes: usize = features.iter().map(|(f, _)| f.len()).sum();
    ensure(feature_bytes <= 16_000_000, "simhash byte budget")?;
    let mut votes = [0.0f64; 64];
    for (feature, weight) in features {
        ensure(feature.len() <= MAX_INPUT_BYTES, "byte cap")?;
        ensure(weight.is_finite() && *weight != 0.0, "weight")?;
        let h = hash_bytes(feature.as_bytes(), seed);
        for (bit, vote) in votes.iter_mut().enumerate() {
            *vote += if h >> bit & 1 == 1 { *weight } else { -*weight };
        }
    }
    let mut out = 0u64;
    for (bit, v) in votes.iter().enumerate() {
        if *v > 0.0 {
            out |= 1u64 << bit;
        }
    }
    Ok(out)
}
pub fn simhash_text(text: &str, seed: u64) -> Result<u64> {
    let tokens = tokenize_words(text)?;
    ensure(!tokens.is_empty(), "no tokens")?;
    let mut freq: HashMap<&str, f64> = HashMap::new();
    for t in &tokens {
        *freq.entry(t.as_str()).or_insert(0.0) += 1.0;
    }
    let mut features: Vec<(&str, f64)> = freq.into_iter().collect();
    features.sort_by(|a, b| a.0.cmp(b.0));
    simhash_weighted(&features, seed)
}
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}
pub fn is_near_duplicate(a: u64, b: u64, max_distance: u32) -> Result<bool> {
    ensure(max_distance <= 64, "max_distance")?;
    Ok(hamming_distance(a, b) <= max_distance)
}
pub struct ReservoirSampler<T> {
    capacity: usize,
    reservoir: Vec<T>,
    seen: u64,
    rng: SeededRng,
}
impl<T> ReservoirSampler<T> {
    pub fn new(capacity: usize, seed: u64) -> Result<Self> {
        ensure(capped(capacity, 100000), "capacity")?;
        Ok(Self {
            capacity,
            reservoir: Vec::new(),
            seen: 0,
            rng: SeededRng::new(seed),
        })
    }
    pub fn push(&mut self, item: T) {
        self.seen = self.seen.saturating_add(1);
        if self.reservoir.len() < self.capacity {
            self.reservoir.push(item);
        } else {
            let j = self.rng.next_below(self.seen as usize);
            if j < self.capacity {
                self.reservoir[j] = item;
            }
        }
    }
    pub fn sample(&self) -> &[T] {
        &self.reservoir
    }
}
pub fn reservoir_sample<T: Clone>(items: &[T], k: usize, seed: u64) -> Result<Vec<T>> {
    ensure(items.len() <= MAX_ITEMS, "items cap")?;
    let mut sampler = ReservoirSampler::new(k, seed)?;
    for item in items {
        sampler.push(item.clone());
    }
    Ok(sampler.sample().to_vec())
}
pub struct WeightedReservoirSampler<T> {
    capacity: usize,
    entries: Vec<(f64, T)>,
    rng: SeededRng,
}
impl<T> WeightedReservoirSampler<T> {
    pub fn new(capacity: usize, seed: u64) -> Result<Self> {
        ensure(capped(capacity, 100000), "capacity")?;
        Ok(Self {
            capacity,
            entries: Vec::new(),
            rng: SeededRng::new(seed),
        })
    }
    pub fn push(&mut self, item: T, weight: f64) -> Result<()> {
        ensure(weight.is_finite() && weight > 0.0, "weight")?;
        // Log-key form of A-ES (proof25): u^(1/w) collapsed
        // to 0 at tiny weights and to 1 at huge weights, so
        // ties kept the first items regardless of weight.
        // ln(u)/w keeps the same ordering without collapse.
        let key = (1.0 - self.rng.next_f64()).ln() / weight;
        // `entries` is a binary min-heap by key (proof15:
        // scanning for the minimum per push was quadratic
        // in capacity — 60k pushes over a 20k reservoir
        // took ~18 s). Same A-ES selection: keep the
        // `capacity` largest keys, ties keep the incumbent.
        if self.entries.len() < self.capacity {
            self.entries.push((key, item));
            let mut idx = self.entries.len() - 1;
            while idx > 0 {
                let parent = (idx - 1) / 2;
                if self.entries[idx].0 < self.entries[parent].0 {
                    self.entries.swap(idx, parent);
                    idx = parent;
                } else {
                    break;
                }
            }
        } else if key > self.entries[0].0 {
            self.entries[0] = (key, item);
            let mut idx = 0usize;
            loop {
                let left = idx * 2 + 1;
                let right = left + 1;
                let mut smallest = idx;
                if left < self.entries.len() && self.entries[left].0 < self.entries[smallest].0 {
                    smallest = left;
                }
                if right < self.entries.len() && self.entries[right].0 < self.entries[smallest].0 {
                    smallest = right;
                }
                if smallest == idx {
                    break;
                }
                self.entries.swap(idx, smallest);
                idx = smallest;
            }
        }
        Ok(())
    }
    pub fn sample(&self) -> Vec<&T> {
        let mut refs: Vec<&(f64, T)> = self.entries.iter().collect();
        refs.sort_by(|a, b| b.0.total_cmp(&a.0));
        refs.into_iter().map(|(_, item)| item).collect()
    }
}
pub fn weighted_sample<T: Clone>(items: &[T], wts: &[f64], k: usize, seed: u64) -> Result<Vec<T>> {
    ensure(items.len() == wts.len(), "length mismatch")?;
    ensure(items.len() <= MAX_ITEMS, "items cap")?;
    let mut sampler = WeightedReservoirSampler::new(k, seed)?;
    for (item, &w) in items.iter().zip(wts) {
        sampler.push(item.clone(), w)?;
    }
    Ok(sampler.sample().into_iter().cloned().collect())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn weather() -> Hmm {
        Hmm::new(
            vec![0.6, 0.4],
            vec![vec![0.7, 0.3], vec![0.4, 0.6]],
            vec![vec![0.6, 0.3, 0.1], vec![0.1, 0.4, 0.5]],
        )
        .unwrap()
    }
    fn markov(order: usize, text: &str) -> MarkovChain {
        let mut m = MarkovChain::new(order, 0.1).unwrap();
        m.train_text(text).unwrap();
        m
    }
    #[test]
    fn rng_and_hash_deterministic() {
        let (mut a, mut b, mut c) = (SeededRng::new(42), SeededRng::new(42), SeededRng::new(43));
        let sa: Vec<u64> = (0..16).map(|_| a.next_u64()).collect();
        assert_eq!(sa, (0..16).map(|_| b.next_u64()).collect::<Vec<_>>());
        assert_ne!(sa, (0..16).map(|_| c.next_u64()).collect::<Vec<_>>());
        assert!((0..1000).all(|_| (0.0..1.0).contains(&a.next_f64())));
        assert!((0..1000).all(|_| a.next_below(10) < 10) && a.next_below(0) == 0);
        assert_ne!(hash_bytes(b"hello", 1), hash_bytes(b"hello", 2));
    }
    #[test]
    fn tokenize_error_and_oversized() {
        let toks = tokenize_words("Café, NAÏVE! foo_bar 42.").unwrap();
        assert_eq!(toks, vec!["café", "naïve", "foo_bar", "42"]);
        assert!(tokenize_words(&"a ".repeat(MAX_INPUT_BYTES)).is_err());
        assert_eq!(Leap22ModelsError::new("boom").to_string(), "boom");
        assert_eq!(at_err("bad", 9).to_string(), "bad (at byte offset 9)");
    }
    #[test]
    fn markov_generate_deterministic_limits() {
        let m = markov(2, "the cat sat on the mat the cat ran to the dog");
        let a = m.generate(123, 20).unwrap();
        assert_eq!(a, m.generate(123, 20).unwrap());
        assert!(a.len() <= 20 && m.generate(5, 0).unwrap().is_empty());
        assert!(m.generate(5, MAX_SEQ_LEN + 1).is_err());
        assert!(!m.generate(5, 10).unwrap().iter().any(|t| t == "</s>"));
    }
    #[test]
    fn markov_perplexity_and_unseen() {
        let corpus = "the quick brown fox jumps over the lazy dog ".repeat(20);
        let m = markov(2, &corpus);
        let inside = m.perplexity_text("the quick brown fox jumps").unwrap();
        assert!(inside < m.perplexity_text("quantum chromodynamics").unwrap());
        let ll = m.log_probability_tokens(&["the", "zzzqqq", "fox"]).unwrap();
        assert!(ll.is_finite() && ll < 0.0);
        assert!(m
            .top_next(&["the"], 100)
            .iter()
            .any(|(t, p)| t == "<unk>" && *p > 0.0));
    }
    #[test]
    fn markov_top_next_and_context() {
        let m = markov(1, "the cat sat the cat ran the dog slept");
        let top = m.top_next(&["the"], 3);
        assert!(top[0].1 >= top[1].1 && top[1].1 >= top[2].1);
        let all = m.top_next(&["the"], 10_000);
        let sum: f64 = all.iter().map(|(_, p)| p).sum();
        assert!((sum - 1.0).abs() < 1e-9 && all.iter().all(|(t, _)| t != "<s>"));
        assert_eq!(m.top_next(&["zzz", "the"], 1), m.top_next(&["the"], 1));
    }
    #[test]
    fn markov_invalid_and_over_cap() {
        assert!(MarkovChain::new(0, 0.1).is_err());
        assert!(MarkovChain::new(8 + 1, 0.1).is_err());
        assert!(MarkovChain::new(1, 0.0).is_err() && MarkovChain::new(1, f64::NAN).is_err());
        assert!(MarkovChain::new(1, f64::INFINITY).is_err());
        let mut m = MarkovChain::new(1, 0.1).unwrap();
        assert!(m.train_text("").is_err() && m.train_tokens(&[]).is_err());
        assert!(m.generate(1, 5).is_err() && m.perplexity_text("").is_err());
        assert!(m.train_tokens(&vec!["x"; MAX_TOKENS + 1]).is_err());
        assert_eq!(m.trained_tokens, 0);
    }
    #[test]
    fn markov_char_model() {
        let mut m = MarkovChain::new_char(2, 0.05).unwrap();
        m.train_text(&"abababababab".repeat(10)).unwrap();
        let a = m.generate(9, 30).unwrap().concat();
        assert_eq!(a, m.generate(9, 30).unwrap().concat());
        assert!(a.chars().all(|c| c == 'a' || c == 'b'), "{a}");
        assert!(m.perplexity_text("ababab").unwrap() < m.perplexity_text("zzzz").unwrap());
    }
    #[test]
    fn markov_generic_tokens_multibyte() {
        let mut g = MarkovChain::new(1, 0.1).unwrap();
        g.train_tokens(&["X-1", "Y-2", "X-1"]).unwrap();
        g.train_text("café naïve café résumé").unwrap();
        assert_eq!(g.trained_tokens, 7);
        assert!(g.perplexity_text("café naïve").unwrap().is_finite());
    }
    #[test]
    fn hmm_viterbi_forward_backward() {
        let h = weather();
        let (path, logp) = h.viterbi(&[0, 1, 2]).unwrap();
        assert_eq!(path, vec![0, 1, 1]);
        assert!(logp <= h.forward(&[0, 1, 2]).unwrap().1 + 1e-12);
        let obs = [0, 1, 2, 0, 2];
        let (_, ll) = h.forward(&obs).unwrap();
        let beta = h.backward(&obs).unwrap();
        let mut terms = Vec::new();
        for i in 0..2 {
            terms.push(h.initial[i].ln() + h.emission[i][obs[0]].ln() + beta[0][i]);
        }
        assert!((logsumexp(&terms) - ll).abs() < 1e-9 && ll.is_finite());
    }
    #[test]
    fn hmm_posterior() {
        let post = weather().posterior(&[2, 2, 2]).unwrap();
        for row in &post {
            assert!((row.iter().sum::<f64>() - 1.0).abs() < 1e-9);
            assert!(row.iter().all(|p| (0.0..=1.0).contains(p)));
        }
        assert!(post[0][1] > post[0][0], "cleaning suggests rain");
    }
    #[test]
    fn hmm_sample_and_random() {
        let h = weather();
        let (s1, o1) = h.sample(77, 100).unwrap();
        assert_eq!((s1.clone(), o1.clone()), h.sample(77, 100).unwrap());
        assert!(s1.iter().all(|&s| s < 2) && o1.iter().all(|&o| o < 3));
        let r = Hmm::random(4, 5, 3).unwrap();
        assert_eq!((r.initial.len(), r.emission[0].len()), (4, 5));
        for row in r.transition.iter().chain(&r.emission) {
            assert!((row.iter().sum::<f64>() - 1.0).abs() < 1e-12);
        }
    }
    #[test]
    fn hmm_invalid_and_empty() {
        let t = vec![vec![0.5, 0.5], vec![0.5, 0.5]];
        assert!(Hmm::new(vec![0.9, 0.9], t.clone(), t.clone()).is_err());
        assert!(Hmm::new(vec![f64::NAN, 1.0], t.clone(), t.clone()).is_err());
        assert!(Hmm::new(vec![1.1, -0.1], t.clone(), t.clone()).is_err());
        assert!(Hmm::new(vec![0.5, 0.5], vec![vec![1.0]], t.clone()).is_err());
        assert!(Hmm::new(vec![], vec![], vec![]).is_err());
        assert!(Hmm::random(64 + 1, 2, 0).is_err());
        assert!(Hmm::random(2, 256 + 1, 0).is_err());
        let h = weather();
        assert_eq!(h.forward(&[]).unwrap().1, 0.0);
        assert_eq!(h.viterbi(&[]).unwrap(), (Vec::new(), 0.0));
        assert!(h.posterior(&[]).unwrap().is_empty() && h.forward(&[3]).is_err());
        assert!(h.viterbi(&vec![0; MAX_SEQ_LEN + 1]).is_err());
    }
    #[test]
    fn hmm_baum_welch_improves() {
        let truth = weather();
        let mut seqs = Vec::new();
        for seed in 0..40u64 {
            seqs.push(truth.sample(seed, 30).unwrap().1);
        }
        let mut h = Hmm::random(2, 3, 999).unwrap();
        let report = h.baum_welch(&seqs, 50, 1e-7).unwrap();
        let hist = &report.log_likelihood_history;
        assert!(hist.len() >= 2 && hist.last().unwrap() > hist.first().unwrap());
        assert!(hist.windows(2).all(|w| w[1] >= w[0] - 1e-6), "{hist:?}");
        assert!((1..=50).contains(&report.iterations));
        for row in h.transition.iter().chain(&h.emission) {
            assert!((row.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        }
    }
    #[test]
    fn hmm_baum_welch_rejects() {
        let mut h = weather();
        assert!(h.baum_welch(&[], 10, 1e-6).is_err());
        assert!(h.baum_welch(&[vec![0, 1]], 0, 1e-6).is_err());
        assert!(h.baum_welch(&[vec![0, 1]], 201, 1e-6).is_err());
        assert!(h.baum_welch(&[vec![0, 1]], 10, f64::NAN).is_err());
        assert!(h.baum_welch(&[vec![0, 1]], 10, -1.0).is_err());
        assert!(h.baum_welch(&[vec![]], 10, 1e-6).is_err());
        assert!(h.baum_welch(&[vec![9]], 10, 1e-6).is_err());
        let eye = vec![vec![1.0, 0.0], vec![0.0, 1.0]];
        let mut det = Hmm::new(vec![1.0, 0.0], eye.clone(), eye).unwrap();
        assert!(det.baum_welch(&[vec![1]], 5, 1e-6).is_err());
    }
    #[test]
    fn bloom_no_false_negatives_fp_sizing() {
        let mut bf = BloomFilter::new(1000, 0.01).unwrap();
        assert!((9000..=10_000).contains(&bf.m) && (5..=9).contains(&bf.k));
        (0..1000).for_each(|i| bf.insert_str(&format!("item-{i}")));
        assert!((0..1000).all(|i| bf.contains_str(&format!("item-{i}"))));
        let mut fp = 0;
        for i in 0..10_000 {
            if bf.contains_str(&format!("absent-{i}")) {
                fp += 1;
            }
        }
        assert!(fp < 300, "false positives {fp}/10000, expected ~100");
        assert!((800.0..=1200.0).contains(&bf.estimated_count()));
    }
    #[test]
    fn bloom_union_intersection() {
        let mut a = BloomFilter::new(100, 0.01).unwrap();
        a.seed = 5;
        let mut b = BloomFilter::new(100, 0.01).unwrap();
        b.seed = 5;
        a.insert_str("apple");
        b.insert_str("banana");
        let u = a.union(&b).unwrap();
        assert!(u.contains_str("apple") && u.contains_str("banana"));
        assert!(a.intersection(&u).unwrap().contains_str("apple"));
        assert!(a.union(&BloomFilter::new(100, 0.01).unwrap()).is_err());
        assert!(a
            .intersection(&BloomFilter::new(200, 0.01).unwrap())
            .is_err());
    }
    #[test]
    fn bloom_serialization_corruption() {
        let mut bf = BloomFilter::new(500, 0.001).unwrap();
        bf.seed = 42;
        (0..200).for_each(|i| bf.insert_str(&format!("k{i}")));
        let bytes = bf.to_bytes();
        assert_eq!(BloomFilter::from_bytes(&bytes).unwrap(), bf);
        assert!(BloomFilter::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(BloomFilter::from_bytes(&[]).is_err());
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert_eq!(BloomFilter::from_bytes(&bad).unwrap_err().offset, Some(0));
        let mut extra = bytes;
        extra.push(0);
        assert!(BloomFilter::from_bytes(&extra).is_err());
        let mut crafted = BloomFilter::with_params(10, 3, 0).unwrap().to_bytes();
        *crafted.last_mut().unwrap() = 0xFF;
        assert!(BloomFilter::from_bytes(&crafted).is_err());
    }
    #[test]
    fn bloom_absurd_params() {
        assert!(BloomFilter::new(0, 0.01).is_err() && BloomFilter::new(100, 0.0).is_err());
        assert!(BloomFilter::new(100, 1.0).is_err() && BloomFilter::new(100, f64::NAN).is_err());
        assert!(BloomFilter::new(usize::MAX, 0.01).is_err());
        assert!(BloomFilter::new(10_000_000, 1e-9).is_err());
        assert!(BloomFilter::with_params(0, 3, 0).is_err());
        assert!(BloomFilter::with_params(100, 0, 0).is_err());
        assert!(BloomFilter::with_params(16_777_216 + 1, 3, 0).is_err());
        assert!(BloomFilter::with_params(100, 32 + 1, 0).is_err());
    }
    #[test]
    fn counting_bloom_insert_remove_saturate() {
        let mut cf = CountingBloomFilter::with_params(9586, 7, 1).unwrap();
        assert!(!cf.contains_str("ghost") && !cf.remove_str("ghost"));
        cf.insert_str("a");
        cf.insert_str("a");
        cf.insert_str("b");
        assert!(cf.remove_str("a") && cf.contains_str("a"));
        assert!(cf.remove_str("a") && !cf.contains_str("a") && cf.contains_str("b"));
        let mut hot = CountingBloomFilter::with_params(1024, 3, 0).unwrap();
        (0..70_000).for_each(|_| hot.insert_str("hot"));
        assert!(hot.remove_str("hot") && hot.contains_str("hot"));
        assert!(CountingBloomFilter::with_params(0, 3, 0).is_err());
    }
    #[test]
    fn cms_close_sizing_merge() {
        let mut cms = CountMinSketch::new(2048, 5, 3).unwrap();
        cms.add_str("heavy", 500);
        (0..200).for_each(|i| cms.add_str(&format!("light-{i}"), 1));
        assert!((500..=560).contains(&cms.estimate_str("heavy")));
        assert!(cms.estimate_str("light-7") >= 1);
        cms.add_str("heavy", 10);
        assert!(cms.estimate_str("heavy") >= 510);
        let sized = CountMinSketch::with_epsilon_delta(0.001, 0.01, 0).unwrap();
        assert_eq!((sized.width, sized.depth), (2719, 5));
        let mut a = CountMinSketch::new(256, 4, 9).unwrap();
        let mut b = CountMinSketch::new(256, 4, 9).unwrap();
        a.add_str("x", 1);
        b.add_str("x", 1);
        b.add_str("y", 1);
        a.merge(&b).unwrap();
        assert!(a.estimate_str("x") >= 2 && a.estimate_str("y") >= 1);
        assert!(a.merge(&CountMinSketch::new(128, 4, 9).unwrap()).is_err());
    }
    #[test]
    fn cms_absurd_params() {
        assert!(CountMinSketch::new(0, 3, 0).is_err());
        assert!(CountMinSketch::new(10, 0, 0).is_err());
        assert!(CountMinSketch::new(MAX_ITEMS, 32, 0).is_err());
        assert!(CountMinSketch::with_epsilon_delta(0.0, 0.1, 0).is_err());
        assert!(CountMinSketch::with_epsilon_delta(0.1, 1.0, 0).is_err());
        assert!(CountMinSketch::with_epsilon_delta(f64::NAN, 0.1, 0).is_err());
        assert!(CountMinSketch::with_epsilon_delta(1e-12, 0.1, 0).is_err());
    }
    #[test]
    fn hll_estimate_10k() {
        let mut hll = HyperLogLog::new(14).unwrap();
        (0..10_000).for_each(|i| hll.add_str(&format!("user-{i}")));
        let est = hll.estimate();
        assert!((9_500.0..=10_500.0).contains(&est), "estimate {est}");
        (0..10_000).for_each(|i| hll.add_str(&format!("user-{i}")));
        assert!((hll.estimate() - est).abs() < 1.0);
    }
    #[test]
    fn hll_small_merge() {
        let mut hll = HyperLogLog::new(12).unwrap();
        (0..10).for_each(|i| hll.add_str(&format!("s{i}")));
        assert!((5.0..=15.0).contains(&hll.estimate()));
        let mut other = HyperLogLog::new(12).unwrap();
        (10..1010).for_each(|i| other.add_str(&format!("s{i}")));
        hll.merge(&other).unwrap();
        assert!((900.0..=1150.0).contains(&hll.estimate()));
        assert!(hll.merge(&HyperLogLog::new(13).unwrap()).is_err());
        let mut seeded = HyperLogLog::new(12).unwrap();
        seeded.seed = 1;
        assert!(hll.merge(&seeded).is_err());
    }
    #[test]
    fn hll_serialization_validation() {
        let mut hll = HyperLogLog::new(10).unwrap();
        hll.seed = 7;
        (0..500).for_each(|i| hll.add_bytes(format!("b{i}").as_bytes()));
        let bytes = hll.to_bytes();
        assert_eq!(HyperLogLog::from_bytes(&bytes).unwrap(), hll);
        assert!(HyperLogLog::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(HyperLogLog::from_bytes(b"XXXX").is_err());
        let mut corrupt = bytes;
        corrupt[20] = 200;
        assert!(HyperLogLog::from_bytes(&corrupt).is_err());
        assert!(HyperLogLog::new(3).is_err() && HyperLogLog::new(19).is_err());
        assert_eq!(HyperLogLog::new(18).unwrap().registers.len(), 262_144);
    }
    #[test]
    fn minhash_jaccard() {
        let a: Vec<String> = (0..200).map(|i| format!("s{i}")).collect();
        let b: Vec<String> = (100..300).map(|i| format!("s{i}")).collect();
        let ma = MinHash::from_shingles(&a, 256, 11).unwrap();
        let mb = MinHash::from_shingles(&b, 256, 11).unwrap();
        assert!((ma.jaccard(&mb).unwrap() - 1.0 / 3.0).abs() < 0.12);
        assert_eq!(ma.jaccard(&ma).unwrap(), 1.0);
        let d: Vec<String> = (1000..1200).map(|i| format!("s{i}")).collect();
        let md = MinHash::from_shingles(&d, 256, 11).unwrap();
        assert!(ma.jaccard(&md).unwrap() < 0.05);
    }
    #[test]
    fn minhash_text_validation() {
        let text = "the quick brown fox jumps over the lazy dog near the river";
        let a = MinHash::from_text(text, 128, 0, 3).unwrap();
        let same = MinHash::from_text(text, 128, 0, 3).unwrap();
        assert_eq!(a.jaccard(&same).unwrap(), 1.0);
        assert!(MinHash::from_text("", 128, 0, 3).is_err());
        assert!(MinHash::from_text(text, 0, 0, 3).is_err());
        assert!(MinHash::from_text(text, 1024 + 1, 0, 3).is_err());
        assert!(MinHash::from_text(text, 128, 0, 0).is_err());
        assert!(MinHash::from_shingles(&[], 128, 0).is_err());
        assert!(a
            .jaccard(&MinHash::from_text(text, 128, 1, 3).unwrap())
            .is_err());
        assert!(MinHash::from_text("hello world", 64, 0, 5).is_ok());
    }
    #[test]
    fn lsh_candidate_pairs_test() {
        let doc = "alpha beta gamma delta epsilon zeta eta theta iota kappa";
        let other = "one two three four five six seven eight nine ten";
        let sigs = vec![
            MinHash::from_text(doc, 128, 4, 2).unwrap(),
            MinHash::from_text(doc, 128, 4, 2).unwrap(),
            MinHash::from_text(other, 128, 4, 2).unwrap(),
        ];
        assert_eq!(sigs[0].band_hashes(16, 8).unwrap().len(), 16);
        assert!(sigs[0].band_hashes(15, 8).is_err());
        assert_eq!(lsh_candidate_pairs(&sigs, 16, 8).unwrap(), vec![(0, 1)]);
    }
    #[test]
    fn simhash_near_duplicate() {
        let base = "the committee approved the new budget for road repairs \
            and bridge maintenance across the northern district this year";
        let near = "the committee approved the new budget for road repairs \
            and bridge maintenance across the northern district this month";
        let far = "photosynthesis converts sunlight water and carbon dioxide \
            into oxygen and glucose inside plant chloroplasts";
        let a = simhash_text(base, 0).unwrap();
        let b = simhash_text(near, 0).unwrap();
        let c = simhash_text(far, 0).unwrap();
        assert_eq!(hamming_distance(a, a), 0);
        assert!(hamming_distance(a, b) < hamming_distance(a, c));
        assert!(hamming_distance(a, b) <= 10);
        assert!(is_near_duplicate(a, a, 3).unwrap());
        assert!(!is_near_duplicate(a, c, 3).unwrap());
    }
    #[test]
    fn simhash_validation() {
        assert!(simhash_text("", 0).is_err() && simhash_weighted(&[], 0).is_err());
        assert!(simhash_weighted(&[("x", f64::NAN)], 0).is_err());
        assert!(simhash_weighted(&[("x", 0.0)], 0).is_err());
        assert!(is_near_duplicate(0, 0, 65).is_err());
        let w = simhash_weighted(&[("alpha", 2.0), ("beta", 1.0)], 5).unwrap();
        assert_eq!(
            w,
            simhash_weighted(&[("alpha", 2.0), ("beta", 1.0)], 5).unwrap()
        );
    }
    #[test]
    fn reservoir_uniform() {
        let items: Vec<i32> = (0..1000).collect();
        let a = reservoir_sample(&items, 50, 42).unwrap();
        assert_eq!(a, reservoir_sample(&items, 50, 42).unwrap());
        assert_ne!(a, reservoir_sample(&items, 50, 43).unwrap());
        assert_eq!(a.iter().copied().collect::<HashSet<_>>().len(), 50);
        assert!(a.iter().all(|x| items.contains(x)));
    }
    #[test]
    fn reservoir_edge_cases() {
        let small: Vec<i32> = (0..10).collect();
        assert_eq!(reservoir_sample(&small, 25, 1).unwrap(), small);
        assert!(reservoir_sample(&small, 0, 1).is_err());
        assert!(reservoir_sample(&small, 100000 + 1, 1).is_err());
        let mut s = ReservoirSampler::new(3, 2).unwrap();
        (0..100).for_each(|i| s.push(i));
        assert_eq!(s.sample().len(), 3);
    }
    #[test]
    fn weighted_reservoir_heavy_and_validation() {
        let items: Vec<i32> = (0..100).collect();
        let mut weights = vec![1e-9; 100];
        weights[42] = 1e9;
        let a = weighted_sample(&items, &weights, 5, 8).unwrap();
        assert_eq!(a, weighted_sample(&items, &weights, 5, 8).unwrap());
        assert!(a.contains(&42), "heavy item must be sampled: {a:?}");
        assert_eq!(a.iter().copied().collect::<HashSet<_>>().len(), 5);
        let few = vec![1, 2, 3];
        assert!(weighted_sample(&few, &[1.0, 1.0], 2, 0).is_err());
        assert!(weighted_sample(&few, &[1.0, -1.0, 1.0], 2, 0).is_err());
        assert!(weighted_sample(&few, &[1.0, f64::NAN, 1.0], 2, 0).is_err());
        assert!(weighted_sample(&few, &[1.0, 0.0, 1.0], 2, 0).is_err());
        let mut s = WeightedReservoirSampler::new(2, 0).unwrap();
        s.push("a", 1.0).unwrap();
        assert!(s.push("b", f64::INFINITY).is_err());
        assert_eq!(s.sample(), vec![&"a"]);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_markov_reserved_tokens_refused() {
        let mut chain = MarkovChain::new(1, 0.1).unwrap();
        assert!(chain.train_tokens(&["<s>"]).is_err());
        chain.train_tokens(&["hello", "world"]).unwrap();
        assert!(chain.log_probability_tokens(&["<s>"]).is_err());
        assert!(chain
            .log_probability_tokens(&["hello"])
            .unwrap()
            .is_finite());
    }
}
