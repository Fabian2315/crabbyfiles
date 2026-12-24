//! Phonetic + keyboard-aware spell depth (Leap-12).
//!
//! `spell.rs` suggests by Damerau edit distance alone, which
//! ranks `fone`→`fine` above `fone`→`phone` and knows nothing
//! about fat-finger keyboard slips or word families. This
//! module adds the classic complementary signals as pure logic:
//!
//! - [`soundex`]: American Soundex code (4 chars).
//! - [`nysiis_lite`]: a documented subset of NYSIIS.
//! - [`metaphone_lite`]: a documented subset of Metaphone
//!   (initial-letter rules, soft C/G, PH→F, silent letters…).
//!   Both "-lite" encoders state their simplifications; they
//!   are ranking signals, not claimed-complete implementations.
//! - [`keyboard_distance`]: edit distance where substituting a
//!   QWERTY neighbour costs less than a distant key, and
//!   transposition is cheap — the typo model of a real typist.
//! - [`stem_lite`]: Porter-style suffix stripping (steps 1a/1b/
//!   1c + common derivational suffixes), so `running`/`runs`/
//!   `runner` share a family key.
//! - [`affix_variants`]: generate plausible inflections of a
//!   stem (plural, past, gerund, comparative…) and
//!   [`strip_affixes`] the inverse, for dictionary expansion.
//! - [`rank_suggestions`]: combine edit distance, phonetic
//!   equality (any encoder), keyboard distance, prefix bonus
//!   and stem-family match into one scored ranking with the
//!   reasons attached ([`Suggestion::reasons`]) — explainable,
//!   never a bare number.
//!
//! Hostile-input rules: word/dictionary sizes capped, all
//! encoders total on any Unicode input (non-ASCII letters are
//! folded/skipped, never panic), checked arithmetic.

/// Cap on chars in one word processed.
pub const MAX_WORD_CHARS: usize = 64;
/// Cap on dictionary words ranked in one call.
pub const MAX_RANK_WORDS: usize = 200_000;
/// Cap on suggestions returned.
pub const MAX_RANKED: usize = 20;

fn ascii_letters(word: &str) -> Vec<char> {
    word.chars()
        .take(MAX_WORD_CHARS)
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// American Soundex: first letter + 3 digits, zero-padded.
/// Empty/non-letter input yields `"0000"`.
pub fn soundex(word: &str) -> String {
    let letters = ascii_letters(word);
    let Some(&first) = letters.first() else {
        return "0000".to_string();
    };
    fn code(c: char) -> Option<char> {
        match c {
            'B' | 'F' | 'P' | 'V' => Some('1'),
            'C' | 'G' | 'J' | 'K' | 'Q' | 'S' | 'X' | 'Z' => Some('2'),
            'D' | 'T' => Some('3'),
            'L' => Some('4'),
            'M' | 'N' => Some('5'),
            'R' => Some('6'),
            _ => None,
        }
    }
    let mut out = String::with_capacity(4);
    out.push(first);
    let mut prev = code(first);
    for &c in &letters[1..] {
        if out.len() == 4 {
            break;
        }
        if c == 'H' || c == 'W' {
            continue; // transparent: do not reset prev
        }
        let cur = code(c);
        if cur.is_some() && cur != prev {
            out.push(cur.expect("checked"));
        }
        prev = cur;
    }
    while out.len() < 4 {
        out.push('0');
    }
    out
}

/// NYSIIS-lite: initial transformations (MAC→MCC, KN/GN/PN→N,
/// K→C, PF/PH→FF, SCH→SSS), terminal transformations, the main
/// letter rules (PH→FF, H/W transparency, Q→G, Z→S, M→N,
/// KN→N, K→C, SCH→SSS, PHF→FF), vowel collapsing to A, and
/// duplicate collapse. Omits the full NYSIIS context tables;
/// documented as a ranking signal.
pub fn nysiis_lite(word: &str) -> String {
    let letters = ascii_letters(word);
    if letters.is_empty() {
        return String::new();
    }
    let s: String = letters.into_iter().collect();
    let mut s = if let Some(rest) = s.strip_prefix("MAC") {
        format!("MCC{rest}")
    } else if s.starts_with("KN") || s.starts_with("GN") || s.starts_with("PN") {
        s[1..].to_string()
    } else if let Some(rest) = s.strip_prefix('K') {
        format!("C{rest}")
    } else if s.starts_with("PF") || s.starts_with("PH") {
        format!("FF{}", &s[2..])
    } else if let Some(rest) = s.strip_prefix("SCH") {
        format!("SSS{rest}")
    } else {
        s
    };
    // Terminal rules.
    for (suffix, repl) in [
        ("EE", "Y"),
        ("IE", "Y"),
        ("DT", "D"),
        ("RT", "D"),
        ("RD", "D"),
        ("NT", "D"),
        ("ND", "D"),
    ] {
        if let Some(head) = s.strip_suffix(suffix) {
            s = format!("{head}{repl}");
            break;
        }
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out: Vec<char> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let next2 = chars.get(i + 2).copied();
        // Multi-letter rules first.
        if c == 'S' && next == Some('C') && next2 == Some('H') {
            out.extend(['S', 'S', 'S']);
            i += 3;
            continue;
        }
        if c == 'P' && next == Some('H') {
            out.extend(['F', 'F']);
            i += 2;
            continue;
        }
        if c == 'K' && next == Some('N') {
            out.push('N');
            i += 2;
            continue;
        }
        let mapped = match c {
            'A' | 'E' | 'I' | 'O' | 'U' => 'A',
            'Q' => 'G',
            'Z' => 'S',
            'M' => 'N',
            'K' => 'C',
            'H' | 'W' => {
                // Transparent unless word-initial.
                if i == 0 {
                    c
                } else {
                    i += 1;
                    continue;
                }
            }
            _ => c,
        };
        out.push(mapped);
        i += 1;
    }
    // Collapse duplicates; drop trailing S/AY artefacts simply.
    let mut collapsed: Vec<char> = Vec::new();
    for c in out {
        if collapsed.last() != Some(&c) {
            collapsed.push(c);
        }
    }
    if collapsed.len() > 1 && collapsed.last() == Some(&'S') {
        collapsed.pop();
    }
    collapsed.into_iter().collect()
}

/// Metaphone-lite: initial AE→E, GN/KN/PN→N, WR→R, WH→W;
/// B silent after M at end; soft C (CIA→X, CH→X, CI/CE/CY→S);
/// DGE/DGY/DGI→J; F/J/L/M/N/R kept; GH silent before consonant,
/// GN/GNED silent at end, soft G; H silent after vowel unless
/// before vowel; K silent after C; PH→F; Q→K; S in SH/SIO/SIA→X;
/// T in TIA/TIO→X, TH→0, TCH silent T; V→F; W/Y silent unless
/// before vowel; X→KS (initial S); Z→S; vowels kept only
/// initially. A documented subset — a ranking signal.
pub fn metaphone_lite(word: &str) -> String {
    let letters = ascii_letters(word);
    if letters.is_empty() {
        return String::new();
    }
    let s: String = letters.into_iter().collect();
    let s = if let Some(rest) = s.strip_prefix("AE") {
        format!("E{rest}")
    } else if s.starts_with("GN") || s.starts_with("KN") || s.starts_with("PN") {
        s[1..].to_string()
    } else if let Some(rest) = s.strip_prefix("WR") {
        format!("R{rest}")
    } else if let Some(rest) = s.strip_prefix("WH") {
        format!("W{rest}")
    } else {
        s
    };
    let chars: Vec<char> = s.chars().collect();
    let is_vowel = |c: char| matches!(c, 'A' | 'E' | 'I' | 'O' | 'U');
    let mut out: Vec<char> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let prev = if i == 0 { None } else { Some(chars[i - 1]) };
        let next = chars.get(i + 1).copied();
        let next2 = chars.get(i + 2).copied();
        // Skip doubled consonants except C.
        if prev == Some(c) && c != 'C' && !is_vowel(c) {
            i += 1;
            continue;
        }
        match c {
            'A' | 'E' | 'I' | 'O' | 'U' => {
                if i == 0 {
                    out.push(c);
                }
            }
            'B' => {
                if !(prev == Some('M') && next.is_none()) {
                    out.push('B');
                }
            }
            'C' => {
                if prev == Some('S') && next == Some('H') {
                    out.push('K');
                    i += 1;
                } else if next == Some('I') && next2 == Some('A') {
                    out.push('X');
                    i += 1;
                } else if next == Some('H') {
                    out.push('X');
                    i += 1;
                } else if matches!(next, Some('I' | 'E' | 'Y')) {
                    out.push('S');
                } else if prev == Some('S') && matches!(next, Some('I' | 'E' | 'Y')) {
                    // SCI/SCE/SCY handled by S; stay silent.
                } else {
                    out.push('K');
                }
            }
            'D' => {
                if next == Some('G') && matches!(next2, Some('E' | 'Y' | 'I')) {
                    out.push('J');
                    i += 1;
                } else {
                    out.push('T');
                }
            }
            'F' | 'J' | 'L' | 'M' | 'N' | 'R' => out.push(c),
            'G' => {
                if next == Some('H') {
                    // GH: silent before consonant/end, else F-ish
                    // in words like "laugh" — lite keeps silent.
                    i += 1;
                } else if next == Some('N')
                    && (next2.is_none() || (next2 == Some('E') && chars.get(i + 3) == Some(&'D')))
                {
                    // GN/GNED at end: silent.
                } else if matches!(next, Some('I' | 'E' | 'Y')) && prev != Some('G') {
                    out.push('J');
                } else {
                    out.push('K');
                }
            }
            'H' => {
                let prev_vowel = prev.is_some_and(is_vowel);
                let next_vowel = next.is_some_and(is_vowel);
                if !(prev_vowel && !next_vowel) && prev != Some('C') && prev != Some('S') {
                    out.push('H');
                }
            }
            'K' => {
                if prev != Some('C') {
                    out.push('K');
                }
            }
            'P' => {
                if next == Some('H') {
                    out.push('F');
                    i += 1;
                } else {
                    out.push('P');
                }
            }
            'Q' => out.push('K'),
            'S' => {
                if next == Some('H') {
                    out.push('X');
                    i += 1;
                } else if next == Some('I') && matches!(next2, Some('O' | 'A')) {
                    out.push('X');
                    i += 1;
                } else {
                    out.push('S');
                }
            }
            'T' => {
                if next == Some('I') && matches!(next2, Some('O' | 'A')) {
                    out.push('X');
                    i += 1;
                } else if next == Some('H') {
                    out.push('0');
                    i += 1;
                } else if next == Some('C') && next2 == Some('H') {
                    // TCH: T silent.
                } else {
                    out.push('T');
                }
            }
            'V' => out.push('F'),
            'W' | 'Y' => {
                if next.is_some_and(is_vowel) {
                    out.push(c);
                }
            }
            'X' => {
                if i == 0 {
                    out.push('S');
                } else {
                    out.extend(['K', 'S']);
                }
            }
            'Z' => out.push('S'),
            _ => {}
        }
        i += 1;
    }
    out.into_iter().collect()
}

/// QWERTY neighbour check (rows + stagger approximated by
/// column adjacency).
fn keyboard_neighbours(a: char, b: char) -> bool {
    const ROWS: [&str; 3] = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    if a == b {
        return false;
    }
    let pos = |c: char| -> Option<(usize, usize)> {
        ROWS.iter()
            .enumerate()
            .find_map(|(r, row)| row.chars().position(|x| x == c).map(|col| (r, col)))
    };
    match (pos(a), pos(b)) {
        (Some((r1, c1)), Some((r2, c2))) => r1.abs_diff(r2) <= 1 && c1.abs_diff(c2) <= 1,
        _ => false,
    }
}

/// Keyboard-aware edit distance, in tenths so neighbour
/// substitutions (4) and transpositions (5) cost less than
/// plain substitutions (10) and indels (10). Case-insensitive;
/// capped word length.
pub fn keyboard_distance(a: &str, b: &str) -> usize {
    // Over-cap words were truncated before comparing, so
    // distinct long words scored an exact-match 0 (proof13).
    // Report a past-cap sentinel instead, never 0.
    let (a_len, b_len) = (a.chars().count(), b.chars().count());
    if a_len > MAX_WORD_CHARS || b_len > MAX_WORD_CHARS {
        if a.eq_ignore_ascii_case(b) {
            return 0;
        }
        return ((MAX_WORD_CHARS + 1) * 10).max(a_len.abs_diff(b_len) * 10);
    }
    let a: Vec<char> = a.chars().map(|c| c.to_ascii_lowercase()).collect();
    let b: Vec<char> = b.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (n, m) = (a.len(), b.len());
    // Three rolling rows (transposition needs i-2): the full
    // (n+1)x(m+1) Vec<Vec<_>> allocated a row Vec per char,
    // per candidate word in the ranker.
    let mut prev2 = vec![0usize; m + 1];
    let mut prev: Vec<usize> = (0..=m).map(|j| j * 10).collect();
    let mut cur = vec![0usize; m + 1];
    for i in 1..=n {
        cur[0] = i * 10;
        for j in 1..=m {
            let sub_cost = if a[i - 1] == b[j - 1] {
                0
            } else if keyboard_neighbours(a[i - 1], b[j - 1]) {
                4
            } else {
                10
            };
            let mut best = (prev[j] + 10)
                .min(cur[j - 1] + 10)
                .min(prev[j - 1] + sub_cost);
            if i >= 2 && j >= 2 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev2[j - 2] + 5);
            }
            cur[j] = best;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m]
}

/// Levenshtein distance capped at `cap`: returns `cap + 1`
/// as soon as the distance provably exceeds `cap` (row
/// minimum past the cap), so hopeless candidates in the
/// ranker do not pay the full DP. Exact at or below `cap`.
fn edit_distance_capped(a: &[char], b: &[char], cap: usize) -> usize {
    let (n, m) = (a.len(), b.len());
    if n.abs_diff(m) > cap {
        return cap + 1;
    }
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur = vec![0usize; m + 1];
    for i in 1..=n {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=m {
            let sub = prev[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            cur[j] = sub.min(prev[j] + 1).min(cur[j - 1] + 1);
            row_min = row_min.min(cur[j]);
        }
        if row_min > cap {
            return cap + 1;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m]
}

/// Plain Levenshtein distance (capped words), for the ranker
/// and for callers who want the unweighted number.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let (a_len, b_len) = (a.chars().count(), b.chars().count());
    if a_len > MAX_WORD_CHARS || b_len > MAX_WORD_CHARS {
        if a == b {
            return 0;
        }
        return (MAX_WORD_CHARS + 1).max(a_len.abs_diff(b_len));
    }
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (n, m) = (a.len(), b.len());
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur = vec![0usize; m + 1];
    for i in 1..=n {
        cur[0] = i;
        for j in 1..=m {
            let sub = prev[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            cur[j] = sub.min(prev[j] + 1).min(cur[j - 1] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m]
}

/// Porter-lite stemming: steps 1a/1b/1c plus a small set of
/// derivational suffixes (-ness, -ment, -ity, -ful, -less,
/// -able/-ible, -er/-est after consonant…). A family key, not
/// a linguistic claim. Lowercase ASCII output; non-letters
/// dropped.
pub fn stem_lite(word: &str) -> String {
    let mut w: String = word
        .chars()
        .take(MAX_WORD_CHARS)
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if w.len() <= 2 {
        return w;
    }
    let is_vowel = |c: char| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u');
    let has_vowel = |s: &str| s.chars().any(is_vowel);
    // Step 1a: plurals.
    if let Some(head) = w.strip_suffix("sses") {
        w = format!("{head}ss");
    } else if let Some(head) = w.strip_suffix("ies") {
        w = format!("{head}i");
    } else if w.ends_with("ss") {
        // keep
    } else if let Some(head) = w.strip_suffix('s') {
        if head.len() >= 2 {
            w = head.to_string();
        }
    }
    // Derivational suffixes (longest first).
    for suffix in [
        "ational", "fulness", "ousness", "iveness", "tional", "biliti", "lessli", "fulli", "ousli",
        "aliti", "iviti", "ness", "ment", "able", "ible", "ful", "less", "ity", "ous", "ive",
        "ize", "ise", "ally", "ly",
    ] {
        if let Some(head) = w.strip_suffix(suffix) {
            if head.len() >= 3 && has_vowel(head) {
                w = head.to_string();
                break;
            }
        }
    }
    // Step 1b: -eed / -ed / -ing.
    let mut trimmed = false;
    if let Some(head) = w.strip_suffix("eed") {
        if head.len() >= 2 {
            w = format!("{head}ee");
        }
    } else if let Some(head) = w.strip_suffix("ed") {
        if has_vowel(head) && head.len() >= 2 {
            w = head.to_string();
            trimmed = true;
        }
    } else if let Some(head) = w.strip_suffix("ing") {
        if has_vowel(head) && head.len() >= 2 {
            w = head.to_string();
            trimmed = true;
        }
    }
    if trimmed {
        // Undouble final consonant (running -> run), except
        // l/s/z per Porter.
        let chars: Vec<char> = w.chars().collect();
        if chars.len() >= 2 {
            let (a, b) = (chars[chars.len() - 2], chars[chars.len() - 1]);
            if a == b && !is_vowel(b) && !matches!(b, 'l' | 's' | 'z') {
                w.pop();
            }
        }
        if w.ends_with("at") || w.ends_with("bl") || w.ends_with("iz") {
            w.push('e');
        }
    }
    // -er/-est comparative/agent (only with a vowel before).
    for suffix in ["est", "er"] {
        if let Some(head) = w.strip_suffix(suffix) {
            if head.len() >= 3 && has_vowel(head) {
                let mut h = head.to_string();
                let chars: Vec<char> = h.chars().collect();
                if chars.len() >= 2 {
                    let (a, b) = (chars[chars.len() - 2], chars[chars.len() - 1]);
                    if a == b && !is_vowel(b) {
                        h.pop();
                    }
                }
                w = h;
                break;
            }
        }
    }
    // Step 1c: terminal y -> i after consonant.
    if w.ends_with('y') && w.len() >= 3 {
        let prev = w.chars().nth(w.len() - 2).unwrap_or('a');
        if !is_vowel(prev) {
            w.pop();
            w.push('i');
        }
    }
    // Drop silent final e after a consonant cluster-ish stem.
    if w.len() >= 4 && w.ends_with('e') {
        let head = &w[..w.len() - 1];
        if has_vowel(head) && !head.ends_with('e') {
            w = head.to_string();
        }
    }
    w
}

/// Plausible inflections of a base word: plural, past, gerund,
/// third-person, comparative/superlative, adverb. Deduped,
/// capped, lowercase. For dictionary expansion; every form is
/// a guess and labelled as such by the caller.
pub fn affix_variants(word: &str) -> Vec<String> {
    let base: String = word
        .chars()
        .take(MAX_WORD_CHARS)
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if base.is_empty() {
        return Vec::new();
    }
    let is_vowel = |c: char| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u');
    let last = base.chars().last().unwrap_or('a');
    let prev = base.chars().nth_back(1).unwrap_or('a');
    let consonant_y = last == 'y' && !is_vowel(prev);
    let sibilant = matches!(last, 's' | 'x' | 'z') || base.ends_with("ch") || base.ends_with("sh");
    let cvc = base.len() >= 3
        && is_vowel(prev)
        && !is_vowel(base.chars().nth_back(2).unwrap_or('a'))
        && !matches!(last, 'w' | 'x' | 'y')
        && !is_vowel(last);
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: String| {
        if s.len() <= MAX_WORD_CHARS && !out.contains(&s) {
            out.push(s);
        }
    };
    // Plural / 3rd person.
    if consonant_y {
        push(format!("{}ies", &base[..base.len() - 1]));
    } else if sibilant {
        push(format!("{base}es"));
    } else {
        push(format!("{base}s"));
    }
    // Past.
    if base.ends_with('e') {
        push(format!("{base}d"));
    } else if consonant_y {
        push(format!("{}ied", &base[..base.len() - 1]));
    } else if cvc {
        push(format!("{base}{last}ed"));
    } else {
        push(format!("{base}ed"));
    }
    // Gerund.
    if base.ends_with("ie") {
        push(format!("{}ying", &base[..base.len() - 2]));
    } else if base.ends_with('e') && !base.ends_with("ee") {
        push(format!("{}ing", &base[..base.len() - 1]));
    } else if cvc {
        push(format!("{base}{last}ing"));
    } else {
        push(format!("{base}ing"));
    }
    // Comparative / superlative.
    if consonant_y {
        push(format!("{}ier", &base[..base.len() - 1]));
        push(format!("{}iest", &base[..base.len() - 1]));
    } else if cvc {
        push(format!("{base}{last}er"));
        push(format!("{base}{last}est"));
    } else {
        push(format!("{base}er"));
        push(format!("{base}est"));
    }
    // Adverb / noun-ish.
    if consonant_y {
        push(format!("{}ily", &base[..base.len() - 1]));
    } else if base.ends_with("le") && base.len() > 2 {
        push(format!("{}ly", &base[..base.len() - 1]));
    } else {
        push(format!("{base}ly"));
    }
    push(format!("{base}ness"));
    out.truncate(16);
    out
}

/// Candidate base forms by stripping known affixes (inverse of
/// [`affix_variants`], plus undoubling and e-restoration).
/// Includes the word itself first.
pub fn strip_affixes(word: &str) -> Vec<String> {
    let base: String = word
        .chars()
        .take(MAX_WORD_CHARS)
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if base.is_empty() {
        return Vec::new();
    }
    let mut out = vec![base.clone()];
    let mut push = |s: String| {
        if s.len() >= 2 && s.len() <= MAX_WORD_CHARS && !out.contains(&s) {
            out.push(s);
        }
    };
    for (suffix, repls) in [
        ("ies", &["y"][..]),
        ("ied", &["y"][..]),
        ("iest", &["y"][..]),
        ("ier", &["y"][..]),
        ("ily", &["y"][..]),
        ("ying", &["ie"][..]),
        ("ing", &["", "e"][..]),
        ("ed", &["", "e"][..]),
        ("es", &["", "e"][..]),
        ("est", &["", "e"][..]),
        ("er", &["", "e"][..]),
        ("ly", &["", "le"][..]),
        ("ness", &[""][..]),
        ("s", &[""][..]),
    ] {
        if let Some(head) = base.strip_suffix(suffix) {
            if head.len() < 2 {
                continue;
            }
            for repl in repls {
                push(format!("{head}{repl}"));
            }
            // Undoubled variant: running -> runn -> run.
            let chars: Vec<char> = head.chars().collect();
            if chars.len() >= 2 && chars[chars.len() - 1] == chars[chars.len() - 2] {
                push(head[..head.len() - 1].to_string());
            }
        }
    }
    out.truncate(20);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    pub word: String,
    /// Higher is better.
    pub score: i64,
    pub edit_distance: usize,
    pub keyboard_distance: usize,
    /// Why this ranked: "sounds-like", "keyboard-slip",
    /// "same-family", "prefix", "close-spelling".
    pub reasons: Vec<&'static str>,
}

/// Rank dictionary `words` as corrections for `query`,
/// combining edit distance, phonetic equality under any
/// encoder, keyboard distance, shared prefix and stem family.
/// Exact matches are excluded (nothing to correct). Result is
/// score-descending, alphabetical on ties, capped.
pub fn rank_suggestions<'a>(
    query: &str,
    words: impl IntoIterator<Item = &'a str>,
    limit: usize,
) -> Vec<Suggestion> {
    if query.chars().take(MAX_WORD_CHARS + 1).count() > MAX_WORD_CHARS {
        // Truncating an overlong query matched a different
        // word than the one asked about (proof11).
        return Vec::new();
    }
    let query_lc: String = query
        .chars()
        .take(MAX_WORD_CHARS)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if query_lc.is_empty() {
        return Vec::new();
    }
    let q_soundex = soundex(&query_lc);
    let q_nysiis = nysiis_lite(&query_lc);
    let q_meta = metaphone_lite(&query_lc);
    let q_stem = stem_lite(&query_lc);
    let query_chars: Vec<char> = query_lc.chars().collect();
    let mut out: Vec<Suggestion> = Vec::new();
    // Duplicate candidates filled the ranking and repeated
    // the expensive signals per copy (proof11).
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for word in words.into_iter().take(MAX_RANK_WORDS) {
        if word.chars().take(MAX_WORD_CHARS + 1).count() > MAX_WORD_CHARS {
            // Never truncate a candidate into a different word.
            continue;
        }
        let w_lc: String = word
            .chars()
            .take(MAX_WORD_CHARS)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if w_lc.is_empty() || w_lc == query_lc || !seen.insert(w_lc.clone()) {
            continue;
        }
        // Cheap length pre-filter: hopeless candidates skip the
        // expensive signals unless they sound identical.
        let len_diff = query_lc.len().abs_diff(w_lc.len());
        let phonetic_matches = usize::from(q_soundex != "0000" && soundex(&w_lc) == q_soundex)
            + usize::from(!q_nysiis.is_empty() && nysiis_lite(&w_lc) == q_nysiis)
            + usize::from(!q_meta.is_empty() && metaphone_lite(&w_lc) == q_meta);
        let sounds_like = phonetic_matches > 0;
        if len_diff > 4 && !sounds_like {
            continue;
        }
        let word_chars: Vec<char> = w_lc.chars().collect();
        let edit =
            edit_distance_capped(&query_chars, &word_chars, if sounds_like { 20 } else { 4 });
        if edit > 4 && !sounds_like {
            continue;
        }
        if edit > 20 {
            continue; // score cannot recover past this
        }
        let kbd = keyboard_distance(&query_lc, &w_lc);
        let same_family = !q_stem.is_empty() && stem_lite(&w_lc) == q_stem;
        let prefix = query_lc
            .chars()
            .zip(w_lc.chars())
            .take_while(|(a, b)| a == b)
            .count();
        let mut score: i64 = 100;
        score -= (edit as i64) * 12;
        score -= (kbd as i64) / 4;
        score += (phonetic_matches as i64) * 30;
        if same_family {
            score += 25;
        }
        score += (prefix.min(6) as i64) * 3;
        if kbd < edit * 10 {
            score += 10; // explained by keyboard slips
        }
        let mut reasons = Vec::new();
        if sounds_like {
            reasons.push("sounds-like");
        }
        if kbd < edit * 10 && edit > 0 {
            reasons.push("keyboard-slip");
        }
        if same_family {
            reasons.push("same-family");
        }
        if prefix >= 3 {
            reasons.push("prefix");
        }
        if edit <= 2 {
            reasons.push("close-spelling");
        }
        if score > 0 {
            out.push(Suggestion {
                // Scoring only ever sees MAX_WORD_CHARS chars;
                // never clone an unbounded candidate word.
                word: word.chars().take(MAX_WORD_CHARS).collect(),
                score,
                edit_distance: edit,
                keyboard_distance: kbd,
                reasons,
            });
        }
        // Bound memory: periodically prune to the final limit
        // using the same ordering as the final sort, so the
        // result is unchanged but `out` never holds every
        // candidate (up to MAX_RANK_WORDS) at once.
        if out.len() >= 8_192 {
            out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.word.cmp(&b.word)));
            out.truncate(limit.min(MAX_RANKED).max(1));
        }
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.word.cmp(&b.word)));
    out.truncate(limit.min(MAX_RANKED));
    out
}

/// One-line phonetic profile for status/audit (codes only).
pub fn phonetic_profile(word: &str) -> String {
    format!(
        "soundex {} nysiis {} metaphone {} stem {}",
        soundex(word),
        nysiis_lite(word),
        metaphone_lite(word),
        stem_lite(word)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soundex_classics() {
        assert_eq!(soundex("Robert"), "R163");
        assert_eq!(soundex("Rupert"), "R163");
        assert_eq!(soundex("Ashcraft"), "A261");
        assert_eq!(soundex("Tymczak"), "T522");
        assert_eq!(soundex("Pfister"), "P236");
        assert_eq!(soundex(""), "0000");
        assert_eq!(soundex("héllo"), soundex("hllo"));
    }

    #[test]
    fn nysiis_lite_cases() {
        assert_eq!(nysiis_lite("phone"), nysiis_lite("fone"));
        assert_eq!(nysiis_lite("knight"), nysiis_lite("night"));
        assert!(!nysiis_lite("smith").is_empty());
        assert_eq!(nysiis_lite(""), "");
        assert_eq!(nysiis_lite("123"), "");
    }

    #[test]
    fn metaphone_lite_cases() {
        assert_eq!(metaphone_lite("phone"), metaphone_lite("fone"));
        assert_eq!(metaphone_lite("knight"), metaphone_lite("night"));
        assert_eq!(metaphone_lite("school"), "SKL");
        assert_eq!(metaphone_lite(""), "");
        assert_eq!(metaphone_lite("write"), metaphone_lite("rite"));
    }

    #[test]
    fn keyboard_distance_prefers_neighbours() {
        // 's' is next to 'a'; 'p' is far.
        assert!(keyboard_distance("cat", "cst") < keyboard_distance("cat", "cpt"));
        assert_eq!(keyboard_distance("same", "same"), 0);
        // Transposition cheaper than two substitutions.
        assert!(keyboard_distance("form", "from") < 20);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn stem_families() {
        assert_eq!(stem_lite("running"), stem_lite("runs"));
        assert_eq!(stem_lite("running"), "run");
        assert_eq!(stem_lite("ponies"), stem_lite("pony"));
        assert_eq!(stem_lite("happiness"), stem_lite("happy"));
        assert_eq!(stem_lite(""), "");
        assert_eq!(stem_lite("a"), "a");
    }

    #[test]
    fn affix_round_trip() {
        let variants = affix_variants("run");
        assert!(variants.contains(&"running".to_string()));
        assert!(variants.contains(&"runs".to_string()));
        let variants = affix_variants("happy");
        assert!(variants.contains(&"happier".to_string()));
        assert!(variants.contains(&"happily".to_string()));
        let bases = strip_affixes("running");
        assert!(bases.contains(&"run".to_string()));
        let bases = strip_affixes("happier");
        assert!(bases.contains(&"happy".to_string()));
        assert!(affix_variants("").is_empty());
        assert!(strip_affixes("").is_empty());
    }

    #[test]
    fn ranker_prefers_phonetic() {
        let dict = ["fine", "phone", "fun", "bone", "phony"];
        let ranked = rank_suggestions("fone", dict, 5);
        assert!(!ranked.is_empty());
        // "fine" is one keyboard slip away and also sounds
        // close, so it may legitimately lead; the phonetic
        // signal must still surface "phone" near the top with
        // its reason attached (pure edit distance alone would
        // rank it below "bone").
        let phone = ranked
            .iter()
            .find(|s| s.word == "phone")
            .expect("phone suggested");
        assert!(phone.reasons.contains(&"sounds-like"));
        let bone = ranked.iter().find(|s| s.word == "bone").unwrap();
        assert!(phone.score > bone.score, "{ranked:?}");
        // Exact match excluded; empty query yields nothing.
        assert!(rank_suggestions("phone", dict, 5)
            .iter()
            .all(|s| s.word != "phone"));
        assert!(rank_suggestions("", dict, 5).is_empty());
        // Limit honoured.
        assert!(rank_suggestions("fone", dict, 2).len() <= 2);
    }

    #[test]
    fn ranker_keyboard_and_family() {
        let dict = ["hello", "jello", "hallo"];
        let ranked = rank_suggestions("hellp", dict, 3);
        assert_eq!(ranked[0].word, "hello");
        let dict = ["running", "runner", "ran", "rug"];
        let ranked = rank_suggestions("runs", dict, 4);
        assert!(ranked.iter().any(|s| s.reasons.contains(&"same-family")));
    }

    #[test]
    fn hostile_words() {
        let long = "a".repeat(10_000);
        assert_eq!(soundex(&long).len(), 4);
        assert!(stem_lite(&long).len() <= MAX_WORD_CHARS);
        assert!(keyboard_distance(&long, "x") > 0);
        assert!(phonetic_profile("héllo→").contains("soundex"));
        let ranked = rank_suggestions(&long, ["a", "aa"], 5);
        assert!(ranked.len() <= MAX_RANKED);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_ranker_dedupes_and_refuses_overlong() {
        let words: Vec<&str> = vec!["apple"; 50];
        let out = rank_suggestions("appl", words, 20);
        assert_eq!(
            out.len(),
            1,
            "duplicate candidates filled the ranking: {out:?}"
        );
        // Overlong candidate must not be truncated and reported as a
        // different (shorter) word.
        let long = format!("appl{}", "e".repeat(100));
        let out = rank_suggestions("apple", [long.as_str()], 20);
        assert!(
            out.is_empty(),
            "overlong candidate truncated into a suggestion: {out:?}"
        );
        // Overlong query must not silently match its truncation.
        let q = format!("appl{}", "e".repeat(100));
        assert!(rank_suggestions(&q, ["apple"], 20).is_empty());
        assert_eq!(rank_suggestions("appl", ["apple"], 20).len(), 1);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_distances_never_zero_for_unequal_long_words() {
        let a = format!("{}b", "a".repeat(64));
        let b = format!("{}c", "a".repeat(64));
        assert!(edit_distance(&a, &b) > 0);
        assert!(keyboard_distance(&a, &b) > 0);
        assert_eq!(edit_distance(&a, &a), 0);
    }
}
