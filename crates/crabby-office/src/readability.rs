//! Readability + writing goals (Leap-40): recorded word
//! goal, target grade and progress snapshots for one
//! document, plus a readability analysis (Flesch reading
//! ease, Flesch-Kincaid grade, sentence/word statistics,
//! long-sentence and adverb counts, reading time) over
//! supplied text, shared by the Writer panel, the
//! `--readability` CLI and the `writer_readability` /
//! `writer_readability_record` agent verbs.
//!
//! Honest scope: analysis runs over text the caller
//! supplies; nothing is scanned from a document file, no
//! document is edited and the syllable count is a labelled
//! vowel-group estimate, not a dictionary. Persistence is
//! strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp. Snapshot text itself is never stored, only
//! its measured counts.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const READABILITY_FILE: &str = "readability.txt";
pub const MAX_READABILITY_BYTES: usize = 256 * 1024;
pub const MAX_SNAPSHOTS: usize = 200;
pub const MAX_TEXT_CHARS: usize = 200_000;
pub const MAX_GOAL_WORDS: u64 = 10_000_000;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("readability {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("readability {what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("readability {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "readability {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

fn parse_u64(text: &str, what: &str, max: u64) -> Result<u64, String> {
    let value: u64 = text
        .trim()
        .parse()
        .map_err(|_| format!("readability {what} wants a whole number, got {text:?}"))?;
    if value > max {
        return Err(format!(
            "readability {what} {value} over {max}; refusing, not clamping"
        ));
    }
    Ok(value)
}

/// One measured progress snapshot: counts only, never text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub label: String,
    pub words: u64,
    pub sentences: u64,
    /// Flesch-Kincaid grade x10, signed (easy text can be < 0).
    pub grade_x10: i64,
}

impl Snapshot {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.label, "snapshot label", 80)?;
        if self.words > MAX_GOAL_WORDS || self.sentences > MAX_GOAL_WORDS {
            return Err("readability snapshot counts over bound; refusing".into());
        }
        if !(-100..=300).contains(&self.grade_x10) {
            return Err(format!(
                "readability snapshot grade {} out of -10.0..=30.0; refusing",
                self.grade_x10 as f64 / 10.0
            ));
        }
        Ok(())
    }
    /// Spec: `label:words:sentences:grade_x10`.
    pub fn parse_spec(spec: &str) -> Result<Snapshot, String> {
        let parts: Vec<&str> = spec.split(':').collect();
        if parts.len() != 4 {
            return Err(format!(
                "snapshot spec {spec:?} wants label:words:sentences:grade_x10"
            ));
        }
        let snap = Snapshot {
            label: parts[0].trim().to_string(),
            words: parse_u64(parts[1], "snapshot words", MAX_GOAL_WORDS)?,
            sentences: parse_u64(parts[2], "snapshot sentences", MAX_GOAL_WORDS)?,
            grade_x10: parts[3]
                .trim()
                .parse()
                .map_err(|_| format!("snapshot grade_x10 wants an integer, got {:?}", parts[3]))?,
        };
        snap.validate()?;
        Ok(snap)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: {} word(s), {} sentence(s), grade {:.1}",
            self.label,
            self.words,
            self.sentences,
            self.grade_x10 as f64 / 10.0
        )
    }
}

/// Measured readability of one supplied text.
#[derive(Clone, Debug, PartialEq)]
pub struct Analysis {
    pub words: u64,
    pub sentences: u64,
    pub syllables: u64,
    pub characters: u64,
    pub long_sentences: u64,
    pub adverbs: u64,
    pub flesch_ease: f64,
    pub grade: f64,
    pub reading_minutes: f64,
}

fn syllables_in(word: &str) -> u64 {
    let letters: Vec<char> = word
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if letters.is_empty() {
        return 0;
    }
    if letters.len() <= 3 {
        return 1;
    }
    let is_vowel = |c: char| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y');
    let mut groups = 0u64;
    let mut prev_vowel = false;
    for c in &letters {
        let vowel = is_vowel(*c);
        if vowel && !prev_vowel {
            groups += 1;
        }
        prev_vowel = vowel;
    }
    // Silent trailing e (but not -le after a consonant).
    if letters.last() == Some(&'e')
        && groups > 1
        && !(letters.len() >= 3
            && letters[letters.len() - 2] == 'l'
            && !is_vowel(letters[letters.len() - 3]))
    {
        groups -= 1;
    }
    groups.max(1)
}

/// Analyse supplied text. Empty / oversized / secret-shaped
/// text refuses; the text itself is never stored.
pub fn analyse(text: &str) -> Result<Analysis, String> {
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(format!(
            "readability text over {MAX_TEXT_CHARS} chars; refusing, not truncating"
        ));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "readability text carries {marker} material; refusing to analyse secrets"
            ));
        }
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.is_empty() {
        return Err("readability text is empty; refusing to guess a score".into());
    }
    let mut sentences = 0u64;
    let mut long_sentences = 0u64;
    let mut in_sentence = 0u64;
    for word in &words {
        in_sentence += 1;
        if word.ends_with(['.', '!', '?']) {
            sentences += 1;
            if in_sentence > 25 {
                long_sentences += 1;
            }
            in_sentence = 0;
        }
    }
    if in_sentence > 0 {
        sentences += 1;
        if in_sentence > 25 {
            long_sentences += 1;
        }
    }
    let syllables: u64 = words.iter().map(|w| syllables_in(w)).sum();
    let adverbs = words
        .iter()
        .filter(|w| {
            let clean: String = w
                .chars()
                .filter(|c| c.is_ascii_alphabetic())
                .collect::<String>()
                .to_ascii_lowercase();
            clean.len() > 4 && clean.ends_with("ly")
        })
        .count() as u64;
    let w = words.len() as f64;
    let s = sentences.max(1) as f64;
    let ease = 206.835 - 1.015 * (w / s) - 84.6 * (syllables as f64 / w);
    let grade = 0.39 * (w / s) + 11.8 * (syllables as f64 / w) - 15.59;
    Ok(Analysis {
        words: words.len() as u64,
        sentences,
        syllables,
        characters: text.chars().filter(|c| !c.is_whitespace()).count() as u64,
        long_sentences,
        adverbs,
        flesch_ease: ease,
        grade,
        reading_minutes: w / 200.0,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadabilityBook {
    pub document: String,
    pub goal_words: u64,
    /// Target Flesch-Kincaid grade x10.
    pub target_grade_x10: i64,
    pub snapshots: Vec<Snapshot>,
}

impl Default for ReadabilityBook {
    fn default() -> Self {
        ReadabilityBook {
            document: "document".into(),
            goal_words: 0,
            target_grade_x10: 80,
            snapshots: Vec::new(),
        }
    }
}

impl ReadabilityBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.document, "document", 160)?;
        if self.goal_words > MAX_GOAL_WORDS {
            return Err("readability goal over bound; refusing".into());
        }
        if !(0..=200).contains(&self.target_grade_x10) {
            return Err("readability target grade out of 0.0..=20.0; refusing".into());
        }
        if self.snapshots.len() > MAX_SNAPSHOTS {
            return Err(format!("already {MAX_SNAPSHOTS} snapshots; refusing"));
        }
        let mut seen: Vec<String> = Vec::new();
        for snap in &self.snapshots {
            snap.validate()?;
            let key = snap.label.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "readability snapshot {:?} repeats; refusing a duplicate",
                    snap.label
                ));
            }
            seen.push(key);
        }
        Ok(())
    }

    /// Spec: goal `words:target_grade_x10`, snapshots
    /// `label:words:sentences:grade_x10;...` (may be empty).
    pub fn parse_spec(
        document: &str,
        goal: &str,
        snapshots: &str,
    ) -> Result<ReadabilityBook, String> {
        let (goal_words, target_grade_x10) = if goal.trim().is_empty() {
            (0, 80)
        } else {
            let parts: Vec<&str> = goal.split(':').collect();
            if parts.len() != 2 {
                return Err(format!(
                    "readability goal {goal:?} wants goal_words:target_grade_x10"
                ));
            }
            (
                parse_u64(parts[0], "goal words", MAX_GOAL_WORDS)?,
                parts[1].trim().parse().map_err(|_| {
                    format!("target grade_x10 wants an integer, got {:?}", parts[1])
                })?,
            )
        };
        let mut book = ReadabilityBook {
            document: document.trim().to_string(),
            goal_words,
            target_grade_x10,
            snapshots: Vec::new(),
        };
        for part in snapshots.split(';').filter(|p| !p.trim().is_empty()) {
            book.record(Snapshot::parse_spec(part.trim())?)?;
        }
        book.validate()?;
        Ok(book)
    }

    pub fn record(&mut self, snap: Snapshot) -> Result<String, String> {
        snap.validate()?;
        if self
            .snapshots
            .iter()
            .any(|s| s.label.eq_ignore_ascii_case(&snap.label))
        {
            return Err(format!(
                "readability snapshot {:?} is already recorded; refusing a duplicate",
                snap.label
            ));
        }
        if self.snapshots.len() >= MAX_SNAPSHOTS {
            return Err(format!("already {MAX_SNAPSHOTS} snapshots; refusing"));
        }
        let line = snap.line();
        self.snapshots.push(snap);
        Ok(line)
    }

    /// Record one snapshot measured from supplied text under
    /// an exact label. Counts only; text is not stored.
    pub fn apply_record_text(&mut self, label: &str, text: &str) -> Result<Vec<String>, String> {
        let analysis = analyse(text)?;
        let snap = Snapshot {
            label: label.trim().to_string(),
            words: analysis.words,
            sentences: analysis.sentences,
            grade_x10: (analysis.grade * 10.0).round() as i64,
        };
        let line = self.record(snap)?;
        Ok(vec![
            format!("Recorded snapshot {line} for {:?}.", self.document),
            "Counts only: the analysed text was not stored and no document was edited.".into(),
        ])
    }

    pub fn summary(&self) -> String {
        format!(
            "readability: {:?} goal {} word(s), target grade {:.1}, {} snapshot(s)",
            self.document,
            self.goal_words,
            self.target_grade_x10 as f64 / 10.0,
            self.snapshots.len()
        )
    }

    /// Goal progress from the latest snapshot (or a supplied
    /// analysis): exact remaining words and grade verdict.
    pub fn goal_lines(&self, current_words: Option<u64>, grade: Option<f64>) -> Vec<String> {
        let words = current_words.or_else(|| self.snapshots.last().map(|s| s.words));
        let mut lines = Vec::new();
        match (self.goal_words, words) {
            (0, _) => lines.push("No word goal recorded; set one to track progress.".into()),
            (goal, Some(words)) if words >= goal => lines.push(format!(
                "Word goal met: {words} of {goal} word(s) ({} over).",
                words - goal
            )),
            (goal, Some(words)) => lines.push(format!(
                "Word goal: {words} of {goal} word(s), {} remaining ({}%).",
                goal - words,
                words * 100 / goal
            )),
            (goal, None) => lines.push(format!(
                "Word goal {goal} word(s); no snapshot or text measured yet."
            )),
        }
        let grade = grade.or_else(|| self.snapshots.last().map(|s| s.grade_x10 as f64 / 10.0));
        if let Some(grade) = grade {
            let target = self.target_grade_x10 as f64 / 10.0;
            lines.push(if grade <= target {
                format!("Grade {grade:.1} is at or under the {target:.1} target.")
            } else {
                format!(
                    "Grade {grade:.1} is {:.1} over the {target:.1} target; shorter sentences help most.",
                    grade - target
                )
            });
        }
        lines
    }

    pub fn analysis_lines(&self, text: &str) -> Result<Vec<String>, String> {
        let a = analyse(text)?;
        let mut lines = vec![
            format!(
                "Analysis of supplied text for {:?}: {} word(s), {} sentence(s), {} syllable(s) (vowel-group estimate), {} character(s) without spaces.",
                self.document, a.words, a.sentences, a.syllables, a.characters
            ),
            format!(
                "Flesch reading ease {:.1}, Flesch-Kincaid grade {:.1}, {:.1} words per sentence, reading time {:.1} minute(s) at 200 wpm.",
                a.flesch_ease,
                a.grade,
                a.words as f64 / a.sentences.max(1) as f64,
                a.reading_minutes
            ),
            format!(
                "{} long sentence(s) over 25 words, {} adverb(s) ending in -ly.",
                a.long_sentences, a.adverbs
            ),
        ];
        lines.extend(self.goal_lines(Some(a.words), Some(a.grade)));
        lines.push(
            "Preview only: the text was measured, not stored, and no document was edited.".into(),
        );
        Ok(lines)
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.snapshots.is_empty() {
            lines.push("No progress snapshots recorded yet.".into());
        }
        for snap in self.snapshots.iter().take(max) {
            lines.push(snap.line());
        }
        lines.extend(self.goal_lines(None, None));
        lines.push("Recorded locally only: counts and goals, never document text.".into());
        lines
    }

    pub fn demo() -> ReadabilityBook {
        ReadabilityBook::parse_spec(
            "field-report",
            "2000:80",
            "draft-1:640:41:92;draft-2:1180:74:84",
        )
        .expect("demo readability book is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-readability v1\n");
        out.push_str(&format!(
            "book: {}|{}|{}\n",
            esc(&self.document),
            self.goal_words,
            self.target_grade_x10
        ));
        for s in &self.snapshots {
            out.push_str(&format!(
                "snapshot: {}|{}|{}|{}\n",
                esc(&s.label),
                s.words,
                s.sentences,
                s.grade_x10
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<ReadabilityBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-readability v1") {
            return Err("readability file has an unknown header".into());
        }
        let mut book: Option<ReadabilityBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("readability file repeats the book record".into());
                }
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("readability record {line:?} is malformed"));
                }
                book = Some(ReadabilityBook {
                    document: unesc(parts[0])?,
                    goal_words: parse_u64(parts[1], "goal words", MAX_GOAL_WORDS)?,
                    target_grade_x10: parts[2]
                        .parse()
                        .map_err(|_| "readability target grade is malformed".to_string())?,
                    snapshots: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix("snapshot: ") {
                let book = book
                    .as_mut()
                    .ok_or("readability snapshot before the book record")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 4 {
                    return Err(format!("readability record {line:?} is malformed"));
                }
                book.record(Snapshot {
                    label: unesc(parts[0])?,
                    words: parse_u64(parts[1], "snapshot words", MAX_GOAL_WORDS)?,
                    sentences: parse_u64(parts[2], "snapshot sentences", MAX_GOAL_WORDS)?,
                    grade_x10: parts[3]
                        .parse()
                        .map_err(|_| "readability snapshot grade is malformed".to_string())?,
                })?;
            } else {
                return Err(format!("readability file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("readability file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("bad escape at end of readability file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in readability file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in readability file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "readability file is not UTF-8".to_string())
}

pub fn readability_path(dir: &Path) -> PathBuf {
    dir.join(READABILITY_FILE)
}

pub fn load_readability(dir: &Path) -> Result<Option<ReadabilityBook>, String> {
    let path = readability_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "readability {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_READABILITY_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_READABILITY_BYTES {
        return Err(format!("readability file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("readability file {} is not UTF-8", path.display()))?;
    ReadabilityBook::decode(&text).map(Some)
}

pub fn save_readability(dir: &Path, book: &ReadabilityBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = readability_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "readability {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".readability.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_scores_and_goal_progress() {
        let book = ReadabilityBook::demo();
        let easy = analyse("The cat sat. The dog ran quickly.").unwrap();
        assert_eq!(easy.words, 7);
        assert_eq!(easy.sentences, 2);
        assert!(easy.flesch_ease > 80.0, "{}", easy.flesch_ease);
        assert_eq!(easy.adverbs, 1);
        let lines = book
            .analysis_lines("The cat sat on the mat. It was warm.")
            .unwrap()
            .join("\n");
        assert!(lines.contains("Flesch reading ease"), "{lines}");
        assert!(lines.contains("remaining"), "{lines}");
        assert!(analyse("").is_err());
        assert!(analyse("note password=hunter2 here").is_err());
        let goal = book.goal_lines(None, None).join("\n");
        assert!(goal.contains("820 remaining"), "{goal}");
    }

    #[test]
    fn snapshots_duplicates_and_bounds_refuse() {
        let mut book = ReadabilityBook::demo();
        assert!(book
            .record(Snapshot::parse_spec("draft-1:1:1:50").unwrap())
            .is_err());
        book.apply_record_text("draft-3", "Short clear text. It reads well.")
            .unwrap();
        assert_eq!(book.snapshots.len(), 3);
        assert!(ReadabilityBook::parse_spec("doc", "99999999:80", "").is_err());
        assert!(ReadabilityBook::parse_spec("doc", "100:999", "").is_err());
        assert!(Snapshot::parse_spec("x:1:1:999").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = ReadabilityBook::demo();
        assert_eq!(ReadabilityBook::decode(&book.encode()).unwrap(), book);
        assert!(ReadabilityBook::decode("nope\n").is_err());
        assert!(ReadabilityBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-readability-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_readability(&dir).unwrap(), None);
        save_readability(&dir, &book).unwrap();
        assert_eq!(load_readability(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(readability_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(readability_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, readability_path(&dir)).unwrap();
            assert!(load_readability(&dir).is_err());
            assert!(save_readability(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
