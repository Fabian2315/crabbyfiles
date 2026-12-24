//! Autocorrect / autotext manager (Leap-39): recorded
//! correction, abbreviation and autotext entries plus
//! sentence-capitalisation options over one shared model
//! for the Writer panel, the `--autocorrect` CLI and the
//! `writer_autocorrect` / `writer_autocorrect_add` agent
//! verbs.
//!
//! Honest scope: previewing applies the recorded rules to
//! text supplied by the caller and names every change; it
//! edits no document. Adding an entry records it in this
//! model only. Persistence is strict atomic owner-only
//! (0600); symlink / corrupt / oversized files are refused
//! and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const AUTOCORRECT_FILE: &str = "autocorrect.txt";
pub const MAX_AUTOCORRECT_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 1000;
pub const MAX_TRIGGER_CHARS: usize = 64;
pub const MAX_REPLACEMENT_CHARS: usize = 500;
pub const MAX_PREVIEW_CHARS: usize = 20_000;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("autocorrect {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("autocorrect {what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(format!("autocorrect {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "autocorrect {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Correction,
    Abbreviation,
    Autotext,
}

impl EntryKind {
    pub fn parse(text: &str) -> Result<EntryKind, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "correction" => Ok(EntryKind::Correction),
            "abbreviation" | "abbr" => Ok(EntryKind::Abbreviation),
            "autotext" => Ok(EntryKind::Autotext),
            other => Err(format!(
                "autocorrect kind wants correction|abbreviation|autotext, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            EntryKind::Correction => "correction",
            EntryKind::Abbreviation => "abbreviation",
            EntryKind::Autotext => "autotext",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocorrectEntry {
    pub trigger: String,
    pub replacement: String,
    pub kind: EntryKind,
    pub enabled: bool,
    pub uses: u64,
}

impl AutocorrectEntry {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.trigger, "trigger", MAX_TRIGGER_CHARS)?;
        valid_text(&self.replacement, "replacement", MAX_REPLACEMENT_CHARS)?;
        if self.trigger.chars().any(|c| c.is_whitespace()) {
            return Err(format!(
                "autocorrect trigger {:?} holds whitespace; refusing (one token only)",
                self.trigger
            ));
        }
        if self.trigger == self.replacement {
            return Err(format!(
                "autocorrect entry {:?} replaces itself; refusing",
                self.trigger
            ));
        }
        if self.uses > 1_000_000 {
            return Err("autocorrect use count out of bounds; refusing".into());
        }
        Ok(())
    }
    /// Spec: `trigger>replacement:kind:enabled:uses`
    /// (replacement may hold colons; last three fields parse
    /// from the right when they match the known shapes).
    pub fn parse_spec(spec: &str) -> Result<AutocorrectEntry, String> {
        let (trigger, rest) = spec.split_once('>').ok_or_else(|| {
            format!("autocorrect spec {spec:?} wants trigger>replacement:kind:enabled:uses")
        })?;
        // Split kind/enabled/uses off the right.
        let mut tail = rest.rsplitn(4, ':');
        let uses_text = tail.next().unwrap_or_default();
        let enabled_text = tail.next().unwrap_or_default();
        let kind_text = tail.next().unwrap_or_default();
        let replacement = tail.next().ok_or_else(|| {
            format!("autocorrect spec {spec:?} wants trigger>replacement:kind:enabled:uses")
        })?;
        let entry = AutocorrectEntry {
            trigger: trigger.trim().to_string(),
            replacement: replacement.trim().to_string(),
            kind: EntryKind::parse(kind_text)?,
            enabled: match enabled_text.trim() {
                "yes" | "on" => true,
                "no" | "off" => false,
                other => {
                    return Err(format!(
                        "autocorrect enabled wants yes or no, got {other:?}"
                    ))
                }
            },
            uses: uses_text
                .trim()
                .parse()
                .map_err(|_| format!("autocorrect spec {spec:?} has a bad use count"))?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: {:?} -> {:?} ({}, {} use(s))",
            self.kind.key(),
            self.trigger,
            self.replacement,
            if self.enabled { "enabled" } else { "disabled" },
            self.uses
        )
    }
    /// True when the replacement itself contains the trigger
    /// as a whole token, which would loop on re-application.
    pub fn loops(&self) -> bool {
        self.replacement
            .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .any(|token| token == self.trigger)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocorrectBook {
    pub profile: String,
    pub capitalize_sentences: bool,
    pub fix_two_initial_caps: bool,
    pub entries: Vec<AutocorrectEntry>,
}

impl AutocorrectBook {
    pub fn new(profile: &str) -> Result<AutocorrectBook, String> {
        valid_text(profile, "profile", 120)?;
        Ok(AutocorrectBook {
            profile: profile.to_string(),
            capitalize_sentences: true,
            fix_two_initial_caps: true,
            entries: Vec::new(),
        })
    }

    /// Options spec: comma list of `capitalize=yes|no`,
    /// `two-caps=yes|no` (may be empty for defaults).
    /// Entries spec: `trigger>replacement:kind:enabled:uses;...`.
    pub fn parse_spec(
        profile: &str,
        options_spec: &str,
        entries_spec: &str,
    ) -> Result<AutocorrectBook, String> {
        let mut book = AutocorrectBook::new(profile)?;
        for part in options_spec.split(',').filter(|s| !s.trim().is_empty()) {
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| format!("autocorrect option {part:?} wants key=yes|no"))?;
            let flag = match value.trim() {
                "yes" | "on" => true,
                "no" | "off" => false,
                other => {
                    return Err(format!(
                        "autocorrect option {key:?} wants yes or no, got {other:?}"
                    ))
                }
            };
            match key.trim() {
                "capitalize" => book.capitalize_sentences = flag,
                "two-caps" => book.fix_two_initial_caps = flag,
                other => return Err(format!("unknown autocorrect option {other:?}; refusing")),
            }
        }
        if entries_spec.trim().is_empty() {
            return Err(
                "autocorrect needs recorded entries; refusing to invent a dictionary".into(),
            );
        }
        for part in entries_spec.split(';').filter(|s| !s.trim().is_empty()) {
            book.add(AutocorrectEntry::parse_spec(part.trim())?)?;
        }
        Ok(book)
    }

    pub fn add(&mut self, entry: AutocorrectEntry) -> Result<String, String> {
        entry.validate()?;
        if let Some(existing) = self
            .entries
            .iter()
            .find(|e| e.trigger.eq_ignore_ascii_case(&entry.trigger))
        {
            return Err(format!(
                "autocorrect trigger {:?} already maps to {:?}; refusing a duplicate/conflict",
                entry.trigger, existing.replacement
            ));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} autocorrect entries; refusing"
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        self.entries.sort_by(|a, b| {
            a.trigger
                .to_ascii_lowercase()
                .cmp(&b.trigger.to_ascii_lowercase())
        });
        Ok(line)
    }

    pub fn get(&self, trigger: &str) -> Option<&AutocorrectEntry> {
        self.entries
            .iter()
            .find(|e| e.trigger.eq_ignore_ascii_case(trigger))
    }

    pub fn audit_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for entry in &self.entries {
            if entry.loops() {
                lines.push(format!(
                    "Audit: {:?} -> {:?} contains its own trigger and would loop if re-applied.",
                    entry.trigger, entry.replacement
                ));
            }
            if !entry.enabled {
                lines.push(format!(
                    "Audit: {:?} is disabled and will not apply in previews.",
                    entry.trigger
                ));
            }
        }
        if lines.is_empty() {
            lines.push("Audit: no looping or disabled entries on recorded facts.".into());
        }
        lines
    }

    /// Preview applying enabled entries (whole-token, exact
    /// case first then case-insensitive with the typed case
    /// pattern preserved for a leading capital) plus the
    /// recorded capitalisation options. Edits nothing.
    pub fn preview(&self, text: &str) -> Result<Vec<String>, String> {
        if text.chars().count() > MAX_PREVIEW_CHARS {
            return Err(format!(
                "autocorrect preview text over {MAX_PREVIEW_CHARS} chars; refusing"
            ));
        }
        if text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err("autocorrect preview text holds control characters".into());
        }
        let lower = text.to_ascii_lowercase();
        for marker in ["password=", "token=", "secret=", "api_key="] {
            if lower.contains(marker) {
                return Err(format!(
                    "autocorrect preview text carries {marker} material; refusing"
                ));
            }
        }
        let mut changes: Vec<String> = Vec::new();
        let mut out = String::with_capacity(text.len());
        let mut token = String::new();
        let flush = |token: &mut String,
                     out: &mut String,
                     changes: &mut Vec<String>,
                     book: &AutocorrectBook| {
            if token.is_empty() {
                return;
            }
            let mut replacement: Option<String> = None;
            if let Some(entry) = book
                .entries
                .iter()
                .find(|e| e.enabled && e.trigger.eq_ignore_ascii_case(token))
            {
                let mut text = entry.replacement.clone();
                // Preserve a leading capital the typist used.
                if token.chars().next().is_some_and(|c| c.is_uppercase())
                    && entry
                        .trigger
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_lowercase())
                {
                    let mut chars = text.chars();
                    if let Some(first) = chars.next() {
                        text = first.to_uppercase().collect::<String>() + chars.as_str();
                    }
                }
                changes.push(format!("{:?} -> {:?} ({})", token, text, entry.kind.key()));
                replacement = Some(text);
            } else if book.fix_two_initial_caps {
                let chars: Vec<char> = token.chars().collect();
                if chars.len() > 2
                    && chars[0].is_uppercase()
                    && chars[1].is_uppercase()
                    && chars[2].is_lowercase()
                    && chars.iter().skip(2).all(|c| !c.is_uppercase())
                {
                    let fixed: String = std::iter::once(chars[0])
                        .chain(chars[1..].iter().flat_map(|c| c.to_lowercase()))
                        .collect();
                    changes.push(format!("{token:?} -> {fixed:?} (two initial capitals)"));
                    replacement = Some(fixed);
                }
            }
            out.push_str(replacement.as_deref().unwrap_or(token.as_str()));
            token.clear();
        };
        for ch in text.chars() {
            if ch.is_alphanumeric() || ch == '_' || ch == '-' || ch == '\'' {
                token.push(ch);
            } else {
                flush(&mut token, &mut out, &mut changes, self);
                out.push(ch);
            }
        }
        flush(&mut token, &mut out, &mut changes, self);
        if self.capitalize_sentences {
            let mut fixed = String::with_capacity(out.len());
            let mut sentence_start = true;
            for ch in out.chars() {
                if sentence_start && ch.is_lowercase() {
                    let upper: String = ch.to_uppercase().collect();
                    changes.push(format!("capitalised sentence start {ch:?} -> {upper:?}"));
                    fixed.push_str(&upper);
                    sentence_start = false;
                } else {
                    fixed.push(ch);
                    if matches!(ch, '.' | '!' | '?') {
                        sentence_start = true;
                    } else if !ch.is_whitespace() {
                        sentence_start = false;
                    }
                }
            }
            out = fixed;
        }
        let mut lines = vec![
            format!(
                "Autocorrect preview for profile {:?}: {} change(s).",
                self.profile,
                changes.len()
            ),
            format!("Preview: {out}"),
        ];
        for change in changes.iter().take(50) {
            lines.push(format!("  change: {change}"));
        }
        if changes.len() > 50 {
            lines.push(format!("  ... and {} more change(s)", changes.len() - 50));
        }
        lines.push("Preview only: no document was edited and use counts are unchanged.".into());
        Ok(lines)
    }

    /// Record one entry (confirmation-gated by callers).
    pub fn apply_add(&mut self, entry: AutocorrectEntry) -> Result<Vec<String>, String> {
        let line = self.add(entry)?;
        Ok(vec![
            format!("Recorded {line} in profile {:?}.", self.profile),
            self.summary(),
            "Recorded in this model only; no document was edited.".into(),
        ])
    }

    pub fn summary(&self) -> String {
        format!(
            "autocorrect profile {:?}: {} entr{} ({} enabled), capitalize sentences {}, fix two initial capitals {}",
            self.profile,
            self.entries.len(),
            if self.entries.len() == 1 { "y" } else { "ies" },
            self.entries.iter().filter(|e| e.enabled).count(),
            if self.capitalize_sentences { "on" } else { "off" },
            if self.fix_two_initial_caps { "on" } else { "off" }
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.entries.is_empty() {
            lines.push("No autocorrect entries recorded yet.".into());
        }
        for entry in self.entries.iter().take(max) {
            lines.push(entry.line());
        }
        lines.extend(self.audit_lines());
        lines.push(
            "Recorded entries only: previewing edits no document and nothing is learned automatically."
                .into(),
        );
        lines
    }

    pub fn demo() -> AutocorrectBook {
        AutocorrectBook::parse_spec(
            "writer-default",
            "capitalize=yes,two-caps=yes",
            "teh>the:correction:yes:42;recieve>receive:correction:yes:17;addr>14 Broad Street:abbreviation:yes:3;sig>Kind regards, CrabbyFiles team:autotext:yes:9;old>legacy term:correction:no:0",
        )
        .expect("demo autocorrect is valid")
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-office-autocorrect v1\n");
        out.push_str(&format!("profile: {}\n", esc(&self.profile)));
        out.push_str(&format!(
            "options: {}|{}\n",
            if self.capitalize_sentences {
                "yes"
            } else {
                "no"
            },
            if self.fix_two_initial_caps {
                "yes"
            } else {
                "no"
            }
        ));
        for e in &self.entries {
            out.push_str(&format!(
                "entry: {}|{}|{}|{}|{}\n",
                esc(&e.trigger),
                esc(&e.replacement),
                e.kind.key(),
                if e.enabled { "yes" } else { "no" },
                e.uses
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<AutocorrectBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-office-autocorrect v1") {
            return Err("autocorrect file has an unknown header".into());
        }
        let mut book: Option<AutocorrectBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("profile: ") {
                if book.is_some() {
                    return Err("autocorrect file records two profiles; refusing".into());
                }
                book = Some(AutocorrectBook::new(&unesc(rest)?)?);
            } else if let Some(rest) = line.strip_prefix("options: ") {
                let book = book
                    .as_mut()
                    .ok_or("autocorrect file has options before profile")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err("autocorrect options record is malformed".into());
                }
                let flag = |s: &str| match s {
                    "yes" => Ok(true),
                    "no" => Ok(false),
                    other => Err(format!("autocorrect option flag {other:?} is malformed")),
                };
                book.capitalize_sentences = flag(parts[0])?;
                book.fix_two_initial_caps = flag(parts[1])?;
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("autocorrect file has an entry before profile")?;
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 5 {
                    return Err(format!("autocorrect entry record {line:?} is malformed"));
                }
                book.add(AutocorrectEntry {
                    trigger: unesc(parts[0])?,
                    replacement: unesc(parts[1])?,
                    kind: EntryKind::parse(parts[2])?,
                    enabled: match parts[3] {
                        "yes" => true,
                        "no" => false,
                        other => {
                            return Err(format!("autocorrect enabled flag {other:?} is malformed"))
                        }
                    },
                    uses: parts[4]
                        .parse()
                        .map_err(|_| "autocorrect entry has a bad use count".to_string())?,
                })?;
            } else {
                return Err(format!("autocorrect file has an unknown record {line:?}"));
            }
        }
        book.ok_or_else(|| "autocorrect file records no profile".to_string())
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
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
                return Err("bad escape at end of autocorrect file".into());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "bad escape in autocorrect file".to_string())?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad escape %{hex} in autocorrect file"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "autocorrect file is not UTF-8".to_string())
}

pub fn autocorrect_path(dir: &Path) -> PathBuf {
    dir.join(AUTOCORRECT_FILE)
}

pub fn load_autocorrect(dir: &Path) -> Result<Option<AutocorrectBook>, String> {
    let path = autocorrect_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "autocorrect {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_AUTOCORRECT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_AUTOCORRECT_BYTES {
        return Err(format!("autocorrect file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("autocorrect file {} is not UTF-8", path.display()))?;
    AutocorrectBook::decode(&text).map(Some)
}

pub fn save_autocorrect(dir: &Path, book: &AutocorrectBook) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = autocorrect_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "autocorrect {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".autocorrect.tmp-{}-{}",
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
    fn preview_applies_rules_and_names_changes() {
        let book = AutocorrectBook::demo();
        let lines = book
            .preview("teh report was recieved. THis is teh addr note")
            .unwrap()
            .join("\n");
        // "recieved" is not the recorded trigger, so it stays.
        assert!(
            lines.contains("Preview: The report was recieved."),
            "{lines}"
        );
        assert!(lines.contains("\"teh\" -> \"the\""), "{lines}");
        assert!(lines.contains("two initial capitals"), "{lines}");
        assert!(lines.contains("14 Broad Street"), "{lines}");
        assert!(lines.contains("Preview only"), "{lines}");
        let audit = book.audit_lines().join("\n");
        assert!(audit.contains("\"old\" is disabled"), "{audit}");
    }

    #[test]
    fn conflicts_loops_and_bounds_refuse() {
        let mut book = AutocorrectBook::demo();
        assert!(book
            .add(AutocorrectEntry::parse_spec("TEH>other:correction:yes:0").unwrap())
            .is_err());
        let looping = AutocorrectEntry::parse_spec("crab>crab files:autotext:yes:0").unwrap();
        assert!(looping.loops());
        book.add(looping).unwrap();
        assert!(book.audit_lines().join("\n").contains("would loop"));
        assert!(AutocorrectEntry::parse_spec("same>same:correction:yes:0").is_err());
        assert!(AutocorrectBook::parse_spec("p", "bogus=yes", "a>b:correction:yes:0").is_err());
        assert!(book.preview("token=abc").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = AutocorrectBook::demo();
        assert_eq!(AutocorrectBook::decode(&book.encode()).unwrap(), book);
        assert!(AutocorrectBook::decode("nope\n").is_err());
        assert!(AutocorrectBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-office-autocorrect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_autocorrect(&dir).unwrap(), None);
        save_autocorrect(&dir, &book).unwrap();
        assert_eq!(load_autocorrect(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(autocorrect_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(autocorrect_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, autocorrect_path(&dir)).unwrap();
            assert!(load_autocorrect(&dir).is_err());
            assert!(save_autocorrect(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
