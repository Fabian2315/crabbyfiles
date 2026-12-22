//! Developer responses to reviews (Leap-42): recorded
//! response lifecycle (unanswered, draft, published,
//! edited, moderated, removed), response templates and
//! an audit of unanswered low-rating reviews, shared by
//! the detail dialog, the `--dev-responses` CLI and the
//! `dev_responses_list` / `_record` agent verbs.
//!
//! Honest scope: local records only. Nothing is
//! published to any store server, no reviewer is
//! contacted and moderation here changes no live review.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! illegal transitions refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_ENTRIES: usize = 500;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("{what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text)
        .ok_or_else(|| format!("{what} wants a canonical number, got {text:?}"))
}
pub const DEV_RESPONSES_FILE: &str = "dev-responses.txt";

pub const RESPONSE_STATES: [&str; 6] = [
    "unanswered",
    "draft",
    "published",
    "edited",
    "moderated",
    "removed",
];
pub const TEMPLATES: [&str; 5] = ["none", "thanks", "apology", "fix-coming", "support"];
pub fn template_text(template: &str) -> Option<&'static str> {
    match template {
        "thanks" => Some("Thank you for the review and for using the app."),
        "apology" => Some("Sorry this fell short; we are looking into it."),
        "fix-coming" => Some("A fix for this is in the next update."),
        "support" => Some("Please contact support so we can help directly."),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevResponse {
    pub review_id: String,
    pub app_id: String,
    pub rating: u64,
    pub state: String,
    pub template: String,
    pub text: String,
}
impl DevResponse {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.review_id, "review id", 80)?;
        valid_text(&self.app_id, "response app id", 120)?;
        if self.review_id.contains(char::is_whitespace) || self.app_id.contains(char::is_whitespace)
        {
            return Err("review/app id holds whitespace; refusing".into());
        }
        if !(1..=5).contains(&self.rating) {
            return Err(format!(
                "review rating {} outside 1..5; refusing, not clamping",
                self.rating
            ));
        }
        if !RESPONSE_STATES.contains(&self.state.as_str()) {
            return Err(format!(
                "response state {:?} wants {}; refusing",
                self.state,
                RESPONSE_STATES.join("|")
            ));
        }
        if !TEMPLATES.contains(&self.template.as_str()) {
            return Err(format!(
                "response template {:?} wants {}; refusing",
                self.template,
                TEMPLATES.join("|")
            ));
        }
        if !self.text.is_empty() {
            valid_text(&self.text, "response text", 1000)?;
        }
        let has_body = !self.text.is_empty() || self.template != "none";
        if matches!(self.state.as_str(), "draft" | "published" | "edited") && !has_body {
            return Err(format!(
                "response for review {:?} is {} with no text or template; refusing",
                self.review_id, self.state
            ));
        }
        if self.state == "unanswered" && has_body {
            return Err(format!(
                "response for review {:?} is unanswered but carries a body; refusing",
                self.review_id
            ));
        }
        Ok(())
    }
    /// Spec: `review-id|app-id|rating|state|template|text`
    /// (text `-` for none).
    pub fn parse_spec(spec: &str) -> Result<DevResponse, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 6 {
            return Err(format!("developer response spec {spec:?} wants review-id|app-id|rating|state|template|text"));
        }
        let entry = DevResponse {
            review_id: p[0].into(),
            app_id: p[1].into(),
            rating: num(p[2], "review rating")?,
            state: p[3].into(),
            template: p[4].into(),
            text: if p[5] == "-" {
                String::new()
            } else {
                p[5].into()
            },
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn body(&self) -> String {
        if !self.text.is_empty() {
            self.text.clone()
        } else {
            template_text(&self.template).unwrap_or("").into()
        }
    }
    pub fn line(&self) -> String {
        format!(
            "review {:?} app {:?} {} star(s) {} template {}{}",
            self.review_id,
            self.app_id,
            self.rating,
            self.state,
            self.template,
            if self.body().is_empty() {
                String::new()
            } else {
                format!(" - {:?}", self.body())
            }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevResponsesBook {
    pub entries: Vec<DevResponse>,
}
impl DevResponsesBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} developer responses; refusing"
            ));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i]
                .iter()
                .any(|e| e.review_id == entry.review_id)
            {
                return Err(format!(
                    "review {:?} is recorded twice; refusing",
                    entry.review_id
                ));
            }
        }
        Ok(())
    }
    pub fn parse_spec(entries: &str) -> Result<DevResponsesBook, String> {
        let mut book = DevResponsesBook::default();
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record(DevResponse::parse_spec(part)?)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    pub fn record(&mut self, entry: DevResponse) -> Result<String, String> {
        entry.validate()?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} developer responses; refusing"
            ));
        }
        if self.entries.iter().any(|e| e.review_id == entry.review_id) {
            return Err(format!(
                "review {:?} already recorded; refusing duplicate",
                entry.review_id
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Record an entry, or a lifecycle step:
    /// `respond:<id>:<template>:<text>` (unanswered->draft),
    /// `publish:<id>` (draft|edited->published),
    /// `edit:<id>:<text>` (published->edited),
    /// `moderate:<id>` (any live state->moderated),
    /// `remove:<id>` (moderated->removed).
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let mut next = self.clone();
        let line = if let Some(rest) = spec.strip_prefix("respond:") {
            let mut parts = rest.splitn(3, ':');
            let (id, template, text) = (
                parts.next().unwrap_or(""),
                parts.next().unwrap_or(""),
                parts.next().unwrap_or(""),
            );
            if template.is_empty() {
                return Err(format!(
                    "respond record {spec:?} wants respond:<id>:<template>:<text>"
                ));
            }
            let entry = next
                .entries
                .iter_mut()
                .find(|e| e.review_id == id)
                .ok_or_else(|| format!("review {id:?} is not recorded; refusing"))?;
            if entry.state != "unanswered" {
                return Err(format!(
                    "review {id:?} is {}, not unanswered; refusing respond",
                    entry.state
                ));
            }
            entry.template = template.into();
            entry.text = if text == "-" {
                String::new()
            } else {
                text.into()
            };
            entry.state = "draft".into();
            entry.line()
        } else if let Some(id) = spec.strip_prefix("publish:") {
            let entry = next
                .entries
                .iter_mut()
                .find(|e| e.review_id == id)
                .ok_or_else(|| format!("review {id:?} is not recorded; refusing"))?;
            if !matches!(entry.state.as_str(), "draft" | "edited") {
                return Err(format!(
                    "review {id:?} is {}; only draft or edited can publish, refusing",
                    entry.state
                ));
            }
            entry.state = "published".into();
            entry.line()
        } else if let Some(rest) = spec.strip_prefix("edit:") {
            let (id, text) = rest
                .split_once(':')
                .ok_or_else(|| format!("edit record {spec:?} wants edit:<id>:<text>"))?;
            let entry = next
                .entries
                .iter_mut()
                .find(|e| e.review_id == id)
                .ok_or_else(|| format!("review {id:?} is not recorded; refusing"))?;
            if entry.state != "published" {
                return Err(format!(
                    "review {id:?} is {}; only published can be edited, refusing",
                    entry.state
                ));
            }
            entry.text = text.into();
            entry.state = "edited".into();
            entry.line()
        } else if let Some(id) = spec.strip_prefix("moderate:") {
            let entry = next
                .entries
                .iter_mut()
                .find(|e| e.review_id == id)
                .ok_or_else(|| format!("review {id:?} is not recorded; refusing"))?;
            if matches!(entry.state.as_str(), "moderated" | "removed") {
                return Err(format!(
                    "review {id:?} is already {}; refusing moderate",
                    entry.state
                ));
            }
            entry.state = "moderated".into();
            entry.line()
        } else if let Some(id) = spec.strip_prefix("remove:") {
            let entry = next
                .entries
                .iter_mut()
                .find(|e| e.review_id == id)
                .ok_or_else(|| format!("review {id:?} is not recorded; refusing"))?;
            if entry.state != "moderated" {
                return Err(format!(
                    "review {id:?} is {}; only moderated can be removed, refusing",
                    entry.state
                ));
            }
            entry.state = "removed".into();
            entry.line()
        } else {
            next.record(DevResponse::parse_spec(spec)?)?
        };
        next.validate()?;
        *self = next;
        Ok(vec![
            format!("Recorded {line}."),
            "Local record only: nothing was published and no reviewer was contacted.".into(),
        ])
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no developer responses recorded".into());
        }
        for entry in &self.entries {
            if entry.state == "unanswered" && entry.rating <= 2 {
                lines.push(format!(
                    "unanswered-low: review {:?} ({} star(s), app {:?}) has no developer response",
                    entry.review_id, entry.rating, entry.app_id
                ));
            }
            if entry.state == "draft" {
                lines.push(format!(
                    "draft-pending: response to review {:?} is drafted but not published",
                    entry.review_id
                ));
            }
            if entry.state == "moderated" {
                lines.push(format!(
                    "moderated: review {:?} awaits a moderation outcome",
                    entry.review_id
                ));
            }
        }
        if lines.is_empty() {
            lines.push(
                "Responses healthy: every low-rating review answered, no drafts pending.".into(),
            );
        }
        lines
    }
    pub fn summary(&self) -> String {
        let count = |state: &str| self.entries.iter().filter(|e| e.state == state).count();
        format!("developer responses: {} review(s), {} unanswered, {} draft, {} published, {} moderated",
            self.entries.len(), count("unanswered"), count("draft"), count("published"), count("moderated"))
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.entries
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.push("Local records only: nothing was published to any store server.".into());
        lines
    }
    pub fn demo() -> DevResponsesBook {
        DevResponsesBook::parse_spec(
            "rev-101|com.crabbyfiles.files|1|unanswered|none|-;rev-102|com.crabbyfiles.files|5|published|thanks|-;rev-103|com.crabbyfiles.office|2|draft|apology|-;rev-104|com.crabbyfiles.office|3|moderated|none|-")
            .expect("demo developer responses book is valid")
    }
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-dev-responses v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "response: {}|{}|{}|{}|{}|{}\n",
                esc(&e.review_id),
                esc(&e.app_id),
                e.rating,
                e.state,
                e.template,
                if e.text.is_empty() {
                    "-".into()
                } else {
                    esc(&e.text)
                }
            ));
        }
        out
    }
    pub fn decode(text: &str) -> Result<DevResponsesBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-dev-responses v1") {
            return Err("developer responses file has an unknown header".into());
        }
        let mut book = DevResponsesBook::default();
        for line in lines {
            let rest = line.strip_prefix("response: ").ok_or_else(|| {
                format!("developer responses file has an unknown record {line:?}")
            })?;
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() != 6 {
                return Err(format!("developer responses record {line:?} is malformed"));
            }
            book.record(DevResponse {
                review_id: unesc(p[0])?,
                app_id: unesc(p[1])?,
                rating: crate::parse_canonical_u64(p[2])
                    .ok_or_else(|| "review rating is malformed".to_string())?,
                state: p[3].into(),
                template: p[4].into(),
                text: if p[5] == "-" {
                    String::new()
                } else {
                    unesc(p[5])?
                },
            })?;
        }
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
    crate::unesc_canonical(text, true)
}
pub fn dev_responses_path(dir: &Path) -> PathBuf {
    dir.join(DEV_RESPONSES_FILE)
}
pub fn load_dev_responses(dir: &Path) -> Result<Option<DevResponsesBook>, String> {
    let path = dev_responses_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "dev-responses {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "dev-responses file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("dev-responses file {} is not UTF-8", path.display()))?;
    DevResponsesBook::decode(&text).map(Some)
}
pub fn save_dev_responses(dir: &Path, book: &DevResponsesBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dev_responses_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "dev-responses {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".dev-responses.tmp-{}-{}",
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
    fn response_lifecycle_and_audit() {
        let mut book = DevResponsesBook::demo();
        let f = book.findings().join("\n");
        assert!(f.contains("unanswered-low: review \"rev-101\""), "{f}");
        assert!(
            f.contains("draft-pending: response to review \"rev-103\""),
            "{f}"
        );
        book.apply_record("respond:rev-101:fix-coming:-").unwrap();
        book.apply_record("publish:rev-101").unwrap();
        book.apply_record("edit:rev-101:Fixed in 0.2.1, sorry for the trouble.")
            .unwrap();
        assert_eq!(book.entries[0].state, "edited");
        book.apply_record("publish:rev-101").unwrap();
        assert!(
            book.apply_record("publish:rev-101").is_err(),
            "already published"
        );
        assert!(
            book.apply_record("respond:rev-101:thanks:-").is_err(),
            "not unanswered"
        );
        book.apply_record("remove:rev-104").unwrap();
        assert!(
            book.apply_record("moderate:rev-104").is_err(),
            "removed is terminal"
        );
    }
    #[test]
    fn response_bounds_refuse() {
        assert!(
            DevResponsesBook::parse_spec("r|a|6|unanswered|none|-").is_err(),
            "rating ceiling"
        );
        assert!(
            DevResponsesBook::parse_spec("r|a|1|published|none|-").is_err(),
            "published with no body"
        );
        assert!(
            DevResponsesBook::parse_spec("r|a|1|unanswered|thanks|-").is_err(),
            "unanswered with body"
        );
        assert!(DevResponsesBook::parse_spec("r|a|1|unanswered|bogus|-").is_err());
        let mut book = DevResponsesBook::demo();
        assert!(
            book.apply_record("rev-101|a|1|unanswered|none|-").is_err(),
            "duplicate"
        );
        assert!(book.apply_record("publish:missing").is_err());
        assert!(DevResponsesBook::parse_spec("r|a|1|draft|none|password=x").is_err());
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = DevResponsesBook::demo();
        assert_eq!(DevResponsesBook::decode(&book.encode()).unwrap(), book);
        assert!(DevResponsesBook::decode("nope\n").is_err());
        assert!(DevResponsesBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-store-dev-responses-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_dev_responses(&dir).unwrap(), None);
        save_dev_responses(&dir, &book).unwrap();
        assert_eq!(load_dev_responses(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(dev_responses_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(dev_responses_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, dev_responses_path(&dir)).unwrap();
            assert!(load_dev_responses(&dir).is_err());
            assert!(save_dev_responses(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
