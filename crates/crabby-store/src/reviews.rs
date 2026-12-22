//! Ratings / reviews + moderation (Leap-33): local-only
//! star ratings and written reviews per catalog app, with
//! explicit moderation states — the model behind the GUI
//! Reviews dialog, the `--reviews` CLI and the
//! `reviews_list` / `review_submit` / `review_moderate`
//! agent verbs (one shared entry point per operation).
//!
//! Honest scope: there is no store server, account system
//! or sync backend, so nothing is transmitted or published;
//! a submitted review starts `Pending` and only counts
//! toward the shown aggregate once a local moderator
//! approves it. The surface says so. Persistence is a
//! strict text file in the store home: atomic owner-only
//! (0600) write, symlink / corrupt / oversized files
//! refused, bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const REVIEWS_FILE: &str = "reviews.txt";
pub const MAX_REVIEWS: usize = 512;
pub const MAX_REVIEWS_BYTES: usize = 512 * 1024;
pub const MAX_AUTHOR_CHARS: usize = 48;
pub const MAX_TITLE_CHARS: usize = 96;
pub const MAX_BODY_CHARS: usize = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewState {
    Pending,
    Approved,
    Flagged,
    Rejected,
}

impl ReviewState {
    pub fn token(&self) -> &'static str {
        match self {
            ReviewState::Pending => "pending",
            ReviewState::Approved => "approved",
            ReviewState::Flagged => "flagged",
            ReviewState::Rejected => "rejected",
        }
    }
    pub fn parse(text: &str) -> Result<ReviewState, String> {
        match text {
            "pending" => Ok(ReviewState::Pending),
            "approved" => Ok(ReviewState::Approved),
            "flagged" => Ok(ReviewState::Flagged),
            "rejected" => Ok(ReviewState::Rejected),
            other => Err(format!(
                "unknown review state {other:?} (pending|approved|flagged|rejected)"
            )),
        }
    }
    /// Legal moderation moves. Anything else refuses with
    /// the current state named, never a silent no-op.
    pub fn can_move_to(&self, next: ReviewState) -> bool {
        use ReviewState::*;
        matches!(
            (self, next),
            (Pending, Approved)
                | (Pending, Rejected)
                | (Approved, Flagged)
                | (Approved, Rejected)
                | (Flagged, Approved)
                | (Flagged, Rejected)
                | (Rejected, Pending)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    /// Deterministic local id: `<app-id>#<author-slug>#<at>`.
    pub id: String,
    pub app_id: String,
    pub author: String,
    pub stars: u8,
    pub title: String,
    pub body: String,
    pub at_unix: u64,
    pub state: ReviewState,
    pub helpful: u32,
}

impl Review {
    pub fn label(&self) -> String {
        format!(
            "{} {} star(s) by {} [{}]: {}",
            self.app_id,
            self.stars,
            self.author,
            self.state.token(),
            self.title
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reviews {
    pub entries: Vec<Review>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RatingSummary {
    pub app_id: String,
    pub approved: usize,
    pub pending: usize,
    pub flagged: usize,
    pub rejected: usize,
    /// Mean stars over approved reviews only.
    pub average: Option<f64>,
    /// Approved counts for 1..=5 stars.
    pub distribution: [usize; 5],
}

impl RatingSummary {
    pub fn label(&self) -> String {
        format!(
            "{}: {} approved (average {}), {} pending, {} flagged, {} rejected; distribution 1-5 stars {:?}",
            self.app_id,
            self.approved,
            self.average
                .map(|a| format!("{a:.2}"))
                .unwrap_or_else(|| "n/a".into()),
            self.pending,
            self.flagged,
            self.rejected,
            self.distribution
        )
    }
}

fn valid_text(text: &str, max: usize, what: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err(format!("review {what} is empty"));
    }
    if text.trim() != text {
        return Err(format!("review {what} has leading/trailing space"));
    }
    if text.chars().count() > max {
        return Err(format!(
            "review {what} is over {max} chars; refusing, not truncating"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("review {what} holds control characters"));
    }
    Ok(())
}

fn author_slug(author: &str) -> String {
    author
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

impl Reviews {
    /// Submit a review. Always lands `Pending`: nothing
    /// auto-approves and nothing is transmitted. One active
    /// (pending/approved/flagged) review per author per app.
    pub fn submit(
        &mut self,
        app_id: &str,
        author: &str,
        stars: u8,
        title: &str,
        body: &str,
        at_unix: u64,
    ) -> Result<Review, String> {
        if !crate::state::valid_app_id(app_id) {
            return Err(format!("invalid app id {app_id:?}"));
        }
        valid_text(author, MAX_AUTHOR_CHARS, "author")?;
        valid_text(title, MAX_TITLE_CHARS, "title")?;
        valid_text(body, MAX_BODY_CHARS, "body")?;
        if !(1..=5).contains(&stars) {
            return Err(format!(
                "stars {stars} must be 1..=5; refusing, not clamping"
            ));
        }
        if self.entries.len() >= MAX_REVIEWS {
            return Err(format!(
                "reviews file is full ({MAX_REVIEWS}); refusing to drop moderation evidence"
            ));
        }
        if self.entries.iter().any(|r| {
            r.app_id == app_id
                && r.author.eq_ignore_ascii_case(author)
                && r.state != ReviewState::Rejected
        }) {
            return Err(format!(
                "{author:?} already has an active review of {app_id}; moderate or reject it first"
            ));
        }
        let slug = author_slug(author);
        if slug.is_empty() {
            return Err("review author needs at least one letter or digit".into());
        }
        let review = Review {
            id: format!("{app_id}#{slug}#{at_unix}"),
            app_id: app_id.to_string(),
            author: author.to_string(),
            stars,
            title: title.to_string(),
            body: body.to_string(),
            at_unix,
            state: ReviewState::Pending,
            helpful: 0,
        };
        if self.entries.iter().any(|r| r.id == review.id) {
            return Err(format!("duplicate review id {:?}", review.id));
        }
        self.entries.push(review.clone());
        Ok(review)
    }

    pub fn moderate(&mut self, id: &str, next: ReviewState) -> Result<Review, String> {
        let review = self
            .entries
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| format!("no review {id:?}"))?;
        if !review.state.can_move_to(next) {
            return Err(format!(
                "review {id:?} is {}; it cannot move to {}",
                review.state.token(),
                next.token()
            ));
        }
        review.state = next;
        Ok(review.clone())
    }

    pub fn mark_helpful(&mut self, id: &str) -> Result<Review, String> {
        let review = self
            .entries
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| format!("no review {id:?}"))?;
        if review.state != ReviewState::Approved {
            return Err(format!(
                "review {id:?} is {}; only approved reviews collect helpful votes",
                review.state.token()
            ));
        }
        review.helpful = review
            .helpful
            .checked_add(1)
            .ok_or("helpful count overflow")?;
        Ok(review.clone())
    }

    pub fn summary_for(&self, app_id: &str) -> RatingSummary {
        let mut summary = RatingSummary {
            app_id: app_id.to_string(),
            approved: 0,
            pending: 0,
            flagged: 0,
            rejected: 0,
            average: None,
            distribution: [0; 5],
        };
        let mut stars_total = 0u64;
        for review in self.entries.iter().filter(|r| r.app_id == app_id) {
            match review.state {
                ReviewState::Approved => {
                    summary.approved += 1;
                    stars_total += u64::from(review.stars);
                    summary.distribution[usize::from(review.stars - 1)] += 1;
                }
                ReviewState::Pending => summary.pending += 1,
                ReviewState::Flagged => summary.flagged += 1,
                ReviewState::Rejected => summary.rejected += 1,
            }
        }
        if summary.approved > 0 {
            summary.average = Some(stars_total as f64 / summary.approved as f64);
        }
        summary
    }

    pub fn summary(&self) -> String {
        let approved = self
            .entries
            .iter()
            .filter(|r| r.state == ReviewState::Approved)
            .count();
        format!(
            "{} local review(s), {} approved (local only; nothing published)",
            self.entries.len(),
            approved
        )
    }

    /// Bounded report lines shared by GUI / CLI / agent.
    pub fn lines(&self, app_id: Option<&str>, max: usize) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(app_id) = app_id {
            out.push(self.summary_for(app_id).label());
        } else {
            out.push(self.summary());
        }
        let shown: Vec<&Review> = self
            .entries
            .iter()
            .filter(|r| app_id.is_none_or(|id| r.app_id == id))
            .collect();
        if shown.is_empty() {
            out.push("No local reviews yet.".into());
        }
        for review in shown.iter().take(max) {
            out.push(format!(
                "{} (helpful {}, id {})",
                review.label(),
                review.helpful,
                review.id
            ));
            out.push(format!("  {}", review.body));
        }
        if shown.len() > max {
            out.push(format!("... and {} more review(s)", shown.len() - max));
        }
        out.push(
            "Local only: no store server, account or sync; pending reviews never count toward the average."
                .into(),
        );
        out
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-reviews v1\n");
        for r in &self.entries {
            out.push_str(&format!(
                "review: {}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                esc(&r.id),
                esc(&r.app_id),
                esc(&r.author),
                r.stars,
                esc(&r.title),
                esc(&r.body),
                r.at_unix,
                r.state.token(),
                r.helpful
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<Reviews, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-reviews v1") {
            return Err("reviews file has an unknown header".into());
        }
        let mut reviews = Reviews::default();
        for line in lines {
            let rest = line
                .strip_prefix("review: ")
                .ok_or_else(|| format!("reviews file has an unknown record {line:?}"))?;
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 9 {
                return Err(format!("review record {line:?} is malformed"));
            }
            if reviews.entries.len() >= MAX_REVIEWS {
                return Err("reviews file exceeds the entry bound".into());
            }
            let review = Review {
                id: unesc(parts[0])?,
                app_id: unesc(parts[1])?,
                author: unesc(parts[2])?,
                stars: parts[3]
                    .parse()
                    .map_err(|_| format!("review record {line:?} has bad stars"))?,
                title: unesc(parts[4])?,
                body: unesc(parts[5])?,
                at_unix: parts[6]
                    .parse()
                    .map_err(|_| format!("review record {line:?} has a bad time"))?,
                state: ReviewState::parse(parts[7])?,
                helpful: parts[8]
                    .parse()
                    .map_err(|_| format!("review record {line:?} has a bad helpful count"))?,
            };
            // Re-validate every field: a hand-edited file
            // cannot smuggle an out-of-bounds review in.
            if !crate::state::valid_app_id(&review.app_id) || !(1..=5).contains(&review.stars) {
                return Err(format!("review record {line:?} is invalid"));
            }
            valid_text(&review.author, MAX_AUTHOR_CHARS, "author")?;
            valid_text(&review.title, MAX_TITLE_CHARS, "title")?;
            valid_text(&review.body, MAX_BODY_CHARS, "body")?;
            // Canonical numeric spellings only, as encode emits.
            if review.stars.to_string() != parts[3]
                || review.at_unix.to_string() != parts[6]
                || review.helpful.to_string() != parts[8]
            {
                return Err(format!("review record {line:?} is not canonical"));
            }
            // The id is deterministic; a hand-written id (with
            // escaped newlines or another author/time) is not a
            // review submit() could have minted.
            let slug = author_slug(&review.author);
            if slug.is_empty()
                || review.id != format!("{}#{}#{}", review.app_id, slug, review.at_unix)
            {
                return Err(format!("review record {line:?} has a spoofed id"));
            }
            if reviews.entries.iter().any(|r| r.id == review.id) {
                return Err(format!("reviews file duplicates {:?}", review.id));
            }
            // One active review per author per app, as submit
            // enforces; decode must not smuggle a second.
            if review.state != ReviewState::Rejected
                && reviews.entries.iter().any(|r| {
                    r.app_id.eq_ignore_ascii_case(&review.app_id)
                        && r.author.eq_ignore_ascii_case(&review.author)
                        && r.state != ReviewState::Rejected
                })
            {
                return Err(format!(
                    "reviews file repeats an active review by {:?} for {}",
                    review.author, review.app_id
                ));
            }
            reviews.entries.push(review);
        }
        Ok(reviews)
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, false)
}

pub fn reviews_path(home: &Path) -> PathBuf {
    home.join(REVIEWS_FILE)
}

pub fn load_reviews(home: &Path) -> Result<Option<Reviews>, String> {
    let path = reviews_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "reviews {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_REVIEWS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_REVIEWS_BYTES {
        return Err(format!("reviews file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("reviews file {} is not UTF-8", path.display()))?;
    Reviews::decode(&text).map(Some)
}

pub fn save_reviews(home: &Path, reviews: &Reviews) -> Result<PathBuf, String> {
    let encoded = reviews.encode();
    match Reviews::decode(&encoded) {
        Ok(round_trip) if round_trip == *reviews => {}
        Ok(_) => return Err("reviews do not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("reviews are invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = reviews_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "reviews {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".reviews.tmp-{}-{}",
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
        f.write_all(encoded.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(home) {
                let _ = dir.sync_all();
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
    fn submit_pending_moderation_and_aggregate() {
        let mut reviews = Reviews::default();
        let r = reviews
            .submit(
                "com.crabbyfiles.notes",
                "Ada",
                5,
                "Fast | calm",
                "Works offline.",
                100,
            )
            .unwrap();
        assert_eq!(r.state, ReviewState::Pending);
        // Pending never counts toward the average.
        assert_eq!(reviews.summary_for("com.crabbyfiles.notes").average, None);
        assert!(reviews
            .submit("com.crabbyfiles.notes", "ada", 4, "Again", "Dup", 101)
            .is_err());
        assert!(reviews.moderate(&r.id, ReviewState::Flagged).is_err());
        reviews.moderate(&r.id, ReviewState::Approved).unwrap();
        let s = reviews.summary_for("com.crabbyfiles.notes");
        assert_eq!(s.average, Some(5.0));
        assert_eq!(s.distribution, [0, 0, 0, 0, 1]);
        reviews.mark_helpful(&r.id).unwrap();
        reviews.moderate(&r.id, ReviewState::Flagged).unwrap();
        assert!(reviews.mark_helpful(&r.id).is_err());
        assert!(reviews
            .submit("com.crabbyfiles.notes", "Bo", 6, "T", "B", 102)
            .is_err());
        assert!(reviews.submit("bad id!", "Bo", 3, "T", "B", 102).is_err());
    }

    #[test]
    fn proof51_decode_identity_escapes_and_numbers_are_strict() {
        // The id is deterministic (<app>#<author-slug>#<at>);
        // a hand-written id (here with an escaped newline that
        // would spoof report lines) is not a review submit()
        // could have minted.
        let spoofed =
            "crabby-store-reviews v1\nreview: evil%0Afake|com.example.app|Ada|5|T|B|1|approved|0\n";
        assert!(Reviews::decode(spoofed).is_err());
        // Two active reviews by one author for one app: submit
        // refuses, so decode must too.
        let dup_active = "crabby-store-reviews v1\n\
                          review: com.example.app#ada#1|com.example.app|Ada|5|T|B|1|approved|0\n\
                          review: com.example.app#ada#2|com.example.app|ada|1|T|B|2|pending|0\n";
        assert!(Reviews::decode(dup_active).is_err());
        // Non-canonical numbers.
        let bad_num = "crabby-store-reviews v1\nreview: com.example.app#ada#1|com.example.app|Ada|+05|T|B|1|approved|0\n";
        assert!(Reviews::decode(bad_num).is_err());
        // Percent escapes are canonical-only (proof76): esc()
        // stores é raw and never emits %C3%A9, so the escaped
        // form is a record the writer could not have minted.
        let escaped = "crabby-store-reviews v1\nreview: com.example.app#caf#1|com.example.app|caf%C3%A9|5|T|B|1|approved|0\n";
        assert!(Reviews::decode(escaped).is_err());
        let raw = "crabby-store-reviews v1\nreview: com.example.app#caf#1|com.example.app|café|5|T|B|1|approved|0\n";
        let decoded = Reviews::decode(raw).unwrap();
        assert_eq!(decoded.entries[0].author, "café");
        let invalid = "crabby-store-reviews v1\nreview: com.example.app#ada#1|com.example.app|Ad%FFa|5|T|B|1|approved|0\n";
        assert!(Reviews::decode(invalid).is_err());
        // Format chars in author/title spoof identity/verdicts.
        let bidi = "crabby-store-reviews v1\nreview: com.example.app#ada#1|com.example.app|Ada\u{202e}|5|T|B|1|approved|0\n";
        assert!(Reviews::decode(bidi).is_err());
    }

    #[test]
    fn encode_decode_strict_and_persistence_refusals() {
        let mut reviews = Reviews::default();
        reviews
            .submit(
                "com.crabbyfiles.mail",
                "Ada Lovelace",
                4,
                "Good | solid",
                "100% local",
                7,
            )
            .unwrap();
        assert_eq!(Reviews::decode(&reviews.encode()).unwrap(), reviews);
        assert!(Reviews::decode("nope\n").is_err());
        assert!(Reviews::decode("crabby-store-reviews v1\nbogus: 1\n").is_err());

        let home =
            std::env::temp_dir().join(format!("crabby-store-reviews-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        assert_eq!(load_reviews(&home).unwrap(), None);
        save_reviews(&home, &reviews).unwrap();
        assert_eq!(load_reviews(&home).unwrap(), Some(reviews.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(reviews_path(&home))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = home.join("elsewhere.txt");
            fs::write(&target, reviews.encode()).unwrap();
            fs::remove_file(reviews_path(&home)).unwrap();
            std::os::unix::fs::symlink(&target, reviews_path(&home)).unwrap();
            assert!(load_reviews(&home).is_err());
            assert!(save_reviews(&home, &reviews).is_err());
        }
        let _ = fs::remove_dir_all(&home);
    }
}
