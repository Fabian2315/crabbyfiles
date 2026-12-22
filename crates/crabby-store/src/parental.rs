//! Parental controls / age-rating gate (Leap-39): recorded
//! family profiles (age ceiling, purchase gate, approval
//! requirement, blocked categories), recorded per-app age
//! ratings and approval requests, shared by the detail
//! dialog, the `--parental` CLI and the `parental_check` /
//! `parental_approve` agent verbs.
//!
//! Honest scope: this is a local gate over recorded facts.
//! No account, identity or age verification backs a
//! profile, no PIN or password is accepted or stored, and
//! an allowed verdict installs and buys nothing; the
//! verified-install and checkout paths still apply.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const PARENTAL_FILE: &str = "parental.txt";
pub const MAX_PARENTAL_BYTES: usize = 256 * 1024;
pub const MAX_PROFILES: usize = 64;
pub const MAX_RATINGS: usize = 1000;
pub const MAX_APPROVALS: usize = 1000;
pub const MAX_AGE: u64 = 21;

fn valid_text(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("parental {what} is empty or padded"));
    }
    if text.chars().count() > 120 {
        return Err(format!("parental {what} over 120 chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("parental {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "pin=",
        "token=",
        "secret=",
        "api_key=",
        "private key",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "parental {what} carries {marker} material; refusing to store secrets or PINs"
            ));
        }
    }
    Ok(())
}

fn valid_app_id(text: &str) -> Result<(), String> {
    valid_text(text, "app id")?;
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "parental app id {text:?} wants letters, digits, '-', '_' or '.'; refusing"
        ));
    }
    Ok(())
}

fn parse_age(text: &str, what: &str) -> Result<u64, String> {
    // No trim: a padded field is a spelling encode() never
    // emits (proof102).
    let age: u64 = crate::parse_canonical_u64(text)
        .ok_or_else(|| format!("parental {what} {text:?} is not an age"))?;
    if age.to_string() != text {
        return Err(format!("parental {what} {text:?} is not a canonical age"));
    }
    if age > MAX_AGE {
        return Err(format!(
            "parental {what} {age} outside 0..={MAX_AGE}; refusing"
        ));
    }
    Ok(age)
}

fn parse_yes_no(text: &str, what: &str) -> Result<bool, String> {
    match text {
        "yes" => Ok(true),
        "no" => Ok(false),
        other => Err(format!("parental {what} wants yes or no, got {other:?}")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyProfile {
    pub name: String,
    pub max_age: u64,
    pub allow_purchases: bool,
    pub require_approval: bool,
    pub blocked_categories: Vec<String>,
}

impl FamilyProfile {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "profile name")?;
        if self.max_age > MAX_AGE {
            return Err("parental age ceiling out of bounds; refusing".into());
        }
        if self.blocked_categories.len() > 32 {
            return Err("parental profile blocks too many categories; refusing".into());
        }
        let mut seen: Vec<String> = Vec::new();
        for category in &self.blocked_categories {
            valid_text(category, "blocked category")?;
            let key = category.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "parental profile {:?} repeats blocked category {category:?}; refusing",
                    self.name
                ));
            }
            seen.push(key);
        }
        Ok(())
    }
    /// Spec: `name|max_age|allow_purchases|require_approval|blocked,blocked`.
    pub fn parse_spec(spec: &str) -> Result<FamilyProfile, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 5 {
            return Err(format!(
                "profile spec {spec:?} wants name|max_age|allow_purchases|require_approval|blocked"
            ));
        }
        let profile = FamilyProfile {
            name: parts[0].trim().to_string(),
            max_age: parse_age(parts[1], "age ceiling")?,
            allow_purchases: parse_yes_no(parts[2], "allow purchases")?,
            require_approval: parse_yes_no(parts[3], "require approval")?,
            blocked_categories: parts[4]
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        };
        profile.validate()?;
        Ok(profile)
    }
    pub fn line(&self) -> String {
        format!(
            "profile {:?}: ages up to {}, purchases {}, approval {}, blocked [{}]",
            self.name,
            self.max_age,
            if self.allow_purchases {
                "allowed"
            } else {
                "blocked"
            },
            if self.require_approval {
                "required"
            } else {
                "not required"
            },
            if self.blocked_categories.is_empty() {
                "none".to_string()
            } else {
                self.blocked_categories.join(", ")
            }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRating {
    pub app_id: String,
    pub min_age: u64,
    pub categories: Vec<String>,
    pub descriptors: Vec<String>,
    pub paid: bool,
}

impl AppRating {
    pub fn validate(&self) -> Result<(), String> {
        valid_app_id(&self.app_id)?;
        if self.min_age > MAX_AGE {
            return Err("parental app minimum age out of bounds; refusing".into());
        }
        for (items, what) in [
            (&self.categories, "category"),
            (&self.descriptors, "descriptor"),
        ] {
            if items.len() > 16 {
                return Err(format!(
                    "parental rating for {:?} names too many {what} items; refusing",
                    self.app_id
                ));
            }
            let mut seen: Vec<String> = Vec::new();
            for item in items {
                valid_text(item, what)?;
                let key = item.to_ascii_lowercase();
                if seen.contains(&key) {
                    return Err(format!(
                        "parental rating for {:?} repeats {what} {item:?}; refusing",
                        self.app_id
                    ));
                }
                seen.push(key);
            }
        }
        Ok(())
    }
    /// Spec: `app_id|min_age|categories|descriptors|paid`.
    pub fn parse_spec(spec: &str) -> Result<AppRating, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 5 {
            return Err(format!(
                "rating spec {spec:?} wants app_id|min_age|categories|descriptors|paid"
            ));
        }
        let list = |text: &str| {
            text.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<String>>()
        };
        let rating = AppRating {
            app_id: parts[0].trim().to_string(),
            min_age: parse_age(parts[1], "app minimum age")?,
            categories: list(parts[2]),
            descriptors: list(parts[3]),
            paid: parse_yes_no(parts[4], "paid")?,
        };
        rating.validate()?;
        Ok(rating)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: ages {}+, categories [{}], descriptors [{}], {}",
            self.app_id,
            self.min_age,
            if self.categories.is_empty() {
                "none".to_string()
            } else {
                self.categories.join(", ")
            },
            if self.descriptors.is_empty() {
                "none".to_string()
            } else {
                self.descriptors.join(", ")
            },
            if self.paid { "paid" } else { "free" }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
}

impl ApprovalState {
    pub fn parse(text: &str) -> Result<ApprovalState, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(ApprovalState::Pending),
            "approved" => Ok(ApprovalState::Approved),
            "denied" => Ok(ApprovalState::Denied),
            other => Err(format!(
                "approval state wants pending|approved|denied, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            ApprovalState::Pending => "pending",
            ApprovalState::Approved => "approved",
            ApprovalState::Denied => "denied",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub profile: String,
    pub app_id: String,
    pub state: ApprovalState,
}

impl Approval {
    pub fn line(&self) -> String {
        format!(
            "approval: {:?} for {} is {}",
            self.profile,
            self.app_id,
            self.state.key()
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParentalBook {
    pub profiles: Vec<FamilyProfile>,
    pub ratings: Vec<AppRating>,
    pub approvals: Vec<Approval>,
}

impl ParentalBook {
    pub fn record_profile(&mut self, profile: FamilyProfile) -> Result<String, String> {
        profile.validate()?;
        if self
            .profiles
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(&profile.name))
        {
            return Err(format!(
                "parental profile {:?} is already recorded; refusing a duplicate",
                profile.name
            ));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!("already {MAX_PROFILES} profiles; refusing"));
        }
        let line = profile.line();
        self.profiles.push(profile);
        Ok(line)
    }

    pub fn record_rating(&mut self, rating: AppRating) -> Result<String, String> {
        rating.validate()?;
        if self
            .ratings
            .iter()
            .any(|r| r.app_id.eq_ignore_ascii_case(&rating.app_id))
        {
            return Err(format!(
                "parental rating for {:?} is already recorded; refusing a duplicate",
                rating.app_id
            ));
        }
        if self.ratings.len() >= MAX_RATINGS {
            return Err(format!("already {MAX_RATINGS} ratings; refusing"));
        }
        let line = rating.line();
        self.ratings.push(rating);
        Ok(line)
    }

    pub fn profile(&self, name: &str) -> Option<&FamilyProfile> {
        self.profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn rating(&self, app_id: &str) -> Option<&AppRating> {
        self.ratings
            .iter()
            .find(|r| r.app_id.eq_ignore_ascii_case(app_id))
    }

    pub fn approval(&self, profile: &str, app_id: &str) -> Option<&Approval> {
        self.approvals.iter().find(|a| {
            a.profile.eq_ignore_ascii_case(profile) && a.app_id.eq_ignore_ascii_case(app_id)
        })
    }

    /// Request approval for one exact profile + app. A
    /// second request while one exists (any state) refuses;
    /// a denied request must be decided again explicitly by
    /// recording a fresh book entry through the host, never
    /// silently reset here.
    pub fn request_approval(&mut self, profile: &str, app_id: &str) -> Result<Vec<String>, String> {
        valid_text(profile, "profile name")?;
        valid_app_id(app_id)?;
        if self.profile(profile).is_none() {
            return Err(format!(
                "no parental profile {profile:?} recorded; refusing to guess one"
            ));
        }
        if self.rating(app_id).is_none() {
            return Err(format!(
                "no age rating recorded for {app_id:?}; refusing to guess one"
            ));
        }
        if let Some(existing) = self.approval(profile, app_id) {
            return Err(format!(
                "approval for {profile:?} / {app_id:?} already exists and is {}; refusing a duplicate request",
                existing.state.key()
            ));
        }
        if self.approvals.len() >= MAX_APPROVALS {
            return Err(format!("already {MAX_APPROVALS} approvals; refusing"));
        }
        self.approvals.push(Approval {
            profile: profile.to_string(),
            app_id: app_id.to_string(),
            state: ApprovalState::Pending,
        });
        Ok(vec![
            format!("Approval requested: {profile:?} for {app_id:?} is pending."),
            "Local record only: nobody was notified and nothing was installed or bought.".into(),
        ])
    }

    /// Decide a pending request (confirmation-gated by
    /// callers, naming the exact profile + app). Deciding a
    /// decided request refuses.
    pub fn apply_decision(
        &mut self,
        profile: &str,
        app_id: &str,
        decision: ApprovalState,
    ) -> Result<Vec<String>, String> {
        valid_text(profile, "profile name")?;
        valid_app_id(app_id)?;
        if decision == ApprovalState::Pending {
            return Err("approval decision wants approved or denied; refusing pending".into());
        }
        let approval = self
            .approvals
            .iter_mut()
            .find(|a| {
                a.profile.eq_ignore_ascii_case(profile) && a.app_id.eq_ignore_ascii_case(app_id)
            })
            .ok_or_else(|| {
                format!("no approval request for {profile:?} / {app_id:?}; refusing to invent one")
            })?;
        if approval.state != ApprovalState::Pending {
            return Err(format!(
                "approval for {profile:?} / {app_id:?} is already {}; refusing to re-decide it",
                approval.state.key()
            ));
        }
        approval.state = decision;
        Ok(vec![
            format!(
                "Approval decided: {profile:?} for {app_id:?} is now {}.",
                decision.key()
            ),
            "Local gate only: this installs and buys nothing.".into(),
        ])
    }

    /// Gate verdict for one exact profile + app over
    /// recorded facts. Every blocker is named.
    pub fn check(&self, profile: &str, app_id: &str) -> Result<Vec<String>, String> {
        valid_text(profile, "profile name")?;
        valid_app_id(app_id)?;
        let profile = self.profile(profile).ok_or_else(|| {
            format!("no parental profile {profile:?} recorded; refusing to guess one")
        })?;
        let rating = self.rating(app_id).ok_or_else(|| {
            format!("no age rating recorded for {app_id:?}; refusing to guess one")
        })?;
        let mut blockers: Vec<String> = Vec::new();
        if rating.min_age > profile.max_age {
            blockers.push(format!(
                "age: app is rated {}+, profile {:?} allows up to {}",
                rating.min_age, profile.name, profile.max_age
            ));
        }
        for category in &rating.categories {
            if profile
                .blocked_categories
                .iter()
                .any(|b| b.eq_ignore_ascii_case(category))
            {
                blockers.push(format!(
                    "category: {category:?} is blocked for profile {:?}",
                    profile.name
                ));
            }
        }
        if rating.paid && !profile.allow_purchases {
            blockers.push(format!(
                "purchases: app is paid and profile {:?} blocks purchases",
                profile.name
            ));
        }
        let approval = self.approval(&profile.name, app_id);
        if profile.require_approval {
            match approval {
                Some(a) if a.state == ApprovalState::Approved => {}
                Some(a) => blockers.push(format!(
                    "approval: request for {:?} / {app_id:?} is {}",
                    profile.name,
                    a.state.key()
                )),
                None => blockers.push(format!(
                    "approval: profile {:?} requires approval and none was requested for {app_id:?}",
                    profile.name
                )),
            }
        } else if let Some(a) = approval {
            if a.state == ApprovalState::Denied {
                blockers.push(format!(
                    "approval: request for {:?} / {app_id:?} was denied",
                    profile.name
                ));
            }
        }
        let mut lines = vec![
            format!("Parental check for {:?} / {}:", profile.name, app_id),
            format!("  {}", profile.line()),
            format!("  {}", rating.line()),
        ];
        if blockers.is_empty() {
            lines.push(format!(
                "Allowed on recorded facts: {} passes the age, category, purchase and approval gates for {:?}.",
                app_id, profile.name
            ));
        } else {
            lines.push(format!(
                "Blocked: {} gate(s) stop {} for {:?}.",
                blockers.len(),
                app_id,
                profile.name
            ));
            for blocker in blockers {
                lines.push(format!("  blocked: {blocker}"));
            }
        }
        lines.push(
            "Recorded facts only: no age or identity was verified, no PIN exists in this model and nothing was installed or bought."
                .into(),
        );
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "parental: {} profile(s), {} rating(s), {} approval(s) ({} pending)",
            self.profiles.len(),
            self.ratings.len(),
            self.approvals.len(),
            self.approvals
                .iter()
                .filter(|a| a.state == ApprovalState::Pending)
                .count()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.profiles.is_empty() {
            lines.push("No family profiles recorded yet.".into());
        }
        for profile in self.profiles.iter().take(max) {
            lines.push(profile.line());
        }
        for rating in self.ratings.iter().take(max) {
            lines.push(rating.line());
        }
        for approval in self.approvals.iter().take(max) {
            lines.push(approval.line());
        }
        lines.push(
            "Local gate over recorded facts: no age verification, PIN or account backs it.".into(),
        );
        lines
    }

    pub fn demo() -> ParentalBook {
        let mut book = ParentalBook::default();
        let _ = book.record_profile(
            FamilyProfile::parse_spec("Family|12|no|yes|gambling,chat")
                .expect("demo profile is valid"),
        );
        let _ = book.record_rating(
            AppRating::parse_spec("com.example.photo-editor|3|creativity||no")
                .expect("demo rating is valid"),
        );
        let _ = book.record_rating(
            AppRating::parse_spec("com.example.arena|16|games,chat|violence|yes")
                .expect("demo rating is valid"),
        );
        let _ = book.request_approval("Family", "com.example.photo-editor");
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-parental v1\n");
        for p in &self.profiles {
            out.push_str(&format!(
                "profile: {}|{}|{}|{}|{}\n",
                esc(&p.name),
                p.max_age,
                if p.allow_purchases { "yes" } else { "no" },
                if p.require_approval { "yes" } else { "no" },
                p.blocked_categories
                    .iter()
                    .map(|c| esc(c))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        for r in &self.ratings {
            out.push_str(&format!(
                "rating: {}|{}|{}|{}|{}\n",
                esc(&r.app_id),
                r.min_age,
                r.categories
                    .iter()
                    .map(|c| esc(c))
                    .collect::<Vec<_>>()
                    .join(","),
                r.descriptors
                    .iter()
                    .map(|c| esc(c))
                    .collect::<Vec<_>>()
                    .join(","),
                if r.paid { "yes" } else { "no" }
            ));
        }
        for a in &self.approvals {
            out.push_str(&format!(
                "approval: {}|{}|{}\n",
                esc(&a.profile),
                esc(&a.app_id),
                a.state.key()
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<ParentalBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-parental v1") {
            return Err("parental file has an unknown header".into());
        }
        let mut book = ParentalBook::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("profile: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 5 {
                    return Err(format!("parental profile record {line:?} is malformed"));
                }
                book.record_profile(FamilyProfile {
                    name: unesc(parts[0])?,
                    max_age: parse_age(parts[1], "age ceiling")?,
                    allow_purchases: parse_yes_no(parts[2], "allow purchases")?,
                    require_approval: parse_yes_no(parts[3], "require approval")?,
                    blocked_categories: split_escaped(parts[4])?,
                })?;
            } else if let Some(rest) = line.strip_prefix("rating: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 5 {
                    return Err(format!("parental rating record {line:?} is malformed"));
                }
                book.record_rating(AppRating {
                    app_id: unesc(parts[0])?,
                    min_age: parse_age(parts[1], "app minimum age")?,
                    categories: split_escaped(parts[2])?,
                    descriptors: split_escaped(parts[3])?,
                    paid: parse_yes_no(parts[4], "paid")?,
                })?;
            } else if let Some(rest) = line.strip_prefix("approval: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 3 {
                    return Err(format!("parental approval record {line:?} is malformed"));
                }
                let profile = unesc(parts[0])?;
                let app_id = unesc(parts[1])?;
                let state = ApprovalState::parse(parts[2])?;
                // Rebuild through the public transitions so a
                // corrupt file cannot smuggle an approval for
                // an unknown profile/app or a duplicate.
                book.request_approval(&profile, &app_id)?;
                if state != ApprovalState::Pending {
                    book.apply_decision(&profile, &app_id, state)?;
                }
            } else {
                return Err(format!("parental file has an unknown record {line:?}"));
            }
        }
        Ok(book)
    }
}

fn split_escaped(text: &str) -> Result<Vec<String>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split(',').map(unesc).collect()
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

pub fn parental_path(home: &Path) -> PathBuf {
    home.join(PARENTAL_FILE)
}

pub fn load_parental(home: &Path) -> Result<Option<ParentalBook>, String> {
    let path = parental_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "parental {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_PARENTAL_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_PARENTAL_BYTES {
        return Err(format!("parental file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("parental file {} is not UTF-8", path.display()))?;
    ParentalBook::decode(&text).map(Some)
}

pub fn save_parental(home: &Path, book: &ParentalBook) -> Result<PathBuf, String> {
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = parental_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "parental {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".parental.tmp-{}-{}",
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
            if let Ok(d) = fs::File::open(home) {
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
    fn gate_names_every_blocker_and_approval_flow() {
        let mut book = ParentalBook::demo();
        let blocked = book
            .check("Family", "com.example.arena")
            .unwrap()
            .join("\n");
        assert!(blocked.contains("Blocked: 4 gate(s)"), "{blocked}");
        assert!(blocked.contains("age:"), "{blocked}");
        assert!(blocked.contains("category: \"chat\""), "{blocked}");
        assert!(blocked.contains("purchases:"), "{blocked}");
        assert!(blocked.contains("approval:"), "{blocked}");
        let pending = book
            .check("Family", "com.example.photo-editor")
            .unwrap()
            .join("\n");
        assert!(pending.contains("Blocked: 1 gate(s)"), "{pending}");
        book.apply_decision(
            "Family",
            "com.example.photo-editor",
            ApprovalState::Approved,
        )
        .unwrap();
        let allowed = book
            .check("Family", "com.example.photo-editor")
            .unwrap()
            .join("\n");
        assert!(allowed.contains("Allowed on recorded facts"), "{allowed}");
    }

    #[test]
    fn duplicates_redecide_and_missing_refuse() {
        let mut book = ParentalBook::demo();
        assert!(book
            .request_approval("Family", "com.example.photo-editor")
            .is_err());
        assert!(book.check("Missing", "com.example.photo-editor").is_err());
        assert!(book.check("Family", "com.example.missing").is_err());
        book.apply_decision("Family", "com.example.photo-editor", ApprovalState::Denied)
            .unwrap();
        assert!(book
            .apply_decision(
                "Family",
                "com.example.photo-editor",
                ApprovalState::Approved
            )
            .is_err());
        assert!(FamilyProfile::parse_spec("Kids|99|no|yes|").is_err());
        assert!(FamilyProfile::parse_spec("pin=1234|12|no|yes|").is_err());
    }

    #[test]
    fn proof51_format_chars_cannot_spoof_blocked_category() {
        // A zero-width/bidi suffix makes the blocked category
        // compare unequal to the rating's plain category, so
        // the gate would allow what it claims to block.
        assert!(FamilyProfile::parse_spec("Kids|12|yes|no|gambling\u{200b}").is_err());
        assert!(FamilyProfile::parse_spec("Kids|12|yes|no|gambling\u{202e}").is_err());
        assert!(AppRating::parse_spec("com.example.app|3|gambling\u{200b}||no").is_err());
        assert!(FamilyProfile::parse_spec("Ki\u{200b}ds|12|yes|no|").is_err());
        // Non-canonical age spelling.
        assert!(FamilyProfile::parse_spec("Kids|+012|yes|no|").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = ParentalBook::demo();
        assert_eq!(ParentalBook::decode(&book.encode()).unwrap(), book);
        assert!(ParentalBook::decode("nope\n").is_err());
        assert!(ParentalBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-store-parental-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_parental(&dir).unwrap(), None);
        save_parental(&dir, &book).unwrap();
        assert_eq!(load_parental(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(parental_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(parental_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, parental_path(&dir)).unwrap();
            assert!(load_parental(&dir).is_err());
            assert!(save_parental(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
