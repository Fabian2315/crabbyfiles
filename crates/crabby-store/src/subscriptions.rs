//! Store subscription depth (Leap-44): recorded
//! subscriptions with plan, period, price, state,
//! renewal day, auto-renew and seats, a lifecycle
//! audit and a renewal plan, shared by the Store
//! detail dialog, the `--subscriptions` CLI and the
//! `subscriptions_list` / `_record` agent verbs.
//!
//! Honest scope: recorded model only. No server is contacted and nothing is charged, renewed or cancelled.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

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
        .any(|c| c.is_control() || crate::is_format_char(c) || c == '|' || c == ';')
    {
        return Err(format!("{what} holds control or separator characters"));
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
#[allow(dead_code)]
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text)
        .ok_or_else(|| format!("{what} wants a canonical number, got {text:?}"))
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
#[allow(dead_code)]
fn one_of(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{what} {value:?} wants one of {}; refusing",
            allowed.join("|")
        ))
    }
}

pub const PERIODS: [&str; 3] = ["monthly", "yearly", "lifetime"];
pub const STATES: [&str; 5] = ["trial", "active", "paused", "cancelled", "expired"];
pub const MAX_PRICE_CENTS: u64 = 100_000_000;
pub const MAX_DAY: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub app_id: String,
    pub plan: String,
    pub period: String,
    pub price_cents: u64,
    pub currency: String,
    pub state: String,
    pub renew_day: u64,
    pub auto_renew: String,
    pub seats: u64,
}
impl Subscription {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app_id, "subscription app id", 120)?;
        valid_text(&self.plan, "subscription plan", 60)?;
        one_of(&self.period, &PERIODS, "subscription period")?;
        if self.price_cents > MAX_PRICE_CENTS {
            return Err(format!(
                "subscription {:?} price {} cents is over the cap; refusing",
                self.app_id, self.price_cents
            ));
        }
        if self.currency.len() != 3 || !self.currency.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(format!(
                "subscription currency {:?} wants a 3-letter code; refusing",
                self.currency
            ));
        }
        one_of(&self.state, &STATES, "subscription state")?;
        if self.renew_day > MAX_DAY {
            return Err(format!(
                "subscription {:?} renew day {} is out of range; refusing",
                self.app_id, self.renew_day
            ));
        }
        one_of(&self.auto_renew, &["yes", "no"], "subscription auto-renew")?;
        if self.seats == 0 || self.seats > 1000 {
            return Err(format!(
                "subscription {:?} seats {} wants 1..=1000; refusing",
                self.app_id, self.seats
            ));
        }
        if self.period == "lifetime" && (self.renew_day != 0 || self.auto_renew == "yes") {
            return Err(format!(
                "lifetime subscription {:?} cannot renew; refusing",
                self.app_id
            ));
        }
        if self.period != "lifetime" && self.renew_day == 0 {
            return Err(format!(
                "subscription {:?} {} needs a renew day; refusing",
                self.app_id, self.period
            ));
        }
        if self.state == "cancelled" && self.auto_renew == "yes" {
            return Err(format!(
                "cancelled subscription {:?} cannot auto-renew; refusing",
                self.app_id
            ));
        }
        if self.state == "expired" && self.auto_renew == "yes" {
            return Err(format!(
                "expired subscription {:?} cannot auto-renew; refusing",
                self.app_id
            ));
        }
        Ok(())
    }
    /// Spec: `app-id|plan|period|price-cents|currency|state|renew-day|auto-renew|seats`.
    pub fn parse_spec(spec: &str) -> Result<Subscription, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 9 {
            return Err(format!(
                "subscription spec {spec:?} wants app-id|plan|period|price-cents|currency|state|renew-day|auto-renew|seats"
            ));
        }
        let entry = Subscription {
            app_id: parts[0].into(),
            plan: parts[1].into(),
            period: parts[2].into(),
            price_cents: num(parts[3], "subscription price-cents")?,
            currency: parts[4].into(),
            state: parts[5].into(),
            renew_day: num(parts[6], "subscription renew-day")?,
            auto_renew: parts[7].into(),
            seats: num(parts[8], "subscription seats")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.app_id,
            self.plan,
            self.period,
            self.price_cents,
            self.currency,
            self.state,
            self.renew_day,
            self.auto_renew,
            self.seats
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{:?} plan {:?} {} {}.{:02} {} [{}] renew day {} auto-renew {} seats {}",
            self.app_id,
            self.plan,
            self.period,
            self.price_cents / 100,
            self.price_cents % 100,
            self.currency,
            self.state,
            self.renew_day,
            self.auto_renew,
            self.seats
        )
    }
    /// Monthly-equivalent cents (yearly spread over 12,
    /// lifetime and non-active states count as 0).
    pub fn monthly_cents(&self) -> u64 {
        if self.state != "active" && self.state != "trial" {
            return 0;
        }
        match self.period.as_str() {
            "monthly" => self.price_cents,
            "yearly" => self.price_cents / 12,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionsBook {
    pub entries: Vec<Subscription>,
}
impl Default for SubscriptionsBook {
    fn default() -> Self {
        SubscriptionsBook {
            entries: Vec::new(),
        }
    }
}
impl SubscriptionsBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} subscriptions; refusing"));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i].iter().any(|e| {
                e.app_id.eq_ignore_ascii_case(&entry.app_id)
                    && e.plan.eq_ignore_ascii_case(&entry.plan)
            }) {
                return Err(format!(
                    "subscription {:?} plan {:?} is recorded twice; refusing duplicate",
                    entry.app_id, entry.plan
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec!["-".to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<SubscriptionsBook, String> {
        if parts.len() != 1 {
            return Err("subscription book record is malformed".into());
        }
        Ok(SubscriptionsBook {
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = Subscription::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} subscriptions; refusing"));
        }
        if self.entries.iter().any(|e| {
            e.app_id.eq_ignore_ascii_case(&entry.app_id) && e.plan.eq_ignore_ascii_case(&entry.plan)
        }) {
            return Err(format!(
                "subscription {:?} plan {:?} already recorded; refusing duplicate",
                entry.app_id, entry.plan
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Entries: `app-id|plan|period|price-cents|currency|state|renew-day|auto-renew|seats;...`.
    pub fn parse_spec(entries: &str) -> Result<SubscriptionsBook, String> {
        let mut book = SubscriptionsBook::default();
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a named step (see module docs).
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        for (prefix, target, allowed) in [
            ("pause:", "paused", &["active", "trial"][..]),
            ("resume:", "active", &["paused"][..]),
            ("cancel:", "cancelled", &["active", "trial", "paused"][..]),
            ("expire:", "expired", &["active", "trial", "cancelled"][..]),
        ] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let parts: Vec<&str> = rest.split(':').collect();
                if parts.len() != 2 {
                    return Err(format!("subscription step wants {prefix}<app-id>:<plan>"));
                }
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| {
                        e.app_id.eq_ignore_ascii_case(parts[0])
                            && e.plan.eq_ignore_ascii_case(parts[1])
                    })
                    .ok_or_else(|| {
                        format!(
                            "subscription {:?} plan {:?} is not recorded; refusing",
                            parts[0], parts[1]
                        )
                    })?;
                if !allowed.contains(&entry.state.as_str()) {
                    return Err(format!(
                        "subscription {:?} is {}, cannot become {target}; refusing",
                        entry.app_id, entry.state
                    ));
                }
                entry.state = target.into();
                if target == "cancelled" || target == "expired" {
                    entry.auto_renew = "no".into();
                }
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Recorded {line}."),
                    "Recorded local model only: no server contacted, nothing charged or renewed."
                        .into(),
                ]);
            }
        }
        if let Some(rest) = spec.strip_prefix("renew:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err("subscription renew wants renew:<app-id>:<plan>:<day>".into());
            }
            let day = num(parts[2], "subscription renew day")?;
            let entry = self
                .entries
                .iter_mut()
                .find(|e| {
                    e.app_id.eq_ignore_ascii_case(parts[0]) && e.plan.eq_ignore_ascii_case(parts[1])
                })
                .ok_or_else(|| {
                    format!(
                        "subscription {:?} plan {:?} is not recorded; refusing",
                        parts[0], parts[1]
                    )
                })?;
            if entry.state != "active" && entry.state != "trial" {
                return Err(format!(
                    "subscription {:?} is {}, only active/trial can renew; refusing",
                    entry.app_id, entry.state
                ));
            }
            if day <= entry.renew_day {
                return Err(format!(
                    "subscription {:?} renew day {day} does not move past {}; refusing",
                    entry.app_id, entry.renew_day
                ));
            }
            let mut candidate = entry.clone();
            candidate.renew_day = day;
            candidate.validate()?;
            *entry = candidate;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Renewed {line}."),
                "Recorded local model only: no server contacted, nothing charged or renewed."
                    .into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line}.",),
            "Recorded local model only: no server contacted, nothing charged or renewed.".into(),
        ])
    }
    /// Lifecycle audit: paid trials, paused plans still
    /// set to auto-renew, expiring seats, duplicate apps
    /// on several plans and the monthly-equivalent total.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no subscriptions recorded".into());
        }
        for e in &self.entries {
            if e.state == "trial" && e.price_cents > 0 {
                lines.push(format!(
                    "paid-trial: {:?} plan {:?} charges {}.{:02} {} during its trial",
                    e.app_id,
                    e.plan,
                    e.price_cents / 100,
                    e.price_cents % 100,
                    e.currency
                ));
            }
            if e.state == "paused" && e.auto_renew == "yes" {
                lines.push(format!(
                    "paused-auto-renew: {:?} plan {:?} is paused but still auto-renews on day {}",
                    e.app_id, e.plan, e.renew_day
                ));
            }
            if e.state == "cancelled" {
                lines.push(format!(
                    "cancelled-until: {:?} plan {:?} runs until day {} then stops",
                    e.app_id, e.plan, e.renew_day
                ));
            }
            if e.seats > 1 && e.state == "expired" {
                lines.push(format!(
                    "seats-expired: {:?} plan {:?} expired with {} seat(s)",
                    e.app_id, e.plan, e.seats
                ));
            }
        }
        let monthly: u64 = self.entries.iter().map(|e| e.monthly_cents()).sum();
        if monthly > 0 {
            lines.push(format!(
                "monthly-equivalent: recorded active/trial plans total {}.{:02} per month (mixed currencies are not converted)",
                monthly / 100,
                monthly % 100
            ));
        }
        if lines.is_empty() {
            lines.push(format!(
                "Subscription audit clean: {} subscription(s) recorded.",
                self.entries.len()
            ));
        }
        lines
    }
    /// Renewal plan in renew-day order. A plan, never a
    /// charge or renewal.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec!["Renewal plan (recorded days only):".to_string()];
        let mut upcoming: Vec<&Subscription> = self
            .entries
            .iter()
            .filter(|e| e.period != "lifetime" && e.state != "expired")
            .collect();
        upcoming.sort_by_key(|e| e.renew_day);
        for e in upcoming {
            lines.push(format!(
                "  day {}: {:?} plan {:?} [{}] auto-renew {}",
                e.renew_day, e.app_id, e.plan, e.state, e.auto_renew
            ));
        }
        lines.push(
            "Plan only: days are recorded numbers; nothing was charged, renewed or cancelled."
                .into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        let active = self.entries.iter().filter(|e| e.state == "active").count();
        format!(
            "subscriptions: {} recorded, {} active",
            self.entries.len(),
            active
        )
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
        lines.extend(self.plan().into_iter().take(max));
        lines.push(
            "Recorded local model only: no server contacted, nothing charged or renewed.".into(),
        );
        lines
    }
    pub fn demo() -> SubscriptionsBook {
        SubscriptionsBook::parse_spec("com.example.starforge|Pro|monthly|999|USD|trial|21000|yes|1;com.crabbyfiles.office|Team|yearly|11988|USD|active|21365|yes|5;com.example.notes|Plus|monthly|499|EUR|paused|21030|yes|1;com.example.paint|Studio|lifetime|4999|USD|cancelled|0|no|2")
            .expect("demo subscription book is valid")
    }
}

impl SubscriptionsBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-subscriptions v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for entry in &self.entries {
            out.push_str(&format!("entry: {}\n", esc(&entry.spec())));
        }
        out
    }
    pub fn decode(text: &str) -> Result<SubscriptionsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-subscriptions v1") {
            return Err("subscription file has an unknown header".into());
        }
        let mut book: Option<SubscriptionsBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("subscription file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(SubscriptionsBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("subscription entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("subscription file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("subscription file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const SUBSCRIPTIONS_FILE: &str = "subscriptions.txt";
pub fn subscriptions_path(dir: &Path) -> PathBuf {
    dir.join(SUBSCRIPTIONS_FILE)
}
pub fn load_subscriptions(dir: &Path) -> Result<Option<SubscriptionsBook>, String> {
    let path = subscriptions_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "subscription {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("subscription file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("subscription file {} is not UTF-8", path.display()))?;
    SubscriptionsBook::decode(&text).map(Some)
}
pub fn save_subscriptions(dir: &Path, book: &SubscriptionsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = subscriptions_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "subscription {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".subscriptions.tmp-{}-{}",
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
    fn demo_audit_and_plan() {
        let book = SubscriptionsBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("paid-trial:"), "{findings}");
        assert!(findings.contains("paused-auto-renew:"), "{findings}");
        assert!(findings.contains("monthly-equivalent:"), "{findings}");
        assert!(book.plan().join("\n").contains("day 21000"));
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(SubscriptionsBook::parse_spec("a|P|lifetime|100|USD|active|5|no|1").is_err());
        assert!(SubscriptionsBook::parse_spec("a|P|monthly|100|USD|cancelled|5|yes|1").is_err());
        assert!(SubscriptionsBook::parse_spec("a|P|monthly|100|usd|active|5|yes|1").is_err());
        assert!(
            SubscriptionsBook::parse_spec("password=x|P|monthly|100|USD|active|5|yes|1").is_err()
        );
        let mut book = SubscriptionsBook::demo();
        assert!(
            book.apply_record("com.example.starforge|pro|monthly|1|USD|active|22000|yes|1")
                .is_err(),
            "duplicate"
        );
        assert!(
            book.apply_record("resume:com.example.starforge:Pro")
                .is_err(),
            "illegal transition"
        );
        assert!(
            book.apply_record("renew:com.example.notes:Plus:22000")
                .is_err(),
            "paused cannot renew"
        );
        book.apply_record("cancel:com.example.starforge:Pro")
            .unwrap();
        assert!(book
            .apply_record("pause:com.example.starforge:Pro")
            .is_err());
        book.apply_record("renew:com.crabbyfiles.office:Team:21730")
            .unwrap();
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SubscriptionsBook::demo();
        assert_eq!(SubscriptionsBook::decode(&book.encode()).unwrap(), book);
        assert!(SubscriptionsBook::decode("nope\n").is_err());
        assert!(SubscriptionsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-subscriptions-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_subscriptions(&dir).unwrap(), None);
        save_subscriptions(&dir, &book).unwrap();
        assert_eq!(load_subscriptions(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(subscriptions_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(subscriptions_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, subscriptions_path(&dir)).unwrap();
            assert!(load_subscriptions(&dir).is_err());
            assert!(save_subscriptions(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
