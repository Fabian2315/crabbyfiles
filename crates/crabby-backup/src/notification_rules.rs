//! Backup notification rules (Leap-46): recorded per-job
//! alert rules (event, severity, channel label, quiet
//! window, throttle, enabled) with a coverage audit and
//! dispatch plan, shared by the health dialog, the
//! `--notification-rules` CLI and the
//! `notification_rules_plan` / `_record` agent verbs.
//! Fresh-audit surface: hooks existed, no notification
//! rule model did.
//!
//! Honest scope: recorded rules only. Nothing is sent;
//! channels are labels (never addresses or webhook URLs
//! with credentials) and the daemon does not yet dispatch.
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
    if text.chars().any(|c| c.is_control() || c == '|' || c == ';')
        || crate::has_invisible_format(text)
    {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    if let Some(pos) = lower.find("://") {
        let rest = &lower[pos + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(format!(
                "{what} carries URL credentials; refusing to store secrets"
            ));
        }
    }
    Ok(())
}
fn num(text: &str, what: &str) -> Result<u64, String> {
    crate::parse_canonical_u64(text).ok_or_else(|| format!("{what} wants a number, got {text:?}"))
}
fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of notification_rules file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => {
                return Err(format!(
                    "non-canonical escape {code:?} in notification_rules file"
                ))
            }
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}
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
fn bounded(value: u64, max: u64, what: &str) -> Result<(), String> {
    if value > max {
        Err(format!("{what} {value} over {max}; refusing"))
    } else {
        Ok(())
    }
}
fn yes_no(value: &str, what: &str) -> Result<bool, String> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{what} {value:?} wants yes|no; refusing")),
    }
}

pub const EVENTS: [&str; 4] = ["success", "failure", "verify", "restore"];
pub const SEVERITIES: [&str; 3] = ["info", "warn", "critical"];
pub const CHANNELS: [&str; 3] = ["desktop", "email-label", "webhook-label"];
pub const MAX_THROTTLE_MIN: u64 = 10_080;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationRule {
    pub name: String,
    pub event: String,
    pub severity: String,
    pub channel: String,
    pub quiet_start: u64,
    pub quiet_end: u64,
    pub throttle_min: u64,
    pub enabled: bool,
}
impl NotificationRule {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.name, "notification rule name", 80)?;
        valid_text(&self.channel, "notification channel", 40)?;
        if self.name.contains(':') {
            return Err("notification rule name holds ':'; refusing".into());
        }
        one_of(&self.event, &EVENTS, "notification event")?;
        one_of(&self.severity, &SEVERITIES, "notification severity")?;
        one_of(&self.channel, &CHANNELS, "notification channel")?;
        if self.quiet_start >= 1440 || self.quiet_end >= 1440 {
            return Err("notification quiet window wants minutes 0..1440; refusing".into());
        }
        bounded(
            self.throttle_min,
            MAX_THROTTLE_MIN,
            "notification throttle minutes",
        )?;
        if self.severity == "critical" && self.quiet_start != self.quiet_end {
            return Err(format!(
                "critical rule {:?} carries a quiet window; refusing to silence critical alerts",
                self.name
            ));
        }
        Ok(())
    }
    /// Spec: `name|event|severity|channel|quiet-start-min|quiet-end-min|throttle-min|enabled yes/no`.
    pub fn parse_spec(spec: &str) -> Result<NotificationRule, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!("notification_rules spec {spec:?} wants name|event|severity|channel|quiet-start-min|quiet-end-min|throttle-min|enabled yes/no"));
        }
        let entry = NotificationRule {
            name: parts[0].into(),
            event: parts[1].into(),
            severity: parts[2].into(),
            channel: parts[3].into(),
            quiet_start: num(parts[4], "notification_rules quiet-start")?,
            quiet_end: num(parts[5], "notification_rules quiet-end")?,
            throttle_min: num(parts[6], "notification_rules throttle-min")?,
            enabled: yes_no(parts[7], "notification_rules enabled")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.name,
            self.event,
            self.severity,
            self.channel,
            self.quiet_start,
            self.quiet_end,
            self.throttle_min,
            if self.enabled { "yes" } else { "no" }
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{} on {} ({}) via {}, quiet {}-{}, throttle {}m, {}",
            self.name,
            self.event,
            self.severity,
            self.channel,
            self.quiet_start,
            self.quiet_end,
            self.throttle_min,
            if self.enabled { "enabled" } else { "disabled" }
        )
    }
    pub fn quiet_minutes(&self) -> u64 {
        if self.quiet_start == self.quiet_end {
            0
        } else if self.quiet_end > self.quiet_start {
            self.quiet_end - self.quiet_start
        } else {
            1440 - self.quiet_start + self.quiet_end
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationRulesBook {
    pub job: String,
    pub quiet_cap_min: u64,
    pub entries: Vec<NotificationRule>,
}
impl Default for NotificationRulesBook {
    fn default() -> Self {
        NotificationRulesBook {
            job: "job".into(),
            quiet_cap_min: 720,
            entries: Vec::new(),
        }
    }
}
impl NotificationRulesBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.job, "notification job", 120)?;
        if self.quiet_cap_min == 0 || self.quiet_cap_min > 1440 {
            return Err(format!(
                "notification quiet cap {} wants 1..=1440; refusing",
                self.quiet_cap_min
            ));
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} notification_rules entries; refusing"
            ));
        }
        for (i, e) in self.entries.iter().enumerate() {
            e.validate()?;
            if self.entries[..i].iter().any(|x| x.name == e.name) {
                return Err(format!(
                    "notification rule {0:?} is recorded twice; refusing duplicate",
                    e.name
                ));
            }
        }

        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.job.clone(), self.quiet_cap_min.to_string()]
    }
    fn from_header(parts: Vec<String>) -> Result<NotificationRulesBook, String> {
        if parts.len() != 2 {
            return Err("notification_rules book record is malformed".into());
        }
        Ok(NotificationRulesBook {
            job: parts[0].clone(),
            quiet_cap_min: num(&parts[1], "notification quiet cap minutes")?,
            entries: Vec::new(),
        })
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = NotificationRule::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!(
                "already {MAX_ENTRIES} notification_rules entries; refusing"
            ));
        }
        if self.entries.iter().any(|e| e.name == entry.name) {
            return Err(format!(
                "notification rule {0:?} already recorded; refusing duplicate",
                entry.name
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        self.validate()?;
        Ok(line)
    }
    /// Header: notification quiet cap minutes.
    pub fn parse_spec(
        owner: &str,
        header: &str,
        entries: &str,
    ) -> Result<NotificationRulesBook, String> {
        let mut book = NotificationRulesBook {
            job: owner.into(),
            ..Default::default()
        };
        if !header.is_empty() {
            book.quiet_cap_min = num(header, "notification quiet cap minutes")?;
        }
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one entry, or a step: `enable:<name>`, `disable:<name>` or `throttle:<name>:<min>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        for (prefix, what) in [
            ("enable:", "enable"),
            ("disable:", "disable"),
            ("throttle:", "throttle"),
        ] {
            if let Some(rest) = spec.strip_prefix(prefix) {
                let (name, value) = if what == "throttle" {
                    rest.rsplit_once(':').ok_or_else(|| {
                        "notification throttle step wants throttle:<name>:<min>".to_string()
                    })?
                } else {
                    (rest, "")
                };
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|e| e.name == name)
                    .ok_or_else(|| format!("no notification rule {name:?} recorded; refusing"))?;
                let mut candidate = entry.clone();
                match what {
                    "enable" => candidate.enabled = true,
                    "disable" => candidate.enabled = false,
                    _ => candidate.throttle_min = num(value, "notification throttle minutes")?,
                }
                candidate.validate()?;
                if what == "disable" && entry.severity == "critical" && entry.enabled {
                    return Err(format!("critical rule {name:?} cannot be disabled in one step; refusing illegal transition"));
                }
                *entry = candidate;
                let line = entry.line();
                self.validate()?;
                return Ok(vec![
                    format!("Updated {line} for job {:?}.", self.job),
                    "Recorded notification rules only: nothing was sent.".into(),
                ]);
            }
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in {:?}.", self.job),
            "Recorded notification rules only: nothing was sent.".into(),
        ])
    }
    pub fn ordered(&self) -> Vec<&NotificationRule> {
        let rank = |s: &str| match s {
            "critical" => 0,
            "warn" => 1,
            _ => 2,
        };
        let mut v: Vec<&NotificationRule> = self.entries.iter().collect();
        v.sort_by(|a, b| {
            rank(&a.severity)
                .cmp(&rank(&b.severity))
                .then(a.name.cmp(&b.name))
        });
        v
    }
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no notification rules recorded".into());
        }
        if !self.entries.is_empty()
            && !self
                .entries
                .iter()
                .any(|e| e.event == "failure" && e.enabled)
        {
            lines.push("no-failure-alert: no enabled rule reports backup failure".into());
        }
        for e in self.ordered() {
            if !e.enabled {
                lines.push(format!(
                    "disabled: rule {:?} ({}) will not fire",
                    e.name, e.event
                ));
            }
            if e.quiet_minutes() > self.quiet_cap_min {
                lines.push(format!(
                    "long-quiet: rule {:?} is quiet {}m over the {}m cap",
                    e.name,
                    e.quiet_minutes(),
                    self.quiet_cap_min
                ));
            }
            if e.event == "success" && e.throttle_min == 0 && e.enabled {
                lines.push(format!(
                    "unthrottled-success: rule {:?} reports every success",
                    e.name
                ));
            }
            if self
                .entries
                .iter()
                .filter(|x| x.event == e.event && x.channel == e.channel && x.enabled)
                .count()
                > 1
                && self
                    .ordered()
                    .iter()
                    .find(|x| x.event == e.event && x.channel == e.channel)
                    .map(|x| x.name.as_str())
                    == Some(e.name.as_str())
            {
                lines.push(format!(
                    "duplicate-route: {} alerts reach {} from more than one enabled rule",
                    e.event, e.channel
                ));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Notification audit clean: {} rule(s).",
                self.entries.len()
            ));
        }
        lines
    }
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Notification dispatch plan for job {:?}:",
            self.job
        )];
        for e in self.ordered() {
            if e.enabled {
                lines.push(format!(
                    "  send {} {} via {} (throttle {}m, quiet {}m)",
                    e.severity,
                    e.event,
                    e.channel,
                    e.throttle_min,
                    e.quiet_minutes()
                ));
            } else {
                lines.push(format!("  muted {}", e.line()));
            }
        }
        lines.push("Plan only: nothing was sent and the daemon does not yet dispatch.".into());
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "notification rules: job {:?}, {} rule(s), {} enabled",
            self.job,
            self.entries.len(),
            self.entries.iter().filter(|e| e.enabled).count()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.ordered()
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.findings().into_iter().take(max));
        lines.extend(self.plan().into_iter().take(max));
        lines.push("Recorded notification rules only: nothing was sent.".into());
        lines
    }
    pub fn demo() -> NotificationRulesBook {
        NotificationRulesBook::parse_spec("nightly", "600", "Failure page|failure|critical|desktop|0|0|0|yes;Success digest|success|info|email-label|1320|420|0|yes;Verify warn|verify|warn|desktop|1320|420|60|no").expect("demo notification_rules book is valid")
    }
}

impl NotificationRulesBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-notification-rules v1\n");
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
    pub fn decode(text: &str) -> Result<NotificationRulesBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-notification-rules v1") {
            return Err("notification_rules file has an unknown header".into());
        }
        let mut book: Option<NotificationRulesBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("notification_rules file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(NotificationRulesBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("notification_rules entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "notification_rules file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("notification_rules file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const NOTIFICATION_RULES_FILE: &str = "notification-rules.txt";
pub fn notification_rules_path(dir: &Path) -> PathBuf {
    dir.join(NOTIFICATION_RULES_FILE)
}
pub fn load_notification_rules(dir: &Path) -> Result<Option<NotificationRulesBook>, String> {
    let path = notification_rules_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "notification_rules {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!(
            "notification_rules file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("notification_rules file {} is not UTF-8", path.display()))?;
    NotificationRulesBook::decode(&text).map(Some)
}
pub fn save_notification_rules(
    dir: &Path,
    book: &NotificationRulesBook,
) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = notification_rules_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "notification_rules {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".notification_rules.tmp-{}-{}",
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
    fn demo_audit_plan_and_steps() {
        let mut book = NotificationRulesBook::demo();
        let f = book.findings().join("\n");
        assert!(
            f.contains("unthrottled-success: rule \"Success digest\""),
            "{f}"
        );
        assert!(f.contains("disabled: rule \"Verify warn\""), "{f}");
        assert!(book
            .plan()
            .join("\n")
            .contains("send critical failure via desktop"));
        assert!(
            book.apply_record("disable:Failure page").is_err(),
            "critical cannot disable"
        );
        book.apply_record("throttle:Success digest:1440").unwrap();
        book.apply_record("enable:Verify warn").unwrap();
        assert!(
            book.apply_record("Failure page|failure|critical|desktop|0|0|0|yes")
                .is_err(),
            "duplicate"
        );
    }
    #[test]
    fn bounds_refuse() {
        assert!(
            NotificationRulesBook::parse_spec(
                "J",
                "600",
                "A|failure|critical|desktop|60|120|0|yes"
            )
            .is_err(),
            "critical quiet"
        );
        assert!(NotificationRulesBook::parse_spec(
            "J",
            "600",
            "A|failure|warn|https://x|0|0|0|yes"
        )
        .is_err());
        assert!(NotificationRulesBook::parse_spec("J", "0", "").is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = NotificationRulesBook::demo();
        assert_eq!(NotificationRulesBook::decode(&book.encode()).unwrap(), book);
        assert!(NotificationRulesBook::decode("nope\n").is_err());
        assert!(NotificationRulesBook::decode(&format!("{}junk\n", book.encode())).is_err());
        assert!(NotificationRulesBook::parse_spec("password=<redacted>", "", "").is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-notification_rules-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_notification_rules(&dir).unwrap(), None);
        save_notification_rules(&dir, &book).unwrap();
        assert_eq!(load_notification_rules(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(notification_rules_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(notification_rules_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, notification_rules_path(&dir)).unwrap();
            assert!(load_notification_rules(&dir).is_err());
            assert!(save_notification_rules(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof153_notification_spec_exact_no_trim_repair() {
        for bad in [
            " Failure page|failure|critical|desktop|0|0|0|yes",
            "Failure page| failure|critical|desktop|0|0|0|yes",
            "Failure page|failure|critical|desktop| 0|0|0|yes",
            "Failure page|failure|critical|desktop|0|0|0| yes",
        ] {
            assert!(NotificationRule::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(NotificationRulesBook::parse_spec(" nightly", "600", "").is_err());
        assert!(NotificationRulesBook::parse_spec("nightly", " 600", "").is_err());
        assert!(NotificationRulesBook::parse_spec(
            "nightly",
            "600",
            "A|failure|critical|desktop|0|0|0|yes;;B|success|info|desktop|0|0|0|yes"
        )
        .is_err());
        let mut book = NotificationRulesBook::demo();
        assert!(book.apply_record(" enable:Verify warn").is_err());
        assert!(book.apply_record("throttle:Verify warn: 30").is_err());
        assert!(
            NotificationRule::parse_spec("Failure page|failure|critical|desktop|0|0|0|yes").is_ok()
        );
    }
}
