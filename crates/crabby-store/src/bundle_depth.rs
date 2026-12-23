//! Store app-bundle depth (Leap-43): bundle updates,
//! partial-refund plans and bundle-gifting plans over the
//! Leap-35 bundles and complete-my-bundle quote (which
//! already exist and are not rebuilt here), shared by the
//! Store detail dialog, the `--bundle-depth` CLI and the
//! `bundle_depth_list` / `_record` agent verbs.
//!
//! Honest scope: recorded local model only. There is no
//! checkout, refund rail or gift delivery; every plan
//! says so and nothing is charged, refunded or sent.
//! Illegal state transitions refuse. Persistence is
//! strict atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse rather
//! than clamp.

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

pub const STATES: [&str; 6] = [
    "active",
    "update-pending",
    "updated",
    "partially-refunded",
    "gift-pending",
    "gifted",
];
pub const MAX_PRICE_CENTS: u64 = 100_000_000;

pub fn money(cents: u64, currency: &str) -> String {
    format!("{currency} {}.{:02}", cents / 100, cents % 100)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleDepthEntry {
    pub bundle_id: String,
    pub title: String,
    pub currency: String,
    pub paid_cents: u64,
    pub owned_items: Vec<String>,
    pub total_items: u64,
    pub state: String,
    /// Pending update app / gift recipient / refunded app,
    /// or "-" when none is recorded.
    pub pending: String,
    pub pending_cents: u64,
}
impl BundleDepthEntry {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.bundle_id, "bundle depth id", 96)?;
        valid_text(&self.title, "bundle depth title", 96)?;
        if self.currency.len() != 3 || !self.currency.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(format!(
                "bundle depth currency {:?} wants a 3-letter code; refusing",
                self.currency
            ));
        }
        if self.paid_cents > MAX_PRICE_CENTS || self.pending_cents > MAX_PRICE_CENTS {
            return Err("bundle depth price out of range; refusing".into());
        }
        if self.total_items < 2 || self.total_items > 20 {
            return Err(format!(
                "bundle depth total items {} wants 2..=20; refusing",
                self.total_items
            ));
        }
        if self.owned_items.len() as u64 > self.total_items {
            return Err("bundle depth owned items exceed the bundle total; refusing".into());
        }
        for (i, item) in self.owned_items.iter().enumerate() {
            valid_text(item, "bundle depth owned item", 96)?;
            if self.owned_items[..i]
                .iter()
                .any(|o| o.eq_ignore_ascii_case(item))
            {
                return Err(format!(
                    "bundle depth owned item {item:?} is recorded twice; refusing"
                ));
            }
        }
        if !STATES.contains(&self.state.as_str()) {
            return Err(format!(
                "bundle depth state {:?} wants one of {}; refusing",
                self.state,
                STATES.join("|")
            ));
        }
        if self.pending != "-" {
            valid_text(&self.pending, "bundle depth pending", 96)?;
        }
        match self.state.as_str() {
            "update-pending" | "gift-pending" if self.pending == "-" => {
                return Err(format!(
                    "bundle depth {:?} is {} with nothing pending; refusing",
                    self.bundle_id, self.state
                ));
            }
            _ => {}
        }
        Ok(())
    }
    /// Spec: `id|title|currency|paid-cents|owned,owned|total|state|pending|pending-cents`
    /// (owned may be `-`, pending may be `-`).
    pub fn parse_spec(spec: &str) -> Result<BundleDepthEntry, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 9 {
            return Err(format!(
                "bundle depth spec {spec:?} wants id|title|currency|paid-cents|owned|total|state|pending|pending-cents"
            ));
        }
        let owned_items = if parts[4] == "-" {
            Vec::new()
        } else {
            parts[4].split(',').map(str::to_string).collect()
        };
        let entry = BundleDepthEntry {
            bundle_id: parts[0].into(),
            title: parts[1].into(),
            currency: parts[2].into(),
            paid_cents: num(parts[3], "bundle depth paid cents")?,
            owned_items,
            total_items: num(parts[5], "bundle depth total items")?,
            state: parts[6].into(),
            pending: parts[7].into(),
            pending_cents: num(parts[8], "bundle depth pending cents")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.bundle_id,
            self.title,
            self.currency,
            self.paid_cents,
            if self.owned_items.is_empty() {
                "-".into()
            } else {
                self.owned_items.join(",")
            },
            self.total_items,
            self.state,
            self.pending,
            self.pending_cents
        )
    }
    pub fn line(&self) -> String {
        format!(
            "bundle {:?} {:?} {} paid, {}/{} item(s) owned, {}",
            self.bundle_id,
            self.title,
            money(self.paid_cents, &self.currency),
            self.owned_items.len(),
            self.total_items,
            self.state
        )
    }
    /// Pro-rata cap for refunding one owned item.
    pub fn refund_cap_cents(&self) -> u64 {
        if self.total_items == 0 {
            0
        } else {
            self.paid_cents / self.total_items
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleDepthBook {
    pub library: String,
    pub entries: Vec<BundleDepthEntry>,
}
impl Default for BundleDepthBook {
    fn default() -> Self {
        BundleDepthBook {
            library: "library".into(),
            entries: Vec::new(),
        }
    }
}
impl BundleDepthBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.library, "bundle depth library", 96)?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} bundles; refusing"));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i]
                .iter()
                .any(|e| e.bundle_id.eq_ignore_ascii_case(&entry.bundle_id))
            {
                return Err(format!(
                    "bundle depth {:?} is recorded twice; refusing",
                    entry.bundle_id
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![self.library.clone()]
    }
    fn from_header(parts: Vec<String>) -> Result<BundleDepthBook, String> {
        if parts.len() != 1 {
            return Err("bundle depth book record is malformed".into());
        }
        Ok(BundleDepthBook {
            library: parts[0].clone(),
            entries: Vec::new(),
        })
    }
    fn entry_specs(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.spec()).collect()
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = BundleDepthEntry::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} bundles; refusing"));
        }
        if self
            .entries
            .iter()
            .any(|e| e.bundle_id.eq_ignore_ascii_case(&entry.bundle_id))
        {
            return Err(format!(
                "bundle depth {:?} already recorded; refusing duplicate",
                entry.bundle_id
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    pub fn parse_spec(
        library: &str,
        _header: &str,
        entries: &str,
    ) -> Result<BundleDepthBook, String> {
        let mut book = BundleDepthBook {
            library: library.into(),
            ..BundleDepthBook::default()
        };
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    fn entry_mut(&mut self, bundle_id: &str) -> Result<&mut BundleDepthEntry, String> {
        self.entries
            .iter_mut()
            .find(|e| e.bundle_id.eq_ignore_ascii_case(bundle_id))
            .ok_or_else(|| format!("bundle depth {bundle_id:?} is not recorded; refusing"))
    }
    /// Record one bundle, or a lifecycle step:
    /// `update:<id>:<added-app>:<price-cents>` then
    /// `apply-update:<id>`; `refund:<id>:<app>:<cents>`
    /// (pro-rata capped, owned item only);
    /// `gift:<id>:<recipient>` then `confirm-gift:<id>`.
    /// Illegal transitions refuse; nothing is charged,
    /// refunded or sent.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let note = "Recorded model only: no checkout, refund or gift was executed.";
        if let Some(rest) = spec.strip_prefix("update:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err("bundle update wants update:<id>:<added-app>:<price-cents>".into());
            }
            let price = num(parts[2], "bundle update price cents")?;
            if price == 0 || price > MAX_PRICE_CENTS {
                return Err("bundle update price out of range; refusing".into());
            }
            valid_text(parts[1], "bundle update added app", 96)?;
            let entry = self.entry_mut(parts[0])?;
            if !matches!(entry.state.as_str(), "active" | "updated") {
                return Err(format!(
                    "bundle {:?} is {}; an update can only start from active/updated, refusing",
                    entry.bundle_id, entry.state
                ));
            }
            if entry
                .owned_items
                .iter()
                .any(|o| o.eq_ignore_ascii_case(parts[1]))
            {
                return Err(format!(
                    "bundle {:?} already owns {:?}; refusing update",
                    entry.bundle_id, parts[1]
                ));
            }
            entry.state = "update-pending".into();
            entry.pending = parts[1].into();
            entry.pending_cents = price;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!(
                    "Update plan recorded: {line}; adding {:?} would cost {}.",
                    parts[1],
                    money(
                        price,
                        &self
                            .entries
                            .iter()
                            .find(|e| e.bundle_id.eq_ignore_ascii_case(parts[0]))
                            .map(|e| e.currency.clone())
                            .unwrap_or_default()
                    )
                ),
                note.into(),
            ]);
        }
        if let Some(id) = spec.strip_prefix("apply-update:") {
            let entry = self.entry_mut(id)?;
            if entry.state != "update-pending" {
                return Err(format!(
                    "bundle {:?} is {}; apply-update needs update-pending, refusing",
                    entry.bundle_id, entry.state
                ));
            }
            let added = entry.pending.clone();
            entry.owned_items.push(added.clone());
            if (entry.owned_items.len() as u64) > entry.total_items {
                entry.total_items = entry.owned_items.len() as u64;
            }
            entry.paid_cents += entry.pending_cents;
            entry.state = "updated".into();
            entry.pending = "-".into();
            entry.pending_cents = 0;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!(
                    "Update recorded: {line}; {:?} now owned in the model.",
                    added
                ),
                note.into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("refund:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err("bundle refund wants refund:<id>:<app>:<cents>".into());
            }
            let cents = num(parts[2], "bundle refund cents")?;
            let entry = self.entry_mut(parts[0])?;
            if !matches!(entry.state.as_str(), "active" | "updated") {
                return Err(format!(
                    "bundle {:?} is {}; a partial refund can only start from active/updated, refusing",
                    entry.bundle_id, entry.state
                ));
            }
            let app = parts[1];
            if !entry
                .owned_items
                .iter()
                .any(|o| o.eq_ignore_ascii_case(app))
            {
                return Err(format!(
                    "bundle {:?} does not own {app:?}; refusing refund",
                    entry.bundle_id
                ));
            }
            let cap = entry.refund_cap_cents();
            if cents == 0 || cents > cap {
                return Err(format!(
                    "bundle refund {} exceeds the pro-rata cap {} for one of {} items; refusing",
                    money(cents, &entry.currency),
                    money(cap, &entry.currency),
                    entry.total_items
                ));
            }
            entry.owned_items.retain(|o| !o.eq_ignore_ascii_case(app));
            entry.paid_cents -= cents;
            entry.state = "partially-refunded".into();
            entry.pending = app.into();
            entry.pending_cents = cents;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Partial-refund plan recorded: {line}; {app:?} would be refunded."),
                note.into(),
            ]);
        }
        if let Some(rest) = spec.strip_prefix("gift:") {
            let (id, recipient) = rest
                .split_once(':')
                .ok_or("bundle gift wants gift:<id>:<recipient>")?;
            valid_text(recipient, "bundle gift recipient", 96)?;
            let entry = self.entry_mut(id)?;
            if entry.state != "active" {
                return Err(format!(
                    "bundle {:?} is {}; only an active bundle can be gifted, refusing",
                    entry.bundle_id, entry.state
                ));
            }
            if (entry.owned_items.len() as u64) < entry.total_items {
                return Err(format!(
                    "bundle {:?} is incomplete ({}/{} owned); refusing to gift",
                    entry.bundle_id,
                    entry.owned_items.len(),
                    entry.total_items
                ));
            }
            entry.state = "gift-pending".into();
            entry.pending = recipient.into();
            entry.pending_cents = 0;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Gift plan recorded: {line}; recipient {:?}.", recipient),
                note.into(),
            ]);
        }
        if let Some(id) = spec.strip_prefix("confirm-gift:") {
            let entry = self.entry_mut(id)?;
            if entry.state != "gift-pending" {
                return Err(format!(
                    "bundle {:?} is {}; confirm-gift needs gift-pending, refusing",
                    entry.bundle_id, entry.state
                ));
            }
            let recipient = entry.pending.clone();
            entry.state = "gifted".into();
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Gift recorded: {line}; recipient {recipient:?} in the model."),
                note.into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line} in library {:?}.", self.library),
            note.into(),
        ])
    }
    /// Audit: incomplete bundles, pending steps, refunded
    /// and gifted bundles still holding owned items.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no bundle-depth entries recorded".into());
        }
        for entry in &self.entries {
            if (entry.owned_items.len() as u64) < entry.total_items && entry.state == "active" {
                lines.push(format!(
                    "incomplete: bundle {:?} owns {}/{} items (complete-my-bundle quote applies)",
                    entry.bundle_id,
                    entry.owned_items.len(),
                    entry.total_items
                ));
            }
            match entry.state.as_str() {
                "update-pending" => lines.push(format!(
                    "update-pending: bundle {:?} would add {:?} for {}",
                    entry.bundle_id,
                    entry.pending,
                    money(entry.pending_cents, &entry.currency)
                )),
                "gift-pending" => lines.push(format!(
                    "gift-pending: bundle {:?} would go to {:?}",
                    entry.bundle_id, entry.pending
                )),
                "partially-refunded" => lines.push(format!(
                    "partially-refunded: bundle {:?} refunded {:?} for {} in the model",
                    entry.bundle_id,
                    entry.pending,
                    money(entry.pending_cents, &entry.currency)
                )),
                "gifted" => lines.push(format!(
                    "gifted: bundle {:?} is recorded gifted to {:?}",
                    entry.bundle_id, entry.pending
                )),
                _ => {}
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Bundle-depth audit clean: {} bundle(s), all complete and active.",
                self.entries.len()
            ));
        }
        lines
    }
    /// Next-step plan per bundle; honest no-checkout.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!("Bundle-depth plan for library {:?}:", self.library)];
        for entry in &self.entries {
            let next = match entry.state.as_str() {
                "active" if (entry.owned_items.len() as u64) < entry.total_items => {
                    "complete-my-bundle quote, update, partial refund or gift once complete"
                }
                "active" => "update, partial refund or gift",
                "update-pending" => "apply-update to record the added app",
                "updated" => "further update or partial refund",
                "partially-refunded" => "no further refund or gift in this model",
                "gift-pending" => "confirm-gift to record the gift",
                _ => "no further step",
            };
            lines.push(format!("  {} -> {next}", entry.line()));
        }
        lines.push(
            "Plan only: no checkout, refund or gift was executed and nothing was charged.".into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "bundle depth: {:?}, {} bundle(s)",
            self.library,
            self.entries.len()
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
        lines.push("Recorded model only: no checkout, refund or gift was executed.".into());
        lines
    }
    pub fn demo() -> BundleDepthBook {
        let mut book = BundleDepthBook::parse_spec(
            "library",
            "",
            "creator-pack|Creator Pack|USD|2400|paint,notes|3|active|-|0;\
             office-pack|Office Pack|USD|3900|writer,sheets,slides|3|active|-|0;\
             media-pack|Media Pack|EUR|1800|player,editor|2|active|-|0",
        )
        .expect("demo bundle depth book is valid");
        book.apply_record("update:creator-pack:pdf:600")
            .expect("demo update");
        book.apply_record("gift:office-pack:Alex")
            .expect("demo gift");
        book
    }
}

impl BundleDepthBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-bundle-depth v1\n");
        out.push_str(&format!(
            "book: {}\n",
            self.header_fields()
                .iter()
                .map(|f| esc(f))
                .collect::<Vec<_>>()
                .join("|")
        ));
        for spec in self.entry_specs() {
            out.push_str(&format!("entry: {}\n", esc(&spec)));
        }
        out
    }
    pub fn decode(text: &str) -> Result<BundleDepthBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-bundle-depth v1") {
            return Err("bundle-depth file has an unknown header".into());
        }
        let mut book: Option<BundleDepthBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("bundle-depth file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(BundleDepthBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("bundle-depth entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!("bundle-depth file has an unknown record {line:?}"));
            }
        }
        let book = book.ok_or("bundle-depth file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const BUNDLE_DEPTH_FILE: &str = "bundle-depth.txt";
pub fn bundle_depth_path(dir: &Path) -> PathBuf {
    dir.join(BUNDLE_DEPTH_FILE)
}
pub fn load_bundle_depth(dir: &Path) -> Result<Option<BundleDepthBook>, String> {
    let path = bundle_depth_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "bundle-depth {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BYTES {
        return Err(format!("bundle-depth file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("bundle-depth file {} is not UTF-8", path.display()))?;
    BundleDepthBook::decode(&text).map(Some)
}
pub fn save_bundle_depth(dir: &Path, book: &BundleDepthBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = bundle_depth_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "bundle-depth {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".bundle-depth.tmp-{}-{}",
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
        let book = BundleDepthBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("update-pending: bundle"), "{findings}");
        assert!(!book.plan().is_empty());
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(BundleDepthBook::parse_spec("L", "", "a|T|usd|100|x,y|2|active|-|0").is_err());
        assert!(BundleDepthBook::parse_spec("L", "", "a|T|USD|100|x,y|2|weird|-|0").is_err());
        let mut book = BundleDepthBook::demo();
        assert!(
            book.apply_record("creator-pack|Again|USD|100|x,y|2|active|-|0")
                .is_err(),
            "duplicate"
        );
        assert!(
            book.apply_record("refund:media-pack:player:99999").is_err(),
            "over pro-rata cap"
        );
        assert!(
            book.apply_record("gift:creator-pack:Sam").is_err(),
            "update-pending cannot gift"
        );
        assert!(
            book.apply_record("confirm-gift:media-pack").is_err(),
            "illegal transition"
        );
        book.apply_record("apply-update:creator-pack").unwrap();
        book.apply_record("refund:media-pack:player:500").unwrap();
        assert!(
            book.apply_record("gift:media-pack:Sam").is_err(),
            "refunded cannot gift"
        );
        book.apply_record("confirm-gift:office-pack").unwrap();
        assert!(
            BundleDepthBook::parse_spec("password=x", "", "a|T|USD|100|x,y|2|active|-|0").is_err()
        );
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = BundleDepthBook::demo();
        assert_eq!(BundleDepthBook::decode(&book.encode()).unwrap(), book);
        assert!(BundleDepthBook::decode("nope\n").is_err());
        assert!(BundleDepthBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-bundle-depth-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_bundle_depth(&dir).unwrap(), None);
        save_bundle_depth(&dir, &book).unwrap();
        assert_eq!(load_bundle_depth(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(bundle_depth_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(bundle_depth_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, bundle_depth_path(&dir)).unwrap();
            assert!(load_bundle_depth(&dir).is_err());
            assert!(save_bundle_depth(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
