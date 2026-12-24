//! Store currency and region pricing (Leap-43): recorded
//! per-region price records with conversion estimates
//! labelled with their rate source and date, regional
//! availability and tax-inclusive flags, and a price
//! audit, shared by the Store detail dialog, the
//! `--region-pricing` CLI and the `region_pricing_list` /
//! `_record` agent verbs.
//!
//! Honest scope: recorded local model only. No server is
//! contacted, no live rate is fetched and nothing is
//! charged; conversions are estimates from the recorded
//! rate. Persistence is strict atomic owner-only (0600);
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

pub const MAX_PRICE_CENTS: u64 = 100_000_000;
pub const MAX_RATE_MILLI: u64 = 10_000_000;

pub fn money(cents: u64, currency: &str) -> String {
    format!("{currency} {}.{:02}", cents / 100, cents % 100)
}
fn valid_code(text: &str, len: usize, what: &str) -> Result<(), String> {
    if text.len() != len || !text.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(format!(
            "region pricing {what} {text:?} wants a {len}-letter uppercase code; refusing"
        ));
    }
    Ok(())
}
fn valid_date(text: &str) -> Result<(), String> {
    let parts: Vec<&str> = text.split('-').collect();
    let shape_ok = parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_digit()));
    let (year, month, day) = if shape_ok {
        (
            parts[0].parse::<u64>().unwrap_or(0),
            parts[1].parse::<u64>().unwrap_or(0),
            parts[2].parse::<u64>().unwrap_or(0),
        )
    } else {
        (0, 0, 0)
    };
    // Proleptic Gregorian calendar: February has 29 days only
    // in leap years (divisible by 4, except century years not
    // divisible by 400); April, June, September and November
    // have 30 days. Impossible dates refuse, never clamp.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if !shape_ok || day == 0 || day > days_in_month {
        return Err(format!(
            "region pricing rate date {text:?} wants a real YYYY-MM-DD calendar date; refusing"
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionPrice {
    pub app_id: String,
    pub region: String,
    pub currency: String,
    pub price_cents: u64,
    pub tax_inclusive: bool,
    pub available: bool,
    /// Recorded rate to the base currency, x1000
    /// (1000 = 1.000). An estimate input, never fetched.
    pub rate_milli: u64,
}
impl RegionPrice {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app_id, "region pricing app id", 96)?;
        valid_code(&self.region, 2, "region")?;
        valid_code(&self.currency, 3, "currency")?;
        if self.price_cents > MAX_PRICE_CENTS {
            return Err("region pricing price out of range; refusing".into());
        }
        if self.rate_milli == 0 || self.rate_milli > MAX_RATE_MILLI {
            return Err(format!(
                "region pricing rate {} wants 1..={MAX_RATE_MILLI} (x1000); refusing",
                self.rate_milli
            ));
        }
        Ok(())
    }
    /// Converted estimate in base-currency cents.
    pub fn converted_cents(&self) -> u64 {
        (self.price_cents as u128 * self.rate_milli as u128 / 1000) as u64
    }
    /// Spec: `app-id|region|currency|price-cents|tax(yes/no)|available(yes/no)|rate-milli`.
    pub fn parse_spec(spec: &str) -> Result<RegionPrice, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!(
                "region price spec {spec:?} wants app-id|region|currency|price-cents|tax|available|rate-milli"
            ));
        }
        let yes_no = |text: &str, what: &str| -> Result<bool, String> {
            match text {
                "yes" | "true" => Ok(true),
                "no" | "false" => Ok(false),
                other => Err(format!(
                    "region pricing {what} {other:?} wants yes or no; refusing"
                )),
            }
        };
        let entry = RegionPrice {
            app_id: parts[0].into(),
            region: parts[1].into(),
            currency: parts[2].into(),
            price_cents: num(parts[3], "region pricing price cents")?,
            tax_inclusive: yes_no(parts[4], "tax-inclusive")?,
            available: yes_no(parts[5], "available")?,
            rate_milli: num(parts[6], "region pricing rate milli")?,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.app_id,
            self.region,
            self.currency,
            self.price_cents,
            if self.tax_inclusive { "yes" } else { "no" },
            if self.available { "yes" } else { "no" },
            self.rate_milli
        )
    }
    pub fn line(&self) -> String {
        format!(
            "{:?} {} {} {}{}",
            self.app_id,
            self.region,
            money(self.price_cents, &self.currency),
            if self.tax_inclusive {
                "tax-inclusive"
            } else {
                "tax-exclusive"
            },
            if self.available { "" } else { ", unavailable" }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionPricingBook {
    pub base_currency: String,
    pub rate_source: String,
    pub rate_date: String,
    pub entries: Vec<RegionPrice>,
}
impl Default for RegionPricingBook {
    fn default() -> Self {
        RegionPricingBook {
            base_currency: "USD".into(),
            rate_source: "recorded".into(),
            rate_date: "2026-12-19".into(),
            entries: Vec::new(),
        }
    }
}
impl RegionPricingBook {
    pub fn validate(&self) -> Result<(), String> {
        valid_code(&self.base_currency, 3, "base currency")?;
        valid_text(&self.rate_source, "region pricing rate source", 96)?;
        valid_date(&self.rate_date)?;
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} prices; refusing"));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i]
                .iter()
                .any(|e| e.app_id.eq_ignore_ascii_case(&entry.app_id) && e.region == entry.region)
            {
                return Err(format!(
                    "region price {:?} in {} is recorded twice; refusing",
                    entry.app_id, entry.region
                ));
            }
        }
        Ok(())
    }
    fn header_fields(&self) -> Vec<String> {
        vec![
            self.base_currency.clone(),
            self.rate_source.clone(),
            self.rate_date.clone(),
        ]
    }
    fn from_header(parts: Vec<String>) -> Result<RegionPricingBook, String> {
        if parts.len() != 3 {
            return Err("region pricing book record is malformed".into());
        }
        Ok(RegionPricingBook {
            base_currency: parts[0].clone(),
            rate_source: parts[1].clone(),
            rate_date: parts[2].clone(),
            entries: Vec::new(),
        })
    }
    fn entry_specs(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.spec()).collect()
    }
    pub fn record_entry(&mut self, spec: &str) -> Result<String, String> {
        let entry = RegionPrice::parse_spec(spec)?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} prices; refusing"));
        }
        if self
            .entries
            .iter()
            .any(|e| e.app_id.eq_ignore_ascii_case(&entry.app_id) && e.region == entry.region)
        {
            return Err(format!(
                "region price {:?} in {} already recorded; refusing duplicate",
                entry.app_id, entry.region
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    /// Header: `rate-source|rate-date`; owner is the base
    /// currency; entries as in `RegionPrice::parse_spec`.
    pub fn parse_spec(
        base_currency: &str,
        header: &str,
        entries: &str,
    ) -> Result<RegionPricingBook, String> {
        let mut book = RegionPricingBook {
            base_currency: base_currency.into(),
            ..RegionPricingBook::default()
        };
        if !header.is_empty() {
            let parts: Vec<&str> = header.split('|').collect();
            if parts.len() != 2 {
                return Err(format!(
                    "region pricing header {header:?} wants rate-source|rate-date"
                ));
            }
            book.rate_source = parts[0].into();
            book.rate_date = parts[1].into();
        }
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record_entry(part)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    /// Record one price, or
    /// `availability:<app-id>:<region>:<yes/no>`.
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        if let Some(rest) = spec.strip_prefix("availability:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err(
                    "region availability wants availability:<app-id>:<region>:<yes/no>".into(),
                );
            }
            let available = match parts[2] {
                "yes" | "true" => true,
                "no" | "false" => false,
                other => {
                    return Err(format!(
                        "region availability {other:?} wants yes or no; refusing"
                    ))
                }
            };
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.app_id.eq_ignore_ascii_case(parts[0]) && e.region == parts[1])
                .ok_or_else(|| {
                    format!(
                        "region price {:?} in {} is not recorded; refusing",
                        parts[0], parts[1]
                    )
                })?;
            entry.available = available;
            let line = entry.line();
            self.validate()?;
            return Ok(vec![
                format!("Updated {line}."),
                "Recorded model only: no server was contacted and nothing was charged.".into(),
            ]);
        }
        let line = self.record_entry(spec)?;
        self.validate()?;
        Ok(vec![
            format!(
                "Recorded {line} (rate source {:?}, {}).",
                self.rate_source, self.rate_date
            ),
            "Recorded model only: no server was contacted and nothing was charged.".into(),
        ])
    }
    /// Price audit: unavailable-but-priced, tax-flag
    /// inconsistency, converted-price variance, thin
    /// region coverage.
    pub fn findings(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no region prices recorded".into());
        }
        let mut apps: Vec<&str> = Vec::new();
        for entry in &self.entries {
            if !apps.iter().any(|a| a.eq_ignore_ascii_case(&entry.app_id)) {
                apps.push(&entry.app_id);
            }
            if !entry.available && entry.price_cents > 0 {
                lines.push(format!(
                    "unavailable-priced: {:?} in {} is unavailable but priced {}",
                    entry.app_id,
                    entry.region,
                    money(entry.price_cents, &entry.currency)
                ));
            }
            if entry.available && entry.price_cents == 0 {
                lines.push(format!(
                    "free-available: {:?} in {} is available at no recorded price",
                    entry.app_id, entry.region
                ));
            }
        }
        for app in apps {
            let mine: Vec<&RegionPrice> = self
                .entries
                .iter()
                .filter(|e| e.app_id.eq_ignore_ascii_case(app))
                .collect();
            if mine.len() < 2 {
                lines.push(format!(
                    "thin-coverage: {app:?} is priced in only {} region(s)",
                    mine.len()
                ));
            }
            if mine.iter().any(|e| e.tax_inclusive) && mine.iter().any(|e| !e.tax_inclusive) {
                lines.push(format!(
                    "tax-mixed: {app:?} mixes tax-inclusive and tax-exclusive region prices"
                ));
            }
            let converted: Vec<u64> = mine.iter().map(|e| e.converted_cents()).collect();
            if let (Some(min), Some(max)) = (converted.iter().min(), converted.iter().max()) {
                if *min > 0 && *max > min * 6 / 5 {
                    lines.push(format!(
                        "variance: {app:?} converted estimates span {} to {} (over 20 percent)",
                        money(*min, &self.base_currency),
                        money(*max, &self.base_currency)
                    ));
                }
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "Price audit clean: {} region price(s), base {}.",
                self.entries.len(),
                self.base_currency
            ));
        }
        lines
    }
    /// Conversion table: every converted figure is an
    /// estimate from the recorded rate, source and date.
    pub fn plan(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Region price audit (base {}, rate source {:?}, rate date {}):",
            self.base_currency, self.rate_source, self.rate_date
        )];
        for entry in &self.entries {
            lines.push(format!(
                "  {} = estimate {} at recorded rate {}.{:03}",
                entry.line(),
                money(entry.converted_cents(), &self.base_currency),
                entry.rate_milli / 1000,
                entry.rate_milli % 1000
            ));
        }
        lines.push(
            "Estimates only: rates are recorded facts from the named source/date, no live rate was fetched and nothing was charged."
                .into(),
        );
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "region pricing: base {}, {} price(s), rate source {:?} {}",
            self.base_currency,
            self.entries.len(),
            self.rate_source,
            self.rate_date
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
            "Recorded model only: conversions are estimates, no server was contacted.".into(),
        );
        lines
    }
    pub fn demo() -> RegionPricingBook {
        RegionPricingBook::parse_spec(
            "USD",
            "recorded fixture|2026-12-19",
            "com.example.starforge|US|USD|1999|no|yes|1000;\
             com.example.starforge|DE|EUR|2199|yes|yes|1080;\
             com.example.starforge|JP|JPY|240000|yes|no|7;\
             com.example.notes|US|USD|499|no|yes|1000",
        )
        .expect("demo region pricing book is valid")
    }
}

impl RegionPricingBook {
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-region-pricing v1\n");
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
    pub fn decode(text: &str) -> Result<RegionPricingBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-region-pricing v1") {
            return Err("region-pricing file has an unknown header".into());
        }
        let mut book: Option<RegionPricingBook> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("book: ") {
                if book.is_some() {
                    return Err("region-pricing file repeats the book record".into());
                }
                let parts: Result<Vec<String>, String> = rest.split('|').map(unesc).collect();
                book = Some(RegionPricingBook::from_header(parts?)?);
            } else if let Some(rest) = line.strip_prefix("entry: ") {
                let book = book
                    .as_mut()
                    .ok_or("region-pricing entry before the book record")?;
                book.record_entry(&unesc(rest)?)?;
            } else {
                return Err(format!(
                    "region-pricing file has an unknown record {line:?}"
                ));
            }
        }
        let book = book.ok_or("region-pricing file has no book record")?;
        book.validate()?;
        Ok(book)
    }
}

pub const REGION_PRICING_FILE: &str = "region-pricing.txt";
pub fn region_pricing_path(dir: &Path) -> PathBuf {
    dir.join(REGION_PRICING_FILE)
}
pub fn load_region_pricing(dir: &Path) -> Result<Option<RegionPricingBook>, String> {
    let path = region_pricing_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "region-pricing {} is not a regular non-symlink file; refusing",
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
            "region-pricing file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("region-pricing file {} is not UTF-8", path.display()))?;
    RegionPricingBook::decode(&text).map(Some)
}
pub fn save_region_pricing(dir: &Path, book: &RegionPricingBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = region_pricing_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "region-pricing {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".region-pricing.tmp-{}-{}",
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
        let book = RegionPricingBook::demo();
        let findings = book.findings().join("\n");
        assert!(findings.contains("unavailable-priced:"), "{findings}");
        assert!(!book.plan().is_empty());
        assert!(book.lines(50).join("\n").contains("model only"));
    }
    #[test]
    fn bounds_duplicates_and_secrets_refuse() {
        assert!(
            RegionPricingBook::parse_spec("USD", "src|19-12-2026", "a|US|USD|100|no|yes|1000")
                .is_err()
        );
        assert!(RegionPricingBook::parse_spec("USD", "", "a|USA|USD|100|no|yes|1000").is_err());
        assert!(RegionPricingBook::parse_spec("USD", "", "a|US|USD|100|no|yes|0").is_err());
        let mut book = RegionPricingBook::demo();
        assert!(
            book.apply_record("com.example.starforge|US|USD|100|no|yes|1000")
                .is_err(),
            "duplicate region"
        );
        assert!(book.apply_record("availability:nope:US:yes").is_err());
        book.apply_record("availability:com.example.starforge:JP:yes")
            .unwrap();
        assert!(!book.findings().join("\n").contains("unavailable-priced:"));
        assert!(book.plan().join("\n").contains("estimate USD"));
        assert!(RegionPricingBook::parse_spec(
            "USD",
            "password=x|2026-12-19",
            "a|US|USD|100|no|yes|1000"
        )
        .is_err());
    }
    #[test]
    fn impossible_calendar_dates_refuse() {
        for date in [
            "2026-02-31",
            "2026-02-29",
            "1900-02-29",
            "2026-04-31",
            "2026-06-31",
            "2026-09-31",
            "2026-11-31",
        ] {
            assert!(valid_date(date).is_err(), "{date} must refuse");
            assert!(
                RegionPricingBook::parse_spec(
                    "USD",
                    &format!("src|{date}"),
                    "a|US|USD|100|no|yes|1000"
                )
                .is_err(),
                "{date} must refuse via parse_spec"
            );
        }
        for date in [
            "2024-02-29",
            "2000-02-29",
            "2026-02-28",
            "1900-02-28",
            "2026-04-30",
            "2026-01-31",
            "2026-12-31",
        ] {
            assert!(valid_date(date).is_ok(), "{date} must accept");
        }
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = RegionPricingBook::demo();
        assert_eq!(RegionPricingBook::decode(&book.encode()).unwrap(), book);
        assert!(RegionPricingBook::decode("nope\n").is_err());
        assert!(RegionPricingBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-region-pricing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_region_pricing(&dir).unwrap(), None);
        save_region_pricing(&dir, &book).unwrap();
        assert_eq!(load_region_pricing(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(region_pricing_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(region_pricing_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, region_pricing_path(&dir)).unwrap();
            assert!(load_region_pricing(&dir).is_err());
            assert!(save_region_pricing(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
