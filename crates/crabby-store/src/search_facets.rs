//! Store search filters and facets (Leap-42): recorded
//! catalog entries with category, rating, price, size,
//! age rating and platforms, a strict filter model and
//! facet counts over the filtered set, shared by the
//! detail dialog, the `--search-facets` CLI and the
//! `search_facets_list` / `_record` agent verbs.
//!
//! Honest scope: recorded catalog model only. No server
//! is searched, no live catalog is read and prices are
//! recorded facts, not offers. Persistence is strict
//! atomic owner-only (0600); symlink / corrupt /
//! oversized files are refused and bounds refuse.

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
pub const SEARCH_FACETS_FILE: &str = "search-facets.txt";

pub const AGE_RATINGS: [&str; 3] = ["everyone", "teen", "mature"];
pub const PLATFORMS: [&str; 4] = ["windows", "linux", "macos", "android"];
fn age_rank(age: &str) -> u64 {
    match age {
        "everyone" => 0,
        "teen" => 1,
        _ => 2,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FacetEntry {
    pub app_id: String,
    pub category: String,
    pub rating_x10: u64,
    pub price_cents: u64,
    pub size_mb: u64,
    pub age_rating: String,
    pub platforms: Vec<String>,
}
impl FacetEntry {
    pub fn validate(&self) -> Result<(), String> {
        valid_text(&self.app_id, "facet app id", 120)?;
        valid_text(&self.category, "facet category", 60)?;
        if self.app_id.contains(char::is_whitespace) || self.category.contains(char::is_whitespace)
        {
            return Err("facet app/category holds whitespace; refusing".into());
        }
        if self.rating_x10 > 50 {
            return Err(format!(
                "facet rating {}.{} over 5.0; refusing, not clamping",
                self.rating_x10 / 10,
                self.rating_x10 % 10
            ));
        }
        if self.price_cents > 10_000_000 || self.size_mb > 1_000_000 {
            return Err("facet price/size out of bounds; refusing".into());
        }
        if !AGE_RATINGS.contains(&self.age_rating.as_str()) {
            return Err(format!(
                "facet age rating {:?} wants {}; refusing",
                self.age_rating,
                AGE_RATINGS.join("|")
            ));
        }
        if self.platforms.is_empty() {
            return Err(format!(
                "facet app {:?} lists no platform; refusing",
                self.app_id
            ));
        }
        for platform in &self.platforms {
            if !PLATFORMS.contains(&platform.as_str()) {
                return Err(format!(
                    "facet platform {platform:?} wants {}; refusing",
                    PLATFORMS.join("|")
                ));
            }
        }
        let mut seen = self.platforms.clone();
        seen.sort();
        seen.dedup();
        if seen.len() != self.platforms.len() {
            return Err(format!(
                "facet app {:?} repeats a platform; refusing",
                self.app_id
            ));
        }
        Ok(())
    }
    /// Spec: `app-id|category|rating-x10|price-cents|size-mb|age|platform,platform`.
    pub fn parse_spec(spec: &str) -> Result<FacetEntry, String> {
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 7 {
            return Err(format!("search facet spec {spec:?} wants app-id|category|rating-x10|price-cents|size-mb|age|platforms"));
        }
        let entry = FacetEntry {
            app_id: p[0].into(),
            category: p[1].into(),
            rating_x10: num(p[2], "facet rating")?,
            price_cents: num(p[3], "facet price")?,
            size_mb: num(p[4], "facet size")?,
            age_rating: p[5].into(),
            platforms: p[6].split(',').map(str::to_string).collect(),
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn line(&self) -> String {
        format!(
            "app {:?} {} {}.{} stars {} cents {} MB {} [{}]",
            self.app_id,
            self.category,
            self.rating_x10 / 10,
            self.rating_x10 % 10,
            self.price_cents,
            self.size_mb,
            self.age_rating,
            self.platforms.join(", ")
        )
    }
}

/// Strict filter: `category|free|paid|any|max-price-cents|
/// min-rating-x10|platform|max-age`, `-` means unset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FacetFilter {
    pub category: Option<String>,
    pub price: String,
    pub max_price_cents: Option<u64>,
    pub min_rating_x10: Option<u64>,
    pub platform: Option<String>,
    pub max_age: Option<String>,
}
impl Default for FacetFilter {
    fn default() -> Self {
        FacetFilter {
            category: None,
            price: "any".into(),
            max_price_cents: None,
            min_rating_x10: None,
            platform: None,
            max_age: None,
        }
    }
}
impl FacetFilter {
    pub fn parse_spec(spec: &str) -> Result<FacetFilter, String> {
        if spec.is_empty() || spec == "-" {
            return Ok(FacetFilter::default());
        }
        let p: Vec<&str> = spec.split('|').collect();
        if p.len() != 6 {
            return Err(format!("search filter spec {spec:?} wants category|free|paid|any|max-price|min-rating-x10|platform|max-age"));
        }
        let unset = |s: &str| s == "-" || s.is_empty();
        let filter = FacetFilter {
            category: if unset(p[0]) { None } else { Some(p[0].into()) },
            price: p[1].into(),
            max_price_cents: if unset(p[2]) {
                None
            } else {
                Some(num(p[2], "filter max price")?)
            },
            min_rating_x10: if unset(p[3]) {
                None
            } else {
                Some(num(p[3], "filter min rating")?)
            },
            platform: if unset(p[4]) { None } else { Some(p[4].into()) },
            max_age: if unset(p[5]) { None } else { Some(p[5].into()) },
        };
        if !matches!(filter.price.as_str(), "free" | "paid" | "any") {
            return Err(format!(
                "search filter price {:?} wants free|paid|any; refusing",
                filter.price
            ));
        }
        if filter.price == "free" && filter.max_price_cents.is_some_and(|m| m > 0) {
            return Err(
                "search filter free with a positive max price contradicts itself; refusing".into(),
            );
        }
        if filter.min_rating_x10.is_some_and(|r| r > 50) {
            return Err("search filter min rating over 5.0; refusing".into());
        }
        if let Some(platform) = &filter.platform {
            if !PLATFORMS.contains(&platform.as_str()) {
                return Err(format!(
                    "search filter platform {platform:?} wants {}; refusing",
                    PLATFORMS.join("|")
                ));
            }
        }
        if let Some(age) = &filter.max_age {
            if !AGE_RATINGS.contains(&age.as_str()) {
                return Err(format!(
                    "search filter max age {age:?} wants {}; refusing",
                    AGE_RATINGS.join("|")
                ));
            }
        }
        if let Some(category) = &filter.category {
            valid_text(category, "filter category", 60)?;
        }
        Ok(filter)
    }
    pub fn matches(&self, entry: &FacetEntry) -> bool {
        if let Some(category) = &self.category {
            if !entry.category.eq_ignore_ascii_case(category) {
                return false;
            }
        }
        match self.price.as_str() {
            "free" if entry.price_cents != 0 => return false,
            "paid" if entry.price_cents == 0 => return false,
            _ => {}
        }
        if self.max_price_cents.is_some_and(|m| entry.price_cents > m) {
            return false;
        }
        if self.min_rating_x10.is_some_and(|r| entry.rating_x10 < r) {
            return false;
        }
        if let Some(platform) = &self.platform {
            if !entry.platforms.iter().any(|p| p == platform) {
                return false;
            }
        }
        if let Some(age) = &self.max_age {
            if age_rank(&entry.age_rating) > age_rank(age) {
                return false;
            }
        }
        true
    }
    pub fn describe(&self) -> String {
        format!(
            "category {}, price {}, max price {}, min rating {}, platform {}, max age {}",
            self.category.as_deref().unwrap_or("any"),
            self.price,
            self.max_price_cents
                .map(|m| format!("{m} cents"))
                .unwrap_or_else(|| "any".into()),
            self.min_rating_x10
                .map(|r| format!("{}.{}", r / 10, r % 10))
                .unwrap_or_else(|| "any".into()),
            self.platform.as_deref().unwrap_or("any"),
            self.max_age.as_deref().unwrap_or("any")
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchFacetsBook {
    pub entries: Vec<FacetEntry>,
}
impl SearchFacetsBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} facet entries; refusing"));
        }
        for (i, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if self.entries[..i].iter().any(|e| e.app_id == entry.app_id) {
                return Err(format!(
                    "facet app {:?} is recorded twice; refusing",
                    entry.app_id
                ));
            }
        }
        Ok(())
    }
    pub fn parse_spec(entries: &str) -> Result<SearchFacetsBook, String> {
        let mut book = SearchFacetsBook::default();
        if !entries.is_empty() {
            for part in entries.split(';') {
                book.record(FacetEntry::parse_spec(part)?)?;
            }
        }
        book.validate()?;
        Ok(book)
    }
    pub fn record(&mut self, entry: FacetEntry) -> Result<String, String> {
        entry.validate()?;
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("already {MAX_ENTRIES} facet entries; refusing"));
        }
        if self.entries.iter().any(|e| e.app_id == entry.app_id) {
            return Err(format!(
                "facet app {:?} already recorded; refusing duplicate",
                entry.app_id
            ));
        }
        let line = entry.line();
        self.entries.push(entry);
        Ok(line)
    }
    pub fn apply_record(&mut self, spec: &str) -> Result<Vec<String>, String> {
        let line = self.record(FacetEntry::parse_spec(spec)?)?;
        self.validate()?;
        Ok(vec![
            format!("Recorded {line}."),
            "Recorded catalog model only: no server was searched.".into(),
        ])
    }
    pub fn filtered<'a>(&'a self, filter: &FacetFilter) -> Vec<&'a FacetEntry> {
        let mut hits: Vec<&FacetEntry> =
            self.entries.iter().filter(|e| filter.matches(e)).collect();
        hits.sort_by(|a, b| {
            b.rating_x10
                .cmp(&a.rating_x10)
                .then(a.app_id.cmp(&b.app_id))
        });
        hits
    }
    /// Facet counts over the filtered set.
    pub fn facet_counts(&self, filter: &FacetFilter) -> Vec<String> {
        let hits = self.filtered(filter);
        let mut lines = vec![format!(
            "Facets over {} matching app(s) (filter: {})",
            hits.len(),
            filter.describe()
        )];
        let mut categories: Vec<&str> = hits.iter().map(|e| e.category.as_str()).collect();
        categories.sort();
        categories.dedup();
        for category in categories {
            lines.push(format!(
                "  category {category}: {}",
                hits.iter().filter(|e| e.category == category).count()
            ));
        }
        for platform in PLATFORMS {
            let n = hits
                .iter()
                .filter(|e| e.platforms.iter().any(|p| p == platform))
                .count();
            if n > 0 {
                lines.push(format!("  platform {platform}: {n}"));
            }
        }
        let free = hits.iter().filter(|e| e.price_cents == 0).count();
        lines.push(format!("  price free: {free}, paid: {}", hits.len() - free));
        for age in AGE_RATINGS {
            let n = hits.iter().filter(|e| e.age_rating == age).count();
            if n > 0 {
                lines.push(format!("  age {age}: {n}"));
            }
        }
        lines
    }
    pub fn findings(&self, filter: &FacetFilter) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("empty: no facet entries recorded".into());
        } else if self.filtered(filter).is_empty() {
            lines.push(format!(
                "no-results: filter ({}) matches none of {} recorded app(s)",
                filter.describe(),
                self.entries.len()
            ));
        }
        if lines.is_empty() {
            lines.push(format!(
                "Search model healthy: {} of {} recorded app(s) match.",
                self.filtered(filter).len(),
                self.entries.len()
            ));
        }
        lines
    }
    pub fn summary(&self) -> String {
        format!(
            "search facets: {} recorded app(s), {} free",
            self.entries.len(),
            self.entries.iter().filter(|e| e.price_cents == 0).count()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        self.lines_filtered(&FacetFilter::default(), max)
    }
    pub fn lines_filtered(&self, filter: &FacetFilter, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        lines.extend(
            self.filtered(filter)
                .iter()
                .take(max)
                .map(|e| format!("  {}", e.line())),
        );
        lines.extend(self.facet_counts(filter).into_iter().take(max));
        lines.extend(self.findings(filter).into_iter().take(max));
        lines.push(
            "Recorded catalog model only: no server was searched and prices are recorded facts."
                .into(),
        );
        lines
    }
    pub fn demo() -> SearchFacetsBook {
        SearchFacetsBook::parse_spec(
            "com.crabbyfiles.files|productivity|48|0|42|everyone|windows,linux,macos;com.crabbyfiles.office|productivity|45|0|180|everyone|windows,linux;com.example.racer|games|42|1999|2400|teen|windows,android;com.example.notes|productivity|39|499|25|everyone|linux,macos,android")
            .expect("demo search facets book is valid")
    }
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-search-facets v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "app: {}|{}|{}|{}|{}|{}|{}\n",
                esc(&e.app_id),
                esc(&e.category),
                e.rating_x10,
                e.price_cents,
                e.size_mb,
                e.age_rating,
                e.platforms.join(",")
            ));
        }
        out
    }
    pub fn decode(text: &str) -> Result<SearchFacetsBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-search-facets v1") {
            return Err("search facets file has an unknown header".into());
        }
        let mut book = SearchFacetsBook::default();
        for line in lines {
            let rest = line
                .strip_prefix("app: ")
                .ok_or_else(|| format!("search facets file has an unknown record {line:?}"))?;
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() != 7 {
                return Err(format!("search facets record {line:?} is malformed"));
            }
            book.record(FacetEntry {
                app_id: unesc(p[0])?,
                category: unesc(p[1])?,
                rating_x10: crate::parse_canonical_u64(p[2])
                    .ok_or_else(|| "facet rating is malformed".to_string())?,
                price_cents: crate::parse_canonical_u64(p[3])
                    .ok_or_else(|| "facet price is malformed".to_string())?,
                size_mb: crate::parse_canonical_u64(p[4])
                    .ok_or_else(|| "facet size is malformed".to_string())?,
                age_rating: p[5].into(),
                platforms: p[6].split(',').map(str::to_string).collect(),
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
pub fn search_facets_path(dir: &Path) -> PathBuf {
    dir.join(SEARCH_FACETS_FILE)
}
pub fn load_search_facets(dir: &Path) -> Result<Option<SearchFacetsBook>, String> {
    let path = search_facets_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "search-facets {} is not a regular non-symlink file; refusing",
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
            "search-facets file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("search-facets file {} is not UTF-8", path.display()))?;
    SearchFacetsBook::decode(&text).map(Some)
}
pub fn save_search_facets(dir: &Path, book: &SearchFacetsBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = search_facets_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "search-facets {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".search-facets.tmp-{}-{}",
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
    fn filter_and_facet_counts() {
        let book = SearchFacetsBook::demo();
        let filter = FacetFilter::parse_spec("productivity|free|-|40|linux|everyone").unwrap();
        let hits: Vec<&str> = book
            .filtered(&filter)
            .iter()
            .map(|e| e.app_id.as_str())
            .collect();
        assert_eq!(
            hits,
            vec!["com.crabbyfiles.files", "com.crabbyfiles.office"]
        );
        let counts = book.facet_counts(&filter).join("\n");
        assert!(counts.contains("category productivity: 2"), "{counts}");
        assert!(counts.contains("price free: 2, paid: 0"), "{counts}");
        let none = FacetFilter::parse_spec("games|free|-|-|-|-").unwrap();
        assert!(book.findings(&none).join("\n").contains("no-results:"));
    }
    #[test]
    fn filter_and_entry_bounds_refuse() {
        assert!(
            FacetFilter::parse_spec("x|free|100|-|-|-").is_err(),
            "contradiction"
        );
        assert!(
            FacetFilter::parse_spec("x|any|-|51|-|-").is_err(),
            "rating ceiling"
        );
        assert!(FacetFilter::parse_spec("x|any|-|-|amiga|-").is_err());
        assert!(SearchFacetsBook::parse_spec("a|c|51|0|1|everyone|linux").is_err());
        assert!(SearchFacetsBook::parse_spec("a|c|40|0|1|everyone|linux,linux").is_err());
        let mut book = SearchFacetsBook::demo();
        assert!(
            book.apply_record("com.crabbyfiles.files|c|40|0|1|everyone|linux")
                .is_err(),
            "duplicate"
        );
        book.apply_record("com.example.paint|graphics|44|0|60|everyone|windows,linux")
            .unwrap();
        assert_eq!(book.entries.len(), 5);
    }
    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = SearchFacetsBook::demo();
        assert_eq!(SearchFacetsBook::decode(&book.encode()).unwrap(), book);
        assert!(SearchFacetsBook::decode("nope\n").is_err());
        assert!(SearchFacetsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-store-search-facets-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_search_facets(&dir).unwrap(), None);
        save_search_facets(&dir, &book).unwrap();
        assert_eq!(load_search_facets(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(search_facets_path(&dir))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(search_facets_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, search_facets_path(&dir)).unwrap();
            assert!(load_search_facets(&dir).is_err());
            assert!(save_search_facets(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
