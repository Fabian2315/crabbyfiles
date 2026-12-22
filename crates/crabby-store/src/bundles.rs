//! App bundles + complete-my-bundle pricing (Leap-35):
//! the shared model behind the Store bundles dialog, the
//! `--bundles` CLI and the `bundle_quote` / `bundle_plan`
//! agent verbs.
//!
//! A bundle lists apps with their individual prices and a
//! bundle price below the sum. The complete-my-bundle
//! quote credits the individual prices of items already
//! owned against the bundle price (floored at zero), names
//! the exact missing apps, and compares against buying the
//! missing apps separately. Honest scope: prices are
//! recorded labels in cents — there is no store backend,
//! checkout or payment, so a recorded plan buys nothing
//! and every surface says so. A bundle priced at or above
//! its parts, duplicate items, or an already-complete
//! bundle plan refuse. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const BUNDLES_FILE: &str = "bundles.txt";
pub const MAX_BUNDLES_BYTES: usize = 256 * 1024;
pub const MAX_BUNDLES: usize = 200;
pub const MAX_ITEMS: usize = 20;
pub const MAX_PLANS: usize = 200;
pub const MAX_PRICE_CENTS: u64 = 100_000_000;
pub const MAX_LABEL_CHARS: usize = 96;

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("bundle {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "bundle {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("bundle {what} holds control characters"));
    }
    Ok(())
}

pub fn money(cents: u64, currency: &str) -> String {
    format!("{currency} {}.{:02}", cents / 100, cents % 100)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleItem {
    pub app_id: String,
    pub price_cents: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub id: String,
    pub title: String,
    pub currency: String,
    pub bundle_price_cents: u64,
    pub items: Vec<BundleItem>,
}

impl Bundle {
    pub fn new(
        id: &str,
        title: &str,
        currency: &str,
        bundle_price_cents: u64,
        items: Vec<BundleItem>,
    ) -> Result<Bundle, String> {
        valid_label(id, "id")?;
        valid_label(title, "title")?;
        if currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(format!(
                "bundle currency {currency:?} is not a 3-letter uppercase code; refusing"
            ));
        }
        if !(2..=MAX_ITEMS).contains(&items.len()) {
            return Err(format!(
                "bundle has {} items; 2..={MAX_ITEMS} required, refusing",
                items.len()
            ));
        }
        for item in &items {
            valid_label(&item.app_id, "item app id")?;
            if item.price_cents == 0 || item.price_cents > MAX_PRICE_CENTS {
                return Err(format!(
                    "bundle item {} price {} cents out of range; refusing",
                    item.app_id, item.price_cents
                ));
            }
            if items.iter().filter(|i| i.app_id == item.app_id).count() > 1 {
                return Err(format!("bundle repeats app {:?}; refusing", item.app_id));
            }
        }
        let sum: u64 = items.iter().map(|i| i.price_cents).sum();
        if bundle_price_cents == 0 || bundle_price_cents >= sum {
            return Err(format!(
                "bundle price {} is not below the parts sum {}; refusing",
                money(bundle_price_cents, currency),
                money(sum, currency)
            ));
        }
        Ok(Bundle {
            id: id.to_string(),
            title: title.to_string(),
            currency: currency.to_string(),
            bundle_price_cents,
            items,
        })
    }

    /// Parse `id|title|USD|bundle_cents|app:cents,app:cents`.
    pub fn parse_spec(spec: &str) -> Result<Bundle, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 5 {
            return Err("bundle spec is id|title|USD|bundle_cents|app:cents,app:cents".into());
        }
        let bundle_price_cents: u64 = crate::parse_canonical_u64(parts[3])
            .ok_or_else(|| format!("bundle price {:?} is not canonical cents", parts[3]))?;
        let mut items = Vec::new();
        for item in parts[4].split(',').filter(|i| !i.is_empty()) {
            let (app_id, cents) = item
                .rsplit_once(':')
                .ok_or_else(|| format!("bundle item {item:?} is not app:cents"))?;
            items.push(BundleItem {
                app_id: app_id.to_string(),
                price_cents: crate::parse_canonical_u64(cents)
                    .ok_or_else(|| format!("bundle item {item:?} price is not canonical cents"))?,
            });
        }
        Bundle::new(parts[0], parts[1], parts[2], bundle_price_cents, items)
    }

    pub fn spec(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.id,
            self.title,
            self.currency,
            self.bundle_price_cents,
            self.items
                .iter()
                .map(|i| format!("{}:{}", i.app_id, i.price_cents))
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    pub fn parts_sum_cents(&self) -> u64 {
        self.items.iter().map(|i| i.price_cents).sum()
    }

    /// Complete-my-bundle quote: owned items credit their
    /// individual price against the bundle price.
    pub fn quote(&self, owned: &[String]) -> Result<BundleQuote, String> {
        for app in owned {
            valid_label(app, "owned app id")?;
            if owned.iter().filter(|o| *o == app).count() > 1 {
                return Err(format!("owned list repeats {app:?}; refusing"));
            }
        }
        let (mut owned_items, mut missing) = (Vec::new(), Vec::new());
        for item in &self.items {
            if owned.contains(&item.app_id) {
                owned_items.push(item.clone());
            } else {
                missing.push(item.clone());
            }
        }
        let owned_credit: u64 = owned_items.iter().map(|i| i.price_cents).sum();
        let missing_sum: u64 = missing.iter().map(|i| i.price_cents).sum();
        let complete_price = self.bundle_price_cents.saturating_sub(owned_credit);
        Ok(BundleQuote {
            bundle_id: self.id.clone(),
            title: self.title.clone(),
            currency: self.currency.clone(),
            owned: owned_items,
            missing,
            owned_credit_cents: owned_credit,
            complete_price_cents: complete_price,
            missing_sum_cents: missing_sum,
            // Saving vs buying the missing apps separately;
            // negative when completing costs more (possible
            // when the owned credit is small) — reported,
            // never hidden.
            saving_cents: missing_sum as i64 - complete_price as i64,
        })
    }

    pub fn line(&self) -> String {
        format!(
            "{} {:?}: {} apps, {} (parts {})",
            self.id,
            self.title,
            self.items.len(),
            money(self.bundle_price_cents, &self.currency),
            money(self.parts_sum_cents(), &self.currency)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleQuote {
    pub bundle_id: String,
    pub title: String,
    pub currency: String,
    pub owned: Vec<BundleItem>,
    pub missing: Vec<BundleItem>,
    pub owned_credit_cents: u64,
    pub complete_price_cents: u64,
    pub missing_sum_cents: u64,
    pub saving_cents: i64,
}

impl BundleQuote {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "Complete-my-bundle quote for {} {:?}",
            self.bundle_id, self.title
        )];
        lines.push(format!(
            "Owned: {} (credit {})",
            if self.owned.is_empty() {
                "-".to_string()
            } else {
                self.owned
                    .iter()
                    .map(|i| i.app_id.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            money(self.owned_credit_cents, &self.currency)
        ));
        lines.push(format!(
            "Missing: {} (separately {})",
            if self.missing.is_empty() {
                "-".to_string()
            } else {
                self.missing
                    .iter()
                    .map(|i| i.app_id.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            money(self.missing_sum_cents, &self.currency)
        ));
        if self.is_complete() {
            lines.push("Already complete: nothing to buy.".into());
        } else {
            lines.push(format!(
                "Complete for {} (saving {} vs buying separately)",
                money(self.complete_price_cents, &self.currency),
                if self.saving_cents >= 0 {
                    money(self.saving_cents as u64, &self.currency)
                } else {
                    format!("-{}", money((-self.saving_cents) as u64, &self.currency))
                }
            ));
        }
        lines.push(
            "Quote only: no store backend, checkout or payment exists; nothing is bought.".into(),
        );
        lines
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundlePlan {
    pub bundle_id: String,
    pub missing: Vec<String>,
    pub complete_price_cents: u64,
    pub currency: String,
    pub created_unix: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bundles {
    pub bundles: Vec<Bundle>,
    pub plans: Vec<BundlePlan>,
}

impl Bundles {
    pub fn get(&self, id: &str) -> Option<&Bundle> {
        self.bundles.iter().find(|b| b.id == id)
    }

    pub fn record_bundle(&mut self, bundle: Bundle) -> Result<String, String> {
        if let Some(existing) = self.bundles.iter_mut().find(|b| b.id == bundle.id) {
            *existing = bundle;
            return Ok(existing.line());
        }
        if self.bundles.len() >= MAX_BUNDLES {
            return Err(format!("already {MAX_BUNDLES} bundles recorded; refusing"));
        }
        let line = bundle.line();
        self.bundles.push(bundle);
        Ok(line)
    }

    /// Record a complete-my-bundle plan. Already-complete
    /// bundles refuse: there is nothing to plan.
    pub fn record_plan(
        &mut self,
        bundle_id: &str,
        owned: &[String],
        now: u64,
    ) -> Result<BundleQuote, String> {
        let bundle = self
            .get(bundle_id)
            .ok_or_else(|| format!("no bundle {bundle_id:?} recorded"))?
            .clone();
        let quote = bundle.quote(owned)?;
        if quote.is_complete() {
            return Err(format!(
                "bundle {bundle_id} is already complete; nothing to plan, refusing"
            ));
        }
        if self.plans.len() >= MAX_PLANS {
            return Err(format!("already {MAX_PLANS} bundle plans; refusing"));
        }
        self.plans.push(BundlePlan {
            bundle_id: bundle_id.to_string(),
            missing: quote.missing.iter().map(|i| i.app_id.clone()).collect(),
            complete_price_cents: quote.complete_price_cents,
            currency: quote.currency.clone(),
            created_unix: now,
        });
        Ok(quote)
    }

    pub fn summary(&self) -> String {
        format!(
            "bundles: {} recorded, {} complete-my-bundle plan(s)",
            self.bundles.len(),
            self.plans.len()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.bundles.is_empty() {
            lines.push("No bundles recorded yet.".into());
        }
        for bundle in self.bundles.iter().take(max) {
            lines.push(bundle.line());
        }
        for plan in self.plans.iter().take(max) {
            lines.push(format!(
                "plan {}: complete {} for {}",
                plan.bundle_id,
                plan.missing.join(", "),
                money(plan.complete_price_cents, &plan.currency)
            ));
        }
        lines.push(
            "Local records only: no checkout or payment exists, so plans buy nothing.".into(),
        );
        lines
    }

    /// Labelled demo fixture (in-memory only).
    pub fn demo() -> Bundles {
        let mut bundles = Bundles::default();
        let _ = bundles.record_bundle(
            Bundle::parse_spec(
                "crabby-essentials|Crabby Essentials|USD|1499|com.crabbyfiles.notes:499,com.crabbyfiles.mail:799,com.crabbyfiles.calendar:699",
            )
            .expect("demo bundle is valid"),
        );
        let _ = bundles.record_bundle(
            Bundle::parse_spec(
                "creator-pack|Creator Pack|USD|2499|com.example.photo-editor:1499,com.example.video-editor:1999",
            )
            .expect("demo bundle is valid"),
        );
        let _ = bundles.record_plan(
            "crabby-essentials",
            &["com.crabbyfiles.notes".to_string()],
            1_700_000_000,
        );
        bundles
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-bundles v1\n");
        for bundle in &self.bundles {
            out.push_str(&format!("bundle: {}\n", esc(&bundle.spec())));
        }
        for plan in &self.plans {
            out.push_str(&format!(
                "plan: {}|{}|{}|{}|{}\n",
                esc(&plan.bundle_id),
                plan.missing
                    .iter()
                    .map(|m| esc(m))
                    .collect::<Vec<_>>()
                    .join(","),
                plan.complete_price_cents,
                esc(&plan.currency),
                plan.created_unix
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<Bundles, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-bundles v1") {
            return Err("bundles file has an unknown header".into());
        }
        let mut bundles = Bundles::default();
        for line in lines {
            if let Some(spec) = line.strip_prefix("bundle: ") {
                let bundle = Bundle::parse_spec(&unesc(spec)?)?;
                if bundles.get(&bundle.id).is_some() {
                    return Err(format!("bundles file repeats {:?}; refusing", bundle.id));
                }
                bundles.record_bundle(bundle)?;
            } else if let Some(rest) = line.strip_prefix("plan: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 5 {
                    return Err(format!("bundle plan record {line:?} is malformed"));
                }
                let bundle_id = unesc(parts[0])?;
                if bundles.get(&bundle_id).is_none() {
                    return Err(format!(
                        "bundle plan names unknown bundle {bundle_id:?}; refusing"
                    ));
                }
                let missing = if parts[1].is_empty() {
                    return Err("bundle plan with no missing apps; refusing".into());
                } else {
                    parts[1]
                        .split(',')
                        .map(unesc)
                        .collect::<Result<Vec<_>, _>>()?
                };
                if bundles.plans.len() >= MAX_PLANS {
                    return Err(format!("bundles file over {MAX_PLANS} plans; refusing"));
                }
                bundles.plans.push(BundlePlan {
                    bundle_id,
                    missing,
                    complete_price_cents: crate::parse_canonical_u64(parts[2])
                        .ok_or_else(|| format!("bundle plan record {line:?} has a bad price"))?,
                    currency: unesc(parts[3])?,
                    created_unix: crate::parse_canonical_u64(parts[4])
                        .ok_or_else(|| format!("bundle plan record {line:?} has a bad time"))?,
                });
            } else {
                return Err(format!("bundles file has an unknown record {line:?}"));
            }
        }
        Ok(bundles)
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

pub fn bundles_path(home: &Path) -> PathBuf {
    home.join(BUNDLES_FILE)
}

pub fn load_bundles(home: &Path) -> Result<Option<Bundles>, String> {
    let path = bundles_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "bundles {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_BUNDLES_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_BUNDLES_BYTES {
        return Err(format!("bundles file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("bundles file {} is not UTF-8", path.display()))?;
    Bundles::decode(&text).map(Some)
}

pub fn save_bundles(home: &Path, bundles: &Bundles) -> Result<PathBuf, String> {
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = bundles_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "bundles {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".bundles.tmp-{}-{}",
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
        f.write_all(bundles.encode().as_bytes())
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
    fn quote_credits_owned_and_names_missing() {
        let bundles = Bundles::demo();
        let bundle = bundles.get("crabby-essentials").unwrap();
        let quote = bundle.quote(&["com.crabbyfiles.notes".into()]).unwrap();
        assert_eq!(quote.owned_credit_cents, 499);
        assert_eq!(quote.complete_price_cents, 1000);
        assert_eq!(quote.missing.len(), 2);
        assert_eq!(quote.saving_cents, 1498 - 1000);
        assert!(quote.lines().join("\n").contains("nothing is bought"));
        // Nothing owned: full bundle price. All owned: complete.
        assert_eq!(bundle.quote(&[]).unwrap().complete_price_cents, 1499);
        let all: Vec<String> = bundle.items.iter().map(|i| i.app_id.clone()).collect();
        assert!(bundle.quote(&all).unwrap().is_complete());
        assert!(bundle
            .quote(&[
                "com.crabbyfiles.notes".into(),
                "com.crabbyfiles.notes".into()
            ])
            .is_err());
    }

    #[test]
    fn bad_bundles_and_complete_plan_refuse() {
        assert!(Bundle::parse_spec("b|B|USD|9999|a:100,c:200").is_err());
        assert!(Bundle::parse_spec("b|B|usd|100|a:100,c:200").is_err());
        assert!(Bundle::parse_spec("b|B|USD|100|a:100").is_err());
        assert!(Bundle::parse_spec("b|B|USD|100|a:100,a:200").is_err());
        assert!(Bundle::parse_spec("b|B").is_err());
        let mut bundles = Bundles::demo();
        let all: Vec<String> = bundles
            .get("creator-pack")
            .unwrap()
            .items
            .iter()
            .map(|i| i.app_id.clone())
            .collect();
        assert!(bundles.record_plan("creator-pack", &all, 1).is_err());
        assert!(bundles.record_plan("nope", &[], 1).is_err());
    }

    #[test]
    fn encode_decode_and_corrupt_refused() {
        let bundles = Bundles::demo();
        assert_eq!(Bundles::decode(&bundles.encode()).unwrap(), bundles);
        assert!(Bundles::decode("nope\n").is_err());
        assert!(Bundles::decode(&format!("{}junk\n", bundles.encode())).is_err());
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let dir = std::env::temp_dir().join(format!("crabby-store-bundles-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_bundles(&dir).unwrap(), None);
        save_bundles(&dir, &Bundles::demo()).unwrap();
        assert_eq!(load_bundles(&dir).unwrap(), Some(Bundles::demo()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(bundles_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, Bundles::demo().encode()).unwrap();
            fs::remove_file(bundles_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, bundles_path(&dir)).unwrap();
            assert!(load_bundles(&dir).is_err());
            assert!(save_bundles(&dir, &Bundles::demo()).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
