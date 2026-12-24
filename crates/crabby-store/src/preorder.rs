//! Pre-orders (Leap-40): recorded pre-order offers
//! (app, title, release date, price, deposit, state) and
//! local reservations (edition, auto-download choice,
//! reserved / cancelled / fulfilled) with a release
//! readiness plan, shared by the detail dialog, the
//! `--preorder` CLI and the `preorder_list` /
//! `preorder_record` agent verbs.
//!
//! Honest scope: offers and reservations are recorded
//! locally. No store server, checkout or payment backend
//! exists, so nothing is charged, reserved with a
//! publisher or downloaded, and prices/deposits are
//! recorded figures only. Persistence is strict atomic
//! owner-only (0600); symlink / corrupt / oversized files
//! are refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const PREORDER_FILE: &str = "preorder.txt";
pub const MAX_PREORDER_BYTES: usize = 256 * 1024;
pub const MAX_OFFERS: usize = 200;
pub const MAX_RESERVATIONS: usize = 200;
pub const MAX_PRICE_CENTS: u64 = 100_000_000;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("preorder {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("preorder {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("preorder {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "preorder {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

fn valid_id(text: &str, what: &str) -> Result<(), String> {
    valid_text(text, what, 120)?;
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "preorder {what} {text:?} wants letters, digits, '-', '_' or '.'; refusing"
        ));
    }
    Ok(())
}

/// Strict YYYY-MM-DD with real month/day bounds (leap
/// years honoured); anything else refuses.
pub fn valid_date(text: &str) -> Result<(), String> {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err(format!("preorder date {text:?} wants YYYY-MM-DD; refusing"));
    }
    let num = |i: usize| -> Result<u32, String> {
        // Fixed-width fields are digits only: a signed field
        // ("2027-+3-15") is a second spelling of the date.
        if !parts[i].bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("preorder date {text:?} is not numeric; refusing"));
        }
        parts[i]
            .parse()
            .map_err(|_| format!("preorder date {text:?} is not numeric; refusing"))
    };
    let (year, month, day) = (num(0)?, num(1)?, num(2)?);
    if !(2020..=2100).contains(&year) || !(1..=12).contains(&month) {
        return Err(format!("preorder date {text:?} is out of range; refusing"));
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    if day == 0 || day > days {
        return Err(format!("preorder date {text:?} has no such day; refusing"));
    }
    Ok(())
}

pub fn money(cents: u64, currency: &str) -> String {
    format!("{currency} {}.{:02}", cents / 100, cents % 100)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferState {
    Announced,
    Open,
    Closed,
    Released,
    Cancelled,
}

impl OfferState {
    pub fn parse(text: &str) -> Result<OfferState, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "announced" => Ok(OfferState::Announced),
            "open" => Ok(OfferState::Open),
            "closed" => Ok(OfferState::Closed),
            "released" => Ok(OfferState::Released),
            "cancelled" => Ok(OfferState::Cancelled),
            other => Err(format!(
                "preorder offer state wants announced|open|closed|released|cancelled, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            OfferState::Announced => "announced",
            OfferState::Open => "open",
            OfferState::Closed => "closed",
            OfferState::Released => "released",
            OfferState::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub app_id: String,
    pub title: String,
    pub release_date: String,
    pub price_cents: u64,
    pub deposit_cents: u64,
    pub currency: String,
    pub state: OfferState,
}

impl Offer {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.app_id, "app id")?;
        valid_text(&self.title, "title", 160)?;
        valid_date(&self.release_date)?;
        if self.price_cents > MAX_PRICE_CENTS || self.deposit_cents > MAX_PRICE_CENTS {
            return Err(format!(
                "preorder {:?} price/deposit over bound; refusing, not clamping",
                self.app_id
            ));
        }
        if self.deposit_cents > self.price_cents {
            return Err(format!(
                "preorder {:?} deposit {} exceeds price {}; refusing",
                self.app_id,
                money(self.deposit_cents, &self.currency),
                money(self.price_cents, &self.currency)
            ));
        }
        if self.currency.len() != 3 || !self.currency.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(format!(
                "preorder currency {:?} wants a 3-letter code; refusing",
                self.currency
            ));
        }
        Ok(())
    }
    /// Spec: `app-id|title|YYYY-MM-DD|price-cents|deposit-cents|currency|state`.
    pub fn parse_spec(spec: &str) -> Result<Offer, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!(
                "preorder offer spec {spec:?} wants app-id|title|date|price-cents|deposit-cents|currency|state"
            ));
        }
        let num = |i: usize, what: &str| -> Result<u64, String> {
            crate::parse_canonical_u64(parts[i])
                .ok_or_else(|| format!("preorder {what} wants canonical cents, got {:?}", parts[i]))
        };
        let offer = Offer {
            app_id: parts[0].trim().to_string(),
            title: parts[1].trim().to_string(),
            release_date: parts[2].trim().to_string(),
            price_cents: num(3, "price")?,
            deposit_cents: num(4, "deposit")?,
            currency: parts[5].trim().to_string(),
            state: OfferState::parse(parts[6])?,
        };
        offer.validate()?;
        Ok(offer)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: {:?} releases {}, {} (deposit {}), {}",
            self.app_id,
            self.title,
            self.release_date,
            money(self.price_cents, &self.currency),
            money(self.deposit_cents, &self.currency),
            self.state.key()
        )
    }
    /// Legal transitions: announced -> open/cancelled,
    /// open -> closed/released/cancelled, closed ->
    /// released/cancelled. Released/cancelled are final.
    pub fn transition(&mut self, next: OfferState) -> Result<Vec<String>, String> {
        let legal = matches!(
            (self.state, next),
            (OfferState::Announced, OfferState::Open)
                | (OfferState::Announced, OfferState::Cancelled)
                | (OfferState::Open, OfferState::Closed)
                | (OfferState::Open, OfferState::Released)
                | (OfferState::Open, OfferState::Cancelled)
                | (OfferState::Closed, OfferState::Released)
                | (OfferState::Closed, OfferState::Cancelled)
        );
        if !legal {
            return Err(format!(
                "preorder offer {:?} cannot go {} -> {}; refusing the illegal transition",
                self.app_id,
                self.state.key(),
                next.key()
            ));
        }
        let from = self.state;
        self.state = next;
        Ok(vec![
            format!(
                "Pre-order offer {:?} ({:?}) moved {} -> {} in this local model.",
                self.app_id,
                self.title,
                from.key(),
                next.key()
            ),
            "Local state only: no publisher was contacted and nothing was charged.".into(),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationState {
    Reserved,
    Cancelled,
    Fulfilled,
}

impl ReservationState {
    pub fn parse(text: &str) -> Result<ReservationState, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "reserved" => Ok(ReservationState::Reserved),
            "cancelled" => Ok(ReservationState::Cancelled),
            "fulfilled" => Ok(ReservationState::Fulfilled),
            other => Err(format!(
                "reservation state wants reserved|cancelled|fulfilled, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            ReservationState::Reserved => "reserved",
            ReservationState::Cancelled => "cancelled",
            ReservationState::Fulfilled => "fulfilled",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub app_id: String,
    pub edition: String,
    pub auto_download: bool,
    pub state: ReservationState,
}

impl Reservation {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.app_id, "app id")?;
        valid_text(&self.edition, "edition", 80)?;
        Ok(())
    }
    pub fn line(&self) -> String {
        format!(
            "reservation {} ({}) {}{}",
            self.app_id,
            self.edition,
            self.state.key(),
            if self.auto_download {
                ", auto-download on release"
            } else {
                ""
            }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreorderBook {
    pub offers: Vec<Offer>,
    pub reservations: Vec<Reservation>,
}

impl PreorderBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.offers.len() > MAX_OFFERS || self.reservations.len() > MAX_RESERVATIONS {
            return Err("preorder book over bound; refusing".into());
        }
        let mut seen: Vec<String> = Vec::new();
        for offer in &self.offers {
            offer.validate()?;
            let key = offer.app_id.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!(
                    "preorder offer {:?} repeats; refusing a duplicate",
                    offer.app_id
                ));
            }
            seen.push(key);
        }
        for reservation in &self.reservations {
            reservation.validate()?;
            if !self
                .offers
                .iter()
                .any(|o| o.app_id.eq_ignore_ascii_case(&reservation.app_id))
            {
                return Err(format!(
                    "reservation for {:?} has no recorded offer; refusing to guess one",
                    reservation.app_id
                ));
            }
        }
        Ok(())
    }

    pub fn record_offer(&mut self, offer: Offer) -> Result<String, String> {
        offer.validate()?;
        if self
            .offers
            .iter()
            .any(|o| o.app_id.eq_ignore_ascii_case(&offer.app_id))
        {
            return Err(format!(
                "preorder offer {:?} is already recorded; refusing a duplicate",
                offer.app_id
            ));
        }
        if self.offers.len() >= MAX_OFFERS {
            return Err(format!("already {MAX_OFFERS} offers; refusing"));
        }
        let line = offer.line();
        self.offers.push(offer);
        Ok(line)
    }

    pub fn get(&self, app_id: &str) -> Option<&Offer> {
        self.offers
            .iter()
            .find(|o| o.app_id.eq_ignore_ascii_case(app_id))
    }

    /// Reserve an open offer. Announced/closed/released/
    /// cancelled offers and duplicate live reservations
    /// refuse; nothing is charged.
    pub fn reserve(
        &mut self,
        app_id: &str,
        edition: &str,
        auto_download: bool,
    ) -> Result<Vec<String>, String> {
        valid_id(app_id, "app id")?;
        valid_text(edition, "edition", 80)?;
        let offer = self.get(app_id).ok_or_else(|| {
            format!("no preorder offer {app_id:?} recorded; refusing to guess one")
        })?;
        if offer.state != OfferState::Open {
            return Err(format!(
                "preorder offer {:?} is {}; only open offers can be reserved, refusing",
                offer.app_id,
                offer.state.key()
            ));
        }
        if self
            .reservations
            .iter()
            .any(|r| r.app_id.eq_ignore_ascii_case(app_id) && r.state == ReservationState::Reserved)
        {
            return Err(format!(
                "a live reservation for {app_id:?} already exists; refusing a duplicate"
            ));
        }
        if self.reservations.len() >= MAX_RESERVATIONS {
            return Err(format!("already {MAX_RESERVATIONS} reservations; refusing"));
        }
        let (title, due, currency, release) = (
            offer.title.clone(),
            offer.price_cents - offer.deposit_cents,
            offer.currency.clone(),
            offer.release_date.clone(),
        );
        self.reservations.push(Reservation {
            app_id: app_id.to_string(),
            edition: edition.to_string(),
            auto_download,
            state: ReservationState::Reserved,
        });
        Ok(vec![
            format!(
                "Reserved {app_id:?} ({title:?}, {edition} edition) for release {release}; {} would be due on release.",
                money(due, &currency)
            ),
            "Local record only: nothing was charged and no publisher holds this reservation."
                .into(),
        ])
    }

    pub fn cancel_reservation(&mut self, app_id: &str) -> Result<Vec<String>, String> {
        valid_id(app_id, "app id")?;
        let reservation = self
            .reservations
            .iter_mut()
            .find(|r| {
                r.app_id.eq_ignore_ascii_case(app_id) && r.state == ReservationState::Reserved
            })
            .ok_or_else(|| format!("no live reservation for {app_id:?}; refusing to guess one"))?;
        reservation.state = ReservationState::Cancelled;
        Ok(vec![
            format!("Reservation for {app_id:?} cancelled in this local model."),
            "Local state only: no refund exists because nothing was ever charged.".into(),
        ])
    }

    pub fn transition_offer(
        &mut self,
        app_id: &str,
        next: OfferState,
    ) -> Result<Vec<String>, String> {
        valid_id(app_id, "app id")?;
        let offer = self
            .offers
            .iter_mut()
            .find(|o| o.app_id.eq_ignore_ascii_case(app_id))
            .ok_or_else(|| {
                format!("no preorder offer {app_id:?} recorded; refusing to guess one")
            })?;
        offer.transition(next)
    }

    /// Release readiness plan against a stated date:
    /// exact offer, reservation, amount due and blockers.
    /// Plan only; nothing is charged or downloaded.
    pub fn release_plan(&self, app_id: &str, today: &str) -> Result<Vec<String>, String> {
        valid_id(app_id, "app id")?;
        valid_date(today)?;
        let offer = self.get(app_id).ok_or_else(|| {
            format!("no preorder offer {app_id:?} recorded; refusing to guess one")
        })?;
        let mut lines = vec![
            format!(
                "Release plan for {:?} ({:?}): releases {}, state {}, price {}, deposit {}.",
                offer.app_id,
                offer.title,
                offer.release_date,
                offer.state.key(),
                money(offer.price_cents, &offer.currency),
                money(offer.deposit_cents, &offer.currency)
            ),
            if today >= offer.release_date.as_str() {
                format!("Release date reached (today {today}).")
            } else {
                format!(
                    "Not yet released: today {today} is before {}.",
                    offer.release_date
                )
            },
        ];
        match self.reservations.iter().find(|r| {
            r.app_id.eq_ignore_ascii_case(app_id) && r.state == ReservationState::Reserved
        }) {
            Some(r) => lines.push(format!(
                "Live reservation: {} edition{}, {} due on release.",
                r.edition,
                if r.auto_download {
                    ", auto-download"
                } else {
                    ""
                },
                money(offer.price_cents - offer.deposit_cents, &offer.currency)
            )),
            None => lines.push("No live reservation recorded for this offer.".into()),
        }
        if offer.state == OfferState::Cancelled {
            lines.push("Blocked: the offer is cancelled.".into());
        }
        lines.push("Plan only: no checkout, charge or download backend exists.".into());
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        format!(
            "preorders: {} offer(s) ({} open), {} reservation(s) ({} live)",
            self.offers.len(),
            self.offers
                .iter()
                .filter(|o| o.state == OfferState::Open)
                .count(),
            self.reservations.len(),
            self.reservations
                .iter()
                .filter(|r| r.state == ReservationState::Reserved)
                .count()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.offers.is_empty() {
            lines.push("No pre-order offers recorded yet.".into());
        }
        for offer in self.offers.iter().take(max) {
            lines.push(offer.line());
        }
        for reservation in self.reservations.iter().take(max) {
            lines.push(reservation.line());
        }
        lines.push(
            "Recorded locally only: nothing is charged, reserved with a publisher or downloaded."
                .into(),
        );
        lines
    }

    pub fn demo() -> PreorderBook {
        let mut book = PreorderBook::default();
        let _ = book.record_offer(
            Offer::parse_spec("com.example.starforge|Starforge|2027-03-15|5999|1000|USD|open")
                .expect("demo offer is valid"),
        );
        let _ = book.record_offer(
            Offer::parse_spec(
                "com.example.field-notes|Field Notes 2|2027-01-20|2499|0|USD|announced",
            )
            .expect("demo offer is valid"),
        );
        let _ = book.reserve("com.example.starforge", "standard", true);
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-preorder v1\n");
        for o in &self.offers {
            out.push_str(&format!(
                "offer: {}|{}|{}|{}|{}|{}|{}\n",
                esc(&o.app_id),
                esc(&o.title),
                o.release_date,
                o.price_cents,
                o.deposit_cents,
                o.currency,
                o.state.key()
            ));
        }
        for r in &self.reservations {
            out.push_str(&format!(
                "reservation: {}|{}|{}|{}\n",
                esc(&r.app_id),
                esc(&r.edition),
                if r.auto_download { "yes" } else { "no" },
                r.state.key()
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<PreorderBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-preorder v1") {
            return Err("preorder file has an unknown header".into());
        }
        let mut book = PreorderBook::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("offer: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 7 {
                    return Err(format!("preorder record {line:?} is malformed"));
                }
                let num = |i: usize| -> Result<u64, String> {
                    crate::parse_canonical_u64(parts[i])
                        .ok_or_else(|| "preorder amount is malformed".to_string())
                };
                book.record_offer(Offer {
                    app_id: unesc(parts[0])?,
                    title: unesc(parts[1])?,
                    release_date: parts[2].to_string(),
                    price_cents: num(3)?,
                    deposit_cents: num(4)?,
                    currency: parts[5].to_string(),
                    state: OfferState::parse(parts[6])?,
                })?;
            } else if let Some(rest) = line.strip_prefix("reservation: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 4 {
                    return Err(format!("preorder record {line:?} is malformed"));
                }
                book.reservations.push(Reservation {
                    app_id: unesc(parts[0])?,
                    edition: unesc(parts[1])?,
                    auto_download: match parts[2] {
                        "yes" => true,
                        "no" => false,
                        other => {
                            return Err(format!(
                                "preorder auto-download flag {other:?} is malformed"
                            ))
                        }
                    },
                    state: ReservationState::parse(parts[3])?,
                });
            } else {
                return Err(format!("preorder file has an unknown record {line:?}"));
            }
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

pub fn preorder_path(dir: &Path) -> PathBuf {
    dir.join(PREORDER_FILE)
}

pub fn load_preorder(dir: &Path) -> Result<Option<PreorderBook>, String> {
    let path = preorder_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "preorder {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_PREORDER_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_PREORDER_BYTES {
        return Err(format!("preorder file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("preorder file {} is not UTF-8", path.display()))?;
    PreorderBook::decode(&text).map(Some)
}

pub fn save_preorder(dir: &Path, book: &PreorderBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = preorder_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "preorder {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".preorder.tmp-{}-{}",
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
    fn reserve_release_plan_and_dates() {
        let mut book = PreorderBook::demo();
        let plan = book
            .release_plan("com.example.starforge", "2027-03-01")
            .unwrap()
            .join("\n");
        assert!(plan.contains("Not yet released"), "{plan}");
        assert!(plan.contains("USD 49.99 due"), "{plan}");
        assert!(
            book.reserve("com.example.starforge", "deluxe", false)
                .is_err(),
            "duplicate live"
        );
        assert!(
            book.reserve("com.example.field-notes", "standard", false)
                .is_err(),
            "announced"
        );
        book.cancel_reservation("com.example.starforge").unwrap();
        book.reserve("com.example.starforge", "deluxe", false)
            .unwrap();
        assert!(valid_date("2027-02-29").is_err());
        assert!(valid_date("2028-02-29").is_ok());
        assert!(valid_date("15-03-2027").is_err());
    }

    #[test]
    fn transitions_deposit_and_duplicates_refuse() {
        let mut book = PreorderBook::demo();
        assert!(book
            .transition_offer("com.example.starforge", OfferState::Announced)
            .is_err());
        book.transition_offer("com.example.field-notes", OfferState::Open)
            .unwrap();
        assert!(Offer::parse_spec("com.example.x|X|2027-01-01|100|200|USD|open").is_err());
        let dup = book.offers[0].clone();
        assert!(book.record_offer(dup).is_err());
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = PreorderBook::demo();
        assert_eq!(PreorderBook::decode(&book.encode()).unwrap(), book);
        assert!(PreorderBook::decode("nope\n").is_err());
        assert!(PreorderBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir =
            std::env::temp_dir().join(format!("crabby-store-preorder-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_preorder(&dir).unwrap(), None);
        save_preorder(&dir, &book).unwrap();
        assert_eq!(load_preorder(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(preorder_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(preorder_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, preorder_path(&dir)).unwrap();
            assert!(load_preorder(&dir).is_err());
            assert!(save_preorder(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
