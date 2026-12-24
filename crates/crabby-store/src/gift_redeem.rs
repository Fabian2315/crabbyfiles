//! Gift / redeem code plan (Leap-34): format validation
//! and a redeem plan behind the Store gift dialog, the
//! `--gift` CLI and the `gift_code_validate` /
//! `gift_redeem_plan` agent verbs — one shared model.
//!
//! Honest scope: there is no store server, account or
//! balance backend, so a code can be *format-checked*
//! locally (shape + checksum) and a redeem *plan* recorded,
//! but nothing is redeemed, credited or transmitted, and
//! the surface says so. Codes are never stored or logged:
//! a recorded plan keeps only the masked form
//! (`CRAB-****-****-AB12` last group), denomination label
//! and state. Persistence is strict: atomic owner-only
//! (0600) write, symlink / corrupt / oversized refused,
//! bounds refuse rather than clamp, illegal state moves
//! refused by name.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const GIFT_FILE: &str = "gift-redeem-plans.txt";
pub const MAX_PLANS: usize = 256;
pub const MAX_GIFT_BYTES: usize = 256 * 1024;
pub const MAX_LABEL_CHARS: usize = 64;

/// Code shape: `CRAB-XXXX-XXXX-XXXX` where X is
/// Crockford-style base32 (no I/L/O/U) and the last
/// character is a checksum over the first 11 payload
/// characters. Format validation only — a well-formed
/// code proves nothing about value or validity server-side.
const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn checksum(payload: &[u8]) -> u8 {
    // Weighted sum mod 32; catches single-char typos and
    // most transpositions. Not a security mechanism.
    let mut acc: u32 = 0;
    for (i, c) in payload.iter().enumerate() {
        let v = ALPHABET
            .iter()
            .position(|a| a == c)
            .expect("payload validated") as u32;
        acc += v * (i as u32 + 1);
    }
    ALPHABET[(acc % 32) as usize]
}

/// Build a well-formed code from an 11-char payload
/// (demo/test fixtures and future issuance share this).
pub fn code_from_payload(payload: &str) -> Result<String, String> {
    let payload = payload.to_ascii_uppercase();
    if payload.len() != 11 || !payload.bytes().all(|b| ALPHABET.contains(&b)) {
        return Err("gift code payload must be 11 base32 characters".into());
    }
    let full = format!("{payload}{}", checksum(payload.as_bytes()) as char);
    Ok(format!(
        "CRAB-{}-{}-{}",
        &full[0..4],
        &full[4..8],
        &full[8..12]
    ))
}

/// Validate format + checksum. Returns the masked form
/// (last group only) — the full code is never returned,
/// stored or logged by callers of this module.
pub fn validate_code(code: &str) -> Result<String, String> {
    // ASCII case is the only typed-code leniency: padded or
    // format-spoofed codes are refused, not trim-repaired
    // into a valid-looking code.
    if code
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || crate::is_format_char(c))
    {
        return Err(
            "gift code must look like CRAB-XXXX-XXXX-XXXX; refusing (format check only)".into(),
        );
    }
    let trimmed = code.to_ascii_uppercase();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 4 || parts[0] != "CRAB" || parts[1..].iter().any(|g| g.len() != 4) {
        return Err(
            "gift code must look like CRAB-XXXX-XXXX-XXXX; refusing (format check only)".into(),
        );
    }
    let body: String = parts[1..].concat();
    if body.len() != 12 || !body.bytes().all(|b| ALPHABET.contains(&b)) {
        return Err(
            "gift code groups must be 4 base32 characters each (no I/L/O/U); refusing".into(),
        );
    }
    if checksum(&body.as_bytes()[..11]) != body.as_bytes()[11] {
        return Err(
            "gift code checksum does not match; check for typos (format check only, nothing was redeemed)"
                .into(),
        );
    }
    Ok(format!("CRAB-****-****-{}", &body[8..12]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedeemState {
    /// Plan recorded, awaiting a real backend.
    Planned,
    /// User cancelled the plan locally.
    Cancelled,
    /// Marked redeemed by the user after redeeming
    /// elsewhere (this app cannot redeem).
    RedeemedElsewhere,
}

impl RedeemState {
    pub fn token(&self) -> &'static str {
        match self {
            RedeemState::Planned => "planned",
            RedeemState::Cancelled => "cancelled",
            RedeemState::RedeemedElsewhere => "redeemed-elsewhere",
        }
    }
    pub fn parse(text: &str) -> Result<RedeemState, String> {
        match text {
            "planned" => Ok(RedeemState::Planned),
            "cancelled" => Ok(RedeemState::Cancelled),
            "redeemed-elsewhere" => Ok(RedeemState::RedeemedElsewhere),
            other => Err(format!(
                "unknown redeem state {other:?} (planned|cancelled|redeemed-elsewhere)"
            )),
        }
    }
    pub fn can_move_to(&self, next: RedeemState) -> bool {
        use RedeemState::*;
        matches!(
            (self, next),
            (Planned, Cancelled) | (Planned, RedeemedElsewhere) | (Cancelled, Planned)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedeemPlan {
    pub id: String,
    /// Masked code only. The full code never persists.
    pub masked: String,
    pub denomination: String,
    pub state: RedeemState,
    pub at_unix: u64,
}

impl RedeemPlan {
    pub fn label(&self) -> String {
        format!(
            "{} {} [{}] (plan only; nothing redeemed)",
            self.masked,
            self.denomination,
            self.state.token()
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GiftPlans {
    pub entries: Vec<RedeemPlan>,
}

fn valid_label(text: &str, what: &str) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("gift plan {what} is empty or padded"));
    }
    if text.chars().count() > MAX_LABEL_CHARS {
        return Err(format!(
            "gift plan {what} over {MAX_LABEL_CHARS} chars; refusing"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("gift plan {what} holds control characters"));
    }
    Ok(())
}

impl GiftPlans {
    /// Record a redeem plan for a format-valid code. The
    /// code itself is dropped after masking.
    pub fn plan(
        &mut self,
        code: &str,
        denomination: &str,
        at_unix: u64,
    ) -> Result<RedeemPlan, String> {
        let masked = validate_code(code)?;
        valid_label(denomination, "denomination")?;
        if self.entries.len() >= MAX_PLANS {
            return Err(format!("gift plans file is full ({MAX_PLANS}); refusing"));
        }
        if self
            .entries
            .iter()
            .any(|p| p.masked == masked && p.state == RedeemState::Planned)
        {
            return Err(format!(
                "a planned redeem for {masked} already exists; cancel it first"
            ));
        }
        let plan = RedeemPlan {
            id: format!("{}#{at_unix}", masked.replace('*', "x")),
            masked,
            denomination: denomination.to_string(),
            state: RedeemState::Planned,
            at_unix,
        };
        if self.entries.iter().any(|p| p.id == plan.id) {
            return Err(format!("duplicate gift plan id {:?}", plan.id));
        }
        self.entries.push(plan.clone());
        Ok(plan)
    }

    pub fn move_state(&mut self, id: &str, next: RedeemState) -> Result<RedeemPlan, String> {
        let plan = self
            .entries
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| format!("no gift plan {id:?}"))?;
        if !plan.state.can_move_to(next) {
            return Err(format!(
                "gift plan {id:?} is {}; it cannot move to {}",
                plan.state.token(),
                next.token()
            ));
        }
        plan.state = next;
        Ok(plan.clone())
    }

    pub fn summary(&self) -> String {
        let planned = self
            .entries
            .iter()
            .filter(|p| p.state == RedeemState::Planned)
            .count();
        format!(
            "{} gift redeem plan(s), {} planned (format-checked only; no balance backend, nothing redeemed)",
            self.entries.len(),
            planned
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut out = vec![self.summary()];
        if self.entries.is_empty() {
            out.push("No gift redeem plans yet.".into());
        }
        for plan in self.entries.iter().take(max) {
            out.push(format!("{} (id {})", plan.label(), plan.id));
        }
        if self.entries.len() > max {
            out.push(format!("... and {} more plan(s)", self.entries.len() - max));
        }
        out.push(
            "Codes are format-checked locally and never stored or transmitted; redeeming needs a store account backend that does not exist yet."
                .into(),
        );
        out
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-gift-plans v1\n");
        for p in &self.entries {
            out.push_str(&format!(
                "plan: {}|{}|{}|{}|{}\n",
                esc(&p.id),
                esc(&p.masked),
                esc(&p.denomination),
                p.state.token(),
                p.at_unix
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<GiftPlans, String> {
        // Writer grammar only: LF line endings and a final LF.
        // CRLF / missing-final-LF files were not written by
        // encode() and are refused, not repaired.
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("gift plans file is not in writer grammar".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-gift-plans v1") {
            return Err("gift plans file has an unknown header".into());
        }
        let mut plans = GiftPlans::default();
        for line in lines {
            let rest = line
                .strip_prefix("plan: ")
                .ok_or_else(|| format!("gift plans file has an unknown record {line:?}"))?;
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 5 {
                return Err(format!("gift plan record {line:?} is malformed"));
            }
            let masked = unesc(parts[1])?;
            // Only the masked form may persist: a full code
            // in the file is refused, never echoed back.
            let masked_ok = masked.len() == 19
                && masked.starts_with("CRAB-****-****-")
                && masked[15..].bytes().all(|b| ALPHABET.contains(&b));
            if !masked_ok {
                return Err(
                    "gift plan record does not hold a masked code; refusing the file".into(),
                );
            }
            valid_label(&unesc(parts[2])?, "denomination")?;
            if plans.entries.len() >= MAX_PLANS {
                return Err("gift plans file exceeds the entry bound".into());
            }
            let plan = RedeemPlan {
                id: unesc(parts[0])?,
                masked,
                denomination: unesc(parts[2])?,
                state: RedeemState::parse(parts[3])?,
                at_unix: parts[4]
                    .parse()
                    .map_err(|_| format!("gift plan record {line:?} has a bad time"))?,
            };
            if plan.at_unix.to_string() != parts[4] {
                return Err(format!("gift plan record {line:?} has a bad time"));
            }
            // The id is deterministic (masked with x for *,
            // plus the time); anything else is a record plan()
            // could not have minted.
            if plan.id != format!("{}#{}", plan.masked.replace('*', "x"), plan.at_unix) {
                return Err(format!("gift plan record {line:?} has a spoofed id"));
            }
            if plans.entries.iter().any(|p| p.id == plan.id) {
                return Err(format!("gift plans file duplicates {:?}", plan.id));
            }
            if plan.state == RedeemState::Planned
                && plans
                    .entries
                    .iter()
                    .any(|p| p.masked == plan.masked && p.state == RedeemState::Planned)
            {
                return Err(format!(
                    "gift plans file repeats a planned redeem for {}",
                    plan.masked
                ));
            }
            plans.entries.push(plan);
        }
        Ok(plans)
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

pub fn gift_path(home: &Path) -> PathBuf {
    home.join(GIFT_FILE)
}

pub fn load_gift_plans(home: &Path) -> Result<Option<GiftPlans>, String> {
    let path = gift_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "gift plans {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_GIFT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_GIFT_BYTES {
        return Err(format!("gift plans file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("gift plans file {} is not UTF-8", path.display()))?;
    GiftPlans::decode(&text).map(Some)
}

pub fn save_gift_plans(home: &Path, plans: &GiftPlans) -> Result<PathBuf, String> {
    // Never persist what decode would refuse — above all a
    // full (unmasked) code in the masked field.
    let encoded = plans.encode();
    match GiftPlans::decode(&encoded) {
        Ok(round_trip) if round_trip == *plans => {}
        Ok(_) => return Err("gift plans do not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("gift plans are invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = gift_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "gift plans {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".gift-plans.tmp-{}-{}",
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
    fn format_checksum_and_masking() {
        let code = code_from_payload("AB12CD34EF5").unwrap();
        let masked = validate_code(&code).unwrap();
        assert!(masked.starts_with("CRAB-****-****-"));
        assert!(!masked.contains("AB12"));
        // Typo breaks the checksum; wrong shape refuses.
        let mut bad = code.clone();
        bad.replace_range(5..6, if &code[5..6] == "0" { "1" } else { "0" });
        assert!(validate_code(&bad).is_err());
        assert!(validate_code("XXXX-XXXX-XXXX-XXXX").is_err());
        assert!(validate_code("CRAB-IIII-LLLL-OOOO").is_err());
        assert!(validate_code("").is_err());
    }

    #[test]
    fn plan_states_and_no_code_persisted() {
        let code = code_from_payload("ZZ99YY88XX7").unwrap();
        let mut plans = GiftPlans::default();
        let plan = plans.plan(&code, "25 USD gift card", 100).unwrap();
        assert_eq!(plan.state, RedeemState::Planned);
        assert!(plans.plan(&code, "again", 101).is_err());
        assert!(!plans.encode().contains(&code));
        assert!(!plans.encode().contains("ZZ99"));
        assert!(plans.move_state(&plan.id, RedeemState::Planned).is_err());
        plans
            .move_state(&plan.id, RedeemState::RedeemedElsewhere)
            .unwrap();
        assert!(plans.move_state(&plan.id, RedeemState::Cancelled).is_err());
        assert_eq!(GiftPlans::decode(&plans.encode()).unwrap(), plans);
        // A file holding a full code is refused outright.
        let smuggled = format!("crabby-store-gift-plans v1\nplan: x|{code}|25 USD|planned|1\n");
        assert!(GiftPlans::decode(&smuggled).is_err());
    }

    #[test]
    fn proof51_code_grouping_and_decode_identity_are_strict() {
        // Groups must be 4-4-4, not merely 12 body chars in
        // any grouping with a valid checksum.
        let code = code_from_payload("00000000000").unwrap();
        let body: String = code.chars().filter(|c| *c != '-').collect();
        let regrouped = format!("CRAB-{}-{}-{}", &body[4..5], &body[5..9], &body[9..16]);
        assert!(validate_code(&regrouped).is_err(), "{regrouped}");
        // Decode: two planned records for one masked code, and
        // an id that is not the deterministic masked#time id
        // plan() mints, are states plan() can never produce.
        let dup = "crabby-store-gift-plans v1\n\
                   plan: CRAB-xxxx-xxxx-AB12#1|CRAB-****-****-AB12|10 USD|planned|1\n\
                   plan: CRAB-xxxx-xxxx-AB12#2|CRAB-****-****-AB12|10 USD|planned|2\n";
        assert!(GiftPlans::decode(dup).is_err());
        let spoofed_id = "crabby-store-gift-plans v1\n\
                          plan: anything|CRAB-****-****-AB12|10 USD|planned|1\n";
        assert!(GiftPlans::decode(spoofed_id).is_err());
        // Non-canonical time spelling.
        let bad_time = "crabby-store-gift-plans v1\n\
                        plan: CRAB-xxxx-xxxx-AB12#1|CRAB-****-****-AB12|10 USD|planned|+001\n";
        assert!(GiftPlans::decode(bad_time).is_err());
    }

    #[test]
    fn proof51_save_refuses_full_code_instead_of_persisting_it() {
        let home = std::env::temp_dir().join(format!("crabby-store-gift51-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let code = code_from_payload("AB12CD34EF5").unwrap();
        let plans = GiftPlans {
            entries: vec![RedeemPlan {
                id: "x".into(),
                masked: code.clone(),
                denomination: "10 USD".into(),
                state: RedeemState::Planned,
                at_unix: 1,
            }],
        };
        assert!(save_gift_plans(&home, &plans).is_err());
        assert!(!gift_path(&home).exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let code = code_from_payload("AB12CD34EF5").unwrap();
        let mut plans = GiftPlans::default();
        plans.plan(&code, "10 USD gift card", 7).unwrap();
        let home = std::env::temp_dir().join(format!("crabby-store-gift-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        assert_eq!(load_gift_plans(&home).unwrap(), None);
        save_gift_plans(&home, &plans).unwrap();
        assert_eq!(load_gift_plans(&home).unwrap(), Some(plans.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(gift_path(&home)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = home.join("elsewhere.txt");
            fs::write(&target, plans.encode()).unwrap();
            fs::remove_file(gift_path(&home)).unwrap();
            std::os::unix::fs::symlink(&target, gift_path(&home)).unwrap();
            assert!(load_gift_plans(&home).is_err());
            assert!(save_gift_plans(&home, &plans).is_err());
        }
        let _ = fs::remove_dir_all(&home);
    }
}
