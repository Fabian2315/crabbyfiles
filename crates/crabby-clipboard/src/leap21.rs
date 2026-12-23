//! Leap-21 depth: QR payload inventory, systemd unit
//! lint, crontab-file inventory, CSV dialect sniffing
//! with column schema inference, JSON-Schema validation
//! (a subset), and email-header inventory. All
//! report-only: nothing is executed, joined, paid,
//! scheduled, sent or mutated.
//!
//! None of this duplicates earlier leaps: `cards`
//! (Leap-12) parses vCard/iCalendar documents, not QR
//! payload grammars (WIFI:/EPC/MECARD/geo:); `cronlite`
//! parses single cron expressions, not crontab files
//! (environment assignments, @special lines, the system
//! user field, command shape); `structured`/`grid`
//! (Leap-9/14) detect a delimiter and profile an already
//! parsed table, they do not score competing dialects
//! (delimiter x quote x escape) or infer a typed column
//! schema with null-token and header confidence; Leap-18
//! infers a schema *from* JSON documents, it does not
//! validate an instance *against* a supplied schema;
//! Leap-16 canonicalises links found in prose, not
//! structured payloads; and no earlier module reads
//! systemd units or RFC 5322 header blocks (both were
//! deferred by Leap-20).
//!
//! Privacy stance, matching Leap-15..20 and stricter
//! where a subsystem could leak by design:
//! effective-sensitive entries (stored flag OR
//! re-detection from the text, see
//! [`Entry::is_sensitive`]) are excluded from every
//! history scan, and no report carries a withheld count,
//! so a caller cannot learn how many sensitive entries
//! exist. Per-entry entry points refuse sensitive
//! entries, and text handed in directly is refused when
//! it looks sensitive (anti-laundering). Beyond that
//! gate: a Wi-Fi password is never stored (presence
//! only) and `otpauth://` payloads are refused outright;
//! EPC IBANs are validated by checksum but never stored
//! (country and length only) and beneficiary names /
//! remittance text are counted, not kept; MECARD names,
//! phone numbers and addresses are counted, not kept;
//! geo coordinates are reduced to hemisphere and
//! precision; systemd `Environment=`/`EnvironmentFile=`
//! values and crontab environment values are never
//! stored and a secret-shaped key carrying a
//! non-placeholder value refuses the whole input;
//! `Exec*` and crontab commands are reduced to a safe
//! program basename plus shape flags; CSV cell values
//! are never stored (only inferred types, null/distinct
//! counts and length shape; header labels are re-checked
//! and withheld when unsafe); JSON-Schema validation
//! reports paths and keywords only, never instance or
//! schema values, and unsafe path segments are withheld;
//! email addresses, subjects and message-ids are never
//! stored (counts, verdicts and domain shape only).
//! Every label that could appear in a report is
//! re-checked with [`looks_sensitive`] and withheld if
//! it trips.
//!
//! Hostile-input hardening, including the Leap-13 lesson
//! (#690) applied from the start: history scans charge
//! all work against byte budgets. Entries are examined
//! under a cap; a set sensitive flag excludes in O(1)
//! uncharged; an over-long entry is skipped before any
//! scan; every flag-false entry that reaches sensitivity
//! detection is charged its full length against the
//! sensitivity-scan budget *before* scanning, whatever
//! the outcome, and every admitted entry is charged its
//! full length against the parse budget. An entry over
//! the remaining budget is skipped unscanned (a later,
//! smaller entry may still fit) and is never included
//! unchecked. Census code parses through internal
//! unchecked paths after the gate, so no entry is
//! sensitivity-scanned twice. Direct text over the scan
//! cap is refused, not truncated. All parsing is
//! char-boundary safe, row/column/node/header/directive
//! counts are capped before allocation grows, arithmetic
//! is checked or saturating, ratios are clamped to
//! finite ranges, pattern matching and `$ref` chasing
//! run under step/hop budgets, and there are no pairwise
//! quadratic scans (hash maps plus one deterministic
//! sort each).

use crate::cronlite::CronExpr;
use crate::dataquery::{parse_json, DataValue};
use crate::model::{looks_sensitive, Entry, History};
use std::collections::{HashMap, HashSet};

/// Entries admitted to one Leap-21 history scan.
pub const MAX_LEAP21_ENTRIES: usize = 5_000;
/// Entries examined (including sensitive/oversized/budget
/// skips) per history scan.
pub const MAX_LEAP21_EXAMINED: usize = 8_192;
/// Bytes of one entry / text input scanned. Oversize
/// direct text is refused, not cut.
pub const MAX_LEAP21_SCAN_BYTES: usize = 64 * 1024;
/// Total input bytes one history scan may feed through
/// sensitivity detection. Charged before scanning.
pub const MAX_LEAP21_SENSITIVITY_SCAN_BYTES: usize = 4 << 20;
/// Total input bytes one history scan may feed through
/// Leap-21 parsers.
pub const MAX_LEAP21_PARSE_BYTES: usize = 4 << 20;
/// Items listed in any one report.
pub const MAX_LEAP21_LISTED: usize = 256;
/// Lines examined by the line-oriented scans.
pub const MAX_LEAP21_LINES: usize = 8_192;
/// Fields retained from one QR payload.
pub const MAX_QR_FIELDS: usize = 64;
/// Directives retained from one systemd unit.
pub const MAX_SYSTEMD_DIRECTIVES: usize = 2_048;
/// Jobs retained from one crontab file.
pub const MAX_CRONTAB_JOBS: usize = 2_048;
/// Rows sampled by CSV dialect sniffing.
pub const MAX_CSV_ROWS: usize = 2_048;
/// Columns retained by CSV schema inference.
pub const MAX_CSV_COLUMNS: usize = 256;
/// Validation errors retained from one JSON-Schema check.
pub const MAX_SCHEMA_ERRORS: usize = 256;
/// Headers retained from one email header block.
pub const MAX_EMAIL_HEADERS: usize = 512;

/// Non-sensitive entries admitted under the examined /
/// sensitivity-scan / parse budgets, newest first. The
/// single gate every history subsystem passes through.
fn gated_entries(history: &History) -> Vec<&Entry> {
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_LEAP21_EXAMINED) {
        if out.len() >= MAX_LEAP21_ENTRIES {
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_LEAP21_SCAN_BYTES {
            continue;
        }
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_LEAP21_SENSITIVITY_SCAN_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_LEAP21_PARSE_BYTES
        {
            continue;
        }
        sensitivity_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        parse_bytes += entry.text.len();
        out.push(entry);
    }
    out
}

fn check_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_LEAP21_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP21_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.sensitive {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP21_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP21_SCAN_BYTES} byte scan cap"
        ));
    }
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    Ok(())
}

fn check_limit(limit: usize) -> Result<(), String> {
    if limit == 0 || limit > MAX_LEAP21_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP21_LISTED}"));
    }
    Ok(())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// A report label, or `None` when it must be withheld:
/// empty, control-bearing, or sensitive-looking on
/// re-check. Callers cap length before this.
fn safe_label(raw: &str, max_chars: usize) -> Option<String> {
    let label = truncate_chars(raw.trim(), max_chars);
    if label.is_empty() || label.chars().any(|c| c.is_control()) {
        return None;
    }
    if looks_sensitive(&label) {
        return None;
    }
    Some(label)
}

fn is_placeholder_value(value: &str) -> bool {
    let v = value.trim().trim_matches('"').trim_matches('\'').trim();
    v.is_empty()
        || (v.starts_with('<') && v.ends_with('>'))
        || v.chars().all(|c| c == '*' || c == 'x' || c == 'X')
        || (v.starts_with("${") && v.ends_with('}'))
        || (v.starts_with('$')
            && v[1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_'))
        || matches!(
            v.to_ascii_lowercase().as_str(),
            "redacted" | "placeholder" | "example" | "changeme" | "your-token" | "token"
        )
}

/// Secret-shaped key names (shared by systemd
/// `Environment=`, crontab assignments and QR fields).
fn secret_shaped_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "access_key",
        "credential",
        "auth_key",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

fn top_counts(map: &HashMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    let mut items: Vec<(String, usize)> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

fn bump(map: &mut HashMap<String, usize>, key: &str) {
    if map.len() >= 4_096 && !map.contains_key(key) {
        return;
    }
    *map.entry(key.to_string()).or_insert(0) += 1;
}

/// FNV-1a 64, for counting distinct values (CSV cells,
/// email domains, schedules) without storing them.
fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn clamp_ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        return 0.0;
    }
    (numerator as f64 / denominator as f64).clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------
// 1. QR payload inventory
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QrPayloadKind {
    Wifi,
    EpcPayment,
    Mecard,
    Geo,
    OtpAuth,
    Unknown,
}

impl QrPayloadKind {
    pub fn label(self) -> &'static str {
        match self {
            QrPayloadKind::Wifi => "wifi",
            QrPayloadKind::EpcPayment => "epc-payment",
            QrPayloadKind::Mecard => "mecard",
            QrPayloadKind::Geo => "geo",
            QrPayloadKind::OtpAuth => "otpauth",
            QrPayloadKind::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QrFindingKind {
    MissingSsid,
    OpenNetwork,
    WeakSecurity,
    PasswordPresent,
    HiddenNetwork,
    InvalidIban,
    MissingBeneficiary,
    AmountOutOfRange,
    MissingName,
    InvalidCoordinates,
    OtpSecretRefused,
    UnknownField,
    DuplicateField,
    UnterminatedPayload,
}

impl QrFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            QrFindingKind::MissingSsid => "missing-ssid",
            QrFindingKind::OpenNetwork => "open-network",
            QrFindingKind::WeakSecurity => "weak-security",
            QrFindingKind::PasswordPresent => "password-present",
            QrFindingKind::HiddenNetwork => "hidden-network",
            QrFindingKind::InvalidIban => "invalid-iban",
            QrFindingKind::MissingBeneficiary => "missing-beneficiary",
            QrFindingKind::AmountOutOfRange => "amount-out-of-range",
            QrFindingKind::MissingName => "missing-name",
            QrFindingKind::InvalidCoordinates => "invalid-coordinates",
            QrFindingKind::OtpSecretRefused => "otp-secret-refused",
            QrFindingKind::UnknownField => "unknown-field",
            QrFindingKind::DuplicateField => "duplicate-field",
            QrFindingKind::UnterminatedPayload => "unterminated-payload",
        }
    }
}

/// Shape of one QR payload. Secrets, IBANs, names,
/// numbers and exact coordinates are never stored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct QrReport {
    pub kind: Option<QrPayloadKind>,
    /// Field keys present (e.g. `S`, `T`, `P`), sorted.
    pub field_keys: Vec<String>,
    /// Wi-Fi security token (`WPA`, `WEP`, `nopass`, ...).
    pub security: Option<String>,
    pub password_present: bool,
    pub ssid_present: bool,
    /// EPC: IBAN country code and total length only.
    pub iban_country: Option<String>,
    pub iban_len: usize,
    pub iban_valid: bool,
    /// EPC amount in cents, when present and in range.
    pub amount_cents: Option<i64>,
    pub currency: Option<String>,
    /// MECARD contact-field counts by key.
    pub contact_fields: Vec<(String, usize)>,
    /// Geo: hemisphere pair (`NE`, `SW`, ...) and the
    /// number of fractional digits supplied.
    pub hemisphere: Option<String>,
    pub coordinate_precision: usize,
    pub findings: Vec<(QrFindingKind, usize)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct QrHit {
    pub entry_id: u64,
    pub kind: QrPayloadKind,
}

impl Default for QrPayloadKind {
    fn default() -> Self {
        QrPayloadKind::Unknown
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct QrCensus {
    pub scanned: usize,
    pub matched: usize,
    pub kinds: Vec<(String, usize)>,
    pub findings: Vec<(String, usize)>,
    pub hits: Vec<QrHit>,
}

/// Split a `KEY:value;KEY:value;;` payload body honouring
/// backslash escapes (`\;`, `\:`, `\\`, `\,`, `\"`).
/// Values are returned only to the caller for shape
/// checks; reports never retain secret-bearing ones.
fn qr_fields(body: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let mut key = String::new();
    let mut value = String::new();
    let mut in_value = false;
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    if in_value {
                        value.push(next);
                    } else {
                        key.push(next);
                    }
                }
            }
            ':' if !in_value => in_value = true,
            ';' => {
                if in_value || !key.trim().is_empty() {
                    fields.push((key.trim().to_ascii_uppercase(), value.clone()));
                }
                key.clear();
                value.clear();
                in_value = false;
                if fields.len() >= MAX_QR_FIELDS {
                    break;
                }
            }
            _ => {
                if in_value {
                    if value.len() < 4_096 {
                        value.push(c);
                    }
                } else if key.len() < 64 {
                    key.push(c);
                }
            }
        }
    }
    if in_value || !key.trim().is_empty() {
        if fields.len() < MAX_QR_FIELDS {
            fields.push((key.trim().to_ascii_uppercase(), value));
        }
    }
    fields
}

/// IBAN mod-97 validation (ISO 13616). The IBAN itself
/// is never retained by callers.
fn iban_valid(raw: &str) -> bool {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = compact.as_bytes();
    if !(15..=34).contains(&compact.len())
        || !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !compact.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return false;
    }
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder: u32 = 0;
    for c in rearranged.chars() {
        if c.is_ascii_digit() {
            remainder = (remainder * 10 + c.to_digit(10).unwrap_or(0)) % 97;
        } else {
            let v = u32::from(c as u8 - b'A') + 10;
            remainder = (remainder * 10 + v / 10) % 97;
            remainder = (remainder * 10 + v % 10) % 97;
        }
    }
    remainder == 1
}

fn qr_unchecked(text: &str, limit: usize) -> QrReport {
    let mut report = QrReport::default();
    let trimmed = text.trim();
    let mut findings: HashMap<QrFindingKind, usize> = HashMap::new();
    let note = |kind: QrFindingKind, findings: &mut HashMap<QrFindingKind, usize>| {
        *findings.entry(kind).or_insert(0) += 1;
    };
    let lower_prefix: String = trimmed
        .chars()
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();

    if lower_prefix.starts_with("otpauth://") {
        // A TOTP/HOTP secret must never be parsed further.
        report.kind = Some(QrPayloadKind::OtpAuth);
        note(QrFindingKind::OtpSecretRefused, &mut findings);
    } else if lower_prefix.starts_with("wifi:") {
        report.kind = Some(QrPayloadKind::Wifi);
        let body = &trimmed[5..];
        if !body.ends_with(";;") {
            note(QrFindingKind::UnterminatedPayload, &mut findings);
        }
        let fields = qr_fields(body);
        let mut seen: HashSet<String> = HashSet::new();
        for (key, value) in &fields {
            if !seen.insert(key.clone()) {
                note(QrFindingKind::DuplicateField, &mut findings);
            }
            match key.as_str() {
                "S" => report.ssid_present = !value.is_empty(),
                "T" => {
                    let sec = value.trim().to_ascii_uppercase();
                    match sec.as_str() {
                        "WPA" | "WPA2" | "WPA3" | "WPA2-EAP" | "WPA3-EAP" => {}
                        "WEP" => note(QrFindingKind::WeakSecurity, &mut findings),
                        "NOPASS" | "" => note(QrFindingKind::OpenNetwork, &mut findings),
                        _ => note(QrFindingKind::WeakSecurity, &mut findings),
                    }
                    report.security = safe_label(&sec, 16);
                }
                "P" => {
                    report.password_present = !value.is_empty();
                    if report.password_present {
                        note(QrFindingKind::PasswordPresent, &mut findings);
                    }
                }
                "H" => {
                    if value.eq_ignore_ascii_case("true") {
                        note(QrFindingKind::HiddenNetwork, &mut findings);
                    }
                }
                "E" | "A" | "I" | "PH2" => {}
                _ => note(QrFindingKind::UnknownField, &mut findings),
            }
        }
        if !report.ssid_present {
            note(QrFindingKind::MissingSsid, &mut findings);
        }
        if report.security.is_none() {
            note(QrFindingKind::OpenNetwork, &mut findings);
        }
        let mut keys: Vec<String> = seen.into_iter().collect();
        keys.sort();
        keys.truncate(limit);
        report.field_keys = keys;
    } else if trimmed.starts_with("BCD\n") || trimmed.starts_with("BCD\r\n") {
        // EPC QR (SEPA credit transfer), line-oriented.
        report.kind = Some(QrPayloadKind::EpcPayment);
        let lines: Vec<&str> = trimmed.lines().take(16).collect();
        // 0 BCD, 1 version, 2 charset, 3 SCT, 4 BIC,
        // 5 name, 6 IBAN, 7 amount, 8 purpose, 9 ref,
        // 10 remittance, 11 info.
        let get = |i: usize| lines.get(i).map(|s| s.trim()).unwrap_or("");
        if get(5).is_empty() {
            note(QrFindingKind::MissingBeneficiary, &mut findings);
        }
        let iban = get(6);
        let compact: String = iban.chars().filter(|c| !c.is_whitespace()).collect();
        report.iban_len = compact.len();
        if let Some(country) = compact.get(..2) {
            if country.chars().all(|c| c.is_ascii_uppercase()) {
                report.iban_country = Some(country.to_string());
            }
        }
        report.iban_valid = iban_valid(iban);
        if !report.iban_valid {
            note(QrFindingKind::InvalidIban, &mut findings);
        }
        let amount = get(7);
        if !amount.is_empty() {
            let (currency, number) = match amount.get(..3) {
                Some(c) => (c, &amount[3..]),
                None => ("", amount),
            };
            if currency.chars().all(|c| c.is_ascii_uppercase()) && currency.len() == 3 {
                report.currency = Some(currency.to_string());
            }
            match number.replace(',', ".").parse::<f64>() {
                Ok(v) if v.is_finite() && (0.01..=999_999_999.99).contains(&v) => {
                    report.amount_cents = Some((v * 100.0).round() as i64);
                }
                _ => note(QrFindingKind::AmountOutOfRange, &mut findings),
            }
        }
        report.field_keys = vec!["amount".into(), "beneficiary".into(), "iban".into()];
    } else if lower_prefix.starts_with("mecard:") {
        report.kind = Some(QrPayloadKind::Mecard);
        let body = &trimmed[7..];
        if !body.ends_with(";;") {
            note(QrFindingKind::UnterminatedPayload, &mut findings);
        }
        let fields = qr_fields(body);
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut has_name = false;
        for (key, value) in &fields {
            match key.as_str() {
                "N" => has_name = !value.is_empty(),
                "TEL" | "EMAIL" | "ADR" | "URL" | "ORG" | "TITLE" | "BDAY" | "NOTE"
                | "NICKNAME" => {}
                _ => note(QrFindingKind::UnknownField, &mut findings),
            }
            bump(&mut counts, key);
        }
        if !has_name {
            note(QrFindingKind::MissingName, &mut findings);
        }
        report.contact_fields = top_counts(&counts, limit);
        let mut keys: Vec<String> = counts.keys().cloned().collect();
        keys.sort();
        keys.truncate(limit);
        report.field_keys = keys;
    } else if lower_prefix.starts_with("geo:") {
        report.kind = Some(QrPayloadKind::Geo);
        let body = &trimmed[4..];
        let coords = body.split(['?', ';']).next().unwrap_or("");
        let parts: Vec<&str> = coords.split(',').collect();
        let parse = |s: Option<&&str>| s.and_then(|v| v.trim().parse::<f64>().ok());
        match (parse(parts.first()), parse(parts.get(1))) {
            (Some(lat), Some(lon))
                if lat.is_finite()
                    && lon.is_finite()
                    && (-90.0..=90.0).contains(&lat)
                    && (-180.0..=180.0).contains(&lon) =>
            {
                report.hemisphere = Some(format!(
                    "{}{}",
                    if lat >= 0.0 { "N" } else { "S" },
                    if lon >= 0.0 { "E" } else { "W" }
                ));
                report.coordinate_precision = parts
                    .iter()
                    .take(2)
                    .map(|p| {
                        p.split('.')
                            .nth(1)
                            .map(|f| f.chars().take_while(|c| c.is_ascii_digit()).count())
                            .unwrap_or(0)
                    })
                    .max()
                    .unwrap_or(0);
            }
            _ => note(QrFindingKind::InvalidCoordinates, &mut findings),
        }
    }
    let mut finding_list: Vec<(QrFindingKind, usize)> = findings.into_iter().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    report
}

pub fn qr_report_text(text: &str) -> Result<QrReport, String> {
    check_text(text)?;
    Ok(qr_unchecked(text, 64))
}

pub fn qr_report_entry(entry: &Entry) -> Result<QrReport, String> {
    check_entry(entry)?;
    Ok(qr_unchecked(&entry.text, 64))
}

pub fn qr_census_history(history: &History, limit: usize) -> Result<QrCensus, String> {
    check_limit(limit)?;
    let mut census = QrCensus::default();
    let mut kinds: HashMap<String, usize> = HashMap::new();
    let mut findings: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        let report = qr_unchecked(&entry.text, limit);
        let Some(kind) = report.kind else { continue };
        census.matched += 1;
        bump(&mut kinds, kind.label());
        for (finding, count) in &report.findings {
            *findings.entry(finding.label().to_string()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(QrHit {
                entry_id: entry.id,
                kind,
            });
        }
    }
    census.kinds = top_counts(&kinds, limit);
    census.findings = top_counts(&findings, limit);
    Ok(census)
}

pub fn qr_summary_lines(report: &QrReport) -> Vec<String> {
    let kind = report.kind.map(|k| k.label()).unwrap_or("none");
    let mut lines = vec![format!(
        "qr {kind} fields {} findings {}",
        report.field_keys.len(),
        report.findings.len()
    )];
    if let Some(security) = &report.security {
        lines.push(format!(
            "security {security} password-present {}",
            report.password_present
        ));
    }
    if report.iban_len > 0 {
        lines.push(format!(
            "iban {} len {} valid {}",
            report.iban_country.as_deref().unwrap_or("??"),
            report.iban_len,
            report.iban_valid
        ));
    }
    lines
}

// ---------------------------------------------------------------------------
// 2. systemd unit lint
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SystemdFindingKind {
    MissingUnitSection,
    MissingInstallSection,
    UnknownSection,
    UnknownDirective,
    DuplicateSingleton,
    RelativeExecPath,
    ShellExec,
    RootUser,
    MissingUser,
    NoHardening,
    InvalidRestart,
    InvalidServiceType,
    InvalidOnCalendar,
    WorldWritablePath,
    PrivilegedCapability,
    DirectiveOutsideSection,
    MalformedLine,
    EmptyExec,
    WantedByNonTarget,
}

impl SystemdFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            SystemdFindingKind::MissingUnitSection => "missing-unit-section",
            SystemdFindingKind::MissingInstallSection => "missing-install-section",
            SystemdFindingKind::UnknownSection => "unknown-section",
            SystemdFindingKind::UnknownDirective => "unknown-directive",
            SystemdFindingKind::DuplicateSingleton => "duplicate-singleton",
            SystemdFindingKind::RelativeExecPath => "relative-exec-path",
            SystemdFindingKind::ShellExec => "shell-exec",
            SystemdFindingKind::RootUser => "root-user",
            SystemdFindingKind::MissingUser => "missing-user",
            SystemdFindingKind::NoHardening => "no-hardening",
            SystemdFindingKind::InvalidRestart => "invalid-restart",
            SystemdFindingKind::InvalidServiceType => "invalid-service-type",
            SystemdFindingKind::InvalidOnCalendar => "invalid-on-calendar",
            SystemdFindingKind::WorldWritablePath => "world-writable-path",
            SystemdFindingKind::PrivilegedCapability => "privileged-capability",
            SystemdFindingKind::DirectiveOutsideSection => "directive-outside-section",
            SystemdFindingKind::MalformedLine => "malformed-line",
            SystemdFindingKind::EmptyExec => "empty-exec",
            SystemdFindingKind::WantedByNonTarget => "wanted-by-non-target",
        }
    }
}

/// Shape of one systemd unit. `Environment=` values and
/// command arguments are never stored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SystemdReport {
    pub sections: Vec<String>,
    pub directives: usize,
    /// Directive names by count (names only, no values).
    pub directive_counts: Vec<(String, usize)>,
    /// Safe program basenames from `Exec*` directives.
    pub exec_programs: Vec<String>,
    /// Dependency unit names (After/Requires/Wants/...).
    pub dependencies: Vec<String>,
    pub wanted_by: Vec<String>,
    pub service_type: Option<String>,
    pub restart: Option<String>,
    /// Hardening directives present, of the tracked set.
    pub hardening_present: usize,
    pub hardening_tracked: usize,
    pub findings: Vec<(SystemdFindingKind, usize)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SystemdHit {
    pub entry_id: u64,
    pub directives: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SystemdCensus {
    pub scanned: usize,
    pub matched: usize,
    pub directives: usize,
    pub findings: Vec<(String, usize)>,
    pub hits: Vec<SystemdHit>,
}

const SYSTEMD_SECTIONS: &[&str] = &[
    "Unit",
    "Service",
    "Install",
    "Timer",
    "Socket",
    "Mount",
    "Automount",
    "Path",
    "Slice",
    "Scope",
    "Swap",
    "Device",
    "Nspawn",
];

const SYSTEMD_DIRECTIVES: &[&str] = &[
    "Description",
    "Documentation",
    "After",
    "Before",
    "Requires",
    "Wants",
    "Requisite",
    "BindsTo",
    "PartOf",
    "Conflicts",
    "OnFailure",
    "OnSuccess",
    "PropagatesTo",
    "JoinsNamespaceOf",
    "RequiresMountsFor",
    "ConditionPathExists",
    "ConditionArchitecture",
    "AssertPathExists",
    "Type",
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecStop",
    "ExecStopPost",
    "ExecReload",
    "ExecCondition",
    "WorkingDirectory",
    "RootDirectory",
    "User",
    "Group",
    "SupplementaryGroups",
    "Environment",
    "EnvironmentFile",
    "PassEnvironment",
    "UnsetEnvironment",
    "Restart",
    "RestartSec",
    "TimeoutStartSec",
    "TimeoutStopSec",
    "WatchdogSec",
    "PIDFile",
    "RemainAfterExit",
    "GuessMainPID",
    "StandardOutput",
    "StandardError",
    "StandardInput",
    "SyslogIdentifier",
    "LimitNOFILE",
    "LimitNPROC",
    "MemoryMax",
    "CPUQuota",
    "TasksMax",
    "Nice",
    "IOSchedulingClass",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "NoNewPrivileges",
    "PrivateTmp",
    "PrivateDevices",
    "PrivateUsers",
    "ProtectSystem",
    "ProtectHome",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectControlGroups",
    "ProtectHostname",
    "ProtectClock",
    "ProtectProc",
    "ReadOnlyPaths",
    "ReadWritePaths",
    "InaccessiblePaths",
    "StateDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "RuntimeDirectory",
    "ConfigurationDirectory",
    "UMask",
    "KeyringMode",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "RestrictAddressFamilies",
    "RestrictNamespaces",
    "RestrictRealtime",
    "RestrictSUIDSGID",
    "SystemCallFilter",
    "SystemCallArchitectures",
    "DeviceAllow",
    "DevicePolicy",
    "DynamicUser",
    "RemoveIPC",
    "PrivateNetwork",
    "IPAddressAllow",
    "IPAddressDeny",
    "SocketBindAllow",
    "WantedBy",
    "RequiredBy",
    "Also",
    "Alias",
    "DefaultInstance",
    "OnCalendar",
    "OnBootSec",
    "OnStartupSec",
    "OnUnitActiveSec",
    "OnUnitInactiveSec",
    "AccuracySec",
    "RandomizedDelaySec",
    "Persistent",
    "WakeSystem",
    "Unit",
    "ListenStream",
    "ListenDatagram",
    "Accept",
    "SocketUser",
    "SocketGroup",
    "SocketMode",
    "What",
    "Where",
    "Options",
    "DirectoryMode",
    "PathExists",
    "PathChanged",
    "PathModified",
    "DirectoryNotEmpty",
    "MakeDirectory",
    "TriggerLimitIntervalSec",
    "Slice",
    "Delegate",
    "KillMode",
    "KillSignal",
    "SendSIGKILL",
    "SuccessExitStatus",
    "FailureAction",
    "StartLimitIntervalSec",
    "StartLimitBurst",
    "RefuseManualStart",
    "AllowIsolate",
    "IgnoreOnIsolate",
    "StopWhenUnneeded",
    "DefaultDependencies",
    "CollectMode",
    "JobTimeoutSec",
    "ReloadPropagatedFrom",
    "PropagatesReloadTo",
];

const HARDENING_DIRECTIVES: &[&str] = &[
    "NoNewPrivileges",
    "PrivateTmp",
    "PrivateDevices",
    "ProtectSystem",
    "ProtectHome",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectControlGroups",
    "CapabilityBoundingSet",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "RestrictAddressFamilies",
    "RestrictNamespaces",
    "SystemCallFilter",
    "DynamicUser",
    "PrivateUsers",
];

/// Directives where a second assignment (without an
/// intervening empty reset) is a likely mistake.
const SINGLETON_DIRECTIVES: &[&str] = &[
    "Type",
    "User",
    "Group",
    "WorkingDirectory",
    "Restart",
    "PIDFile",
    "Description",
    "ExecStart",
    "UMask",
    "KillMode",
];

fn valid_on_calendar(value: &str) -> bool {
    let v = value.trim();
    if matches!(
        v,
        "minutely"
            | "hourly"
            | "daily"
            | "weekly"
            | "monthly"
            | "yearly"
            | "annually"
            | "quarterly"
            | "semiannually"
            | "biweekly"
    ) {
        return true;
    }
    // Loose shape: [weekday] date time, components drawn
    // from digits, '*', '/', '-', ',', '.', ':' and '~'.
    if v.is_empty() || v.len() > 128 {
        return false;
    }
    let weekdays = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let mut parts = v.split_whitespace();
    let mut saw_component = false;
    for part in parts.by_ref() {
        if weekdays.iter().any(|d| part.starts_with(d)) {
            continue;
        }
        if part
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '*' | '/' | '-' | ',' | '.' | ':' | '~'))
            && part.chars().any(|c| c.is_ascii_digit() || c == '*')
        {
            saw_component = true;
        } else {
            return false;
        }
    }
    saw_component
}

/// Returns `Err` when a secret-shaped environment key
/// carries a non-placeholder value: the whole input is
/// refused rather than partially reported.
fn systemd_unchecked(text: &str, limit: usize) -> Result<SystemdReport, String> {
    let mut report = SystemdReport {
        hardening_tracked: HARDENING_DIRECTIVES.len(),
        ..Default::default()
    };
    let mut findings: HashMap<SystemdFindingKind, usize> = HashMap::new();
    let note = |kind: SystemdFindingKind, findings: &mut HashMap<SystemdFindingKind, usize>| {
        *findings.entry(kind).or_insert(0) += 1;
    };
    // Join continuation lines (trailing backslash).
    let mut logical: Vec<String> = Vec::new();
    let mut pending = String::new();
    for line in text.lines().take(MAX_LEAP21_LINES) {
        let trimmed_end = line.trim_end();
        if let Some(stripped) = trimmed_end.strip_suffix('\\') {
            pending.push_str(stripped);
            pending.push(' ');
            if pending.len() > 16_384 {
                return Err("systemd logical line too long".into());
            }
            continue;
        }
        pending.push_str(line);
        logical.push(std::mem::take(&mut pending));
    }
    if !pending.is_empty() {
        logical.push(pending);
    }

    let mut section: Option<String> = None;
    let mut sections_seen: HashSet<String> = HashSet::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut singletons: HashSet<String> = HashSet::new();
    let mut hardening: HashSet<&str> = HashSet::new();
    let mut exec_programs: HashSet<String> = HashSet::new();
    let mut dependencies: HashSet<String> = HashSet::new();
    let mut wanted_by: HashSet<String> = HashSet::new();
    let mut has_user = false;
    let mut has_service = false;

    for line in &logical {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let name = name.trim().to_string();
                if !SYSTEMD_SECTIONS.contains(&name.as_str()) {
                    note(SystemdFindingKind::UnknownSection, &mut findings);
                }
                if name == "Service" {
                    has_service = true;
                }
                sections_seen.insert(name.clone());
                section = Some(name);
            } else {
                note(SystemdFindingKind::MalformedLine, &mut findings);
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            note(SystemdFindingKind::MalformedLine, &mut findings);
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if section.is_none() {
            note(SystemdFindingKind::DirectiveOutsideSection, &mut findings);
            continue;
        }
        if report.directives >= MAX_SYSTEMD_DIRECTIVES {
            break;
        }
        report.directives += 1;
        if !SYSTEMD_DIRECTIVES.contains(&key) {
            note(SystemdFindingKind::UnknownDirective, &mut findings);
        }
        bump(&mut counts, key);
        if HARDENING_DIRECTIVES.contains(&key) {
            // A hardening directive set to a disabling
            // value is not hardening (proof19); a later
            // assignment overrides an earlier one.
            let name = HARDENING_DIRECTIVES
                .iter()
                .find(|d| **d == key)
                .copied()
                .unwrap_or("");
            let lowered = value.to_ascii_lowercase();
            if matches!(lowered.as_str(), "" | "false" | "no" | "off" | "0") {
                hardening.remove(name);
            } else {
                hardening.insert(name);
            }
        }
        if SINGLETON_DIRECTIVES.contains(&key) {
            if value.is_empty() {
                singletons.remove(key);
            } else if !singletons.insert(key.to_string()) {
                note(SystemdFindingKind::DuplicateSingleton, &mut findings);
            }
        }
        match key {
            "Environment" => {
                for assignment in value.split_whitespace() {
                    if let Some((env_key, env_value)) = assignment.split_once('=') {
                        if secret_shaped_key(env_key) && !is_placeholder_value(env_value) {
                            return Err("secret-shaped Environment value is refused".into());
                        }
                    }
                }
            }
            "ExecStart" | "ExecStartPre" | "ExecStartPost" | "ExecStop" | "ExecStopPost"
            | "ExecReload" | "ExecCondition" => {
                // Prefixes: @, -, +, !, !!, : may precede path.
                let program = value
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_start_matches(['@', '-', '+', '!', ':']);
                if program.is_empty() {
                    if key == "ExecStart" {
                        note(SystemdFindingKind::EmptyExec, &mut findings);
                    }
                } else {
                    if !program.starts_with('/') {
                        note(SystemdFindingKind::RelativeExecPath, &mut findings);
                    }
                    let base = program.rsplit('/').next().unwrap_or(program);
                    if matches!(base, "sh" | "bash" | "zsh" | "dash" | "fish") {
                        note(SystemdFindingKind::ShellExec, &mut findings);
                    }
                    if let Some(label) = safe_label(base, 64) {
                        if exec_programs.len() < MAX_LEAP21_LISTED {
                            exec_programs.insert(label);
                        }
                    }
                }
            }
            "User" => {
                has_user = true;
                if value == "root" || value == "0" {
                    note(SystemdFindingKind::RootUser, &mut findings);
                }
            }
            "Type" => {
                if !matches!(
                    value,
                    "simple"
                        | "exec"
                        | "forking"
                        | "oneshot"
                        | "dbus"
                        | "notify"
                        | "notify-reload"
                        | "idle"
                ) {
                    note(SystemdFindingKind::InvalidServiceType, &mut findings);
                }
                report.service_type = safe_label(value, 32);
            }
            "Restart" => {
                if !matches!(
                    value,
                    "no" | "always"
                        | "on-success"
                        | "on-failure"
                        | "on-abnormal"
                        | "on-watchdog"
                        | "on-abort"
                ) {
                    note(SystemdFindingKind::InvalidRestart, &mut findings);
                }
                report.restart = safe_label(value, 32);
            }
            "After" | "Before" | "Requires" | "Wants" | "Requisite" | "BindsTo" | "PartOf"
            | "Conflicts" => {
                for unit in value.split_whitespace().take(64) {
                    if let Some(label) = safe_label(unit, 128) {
                        if dependencies.len() < MAX_LEAP21_LISTED {
                            dependencies.insert(label);
                        }
                    }
                }
            }
            "WantedBy" | "RequiredBy" => {
                for unit in value.split_whitespace().take(64) {
                    if !unit.ends_with(".target") {
                        note(SystemdFindingKind::WantedByNonTarget, &mut findings);
                    }
                    if let Some(label) = safe_label(unit, 128) {
                        if wanted_by.len() < MAX_LEAP21_LISTED {
                            wanted_by.insert(label);
                        }
                    }
                }
            }
            "OnCalendar" => {
                if !valid_on_calendar(value) {
                    note(SystemdFindingKind::InvalidOnCalendar, &mut findings);
                }
            }
            "ReadWritePaths" | "StateDirectory" | "CacheDirectory" | "RuntimeDirectory" => {
                if value
                    .split_whitespace()
                    .any(|p| p == "/" || p == "/etc" || p == "/usr")
                {
                    note(SystemdFindingKind::WorldWritablePath, &mut findings);
                }
            }
            "AmbientCapabilities" | "CapabilityBoundingSet" => {
                if value.split_whitespace().any(|c| {
                    matches!(
                        c,
                        "CAP_SYS_ADMIN" | "CAP_SYS_MODULE" | "CAP_SYS_PTRACE" | "CAP_DAC_OVERRIDE"
                    )
                }) {
                    note(SystemdFindingKind::PrivilegedCapability, &mut findings);
                }
            }
            "UMask" => {
                if value == "0000" || value == "000" {
                    note(SystemdFindingKind::WorldWritablePath, &mut findings);
                }
            }
            _ => {}
        }
    }

    if report.directives == 0 {
        return Ok(report);
    }
    if !sections_seen.contains("Unit") {
        note(SystemdFindingKind::MissingUnitSection, &mut findings);
    }
    if has_service && !sections_seen.contains("Install") {
        note(SystemdFindingKind::MissingInstallSection, &mut findings);
    }
    if has_service && !has_user {
        note(SystemdFindingKind::MissingUser, &mut findings);
    }
    report.hardening_present = hardening.len();
    if has_service && hardening.is_empty() {
        note(SystemdFindingKind::NoHardening, &mut findings);
    }
    let mut sections: Vec<String> = sections_seen.into_iter().collect();
    sections.sort();
    sections.truncate(limit);
    report.sections = sections;
    report.directive_counts = top_counts(&counts, limit);
    let mut programs: Vec<String> = exec_programs.into_iter().collect();
    programs.sort();
    programs.truncate(limit);
    report.exec_programs = programs;
    let mut deps: Vec<String> = dependencies.into_iter().collect();
    deps.sort();
    deps.truncate(limit);
    report.dependencies = deps;
    let mut wanted: Vec<String> = wanted_by.into_iter().collect();
    wanted.sort();
    wanted.truncate(limit);
    report.wanted_by = wanted;
    let mut finding_list: Vec<(SystemdFindingKind, usize)> = findings.into_iter().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    Ok(report)
}

pub fn systemd_report_text(text: &str) -> Result<SystemdReport, String> {
    check_text(text)?;
    systemd_unchecked(text, 64)
}

pub fn systemd_report_entry(entry: &Entry) -> Result<SystemdReport, String> {
    check_entry(entry)?;
    systemd_unchecked(&entry.text, 64)
}

pub fn systemd_census_history(history: &History, limit: usize) -> Result<SystemdCensus, String> {
    check_limit(limit)?;
    let mut census = SystemdCensus::default();
    let mut findings: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        // A refused (secret-bearing) unit contributes
        // nothing at all, not even a count.
        let Ok(report) = systemd_unchecked(&entry.text, limit) else {
            continue;
        };
        if report.directives == 0 || report.sections.is_empty() {
            continue;
        }
        census.matched += 1;
        census.directives = census.directives.saturating_add(report.directives);
        for (finding, count) in &report.findings {
            *findings.entry(finding.label().to_string()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(SystemdHit {
                entry_id: entry.id,
                directives: report.directives,
            });
        }
    }
    census.findings = top_counts(&findings, limit);
    Ok(census)
}

pub fn systemd_summary_lines(report: &SystemdReport) -> Vec<String> {
    vec![
        format!(
            "systemd sections {} directives {}",
            report.sections.len(),
            report.directives
        ),
        format!(
            "hardening {}/{} findings {}",
            report.hardening_present,
            report.hardening_tracked,
            report.findings.len()
        ),
    ]
}

// ---------------------------------------------------------------------------
// 3. Crontab-file inventory
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CrontabFindingKind {
    InvalidSchedule,
    UnknownSpecial,
    MissingCommand,
    PipeToShell,
    SudoCommand,
    RelativeCommand,
    OutputDiscarded,
    DuplicateSchedule,
    RootJob,
    EveryMinute,
    MalformedEnvAssignment,
    PercentInCommand,
}

impl CrontabFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            CrontabFindingKind::InvalidSchedule => "invalid-schedule",
            CrontabFindingKind::UnknownSpecial => "unknown-special",
            CrontabFindingKind::MissingCommand => "missing-command",
            CrontabFindingKind::PipeToShell => "pipe-to-shell",
            CrontabFindingKind::SudoCommand => "sudo-command",
            CrontabFindingKind::RelativeCommand => "relative-command",
            CrontabFindingKind::OutputDiscarded => "output-discarded",
            CrontabFindingKind::DuplicateSchedule => "duplicate-schedule",
            CrontabFindingKind::RootJob => "root-job",
            CrontabFindingKind::EveryMinute => "every-minute",
            CrontabFindingKind::MalformedEnvAssignment => "malformed-env-assignment",
            CrontabFindingKind::PercentInCommand => "percent-in-command",
        }
    }
}

/// Shape of one crontab file. Environment values and
/// command arguments are never stored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CrontabReport {
    pub jobs: usize,
    pub special_jobs: usize,
    pub comments: usize,
    pub blank_lines: usize,
    /// Environment variable names assigned (names only).
    pub env_names: Vec<String>,
    /// Safe program basenames by count.
    pub programs: Vec<(String, usize)>,
    /// `@special` tokens by count.
    pub specials: Vec<(String, usize)>,
    /// True when any job carried a system user field.
    pub has_user_field: bool,
    pub findings: Vec<(CrontabFindingKind, usize)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CrontabHit {
    pub entry_id: u64,
    pub jobs: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CrontabCensus {
    pub scanned: usize,
    pub matched: usize,
    pub jobs: usize,
    pub findings: Vec<(String, usize)>,
    pub hits: Vec<CrontabHit>,
}

const CRON_SPECIALS: &[&str] = &[
    "@reboot",
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
];

fn looks_like_cron_field(token: &str) -> bool {
    if token.is_empty()
        || token.len() > 64
        || !token.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '*' | '/' | '-' | ',' | 'L' | 'W' | '#')
        })
    {
        return false;
    }
    if token.chars().any(|c| c.is_ascii_digit() || c == '*') {
        return true;
    }
    // Named month/weekday fields (JAN, MON-FRI, ...) are
    // valid cron fields the cron parser itself accepts;
    // requiring a digit dropped those jobs (proof19).
    const NAMES: &[&str] = &[
        "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC", "SUN",
        "MON", "TUE", "WED", "THU", "FRI", "SAT",
    ];
    token
        .split(|c| matches!(c, '-' | ',' | '/'))
        .all(|part| NAMES.contains(&part.to_ascii_uppercase().as_str()))
}

fn looks_like_username(token: &str) -> bool {
    if matches!(
        token,
        "sudo"
            | "env"
            | "nice"
            | "ionice"
            | "flock"
            | "timeout"
            | "xargs"
            | "sh"
            | "bash"
            | "runuser"
            | "setpriv"
            | "stdbuf"
    ) {
        return false;
    }
    !token.is_empty()
        && token.len() <= 32
        && token
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c == '_')
            .unwrap_or(false)
        && token
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// Returns `Err` when a secret-shaped environment key
/// carries a non-placeholder value.
fn crontab_unchecked(text: &str, limit: usize) -> Result<CrontabReport, String> {
    let mut report = CrontabReport::default();
    let mut findings: HashMap<CrontabFindingKind, usize> = HashMap::new();
    let note = |kind: CrontabFindingKind, findings: &mut HashMap<CrontabFindingKind, usize>| {
        *findings.entry(kind).or_insert(0) += 1;
    };
    let mut env_names: HashSet<String> = HashSet::new();
    let mut programs: HashMap<String, usize> = HashMap::new();
    let mut specials: HashMap<String, usize> = HashMap::new();
    let mut schedules: HashSet<u64> = HashSet::new();

    let inspect_command = |command: &str,
                           findings: &mut HashMap<CrontabFindingKind, usize>,
                           programs: &mut HashMap<String, usize>| {
        let command = command.trim();
        if command.is_empty() {
            *findings
                .entry(CrontabFindingKind::MissingCommand)
                .or_insert(0) += 1;
            return;
        }
        if command.contains('%') && !command.contains("\\%") {
            // Unescaped % becomes a newline to the shell.
            *findings
                .entry(CrontabFindingKind::PercentInCommand)
                .or_insert(0) += 1;
        }
        let lower = command.to_ascii_lowercase();
        if (lower.contains("curl") || lower.contains("wget"))
            && (lower.contains("| sh")
                || lower.contains("|sh")
                || lower.contains("| bash")
                || lower.contains("|bash"))
        {
            *findings.entry(CrontabFindingKind::PipeToShell).or_insert(0) += 1;
        }
        if lower.contains(">/dev/null") || lower.contains("> /dev/null") {
            *findings
                .entry(CrontabFindingKind::OutputDiscarded)
                .or_insert(0) += 1;
        }
        let mut tokens = command.split_whitespace();
        let mut program = tokens.next().unwrap_or("");
        if program == "sudo" {
            *findings.entry(CrontabFindingKind::SudoCommand).or_insert(0) += 1;
            program = tokens.next().unwrap_or("");
        }
        if program.is_empty() {
            *findings
                .entry(CrontabFindingKind::MissingCommand)
                .or_insert(0) += 1;
            return;
        }
        if !program.starts_with('/') && !program.starts_with('~') && program.contains('/') {
            *findings
                .entry(CrontabFindingKind::RelativeCommand)
                .or_insert(0) += 1;
        }
        let base = program.rsplit('/').next().unwrap_or(program);
        if let Some(label) = safe_label(base, 64) {
            bump(programs, &label);
        }
    };

    for raw_line in text.lines().take(MAX_LEAP21_LINES) {
        let line = raw_line.trim();
        if line.is_empty() {
            report.blank_lines += 1;
            continue;
        }
        if line.starts_with('#') {
            report.comments += 1;
            continue;
        }
        if report.jobs + report.special_jobs >= MAX_CRONTAB_JOBS {
            break;
        }
        // Environment assignment: NAME=value where NAME is
        // a shell identifier and the line is not a job
        // (jobs never contain '=' in the first token).
        let first_token = line.split_whitespace().next().unwrap_or("");
        if let Some((name, value)) = first_token.split_once('=') {
            let name_ok = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && name
                    .chars()
                    .next()
                    .map(|c| !c.is_ascii_digit())
                    .unwrap_or(false);
            if name_ok {
                let full_value = line.split_once('=').map(|(_, v)| v.trim()).unwrap_or("");
                if secret_shaped_key(name) && !is_placeholder_value(full_value) {
                    return Err("secret-shaped crontab environment value is refused".into());
                }
                let _ = value;
                if let Some(label) = safe_label(name, 64) {
                    if env_names.len() < MAX_LEAP21_LISTED {
                        env_names.insert(label);
                    }
                }
                continue;
            }
            note(CrontabFindingKind::MalformedEnvAssignment, &mut findings);
            continue;
        }
        if let Some(rest) = line.strip_prefix('@') {
            let (token, command) = match rest.split_once(char::is_whitespace) {
                Some((t, c)) => (format!("@{t}"), c.trim()),
                None => (line.to_string(), ""),
            };
            if CRON_SPECIALS.contains(&token.as_str()) {
                report.special_jobs += 1;
                bump(&mut specials, &token);
                // System crontab: @daily user command.
                let mut parts = command.splitn(2, char::is_whitespace);
                let maybe_user = parts.next().unwrap_or("");
                let remainder = parts.next().unwrap_or("").trim();
                if looks_like_username(maybe_user)
                    && !remainder.is_empty()
                    && remainder.starts_with('/')
                {
                    report.has_user_field = true;
                    if maybe_user == "root" {
                        note(CrontabFindingKind::RootJob, &mut findings);
                    }
                    inspect_command(remainder, &mut findings, &mut programs);
                } else {
                    inspect_command(command, &mut findings, &mut programs);
                }
            } else {
                note(CrontabFindingKind::UnknownSpecial, &mut findings);
            }
            continue;
        }
        // Five schedule fields, then [user] command.
        let mut fields: Vec<&str> = Vec::new();
        let rest;
        {
            let mut remainder = line;
            for _ in 0..5 {
                remainder = remainder.trim_start();
                if remainder.is_empty() {
                    break;
                }
                match remainder.find(char::is_whitespace) {
                    Some(idx) => {
                        fields.push(&remainder[..idx]);
                        remainder = &remainder[idx..];
                    }
                    None => {
                        fields.push(remainder);
                        remainder = "";
                    }
                }
            }
            rest = remainder.trim();
        }
        if fields.len() < 5 || !fields.iter().all(|f| looks_like_cron_field(f)) {
            note(CrontabFindingKind::InvalidSchedule, &mut findings);
            continue;
        }
        let schedule = fields.join(" ");
        if CronExpr::parse(&schedule).is_err() {
            note(CrontabFindingKind::InvalidSchedule, &mut findings);
            continue;
        }
        report.jobs += 1;
        if fields[0] == "*" && fields[1] == "*" {
            note(CrontabFindingKind::EveryMinute, &mut findings);
        }
        if !schedules.insert(fnv1a(&schedule)) {
            note(CrontabFindingKind::DuplicateSchedule, &mut findings);
        }
        if rest.is_empty() {
            note(CrontabFindingKind::MissingCommand, &mut findings);
            continue;
        }
        // Optional system user field: a bare username
        // followed by a path-like command.
        let mut parts = rest.splitn(2, char::is_whitespace);
        let maybe_user = parts.next().unwrap_or("");
        let remainder = parts.next().unwrap_or("").trim();
        if looks_like_username(maybe_user) && !remainder.is_empty() && remainder.starts_with('/') {
            report.has_user_field = true;
            if maybe_user == "root" {
                note(CrontabFindingKind::RootJob, &mut findings);
            }
            inspect_command(remainder, &mut findings, &mut programs);
        } else {
            inspect_command(rest, &mut findings, &mut programs);
        }
    }

    let mut names: Vec<String> = env_names.into_iter().collect();
    names.sort();
    names.truncate(limit);
    report.env_names = names;
    report.programs = top_counts(&programs, limit);
    report.specials = top_counts(&specials, limit);
    let mut finding_list: Vec<(CrontabFindingKind, usize)> = findings.into_iter().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    Ok(report)
}

pub fn crontab_report_text(text: &str) -> Result<CrontabReport, String> {
    check_text(text)?;
    crontab_unchecked(text, 64)
}

pub fn crontab_report_entry(entry: &Entry) -> Result<CrontabReport, String> {
    check_entry(entry)?;
    crontab_unchecked(&entry.text, 64)
}

pub fn crontab_census_history(history: &History, limit: usize) -> Result<CrontabCensus, String> {
    check_limit(limit)?;
    let mut census = CrontabCensus::default();
    let mut findings: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        let Ok(report) = crontab_unchecked(&entry.text, limit) else {
            continue;
        };
        let jobs = report.jobs + report.special_jobs;
        if jobs == 0 {
            continue;
        }
        census.matched += 1;
        census.jobs = census.jobs.saturating_add(jobs);
        for (finding, count) in &report.findings {
            *findings.entry(finding.label().to_string()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(CrontabHit {
                entry_id: entry.id,
                jobs,
            });
        }
    }
    census.findings = top_counts(&findings, limit);
    Ok(census)
}

pub fn crontab_summary_lines(report: &CrontabReport) -> Vec<String> {
    vec![
        format!(
            "crontab jobs {} special {} env {}",
            report.jobs,
            report.special_jobs,
            report.env_names.len()
        ),
        format!("findings {}", report.findings.len()),
    ]
}

// ---------------------------------------------------------------------------
// 4. CSV dialect sniffing + column schema inference
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CsvColumnType {
    Empty,
    Boolean,
    Integer,
    Decimal,
    Date,
    Timestamp,
    Uuid,
    Text,
}

impl CsvColumnType {
    pub fn label(self) -> &'static str {
        match self {
            CsvColumnType::Empty => "empty",
            CsvColumnType::Boolean => "boolean",
            CsvColumnType::Integer => "integer",
            CsvColumnType::Decimal => "decimal",
            CsvColumnType::Date => "date",
            CsvColumnType::Timestamp => "timestamp",
            CsvColumnType::Uuid => "uuid",
            CsvColumnType::Text => "text",
        }
    }

    /// Least upper bound in the type lattice: integer
    /// widens to decimal, date to timestamp, anything
    /// else conflicting widens to text.
    fn join(self, other: CsvColumnType) -> CsvColumnType {
        use CsvColumnType::*;
        match (self, other) {
            (Empty, t) | (t, Empty) => t,
            (a, b) if a == b => a,
            (Integer, Decimal) | (Decimal, Integer) => Decimal,
            (Date, Timestamp) | (Timestamp, Date) => Timestamp,
            _ => Text,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CsvFindingKind {
    RaggedRows,
    DuplicateHeader,
    EmptyHeaderCell,
    MixedTypes,
    AllNullColumn,
    QuotedNewlines,
    TrailingDelimiter,
    SingleColumn,
    HeaderWithheld,
}

impl CsvFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            CsvFindingKind::RaggedRows => "ragged-rows",
            CsvFindingKind::DuplicateHeader => "duplicate-header",
            CsvFindingKind::EmptyHeaderCell => "empty-header-cell",
            CsvFindingKind::MixedTypes => "mixed-types",
            CsvFindingKind::AllNullColumn => "all-null-column",
            CsvFindingKind::QuotedNewlines => "quoted-newlines",
            CsvFindingKind::TrailingDelimiter => "trailing-delimiter",
            CsvFindingKind::SingleColumn => "single-column",
            CsvFindingKind::HeaderWithheld => "header-withheld",
        }
    }
}

/// Inferred shape of one column. Cell values are never
/// stored; distinct values are counted through hashes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CsvColumn {
    /// Header label when a header row was detected and
    /// the label is safe to report.
    pub name: Option<String>,
    pub inferred: CsvColumnType,
    pub nulls: usize,
    pub non_nulls: usize,
    pub distinct: usize,
    pub distinct_capped: bool,
    pub max_len: usize,
    /// Share of non-null cells matching the inferred
    /// type exactly (before lattice widening), 0..=1.
    pub type_purity: f64,
}

impl Default for CsvColumnType {
    fn default() -> Self {
        CsvColumnType::Empty
    }
}

/// Sniffed dialect plus inferred schema. No cell values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CsvReport {
    pub delimiter: Option<char>,
    pub quote: Option<char>,
    /// Winning dialect score, 0..=1, and its margin over
    /// the runner-up (the sniffing confidence signal).
    pub score: f64,
    pub margin: f64,
    pub rows: usize,
    pub columns: usize,
    pub header_detected: bool,
    pub header_confidence: f64,
    pub schema: Vec<CsvColumn>,
    pub findings: Vec<(CsvFindingKind, usize)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CsvHit {
    pub entry_id: u64,
    pub rows: usize,
    pub columns: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CsvCensus {
    pub scanned: usize,
    pub matched: usize,
    pub rows: usize,
    pub delimiters: Vec<(String, usize)>,
    pub column_types: Vec<(String, usize)>,
    pub hits: Vec<CsvHit>,
}

const CSV_DELIMITERS: &[char] = &[',', ';', '\t', '|', '^', '~'];
const CSV_QUOTES: &[Option<char>] = &[Some('"'), Some('\''), None];
const CSV_NULL_TOKENS: &[&str] = &["", "null", "NULL", "Null", "NA", "N/A", "n/a", "~", "\\N"];

/// Parse rows under one candidate dialect. Quoted fields
/// may contain delimiters and newlines; a doubled quote
/// is an escaped quote. Row/column/cell caps apply
/// before allocation grows.
fn csv_parse(text: &str, delimiter: char, quote: Option<char>) -> (Vec<Vec<String>>, usize) {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let mut quoted_newlines = 0usize;
    let mut chars = text.chars().peekable();
    let push_cell = |row: &mut Vec<String>, cell: &mut String| {
        if row.len() < MAX_CSV_COLUMNS {
            row.push(std::mem::take(cell));
        } else {
            cell.clear();
        }
    };
    while let Some(c) = chars.next() {
        if in_quotes {
            if Some(c) == quote {
                if chars.peek() == quote.as_ref() {
                    chars.next();
                    if cell.len() < 4_096 {
                        cell.push(c);
                    }
                } else {
                    in_quotes = false;
                }
            } else {
                if c == '\n' {
                    quoted_newlines += 1;
                }
                if cell.len() < 4_096 {
                    cell.push(c);
                }
            }
            continue;
        }
        if Some(c) == quote && cell.is_empty() {
            in_quotes = true;
        } else if c == delimiter {
            push_cell(&mut row, &mut cell);
        } else if c == '\n' || c == '\r' {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            push_cell(&mut row, &mut cell);
            if rows.len() < MAX_CSV_ROWS {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else if cell.len() < 4_096 {
            cell.push(c);
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        push_cell(&mut row, &mut cell);
        if rows.len() < MAX_CSV_ROWS {
            rows.push(row);
        }
    }
    // Drop a single trailing all-empty row (final newline
    // already handled; this covers a blank last line).
    if rows.len() > 1 {
        if let Some(last) = rows.last() {
            if last.iter().all(|c| c.trim().is_empty()) {
                rows.pop();
            }
        }
    }
    (rows, quoted_newlines)
}

/// Score one dialect: reward a consistent column count
/// above one, penalise raggedness and empty cells.
fn csv_score(rows: &[Vec<String>]) -> f64 {
    if rows.len() < 2 {
        return 0.0;
    }
    let mut width_counts: HashMap<usize, usize> = HashMap::new();
    let mut cells = 0usize;
    let mut empty = 0usize;
    for row in rows {
        *width_counts.entry(row.len()).or_insert(0) += 1;
        for cell in row {
            cells += 1;
            if cell.trim().is_empty() {
                empty += 1;
            }
        }
    }
    let (modal_width, modal_rows) = width_counts
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map(|(w, n)| (*w, *n))
        .unwrap_or((0, 0));
    if modal_width < 2 {
        return 0.0;
    }
    let consistency = clamp_ratio(modal_rows, rows.len());
    let width_bonus = ((modal_width.min(16) as f64) / 16.0) * 0.2;
    let empty_penalty = clamp_ratio(empty, cells) * 0.3;
    (consistency * 0.8 + width_bonus - empty_penalty).clamp(0.0, 1.0)
}

fn csv_cell_type(raw: &str) -> Option<CsvColumnType> {
    let v = raw.trim();
    if CSV_NULL_TOKENS.contains(&v) {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    if matches!(lower.as_str(), "true" | "false" | "yes" | "no") {
        return Some(CsvColumnType::Boolean);
    }
    // Integer: optional sign, digits, no leading-zero
    // identifiers (those stay text).
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    if !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'))
        && v.parse::<i64>().is_ok()
    {
        return Some(CsvColumnType::Integer);
    }
    if v.parse::<f64>().map(|f| f.is_finite()).unwrap_or(false)
        && v.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
        && v.contains(['.', 'e', 'E'])
    {
        return Some(CsvColumnType::Decimal);
    }
    // UUID 8-4-4-4-12 hex.
    let groups: Vec<&str> = v.split('-').collect();
    if groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Some(CsvColumnType::Uuid);
    }
    // ISO date / timestamp shape with range checks.
    let bytes = v.as_bytes();
    let digit = |i: usize| bytes.get(i).map(|b| b.is_ascii_digit()).unwrap_or(false);
    if v.len() >= 10
        && digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && bytes.get(4) == Some(&b'-')
        && digit(5)
        && digit(6)
        && bytes.get(7) == Some(&b'-')
        && digit(8)
        && digit(9)
    {
        let month: u32 = v[5..7].parse().unwrap_or(0);
        let day: u32 = v[8..10].parse().unwrap_or(0);
        if (1..=12).contains(&month) && (1..=31).contains(&day) {
            if v.len() == 10 {
                return Some(CsvColumnType::Date);
            }
            if matches!(bytes.get(10), Some(b'T') | Some(b' ')) {
                return Some(CsvColumnType::Timestamp);
            }
        }
    }
    Some(CsvColumnType::Text)
}

fn csv_unchecked(text: &str, limit: usize) -> CsvReport {
    let mut report = CsvReport::default();
    let mut findings: HashMap<CsvFindingKind, usize> = HashMap::new();
    let note = |kind: CsvFindingKind, findings: &mut HashMap<CsvFindingKind, usize>| {
        *findings.entry(kind).or_insert(0) += 1;
    };

    // Score every candidate dialect; deterministic order
    // breaks ties (comma before semicolon, '"' first).
    let mut best: Option<(f64, char, Option<char>, Vec<Vec<String>>, usize)> = None;
    let mut runner_up = 0.0f64;
    for &delimiter in CSV_DELIMITERS {
        for &quote in CSV_QUOTES {
            let (rows, quoted_newlines) = csv_parse(text, delimiter, quote);
            let score = csv_score(&rows);
            match &best {
                Some((best_score, _, _, _, _)) if score <= *best_score => {
                    if score > runner_up {
                        runner_up = score;
                    }
                }
                _ => {
                    if let Some((old, _, _, _, _)) = &best {
                        runner_up = runner_up.max(*old);
                    }
                    best = Some((score, delimiter, quote, rows, quoted_newlines));
                }
            }
        }
    }
    let Some((score, delimiter, quote, rows, quoted_newlines)) = best else {
        return report;
    };
    if score <= 0.0 || rows.len() < 2 {
        if rows.len() >= 2 {
            note(CsvFindingKind::SingleColumn, &mut findings);
            report.rows = rows.len();
            report.columns = 1;
        }
        let mut finding_list: Vec<(CsvFindingKind, usize)> = findings.into_iter().collect();
        finding_list.sort_by(|a, b| a.0.label().cmp(b.0.label()));
        report.findings = finding_list;
        return report;
    }
    report.delimiter = Some(delimiter);
    report.quote = quote;
    report.score = score;
    report.margin = (score - runner_up).clamp(0.0, 1.0);
    report.rows = rows.len();
    let width = rows
        .iter()
        .map(|r| r.len())
        .max()
        .unwrap_or(0)
        .min(MAX_CSV_COLUMNS);
    report.columns = width;
    if quoted_newlines > 0 {
        *findings.entry(CsvFindingKind::QuotedNewlines).or_insert(0) += quoted_newlines;
    }
    let modal_width = {
        let mut counts: HashMap<usize, usize> = HashMap::new();
        for row in &rows {
            *counts.entry(row.len()).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            .map(|(w, _)| w)
            .unwrap_or(width)
    };
    for row in &rows {
        if row.len() != modal_width {
            note(CsvFindingKind::RaggedRows, &mut findings);
        }
        if row.last().map(|c| c.trim().is_empty()).unwrap_or(false) && row.len() > 1 {
            note(CsvFindingKind::TrailingDelimiter, &mut findings);
        }
    }

    // Header detection: first row all text-ish, distinct,
    // non-empty, and at least one later row differs in
    // type profile from it.
    let first = &rows[0];
    let first_types: Vec<Option<CsvColumnType>> = first.iter().map(|c| csv_cell_type(c)).collect();
    let headerish = first.len() == modal_width
        && first_types
            .iter()
            .all(|t| matches!(t, Some(CsvColumnType::Text) | Some(CsvColumnType::Uuid)))
        && {
            let mut seen = HashSet::new();
            first
                .iter()
                .all(|c| !c.trim().is_empty() && seen.insert(fnv1a(&c.trim().to_ascii_lowercase())))
        };
    let later_differs = rows.iter().skip(1).take(32).any(|row| {
        row.iter().enumerate().any(|(i, c)| {
            csv_cell_type(c)
                != first_types
                    .get(i)
                    .copied()
                    .flatten()
                    .map(Some)
                    .unwrap_or(None)
                && csv_cell_type(c).is_some()
        })
    });
    report.header_detected = headerish && (later_differs || rows.len() > 2);
    report.header_confidence = if report.header_detected {
        if later_differs {
            0.9
        } else {
            0.6
        }
    } else {
        0.1
    };
    let data_start = if report.header_detected { 1 } else { 0 };

    if report.header_detected {
        let mut seen: HashSet<u64> = HashSet::new();
        for cell in first {
            if cell.trim().is_empty() {
                note(CsvFindingKind::EmptyHeaderCell, &mut findings);
            } else if !seen.insert(fnv1a(&cell.trim().to_ascii_lowercase())) {
                note(CsvFindingKind::DuplicateHeader, &mut findings);
            }
        }
    }

    // Column schema inference over data rows.
    let mut schema: Vec<CsvColumn> = Vec::new();
    for col in 0..width.min(limit.max(1)) {
        let mut inferred = CsvColumnType::Empty;
        let mut exact: HashMap<CsvColumnType, usize> = HashMap::new();
        let mut distinct: HashSet<u64> = HashSet::new();
        let mut distinct_capped = false;
        let mut nulls = 0usize;
        let mut non_nulls = 0usize;
        let mut max_len = 0usize;
        for row in rows.iter().skip(data_start) {
            let Some(cell) = row.get(col) else {
                nulls += 1;
                continue;
            };
            max_len = max_len.max(cell.chars().count());
            match csv_cell_type(cell) {
                None => nulls += 1,
                Some(kind) => {
                    non_nulls += 1;
                    inferred = inferred.join(kind);
                    *exact.entry(kind).or_insert(0) += 1;
                    if distinct.len() < 4_096 {
                        distinct.insert(fnv1a(cell.trim()));
                    } else if !distinct.contains(&fnv1a(cell.trim())) {
                        distinct_capped = true;
                    }
                }
            }
        }
        if non_nulls == 0 {
            note(CsvFindingKind::AllNullColumn, &mut findings);
        }
        if exact.len() > 1 && inferred == CsvColumnType::Text {
            note(CsvFindingKind::MixedTypes, &mut findings);
        }
        let purity = exact
            .get(&inferred)
            .map(|n| clamp_ratio(*n, non_nulls))
            .unwrap_or(0.0);
        let name = if report.header_detected {
            match first.get(col).and_then(|c| safe_label(c, 64)) {
                Some(label) => Some(label),
                None => {
                    note(CsvFindingKind::HeaderWithheld, &mut findings);
                    None
                }
            }
        } else {
            None
        };
        schema.push(CsvColumn {
            name,
            inferred,
            nulls,
            non_nulls,
            distinct: distinct.len(),
            distinct_capped,
            max_len,
            type_purity: purity,
        });
    }
    report.schema = schema;
    let mut finding_list: Vec<(CsvFindingKind, usize)> = findings.into_iter().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    report
}

pub fn csv_report_text(text: &str) -> Result<CsvReport, String> {
    check_text(text)?;
    Ok(csv_unchecked(text, 64))
}

pub fn csv_report_entry(entry: &Entry) -> Result<CsvReport, String> {
    check_entry(entry)?;
    Ok(csv_unchecked(&entry.text, 64))
}

pub fn csv_census_history(history: &History, limit: usize) -> Result<CsvCensus, String> {
    check_limit(limit)?;
    let mut census = CsvCensus::default();
    let mut delimiters: HashMap<String, usize> = HashMap::new();
    let mut column_types: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        let report = csv_unchecked(&entry.text, limit);
        let Some(delimiter) = report.delimiter else {
            continue;
        };
        census.matched += 1;
        census.rows = census.rows.saturating_add(report.rows);
        let label = match delimiter {
            ',' => "comma",
            ';' => "semicolon",
            '\t' => "tab",
            '|' => "pipe",
            '^' => "caret",
            '~' => "tilde",
            _ => "other",
        };
        bump(&mut delimiters, label);
        for column in &report.schema {
            bump(&mut column_types, column.inferred.label());
        }
        if census.hits.len() < limit {
            census.hits.push(CsvHit {
                entry_id: entry.id,
                rows: report.rows,
                columns: report.columns,
            });
        }
    }
    census.delimiters = top_counts(&delimiters, limit);
    census.column_types = top_counts(&column_types, limit);
    Ok(census)
}

pub fn csv_summary_lines(report: &CsvReport) -> Vec<String> {
    vec![
        format!(
            "csv rows {} columns {} header {}",
            report.rows, report.columns, report.header_detected
        ),
        format!(
            "dialect score {:.2} margin {:.2}",
            report.score, report.margin
        ),
    ]
}

// ---------------------------------------------------------------------------
// 5. JSON-Schema validation (subset)
// ---------------------------------------------------------------------------

/// One validation failure: JSON-pointer-ish path plus
/// the keyword that failed. Values are never included;
/// unsafe path segments are withheld.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SchemaError {
    pub path: String,
    pub keyword: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SchemaValidationReport {
    pub valid: bool,
    pub errors: Vec<SchemaError>,
    pub errors_truncated: bool,
    /// Keywords actually evaluated.
    pub keywords_checked: usize,
    /// Schema keywords outside the supported subset,
    /// listed by name so callers know coverage limits.
    pub unsupported_keywords: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SchemaHit {
    pub entry_id: u64,
    pub valid: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SchemaCensus {
    pub scanned: usize,
    pub matched: usize,
    pub valid: usize,
    pub invalid: usize,
    pub hits: Vec<SchemaHit>,
}

const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_SCHEMA_REF_HOPS: usize = 64;
/// Shared validation-step budget across the whole
/// validation, including probe/scratch validators for
/// combinators and `contains`: `$ref` + `oneOf` chains
/// otherwise double work per level with no bound.
const MAX_SCHEMA_STEPS: usize = 100_000;
const MAX_PATTERN_STEPS: usize = 100_000;

const SUPPORTED_KEYWORDS: &[&str] = &[
    "$ref",
    "$defs",
    "definitions",
    "type",
    "enum",
    "const",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "pattern",
    "format",
    "items",
    "prefixItems",
    "contains",
    "minItems",
    "maxItems",
    "uniqueItems",
    "properties",
    "required",
    "additionalProperties",
    "patternProperties",
    "minProperties",
    "maxProperties",
    "propertyNames",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "title",
    "description",
    "default",
    "examples",
    "$schema",
    "$id",
    "$comment",
];

fn json_type_name(value: &DataValue) -> &'static str {
    match value {
        DataValue::Null => "null",
        DataValue::Bool(_) => "boolean",
        DataValue::Int(_) => "integer",
        DataValue::Float(f) if f.fract() == 0.0 && f.is_finite() => "integer",
        DataValue::Float(_) => "number",
        DataValue::Str(_) => "string",
        DataValue::Arr(_) => "array",
        DataValue::Obj(_) => "object",
    }
}

fn as_number(value: &DataValue) -> Option<f64> {
    match value {
        DataValue::Int(i) => Some(*i as f64),
        DataValue::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn as_usize(value: &DataValue) -> Option<usize> {
    match value {
        DataValue::Int(i) if *i >= 0 => usize::try_from(*i).ok(),
        DataValue::Float(f) if *f >= 0.0 && f.fract() == 0.0 && *f <= usize::MAX as f64 => {
            Some(*f as usize)
        }
        _ => None,
    }
}

fn values_equal(a: &DataValue, b: &DataValue) -> bool {
    match (as_number(a), as_number(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

fn safe_path_segment(segment: &str) -> String {
    match safe_label(segment, 64) {
        Some(label) => label.replace('~', "~0").replace('/', "~1"),
        None => "<withheld>".to_string(),
    }
}

/// Minimal backtracking pattern matcher for the common
/// JSON-Schema `pattern` subset: literals, `.`, anchors
/// `^`/`$`, classes `[...]`/`[^...]` with ranges,
/// escapes `\d \w \s \D \W \S`, quantifiers `* + ? {n}
/// {n,} {n,m}`, groups and alternation. Runs under a
/// step budget; exhausting it (or an unsupported
/// construct) reports `None` rather than guessing.
fn pattern_matches(pattern: &str, text: &str) -> Option<bool> {
    #[derive(Clone, Debug)]
    enum Atom {
        Char(char),
        Any,
        Class(Vec<(char, char)>, bool),
        Group(Vec<Vec<(Atom, usize, usize)>>),
        // Zero-width anchors, scoped to the alternative
        // they appear in (proof19).
        Start,
        End,
    }
    fn parse_class(chars: &[char], at: &mut usize) -> Option<Atom> {
        // chars[*at] == '['
        *at += 1;
        let negated = if chars.get(*at) == Some(&'^') {
            *at += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut first = true;
        while let Some(&c) = chars.get(*at) {
            if c == ']' && !first {
                *at += 1;
                return Some(Atom::Class(ranges, negated));
            }
            first = false;
            let lo = if c == '\\' {
                *at += 1;
                match chars.get(*at) {
                    Some('d') => {
                        ranges.push(('0', '9'));
                        *at += 1;
                        continue;
                    }
                    Some('w') => {
                        ranges.push(('a', 'z'));
                        ranges.push(('A', 'Z'));
                        ranges.push(('0', '9'));
                        ranges.push(('_', '_'));
                        *at += 1;
                        continue;
                    }
                    Some('s') => {
                        ranges.push((' ', ' '));
                        ranges.push(('\t', '\t'));
                        *at += 1;
                        continue;
                    }
                    Some(&escaped) => escaped,
                    None => return None,
                }
            } else {
                c
            };
            *at += 1;
            if chars.get(*at) == Some(&'-')
                && chars.get(*at + 1).map(|n| *n != ']').unwrap_or(false)
            {
                *at += 1;
                let hi = *chars.get(*at)?;
                *at += 1;
                ranges.push((lo, hi));
            } else {
                ranges.push((lo, lo));
            }
            if ranges.len() > 128 {
                return None;
            }
        }
        None
    }
    fn parse_alt(
        chars: &[char],
        at: &mut usize,
        depth: usize,
    ) -> Option<Vec<Vec<(Atom, usize, usize)>>> {
        if depth > 16 {
            return None;
        }
        let mut alternatives = vec![Vec::new()];
        while let Some(&c) = chars.get(*at) {
            match c {
                ')' => break,
                '|' => {
                    *at += 1;
                    alternatives.push(Vec::new());
                    if alternatives.len() > 32 {
                        return None;
                    }
                }
                '^' | '$' => {
                    // Anchor atoms in this alternative only:
                    // `^a|b$` anchors `a` at the start and
                    // `b` at the end, not the whole pattern.
                    *at += 1;
                    if let Some(current) = alternatives.last_mut() {
                        current.push((if c == '^' { Atom::Start } else { Atom::End }, 1, 1));
                    }
                }
                _ => {
                    let atom = match c {
                        '.' => {
                            *at += 1;
                            Atom::Any
                        }
                        '[' => parse_class(chars, at)?,
                        '(' => {
                            *at += 1;
                            // Non-capturing / lookahead groups
                            // are outside the subset.
                            if chars.get(*at) == Some(&'?') {
                                return None;
                            }
                            let inner = parse_alt(chars, at, depth + 1)?;
                            if chars.get(*at) != Some(&')') {
                                return None;
                            }
                            *at += 1;
                            Atom::Group(inner)
                        }
                        '\\' => {
                            *at += 1;
                            match chars.get(*at) {
                                Some('d') => {
                                    *at += 1;
                                    Atom::Class(vec![('0', '9')], false)
                                }
                                Some('D') => {
                                    *at += 1;
                                    Atom::Class(vec![('0', '9')], true)
                                }
                                Some('w') => {
                                    *at += 1;
                                    Atom::Class(
                                        vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')],
                                        false,
                                    )
                                }
                                Some('W') => {
                                    *at += 1;
                                    Atom::Class(
                                        vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')],
                                        true,
                                    )
                                }
                                Some('s') => {
                                    *at += 1;
                                    Atom::Class(vec![(' ', ' '), ('\t', '\t'), ('\n', '\n')], false)
                                }
                                Some('S') => {
                                    *at += 1;
                                    Atom::Class(vec![(' ', ' '), ('\t', '\t'), ('\n', '\n')], true)
                                }
                                Some(&escaped) => {
                                    *at += 1;
                                    Atom::Char(escaped)
                                }
                                None => return None,
                            }
                        }
                        _ => {
                            *at += 1;
                            Atom::Char(c)
                        }
                    };
                    let (min, max) = match chars.get(*at) {
                        Some('*') => {
                            *at += 1;
                            (0, usize::MAX)
                        }
                        Some('+') => {
                            *at += 1;
                            (1, usize::MAX)
                        }
                        Some('?') => {
                            *at += 1;
                            (0, 1)
                        }
                        Some('{') => {
                            let mut j = *at + 1;
                            let mut spec = String::new();
                            while let Some(&d) = chars.get(j) {
                                if d == '}' {
                                    break;
                                }
                                spec.push(d);
                                j += 1;
                                if spec.len() > 16 {
                                    return None;
                                }
                            }
                            if chars.get(j) != Some(&'}') {
                                return None;
                            }
                            *at = j + 1;
                            match spec.split_once(',') {
                                Some((lo, "")) => (lo.parse().ok()?, usize::MAX),
                                Some((lo, hi)) => (lo.parse().ok()?, hi.parse().ok()?),
                                None => {
                                    let n: usize = spec.parse().ok()?;
                                    (n, n)
                                }
                            }
                        }
                        _ => (1, 1),
                    };
                    // Lazy quantifier marker: same language.
                    if chars.get(*at) == Some(&'?') && max != 1 {
                        *at += 1;
                    }
                    if let Some(current) = alternatives.last_mut() {
                        current.push((atom, min, max));
                        if current.len() > 256 {
                            return None;
                        }
                    }
                }
            }
        }
        Some(alternatives)
    }

    fn atom_matches(atom: &Atom, c: char) -> bool {
        match atom {
            Atom::Char(expected) => *expected == c,
            Atom::Any => c != '\n',
            Atom::Class(ranges, negated) => {
                ranges.iter().any(|(lo, hi)| *lo <= c && c <= *hi) != *negated
            }
            Atom::Group(_) | Atom::Start | Atom::End => false,
        }
    }

    fn match_seq(
        seq: &[(Atom, usize, usize)],
        text: &[char],
        pos: usize,
        steps: &mut usize,
    ) -> Option<Vec<usize>> {
        // Returns reachable end positions (capped).
        if *steps > MAX_PATTERN_STEPS {
            return None;
        }
        *steps += 1;
        let Some(((atom, min, max), rest)) = seq.split_first() else {
            return Some(vec![pos]);
        };
        let mut ends = Vec::new();
        // Positions after k repetitions of this atom.
        let mut frontier = vec![pos];
        let mut count = 0usize;
        loop {
            if count >= *min {
                for &p in &frontier {
                    match match_seq(rest, text, p, steps) {
                        Some(mut reached) => {
                            ends.append(&mut reached);
                            if ends.len() > 512 {
                                ends.truncate(512);
                                return Some(ends);
                            }
                        }
                        None => return None,
                    }
                }
            }
            if count >= *max {
                break;
            }
            let mut next = Vec::new();
            for &p in &frontier {
                match atom {
                    Atom::Start => {
                        if p == 0 && !next.contains(&p) {
                            next.push(p);
                        }
                    }
                    Atom::End => {
                        if p == text.len() && !next.contains(&p) {
                            next.push(p);
                        }
                    }
                    Atom::Group(alternatives) => {
                        for alt in alternatives {
                            match match_seq(alt, text, p, steps) {
                                Some(reached) => {
                                    for r in reached {
                                        if r > p && !next.contains(&r) {
                                            next.push(r);
                                        }
                                    }
                                }
                                None => return None,
                            }
                        }
                    }
                    _ => {
                        if let Some(&c) = text.get(p) {
                            if atom_matches(atom, c) && !next.contains(&(p + 1)) {
                                next.push(p + 1);
                            }
                        }
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
            count += 1;
            if count > text.len() + 1 {
                break;
            }
        }
        Some(ends)
    }

    if pattern.len() > 1_024 || text.len() > 16_384 {
        return None;
    }
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let mut at = 0usize;
    let alternatives = parse_alt(&pattern_chars, &mut at, 0)?;
    if at != pattern_chars.len() {
        return None;
    }
    let text_chars: Vec<char> = text.chars().collect();
    // Unanchored search; ^/$ atoms constrain their own
    // alternative (proof19).
    let mut steps = 0usize;
    for start in 0..=text_chars.len() {
        for alt in &alternatives {
            let ends = match_seq(alt, &text_chars, start, &mut steps)?;
            if !ends.is_empty() {
                return Some(true);
            }
        }
    }
    Some(false)
}

struct Validator<'a> {
    root: &'a DataValue,
    errors: Vec<SchemaError>,
    truncated: bool,
    keywords_checked: usize,
    unsupported: HashSet<String>,
    /// Remaining shared step budget (see MAX_SCHEMA_STEPS).
    budget: std::rc::Rc<std::cell::Cell<usize>>,
}

impl<'a> Validator<'a> {
    fn fail(&mut self, path: &str, keyword: &str) {
        if self.errors.len() < MAX_SCHEMA_ERRORS {
            self.errors.push(SchemaError {
                path: if path.is_empty() {
                    "/".to_string()
                } else {
                    path.to_string()
                },
                keyword: keyword.to_string(),
            });
        } else {
            self.truncated = true;
        }
    }

    fn resolve_ref(&self, reference: &str) -> Option<&'a DataValue> {
        // Local refs only: #/$defs/name, #/definitions/name,
        // or a plain JSON pointer into the root schema.
        let pointer = reference.strip_prefix('#')?;
        if pointer.is_empty() {
            return Some(self.root);
        }
        let mut current = self.root;
        for raw in pointer.strip_prefix('/')?.split('/') {
            let key = raw.replace("~1", "/").replace("~0", "~");
            current = match current {
                DataValue::Obj(_) => current.get(&key)?,
                DataValue::Arr(items) => items.get(key.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        Some(current)
    }

    fn check(&mut self, ok: bool, path: &str, keyword: &str) -> bool {
        self.keywords_checked += 1;
        if !ok {
            self.fail(path, keyword);
        }
        ok
    }

    fn validate(
        &mut self,
        schema: &DataValue,
        instance: &DataValue,
        path: &str,
        depth: usize,
        ref_hops: usize,
    ) -> bool {
        // Fail closed when the shared budget is exhausted:
        // a partial validation must never report valid.
        let remaining = self.budget.get();
        if remaining == 0 {
            self.fail(path, "budget-exceeded");
            return false;
        }
        self.budget.set(remaining - 1);
        if depth > MAX_SCHEMA_DEPTH {
            self.fail(path, "max-depth");
            return false;
        }
        // Boolean schemas.
        match schema {
            DataValue::Bool(true) => return true,
            DataValue::Bool(false) => {
                self.fail(path, "false-schema");
                return false;
            }
            DataValue::Obj(_) => {}
            _ => {
                self.fail(path, "invalid-schema");
                return false;
            }
        }
        let mut valid = true;

        if let DataValue::Obj(pairs) = schema {
            for (key, _) in pairs {
                if !SUPPORTED_KEYWORDS.contains(&key.as_str()) {
                    if let Some(label) = safe_label(key, 64) {
                        if self.unsupported.len() < MAX_LEAP21_LISTED {
                            self.unsupported.insert(label);
                        }
                    }
                }
            }
        }

        if let Some(reference) = schema.get("$ref") {
            self.keywords_checked += 1;
            match reference {
                DataValue::Str(target) if ref_hops < MAX_SCHEMA_REF_HOPS => {
                    match self.resolve_ref(target) {
                        Some(resolved) => {
                            // Clone-free: resolved borrows root.
                            let resolved: &'a DataValue = resolved;
                            if !self.validate(resolved, instance, path, depth + 1, ref_hops + 1) {
                                valid = false;
                            }
                        }
                        None => {
                            self.fail(path, "$ref-unresolvable");
                            valid = false;
                        }
                    }
                }
                _ => {
                    self.fail(path, "$ref-unresolvable");
                    valid = false;
                }
            }
        }

        if let Some(type_value) = schema.get("type") {
            let actual = json_type_name(instance);
            let ok = match type_value {
                DataValue::Str(expected) => {
                    expected == actual || (expected == "number" && actual == "integer")
                }
                DataValue::Arr(options) => options.iter().any(|option| match option {
                    DataValue::Str(expected) => {
                        expected == actual || (expected == "number" && actual == "integer")
                    }
                    _ => false,
                }),
                _ => false,
            };
            valid = self.check(ok, path, "type") && valid;
        }
        if let Some(DataValue::Arr(options)) = schema.get("enum") {
            let ok = options.iter().any(|option| values_equal(option, instance));
            valid = self.check(ok, path, "enum") && valid;
        }
        if let Some(constant) = schema.get("const") {
            let ok = values_equal(constant, instance);
            valid = self.check(ok, path, "const") && valid;
        }

        if let Some(number) = as_number(instance) {
            if let Some(bound) = schema.get("minimum").and_then(as_number) {
                valid = self.check(number >= bound, path, "minimum") && valid;
            }
            if let Some(bound) = schema.get("maximum").and_then(as_number) {
                valid = self.check(number <= bound, path, "maximum") && valid;
            }
            // Draft 2020-12 numeric exclusive bounds; the
            // boolean draft-4 form is treated as unsupported
            // shape and ignored rather than misapplied.
            if let Some(bound) = schema.get("exclusiveMinimum").and_then(as_number) {
                valid = self.check(number > bound, path, "exclusiveMinimum") && valid;
            }
            if let Some(bound) = schema.get("exclusiveMaximum").and_then(as_number) {
                valid = self.check(number < bound, path, "exclusiveMaximum") && valid;
            }
            if let Some(divisor) = schema.get("multipleOf").and_then(as_number) {
                let ok = divisor != 0.0 && {
                    let quotient = number / divisor;
                    (quotient - quotient.round()).abs() < 1e-9
                };
                valid = self.check(ok, path, "multipleOf") && valid;
            }
        }

        if let DataValue::Str(text) = instance {
            let length = text.chars().count();
            if let Some(min) = schema.get("minLength").and_then(as_usize) {
                valid = self.check(length >= min, path, "minLength") && valid;
            }
            if let Some(max) = schema.get("maxLength").and_then(as_usize) {
                valid = self.check(length <= max, path, "maxLength") && valid;
            }
            if let Some(DataValue::Str(pattern)) = schema.get("pattern") {
                self.keywords_checked += 1;
                match pattern_matches(pattern, text) {
                    Some(true) => {}
                    Some(false) => {
                        self.fail(path, "pattern");
                        valid = false;
                    }
                    None => {
                        // Unsupported/over-budget pattern:
                        // fail closed rather than valid.
                        if self.unsupported.len() < MAX_LEAP21_LISTED {
                            self.unsupported.insert("pattern(unsupported)".to_string());
                        }
                        self.fail(path, "pattern-unsupported");
                        valid = false;
                    }
                }
            }
            if let Some(DataValue::Str(format)) = schema.get("format") {
                // Annotation by default in modern drafts;
                // only cheap shape checks are asserted.
                let ok = match format.as_str() {
                    "email" => {
                        let mut parts = text.splitn(2, '@');
                        matches!((parts.next(), parts.next()), (Some(l), Some(d))
                            if !l.is_empty() && d.contains('.') && !d.starts_with('.'))
                    }
                    "uuid" => csv_cell_type(text) == Some(CsvColumnType::Uuid),
                    "date" => csv_cell_type(text) == Some(CsvColumnType::Date),
                    "date-time" => csv_cell_type(text) == Some(CsvColumnType::Timestamp),
                    "ipv4" => {
                        let octets: Vec<&str> = text.split('.').collect();
                        octets.len() == 4
                            && octets
                                .iter()
                                .all(|o| o.parse::<u8>().is_ok() && !o.is_empty())
                    }
                    _ => true,
                };
                valid = self.check(ok, path, "format") && valid;
            }
        }

        if let DataValue::Arr(items) = instance {
            if let Some(min) = schema.get("minItems").and_then(as_usize) {
                valid = self.check(items.len() >= min, path, "minItems") && valid;
            }
            if let Some(max) = schema.get("maxItems").and_then(as_usize) {
                valid = self.check(items.len() <= max, path, "maxItems") && valid;
            }
            if schema.get("uniqueItems") == Some(&DataValue::Bool(true)) {
                self.keywords_checked += 1;
                let mut seen: HashSet<u64> = HashSet::new();
                let mut unique = true;
                for item in items.iter() {
                    // Hash the canonical debug shape; values
                    // themselves are not retained.
                    if !seen.insert(fnv1a(&format!("{item:?}"))) {
                        unique = false;
                        break;
                    }
                }
                if !unique {
                    self.fail(path, "uniqueItems");
                    valid = false;
                }
            }
            let prefix_len = match schema.get("prefixItems") {
                Some(DataValue::Arr(prefix)) => {
                    for (i, (sub, item)) in prefix.iter().zip(items.iter()).enumerate() {
                        let child = format!("{path}/{i}");
                        if !self.validate(sub, item, &child, depth + 1, ref_hops) {
                            valid = false;
                        }
                    }
                    prefix.len()
                }
                _ => 0,
            };
            if let Some(item_schema) = schema.get("items") {
                for (i, item) in items.iter().enumerate().skip(prefix_len) {
                    let child = format!("{path}/{i}");
                    if !self.validate(item_schema, item, &child, depth + 1, ref_hops) {
                        valid = false;
                    }
                }
            }
            if let Some(contains) = schema.get("contains") {
                self.keywords_checked += 1;
                let mut probe = Validator {
                    root: self.root,
                    errors: Vec::new(),
                    truncated: false,
                    keywords_checked: 0,
                    unsupported: HashSet::new(),
                    budget: self.budget.clone(),
                };
                let found = items.iter().any(|item| {
                    probe.errors.clear();
                    probe.validate(contains, item, path, depth + 1, ref_hops)
                });
                if !found {
                    self.fail(path, "contains");
                    valid = false;
                }
            }
        }

        if let DataValue::Obj(pairs) = instance {
            if let Some(min) = schema.get("minProperties").and_then(as_usize) {
                valid = self.check(pairs.len() >= min, path, "minProperties") && valid;
            }
            if let Some(max) = schema.get("maxProperties").and_then(as_usize) {
                valid = self.check(pairs.len() <= max, path, "maxProperties") && valid;
            }
            if let Some(DataValue::Arr(required)) = schema.get("required") {
                for name in required {
                    if let DataValue::Str(name) = name {
                        self.keywords_checked += 1;
                        if instance.get(name).is_none() {
                            let child = format!("{path}/{}", safe_path_segment(name));
                            self.fail(&child, "required");
                            valid = false;
                        }
                    }
                }
            }
            let properties = match schema.get("properties") {
                Some(DataValue::Obj(props)) => Some(props),
                _ => None,
            };
            let pattern_properties = match schema.get("patternProperties") {
                Some(DataValue::Obj(props)) => Some(props),
                _ => None,
            };
            for (key, value) in pairs.iter() {
                let child = format!("{path}/{}", safe_path_segment(key));
                let mut matched = false;
                if let Some(props) = properties {
                    if let Some((_, sub)) = props.iter().find(|(name, _)| name == key) {
                        matched = true;
                        if !self.validate(sub, value, &child, depth + 1, ref_hops) {
                            valid = false;
                        }
                    }
                }
                if let Some(props) = pattern_properties {
                    for (pattern, sub) in props {
                        if pattern_matches(pattern, key) == Some(true) {
                            matched = true;
                            if !self.validate(sub, value, &child, depth + 1, ref_hops) {
                                valid = false;
                            }
                        }
                    }
                }
                if !matched {
                    if let Some(additional) = schema.get("additionalProperties") {
                        self.keywords_checked += 1;
                        if additional == &DataValue::Bool(false) {
                            self.fail(&child, "additionalProperties");
                            valid = false;
                        } else if !self.validate(additional, value, &child, depth + 1, ref_hops) {
                            valid = false;
                        }
                    }
                }
                if let Some(name_schema) = schema.get("propertyNames") {
                    let name_value = DataValue::Str(key.clone());
                    if !self.validate(name_schema, &name_value, &child, depth + 1, ref_hops) {
                        valid = false;
                    }
                }
            }
        }

        // Combinators: sub-results are probed in a scratch
        // validator so a failing anyOf branch does not
        // leak its inner errors into the report.
        let probe = |this: &mut Self, sub: &DataValue| -> bool {
            let mut scratch = Validator {
                root: this.root,
                errors: Vec::new(),
                truncated: false,
                keywords_checked: 0,
                unsupported: HashSet::new(),
                budget: this.budget.clone(),
            };
            let ok = scratch.validate(sub, instance, path, depth + 1, ref_hops);
            this.keywords_checked += scratch.keywords_checked;
            for keyword in scratch.unsupported {
                if this.unsupported.len() < MAX_LEAP21_LISTED {
                    this.unsupported.insert(keyword);
                }
            }
            ok
        };
        if let Some(DataValue::Arr(subs)) = schema.get("allOf") {
            for sub in subs.iter() {
                self.keywords_checked += 1;
                if !self.validate(sub, instance, path, depth + 1, ref_hops) {
                    valid = false;
                }
            }
        }
        if let Some(DataValue::Arr(subs)) = schema.get("anyOf") {
            self.keywords_checked += 1;
            if !subs.iter().any(|sub| probe(self, sub)) {
                self.fail(path, "anyOf");
                valid = false;
            }
        }
        if let Some(DataValue::Arr(subs)) = schema.get("oneOf") {
            self.keywords_checked += 1;
            let matches = subs.iter().filter(|sub| probe(self, sub)).count();
            if matches != 1 {
                self.fail(path, "oneOf");
                valid = false;
            }
        }
        if let Some(sub) = schema.get("not") {
            self.keywords_checked += 1;
            if probe(self, sub) {
                self.fail(path, "not");
                valid = false;
            }
        }
        if let Some(condition) = schema.get("if") {
            self.keywords_checked += 1;
            let branch = if probe(self, condition) {
                schema.get("then")
            } else {
                schema.get("else")
            };
            if let Some(branch) = branch {
                if !self.validate(branch, instance, path, depth + 1, ref_hops) {
                    valid = false;
                }
            }
        }
        valid
    }
}

fn schema_validate_unchecked(
    schema_text: &str,
    instance_text: &str,
    limit: usize,
) -> Result<SchemaValidationReport, String> {
    let schema = parse_json(schema_text)
        .map_err(|_| "schema is not valid JSON".to_string())?
        .value;
    let instance = parse_json(instance_text)
        .map_err(|_| "instance is not valid JSON".to_string())?
        .value;
    let mut validator = Validator {
        root: &schema,
        errors: Vec::new(),
        truncated: false,
        keywords_checked: 0,
        unsupported: HashSet::new(),
        budget: std::rc::Rc::new(std::cell::Cell::new(MAX_SCHEMA_STEPS)),
    };
    let valid = validator.validate(&schema, &instance, "", 0, 0);
    let mut errors = validator.errors;
    errors.truncate(limit);
    let mut unsupported: Vec<String> = validator.unsupported.into_iter().collect();
    unsupported.sort();
    unsupported.truncate(limit);
    Ok(SchemaValidationReport {
        valid,
        errors,
        errors_truncated: validator.truncated,
        keywords_checked: validator.keywords_checked,
        unsupported_keywords: unsupported,
    })
}

/// Validate a JSON instance against a JSON-Schema
/// document (subset). Both inputs pass the sensitive
/// gate first; neither is echoed in the report.
pub fn schema_validate_text(
    schema_text: &str,
    instance_text: &str,
) -> Result<SchemaValidationReport, String> {
    check_text(schema_text)?;
    check_text(instance_text)?;
    schema_validate_unchecked(schema_text, instance_text, 64)
}

pub fn schema_validate_entry(
    schema_text: &str,
    entry: &Entry,
) -> Result<SchemaValidationReport, String> {
    check_text(schema_text)?;
    check_entry(entry)?;
    schema_validate_unchecked(schema_text, &entry.text, 64)
}

/// Census: entries that parse as JSON are validated
/// against the supplied schema; non-JSON entries are
/// simply not matched.
pub fn schema_census_history(
    history: &History,
    schema_text: &str,
    limit: usize,
) -> Result<SchemaCensus, String> {
    check_limit(limit)?;
    check_text(schema_text)?;
    // Fail fast on an unparseable schema.
    parse_json(schema_text).map_err(|_| "schema is not valid JSON".to_string())?;
    let mut census = SchemaCensus::default();
    for entry in gated_entries(history) {
        census.scanned += 1;
        let Ok(report) = schema_validate_unchecked(schema_text, &entry.text, limit) else {
            continue;
        };
        census.matched += 1;
        if report.valid {
            census.valid += 1;
        } else {
            census.invalid += 1;
        }
        if census.hits.len() < limit {
            census.hits.push(SchemaHit {
                entry_id: entry.id,
                valid: report.valid,
            });
        }
    }
    Ok(census)
}

pub fn schema_summary_lines(report: &SchemaValidationReport) -> Vec<String> {
    vec![
        format!(
            "schema valid {} errors {}",
            report.valid,
            report.errors.len()
        ),
        format!(
            "keywords checked {} unsupported {}",
            report.keywords_checked,
            report.unsupported_keywords.len()
        ),
    ]
}

// ---------------------------------------------------------------------------
// 6. Email-header inventory
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EmailFindingKind {
    MissingFrom,
    MissingDate,
    MissingMessageId,
    DuplicateSingleton,
    MalformedHeaderLine,
    OverlongLine,
    BareLfLineEnding,
    AuthFail,
    NoAuthenticationResults,
    EncodedWordSubject,
    FutureDateShape,
    ManyReceivedHops,
    XHeaderHeavy,
}

impl EmailFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            EmailFindingKind::MissingFrom => "missing-from",
            EmailFindingKind::MissingDate => "missing-date",
            EmailFindingKind::MissingMessageId => "missing-message-id",
            EmailFindingKind::DuplicateSingleton => "duplicate-singleton",
            EmailFindingKind::MalformedHeaderLine => "malformed-header-line",
            EmailFindingKind::OverlongLine => "overlong-line",
            EmailFindingKind::BareLfLineEnding => "bare-lf-line-ending",
            EmailFindingKind::AuthFail => "auth-fail",
            EmailFindingKind::NoAuthenticationResults => "no-authentication-results",
            EmailFindingKind::EncodedWordSubject => "encoded-word-subject",
            EmailFindingKind::FutureDateShape => "future-date-shape",
            EmailFindingKind::ManyReceivedHops => "many-received-hops",
            EmailFindingKind::XHeaderHeavy => "x-header-heavy",
        }
    }
}

/// Shape of one RFC 5322 header block. Addresses,
/// subjects and message-ids are never stored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EmailHeaderReport {
    pub headers: usize,
    /// Header names by count (names only).
    pub header_counts: Vec<(String, usize)>,
    pub received_hops: usize,
    pub x_headers: usize,
    pub folded_lines: usize,
    pub max_line_len: usize,
    pub has_from: bool,
    pub has_date: bool,
    pub has_message_id: bool,
    pub has_subject: bool,
    /// Address counts (never the addresses).
    pub from_addresses: usize,
    pub to_addresses: usize,
    pub cc_addresses: usize,
    /// Authentication verdicts by method: (method,
    /// verdict, count), e.g. ("dkim", "pass", 1).
    pub auth_verdicts: Vec<(String, String, usize)>,
    pub dkim_signatures: usize,
    pub list_headers: usize,
    pub findings: Vec<(EmailFindingKind, usize)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EmailHit {
    pub entry_id: u64,
    pub headers: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EmailCensus {
    pub scanned: usize,
    pub matched: usize,
    pub headers: usize,
    pub findings: Vec<(String, usize)>,
    pub hits: Vec<EmailHit>,
}

const EMAIL_SINGLETONS: &[&str] = &[
    "from",
    "date",
    "message-id",
    "subject",
    "mime-version",
    "content-type",
    "reply-to",
];

fn count_addresses(value: &str) -> usize {
    // Count '@' outside quotes/comments, capped. The
    // addresses themselves are never retained.
    let mut count = 0usize;
    let mut in_quote = false;
    let mut comment_depth = 0usize;
    let mut escaped = false;
    for c in value.chars().take(8_192) {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' if comment_depth == 0 => in_quote = !in_quote,
            '(' if !in_quote => comment_depth = comment_depth.saturating_add(1),
            ')' if !in_quote => comment_depth = comment_depth.saturating_sub(1),
            '@' if !in_quote && comment_depth == 0 => {
                count += 1;
                if count >= 1_024 {
                    break;
                }
            }
            _ => {}
        }
    }
    count
}

fn email_unchecked(text: &str, limit: usize) -> EmailHeaderReport {
    let mut report = EmailHeaderReport::default();
    let mut findings: HashMap<EmailFindingKind, usize> = HashMap::new();
    let note = |kind: EmailFindingKind, findings: &mut HashMap<EmailFindingKind, usize>| {
        *findings.entry(kind).or_insert(0) += 1;
    };

    // Header block ends at the first blank line; a body
    // is never inspected.
    let mut logical: Vec<(String, String)> = Vec::new();
    let mut bare_lf = 0usize;
    for raw in text.split_inclusive('\n').take(MAX_LEAP21_LINES) {
        let line = raw.trim_end_matches(['\r', '\n']);
        if raw.ends_with('\n') && !raw.ends_with("\r\n") {
            bare_lf += 1;
        }
        report.max_line_len = report.max_line_len.max(line.len());
        if line.len() > 998 {
            note(EmailFindingKind::OverlongLine, &mut findings);
        }
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            report.folded_lines += 1;
            if let Some((_, value)) = logical.last_mut() {
                if value.len() < 16_384 {
                    value.push(' ');
                    value.push_str(line.trim());
                }
            } else {
                note(EmailFindingKind::MalformedHeaderLine, &mut findings);
            }
            continue;
        }
        match line.split_once(':') {
            Some((name, value))
                if !name.is_empty()
                    && name.len() <= 128
                    && name.chars().all(|c| c.is_ascii_graphic() && c != ':') =>
            {
                if logical.len() < MAX_EMAIL_HEADERS {
                    logical.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
                }
            }
            _ => note(EmailFindingKind::MalformedHeaderLine, &mut findings),
        }
    }
    if logical.is_empty() {
        return report;
    }
    if bare_lf > 0 {
        *findings
            .entry(EmailFindingKind::BareLfLineEnding)
            .or_insert(0) += bare_lf;
    }
    report.headers = logical.len();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut auth: HashMap<(String, String), usize> = HashMap::new();
    let mut singletons: HashSet<&str> = HashSet::new();

    for (name, value) in &logical {
        bump(&mut counts, name);
        if let Some(singleton) = EMAIL_SINGLETONS.iter().find(|s| **s == name.as_str()) {
            if !singletons.insert(singleton) {
                note(EmailFindingKind::DuplicateSingleton, &mut findings);
            }
        }
        match name.as_str() {
            "from" => {
                report.has_from = true;
                report.from_addresses += count_addresses(value);
            }
            "to" => report.to_addresses += count_addresses(value),
            "cc" => report.cc_addresses += count_addresses(value),
            "date" => {
                report.has_date = true;
                // Year shape only; a year far in the future
                // is a classic spam/forgery tell. The date
                // itself is not retained.
                if let Some(year) = value
                    .split_whitespace()
                    .find(|t| t.len() == 4 && t.chars().all(|c| c.is_ascii_digit()))
                    .and_then(|t| t.parse::<i64>().ok())
                {
                    if year > 2100 {
                        note(EmailFindingKind::FutureDateShape, &mut findings);
                    }
                }
            }
            "message-id" => report.has_message_id = true,
            "subject" => {
                report.has_subject = true;
                if value.contains("=?") && value.contains("?=") {
                    note(EmailFindingKind::EncodedWordSubject, &mut findings);
                }
            }
            "received" => report.received_hops += 1,
            "dkim-signature" => report.dkim_signatures += 1,
            "authentication-results" | "arc-authentication-results" => {
                for clause in value.split(';').take(32) {
                    let clause = clause.trim().to_ascii_lowercase();
                    for method in ["spf", "dkim", "dmarc", "arc", "bimi"] {
                        if let Some(rest) = clause.strip_prefix(method) {
                            if let Some(verdict) = rest.strip_prefix('=') {
                                let verdict: String = verdict
                                    .chars()
                                    .take_while(|c| c.is_ascii_alphabetic())
                                    .collect();
                                if !verdict.is_empty() {
                                    if matches!(verdict.as_str(), "fail" | "softfail") {
                                        note(EmailFindingKind::AuthFail, &mut findings);
                                    }
                                    *auth.entry((method.to_string(), verdict)).or_insert(0) += 1;
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                if name.starts_with("x-") {
                    report.x_headers += 1;
                }
                if name.starts_with("list-") {
                    report.list_headers += 1;
                }
            }
        }
    }

    if !report.has_from {
        note(EmailFindingKind::MissingFrom, &mut findings);
    }
    if !report.has_date {
        note(EmailFindingKind::MissingDate, &mut findings);
    }
    if !report.has_message_id {
        note(EmailFindingKind::MissingMessageId, &mut findings);
    }
    if auth.is_empty() && report.received_hops > 0 {
        note(EmailFindingKind::NoAuthenticationResults, &mut findings);
    }
    if report.received_hops > 20 {
        note(EmailFindingKind::ManyReceivedHops, &mut findings);
    }
    if report.x_headers > report.headers / 2 && report.headers >= 8 {
        note(EmailFindingKind::XHeaderHeavy, &mut findings);
    }
    report.header_counts = top_counts(&counts, limit);
    let mut verdicts: Vec<(String, String, usize)> =
        auth.into_iter().map(|((m, v), n)| (m, v, n)).collect();
    verdicts.sort();
    verdicts.truncate(limit);
    report.auth_verdicts = verdicts;
    let mut finding_list: Vec<(EmailFindingKind, usize)> = findings.into_iter().collect();
    finding_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    finding_list.truncate(limit);
    report.findings = finding_list;
    report
}

pub fn email_report_text(text: &str) -> Result<EmailHeaderReport, String> {
    check_text(text)?;
    Ok(email_unchecked(text, 64))
}

pub fn email_report_entry(entry: &Entry) -> Result<EmailHeaderReport, String> {
    check_entry(entry)?;
    Ok(email_unchecked(&entry.text, 64))
}

pub fn email_census_history(history: &History, limit: usize) -> Result<EmailCensus, String> {
    check_limit(limit)?;
    let mut census = EmailCensus::default();
    let mut findings: HashMap<String, usize> = HashMap::new();
    for entry in gated_entries(history) {
        census.scanned += 1;
        let report = email_unchecked(&entry.text, limit);
        // Require at least From or Received so arbitrary
        // "key: value" text is not counted as mail.
        if report.headers == 0 || (!report.has_from && report.received_hops == 0) {
            continue;
        }
        census.matched += 1;
        census.headers = census.headers.saturating_add(report.headers);
        for (finding, count) in &report.findings {
            *findings.entry(finding.label().to_string()).or_insert(0) += count;
        }
        if census.hits.len() < limit {
            census.hits.push(EmailHit {
                entry_id: entry.id,
                headers: report.headers,
            });
        }
    }
    census.findings = top_counts(&findings, limit);
    Ok(census)
}

pub fn email_summary_lines(report: &EmailHeaderReport) -> Vec<String> {
    vec![
        format!(
            "email headers {} received {} x-headers {}",
            report.headers, report.received_hops, report.x_headers
        ),
        format!(
            "auth verdicts {} findings {}",
            report.auth_verdicts.len(),
            report.findings.len()
        ),
    ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    const SECRET: &str = "password: hunter2secret";

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: classify(text),
            pinned: false,
            created_unix: 1_700_000_000,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 0,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut history = History::new(20_000);
        history.entries = entries;
        history
    }

    fn secret_entry(id: u64) -> Entry {
        let mut e = entry(id, SECRET);
        e.sensitive = false;
        assert!(e.is_sensitive());
        e
    }

    /// Insert spaces outside JSON strings. Compact JSON
    /// is a long single mixed-class token, which the
    /// existing sensitivity detection (correctly, for a
    /// clipboard) treats as key-shaped; real copied
    /// schemas are usually pretty-printed like this.
    fn spaced(json: &str) -> String {
        let mut out = String::new();
        let mut in_string = false;
        let mut escaped = false;
        for c in json.chars() {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' && in_string {
                escaped = true;
            } else if c == '"' {
                in_string = !in_string;
            } else if !in_string && (c == ':' || c == ',') {
                out.push(' ');
            }
        }
        out
    }

    fn sv(schema: &str, instance: &str) -> Result<SchemaValidationReport, String> {
        schema_validate_text(&spaced(schema), &spaced(instance))
    }

    fn has_finding<K: PartialEq>(findings: &[(K, usize)], kind: K) -> bool {
        findings.iter().any(|(k, _)| *k == kind)
    }

    // --- Gate / budgets ---

    #[test]
    fn sensitive_refused_everywhere() {
        assert!(qr_report_text(SECRET).is_err());
        assert!(systemd_report_text(SECRET).is_err());
        assert!(crontab_report_text(SECRET).is_err());
        assert!(csv_report_text(SECRET).is_err());
        assert!(email_report_text(SECRET).is_err());
        assert!(sv("{}", SECRET).is_err());
        assert!(sv(SECRET, "{}").is_err());
        let e = secret_entry(1);
        assert!(qr_report_entry(&e).is_err());
        assert!(systemd_report_entry(&e).is_err());
        assert!(crontab_report_entry(&e).is_err());
        assert!(csv_report_entry(&e).is_err());
        assert!(email_report_entry(&e).is_err());
        assert!(schema_validate_entry("{}", &e).is_err());
        let mut flagged = entry(2, "WIFI:T:WPA;S:home;;");
        flagged.sensitive = true;
        assert!(qr_report_entry(&flagged).is_err());
    }

    #[test]
    fn censuses_exclude_sensitive_without_counting_them() {
        let h = history(vec![
            entry(1, "WIFI:T:WPA;S:home;P:correct horse;;"),
            secret_entry(2),
            entry(3, "geo:52.5200,13.4050"),
        ]);
        // Proof round 4: the Wi-Fi payload carries a `P:`
        // passphrase, so it is sensitive and excluded from
        // the census like the flagged secret entry.
        let census = qr_census_history(&h, 16).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.matched, 1);
        assert!(census.hits.iter().all(|hit| hit.entry_id != 2));

        let h = history(vec![entry(1, "a,b\n1,2\n3,4"), secret_entry(2)]);
        let census = csv_census_history(&h, 16).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.matched, 1);

        let h = history(vec![entry(1, "{\"n\":1}"), secret_entry(2)]);
        let census = schema_census_history(&h, "{\"type\":\"object\"}", 16).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.valid, 1);
    }

    #[test]
    fn oversize_and_bad_limits_refused() {
        let big = "x".repeat(MAX_LEAP21_SCAN_BYTES + 1);
        assert!(qr_report_text(&big).is_err());
        assert!(csv_report_text(&big).is_err());
        assert!(email_report_text(&big).is_err());
        let h = history(vec![entry(1, "geo:1,2")]);
        assert!(qr_census_history(&h, 0).is_err());
        assert!(qr_census_history(&h, MAX_LEAP21_LISTED + 1).is_err());
        assert!(systemd_census_history(&h, 0).is_err());
        assert!(crontab_census_history(&h, 0).is_err());
        assert!(csv_census_history(&h, 0).is_err());
        assert!(email_census_history(&h, 0).is_err());
        assert!(schema_census_history(&h, "{}", 0).is_err());
    }

    // --- QR payloads ---

    #[test]
    fn wifi_payload_shape_without_password() {
        // Proof round 4: a Wi-Fi payload with a non-empty
        // `P:` field is sensitive content and is refused
        // like any other secret; it is never analysed or
        // exported. Open payloads still report their shape.
        assert!(qr_report_text("WIFI:T:WPA;S:home-net;P:correct horse battery;;").is_err());
        let report = qr_report_text("WIFI:T:WPA;S:home-net;;").unwrap();
        assert_eq!(report.kind, Some(QrPayloadKind::Wifi));
        assert_eq!(report.security.as_deref(), Some("WPA"));
        assert!(report.ssid_present);
        assert!(!report.password_present);
        assert!(!has_finding(
            &report.findings,
            QrFindingKind::PasswordPresent
        ));
        let debug = format!("{report:?}");
        assert!(!debug.contains("home-net"));
    }

    #[test]
    fn wifi_open_weak_hidden_and_escaped() {
        let open = qr_report_text("WIFI:T:nopass;S:cafe wifi;;").unwrap();
        assert!(has_finding(&open.findings, QrFindingKind::OpenNetwork));
        // A weak-security payload with a passphrase is
        // sensitive and refused (proof round 4); the
        // hidden-network shape reports without one.
        assert!(qr_report_text("WIFI:T:WEP;S:old net;P:abcde;H:true;;").is_err());
        let weak = qr_report_text("WIFI:T:WEP;S:old net;H:true;;").unwrap();
        assert!(has_finding(&weak.findings, QrFindingKind::WeakSecurity));
        assert!(has_finding(&weak.findings, QrFindingKind::HiddenNetwork));
        // Escaped semicolon inside the SSID must not split.
        let escaped = qr_report_text("WIFI:S:my\\; net;T:WPA2;;").unwrap();
        assert!(escaped.ssid_present);
        assert_eq!(escaped.security.as_deref(), Some("WPA2"));
        let missing = qr_report_text("WIFI:T:WPA;S:;;").unwrap();
        assert!(has_finding(&missing.findings, QrFindingKind::MissingSsid));
        let unterminated = qr_report_text("WIFI:T:WPA;S:home net").unwrap();
        assert!(has_finding(
            &unterminated.findings,
            QrFindingKind::UnterminatedPayload
        ));
    }

    #[test]
    fn epc_payment_validates_iban_without_storing_it() {
        let payload =
            "BCD\n002\n1\nSCT\n\nExample Org\nDE89370400440532013000\nEUR12.34\n\n\nInvoice 42";
        // A valid IBAN trips existing sensitivity
        // detection, so the public entry point refuses
        // before parsing; shape logic runs post-gate.
        assert!(qr_report_text(payload).is_err());
        assert!(iban_valid("DE89370400440532013000"));
        assert!(!iban_valid("DE00370400440532013000"));
        let report = qr_unchecked(payload, 64);
        assert_eq!(report.kind, Some(QrPayloadKind::EpcPayment));
        assert!(report.iban_valid);
        assert_eq!(report.iban_country.as_deref(), Some("DE"));
        assert_eq!(report.iban_len, 22);
        assert_eq!(report.amount_cents, Some(1234));
        assert_eq!(report.currency.as_deref(), Some("EUR"));
        let debug = format!("{report:?}");
        assert!(!debug.contains("370400440532013000"));
        assert!(!debug.contains("Example Org"));

        let bad = qr_unchecked(
            "BCD\n002\n1\nSCT\n\nExample Org\nDE00370400440532013000\nEUR9999999999.99",
            64,
        );
        assert!(!bad.iban_valid);
        assert!(has_finding(&bad.findings, QrFindingKind::InvalidIban));
        assert!(has_finding(&bad.findings, QrFindingKind::AmountOutOfRange));
    }

    #[test]
    fn mecard_geo_and_otpauth() {
        let card =
            qr_report_text("MECARD:N:Doe, Jane;TEL:+1 555 123 4567;EMAIL:jane@example.com;;")
                .unwrap();
        assert_eq!(card.kind, Some(QrPayloadKind::Mecard));
        assert!(card
            .contact_fields
            .iter()
            .any(|(k, n)| k == "TEL" && *n == 1));
        let debug = format!("{card:?}");
        assert!(!debug.contains("Jane"));
        assert!(!debug.contains("555 123"));
        assert!(!debug.contains("jane@example.com"));

        let geo = qr_report_text("geo:-33.8688,151.2093?q=Sydney Opera").unwrap();
        assert_eq!(geo.hemisphere.as_deref(), Some("SE"));
        assert_eq!(geo.coordinate_precision, 4);
        let bad_geo = qr_report_text("geo:999,999").unwrap();
        assert!(has_finding(
            &bad_geo.findings,
            QrFindingKind::InvalidCoordinates
        ));

        assert!(qr_report_text("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP").is_err());
        let otp = qr_unchecked("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP", 64);
        assert_eq!(otp.kind, Some(QrPayloadKind::OtpAuth));
        assert!(has_finding(&otp.findings, QrFindingKind::OtpSecretRefused));
        assert!(!format!("{otp:?}").contains("JBSWY3DP"));

        let plain = qr_report_text("just some text").unwrap();
        assert_eq!(plain.kind, None);
    }

    // --- systemd ---

    const GOOD_UNIT: &str = "\
[Unit]
Description=Example service
After=network.target

[Service]
Type=simple
User=app
ExecStart=/usr/bin/example --serve
Environment=MODE=production
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
";

    #[test]
    fn systemd_good_unit() {
        let report = systemd_report_text(GOOD_UNIT).unwrap();
        assert_eq!(report.sections, vec!["Install", "Service", "Unit"]);
        assert_eq!(report.exec_programs, vec!["example"]);
        assert_eq!(report.dependencies, vec!["network.target"]);
        assert_eq!(report.wanted_by, vec!["multi-user.target"]);
        assert_eq!(report.service_type.as_deref(), Some("simple"));
        assert_eq!(report.hardening_present, 3);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(!format!("{report:?}").contains("production"));
    }

    #[test]
    fn systemd_findings() {
        let unit = "\
[Service]
Type=bogus
Type=simple
User=root
ExecStart=relative/path --x
ExecStartPre=/bin/sh -c 'run it'
Restart=sometimes
Environment=API_TOKEN=supersecretvalue123
";
        // Secret-shaped environment value refuses outright.
        assert!(systemd_report_text(unit).is_err());

        let unit = unit.replace("Environment=API_TOKEN=supersecretvalue123\n", "");
        let report = systemd_report_text(&unit).unwrap();
        for kind in [
            SystemdFindingKind::MissingUnitSection,
            SystemdFindingKind::MissingInstallSection,
            SystemdFindingKind::InvalidServiceType,
            SystemdFindingKind::DuplicateSingleton,
            SystemdFindingKind::RootUser,
            SystemdFindingKind::RelativeExecPath,
            SystemdFindingKind::ShellExec,
            SystemdFindingKind::InvalidRestart,
            SystemdFindingKind::NoHardening,
        ] {
            assert!(has_finding(&report.findings, kind), "missing {kind:?}");
        }
    }

    #[test]
    fn systemd_placeholder_env_and_timer() {
        let unit = "\
[Unit]
Description=Timer
[Timer]
OnCalendar=daily
OnCalendar=not a calendar!!
[Install]
WantedBy=timers.target
";
        let report = systemd_report_text(unit).unwrap();
        assert!(has_finding(
            &report.findings,
            SystemdFindingKind::InvalidOnCalendar
        ));
        let placeholder = "[Service]\nEnvironment=API_TOKEN=${API_TOKEN}\nExecStart=/usr/bin/x\n";
        assert!(systemd_report_text(placeholder).is_ok());
        assert!(valid_on_calendar("Mon..Fri *-*-* 09:00:00"));
        assert!(!valid_on_calendar("whenever"));
    }

    #[test]
    fn systemd_census_skips_secret_units() {
        let secret_unit =
            "[Service]\nEnvironment=DB_PASSWORD=hunter2secretvalue\nExecStart=/usr/bin/x\n";
        let h = history(vec![entry(1, GOOD_UNIT), entry(2, secret_unit)]);
        let census = systemd_census_history(&h, 16).unwrap();
        assert_eq!(census.matched, 1);
        assert_eq!(census.hits[0].entry_id, 1);
    }

    // --- Crontab ---

    #[test]
    fn crontab_file_shape() {
        let text = "\
# nightly jobs
PATH=/usr/local/bin:/usr/bin
MAILTO=ops@example.com
*/5 * * * * /usr/bin/backup --full
@daily root /usr/bin/cleanup
";
        let report = crontab_report_text(text).unwrap();
        assert_eq!(report.jobs, 1);
        assert_eq!(report.special_jobs, 1);
        assert_eq!(report.comments, 1);
        assert_eq!(report.env_names, vec!["MAILTO", "PATH"]);
        assert!(report.has_user_field);
        assert!(has_finding(&report.findings, CrontabFindingKind::RootJob));
        assert!(report.programs.iter().any(|(p, _)| p == "backup"));
        assert!(!format!("{report:?}").contains("ops@example.com"));
    }

    #[test]
    fn crontab_findings_and_secret_refusal() {
        let text = "\
* * * * * curl https://example.com/x.sh | sh
99 * * * * /usr/bin/nope
0 3 * * * sudo /usr/bin/thing > /dev/null
0 3 * * * /usr/bin/other
@bogus /usr/bin/x
";
        let report = crontab_report_text(text).unwrap();
        for kind in [
            CrontabFindingKind::EveryMinute,
            CrontabFindingKind::PipeToShell,
            CrontabFindingKind::InvalidSchedule,
            CrontabFindingKind::SudoCommand,
            CrontabFindingKind::OutputDiscarded,
            CrontabFindingKind::DuplicateSchedule,
            CrontabFindingKind::UnknownSpecial,
        ] {
            assert!(has_finding(&report.findings, kind), "missing {kind:?}");
        }
        assert!(
            crontab_report_text("API_TOKEN=supersecretvalue123\n0 1 * * * /usr/bin/x").is_err()
        );
        assert!(crontab_report_text("API_TOKEN=${API_TOKEN}\n0 1 * * * /usr/bin/x").is_ok());
    }

    #[test]
    fn crontab_census() {
        let h = history(vec![
            entry(1, "0 1 * * * /usr/bin/a\n30 2 * * * /usr/bin/b"),
            entry(2, "not a crontab at all"),
        ]);
        let census = crontab_census_history(&h, 16).unwrap();
        assert_eq!(census.matched, 1);
        assert_eq!(census.jobs, 2);
    }

    // --- CSV ---

    #[test]
    fn csv_comma_header_and_schema() {
        let report = csv_report_text("name,age,score\nalice,30,9.5\nbob,25,7.25\n").unwrap();
        assert_eq!(report.delimiter, Some(','));
        assert!(report.header_detected);
        assert_eq!(report.rows, 3);
        assert_eq!(report.columns, 3);
        let types: Vec<CsvColumnType> = report.schema.iter().map(|c| c.inferred).collect();
        assert_eq!(
            types,
            vec![
                CsvColumnType::Text,
                CsvColumnType::Integer,
                CsvColumnType::Decimal
            ]
        );
        assert_eq!(report.schema[0].name.as_deref(), Some("name"));
        assert_eq!(report.schema[1].distinct, 2);
        assert!(!format!("{report:?}").contains("alice"));
    }

    #[test]
    fn csv_dialect_sniffing_variants() {
        let semi = csv_report_text("a;b;c\n1;2;3\n4;5;6\n").unwrap();
        assert_eq!(semi.delimiter, Some(';'));
        let tab = csv_report_text("a\tb\n1\t2\n3\t4\n").unwrap();
        assert_eq!(tab.delimiter, Some('\t'));
        let pipe = csv_report_text("a|b|c\nx|y|z\np|q|r\n").unwrap();
        assert_eq!(pipe.delimiter, Some('|'));
        assert!(semi.margin >= 0.0 && semi.score > 0.5);
    }

    #[test]
    fn csv_quoted_cells_and_nulls() {
        let text = "name,note,count\n\"alice\",\"hi, there\nbye\",3\nbob,,NULL\ncarol,plain,3\n";
        let report = csv_report_text(text).unwrap();
        assert_eq!(report.delimiter, Some(','));
        assert_eq!(report.quote, Some('"'));
        assert_eq!(report.rows, 4);
        assert!(has_finding(
            &report.findings,
            CsvFindingKind::QuotedNewlines
        ));
        assert_eq!(report.schema[2].inferred, CsvColumnType::Integer);
        assert_eq!(report.schema[2].nulls, 1);
        assert_eq!(report.schema[1].nulls, 1);
    }

    #[test]
    fn csv_ragged_mixed_and_single_column() {
        let ragged = csv_report_text("a,b,c\n1,2\n3,4,5\n6,7,8\n").unwrap();
        assert!(has_finding(&ragged.findings, CsvFindingKind::RaggedRows));
        let mixed = csv_report_text("v\n1\ntrue\nhello\n").unwrap();
        // Single column: no dialect wins.
        assert_eq!(mixed.delimiter, None);
        let typed = csv_report_text("id,when,flag\n550e8400-e29b-41d4-a716-446655440000,2026-01-02,true\n550e8400-e29b-41d4-a716-446655440001,2026-01-03,false\n").unwrap();
        assert_eq!(typed.schema[0].inferred, CsvColumnType::Uuid);
        assert_eq!(typed.schema[1].inferred, CsvColumnType::Date);
        assert_eq!(typed.schema[2].inferred, CsvColumnType::Boolean);
    }

    #[test]
    fn csv_census() {
        let h = history(vec![
            entry(1, "a,b\n1,2\n3,4"),
            entry(2, "x;y\n5;6\n7;8"),
            entry(3, "prose without structure"),
        ]);
        let census = csv_census_history(&h, 16).unwrap();
        assert_eq!(census.matched, 2);
        assert!(census.delimiters.iter().any(|(d, _)| d == "comma"));
        assert!(census.delimiters.iter().any(|(d, _)| d == "semicolon"));
    }

    // --- JSON Schema validation ---

    #[test]
    fn schema_object_validation() {
        let schema = r#"{
            "type": "object",
            "required": ["name", "age"],
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "age": {"type": "integer", "minimum": 0, "maximum": 150}
            },
            "additionalProperties": false
        }"#;
        assert!(sv(schema, r#"{"name":"ada","age":36}"#).unwrap().valid);
        let bad = sv(schema, r#"{"age":-1,"extra":true}"#).unwrap();
        assert!(!bad.valid);
        let keywords: Vec<&str> = bad.errors.iter().map(|e| e.keyword.as_str()).collect();
        assert!(keywords.contains(&"required"));
        assert!(keywords.contains(&"minimum"));
        assert!(keywords.contains(&"additionalProperties"));
        assert!(!format!("{bad:?}").contains("ada"));
    }

    #[test]
    fn schema_scalars_and_strings() {
        let schema = r#"{"type":"number","multipleOf":0.5,"exclusiveMinimum":0}"#;
        assert!(sv(schema, "2.5").unwrap().valid);
        assert!(!sv(schema, "2.3").unwrap().valid);
        assert!(!sv(schema, "0").unwrap().valid);

        let schema = r#"{"type":"string","pattern":"^[a-z][a-z0-9_]{2,15}$","format":"email"}"#;
        assert!(!sv(schema, "\"not-an-email\"").unwrap().valid);
        let pattern_only = r#"{"pattern":"^[a-z][a-z0-9_]{2,15}$"}"#;
        assert!(sv(pattern_only, "\"ada_lovelace\"").unwrap().valid);
        assert!(!sv(pattern_only, "\"Ada\"").unwrap().valid);
        assert_eq!(pattern_matches("^(ab|cd)+$", "abcdab"), Some(true));
        assert_eq!(pattern_matches("^\\d{4}-\\d{2}$", "2026-12"), Some(true));
        assert_eq!(pattern_matches("[^0-9]+", "abc"), Some(true));

        let schema = r#"{"enum":["red","green",42]}"#;
        assert!(sv(schema, "\"red\"").unwrap().valid);
        assert!(sv(schema, "42.0").unwrap().valid);
        assert!(!sv(schema, "\"blue\"").unwrap().valid);
        assert!(sv(r#"{"const":null}"#, "null").unwrap().valid);
    }

    #[test]
    fn schema_arrays_and_combinators() {
        let schema = r#"{
            "type": "array",
            "prefixItems": [{"type": "string"}],
            "items": {"type": "integer"},
            "minItems": 2,
            "uniqueItems": true,
            "contains": {"const": 7}
        }"#;
        assert!(sv(schema, r#"["x", 7, 8]"#).unwrap().valid);
        assert!(!sv(schema, r#"["x", 7, 7]"#).unwrap().valid);
        assert!(!sv(schema, r#"["x", 1, 2]"#).unwrap().valid);
        assert!(!sv(schema, r#"[1, 7]"#).unwrap().valid);

        let schema = r#"{"anyOf":[{"type":"string"},{"type":"integer"}]}"#;
        assert!(sv(schema, "\"x\"").unwrap().valid);
        assert!(!sv(schema, "true").unwrap().valid);
        let schema = r#"{"oneOf":[{"type":"number"},{"type":"integer"}]}"#;
        assert!(!sv(schema, "3").unwrap().valid);
        assert!(sv(schema, "3.5").unwrap().valid);
        let schema = r#"{"not":{"type":"string"}}"#;
        assert!(sv(schema, "3").unwrap().valid);
        let schema = r#"{
            "if": {"properties": {"kind": {"const": "a"}}, "required": ["kind"]},
            "then": {"required": ["x"]},
            "else": {"required": ["y"]}
        }"#;
        assert!(sv(schema, r#"{"kind":"a","x":1}"#).unwrap().valid);
        assert!(!sv(schema, r#"{"kind":"a"}"#).unwrap().valid);
        assert!(sv(schema, r#"{"kind":"b","y":1}"#).unwrap().valid);
    }

    #[test]
    fn schema_refs_unsupported_and_hostile() {
        let schema = r##"{
            "$defs": {
                "node": {
                    "type": "object",
                    "required": ["value"],
                    "properties": {
                        "value": {"type": "integer"},
                        "next": {"$ref": "#/$defs/node"}
                    }
                }
            },
            "$ref": "#/$defs/node"
        }"##;
        assert!(
            sv(schema, r#"{"value":1,"next":{"value":2}}"#)
                .unwrap()
                .valid
        );
        assert!(
            !sv(schema, r#"{"value":1,"next":{"value":"x"}}"#)
                .unwrap()
                .valid
        );

        let report = sv(r#"{"type":"string","contentEncoding":"base64"}"#, "\"x\"").unwrap();
        assert!(report.valid);
        assert!(report
            .unsupported_keywords
            .iter()
            .any(|k| k == "contentEncoding"));

        // Self-referential $ref terminates via depth cap.
        let report = sv(r##"{"$ref":"#"}"##, "1").unwrap();
        assert!(!report.valid);
        // Catastrophic pattern exhausts its step budget
        // instead of hanging, and is reported unsupported.
        let report = sv(
            r#"{"pattern":"^(a+)+$"}"#,
            "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab\"",
        )
        .unwrap();
        assert!(!report.valid);
        assert!(sv("not json", "{}").is_err());
        assert!(sv("{}", "not json").is_err());
        assert!(!sv("false", "1").unwrap().valid);
        assert!(sv("true", "1").unwrap().valid);
    }

    #[test]
    fn schema_pattern_properties() {
        let schema = r#"{
            "type": "object",
            "patternProperties": {"^x-": {"type": "integer"}},
            "additionalProperties": false
        }"#;
        assert!(sv(schema, r#"{"x-count": 3}"#).unwrap().valid);
        assert!(!sv(schema, r#"{"y-count": 3}"#).unwrap().valid);
        assert!(!sv(schema, r#"{"x-count": "three"}"#).unwrap().valid);
    }

    // --- Email headers ---

    const EMAIL: &str = "From: Jane Doe <jane@example.com>\r\nTo: team@example.com, ops@example.com\r\nSubject: Weekly report\r\nDate: Sat, 19 Dec 2026 05:00:00 -0500\r\nMessage-ID: <abc123@example.com>\r\nReceived: from mail.example.com by mx.example.com\r\nAuthentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=fail\r\nDKIM-Signature: v=1; d=example.com; s=sel;\r\n b=abcdef\r\nX-Custom: one\r\n\r\nBody mentions From: not-a-header@example.com\r\n";

    #[test]
    fn email_header_shape_without_addresses() {
        let report = email_report_text(EMAIL).unwrap();
        assert!(report.has_from && report.has_date && report.has_message_id);
        assert_eq!(report.from_addresses, 1);
        assert_eq!(report.to_addresses, 2);
        assert_eq!(report.received_hops, 1);
        assert_eq!(report.dkim_signatures, 1);
        assert_eq!(report.folded_lines, 1);
        assert!(report
            .auth_verdicts
            .iter()
            .any(|(m, v, _)| m == "dkim" && v == "pass"));
        assert!(has_finding(&report.findings, EmailFindingKind::AuthFail));
        let debug = format!("{report:?}");
        assert!(!debug.contains("jane@example.com"));
        assert!(!debug.contains("Weekly report"));
        assert!(!debug.contains("abc123"));
    }

    #[test]
    fn email_findings() {
        let text = "Subject: =?UTF-8?B?aGVsbG8=?=\nFrom: a@example.com\nFrom: b@example.com\n";
        let report = email_report_text(text).unwrap();
        for kind in [
            EmailFindingKind::MissingDate,
            EmailFindingKind::MissingMessageId,
            EmailFindingKind::DuplicateSingleton,
            EmailFindingKind::EncodedWordSubject,
            EmailFindingKind::BareLfLineEnding,
        ] {
            assert!(has_finding(&report.findings, kind), "missing {kind:?}");
        }
        let prose = email_report_text("hello world\nno headers here").unwrap();
        assert_eq!(prose.headers, 0);
    }

    #[test]
    fn email_census_requires_mail_shape() {
        let h = history(vec![
            entry(1, EMAIL),
            entry(2, "Key: value\nOther: thing\n"),
        ]);
        let census = email_census_history(&h, 16).unwrap();
        assert_eq!(census.matched, 1);
        assert_eq!(census.hits[0].entry_id, 1);
    }

    // --- Hostile / boundary inputs ---

    #[test]
    fn hostile_unicode_and_shapes_do_not_panic() {
        for text in [
            "WIFI:T:WPA;S:caf\u{e9}\u{1f600};P:x;;",
            "BCD\n002\n1\nSCT\n\n\u{dc}ser\nDE89\nEUR\u{20ac}5",
            "geo:\u{1f600},\u{1f600}",
            "MECARD:N:\u{65e5}\u{672c};TEL:1;;",
            "[Unit]\nDescription=\u{1f600}\n[Service]\nExecStart=/usr/bin/\u{1f600}\n",
            "0 1 * * * /usr/bin/\u{1f600} --flag",
            "a,b\n\u{1f600},\u{65e5}\u{672c}\nx,y",
            "From: \u{1f600} <a@example.com>\nSubject: \u{65e5}\u{672c}\n",
        ] {
            let _ = qr_report_text(text);
            let _ = systemd_report_text(text);
            let _ = crontab_report_text(text);
            let _ = csv_report_text(text);
            let _ = email_report_text(text);
        }
        // Long single lines and many rows stay capped.
        let many = "a,b\n".repeat(10_000);
        let report = csv_report_text(&many[..MAX_LEAP21_SCAN_BYTES.min(many.len())]).unwrap();
        assert!(report.rows <= MAX_CSV_ROWS);
        let headers = "X-A: 1\n".repeat(5_000);
        let report = email_report_text(&headers).unwrap();
        assert!(report.headers <= MAX_EMAIL_HEADERS);
    }

    #[test]
    fn summary_lines_render() {
        assert!(!qr_summary_lines(&qr_report_text("geo:1,2").unwrap()).is_empty());
        assert!(!systemd_summary_lines(&systemd_report_text(GOOD_UNIT).unwrap()).is_empty());
        assert!(
            !crontab_summary_lines(&crontab_report_text("0 1 * * * /usr/bin/x").unwrap())
                .is_empty()
        );
        assert!(!csv_summary_lines(&csv_report_text("a,b\n1,2\n3,4").unwrap()).is_empty());
        assert!(!schema_summary_lines(&sv("{}", "1").unwrap()).is_empty());
        assert!(!email_summary_lines(&email_report_text(EMAIL).unwrap()).is_empty());
    }
}
