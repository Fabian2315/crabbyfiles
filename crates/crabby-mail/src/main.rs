//! Crabby Mail — three-pane mail UI on the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks, no new
//! dependencies, no emojis: icons are drawn vector shapes).
//!
//! Local-first and honest about it: the Account dialog configures
//! IMAP/SMTP servers (STARTTLS or implicit TLS only) or OAuth
//! provider sign-in (when a client id is configured), Sync now
//! runs incremental multi-folder IMAP sync plus the SMTP Outbox
//! drain, sent-mail APPEND and draft upload on a background
//! thread, and credentials live in the session vault or — only
//! on opt-in — the OS keychain, never in the JSON store.
//! Until an account is configured the mailbox is labeled demo
//! data, and composed mail is never shown as sent before the
//! server accepts it. HTML-only mail shows as safe text.
//!
//!   crabby-mail [--theme light|dark|glass] [--locale en|es|fr|de] [--view inbox|compose|account|smart|attachment|foldercounts|accounts|invite|pgp|keys|handoff|jmap|safety|vacation|autodiscover|rules|contacts|delivery|trust|scripts|duplicates|threads|listactions|autocrypt|composecrypto|certs|templates|reminders|contacts32|importexport|smart32|diagnostics|smartedit|retention|sourceprint|identities]
//!   crabby-mail --render out.png   (headless screenshot, demo data)
//!   crabby-mail --once             (text summary, then exit)

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crabby_mail::*;

mod leap29_gui;
mod leap30_gui;
mod leap31_gui;
mod leap32_gui;
mod leap33_gui;
mod leap34_gui;
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::{A11yKey, A11yKeyOutcome, HitMeta, Hits, SuiteA11y};
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use leap29_gui::*;
use leap30_gui::*;
use leap31_gui::*;
use leap32_gui::*;
use leap33_gui::*;
use leap34_gui::*;
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{LiveRegion, Role, Theme, ThemeKind};

const BRAND: Color = Color::rgb(0xf0, 0x64, 0x23);
const NAVY: Color = Color::rgb(0x12, 0x22, 0x38);
const NAVY_DEEP: Color = Color::rgb(0x0d, 0x1a, 0x2c);
const NAVY_TEXT: Color = Color::rgb(0xe8, 0xef, 0xf7);
const NAVY_MUTED: Color = Color::rgb(0xa8, 0xbd, 0xd6);
/// Density-scaled (was const 60.0 at 100%).
fn header_h() -> f32 {
    60.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 30.0 at 100%).
fn footer_h() -> f32 {
    30.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
const SIDEBAR_W: f32 = 248.0;
const LIST_W: f32 = 376.0;
/// Density-scaled (was const 78.0 at 100%).
fn row_h() -> f32 {
    78.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}

/// CardDAV sidecars (Chunk 3): address book as vCards, planner
/// state, and server+username. The password is never written.
fn load_carddav_sidecars(book: &mut AddressBook, state: &mut CardDavState, gui: &mut CardDavGui) {
    let dir = app_data_dir();
    if let Ok(text) = std::fs::read_to_string(dir.join("carddav-addressbook.vcf")) {
        let (contacts, _report) = parse_vcards(&text);
        for contact in contacts {
            let _ = book.add(contact, now_unix());
        }
    }
    if let Ok(text) = std::fs::read_to_string(dir.join("carddav-state.txt")) {
        if let Ok(parsed) = CardDavState::parse(&text) {
            *state = parsed;
        }
    }
    if let Ok(text) = std::fs::read_to_string(dir.join("carddav-server.txt")) {
        let mut lines = text.lines();
        if let Some(server) = lines.next() {
            if gui.server.is_empty() {
                gui.server = server.to_string();
            }
        }
        if let Some(username) = lines.next() {
            if gui.username.is_empty() {
                gui.username = username.to_string();
            }
        }
    }
}

fn save_carddav_sidecars(
    book: &AddressBook,
    state: &CardDavState,
    gui: &CardDavGui,
) -> Result<(), String> {
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let write_atomic = |name: &str, text: &str| -> Result<(), String> {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, text).map_err(|e| format!("cannot write {name}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, dir.join(name)).map_err(|e| format!("cannot save {name}: {e}"))
    };
    write_atomic("carddav-addressbook.vcf", &write_vcards(&book.contacts))?;
    write_atomic("carddav-state.txt", &state.serialize())?;
    write_atomic(
        "carddav-server.txt",
        &format!("{}\n{}\n", gui.server.trim(), gui.username.trim()),
    )
}

/// One CardDAV round on the worker thread: dial, discover
/// when needed, sync. TLS via the foundation client (system
/// roots); plain TCP only for loopback endpoints, which the
/// credential check has already gated.
fn run_carddav_round(
    endpoint: DavEndpoint,
    auth: DavAuth,
    book: &mut AddressBook,
    state: &mut CardDavState,
    options: CardDavPlanOptions,
) -> Result<CardDavSyncRoundReport, String> {
    fn round<S: std::io::Read + std::io::Write>(
        stream: S,
        endpoint: DavEndpoint,
        auth: DavAuth,
        book: &mut AddressBook,
        state: &mut CardDavState,
        options: CardDavPlanOptions,
    ) -> Result<CardDavSyncRoundReport, String> {
        let mut session = CardDavSession::new(stream, endpoint, auth).map_err(|e| e.to_string())?;
        if state.collection_href.trim().is_empty() {
            let discovery = session.discover("").map_err(|e| e.to_string())?;
            let collection = discovery
                .collections
                .iter()
                .find(|c| c.is_addressbook)
                .or_else(|| discovery.collections.first())
                .ok_or_else(|| "server reported no address book collection".to_string())?;
            *state = CardDavState::new(collection.href.clone());
        }
        session
            .sync_round(book, state, options, now_unix())
            .map_err(|e| e.to_string())
    }
    if endpoint.secure {
        let roots = foundation::tls_client::RootStore::system_cached()
            .map_err(|e| format!("loading system trust roots: {e}"))?;
        let mut cfg = foundation::tls_client::TlsConnectConfig::new(roots);
        cfg.alpn = Vec::new();
        cfg.timeout = Some(Duration::from_secs(30));
        let host = endpoint.host.trim_matches(['[', ']']).to_string();
        let stream = foundation::tls_client::TlsStream::connect(&host, endpoint.port, &cfg)
            .map_err(|e| format!("connecting to {}: {e}", endpoint.host))?;
        round(stream, endpoint, auth, book, state, options)
    } else {
        // Loopback only: may_send_credentials gated this.
        let host = endpoint.host.trim_matches(['[', ']']).to_string();
        let stream = std::net::TcpStream::connect((host.as_str(), endpoint.port))
            .map_err(|e| format!("connecting to {}: {e}", endpoint.host))?;
        stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
        round(stream, endpoint, auth, book, state, options)
    }
}

/// Load the OpenPGP keyring from the app-data dir. A missing
/// or unreadable file is an empty keyring (the reading pane
/// then honestly reports unknown keys), never a crash.
fn load_keyring() -> Keyring {
    let path = app_data_dir().join("pgp-keyring.txt");
    let mut ring = Keyring::new();
    if let Ok(text) = std::fs::read_to_string(&path) {
        let _ = ring.import_keyring(&text);
    }
    // Opt-in unlock for signing/decryption in the window: the
    // passphrase comes from the environment only (never argv,
    // never stored). A wrong passphrase leaves keys locked and
    // the reading pane/compose say so; it is not an error.
    if let Ok(pass) = std::env::var("CRABBY_PGP_PASSPHRASE") {
        if !pass.is_empty() {
            for key in &mut ring.keys {
                if key.has_secret() {
                    let _ = unlock_key(key, pass.as_bytes());
                }
            }
        }
    }
    ring
}

/// Persist the keyring next to the mailbox. Refuses to write
/// an unlocked secret unprotected (`export_keyring(false)`),
/// writes via a temp file + rename, and tightens permissions
/// on Unix. Callers lock/protect before saving.
fn save_keyring(ring: &Keyring) -> Result<std::path::PathBuf, String> {
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let text = ring
        .export_keyring(false)
        .map_err(|e| format!("refusing to save keyring: {e}"))?;
    let path = dir.join("pgp-keyring.txt");
    let tmp = dir.join("pgp-keyring.txt.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("cannot save {}: {e}", path.display()))?;
    Ok(path)
}

/// Autocrypt peer state (Leap-16) next to the keyring.
fn load_autocrypt_peers() -> AutocryptPeers {
    let path = app_data_dir().join("autocrypt-peers.txt");
    std::fs::read_to_string(&path)
        .map(|t| AutocryptPeers::deserialize(&t))
        .unwrap_or_default()
}

/// Leap-17 own mutual-preference toggle, persisted next to
/// the peer state. Default off (nopref).
fn load_autocrypt_preference() -> AutocryptPreference {
    let path = app_data_dir().join("autocrypt-preference.txt");
    std::fs::read_to_string(&path)
        .map(|t| AutocryptPreference::deserialize(&t))
        .unwrap_or_default()
}

fn save_autocrypt_preference(pref: AutocryptPreference) {
    let dir = app_data_dir();
    if std::fs::create_dir_all(&dir).is_ok() {
        let tmp = dir.join("autocrypt-preference.txt.tmp");
        if std::fs::write(&tmp, pref.serialize()).is_ok() {
            let _ = std::fs::rename(&tmp, dir.join("autocrypt-preference.txt"));
        }
    }
}

/// Leap-17 harvest watermark: already-processed Autocrypt
/// headers are skipped on later receipt sweeps.
fn load_harvest_watermark() -> HarvestWatermark {
    let path = app_data_dir().join("autocrypt-harvest-watermark.txt");
    std::fs::read_to_string(&path)
        .map(|t| HarvestWatermark::deserialize(&t))
        .unwrap_or_default()
}

fn save_harvest_watermark(watermark: &HarvestWatermark) {
    let dir = app_data_dir();
    if std::fs::create_dir_all(&dir).is_ok() {
        let tmp = dir.join("autocrypt-harvest-watermark.txt.tmp");
        if std::fs::write(&tmp, watermark.serialize()).is_ok() {
            let _ = std::fs::rename(&tmp, dir.join("autocrypt-harvest-watermark.txt"));
        }
    }
}

/// Leap-18 verification provenance next to the keyring.
fn load_trust_records() -> TrustRecords {
    std::fs::read_to_string(app_data_dir().join("pgp-trust-records.txt"))
        .map(|text| TrustRecords::deserialize(&text))
        .unwrap_or_default()
}

fn save_trust_records(records: &TrustRecords) -> Result<(), String> {
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tmp = dir.join("pgp-trust-records.txt.tmp");
    std::fs::write(&tmp, records.serialize()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join("pgp-trust-records.txt")).map_err(|e| e.to_string())
}

/// Leap-18 shared Calendar -> Mail handoff inbox:
/// `CRABBY_ITIP_HANDOFF_DIR` when set, else a `crabby-handoff`
/// sibling of this app's data dir (Calendar computes the
/// same sibling from its own data dir, so both apps meet
/// there without sharing a crate or a store format).
fn itip_handoff_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("CRABBY_ITIP_HANDOFF_DIR") {
        if !dir.is_empty() {
            return std::path::PathBuf::from(dir);
        }
    }
    let data = app_data_dir();
    match data.parent() {
        Some(parent) => parent.join("crabby-handoff"),
        None => data.join("crabby-handoff"),
    }
}

/// Legacy single-file handoff (Leap-17): still read so an
/// older Calendar build's reply is not stranded.
/// `CRABBY_ITIP_HANDOFF` when set, else `itip-reply.handoff`
/// in the Mail app-data dir.
fn itip_handoff_path() -> std::path::PathBuf {
    std::env::var("CRABBY_ITIP_HANDOFF")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| app_data_dir().join("itip-reply.handoff"))
}

/// Leap-17: consume a Calendar iTIP `ReadyToQueue` handoff
/// into the Outbox from the command line:
/// `crabby-mail --queue-itip-reply <handoff-file>` reviews
/// and queues nothing; adding `--confirm-itip-queue` is the
/// explicit Mail-side confirmation that queues it (sending
/// still waits for SMTP acceptance on the next sync).
fn itip_cli(args: &[String]) -> Option<i32> {
    if args.first().map(|s| s.as_str()) != Some("--queue-itip-reply") {
        return None;
    }
    let confirmed = args.iter().any(|a| a == "--confirm-itip-queue");
    let result: Result<String, String> = (|| {
        let file = args
            .get(1)
            .filter(|a| !a.starts_with("--"))
            .ok_or("usage: --queue-itip-reply <handoff-file> [--confirm-itip-queue]")?;
        let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {file}: {e}"))?;
        let request = parse_itip_handoff(&text)?;
        let store_path = store_path_in(&app_data_dir());
        let (mut store, _note) = load_or_seed(&store_path, || demo_mailbox(now_unix()));
        let account = store
            .active_account()
            .or_else(|| store.accounts.first())
            .cloned()
            .ok_or("no mail account exists to queue the scheduling reply from")?;
        if !account_is_configured(Some(&account)) {
            return Err(format!(
                "scheduling reply is ready but NOT queued: account {} is not configured in Crabby Mail. Configure it, then re-run with --confirm-itip-queue.",
                account.email
            ));
        }
        request.validate(&account.email)?;
        if !confirmed {
            return Ok(format!(
                "Scheduling reply ({}) for event {} to {} is ready to queue. Nothing was queued or sent. Re-run with --confirm-itip-queue to queue it in the Outbox.",
                request.method.to_ascii_uppercase(),
                request.uid,
                request.to
            ));
        }
        let from = Address::new(Some(&account.display_name), &account.email);
        let outcome = queue_itip_reply(&mut store, &account.id, from, &request, true, now_unix())?;
        store
            .save_to_path(&store_path)
            .map_err(|e| format!("queued in memory but could not save store: {e}"))?;
        Ok(outcome.detail)
    })();
    match result {
        Ok(out) => {
            println!("{out}");
            Some(0)
        }
        Err(e) => {
            eprintln!("crabby-mail: {e}");
            Some(2)
        }
    }
}

fn save_autocrypt_peers(peers: &AutocryptPeers) {
    let dir = app_data_dir();
    if std::fs::create_dir_all(&dir).is_ok() {
        let tmp = dir.join("autocrypt-peers.txt.tmp");
        if std::fs::write(&tmp, peers.serialize()).is_ok() {
            let _ = std::fs::rename(&tmp, dir.join("autocrypt-peers.txt"));
        }
    }
}

/// OpenPGP key management from the command line (Leap-15;
/// the key dialog landed in Leap-16, the CLI remains for
/// scripting): no hand-editing
/// `pgp-keyring.txt`. Passphrases come from
/// `CRABBY_PGP_PASSPHRASE` only, never argv. Returns
/// `Some(exit_code)` when a `--pgp-*` command ran.
fn pgp_cli(args: &[String]) -> Option<i32> {
    let cmd = args.first().map(|s| s.as_str())?;
    if !cmd.starts_with("--pgp-") {
        return None;
    }
    let now = now_unix().max(0) as u32;
    let mut ring = Keyring::new();
    let path = app_data_dir().join("pgp-keyring.txt");
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Err(e) = ring.import_keyring(&text) {
            eprintln!("crabby-mail: existing keyring unreadable: {e}");
            return Some(2);
        }
    }
    let passphrase = std::env::var("CRABBY_PGP_PASSPHRASE").unwrap_or_default();
    let result: Result<String, String> = (|| {
        match cmd {
            "--pgp-list" => {
                if ring.keys.is_empty() {
                    return Ok("OpenPGP keyring is empty. Generate one with:\n  CRABBY_PGP_PASSPHRASE=... crabby-mail --pgp-generate \"Your Name\" you@example.com".into());
                }
                let mut out = String::new();
                let records = load_trust_records();
                for key in &ring.keys {
                    out.push_str(&key_summary(key, now));
                    let eff = effective_trust(key, &records, now);
                    out.push_str(&format!("\n  trust: {} - {}", eff.label, eff.detail));
                    out.push_str(&format!("\n  {}", fingerprint_grouped(&key.primary.fingerprint)));
                    out.push('\n');
                }
                Ok(out.trim_end().to_string())
            }
            "--pgp-generate" => {
                let (name, email) = match (args.get(1), args.get(2)) {
                    (Some(n), Some(e)) => (n.clone(), e.clone()),
                    _ => return Err("usage: --pgp-generate \"Your Name\" you@example.com (passphrase via CRABBY_PGP_PASSPHRASE)".into()),
                };
                if passphrase.is_empty() {
                    return Err("set CRABBY_PGP_PASSPHRASE first: generated secret keys are never stored unprotected".into());
                }
                let mut key = generate_key(&name, &email, now, 0).map_err(|e| e.to_string())?;
                protect_key(&mut key, passphrase.as_bytes()).map_err(|e| e.to_string())?;
                let fpr = fingerprint_grouped(&key.primary.fingerprint);
                ring.keys.push(key);
                let saved = save_keyring(&ring)?;
                Ok(format!("generated OpenPGP key {fpr} for {email}; keyring saved to {}", saved.display()))
            }
            "--pgp-import" => {
                let Some(file) = args.get(1) else {
                    return Err("usage: --pgp-import <key-file.asc>".into());
                };
                let data = std::fs::read(file).map_err(|e| format!("cannot read {file}: {e}"))?;
                let report = ring.import(&data).map_err(|e| e.to_string())?;
                let saved = save_keyring(&ring)?;
                Ok(format!(
                    "imported OpenPGP key(s): {} added, {} updated; keyring saved to {} (trust unchanged: verify fingerprints out of band, then --pgp-trust)",
                    report.added,
                    report.updated,
                    saved.display()
                ))
            }
            "--pgp-export" => {
                let Some(want) = args.get(1) else {
                    return Err("usage: --pgp-export <fingerprint-or-email>".into());
                };
                let key = ring
                    .by_fingerprint(want)
                    .or_else(|| ring.by_email(want).into_iter().next())
                    .ok_or_else(|| format!("no OpenPGP key matches {want}"))?;
                Ok(export_public_key(key).trim_end().to_string())
            }
            "--pgp-trust" => {
                let (Some(want), Some(label)) = (args.get(1), args.get(2)) else {
                    return Err("usage: --pgp-trust <fingerprint> verified --pgp-confirm-fingerprint <full-fingerprint-checked-out-of-band> | unverified | revoked".into());
                };
                let trust = match label.as_str() {
                    "verified" => KeyTrust::Verified,
                    "unverified" | "unknown" => KeyTrust::Unknown,
                    "revoked" => KeyTrust::Revoked,
                    other => return Err(format!("unknown trust label {other:?}")),
                };
                let fingerprint = ring
                    .by_fingerprint(want)
                    .map(|k| k.fingerprint_hex())
                    .ok_or_else(|| format!("no OpenPGP key with fingerprint {want}"))?;
                let has_secret = ring
                    .by_fingerprint(&fingerprint)
                    .map(|k| k.has_secret())
                    .unwrap_or(false);
                if has_secret && trust != KeyTrust::Revoked {
                    return Err("that is an own key (secret held); trust stays 'own'".into());
                }
                // Leap-18: the CLI gets the same ceremony gate
                // as the dialog - verifying requires re-typing
                // the full fingerprint checked out of band,
                // and records provenance.
                let mut records = load_trust_records();
                if trust == KeyTrust::Verified {
                    let confirm = args
                        .iter()
                        .position(|a| a == "--pgp-confirm-fingerprint")
                        .and_then(|i| args.get(i + 1))
                        .ok_or(
                            "verifying needs --pgp-confirm-fingerprint <full fingerprint you checked out of band>; a key ID is not enough",
                        )?;
                    let row = key_rows(&ring, now)
                        .into_iter()
                        .find(|r| r.fingerprint == fingerprint)
                        .ok_or("key vanished")?;
                    let mut ceremony = VerifyCeremony::open(&row)?;
                    ceremony.push_text(confirm);
                    ceremony.acknowledged = true;
                    ceremony.check(&row)?;
                    records.upsert(TrustRecord {
                        fingerprint: row.fingerprint.clone(),
                        verified_unix: now as i64,
                        method: VerificationMethod::OtherOutOfBand,
                        user_id: row.user_id.clone(),
                        emails: row.emails.clone(),
                    });
                } else {
                    records.remove(&fingerprint);
                }
                if let Some(key) = ring.by_fingerprint_mut(&fingerprint) {
                    key.trust = trust;
                }
                save_trust_records(&records)
                    .map_err(|e| format!("trust records not saved: {e}"))?;
                let saved = save_keyring(&ring)?;
                Ok(format!("trust updated; keyring saved to {}", saved.display()))
            }
            "--pgp-remove" => {
                let Some(want) = args.get(1) else {
                    return Err("usage: --pgp-remove <fingerprint>".into());
                };
                let fingerprint = ring
                    .by_fingerprint(want)
                    .map(|k| k.fingerprint_hex());
                if !ring.remove(want) {
                    return Err(format!("no OpenPGP key with fingerprint {want}"));
                }
                if let Some(fingerprint) = fingerprint {
                    let mut records = load_trust_records();
                    records.remove(&fingerprint);
                    let _ = save_trust_records(&records);
                }
                let saved = save_keyring(&ring)?;
                Ok(format!("key removed; keyring saved to {}", saved.display()))
            }
            other => Err(format!(
                "unknown OpenPGP command {other:?} (--pgp-list|--pgp-generate|--pgp-import|--pgp-export|--pgp-trust|--pgp-remove)"
            )),
        }
    })();
    match result {
        Ok(out) => {
            println!("{out}");
            Some(0)
        }
        Err(e) => {
            eprintln!("crabby-mail: {e}");
            Some(2)
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------- text (same glyph-cache approach as the explorer/shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}

impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            if ch == '\n' {
                continue;
            }
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    /// The UI font ships one weight; a 0.45px double-strike reads
    /// as semibold for unread rows and headings.
    fn draw_bold(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        self.draw(p, s, x, baseline, size, color);
        self.draw(p, s, x + 0.45, baseline, size, color);
    }
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, right - self.width(s, size), baseline, size, color);
    }
    fn draw_center(
        &self,
        p: &mut Painter,
        s: &str,
        cx: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        self.draw(p, s, cx - self.width(s, size) / 2.0, baseline, size, color);
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if max <= 0.0 {
            return String::new();
        }
        if self.width(s, size) <= max {
            return s.into();
        }
        let mut out = String::new();
        for ch in s.chars() {
            if self.width(&out, size) + self.width("…", size) > max {
                break;
            }
            out.push(ch);
        }
        out.push('…');
        out
    }
    /// Word-wrap preserving explicit newlines (blank lines kept).
    fn wrap(&self, s: &str, size: f32, max: f32) -> Vec<String> {
        let mut lines = Vec::new();
        for para in s.split('\n') {
            if para.trim().is_empty() {
                lines.push(String::new());
                continue;
            }
            let mut cur = String::new();
            for word in para.split_whitespace() {
                let cand = if cur.is_empty() {
                    word.to_string()
                } else {
                    format!("{cur} {word}")
                };
                if self.width(&cand, size) <= max || cur.is_empty() {
                    cur = cand;
                } else {
                    lines.push(std::mem::take(&mut cur));
                    cur = word.to_string();
                }
            }
            if !cur.is_empty() {
                lines.push(cur);
            }
        }
        lines
    }
}

// ---------- app state ----------
#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Unread,
    Flagged,
}

struct ComposeState {
    draft: ComposeDraft,
    /// OpenPGP toggles (Leap-15): sign with the own key /
    /// encrypt to every recipient's key at queue time.
    pgp_sign: bool,
    pgp_encrypt: bool,
    /// Leap-16: PGP/MIME multipart (default) vs inline armor.
    pgp_mode: ComposePgpMode,
    /// 0 = To, 1 = Cc, 2 = Bcc, 3 = Subject, 4 = Body,
    /// 5 = attach-a-file path.
    field: usize,
    attach_path: String,
    note: String,
}

/// CardDAV contacts-sync dialog state (Chunk 3). The
/// password is session-only: never persisted, never shown
/// in the semantics tree. Server + username persist in a
/// sidecar; the address book and sync state persist as
/// vCards + the planner state file.
struct CardDavGui {
    server: String,
    username: String,
    password: String,
    /// 0 = server, 1 = username, 2 = password.
    field: usize,
    allow_deletes: bool,
    model: CardDavSyncModel,
    notice: String,
    /// Sidecars loaded once per session (persist mode), so a
    /// pre-populated address book never skips state/server.
    loaded: bool,
}

impl Default for CardDavGui {
    fn default() -> Self {
        CardDavGui {
            server: String::new(),
            username: String::new(),
            password: String::new(),
            field: 0,
            allow_deletes: false,
            model: CardDavSyncModel {
                status: "Not synced yet this session.".into(),
                rows: Vec::new(),
                selected: 0,
            },
            notice: String::new(),
            loaded: false,
        }
    }
}

/// Result of a background CardDAV round: updated book +
/// state + report, or the honest failure. Credentials never
/// travel back.
type CardDavResult = (
    AddressBook,
    CardDavState,
    Result<CardDavSyncRoundReport, String>,
);

struct SetupState {
    form: AccountSetupForm,
    /// 0..=8: name, email, IMAP host/port/user, SMTP
    /// host/port/user, password.
    field: usize,
    /// Opt-in: store the password in the OS keychain on save.
    remember_keychain: bool,
}

/// Result of a background OAuth sign-in: provider, email,
/// display name, tokens, client id, granted scope set.
type OAuthResult = Result<
    (
        oauth::OAuthProvider,
        String,
        String,
        oauth::TokenSet,
        String,
        oauth::ScopeSet,
    ),
    String,
>;

/// Result of a background attachment re-fetch: updated store,
/// the vault (returned so refreshed OAuth tokens survive), and
/// the fetched bytes or the honest failure.
type RefetchResult = (MailStore, SessionVault, Result<AttachmentRefetch, String>);

/// Vacation reply dialog state. JMAP accounts edit the
/// server VacationResponse (Leap-24: dates typed as
/// YYYY-MM-DD, saving queues the update for the next sync
/// cycle and never claims the server applied it); other
/// accounts edit the local Sieve vacation config
/// (`local == true`, the GUI surface Leap-7 left owed:
/// saved on this device, replies queue to the Outbox when
/// sync lands new Inbox mail, plus the RFC 5230 repeat
/// window and :addresses fields JMAP does not have).
struct VacationState {
    local: bool,
    enabled: bool,
    subject: String,
    body: String,
    from_date: String,
    to_date: String,
    /// Local only: repeat window in days, as typed.
    days: String,
    /// Local only: :addresses list, comma-separated.
    addresses: String,
    /// Focused field: 0 subject, 1 body, 2 from, 3 until,
    /// 4 days (local), 5 addresses (local).
    field: usize,
    notice: String,
    /// User edited since opening: a background refresh
    /// must not overwrite their typing.
    dirty: bool,
}

impl VacationState {
    fn from_vacation(vacation: &JmapVacation, notice: String) -> VacationState {
        let date = |value: &Option<String>| {
            value
                .as_deref()
                .map(|v| v.chars().take(10).collect::<String>())
                .unwrap_or_default()
        };
        VacationState {
            local: false,
            enabled: vacation.enabled,
            subject: vacation.subject.clone().unwrap_or_default(),
            body: vacation.text_body.clone().unwrap_or_default(),
            from_date: date(&vacation.from_date),
            to_date: date(&vacation.to_date),
            days: "7".into(),
            addresses: String::new(),
            field: 0,
            notice,
            dirty: false,
        }
    }

    fn from_local(config: &VacationConfig, notice: String) -> VacationState {
        let form = VacationForm::from_config(config);
        VacationState {
            local: true,
            enabled: form.enabled,
            subject: form.subject,
            body: form.message,
            from_date: form.from_date,
            to_date: form.until_date,
            days: form.days,
            addresses: form.addresses,
            field: 0,
            notice,
            dirty: false,
        }
    }

    fn field_count(&self) -> usize {
        if self.local {
            6
        } else {
            4
        }
    }

    fn field_mut(&mut self) -> &mut String {
        match self.field {
            0 => &mut self.subject,
            1 => &mut self.body,
            2 => &mut self.from_date,
            3 => &mut self.to_date,
            4 => &mut self.days,
            _ => &mut self.addresses,
        }
    }
}

/// Leap-25 rules manager dialog state. The editor covers
/// the first condition and first action of a rule (the
/// common case); extra conditions/actions on an existing
/// rule are preserved untouched and the dialog says so.
/// Dry run counts matches across the mailbox without
/// changing anything; delete needs a confirming second
/// click; reorder changes evaluation order (rules run
/// top to bottom, stop-processing honoured by the engine).
struct RulesState {
    selected: usize,
    /// Zero-based page of the 8-row rule list.
    page: usize,
    /// Editing draft; `editing_id` None = new rule.
    editing_id: Option<String>,
    name: String,
    mode_any: bool,
    cond_kind: usize,
    cond_value: String,
    action_kind: usize,
    action_target: String,
    stop: bool,
    enabled: bool,
    /// Focused text field: 0 name, 1 condition value,
    /// 2 action target.
    field: usize,
    confirm_delete: bool,
    notice: String,
    dry_run: Vec<String>,
}

const RULE_COND_KINDS: [&str; 11] = [
    "From contains",
    "To contains",
    "Subject contains",
    "Body contains",
    "From domain",
    "Label contains",
    "Attachment name contains",
    "Has attachment",
    "Is unread / flagged (value: flagged)",
    "Date before (value: Unix seconds)",
    "Date at/after (value: Unix seconds)",
];
const RULE_ACTION_KINDS: [&str; 8] = [
    "Move to folder (target = folder name)",
    "Add label (target = label)",
    "Mark read",
    "Mark unread",
    "Flag",
    "Unflag",
    "Move to Archive",
    "Move to Trash",
];

impl RulesState {
    fn blank() -> RulesState {
        RulesState {
            selected: 0,
            page: 0,
            editing_id: None,
            name: String::new(),
            mode_any: false,
            cond_kind: 0,
            cond_value: String::new(),
            action_kind: 0,
            action_target: String::new(),
            stop: false,
            enabled: true,
            field: 0,
            confirm_delete: false,
            notice: String::new(),
            dry_run: Vec::new(),
        }
    }
    fn field_mut(&mut self) -> &mut String {
        match self.field {
            0 => &mut self.name,
            1 => &mut self.cond_value,
            _ => &mut self.action_target,
        }
    }
    fn load_rule(&mut self, rule: &Rule, folders: &[Folder]) {
        self.editing_id = Some(rule.id.clone());
        self.name = rule.name.clone();
        self.mode_any = rule.mode == MatchMode::Any;
        self.stop = rule.stop_processing;
        self.enabled = rule.enabled;
        self.confirm_delete = false;
        self.dry_run.clear();
        if let Some(cond) = rule.conditions.first() {
            let (kind, value) = match cond {
                Condition::FromContains(v) => (0, v.clone()),
                Condition::ToContains(v) => (1, v.clone()),
                Condition::SubjectContains(v) => (2, v.clone()),
                Condition::BodyContains(v) => (3, v.clone()),
                Condition::FromDomain(v) => (4, v.clone()),
                Condition::LabelContains(v) => (5, v.clone()),
                Condition::AttachmentNameContains(v) => (6, v.clone()),
                Condition::HasAttachment => (7, String::new()),
                Condition::IsFlagged => (8, "flagged".into()),
                Condition::IsUnread => (8, String::new()),
                Condition::DateBefore(t) => (9, t.to_string()),
                Condition::DateAfter(t) => (10, t.to_string()),
            };
            self.cond_kind = kind;
            self.cond_value = value;
        }
        if let Some(action) = rule.actions.first() {
            let (kind, target) = match action {
                RuleAction::MoveToFolder(id) => (
                    0,
                    folders
                        .iter()
                        .find(|f| &f.id == id)
                        .map(|f| f.name.clone())
                        .unwrap_or_else(|| id.clone()),
                ),
                RuleAction::AddLabel(v) => (1, v.clone()),
                RuleAction::MarkRead => (2, String::new()),
                RuleAction::MarkUnread => (3, String::new()),
                RuleAction::Flag => (4, String::new()),
                RuleAction::Unflag => (5, String::new()),
                RuleAction::MoveToArchive => (6, String::new()),
                RuleAction::MoveToTrash => (7, String::new()),
            };
            self.action_kind = kind;
            self.action_target = target;
        }
        let extra = rule.conditions.len().saturating_sub(1) + rule.actions.len().saturating_sub(1);
        self.notice = if extra > 0 {
            format!(
                "Editing first condition/action; {extra} extra condition/action(s) are preserved."
            )
        } else {
            String::new()
        };
    }
    fn build_condition(&self) -> Result<Condition, String> {
        let v = self.cond_value.trim().to_string();
        let need = |v: String| -> Result<String, String> {
            if v.is_empty() {
                Err("Enter a condition value (or pick Has attachment).".into())
            } else {
                Ok(v)
            }
        };
        Ok(match self.cond_kind {
            0 => Condition::FromContains(need(v)?),
            1 => Condition::ToContains(need(v)?),
            2 => Condition::SubjectContains(need(v)?),
            3 => Condition::BodyContains(need(v)?),
            4 => Condition::FromDomain(need(v)?),
            5 => Condition::LabelContains(need(v)?),
            6 => Condition::AttachmentNameContains(need(v)?),
            7 => Condition::HasAttachment,
            9 => Condition::DateBefore(
                v.parse()
                    .map_err(|_| "Enter the date-before value as Unix seconds.".to_string())?,
            ),
            10 => Condition::DateAfter(
                v.parse()
                    .map_err(|_| "Enter the date-at/after value as Unix seconds.".to_string())?,
            ),
            _ => {
                if v.eq_ignore_ascii_case("flagged") {
                    Condition::IsFlagged
                } else {
                    Condition::IsUnread
                }
            }
        })
    }
    fn build_action(&self, store: &MailStore, account_id: &str) -> Result<RuleAction, String> {
        let target = self.action_target.trim().to_string();
        Ok(match self.action_kind {
            0 => {
                let folder = store
                    .folders
                    .iter()
                    .filter(|f| f.account_id == account_id)
                    .find(|f| f.name.eq_ignore_ascii_case(&target))
                    .ok_or_else(|| {
                        format!("No folder named {target:?} on this account; create it first or check the name.")
                    })?;
                RuleAction::MoveToFolder(folder.id.clone())
            }
            1 => {
                if target.is_empty() {
                    return Err("Enter a label to add.".into());
                }
                RuleAction::AddLabel(target)
            }
            2 => RuleAction::MarkRead,
            3 => RuleAction::MarkUnread,
            4 => RuleAction::Flag,
            5 => RuleAction::Unflag,
            6 => RuleAction::MoveToArchive,
            _ => RuleAction::MoveToTrash,
        })
    }
}

/// YYYY-MM-DD -> JMAP UTCDate, validated by shape and
/// calendar range. Blank means no bound.
fn vacation_date_to_utc(value: &str) -> Result<Option<String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = value.split('-').collect();
    let valid = parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()));
    if !valid {
        return Err(format!("date {value:?} must be YYYY-MM-DD"));
    }
    let month: u32 = parts[1].parse().unwrap_or(0);
    let day: u32 = parts[2].parse().unwrap_or(0);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!("date {value:?} is not a real calendar date"));
    }
    Ok(Some(format!("{value}T00:00:00Z")))
}

struct App {
    theme: Theme,
    store: MailStore,
    account_id: String,
    folder_id: String,
    selected: Option<String>,
    filter: Filter,
    query: String,
    search_focused: bool,
    hover: Point,
    status: String,
    compose: Option<ComposeState>,
    setup: Option<SetupState>,
    smart_open: bool,
    /// Active smart folder (saved search across all folders).
    smart_filter: Option<SavedSearch>,
    /// Undo-send window: drafts held before Outbox queueing.
    undo_queue: UndoSendQueue,
    pending_sends: Vec<ComposeDraft>,
    /// Message id armed for permanent deletion (second click
    /// in Trash confirms).
    confirm_delete: Option<String>,
    session: SyncSession,
    vault: SessionVault,
    /// Background sync worker result: updated store + outcome +
    /// the vault (returned so refreshed OAuth tokens survive).
    sync_rx: Option<Receiver<(MailStore, CycleOutcome, SessionVault)>>,
    /// Background OAuth sign-in result.
    oauth_rx: Option<Receiver<OAuthResult>>,
    /// Background attachment re-fetch: updated store + vault +
    /// fetched bytes (or the honest failure). Mutating input is
    /// paused while it runs, like a sync cycle, so the store
    /// swap cannot discard edits.
    refetch_rx: Option<Receiver<RefetchResult>>,
    oauth_cancel: Option<Arc<AtomicBool>>,
    /// IDLE watcher notices: "watching" | "resync" |
    /// "unsupported" | "backoff".
    idle_rx: Option<Receiver<&'static str>>,
    idle_stop: Option<Arc<AtomicBool>>,
    idle_label: String,
    /// Polling-fallback deadline when the server has no IDLE.
    next_poll_unix: Option<i64>,
    /// Persist mutations to the JSON store (off for --render).
    persist: bool,
    /// UI locale (CRABBY_LOCALE / LC_ALL / LANG; English
    /// fallback). Chrome strings come from the i18n catalog.
    locale: Locale,
    /// Shared accessibility wiring: focus order, semantics
    /// tree, focus ring, high-contrast palette source.
    a11y: SuiteA11y,
    /// Account switcher panel open.
    accounts_open: bool,
    /// Setup dialog is adding a new account (vs editing the
    /// current one).
    setup_new_account: bool,
    /// Import path typed in the smart panel.
    import_path: String,
    import_focused: bool,
    /// Last status announced to assistive technology.
    announced_status: String,
    /// OpenPGP keyring (Leap-15), loaded from
    /// `pgp-keyring.txt` in the app-data dir when persisting.
    keyring: Keyring,
    /// Message id whose decrypted/cleartext body the user
    /// chose to reveal in the reading pane. Decrypted text
    /// is never written back to the store.
    pgp_revealed: Option<String>,
    /// Cached assessment for the selected message (decrypt
    /// once, not per frame): (message id, body hash, result).
    pgp_cache: RefCell<Option<(String, u64, MessageSecurity)>>,
    /// Cached safety assessment for the selected message
    /// (Leap-23 banner): (message id, body hash, result).
    safety_cache: RefCell<Option<(String, u64, MessageSafety)>>,
    /// Message id whose safety banner details are expanded.
    safety_expanded: Option<String>,
    /// Leap-16 key-management dialog state.
    keys_open: bool,
    key_manager: KeyManager,
    /// Leap-16 Autocrypt peer state (harvested on receipt).
    autocrypt_peers: AutocryptPeers,
    /// Leap-17 harvest watermark (skip already-processed
    /// Autocrypt headers on receipt sweeps).
    harvest_watermark: HarvestWatermark,
    /// Leap-17 background WKD/keyserver fetch result:
    /// (report or honest failure, updated keyring clone).
    lookup_rx: Option<Receiver<(Result<KeyLookupFetchReport, String>, Keyring)>>,
    /// Leap-18 Scheduling replies dialog (Calendar handoff
    /// inbox): pending entries, selection, the entry armed
    /// for the confirming second click, and its notice.
    handoff_open: bool,
    handoff_entries: Vec<HandoffEntry>,
    handoff_selected: usize,
    handoff_armed: Option<String>,
    handoff_notice: String,
    /// CardDAV contacts sync (Chunk 3): dialog state, the
    /// local address book it syncs, persisted planner state,
    /// and the background round result channel.
    carddav_open: bool,
    carddav: CardDavGui,
    address_book: AddressBook,
    carddav_state: CardDavState,
    carddav_rx: Option<Receiver<CardDavResult>>,
    /// Leap-24 vacation reply dialog (JMAP
    /// VacationResponse), when open.
    vacation: Option<VacationState>,
    /// Background VacationResponse refresh result: updated
    /// store + vault + outcome, like the refetch worker.
    vacation_rx: Option<Receiver<(MailStore, SessionVault, Result<JmapVacation, String>)>>,
    /// Leap-24 JMAP initial-sync progress lines from the
    /// sync worker, shown in the footer while paging.
    sync_progress_rx: Option<Receiver<String>>,
    /// Leap-24 cancel flag for JMAP initial-sync paging.
    sync_cancel: Option<Arc<AtomicBool>>,
    /// Leap-25 background autodiscovery result.
    discovery_rx: Option<Receiver<Result<DiscoveryResult, String>>>,
    /// Leap-25 rules manager dialog, when open.
    rules: Option<RulesState>,
    /// Saved-search name armed for confirming delete.
    saved_search_delete_armed: Option<String>,
    /// Leap-26 contacts dialog, when open.
    contacts: Option<ContactsState>,
    /// Leap-26 delivery center dialog, when open.
    delivery: Option<DeliveryState>,
    /// Leap-29 Server Scripts (ManageSieve) dialog.
    server_scripts: Option<ServerScriptsState>,
    /// Leap-29 duplicate review dialog.
    duplicates: Option<DuplicateReviewState>,
    /// Leap-30 list / Autocrypt / compose-crypto dialog.
    leap30: Option<Leap30Dialog>,
    /// Leap-31 certs / templates / reminders dialog.
    leap31: Option<Leap31Dialog>,
    /// Leap-32 contacts/import/smart/diagnostics dialog.
    leap32: Option<Leap32Dialog>,
    /// Leap-33 query/files/retention/source/identities dialog.
    leap33: Option<Leap33Dialog>,
    /// Leap-34 focus/waiting/attachment-audit/forecast dialog.
    leap34: Option<Leap34Dialog>,
    /// Text queued for the OS clipboard (drained by the
    /// event loop, which owns the window).
    pending_clipboard: Option<String>,
    /// Background CardDAV sync result: updated store +
    /// report (the password never comes back).
    contacts_carddav_rx: Option<
        Receiver<(
            MailStore,
            Result<crabby_mail::carddav_sync::CardDavSyncReport, String>,
        )>,
    >,
}

impl App {
    fn new(theme: Theme, store: MailStore, persist: bool) -> Self {
        // The persisted active account wins; otherwise prefer
        // a configured account over the demo mailbox so a
        // saved account is what opens on the next launch.
        let account_id = store
            .active_account()
            .or_else(|| {
                store
                    .accounts
                    .iter()
                    .find(|a| account_is_configured(Some(a)))
            })
            .or_else(|| store.accounts.first())
            .map(|a| a.id.clone())
            .unwrap_or_default();
        let folder_id = store
            .system_folder(&account_id, FolderKind::Inbox)
            .map(|f| f.id.clone())
            .unwrap_or_default();
        let selected = store
            .folder_messages(&folder_id)
            .first()
            .map(|m| m.id.clone());
        // Screenshots never read the environment credential or
        // the OS keychain.
        let mut vault = if persist {
            SessionVault::from_env()
        } else {
            SessionVault::empty()
        };
        if persist && !vault.has_credential() {
            if let Some(account) = store.account(&account_id).cloned() {
                if account_is_configured(Some(&account)) {
                    let client_id = match &account.auth_method {
                        AuthMethod::OAuth(provider_id) => oauth::provider_by_id(provider_id)
                            .and_then(|p| oauth::client_id_from_env(&p)),
                        AuthMethod::Password => None,
                    };
                    let _ =
                        vault.load_from_keychain(&SystemSecretStore::new(), &account, client_id);
                }
            }
        }
        Self {
            theme,
            store,
            account_id,
            folder_id,
            selected,
            filter: Filter::All,
            query: String::new(),
            search_focused: false,
            hover: Point::new(-100.0, -100.0),
            status: String::new(),
            compose: None,
            setup: None,
            smart_open: false,
            smart_filter: None,
            undo_queue: UndoSendQueue::new(),
            pending_sends: Vec::new(),
            confirm_delete: None,
            session: SyncSession::default(),
            vault,
            sync_rx: None,
            oauth_rx: None,
            refetch_rx: None,
            oauth_cancel: None,
            idle_rx: None,
            idle_stop: None,
            idle_label: String::new(),
            next_poll_unix: None,
            persist,
            locale: if persist {
                Locale::from_env()
            } else {
                // Screenshots stay deterministic English unless
                // the render explicitly asks for a locale.
                std::env::var("CRABBY_LOCALE")
                    .map(|v| Locale::from_tag(&v))
                    .unwrap_or(Locale::En)
            },
            a11y: if persist {
                SuiteA11y::load()
            } else {
                SuiteA11y::default()
            },
            accounts_open: false,
            setup_new_account: false,
            import_path: String::new(),
            import_focused: false,
            announced_status: String::new(),
            keyring: if persist {
                load_keyring()
            } else {
                Keyring::new()
            },
            pgp_revealed: None,
            pgp_cache: RefCell::new(None),
            safety_cache: RefCell::new(None),
            safety_expanded: None,
            keys_open: false,
            key_manager: {
                let mut mgr = KeyManager::new();
                mgr.pager.per_page = 4;
                if persist {
                    mgr.own_prefer_encrypt = load_autocrypt_preference().prefer_encrypt;
                    mgr.trust_records = load_trust_records();
                }
                mgr
            },
            autocrypt_peers: if persist {
                load_autocrypt_peers()
            } else {
                AutocryptPeers::new()
            },
            harvest_watermark: if persist {
                load_harvest_watermark()
            } else {
                HarvestWatermark::new()
            },
            lookup_rx: None,
            handoff_open: false,
            handoff_entries: Vec::new(),
            handoff_selected: 0,
            handoff_armed: None,
            handoff_notice: String::new(),
            carddav_open: false,
            carddav: CardDavGui::default(),
            address_book: AddressBook::new(),
            carddav_state: CardDavState::new(""),
            vacation: None,
            vacation_rx: None,
            sync_progress_rx: None,
            sync_cancel: None,
            discovery_rx: None,
            rules: None,
            saved_search_delete_armed: None,
            contacts: None,
            delivery: None,
            server_scripts: None,
            duplicates: None,
            leap30: None,
            leap31: None,
            leap32: None,
            leap33: None,
            leap34: None,
            pending_clipboard: None,
            contacts_carddav_rx: None,
            carddav_rx: None,
        }
    }

    fn is_syncing(&self) -> bool {
        self.session.phase == SyncPhase::Connecting || self.refetch_rx.is_some()
    }

    fn refresh_session(&mut self) {
        let account_id = self.account_id.clone();
        self.session.refresh(&self.store, &account_id, now_unix());
    }

    /// Screenshot-only JMAP account dialog with demo values
    /// (Leap-23): no server is contacted.
    fn open_demo_jmap_setup(&mut self) {
        self.setup = Some(SetupState {
            form: AccountSetupForm::demo_jmap(),
            field: 2,
            remember_keychain: false,
        });
        self.vault.set_session("demo-jmap-token".into());
    }

    /// Screenshot-only safety-banner seed (Leap-23): the
    /// selected demo message becomes a lookalike-sender
    /// lure with a mismatched link and a double-extension
    /// executable attachment, details expanded. Render
    /// mode only; nothing is opened or fetched.
    fn seed_demo_safety(&mut self) {
        if let Some(id) = self.selected.clone() {
            if let Some(msg) = self.store.message_mut(&id) {
                msg.from = Address::new(Some("Account Security"), "alerts@paypa1-secure.example");
                msg.subject = "Urgent: verify your account now".into();
                msg.body_text = "Dear customer,\n\nYour account will be closed today. Sign in at https://www.paypal.com/signin to verify, then open the attached invoice.\n\nSecurity Team".into();
                msg.body_html = Some("<p>Sign in at <a href=\"https://paypa1-secure.example/login\">www.paypal.com/signin</a></p>".into());
                msg.attachments = vec![Attachment {
                    filename: "invoice.pdf.exe".into(),
                    content_type: "application/octet-stream".into(),
                    size_bytes: 184_320,
                    data: Vec::new(),
                    mime_section: None,
                    transfer_encoding: None,
                }];
            }
            self.safety_expanded = Some(id);
            self.safety_cache.borrow_mut().take();
            self.status = "Screenshot demo: safety banner, no server contacted".into();
        }
    }

    /// Leap-25: run account autodiscovery in the
    /// background. HTTPS only, host-pinned, no credential
    /// is sent (see `autodiscovery`); the result fills the
    /// form fields and the user still reviews and saves.
    fn start_discovery(&mut self) {
        let Some(state) = &mut self.setup else { return };
        if self.discovery_rx.is_some() {
            return;
        }
        let email = state.form.email.trim().to_string();
        if let Err(e) = plan_discovery(&email) {
            state.form.errors = vec![e];
            return;
        }
        state.form.errors.clear();
        state.form.notice =
            "Finding settings (autoconfig / Autodiscover over HTTPS, then DNS SRV). Your password is not sent."
                .into();
        let (tx, rx) = channel();
        self.discovery_rx = Some(rx);
        std::thread::spawn(move || {
            let result = discover_account_settings_with_srv(
                &email,
                &HttpsJmapTransport,
                Some(&crabby_mail::srv::SystemSrvResolver::default()),
            );
            let _ = tx.send(result);
        });
    }

    fn poll_discovery(&mut self) -> bool {
        let Some(rx) = &self.discovery_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.discovery_rx = None;
                if let Some(state) = &mut self.setup {
                    match result {
                        Ok(found) => match state.form.apply_discovery(&found) {
                            Ok(notice) => self.status = notice,
                            Err(e) => {
                                state.form.errors = vec![e];
                            }
                        },
                        Err(e) => {
                            state.form.notice.clear();
                            state.form.errors = vec![e];
                        }
                    }
                }
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.discovery_rx = None;
                if let Some(state) = &mut self.setup {
                    state.form.errors = vec![
                        "Settings discovery stopped unexpectedly; enter servers manually.".into(),
                    ];
                }
                true
            }
        }
    }

    /// Screenshot-only autodiscovery seed (Leap-25): the
    /// account dialog with servers a discovery document
    /// would have filled. Render mode only; no server is
    /// contacted and the password field stays empty.
    fn seed_demo_autodiscovery(&mut self) {
        let mut form = AccountSetupForm::default();
        form.display_name = "Demo User".into();
        form.email = "demo@example.com".into();
        let found = DiscoveryResult {
            source: DiscoverySource::Autoconfig,
            source_url: "https://autoconfig.example.com/mail/config-v1.1.xml".into(),
            provider_id: "example.com".into(),
            provider_name: "Example Mail".into(),
            servers: vec![
                DiscoveredServer {
                    kind: DiscoveredKind::Imap,
                    host: "imap.example.com".into(),
                    port: 993,
                    tls: TlsMode::ImplicitTls,
                    auth: vec![DiscoveredAuth::Password],
                    username: "demo@example.com".into(),
                },
                DiscoveredServer {
                    kind: DiscoveredKind::Smtp,
                    host: "smtp.example.com".into(),
                    port: 587,
                    tls: TlsMode::StartTls,
                    auth: vec![DiscoveredAuth::Password],
                    username: "demo@example.com".into(),
                },
            ],
            warnings: vec![
                "POP3 server pop.example.com:995 offered; POP3 account setup is not wired yet, so it cannot be selected".into(),
            ],
        };
        let _ = form.apply_discovery(&found);
        self.setup = Some(SetupState {
            form,
            field: 1,
            remember_keychain: false,
        });
        self.status = "Screenshot demo: autodiscovery, no server contacted".into();
    }

    /// Leap-25: save the current search text as a smart
    /// folder. Name is the query itself (bounded); saving
    /// the same name replaces it. Cap is honest.
    fn save_current_search(&mut self) {
        let query = self.query.trim().to_string();
        if query.is_empty() {
            self.status =
                "Type a search first, then Save search keeps it as a smart folder.".into();
            return;
        }
        let name: String = query.chars().take(48).collect();
        if let Some(existing) = self
            .store
            .saved_searches
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(&name))
        {
            existing.query = SearchQuery {
                text: query.clone(),
                ..Default::default()
            };
            self.status = format!("Saved search \"{name}\" updated");
        } else if self.store.saved_searches.len() >= MAX_SAVED_SEARCHES {
            self.status = format!(
                "Saved-search limit reached ({MAX_SAVED_SEARCHES}); delete one in Smart folders first."
            );
            return;
        } else {
            self.store.saved_searches.push(SavedSearch::new(
                &name,
                SearchQuery {
                    text: query.clone(),
                    ..Default::default()
                },
            ));
            self.status = format!("Saved search \"{name}\" - open it from Smart folders");
        }
        self.save();
    }

    fn delete_saved_search(&mut self, name: &str) {
        if self.saved_search_delete_armed.as_deref() != Some(name) {
            self.saved_search_delete_armed = Some(name.to_string());
            self.status = format!("Delete saved search \"{name}\"? Click its x again to confirm.");
            return;
        }
        self.saved_search_delete_armed = None;
        self.store
            .saved_searches
            .retain(|s| !s.name.eq_ignore_ascii_case(name));
        if self
            .smart_filter
            .as_ref()
            .is_some_and(|f| f.name.eq_ignore_ascii_case(name))
        {
            self.smart_filter = None;
        }
        self.status = format!("Saved search \"{name}\" deleted");
        self.save();
    }

    /// Leap-25 attachment depth: save every stored
    /// attachment at once. Metadata-only parts are named
    /// as skipped (fetch them individually), never faked.
    fn save_all_attachments(&mut self) {
        let Some(msg) = self.selected_message().cloned() else {
            return;
        };
        let mut saved = 0usize;
        let mut skipped: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        for att in &msg.attachments {
            if att.has_data() {
                match Self::write_attachment_file(&att.filename, &att.data) {
                    Ok(_) => saved += 1,
                    Err(e) => failed.push(format!("{}: {e}", att.filename)),
                }
            } else {
                skipped.push(att.filename.clone());
            }
        }
        let total_bytes: u64 = msg.attachments.iter().map(|a| a.size_bytes).sum();
        self.status = format!(
            "Saved {saved} of {} attachment(s) ({}) to Downloads{}{}",
            msg.attachments.len(),
            Attachment::metadata("", "", total_bytes).size_label(),
            if skipped.is_empty() {
                String::new()
            } else {
                format!(
                    "; metadata-only skipped (click each to fetch): {}",
                    skipped.join(", ")
                )
            },
            if failed.is_empty() {
                String::new()
            } else {
                format!("; failed: {}", failed.join("; "))
            }
        );
    }

    /// Leap-25: open the rules manager on the first rule
    /// (or a blank draft when there are none).
    fn open_rules(&mut self) {
        let mut state = RulesState::blank();
        if let Some(rule) = self.store.rules.first().cloned() {
            state.load_rule(&rule, &self.store.folders);
        }
        self.rules = Some(state);
        self.smart_open = false;
    }

    fn rules_select(&mut self, index: usize) {
        if let Some(rule) = self.store.rules.get(index).cloned() {
            if let Some(state) = &mut self.rules {
                state.selected = index;
                state.page = index / 8;
                state.load_rule(&rule, &self.store.folders);
            }
        }
    }

    fn rules_new(&mut self) {
        if let Some(state) = &mut self.rules {
            let selected = state.selected;
            let page = state.page;
            *state = RulesState::blank();
            state.selected = selected;
            state.page = page;
            state.notice =
                "New rule: name it, pick a condition and an action, dry-run, then save.".into();
        }
    }

    fn rules_save(&mut self) {
        let Some(state) = &self.rules else { return };
        let name = state.name.trim().to_string();
        if name.is_empty() {
            if let Some(state) = &mut self.rules {
                state.notice = "Give the rule a name before saving.".into();
            }
            return;
        }
        let condition = match state.build_condition() {
            Ok(c) => c,
            Err(e) => {
                if let Some(state) = &mut self.rules {
                    state.notice = e;
                }
                return;
            }
        };
        let action = match state.build_action(&self.store, &self.account_id.clone()) {
            Ok(a) => a,
            Err(e) => {
                if let Some(state) = &mut self.rules {
                    state.notice = e;
                }
                return;
            }
        };
        let (editing_id, mode_any, stop, enabled) = (
            state.editing_id.clone(),
            state.mode_any,
            state.stop,
            state.enabled,
        );
        let mode = if mode_any {
            MatchMode::Any
        } else {
            MatchMode::All
        };
        match editing_id {
            Some(id) => {
                if let Some(rule) = self.store.rules.iter_mut().find(|r| r.id == id) {
                    rule.name = name.clone();
                    rule.mode = mode;
                    rule.stop_processing = stop;
                    rule.enabled = enabled;
                    if rule.conditions.is_empty() {
                        rule.conditions.push(condition);
                    } else {
                        rule.conditions[0] = condition;
                    }
                    if rule.actions.is_empty() {
                        rule.actions.push(action);
                    } else {
                        rule.actions[0] = action;
                    }
                }
                self.status = format!("Rule \"{name}\" saved - applies to new mail and Run rules");
            }
            None => {
                let id = format!("rule-{}-{}", now_unix(), self.store.rules.len() + 1);
                self.store.rules.push(Rule {
                    id: id.clone(),
                    name: name.clone(),
                    enabled,
                    mode,
                    conditions: vec![condition],
                    actions: vec![action],
                    stop_processing: stop,
                });
                if let Some(state) = &mut self.rules {
                    state.editing_id = Some(id);
                    state.selected = self.store.rules.len() - 1;
                    state.page = state.selected / 8;
                }
                self.status =
                    format!("Rule \"{name}\" created - applies to new mail and Run rules");
            }
        }
        if let Some(state) = &mut self.rules {
            state.notice =
                "Saved. Dry run shows what it would match; Run rules applies it to the Inbox."
                    .into();
            state.confirm_delete = false;
        }
        self.save();
    }

    fn rules_delete(&mut self) {
        let Some(state) = &mut self.rules else { return };
        if !state.confirm_delete {
            state.confirm_delete = true;
            state.notice = "Delete this rule? Click Confirm delete to remove it. Mail already filed is not moved back.".into();
            return;
        }
        let Some(id) = state.editing_id.clone() else {
            state.notice = "Nothing to delete: this draft was never saved.".into();
            state.confirm_delete = false;
            return;
        };
        let before = self.store.rules.len();
        self.store.rules.retain(|r| r.id != id);
        if self.store.rules.len() == before {
            state.notice = "That rule is already gone.".into();
            return;
        }
        self.status = "Rule deleted".into();
        self.save();
        let mut fresh = RulesState::blank();
        if let Some(rule) = self.store.rules.first().cloned() {
            fresh.load_rule(&rule, &self.store.folders);
        }
        fresh.notice = "Rule deleted.".into();
        self.rules = Some(fresh);
    }

    fn rules_page(&mut self, delta: i32) {
        let pages = self.store.rules.len().div_ceil(8).max(1);
        if let Some(state) = &mut self.rules {
            let next = (state.page as i32 + delta).clamp(0, pages as i32 - 1);
            state.page = next as usize;
            state.notice = format!("Rules page {} of {pages}.", state.page + 1);
        }
    }

    fn rules_move(&mut self, delta: i32) {
        let Some(state) = &self.rules else { return };
        let index = state.selected;
        let target = index as i32 + delta;
        if target < 0 || target as usize >= self.store.rules.len() {
            return;
        }
        self.store.rules.swap(index, target as usize);
        if let Some(state) = &mut self.rules {
            state.selected = target as usize;
            state.page = state.selected / 8;
            state.notice = "Order changed: rules run top to bottom.".into();
        }
        self.save();
    }

    /// Dry run the draft rule (as edited, enabled or not)
    /// across this account's mail: match count + sample
    /// subjects. Changes nothing.
    fn rules_dry_run(&mut self) {
        let Some(state) = &self.rules else { return };
        let condition = match state.build_condition() {
            Ok(c) => c,
            Err(e) => {
                if let Some(state) = &mut self.rules {
                    state.notice = e;
                }
                return;
            }
        };
        let probe = Rule {
            id: "dry-run".into(),
            name: state.name.clone(),
            enabled: true,
            mode: if state.mode_any {
                MatchMode::Any
            } else {
                MatchMode::All
            },
            conditions: vec![condition],
            actions: Vec::new(),
            stop_processing: false,
        };
        let account_id = self.account_id.clone();
        let matches: Vec<&Message> = self
            .store
            .messages
            .iter()
            .filter(|m| m.account_id == account_id && probe.matches(m))
            .collect();
        let mut lines = vec![format!(
            "Dry run: {} message(s) on this account match the first condition. Nothing was changed.",
            matches.len()
        )];
        for msg in matches.iter().take(4) {
            lines.push(format!("- {} ({})", msg.subject, msg.from.email));
        }
        if let Some(state) = &mut self.rules {
            state.dry_run = lines;
            state.notice.clear();
        }
    }

    /// Open the vacation reply dialog. JMAP accounts seed
    /// from the queued update when one exists, else the
    /// cached server value, else blank/unknown; then
    /// refresh from the server in the background when a
    /// credential is in hand. Non-JMAP accounts edit the
    /// local Sieve vacation config stored on this device.
    fn open_vacation(&mut self) {
        self.accounts_open = false;
        let account_id = self.account_id.clone();
        if self.account().is_none_or(|a| a.jmap.is_none()) {
            let notice = VacationForm::from_config(&self.store.vacation).summary(now_unix());
            self.vacation = Some(VacationState::from_local(&self.store.vacation, notice));
            return;
        }
        let pending = self
            .store
            .pending_vacation
            .iter()
            .find(|p| p.account_id == account_id)
            .cloned();
        let jmap = self.account().and_then(|a| a.jmap.clone());
        let (vacation, notice) = match (&pending, &jmap) {
            (Some(pending), _) => (
                pending.vacation.clone(),
                match &pending.last_error {
                    Some(error) => format!("Queued update not applied yet: {error}"),
                    None => "Queued update not applied yet; it pushes on the next sync.".into(),
                },
            ),
            (None, Some(jmap)) => match &jmap.vacation {
                Some(cached) => (
                    cached.clone(),
                    "Server value from the last sync; refreshing...".into(),
                ),
                None => (
                    JmapVacation::default(),
                    "Server value not fetched yet; refreshing...".into(),
                ),
            },
            (None, None) => (
                JmapVacation::default(),
                "Server value not fetched yet; refreshing...".into(),
            ),
        };
        self.vacation = Some(VacationState::from_vacation(&vacation, notice));
        if self.persist && jmap.is_some() && self.vault.has_credential() && !self.is_syncing() {
            let mut store = self.store.clone();
            let mut vault = std::mem::replace(&mut self.vault, SessionVault::empty());
            let (tx, rx) = channel();
            self.vacation_rx = Some(rx);
            std::thread::spawn(move || {
                let result =
                    perform_live_vacation_refresh(&mut store, &account_id, &mut vault, now_unix());
                let _ = tx.send((store, vault, result));
            });
        }
    }

    /// Collect a finished VacationResponse refresh. The
    /// cached server value updates; dialog fields reseed
    /// only when the user has not typed yet and no queued
    /// update is being shown.
    fn poll_vacation_refresh(&mut self) -> bool {
        let Some(rx) = &self.vacation_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok((store, vault, result)) => {
                self.vacation_rx = None;
                self.vault = vault;
                // Only the vacation cache travels back; the
                // rest of the store may have moved on.
                let account_id = self.account_id.clone();
                if let (Some(fresh), Some(current)) = (
                    store.account(&account_id).and_then(|a| a.jmap.clone()),
                    self.store
                        .accounts
                        .iter_mut()
                        .find(|a| a.id == account_id)
                        .and_then(|a| a.jmap.as_mut()),
                ) {
                    current.vacation = fresh.vacation;
                    current.vacation_state = fresh.vacation_state;
                    current.vacation_fetched_unix = fresh.vacation_fetched_unix;
                }
                let has_pending = self
                    .store
                    .pending_vacation
                    .iter()
                    .any(|p| p.account_id == account_id);
                if let Some(state) = &mut self.vacation {
                    match result {
                        Ok(server) => {
                            if !state.dirty && !has_pending {
                                *state = VacationState::from_vacation(
                                    &server,
                                    "Server value, just fetched.".into(),
                                );
                            } else if has_pending {
                                state.notice =
                                    "Queued update not applied yet; it pushes on the next sync."
                                        .into();
                            }
                        }
                        Err(e) => {
                            state.notice = format!("Could not fetch the server value: {e}");
                        }
                    }
                }
                self.save();
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.vacation_rx = None;
                true
            }
        }
    }

    /// Leap-24: queue the dialog's vacation reply for the
    /// next JMAP sync cycle and start that cycle when a
    /// credential is in hand. Never claims the server
    /// applied it; the sync outcome reports acceptance or
    /// the named conflict.
    fn save_vacation(&mut self) {
        let Some(state) = &self.vacation else {
            return;
        };
        if state.local {
            let form = VacationForm {
                enabled: state.enabled,
                subject: state.subject.clone(),
                message: state.body.clone(),
                from_date: state.from_date.clone(),
                until_date: state.to_date.clone(),
                days: state.days.clone(),
                addresses: state.addresses.clone(),
            };
            match form.to_config() {
                Ok(config) => {
                    self.store.vacation = config;
                    self.save();
                    self.vacation = None;
                    self.status = form.summary(now_unix());
                }
                Err(problem) => {
                    if let Some(state) = &mut self.vacation {
                        state.notice = problem;
                    }
                }
            }
            return;
        }
        let from_date = match vacation_date_to_utc(&state.from_date) {
            Ok(v) => v,
            Err(e) => {
                if let Some(state) = &mut self.vacation {
                    state.notice = e;
                }
                return;
            }
        };
        let to_date = match vacation_date_to_utc(&state.to_date) {
            Ok(v) => v,
            Err(e) => {
                if let Some(state) = &mut self.vacation {
                    state.notice = e;
                }
                return;
            }
        };
        if state.enabled && state.body.trim().is_empty() {
            if let Some(state) = &mut self.vacation {
                state.notice =
                    "Write the reply message before turning the vacation reply on.".into();
            }
            return;
        }
        if let (Some(from), Some(to)) = (&from_date, &to_date) {
            if to <= from {
                if let Some(state) = &mut self.vacation {
                    state.notice = "The until date must be after the from date.".into();
                }
                return;
            }
        }
        let vacation = JmapVacation {
            enabled: state.enabled,
            from_date,
            to_date,
            subject: {
                let subject = state.subject.trim().to_string();
                (!subject.is_empty()).then_some(subject)
            },
            text_body: {
                let body = state.body.clone();
                (!body.trim().is_empty()).then_some(body)
            },
            html_body: None,
        };
        let account_id = self.account_id.clone();
        self.store
            .queue_vacation_response(&account_id, vacation, now_unix());
        self.save();
        self.vacation = None;
        self.status =
            "Vacation reply queued - it applies when the server accepts it on sync.".into();
        if self.persist && self.vault.has_credential() && !self.is_syncing() {
            self.start_sync_inner(false);
        }
    }

    /// Screenshot-only vacation dialog seed (Leap-24): the
    /// demo account becomes a JMAP account with a cached
    /// enabled vacation reply. Render mode only; nothing
    /// is contacted.
    fn seed_demo_vacation(&mut self) {
        let account_id = self.account_id.clone();
        if let Some(acc) = self.store.accounts.iter_mut().find(|a| a.id == account_id) {
            let mut config = JmapAccountConfig::new(
                "https://example.com/.well-known/jmap",
                "demo@example.com",
                JmapAuthMode::Bearer,
            );
            config.vacation = Some(JmapVacation {
                enabled: true,
                from_date: Some("2026-12-20T00:00:00Z".into()),
                to_date: Some("2027-01-03T00:00:00Z".into()),
                subject: Some("Out of office".into()),
                text_body: Some(
                    "Thanks for your message. I am away until January 3 and will reply when I return."
                        .into(),
                ),
                html_body: None,
            });
            config.vacation_fetched_unix = Some(now_unix() - 300);
            acc.jmap = Some(config);
            acc.sync_state = SyncState::Connected;
        }
        self.open_vacation();
        if let Some(state) = &mut self.vacation {
            state.notice = "Server value from the last sync (screenshot demo).".into();
        }
        self.status = "Screenshot demo: vacation reply, no server contacted".into();
    }

    fn open_setup(&mut self) {
        self.accounts_open = false;
        self.setup_new_account = false;
        let mut form = AccountSetupForm::from_account(self.account());
        if let Some(err) = &self.session.last_error {
            form.notice = err.clone();
        }
        self.setup = Some(SetupState {
            form,
            field: 1,
            remember_keychain: matches!(
                self.vault.kind(),
                CredentialSourceKind::Keychain | CredentialSourceKind::OAuth
            ),
        });
        self.search_focused = false;
    }

    fn open_demo_setup(&mut self) {
        self.setup = Some(SetupState {
            form: AccountSetupForm::demo(),
            field: 8,
            remember_keychain: false,
        });
        // Matches the masked demo password in the form; this is
        // an obvious fake and render mode never contacts a server.
        self.vault.set_session("demo-app-password".into());
    }

    /// Save the setup form into the store + session vault. The
    /// password never reaches the JSON store; saving alone does
    /// not claim Connected.
    fn save_setup(&mut self, sync_after: bool) {
        let existing = self.account_id.clone();
        let is_new = self.setup_new_account;
        let previous_email = if is_new {
            None
        } else {
            self.account().map(|a| a.email.clone())
        };
        let Some(state) = &mut self.setup else {
            return;
        };
        let remember_keychain = state.remember_keychain;
        match state.form.apply(
            &mut self.store,
            if is_new { None } else { Some(&existing) },
            !is_new && self.vault.has_credential(),
        ) {
            Ok((account_id, secret)) => {
                self.account_id = account_id;
                self.store.set_active_account(&self.account_id.clone());
                self.setup_new_account = false;
                if let Some(password) = secret {
                    // Straight into the session vault; the form
                    // copy was already cleared by apply().
                    self.vault.set_session(password);
                }
                let mut keychain_note = String::new();
                if self.persist {
                    let email = self.account().map(|a| a.email.clone()).unwrap_or_default();
                    // Email changed: the old address's stored
                    // credential must not linger.
                    if let Some(prev) = &previous_email {
                        if !prev.eq_ignore_ascii_case(&email) {
                            let _ = SessionVault::forget_all_in_keychain(
                                &SystemSecretStore::new(),
                                prev,
                            );
                        }
                    }
                    if remember_keychain && !self.vault.has_credential() {
                        keychain_note =
                            " - nothing to remember yet (enter a password first)".into();
                    } else {
                        // Opting out deletes previously stored
                        // entries; it used to leave them for the
                        // next launch to silently load.
                        match self.vault.apply_keychain_choice(
                            &SystemSecretStore::new(),
                            &email,
                            remember_keychain,
                        ) {
                            Ok(note) => keychain_note = note,
                            Err(e) => {
                                keychain_note = if remember_keychain {
                                    format!(" - keychain unavailable, session only ({e})")
                                } else {
                                    format!(" - could not remove keychain entry ({e})")
                                };
                            }
                        }
                    }
                }
                self.setup = None;
                self.folder_id = self
                    .store
                    .system_folder(&self.account_id, FolderKind::Inbox)
                    .map(|f| f.id.clone())
                    .unwrap_or_default();
                self.selected = self
                    .store
                    .folder_messages(&self.folder_id)
                    .first()
                    .map(|m| m.id.clone());
                self.session.phase = SyncPhase::Ready;
                self.session.last_error = None;
                self.refresh_session();
                self.save();
                self.status = format!(
                    "Account saved - {}{} - not synced yet",
                    self.vault.kind().label(),
                    keychain_note
                );
                if sync_after {
                    self.start_sync();
                }
            }
            Err(errors) => {
                self.status = format!("Account not saved: {}", errors.join(" "));
            }
        }
    }

    /// Start one IMAP sync + SMTP outbox cycle on a background
    /// thread. Manual sync also requeues failed entries.
    /// Returns false (with the reason in status, opening setup
    /// when that is the fix) when a cycle cannot start.
    fn start_sync(&mut self) -> bool {
        self.start_sync_inner(true)
    }

    fn start_sync_inner(&mut self, requeue_failed: bool) -> bool {
        if self.is_syncing() {
            self.status = if self.refetch_rx.is_some() {
                "Fetching attachment from the server - sync waits until it finishes...".into()
            } else {
                "Sync already running...".into()
            };
            return false;
        }
        if requeue_failed {
            for entry in self
                .store
                .outbox_queue
                .iter_mut()
                .filter(|q| q.account_id == self.account_id && q.state == QueueState::Failed)
            {
                entry.requeue(now_unix());
            }
        }
        let account_id = self.account_id.clone();
        if let Err(err) = self.session.begin(
            &self.store,
            &account_id,
            self.vault.has_credential(),
            now_unix(),
        ) {
            self.status = err;
            self.open_setup();
            return false;
        }
        self.status = "Syncing...".into();
        // Leap-24: JMAP initial-sync paging progress +
        // cancel. The worker reports each page; the footer
        // Cancel button flips the flag and paging stops
        // honestly (state unadvanced, resume next sync).
        let (progress_tx, progress_rx) = channel::<String>();
        self.sync_progress_rx = Some(progress_rx);
        let cancel = Arc::new(AtomicBool::new(false));
        self.sync_cancel = Some(cancel.clone());
        let mut store = self.store.clone();
        // The vault travels to the worker (OAuth refresh happens
        // there, off the UI thread) and comes back with the
        // outcome. Input is paused while syncing, so the empty
        // placeholder vault is never used.
        let mut vault = std::mem::replace(&mut self.vault, SessionVault::empty());
        let (tx, rx) = channel();
        self.sync_rx = Some(rx);
        std::thread::spawn(move || {
            let outcome = perform_live_cycle_with_progress(
                &mut store,
                &account_id,
                &mut vault,
                now_unix(),
                &mut |progress| {
                    let line = match progress.total {
                        Some(total) => format!(
                            "Syncing {}: {} of {} messages...",
                            progress.mailbox_name, progress.fetched, total
                        ),
                        None => format!(
                            "Syncing {}: {} messages...",
                            progress.mailbox_name, progress.fetched
                        ),
                    };
                    let _ = progress_tx.send(line);
                    !cancel.load(Ordering::Relaxed)
                },
            );
            let _ = tx.send((store, outcome, vault));
        });
        true
    }

    /// Collect a finished background cycle, if any. While a
    /// cycle runs, mutating input is ignored (see click/key
    /// handlers) so replacing the store cannot lose edits.
    fn poll_sync(&mut self) -> bool {
        // Leap-24: surface the latest paging progress line.
        let mut progress_changed = false;
        if let Some(rx) = &self.sync_progress_rx {
            while let Ok(line) = rx.try_recv() {
                self.status = line;
                progress_changed = true;
            }
        }
        let Some(rx) = &self.sync_rx else {
            return progress_changed;
        };
        match rx.try_recv() {
            Ok((store, outcome, vault)) => {
                self.sync_rx = None;
                self.sync_progress_rx = None;
                self.sync_cancel = None;
                self.store = store;
                self.vault = vault;
                if self.store.folder(&self.folder_id).is_none() {
                    self.folder_id = self
                        .store
                        .system_folder(&self.account_id, FolderKind::Inbox)
                        .map(|f| f.id.clone())
                        .unwrap_or_default();
                }
                if self
                    .selected
                    .as_ref()
                    .is_some_and(|id| self.store.message(id).is_none())
                {
                    self.selected = self
                        .store
                        .folder_messages(&self.folder_id)
                        .first()
                        .map(|m| m.id.clone());
                }
                // Leap-16: harvest Autocrypt peer keys from
                // newly received mail (stored header fields).
                // Imported keys are unverified; failures are
                // reported, never silently trusted.
                let harvested = harvest_store_watermarked(
                    &self.store.messages,
                    &mut self.keyring,
                    &mut self.autocrypt_peers,
                    &mut self.harvest_watermark,
                    now_unix().max(0) as u32,
                );
                let imported = harvested
                    .iter()
                    .filter(|h| h.action == HarvestAction::Imported)
                    .count();
                if self.persist && !harvested.is_empty() {
                    let _ = save_keyring(&self.keyring);
                    save_autocrypt_peers(&self.autocrypt_peers);
                    save_harvest_watermark(&self.harvest_watermark);
                }
                let account_id = self.account_id.clone();
                self.session
                    .finish(&self.store, &account_id, &outcome, now_unix());
                self.status = self.session.status_line(now_unix());
                // Local vacation reply: sync just landed new
                // mail, so run the stored trigger for this
                // account. Replies queue to the Outbox (the
                // next cycle sends them); the ledger keeps
                // re-runs from double-replying. JMAP accounts
                // use the server VacationResponse instead.
                if outcome.error.is_none()
                    && self.account().is_none_or(|a| a.jmap.is_none())
                    && self.store.vacation.enabled
                {
                    let report = self
                        .store
                        .run_local_vacation_trigger(&account_id, now_unix());
                    if !report.queued.is_empty() {
                        self.status = format!(
                            "{}; vacation reply queued to Outbox for {} sender(s)",
                            self.status,
                            report.queued.len()
                        );
                    }
                }
                if imported > 0 {
                    self.status = format!(
                        "{}; harvested {imported} Autocrypt peer key(s) (unverified)",
                        self.status
                    );
                }
                self.save();
                if outcome.error.is_none() {
                    self.spawn_idle_watcher();
                }
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => progress_changed,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.sync_rx = None;
                self.sync_progress_rx = None;
                self.sync_cancel = None;
                self.session.phase = SyncPhase::Failed;
                self.session.last_error =
                    Some("Sync worker stopped unexpectedly; mail stays queued.".into());
                self.status = self.session.status_line(now_unix());
                true
            }
        }
    }

    /// Leap-24: (Re)start the JMAP EventSource watcher.
    /// Discovers the session, opens its declared
    /// eventSourceUrl, and asks for a resync on
    /// Email/Mailbox StateChanges. A session without a
    /// usable event source falls back to labeled 5-minute
    /// polling; stream failures reconnect with backoff
    /// while polling covers the gap. Render/demo mode
    /// never opens a watcher.
    fn spawn_jmap_watcher(&mut self) {
        if !self.persist {
            return;
        }
        let Some(config) = self.account().and_then(|a| a.jmap.clone()) else {
            return;
        };
        let Some(auth) = self.vault.auth_credential() else {
            return;
        };
        let jmap_auth = jmap_auth_for(&config, &auth);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (tx, rx) = channel::<&'static str>();
        self.idle_stop = Some(stop);
        self.idle_rx = Some(rx);
        self.idle_label = "Watching for new mail (JMAP push)".into();
        std::thread::spawn(move || {
            let mut watch = IdleWatch::default();
            while !stop_thread.load(Ordering::Relaxed) {
                let tx_round = tx.clone();
                let outcome = run_jmap_event_watch(
                    &HttpsJmapTransport,
                    &HttpsJmapEventTransport,
                    jmap_auth.clone(),
                    &config.session_url,
                    &stop_thread,
                    &mut move || {
                        let _ = tx_round.send("jmap-watching");
                    },
                );
                match outcome {
                    JmapWatchOutcome::Resync => {
                        let _ = tx.send("jmap-resync");
                        return;
                    }
                    JmapWatchOutcome::Unsupported(_) => {
                        let _ = tx.send("jmap-unsupported");
                        return;
                    }
                    JmapWatchOutcome::Stopped => return,
                    JmapWatchOutcome::Failed(_) => {
                        let delay = match watch.on_failure("jmap event source lost") {
                            IdleAction::Reconnect { delay_secs } => delay_secs,
                            _ => 30,
                        };
                        let _ = tx.send("jmap-backoff");
                        let mut slept = 0;
                        while slept < delay && !stop_thread.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_secs(1));
                            slept += 1;
                        }
                    }
                }
            }
        });
    }

    /// (Re)start the IDLE watcher on its own IMAP connection.
    /// One login, then persistent IDLE rounds (DONE + re-IDLE)
    /// until new mail, failure (exponential-backoff reconnect),
    /// or stop. A server without IDLE falls back to labeled
    /// 5-minute polling. Render/demo mode (persist=false) never
    /// opens a watcher.
    fn spawn_idle_watcher(&mut self) {
        if !self.persist {
            return;
        }
        if let Some(stop) = &self.idle_stop {
            stop.store(true, Ordering::Relaxed);
        }
        // Leap-24: JMAP accounts watch the session event
        // source instead of IMAP IDLE, with the same labeled
        // polling fallback when push is not supportable.
        if self.account().is_some_and(|a| a.jmap.is_some()) {
            self.spawn_jmap_watcher();
            return;
        }
        let Some(config) = self.account().and_then(|a| a.imap.clone()) else {
            return;
        };
        let Some(auth) = self.vault.auth_credential() else {
            return;
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (tx, rx) = channel::<&'static str>();
        self.idle_stop = Some(stop);
        self.idle_rx = Some(rx);
        self.idle_label = "Watching for new mail (IDLE)".into();
        std::thread::spawn(move || {
            let mut watch = IdleWatch::default();
            while !stop_thread.load(Ordering::Relaxed) {
                let attempt = (|| -> Result<IdleSessionOutcome, MailError> {
                    let mut client = ImapClient::connect(&config)?;
                    // An expired OAuth token surfaces here as
                    // AuthFailed; the main thread then runs a
                    // sync cycle, which refreshes the token and
                    // respawns this watcher with the new one.
                    auth.authenticate_imap(&mut client, &config.username)?;
                    let tx_round = tx.clone();
                    let outcome = run_idle_session(
                        &mut client,
                        "INBOX",
                        Duration::from_secs(60),
                        None,
                        &stop_thread,
                        &mut move || {
                            let _ = tx_round.send("watching");
                        },
                    );
                    let _ = client.logout();
                    Ok(outcome)
                })();
                match attempt {
                    Ok(IdleSessionOutcome::Resync(_)) => {
                        let _ = tx.send("resync");
                        return;
                    }
                    Ok(IdleSessionOutcome::Unsupported) => {
                        let _ = tx.send("unsupported");
                        return;
                    }
                    Ok(IdleSessionOutcome::Stopped) => return,
                    Err(MailError::AuthFailed(_)) => {
                        let _ = tx.send("auth-expired");
                        return;
                    }
                    Ok(IdleSessionOutcome::Failed(_)) | Err(_) => {
                        let delay = match watch.on_failure("idle connection lost") {
                            IdleAction::Reconnect { delay_secs } => delay_secs,
                            _ => 30,
                        };
                        let _ = tx.send("backoff");
                        // Interruptible backoff sleep.
                        let mut slept = 0;
                        while slept < delay && !stop_thread.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_secs(1));
                            slept += 1;
                        }
                    }
                }
            }
        });
    }

    /// Start OAuth provider sign-in from the account dialog.
    /// Only completes when a client id is configured for the
    /// provider guessed from the email; otherwise the dialog
    /// says exactly what is missing instead of faking a flow.
    fn start_oauth_sign_in(&mut self, scope_set: oauth::ScopeSet) {
        let Some(state) = &mut self.setup else {
            return;
        };
        if !self.persist {
            state.form.notice = "Screenshot demo values - no real account is contacted.".into();
            return;
        }
        let email = state.form.email.trim().to_string();
        let display_name = state.form.display_name.trim().to_string();
        let Some(provider) = oauth::provider_for_email(&email) else {
            state.form.errors = vec![
                "OAuth sign-in is available for Gmail, Outlook/Microsoft 365 and Yahoo                  addresses; use a password/app password for other servers."
                    .into(),
            ];
            return;
        };
        let plan = match oauth::sign_in_plan(&provider, scope_set) {
            Ok(plan) => plan,
            Err(e) => {
                state.form.errors = vec![e];
                return;
            }
        };
        let Some(client_id) = oauth::client_id_from_env(&provider) else {
            state.form.errors.clear();
            state.form.notice = format!(
                "{} sign-in needs a registered OAuth client id: set {} and reopen                  this dialog. Crabby has no embedded client id yet, so the button                  cannot complete without one.",
                provider.name,
                oauth::client_id_env_name(&provider)
            );
            return;
        };
        state.form.errors.clear();
        state.form.notice = format!(
            "Opening your browser for {} sign-in ({}); waiting for the redirect... {}",
            provider.name,
            scope_set.label(),
            plan.notice
        );
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_thread = cancel.clone();
        let (tx, rx) = channel::<OAuthResult>();
        self.oauth_rx = Some(rx);
        self.oauth_cancel = Some(cancel);
        std::thread::spawn(move || {
            let result = complete_oauth_sign_in_for_scopes(
                provider,
                scope_set,
                client_id.clone(),
                Some(&email),
                &|url| {
                    platform::shell::open_url(url)
                        .map_err(|e| format!("opening the system browser: {e}"))
                },
                &oauth::HttpsTokenEndpoint,
                &cancel_thread,
                now_unix(),
            )
            .map(|tokens| (provider, email, display_name, tokens, client_id, scope_set));
            let _ = tx.send(result);
        });
    }

    /// Collect a finished OAuth sign-in, if any.
    fn poll_oauth(&mut self) -> bool {
        let Some(rx) = &self.oauth_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(Ok((provider, email, display_name, tokens, client_id, scope_set))) => {
                self.oauth_rx = None;
                self.oauth_cancel = None;
                let existing = self.account_id.clone();
                let is_new = self.setup_new_account;
                let previous_email = if is_new {
                    None
                } else {
                    self.account().map(|a| a.email.clone())
                };
                let remember_keychain = self
                    .setup
                    .as_ref()
                    .map(|state| state.remember_keychain)
                    .unwrap_or(false);
                match apply_oauth_account(
                    &mut self.store,
                    if is_new { None } else { Some(&existing) },
                    &provider,
                    &email,
                    &display_name,
                ) {
                    Ok(account_id) => {
                        self.account_id = account_id;
                        self.store.set_active_account(&self.account_id.clone());
                        self.setup_new_account = false;
                        self.vault.set_oauth(provider, client_id, tokens, false);
                        // Only store the refresh token when the
                        // user opted in; this used to always
                        // write it to the keychain.
                        let note = if self.persist {
                            if let Some(prev) = &previous_email {
                                if !prev.eq_ignore_ascii_case(&email) {
                                    let _ = SessionVault::forget_all_in_keychain(
                                        &SystemSecretStore::new(),
                                        prev,
                                    );
                                }
                            }
                            match self.vault.apply_keychain_choice(
                                &SystemSecretStore::new(),
                                &email,
                                remember_keychain,
                            ) {
                                Ok(note) if !note.is_empty() => note,
                                Ok(_) => " - sign-in held for this session only".to_string(),
                                Err(e) => format!(
                                    " - keychain unavailable, sign-in held for this session ({e})"
                                ),
                            }
                        } else {
                            String::new()
                        };
                        self.setup = None;
                        self.folder_id = self
                            .store
                            .system_folder(&self.account_id, FolderKind::Inbox)
                            .map(|f| f.id.clone())
                            .unwrap_or_default();
                        self.session.phase = SyncPhase::Ready;
                        self.session.last_error = None;
                        self.refresh_session();
                        self.save();
                        self.status = format!(
                            "Signed in with {} ({}){} - syncing to verify",
                            provider.name,
                            scope_set.label(),
                            note
                        );
                        self.start_sync();
                    }
                    Err(e) => {
                        self.status = format!("OAuth sign-in not saved: {e}");
                    }
                }
                true
            }
            Ok(Err(e)) => {
                self.oauth_rx = None;
                self.oauth_cancel = None;
                if let Some(state) = &mut self.setup {
                    state.form.notice = e.clone();
                }
                self.status = e;
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.oauth_rx = None;
                self.oauth_cancel = None;
                true
            }
        }
    }

    /// Collect IDLE notices; returns true when the UI changed.
    fn poll_idle(&mut self) -> bool {
        let mut changed = false;
        let notices: Vec<&'static str> = match &self.idle_rx {
            Some(rx) => std::iter::from_fn(|| rx.try_recv().ok()).collect(),
            None => Vec::new(),
        };
        {
            for notice in notices {
                changed = true;
                match notice {
                    "resync" => {
                        self.idle_label = "New mail arrived (IDLE)".into();
                        if !self.is_syncing() {
                            self.start_sync_inner(false);
                        }
                    }
                    "unsupported" => {
                        self.idle_label = "Server has no IDLE; polling every 5 min".into();
                        self.next_poll_unix = Some(now_unix() + POLL_FALLBACK_SECS);
                    }
                    "jmap-resync" => {
                        self.idle_label = "New mail arrived (JMAP push)".into();
                        if !self.is_syncing() {
                            self.start_sync_inner(false);
                        }
                    }
                    "jmap-unsupported" => {
                        self.idle_label = "Server offers no JMAP push; polling every 5 min".into();
                        self.next_poll_unix = Some(now_unix() + POLL_FALLBACK_SECS);
                    }
                    "jmap-backoff" => {
                        self.idle_label = "JMAP push reconnecting; polling meanwhile".into();
                        if self.next_poll_unix.is_none() {
                            self.next_poll_unix = Some(now_unix() + POLL_FALLBACK_SECS);
                        }
                    }
                    "jmap-watching" => {
                        self.idle_label = "Watching for new mail (JMAP push)".into();
                        self.next_poll_unix = None;
                    }
                    "backoff" => {
                        self.idle_label = "IDLE reconnecting".into();
                    }
                    "auth-expired" => {
                        // Token expired mid-watch: a sync cycle
                        // refreshes it (OAuth) and respawns the
                        // watcher; password auth will surface
                        // the real error in the cycle status.
                        self.idle_label = "Sign-in expired - refreshing".into();
                        if !self.is_syncing() {
                            self.start_sync_inner(false);
                        }
                    }
                    _ => {
                        self.idle_label = "Watching for new mail (IDLE)".into();
                    }
                }
            }
        }
        if let Some(due) = self.next_poll_unix {
            if now_unix() >= due && !self.is_syncing() {
                self.next_poll_unix = Some(now_unix() + POLL_FALLBACK_SECS);
                self.start_sync_inner(false);
                changed = true;
            }
        }
        changed
    }

    fn save(&self) {
        if self.persist {
            let path = store_path_in(&app_data_dir());
            if let Err(e) = self.store.save_to_path(&path) {
                eprintln!("crabby-mail: could not save store: {e}");
            }
        }
    }

    fn account(&self) -> Option<&Account> {
        self.store.account(&self.account_id)
    }

    fn t(&self, key: &'static str) -> &'static str {
        tr(self.locale, key)
    }

    /// Switch the shown account: stop the IDLE watcher, drop
    /// the previous account's credential, load this account's
    /// keychain credential when opted in, reset folder /
    /// selection / filters, persist as the active account.
    /// The previous account's mail, queue and pending changes
    /// stay in the store untouched.
    fn switch_account(&mut self, account_id: &str) {
        self.accounts_open = false;
        if self.is_syncing() {
            // The sync worker holds a store clone + the old
            // account's vault; switching now would be undone
            // (or worse, mixed) when it lands.
            self.status = "Sync in progress - switch accounts when it finishes".into();
            return;
        }
        if account_id == self.account_id {
            return;
        }
        if self.store.account(account_id).is_none() {
            self.status = "That account no longer exists".into();
            return;
        }
        if let Some(stop) = &self.idle_stop {
            stop.store(true, Ordering::Relaxed);
        }
        self.idle_stop = None;
        self.idle_rx = None;
        self.idle_label = String::new();
        self.next_poll_unix = None;
        self.account_id = account_id.to_string();
        self.store.set_active_account(account_id);
        self.vault = SessionVault::empty();
        if self.persist {
            if let Some(account) = self.account().cloned() {
                if account_is_configured(Some(&account)) {
                    let client_id = match &account.auth_method {
                        AuthMethod::OAuth(provider_id) => oauth::provider_by_id(provider_id)
                            .and_then(|p| oauth::client_id_from_env(&p)),
                        AuthMethod::Password => None,
                    };
                    let _ = self.vault.load_from_keychain(
                        &SystemSecretStore::new(),
                        &account,
                        client_id,
                    );
                }
            }
        }
        self.folder_id = self
            .store
            .system_folder(&self.account_id, FolderKind::Inbox)
            .map(|f| f.id.clone())
            .unwrap_or_default();
        self.smart_filter = None;
        self.filter = Filter::All;
        self.query.clear();
        self.search_focused = false;
        self.confirm_delete = None;
        self.selected = self.visible_ids().first().cloned();
        self.session = SyncSession::default();
        self.refresh_session();
        self.save();
        let label = self
            .account()
            .map(|a| format!("{} <{}>", a.display_name, a.email))
            .unwrap_or_default();
        self.status = format!("Switched to {label} - {}", self.vault.kind().label());
    }

    /// Open setup for a brand-new account (the current account
    /// and its mail stay put).
    fn open_add_account(&mut self) {
        self.accounts_open = false;
        self.setup_new_account = true;
        self.setup = Some(SetupState {
            form: AccountSetupForm::default(),
            field: 0,
            remember_keychain: false,
        });
        self.search_focused = false;
    }

    fn export_selected_eml(&mut self) {
        let Some(msg) = self.selected_message().cloned() else {
            self.status = "Select a message to export first".into();
            return;
        };
        let stem: String = msg
            .subject_display()
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(48)
            .collect();
        let name = if stem.is_empty() {
            "message.eml".to_string()
        } else {
            format!("{stem}.eml")
        };
        match Self::write_attachment_file(&name, message_to_eml(&msg).as_bytes()) {
            Ok(path) => {
                self.status = format!("Exported .eml to {}", path.display());
            }
            Err(e) => self.status = format!("Export failed: {e}"),
        }
    }

    fn export_folder_mbox(&mut self) {
        let folder_name = self
            .store
            .folder(&self.folder_id)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| "folder".into());
        let count = self.store.folder_messages(&self.folder_id).len();
        let mbox = self.store.export_folder_mbox(&self.folder_id);
        match Self::write_attachment_file(&format!("{folder_name}.mbox"), mbox.as_bytes()) {
            Ok(path) => {
                self.status = format!("Exported {count} message(s) as mbox to {}", path.display());
            }
            Err(e) => self.status = format!("Export failed: {e}"),
        }
    }

    /// Import the .eml/mbox file named in the smart panel into
    /// the current folder. Local file only; duplicates by
    /// Message-ID are skipped and reported.
    fn import_from_path(&mut self) {
        if self.is_syncing() {
            self.status = "Sync in progress - import when it finishes".into();
            return;
        }
        let path = self.import_path.trim().to_string();
        if path.is_empty() {
            self.status = "Type a .eml or mbox file path to import".into();
            return;
        }
        // Size-check before reading: reading first would
        // allocate the whole hostile file before the cap in
        // import_mail_text ever runs. The bounded take also
        // covers a file that grows between stat and read.
        match std::fs::metadata(&path) {
            Ok(meta) if meta.len() > MAX_IMPORT_BYTES as u64 => {
                self.status = format!(
                    "Import refused: file is {} bytes, limit is {MAX_IMPORT_BYTES}",
                    meta.len()
                );
                return;
            }
            Ok(_) => {}
            Err(e) => {
                self.status = format!("Import failed: cannot read {path}: {e}");
                return;
            }
        }
        let text = match std::fs::File::open(&path).and_then(|f| {
            use std::io::Read;
            let mut bytes = Vec::new();
            f.take(MAX_IMPORT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes)
        }) {
            Ok(bytes) if bytes.len() > MAX_IMPORT_BYTES => {
                self.status = format!("Import refused: file is over {MAX_IMPORT_BYTES} bytes");
                return;
            }
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                self.status = format!("Import failed: cannot read {path}: {e}");
                return;
            }
        };
        let account_id = self.account_id.clone();
        let folder_id = self.folder_id.clone();
        match self
            .store
            .import_mail_text(&account_id, &folder_id, &text, now_unix())
        {
            Ok(report) => {
                self.smart_open = false;
                self.import_focused = false;
                self.selected = self.visible_ids().first().cloned();
                self.status = format!(
                    "Imported {} message(s), {} duplicate(s) skipped, {} unparseable",
                    report.imported, report.skipped_duplicates, report.skipped_unparseable
                );
                self.save();
            }
            Err(e) => self.status = format!("Import failed: {e}"),
        }
    }

    /// Unsubscribe from the selected message's list. A mailto
    /// target opens a prefilled compose draft (the user queues
    /// it); an https link is shown, never fetched - no
    /// tracking-pixel behaviour, one-click POST included.
    fn unsubscribe_selected(&mut self) {
        let Some(msg) = self.selected_message().cloned() else {
            return;
        };
        let actions = unsubscribe_actions(&msg);
        for action in &actions {
            if let UnsubscribeAction::Mailto { address, subject } = action {
                let mut draft = ComposeDraft::new(
                    &format!("unsubscribe-{}", now_unix()),
                    &self.account_id,
                    now_unix(),
                );
                draft.to = vec![address.clone()];
                draft.subject = subject.clone();
                draft.body = "Please unsubscribe this address from the list.\n".into();
                self.open_compose(draft, 4);
                self.status = "Unsubscribe draft ready - review it, then Queue to send".into();
                return;
            }
        }
        for action in &actions {
            if let UnsubscribeAction::Https { url, one_click } = action {
                self.status = if *one_click {
                    format!(
                        "One-click unsubscribe link (not fetched automatically): {url} - open it in the browser to confirm"
                    )
                } else {
                    format!(
                        "Unsubscribe link (not fetched automatically): {url} - open it in the browser to confirm"
                    )
                };
                return;
            }
        }
        self.status = "This message has no List-Unsubscribe header".into();
    }

    /// RSVP to the selected message's calendar invite: opens a
    /// compose draft carrying the METHOD:REPLY calendar part.
    fn rsvp_selected(&mut self, rsvp: Rsvp) {
        let Some(msg) = self.selected_message().cloned() else {
            return;
        };
        let Some(invite) = message_invite(&msg) else {
            self.status = "This message has no calendar invite".into();
            return;
        };
        let attendee = self.from_address();
        let draft = rsvp_draft(
            &invite,
            &msg,
            &attendee,
            rsvp,
            &format!("rsvp-{}", now_unix()),
            now_unix(),
        );
        self.open_compose(draft, 4);
        self.status = format!(
            "RSVP draft ready ({}) - review it, then Queue to send",
            rsvp.label()
        );
    }

    /// Folders in display order: Inbox, custom, Sent, Drafts,
    /// Outbox, Archive, Spam, Trash.
    fn display_folders(&self) -> Vec<&Folder> {
        let rank = |f: &Folder| match f.kind {
            FolderKind::Inbox => 0,
            FolderKind::Custom => 1,
            FolderKind::Sent => 2,
            FolderKind::Drafts => 3,
            FolderKind::Outbox => 4,
            FolderKind::Archive => 5,
            FolderKind::Spam => 6,
            FolderKind::Trash => 7,
        };
        let mut folders = self.store.account_folders(&self.account_id);
        folders.sort_by_key(|f| rank(f));
        folders
    }

    fn visible_ids(&self) -> Vec<String> {
        let now = now_unix();
        let base: Vec<&Message> = match &self.smart_filter {
            Some(search) => search.results_at(&self.store, now),
            None => self.store.search(&SearchQuery {
                folder_id: Some(self.folder_id.clone()),
                ..SearchQuery::default()
            }),
        };
        let query = self.query.trim().to_string();
        // Leap-25 search depth: operator queries
        // (from:/subject:/has:attachment/before:/-label:/
        // "phrase"/OR) run through the inverted index and
        // rank by relevance; plain words keep the substring
        // behaviour. A malformed operator query falls back
        // to plain words instead of showing nothing.
        let operator_query = query.contains(':')
            || query.contains('"')
            || query
                .split_whitespace()
                .any(|t| t == "OR" || t.starts_with('-'));
        let ranked: Option<Vec<String>> = if operator_query && !query.is_empty() {
            let base_ids: std::collections::HashSet<&str> =
                base.iter().map(|m| m.id.as_str()).collect();
            let index = SearchIndex::build(&base.iter().map(|m| (*m).clone()).collect::<Vec<_>>());
            index.search_text(&query, 1000).ok().map(|hits| {
                hits.into_iter()
                    .map(|hit| hit.message_id)
                    .filter(|id| base_ids.contains(id.as_str()))
                    .collect()
            })
        } else {
            None
        };
        if let Some(ids) = ranked {
            let by_id: std::collections::HashMap<&str, &Message> =
                base.iter().map(|m| (m.id.as_str(), *m)).collect();
            return ids
                .into_iter()
                .filter(|id| {
                    by_id.get(id.as_str()).is_some_and(|m| {
                        !self.store.is_snoozed(&m.id, now)
                            && match self.filter {
                                Filter::All => true,
                                Filter::Unread => m.is_unread(),
                                Filter::Flagged => m.flags.flagged,
                            }
                    })
                })
                .collect();
        }
        let tokens: Vec<String> = query
            .to_ascii_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        base.into_iter()
            .filter(|m| !self.store.is_snoozed(&m.id, now))
            .filter(|m| match self.filter {
                Filter::All => true,
                Filter::Unread => m.is_unread(),
                Filter::Flagged => m.flags.flagged,
            })
            .filter(|m| {
                tokens.is_empty() || {
                    let hay = format!(
                        "{} {} {} {}",
                        m.subject,
                        m.from.display(),
                        m.from.email,
                        m.body_text
                    )
                    .to_ascii_lowercase();
                    tokens.iter().all(|t| hay.contains(t.as_str()))
                }
            })
            .map(|m| m.id.clone())
            .collect()
    }

    fn selected_message(&self) -> Option<&Message> {
        self.selected.as_ref().and_then(|id| self.store.message(id))
    }

    fn select_folder(&mut self, folder_id: &str) {
        self.folder_id = folder_id.to_string();
        self.smart_filter = None;
        self.confirm_delete = None;
        self.filter = Filter::All;
        self.query.clear();
        self.search_focused = false;
        self.selected = self.visible_ids().first().cloned();
    }

    fn apply_smart_filter(&mut self, search: SavedSearch) {
        self.status = format!(
            "Smart folder: {} (local saved search, snoozed mail hidden)",
            search.name
        );
        self.smart_filter = Some(search);
        self.filter = Filter::All;
        self.query.clear();
        self.smart_open = false;
        self.selected = self.visible_ids().first().cloned();
    }

    fn snooze_selected(&mut self, preset: SnoozePreset) {
        let Some(id) = self.selected.clone() else {
            self.status = "Select a message to snooze first".into();
            return;
        };
        let now = now_unix();
        let until = snooze_until(preset, now, 0);
        self.store.snoozed.snooze(&id, until);
        self.smart_open = false;
        self.selected = self.visible_ids().first().cloned();
        self.status = format!(
            "Snoozed until {} UTC - hidden locally, wakes automatically",
            format_date_label(until, now)
        );
        self.save();
    }

    fn wake_all_snoozed(&mut self) {
        let n = self.store.snoozed.len();
        for item in self.store.snoozed.pending().to_vec() {
            self.store.snoozed.unsnooze(&item.message_id);
        }
        self.status = if n == 0 {
            "Nothing is snoozed".into()
        } else {
            format!("Woke {n} snoozed message(s)")
        };
        self.selected = self.visible_ids().first().cloned();
        self.save();
    }

    fn run_rules_now(&mut self) {
        let (touched, log) = run_rules_on_inbox(&mut self.store, &self.account_id.clone());
        self.status = if touched == 0 {
            "Rules ran on the Inbox - nothing matched".into()
        } else {
            format!(
                "Rules touched {touched} message(s): {}",
                log.into_iter().take(2).collect::<Vec<_>>().join("; ")
            )
        };
        self.selected = self.visible_ids().first().cloned();
        self.save();
    }

    fn toggle_rule(&mut self, index: usize) {
        if let Some(rule) = self.store.rules.get_mut(index) {
            rule.enabled = !rule.enabled;
            self.status = format!(
                "Rule \"{}\" {} - applies to new mail and Run rules",
                rule.name,
                if rule.enabled { "enabled" } else { "disabled" }
            );
            self.save();
        }
    }

    /// Wake snoozed mail and commit undo-send drafts whose
    /// window closed. Deferred while a sync cycle runs, so the
    /// store swap on completion cannot lose either change.
    fn poll_productivity(&mut self) -> bool {
        if self.is_syncing() {
            return false;
        }
        let now = now_unix();
        let mut changed = false;
        let woken = self.store.wake_snoozed(now);
        if !woken.is_empty() {
            self.status = format!("Snoozed mail is back ({} message(s))", woken.len());
            self.save();
            changed = true;
        }
        for draft_id in self.undo_queue.drain_committed(now) {
            if let Some(pos) = self.pending_sends.iter().position(|d| d.id == draft_id) {
                let draft = self.pending_sends.remove(pos);
                self.queue_draft_now(draft);
                changed = true;
            }
        }
        changed
    }

    fn undo_pending_send(&mut self) {
        let Some(draft) = self.pending_sends.last().cloned() else {
            return;
        };
        if self.undo_queue.cancel(&draft.id, now_unix()) {
            self.pending_sends.retain(|d| d.id != draft.id);
            self.status = "Send undone - draft reopened, nothing was queued".into();
            self.open_compose(draft, 4);
        } else {
            self.status = "Too late to undo - the message already queued".into();
        }
    }

    fn send_pending_now(&mut self) {
        let Some(draft) = self.pending_sends.last().cloned() else {
            return;
        };
        let _ = self.undo_queue.cancel(&draft.id, now_unix());
        self.pending_sends.retain(|d| d.id != draft.id);
        self.queue_draft_now(draft);
    }

    fn toggle_read_selected(&mut self) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let read = self
            .store
            .message(&id)
            .map(|m| m.flags.read)
            .unwrap_or(true);
        self.store.mark_read(&id, !read);
        self.status = if read {
            "Marked unread".into()
        } else {
            "Marked read".into()
        };
        self.save();
    }

    fn edit_selected_draft(&mut self) {
        let Some(msg) = self.selected_message().cloned() else {
            return;
        };
        let draft_id = msg.id.strip_prefix("draft-msg-").map(str::to_string);
        if let Some(draft) = draft_id
            .as_ref()
            .and_then(|id| self.store.drafts.iter().find(|d| &d.id == id).cloned())
        {
            self.open_compose(draft, 4);
            return;
        }
        // Demo / imported draft message without a stored draft:
        // rebuild an editable draft from the message itself.
        let mut draft = ComposeDraft::new(
            &format!("draft-{}", now_unix()),
            &self.account_id,
            now_unix(),
        );
        draft.to = msg.to.iter().map(|a| a.email.clone()).collect();
        draft.cc = msg.cc.iter().map(|a| a.email.clone()).collect();
        draft.bcc = msg.bcc.iter().map(|a| a.email.clone()).collect();
        draft.subject = msg.subject.clone();
        draft.body = msg.body_text.clone();
        draft.attachments = msg.attachments.clone();
        self.open_compose(draft, 4);
    }

    /// Write attachment bytes into the downloads folder with a
    /// sanitized, de-duplicated filename.
    fn write_attachment_file(filename: &str, data: &[u8]) -> Result<std::path::PathBuf, String> {
        let dir = std::env::var("CRABBY_MAIL_DOWNLOAD_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| {
                std::env::var("HOME")
                    .map(|h| std::path::PathBuf::from(h).join("Downloads"))
                    .unwrap_or_else(|_| std::path::PathBuf::from("."))
            });
        let name = sanitize_attachment_filename(filename);
        let (stem, ext) = match name.rsplit_once('.') {
            Some((a, b)) if !a.is_empty() => (a.to_string(), format!(".{b}")),
            _ => (name.clone(), String::new()),
        };
        let mut path = dir.join(&name);
        let mut n = 1;
        while path.exists() {
            path = dir.join(format!("{stem} ({n}){ext}"));
            n += 1;
        }
        std::fs::create_dir_all(&dir)
            .and_then(|_| std::fs::write(&path, data))
            .map(|()| path)
            .map_err(|e| e.to_string())
    }

    /// Click on an attachment card: save stored bytes at once,
    /// or — for a metadata-only body (over the 10 MiB local
    /// cap) — fetch that single MIME part from the server on a
    /// background thread and save it when it lands. Every
    /// non-fetchable state says exactly why; failures keep the
    /// attachment metadata-only and invite a retry click.
    fn save_attachment(&mut self, index: usize) {
        let Some(msg) = self.selected_message().cloned() else {
            return;
        };
        let Some(att) = msg.attachments.get(index).cloned() else {
            return;
        };
        if att.has_data() {
            match Self::write_attachment_file(&att.filename, &att.data) {
                Ok(path) => self.status = format!("Saved attachment to {}", path.display()),
                Err(e) => self.status = format!("Could not save attachment: {e}"),
            }
            return;
        }
        if self.refetch_rx.is_some() {
            self.status = "Attachment fetch already running...".into();
            return;
        }
        if let Some(blocker) = attachment_refetch_blocker(&self.store, &msg, &att) {
            self.status = blocker;
            return;
        }
        if !account_is_configured(self.account()) {
            self.status = format!(
                "{} is metadata only ({} not stored locally) - configure the account                  first, then click it to fetch it from the server",
                att.filename,
                att.size_label()
            );
            self.open_setup();
            return;
        }
        if !self.vault.has_credential() {
            self.status = format!(
                "{} is metadata only ({} not stored locally) - sign in first, then                  click it to fetch it from the server",
                att.filename,
                att.size_label()
            );
            self.open_setup();
            return;
        }
        if !self.persist {
            self.status = "Screenshot demo values - no real account is contacted.".into();
            return;
        }
        self.status = format!(
            "Fetching {} ({}) from the server - single part, BODY.PEEK...",
            att.filename,
            att.size_label()
        );
        let account_id = self.account_id.clone();
        let message_id = msg.id.clone();
        let mut store = self.store.clone();
        // The vault travels to the worker (OAuth refresh happens
        // there) and comes back with the outcome, like sync.
        let mut vault = std::mem::replace(&mut self.vault, SessionVault::empty());
        let (tx, rx) = channel();
        self.refetch_rx = Some(rx);
        std::thread::spawn(move || {
            let result = perform_live_attachment_refetch(
                &mut store,
                &account_id,
                &message_id,
                index,
                &mut vault,
                now_unix(),
            );
            let _ = tx.send((store, vault, result));
        });
    }

    /// Collect a finished attachment re-fetch, if any: swap the
    /// store back (a discovered MIME section / small body may
    /// have been recorded), then save the fetched bytes.
    fn poll_refetch(&mut self) -> bool {
        let Some(rx) = &self.refetch_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok((store, vault, result)) => {
                self.refetch_rx = None;
                self.store = store;
                self.vault = vault;
                self.save();
                match result {
                    Ok(fetched) => {
                        match Self::write_attachment_file(&fetched.filename, &fetched.data) {
                            Ok(path) => {
                                self.status = format!(
                                    "Fetched {} from {} and saved to {}{}",
                                    fetched.filename,
                                    fetched.remote_folder,
                                    path.display(),
                                    if fetched.data.len() > MAX_STORED_ATTACHMENT_BYTES {
                                        " (over 10 MiB, so it stays metadata only locally)"
                                    } else {
                                        ""
                                    }
                                )
                            }
                            Err(e) => {
                                self.status = format!(
                                    "Fetched {} from the server but could not save it: {e}",
                                    fetched.filename
                                )
                            }
                        }
                    }
                    Err(e) => {
                        self.status = format!("Could not fetch attachment: {e}");
                    }
                }
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.refetch_rx = None;
                self.status =
                    "Attachment fetch worker stopped unexpectedly; attachment stays metadata only."
                        .into();
                true
            }
        }
    }

    fn select_message(&mut self, id: &str, mark_read: bool) {
        self.selected = Some(id.to_string());
        if mark_read {
            self.store.mark_read(id, true);
            self.save();
        }
    }

    fn move_selection(&mut self, delta: i32) {
        let ids = self.visible_ids();
        if ids.is_empty() {
            return;
        }
        let cur = self
            .selected
            .as_ref()
            .and_then(|id| ids.iter().position(|x| x == id))
            .unwrap_or(0) as i32;
        let next = (cur + delta).clamp(0, ids.len() as i32 - 1) as usize;
        let id = ids[next].clone();
        self.select_message(&id, true);
    }

    fn trash_selected(&mut self) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let subject = self
            .store
            .message(&id)
            .map(|m| m.subject_display().to_string())
            .unwrap_or_default();
        if self.store.trash_message(&id) {
            self.confirm_delete = None;
            self.status = format!("Moved to Trash: {subject}");
            self.selected = self.visible_ids().first().cloned();
            self.save();
        } else if self.confirm_delete.as_deref() != Some(id.as_str()) {
            // Already in Trash: permanent deletion needs a
            // second, confirming click.
            self.confirm_delete = Some(id);
            self.status = format!("Delete permanently? Click Delete again to confirm: {subject}");
        } else if self.store.delete_permanently(&id) {
            self.confirm_delete = None;
            self.store.snoozed.unsnooze(&id);
            self.status = format!("Deleted permanently: {subject}");
            self.selected = self.visible_ids().first().cloned();
            self.save();
        }
    }

    fn archive_selected(&mut self) {
        let Some(id) = self.selected.clone() else {
            return;
        };
        let in_archive = self
            .store
            .message(&id)
            .map(|m| self.store.folder(&m.folder_id).map(|f| f.kind) == Some(FolderKind::Archive))
            .unwrap_or(false);
        let target_kind = if in_archive {
            FolderKind::Inbox
        } else {
            FolderKind::Archive
        };
        if let Some(target) = self
            .store
            .system_folder(&self.account_id, target_kind)
            .map(|f| f.id.clone())
        {
            if self.store.move_message(&id, &target) {
                self.status = if in_archive {
                    "Moved back to Inbox".into()
                } else {
                    "Archived".into()
                };
                self.selected = self.visible_ids().first().cloned();
                self.save();
            }
        }
    }

    fn open_compose(&mut self, draft: ComposeDraft, field: usize) {
        self.compose = Some(ComposeState {
            draft,
            pgp_sign: false,
            pgp_encrypt: false,
            pgp_mode: ComposePgpMode::Mime,
            field,
            attach_path: String::new(),
            note: String::new(),
        });
        self.smart_open = false;
        self.search_focused = false;
    }

    fn signature(&self) -> Signature {
        match self.account() {
            Some(a) => Signature::new("Default", &format!("{}\n{}", a.display_name, a.email)),
            None => Signature::default(),
        }
    }

    fn new_mail(&mut self) {
        let id = format!("draft-{}", now_unix());
        let mut draft = ComposeDraft::new(&id, &self.account_id, now_unix());
        draft.body = format!("\n\n{}", self.signature().apply(""));
        self.open_compose(draft, 0);
    }

    fn reply_with_template(&mut self, template: &ReplyTemplate) {
        let Some(msg) = self.selected_message().cloned() else {
            self.status = "Select a message to reply to first".into();
            return;
        };
        let my_name = self
            .account()
            .map(|a| a.display_name.clone())
            .unwrap_or_default();
        let sender = msg
            .from
            .name
            .clone()
            .unwrap_or_else(|| msg.from.email.clone());
        let rendered = template.render(&sender, &msg.subject, &my_name);
        let mut draft = ComposeDraft::new(
            &format!("draft-{}", now_unix()),
            &self.account_id,
            now_unix(),
        );
        draft.to = vec![msg.from.email.clone()];
        draft.subject = format!("Re: {}", normalize_subject(&msg.subject));
        draft.in_reply_to = msg.message_id_header.clone();
        draft.body = self.signature().apply(&rendered.text);
        self.open_compose(draft, 4);
        if !rendered.unknown_placeholders.is_empty() {
            self.status = format!(
                "Template has unknown placeholders: {}",
                rendered.unknown_placeholders.join(", ")
            );
        }
    }

    fn reply(&mut self, forward: bool) {
        let Some(msg) = self.selected_message().cloned() else {
            return;
        };
        let mut draft = ComposeDraft::new(
            &format!("draft-{}", now_unix()),
            &self.account_id,
            now_unix(),
        );
        let base = normalize_subject(&msg.subject);
        if forward {
            draft.subject = format!("Fwd: {base}");
        } else {
            draft.to = vec![msg.from.email.clone()];
            draft.subject = format!("Re: {base}");
            draft.in_reply_to = msg.message_id_header.clone();
        }
        draft.body = format!(
            "\n\n{}\n\n----- Original message -----\nFrom: {}\nSubject: {}\n\n{}",
            self.signature().apply(""),
            msg.from.full(),
            msg.subject,
            msg.display_body()
        );
        self.open_compose(draft, if forward { 0 } else { 4 });
    }

    fn from_address(&self) -> Address {
        match self.account() {
            Some(a) => Address::new(Some(&a.display_name), &a.email),
            None => Address::new(Some("Demo User"), "demo@crabby.local"),
        }
    }

    /// Autosave the open draft into the store (drafts list +
    /// Drafts folder message) without closing compose.
    fn autosave_compose(&mut self) {
        let Some(state) = &mut self.compose else {
            return;
        };
        state.draft.mark_saved(now_unix());
        let draft = state.draft.clone();
        self.upsert_draft(draft);
        self.save();
    }

    fn upsert_draft(&mut self, draft: ComposeDraft) {
        if let Some(existing) = self.store.drafts.iter_mut().find(|d| d.id == draft.id) {
            *existing = draft.clone();
        } else {
            self.store.drafts.push(draft.clone());
        }
        if let Some(folder) = self
            .store
            .system_folder(&self.account_id, FolderKind::Drafts)
            .map(|f| f.id.clone())
        {
            let msg = draft.to_message(&folder, self.from_address(), now_unix());
            self.store.messages.retain(|m| m.id != msg.id);
            self.store.messages.push(msg);
        }
    }

    fn save_draft_and_close(&mut self) {
        if let Some(state) = self.compose.take() {
            let mut draft = state.draft;
            draft.mark_saved(now_unix());
            self.upsert_draft(draft);
            self.status = "Draft saved locally".into();
            self.save();
        }
    }

    /// Apply the compose OpenPGP toggles. Leap-16: PGP/MIME
    /// mode (default) produces an RFC 3156 multipart with
    /// attachments inside the protected inner part; inline
    /// mode keeps Leap-15 armor/clearsign. Returns
    /// (body, pgp_mime_content_type). Any failure refuses to
    /// queue: mail asked to be protected is never sent clear.
    fn pgp_transform_draft(
        &self,
        state: &ComposeState,
    ) -> Result<(String, Option<String>), String> {
        let now = now_unix().max(0) as u32;
        let own = self.keyring.own_signing_key(now);
        let sign_with = if state.pgp_sign {
            Some(own.ok_or_else(|| {
                "OpenPGP signing needs an own unlocked key in the keyring".to_string()
            })?)
        } else {
            None
        };
        if state.pgp_mode == ComposePgpMode::Mime {
            let recipients = if state.pgp_encrypt {
                let entries: Vec<String> = state
                    .draft
                    .to
                    .iter()
                    .chain(state.draft.cc.iter())
                    .chain(state.draft.bcc.iter())
                    .cloned()
                    .collect();
                Some(resolve_recipient_keys(&self.keyring, &entries, now)?)
            } else {
                None
            };
            let (content_type, body) = build_compose_pgp_mime(
                &state.draft.body,
                &state.draft.attachments,
                sign_with,
                recipients.as_deref(),
                now,
            )
            .map_err(|e| e.to_string())?;
            return Ok((body, Some(content_type)));
        }
        // Inline mode: attachments cannot be protected inline,
        // so refuse rather than leak them outside the armor.
        if state.pgp_encrypt && !state.draft.attachments.is_empty() {
            return Err(
                "inline PGP cannot protect attachments; switch to PGP/MIME mode (mail was not queued)"
                    .into(),
            );
        }
        if state.pgp_encrypt {
            let entries: Vec<String> = state
                .draft
                .to
                .iter()
                .chain(state.draft.cc.iter())
                .chain(state.draft.bcc.iter())
                .cloned()
                .collect();
            let recipients = resolve_recipient_keys(&self.keyring, &entries, now)?;
            let body = encrypt_to(
                &recipients,
                state.draft.body.as_bytes(),
                sign_with,
                &EncryptOptions {
                    created: now,
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
            Ok((body, None))
        } else {
            let own = sign_with.expect("sign toggle checked above");
            Ok((
                clearsign(own, &state.draft.body, now).map_err(|e| e.to_string())?,
                None,
            ))
        }
    }

    /// Queue button: validate, persist as a draft, then hold
    /// for the undo-send window before it joins the Outbox.
    /// Closing the app inside the window leaves a saved draft,
    /// never a half-sent message.
    fn queue_compose(&mut self) {
        let Some(state) = &self.compose else { return };
        // OpenPGP transform (Leap-15) happens before queueing
        // so what is queued/sent is exactly the armored body.
        // Any failure refuses to queue: mail the user asked to
        // encrypt/sign is never sent in the clear by accident.
        if state.pgp_sign || state.pgp_encrypt {
            match self.pgp_transform_draft(state) {
                Ok((body, content_type)) => {
                    if let Some(state) = &mut self.compose {
                        state.draft.body = body;
                        // Attachments are inside the PGP/MIME
                        // inner part now; clearing the outer
                        // list stops them leaking beside it.
                        if content_type.is_some() {
                            state.draft.attachments.clear();
                            state.draft.attachment_names.clear();
                        }
                        state.draft.pgp_mime_content_type = content_type;
                        state.pgp_sign = false;
                        state.pgp_encrypt = false;
                    }
                }
                Err(detail) => {
                    self.status = format!("Cannot queue: {detail}");
                    return;
                }
            }
        }
        let Some(state) = &self.compose else { return };
        match state.draft.queue_outbox(now_unix()) {
            Ok(_entry) => {
                // Refuse metadata-only attachments up front so
                // the undo banner never promises a send that
                // cannot be built.
                if let Some(att) = state
                    .draft
                    .attachments
                    .iter()
                    .find(|a| a.data.is_empty() && a.size_bytes > 0)
                {
                    self.status = format!(
                        "Cannot queue: attachment {:?} has no stored bytes",
                        att.filename
                    );
                    return;
                }
                let mut draft = state.draft.clone();
                draft.mark_saved(now_unix());
                self.compose = None;
                self.upsert_draft(draft.clone());
                self.undo_queue.queue(&draft.id, now_unix());
                self.pending_sends.retain(|d| d.id != draft.id);
                self.pending_sends.push(draft);
                self.save();
                self.status = format!(
                    "Sending in {UNDO_SEND_WINDOW_SECS}s - Undo is available (draft saved locally)"
                );
            }
            Err(errors) => {
                self.status = format!("Cannot queue: {}", errors.join("; "));
            }
        }
    }

    /// Commit a draft to the persistent Outbox queue (after
    /// the undo window, or Send now).
    fn queue_draft_now(&mut self, draft: ComposeDraft) {
        let mut outgoing = OutgoingMessage::from_draft(&draft, self.from_address(), now_unix());
        // Leap-16/17: distribute our public key via
        // Autocrypt on outgoing mail when we hold an own
        // key, carrying the user's mutual-preference toggle
        // from the key dialog (off/nopref by default; no
        // silent encryption expectation).
        let now = now_unix().max(0) as u32;
        if let Some(own) = self.keyring.own_signing_key(now) {
            let from = self.from_address().email;
            outgoing.autocrypt_header =
                build_autocrypt_header(own, &from, self.key_manager.own_prefer_encrypt).ok();
        }
        let queued = draft
            .parsed_send_options()
            .map_err(|e| MailError::InvalidInput(e))
            .and_then(|options| {
                QueuedMessage::new_with_options(
                    &format!("queue-{}", draft.id),
                    &self.account_id,
                    &draft.id,
                    &outgoing,
                    now_unix(),
                    options,
                )
            });
        match queued {
            Ok(queued) => {
                self.store.outbox_queue.retain(|q| q.id != queued.id);
                self.store.outbox_queue.push(queued);
            }
            Err(e) => {
                self.status = format!("Cannot queue: {e}");
                return;
            }
        }
        if let Some(outbox) = self
            .store
            .system_folder(&self.account_id, FolderKind::Outbox)
            .map(|f| f.id.clone())
        {
            let mut msg = draft.to_message(&outbox, self.from_address(), now_unix());
            msg.id = format!("outbox-{}", draft.id);
            msg.flags.draft = false;
            self.store.messages.retain(|m| m.id != msg.id);
            self.store.messages.push(msg);
            self.select_folder(&outbox);
            self.selected = Some(format!("outbox-{}", draft.id));
        }
        self.store.drafts.retain(|d| d.id != draft.id);
        self.refresh_session();
        self.save();
        if account_is_configured(self.account()) && self.vault.has_credential() {
            self.status = "Queued in Outbox - sending via SMTP...".into();
            self.start_sync();
        } else if account_is_configured(self.account()) {
            self.status =
                "Queued in Outbox - enter the session password via Account to send.".into();
        } else {
            self.status = "Queued in Outbox - configure an account via Account to send.".into();
        }
    }

    /// Leap-17: flip the own Autocrypt mutual-preference
    /// toggle and persist it. This only changes the header
    /// we send and the recommendation table; it never
    /// auto-encrypts anything.
    fn toggle_mutual_preference(&mut self) {
        self.key_manager.own_prefer_encrypt = !self.key_manager.own_prefer_encrypt;
        let pref = AutocryptPreference {
            prefer_encrypt: self.key_manager.own_prefer_encrypt,
        };
        if self.persist {
            save_autocrypt_preference(pref);
        }
        self.key_manager.notice = format!(
            "Autocrypt preference: {}. Outgoing mail now carries prefer-encrypt={} with your key.",
            pref.label(),
            pref.header_value()
        );
        self.status = self.key_manager.notice.clone();
    }

    fn save_keyring_notice(&mut self) -> bool {
        if !self.persist {
            return true;
        }
        if let Err(e) = save_trust_records(&self.key_manager.trust_records) {
            self.key_manager.notice = format!("Trust records changed in memory but not saved: {e}");
            self.status = self.key_manager.notice.clone();
            return false;
        }
        match save_keyring(&self.keyring) {
            Ok(_) => true,
            Err(e) => {
                self.key_manager.notice = format!("Keyring changed in memory but not saved: {e}");
                self.status = self.key_manager.notice.clone();
                false
            }
        }
    }

    /// Leap-17 key-dialog form action (Generate / Import /
    /// Lookup review+confirm), dispatched by the dialog's
    /// action button and Enter.
    fn keys_form_action(&mut self) {
        let now = now_unix().max(0) as u32;
        match self.key_manager.form.mode {
            KeyFormMode::List => self.open_handoff_dialog(),
            KeyFormMode::Generate => {
                // Kept only to unlock the new key for this
                // session after the protected keyring saves.
                let passphrase = self.key_manager.form.passphrase.clone();
                match self.key_manager.form.generate_into(&mut self.keyring, now) {
                    Ok(fingerprint) => {
                        if self.save_keyring_notice() {
                            if let Some(key) = self.keyring.by_fingerprint_mut(&fingerprint) {
                                let _ = unlock_key(key, passphrase.as_bytes());
                            }
                            let rows = key_rows(&self.keyring, now);
                            if let Some(i) = rows.iter().position(|r| r.fingerprint == fingerprint)
                            {
                                self.key_manager.select(i, rows.len());
                            }
                            self.key_manager.notice = format!(
                                "Generated own key {} (secret stored passphrase-protected, unlocked for this session). Share the public key via Export public.",
                                fingerprint_grouped(
                                    &self
                                        .keyring
                                        .by_fingerprint(&fingerprint)
                                        .map(|k| k.primary.fingerprint)
                                        .unwrap_or([0u8; 20])
                                )
                            );
                        }
                    }
                    Err(e) => self.key_manager.notice = e,
                }
                self.status = self.key_manager.notice.clone();
            }
            KeyFormMode::Import => {
                let raw = self.key_manager.form.import_path.trim().to_string();
                if raw.is_empty() {
                    self.key_manager.notice =
                        "Type the path of a key file (.asc), then Import key.".into();
                    self.status = self.key_manager.notice.clone();
                    return;
                }
                let path = if let Some(rest) = raw.strip_prefix("~/") {
                    std::env::var("HOME")
                        .map(|h| std::path::PathBuf::from(h).join(rest))
                        .unwrap_or_else(|_| std::path::PathBuf::from(&raw))
                } else {
                    std::path::PathBuf::from(&raw)
                };
                match std::fs::read(&path) {
                    Ok(data) => match self
                        .key_manager
                        .form
                        .import_bytes_into(&data, &mut self.keyring)
                    {
                        Ok(summary) => {
                            if self.save_keyring_notice() {
                                self.key_manager.notice = summary;
                            }
                        }
                        Err(e) => self.key_manager.notice = e,
                    },
                    Err(e) => {
                        self.key_manager.notice = format!("Could not read {}: {e}", path.display())
                    }
                }
                self.status = self.key_manager.notice.clone();
            }
            KeyFormMode::Lookup => {
                if self.lookup_rx.is_some() {
                    self.key_manager.notice =
                        "A key lookup is already running; wait for it to finish.".into();
                    self.status = self.key_manager.notice.clone();
                    return;
                }
                if self.key_manager.form.lookup_armed_url.is_none() {
                    // First click only reviews: no network.
                    match self.key_manager.form.arm_lookup() {
                        Ok(plan) => {
                            self.key_manager.notice = format!(
                                "Review lookup: {} via {} would query {} - a lookup tells that server whose key you want. No request has been made. Click Confirm fetch to run it over HTTPS; the returned key is validated and imported unverified.",
                                plan.query,
                                plan.source.label(),
                                plan.url
                            );
                        }
                        Err(e) => self.key_manager.notice = e,
                    }
                    self.status = self.key_manager.notice.clone();
                    return;
                }
                // Second click: confirmed fetch on a worker
                // thread (WKD advanced falls back to direct,
                // then keyserver; other sources fetch alone).
                let source = self.key_manager.form.lookup_source;
                let query = self.key_manager.form.lookup_query.clone();
                match self.key_manager.form.confirm_lookup() {
                    Ok(_plan) => {
                        let plans = if source == LookupSource::WkdAdvanced {
                            plan_key_lookup_chain(&query, None, true)
                        } else {
                            plan_key_lookup(&query, source, None, true).map(|p| vec![p])
                        };
                        match plans {
                            Ok(plans) => {
                                let mut ring = self.keyring.clone();
                                let (tx, rx) = channel();
                                self.lookup_rx = Some(rx);
                                self.key_manager.notice = format!(
                                    "Fetching key for {query} over HTTPS (user-confirmed lookup)..."
                                );
                                self.status = self.key_manager.notice.clone();
                                std::thread::spawn(move || {
                                    let result = fetch_key_lookup_chain(
                                        &plans,
                                        &HttpsKeyFetchTransport,
                                        &mut ring,
                                        now,
                                    );
                                    let _ = tx.send((result, ring));
                                });
                            }
                            Err(e) => {
                                self.key_manager.notice = e;
                                self.status = self.key_manager.notice.clone();
                            }
                        }
                    }
                    Err(e) => {
                        self.key_manager.notice = e;
                        self.status = self.key_manager.notice.clone();
                    }
                }
            }
        }
    }

    /// Collect a finished background key lookup, if any.
    fn poll_lookup(&mut self) -> bool {
        let Some(rx) = &self.lookup_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok((result, ring)) => {
                self.lookup_rx = None;
                self.key_manager.form.lookup_confirmed = false;
                self.key_manager.form.lookup_armed_url = None;
                match result {
                    Ok(report) => {
                        self.keyring = ring;
                        if self.save_keyring_notice() {
                            let rows = key_rows(&self.keyring, now_unix().max(0) as u32);
                            if let Some(i) = rows
                                .iter()
                                .position(|r| r.fingerprint == report.fingerprint)
                            {
                                self.key_manager.select(i, rows.len());
                            }
                            self.key_manager.form.mode = KeyFormMode::List;
                            self.key_manager.notice = report.detail;
                        }
                    }
                    Err(e) => {
                        self.key_manager.notice = e;
                    }
                }
                self.status = self.key_manager.notice.clone();
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.lookup_rx = None;
                self.key_manager.notice =
                    "Key lookup worker stopped unexpectedly; nothing was imported.".into();
                self.status = self.key_manager.notice.clone();
                true
            }
        }
    }

    /// Leap-18: (re)scan the shared handoff inbox plus the
    /// legacy single file. Demo/render sessions keep their
    /// seeded entries and never read the real inbox.
    fn refresh_handoffs(&mut self) {
        if !self.persist {
            return;
        }
        let mut files: Vec<(String, String)> = Vec::new();
        if let Ok(read) = std::fs::read_dir(itip_handoff_dir()) {
            let mut paths: Vec<std::path::PathBuf> = read
                .flatten()
                .map(|e| e.path())
                .filter(|path| path.extension().map(|e| e == "handoff").unwrap_or(false))
                .collect();
            paths.sort();
            for path in paths.into_iter().take(MAX_HANDOFF_INBOX) {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    files.push((name, text));
                }
            }
        }
        let legacy = itip_handoff_path();
        if let Ok(text) = std::fs::read_to_string(&legacy) {
            files.push(("itip-reply.handoff".into(), text));
        }
        let queued_ids: Vec<String> = self
            .store
            .outbox_queue
            .iter()
            .map(|q| q.id.clone())
            .collect();
        self.handoff_entries = scan_handoff_inbox(files, &self.from_address().email, &queued_ids);
        if self.handoff_selected >= self.handoff_entries.len() {
            self.handoff_selected = self.handoff_entries.len().saturating_sub(1);
        }
    }

    /// Open the CardDAV dialog, loading sidecars once on
    /// first open (persist mode only; render/demo stays in
    /// memory). Loading merges by e-mail, so contacts already
    /// in memory are never duplicated or skipped over.
    fn open_carddav_dialog(&mut self) {
        self.keys_open = false;
        self.handoff_open = false;
        if self.persist && !self.carddav.loaded {
            load_carddav_sidecars(
                &mut self.address_book,
                &mut self.carddav_state,
                &mut self.carddav,
            );
            self.carddav.loaded = true;
        }
        self.carddav_open = true;
        self.carddav.notice = format!(
            "{} local contact(s). HTTPS only (loopback http for test servers); password stays in this session. Conflicts are listed, never auto-resolved.",
            self.address_book.contacts.len()
        );
        self.status = self.carddav.notice.clone();
    }

    /// Validate + start one CardDAV round on a worker thread:
    /// dial (TLS, or plain loopback), discover when no
    /// collection is configured, then the executor's sync
    /// round. Deletes only when the toggle allows them.
    fn start_carddav_sync(&mut self) {
        if self.carddav_rx.is_some() {
            self.carddav.notice = "CardDAV sync already running.".into();
            return;
        }
        let endpoint = match DavEndpoint::parse(&self.carddav.server) {
            Ok(e) => e,
            Err(e) => {
                self.carddav.notice = format!("CardDAV server: {e}");
                self.status = self.carddav.notice.clone();
                return;
            }
        };
        if self.carddav.username.trim().is_empty() || self.carddav.password.is_empty() {
            self.carddav.notice =
                "Enter the CardDAV username and password (session-only) first.".into();
            self.status = self.carddav.notice.clone();
            return;
        }
        if !endpoint.may_send_credentials() {
            self.carddav.notice =
                "Refusing to send credentials over plaintext: use https:// (http only for loopback test servers).".into();
            self.status = self.carddav.notice.clone();
            return;
        }
        let auth = DavAuth::Basic {
            username: self.carddav.username.trim().to_string(),
            password: self.carddav.password.clone(),
        };
        let mut book = std::mem::replace(&mut self.address_book, AddressBook::new());
        let mut state = std::mem::replace(&mut self.carddav_state, CardDavState::new(""));
        let options = CardDavPlanOptions {
            allow_deletes: self.carddav.allow_deletes,
            full_listing: false,
        };
        let (tx, rx) = channel();
        self.carddav_rx = Some(rx);
        self.carddav.notice = "CardDAV sync running...".into();
        self.status = self.carddav.notice.clone();
        std::thread::spawn(move || {
            let report = run_carddav_round(endpoint, auth, &mut book, &mut state, options);
            let result = (book, state, report);
            let _ = tx.send(result);
        });
    }

    /// Collect a finished CardDAV round, if any.
    fn poll_carddav(&mut self) -> bool {
        let Some(rx) = &self.carddav_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok((book, state, Ok(report))) => {
                self.carddav_rx = None;
                self.address_book = book;
                self.carddav_state = state;
                self.carddav.model = CardDavSyncModel::from_report(&report);
                self.carddav.notice = format!(
                    "CardDAV: {}. {} local contact(s) now.",
                    report.summary(),
                    self.address_book.contacts.len()
                );
                if self.persist {
                    if let Err(e) = save_carddav_sidecars(
                        &self.address_book,
                        &self.carddav_state,
                        &self.carddav,
                    ) {
                        self.carddav.notice =
                            format!("{} (sidecars not saved: {e})", self.carddav.notice);
                    }
                }
                self.status = self.carddav.notice.clone();
                true
            }
            Ok((book, state, Err(e))) => {
                self.carddav_rx = None;
                // The worker returns book/state even on
                // failure, so local contacts are never lost
                // to a failed round.
                self.address_book = book;
                self.carddav_state = state;
                self.carddav.notice = format!("CardDAV sync failed: {e}");
                self.status = self.carddav.notice.clone();
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.carddav_rx = None;
                self.carddav.notice = "CardDAV worker stopped unexpectedly.".into();
                self.status = self.carddav.notice.clone();
                true
            }
        }
    }

    /// Leap-18: open the Scheduling replies dialog over the
    /// Calendar handoff inbox. Opening reviews; it queues
    /// and sends nothing.
    fn open_handoff_dialog(&mut self) {
        self.keys_open = false;
        self.key_manager.verify = None;
        self.refresh_handoffs();
        self.handoff_open = true;
        self.handoff_armed = None;
        let (queueable, blocked, queued) = handoff_counts(&self.handoff_entries);
        self.handoff_notice = if self.handoff_entries.is_empty() {
            format!(
                "No scheduling replies are waiting. Calendar writes one here ({}) when an imported invitation owes a reply, or when you invite attendees from an event. Nothing is queued or sent automatically.",
                itip_handoff_dir().display()
            )
        } else {
            format!(
                "{queueable} ready to review and queue, {blocked} blocked, {queued} already queued. Queueing is not sending: a reply is sent only when the SMTP server accepts it."
            )
        };
        self.status = self.handoff_notice.clone();
    }

    /// Leap-18 queue action: first click arms the selected
    /// entry with its review text, second click is the
    /// explicit Mail-side confirmation that queues it.
    fn handoff_queue_action(&mut self) {
        let Some(entry) = self.handoff_entries.get(self.handoff_selected).cloned() else {
            self.handoff_notice = "No scheduling reply is selected.".into();
            self.status = self.handoff_notice.clone();
            return;
        };
        if !entry.queueable() {
            self.handoff_armed = None;
            self.handoff_notice = entry
                .review_lines()
                .last()
                .cloned()
                .unwrap_or_else(|| "This handoff cannot be queued.".into());
            self.status = self.handoff_notice.clone();
            return;
        }
        if self.handoff_armed.as_deref() != Some(entry.file_name.as_str()) {
            self.handoff_armed = Some(entry.file_name.clone());
            self.handoff_notice = format!(
                "Review: {}. Nothing is queued yet. Click Queue reply again to queue it in the Outbox.",
                entry.summary()
            );
            self.status = self.handoff_notice.clone();
            return;
        }
        self.handoff_armed = None;
        let Some(request) = entry.request.clone() else {
            return;
        };
        if !account_is_configured(self.account()) {
            self.handoff_notice = format!(
                "Scheduling reply is ready but NOT queued: account {} is not configured in Crabby Mail. Configure it via Account, then queue the reply here.",
                self.from_address().email
            );
            self.status = self.handoff_notice.clone();
            return;
        }
        let from = self.from_address();
        match queue_itip_reply(
            &mut self.store,
            &self.account_id.clone(),
            from,
            &request,
            true,
            now_unix(),
        ) {
            Ok(outcome) => {
                self.save();
                if self.persist {
                    // Archive the consumed handoff so it is
                    // not offered again; a failed rename is
                    // harmless (already-queued dedupe).
                    let dir = itip_handoff_dir();
                    let src = if entry.file_name == "itip-reply.handoff" {
                        itip_handoff_path()
                    } else {
                        dir.join(&entry.file_name)
                    };
                    let _ = std::fs::rename(&src, src.with_extension("handoff.queued"));
                }
                self.refresh_session();
                self.refresh_handoffs();
                self.handoff_notice = outcome.detail;
            }
            Err(e) => self.handoff_notice = e,
        }
        self.status = self.handoff_notice.clone();
    }

    /// Leap-18: dismiss a pending handoff without queueing
    /// (archived as `.dismissed`, never deleted silently).
    fn handoff_dismiss_action(&mut self) {
        let Some(entry) = self.handoff_entries.get(self.handoff_selected).cloned() else {
            return;
        };
        self.handoff_armed = None;
        if self.persist {
            let src = if entry.file_name == "itip-reply.handoff" {
                itip_handoff_path()
            } else {
                itip_handoff_dir().join(&entry.file_name)
            };
            match std::fs::rename(&src, src.with_extension("handoff.dismissed")) {
                Ok(()) => {
                    self.handoff_notice = format!(
                        "Dismissed {} without queueing. The file was archived as .dismissed, not deleted.",
                        entry.summary()
                    );
                }
                Err(e) => {
                    self.handoff_notice = format!("Could not dismiss {}: {e}", entry.file_name);
                }
            }
            self.refresh_handoffs();
        } else {
            self.handoff_entries.remove(self.handoff_selected);
            self.handoff_notice = format!("Dismissed {} without queueing (demo).", entry.summary());
        }
        self.status = self.handoff_notice.clone();
    }

    /// Attach the file named in the compose attach-path field.
    fn attach_from_path(&mut self) {
        let Some(state) = &mut self.compose else {
            return;
        };
        let raw = state.attach_path.trim().to_string();
        if raw.is_empty() {
            state.note = "Type a file path, then Attach.".into();
            return;
        }
        let path = if let Some(rest) = raw.strip_prefix("~/") {
            std::env::var("HOME")
                .map(|h| std::path::PathBuf::from(h).join(rest))
                .unwrap_or_else(|_| std::path::PathBuf::from(&raw))
        } else {
            std::path::PathBuf::from(&raw)
        };
        let total: usize = state.draft.attachments.iter().map(|a| a.data.len()).sum();
        match std::fs::read(&path) {
            Ok(bytes) if total + bytes.len() > MAX_STORED_ATTACHMENT_BYTES => {
                state.note = format!(
                    "Attachments would exceed {} - not attached.",
                    human_bytes(MAX_STORED_ATTACHMENT_BYTES as u64)
                );
            }
            Ok(bytes) => {
                let filename = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "attachment".into());
                let size = human_bytes(bytes.len() as u64);
                state.draft.attachments.push(Attachment::with_data(
                    &filename,
                    guess_content_type(&filename),
                    bytes,
                ));
                state.draft.revision += 1;
                state.draft.dirty = true;
                state.draft.updated_unix = now_unix();
                state.attach_path.clear();
                state.note = format!("Attached {filename} ({size}). Click a chip to remove it.");
            }
            Err(e) => {
                state.note = format!("Could not attach {}: {e}", path.display());
            }
        }
    }
}

// ---------- layout (shared by draw + click) ----------
struct Layout {
    header: Rect,
    search: Rect,
    account_btn: Rect,
    sync_btn: Rect,
    new_mail: Rect,
    theme_btns: [Rect; 3],
    sidebar: Rect,
    list: Rect,
    reading: Rect,
    footer: Rect,
}

fn layout(w: f32, h: f32) -> Layout {
    let seg_w = 64.0 * 3.0;
    let theme_x = w - 20.0 - seg_w;
    // Widths fit the longest en/es/fr/de labels ("Nouveau
    // message", "Synchronisieren") so localized chrome never
    // overlaps the theme switcher; search absorbs the rest.
    let new_mail = Rect::new(theme_x - 12.0 - 168.0, 12.0, 168.0, 36.0);
    let sync_btn = Rect::new(new_mail.x() - 10.0 - 132.0, 12.0, 132.0, 36.0);
    let account_btn = Rect::new(sync_btn.x() - 10.0 - 104.0, 12.0, 104.0, 36.0);
    let search_x = 400.0f32.min(account_btn.x() - 200.0).max(284.0);
    let search = Rect::new(
        search_x,
        12.0,
        (account_btn.x() - 14.0 - search_x).max(110.0),
        36.0,
    );
    let body_h = (h - header_h() - footer_h()).max(120.0);
    Layout {
        header: Rect::new(0.0, 0.0, w, header_h()),
        search,
        account_btn,
        sync_btn,
        new_mail,
        theme_btns: [
            Rect::new(theme_x, 12.0, 64.0, 36.0),
            Rect::new(theme_x + 64.0, 12.0, 64.0, 36.0),
            Rect::new(theme_x + 128.0, 12.0, 64.0, 36.0),
        ],
        sidebar: Rect::new(0.0, header_h(), SIDEBAR_W, body_h),
        list: Rect::new(SIDEBAR_W, header_h(), LIST_W, body_h),
        reading: Rect::new(
            SIDEBAR_W + LIST_W,
            header_h(),
            (w - SIDEBAR_W - LIST_W).max(200.0),
            body_h,
        ),
        footer: Rect::new(0.0, h - footer_h(), w, footer_h()),
    }
}

/// Vertical space reserved at the sidebar bottom for the
/// rules/outbox summary line. The tool stack must end above
/// this band; before #991 the summary was pinned independently
/// and crossed the bottom door row.
const SIDEBAR_SUMMARY_H: f32 = 30.0;

/// Sidebar vertical metrics, interpolated between three stops
/// so the whole stack (account card, folder rows, tool
/// buttons, door rows, summary) always fits the sidebar height
/// without overlap (#991):
///
/// - roomy: the original geometry, used when the sidebar is
///   tall enough for it;
/// - compact: fits the default 1240x780 window (8 demo
///   folders) with every surface readable;
/// - minimum: for short windows / many folders. Below this,
///   folder rows are windowed around the selected folder
///   instead of overlapping the tool stack.
///
/// Display scaling (125% / 150%) multiplies physical pixels
/// only, so the logical geometry — and this fit — is identical
/// at every scale.
#[derive(Clone, Copy)]
pub(crate) struct SidebarMetrics {
    pub(crate) account_h: f32,
    pub(crate) folders_top: f32,
    pub(crate) folder_pitch: f32,
    pub(crate) folder_h: f32,
    pub(crate) stack_gap: f32,
    pub(crate) tool_h: f32,
    pub(crate) tool_gap: f32,
    pub(crate) carddav_gap: f32,
    pub(crate) carddav_h: f32,
    pub(crate) door_gap: f32,
    pub(crate) door_h: f32,
    pub(crate) mini_gap: f32,
    pub(crate) mini_h: f32,
}

impl SidebarMetrics {
    const ROOMY: SidebarMetrics = SidebarMetrics {
        account_h: 82.0,
        folders_top: 122.0,
        folder_pitch: 40.0,
        folder_h: 38.0,
        stack_gap: 12.0,
        tool_h: 34.0,
        tool_gap: 5.0,
        carddav_gap: 8.0,
        carddav_h: 40.0,
        door_gap: 5.0,
        door_h: 30.0,
        mini_gap: 3.0,
        mini_h: 17.0,
    };
    const COMPACT: SidebarMetrics = SidebarMetrics {
        account_h: 68.0,
        folders_top: 100.0,
        folder_pitch: 32.0,
        folder_h: 30.0,
        stack_gap: 8.0,
        tool_h: 27.0,
        tool_gap: 4.0,
        carddav_gap: 6.0,
        carddav_h: 32.0,
        door_gap: 4.0,
        door_h: 30.0,
        mini_gap: 3.0,
        mini_h: 17.0,
    };
    const MINIMUM: SidebarMetrics = SidebarMetrics {
        account_h: 56.0,
        folders_top: 84.0,
        folder_pitch: 24.0,
        folder_h: 22.0,
        stack_gap: 6.0,
        tool_h: 24.0,
        tool_gap: 3.0,
        carddav_gap: 4.0,
        carddav_h: 28.0,
        door_gap: 3.0,
        door_h: 28.0,
        mini_gap: 2.0,
        mini_h: 15.0,
    };

    fn lerp(a: SidebarMetrics, b: SidebarMetrics, t: f32) -> SidebarMetrics {
        let m = |x: f32, y: f32| x + (y - x) * t;
        SidebarMetrics {
            account_h: m(a.account_h, b.account_h),
            folders_top: m(a.folders_top, b.folders_top),
            folder_pitch: m(a.folder_pitch, b.folder_pitch),
            folder_h: m(a.folder_h, b.folder_h),
            stack_gap: m(a.stack_gap, b.stack_gap),
            tool_h: m(a.tool_h, b.tool_h),
            tool_gap: m(a.tool_gap, b.tool_gap),
            carddav_gap: m(a.carddav_gap, b.carddav_gap),
            carddav_h: m(a.carddav_h, b.carddav_h),
            door_gap: m(a.door_gap, b.door_gap),
            door_h: m(a.door_h, b.door_h),
            mini_gap: m(a.mini_gap, b.mini_gap),
            mini_h: m(a.mini_h, b.mini_h),
        }
    }

    /// Height of the tool stack from Smart folders through the
    /// last mini door row (leap32/33/34).
    pub(crate) fn tools_h(&self) -> f32 {
        self.tool_h * 3.0
            + self.tool_gap * 2.0
            + self.carddav_gap
            + self.carddav_h
            + (self.door_gap + self.door_h) * 3.0
            + (self.mini_gap + self.mini_h) * 3.0
    }

    /// Sidebar height this stop needs for `folders` rows,
    /// summary band included.
    fn needed_h(&self, folders: usize) -> f32 {
        self.folders_top
            + self.folder_pitch * folders as f32
            + self.stack_gap
            + self.tools_h()
            + SIDEBAR_SUMMARY_H
    }
}

pub(crate) fn sidebar_metrics(app: &App, l: &Layout) -> SidebarMetrics {
    let folders = app.display_folders().len();
    let avail = l.sidebar.height();
    let (roomy, compact, minimum) = (
        SidebarMetrics::ROOMY,
        SidebarMetrics::COMPACT,
        SidebarMetrics::MINIMUM,
    );
    if avail >= roomy.needed_h(folders) {
        roomy
    } else if avail >= compact.needed_h(folders) {
        let t = (avail - compact.needed_h(folders))
            / (roomy.needed_h(folders) - compact.needed_h(folders));
        SidebarMetrics::lerp(compact, roomy, t)
    } else if avail >= minimum.needed_h(folders) {
        let t = (avail - minimum.needed_h(folders))
            / (compact.needed_h(folders) - minimum.needed_h(folders));
        SidebarMetrics::lerp(minimum, compact, t)
    } else {
        minimum
    }
}

/// How many folder rows fit above the tool stack at the
/// current metrics. Equals the folder count except in very
/// short sidebars / with very many folders, where rows are
/// windowed (see `folder_rows`) rather than overlapped.
fn sidebar_folder_capacity(app: &App, l: &Layout) -> usize {
    let m = sidebar_metrics(app, l);
    let room = l.sidebar.height() - SIDEBAR_SUMMARY_H - m.tools_h() - m.stack_gap - m.folders_top;
    // +0.5 absorbs float rounding when the interpolated
    // metrics need exactly the available height.
    (((room + 0.5) / m.folder_pitch).floor() as i32).max(1) as usize
}

fn account_card_rect(app: &App, l: &Layout) -> Rect {
    Rect::new(
        l.sidebar.x() + 14.0,
        l.sidebar.y() + 14.0,
        l.sidebar.width() - 28.0,
        sidebar_metrics(app, l).account_h,
    )
}

fn folder_rows(app: &App, l: &Layout) -> Vec<(String, Rect)> {
    let m = sidebar_metrics(app, l);
    let folders = app.display_folders();
    // Window the rows around the selected folder when they
    // cannot all fit, so the selection is always visible and
    // no row ever runs under the tool stack.
    let capacity = sidebar_folder_capacity(app, l).min(folders.len().max(1));
    let start = if folders.len() <= capacity {
        0
    } else {
        let selected = folders
            .iter()
            .position(|f| f.id == app.folder_id)
            .unwrap_or(0);
        selected
            .saturating_sub(capacity / 2)
            .min(folders.len() - capacity)
    };
    let x = l.sidebar.x() + 12.0;
    let w = l.sidebar.width() - 24.0;
    let mut y = l.sidebar.y() + m.folders_top;
    folders
        .iter()
        .skip(start)
        .take(capacity)
        .map(|f| {
            let r = Rect::new(x, y, w, m.folder_h);
            y += m.folder_pitch;
            (f.id.clone(), r)
        })
        .collect()
}

/// Rules/outbox summary band pinned to the sidebar bottom.
/// The tool stack is laid out to end above this rect.
fn sidebar_summary_rect(l: &Layout) -> Rect {
    Rect::new(
        l.sidebar.x() + 20.0,
        l.sidebar.bottom() - SIDEBAR_SUMMARY_H,
        l.sidebar.width() - 40.0,
        SIDEBAR_SUMMARY_H - 4.0,
    )
}

fn chip_rects(l: &Layout) -> [(Filter, Rect); 3] {
    let y = l.list.y() + 66.0;
    let x = l.list.x() + 20.0;
    [
        (Filter::All, Rect::new(x, y, 64.0, 30.0)),
        (Filter::Unread, Rect::new(x + 72.0, y, 92.0, 30.0)),
        (Filter::Flagged, Rect::new(x + 172.0, y, 96.0, 30.0)),
    ]
}

fn message_rows(app: &App, l: &Layout) -> Vec<(String, Rect)> {
    let top = l.list.y() + 108.0;
    let max_rows = ((l.list.bottom() - top) / row_h()).floor().max(0.0) as usize;
    app.visible_ids()
        .into_iter()
        .take(max_rows)
        .enumerate()
        .map(|(i, id)| {
            (
                id,
                Rect::new(
                    l.list.x() + 10.0,
                    top + i as f32 * row_h(),
                    l.list.width() - 20.0,
                    row_h() - 4.0,
                ),
            )
        })
        .collect()
}

/// Reading-pane actions: Reply, Forward, Flag, Archive,
/// Trash/Delete, and Mark read/unread (Edit draft in Drafts).
/// Reading-pane action labels in the UI locale, with the
/// state-dependent variants (archive/trash/draft/read).
fn action_labels(app: &App) -> [&'static str; 6] {
    let msg = app.selected_message();
    let kind = msg
        .and_then(|m| app.store.folder(&m.folder_id))
        .map(|f| f.kind);
    [
        app.t("reply"),
        app.t("forward"),
        app.t("flag"),
        if kind == Some(FolderKind::Archive) {
            app.t("to_inbox")
        } else {
            app.t("archive")
        },
        if kind == Some(FolderKind::Trash) {
            if msg.is_some_and(|m| app.confirm_delete.as_deref() == Some(m.id.as_str())) {
                app.t("confirm")
            } else {
                app.t("delete")
            }
        } else {
            app.t("trash")
        },
        if kind == Some(FolderKind::Drafts) {
            app.t("edit_draft")
        } else if msg.is_some_and(|m| m.flags.read) {
            app.t("mark_unread")
        } else {
            app.t("mark_read")
        },
    ]
}

/// Action buttons sized to their localized labels (icon +
/// text + padding, estimated per character since click/a11y
/// geometry has no text engine) and wrapped to a second row
/// when a locale's labels exceed the reading pane, instead
/// of clipping or overlapping.
fn action_rects(app: &App, l: &Layout) -> [Rect; 6] {
    let start_x = l.reading.x() + 28.0;
    let right = l.reading.right() - 28.0;
    let mut x = start_x;
    let mut y = l.reading.y() + 168.0;
    let mut out = [Rect::new(0.0, 0.0, 0.0, 0.0); 6];
    for (i, label) in action_labels(app).iter().enumerate() {
        let w = 50.0 + label.chars().count() as f32 * 6.8;
        if x > start_x && x + w > right {
            x = start_x;
            y += 42.0;
        }
        out[i] = Rect::new(x, y, w.min(right - start_x), 34.0);
        x += w + 8.0;
    }
    out
}

fn actions_bottom(app: &App, l: &Layout) -> f32 {
    action_rects(app, l)
        .iter()
        .map(|r| r.bottom())
        .fold(0.0, f32::max)
}

/// Reading-pane secondary actions under the main action row:
/// Export .eml always, Unsubscribe when the message carries a
/// List-Unsubscribe header, Export folder (mbox) last.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecondaryAction {
    ExportEml,
    Unsubscribe,
    ListActions,
    ExportMbox,
}

fn secondary_rects(app: &App, l: &Layout) -> Vec<(SecondaryAction, Rect)> {
    let mut kinds = vec![SecondaryAction::ExportEml];
    if app
        .selected_message()
        .is_some_and(|m| !unsubscribe_actions(m).is_empty())
    {
        kinds.push(SecondaryAction::Unsubscribe);
    }
    if app
        .selected_message()
        .is_some_and(|m| assess_mailing_list(m).is_mailing_list())
    {
        kinds.push(SecondaryAction::ListActions);
    }
    kinds.push(SecondaryAction::ExportMbox);
    let start_x = l.reading.x() + 28.0;
    let right = l.reading.right() - 28.0;
    let mut x = start_x;
    let mut y = actions_bottom(app, l) + 8.0;
    let mut out = Vec::new();
    for kind in kinds {
        let label = match kind {
            SecondaryAction::ExportEml => app.t("export_eml"),
            SecondaryAction::Unsubscribe => app.t("unsubscribe"),
            SecondaryAction::ListActions => app.t("list_actions"),
            SecondaryAction::ExportMbox => app.t("export_mbox"),
        };
        let w = 28.0 + label.chars().count() as f32 * 6.2;
        if x > start_x && x + w > right {
            x = start_x;
            y += 40.0;
        }
        out.push((kind, Rect::new(x, y, w.min(right - start_x), 32.0)));
        x += w + 8.0;
    }
    out
}

fn secondary_bottom(app: &App, l: &Layout) -> f32 {
    secondary_rects(app, l)
        .iter()
        .map(|(_, r)| r.bottom())
        .fold(actions_bottom(app, l), f32::max)
}

/// Calendar invite card under the secondary row, when the
/// selected message carries a text/calendar part. Returns
/// (card, [accept, tentative, decline]).
fn invite_rects(app: &App, l: &Layout) -> Option<(Rect, [Rect; 3])> {
    let msg = app.selected_message()?;
    message_invite(msg)?;
    let card = Rect::new(
        l.reading.x() + 28.0,
        secondary_bottom(app, l) + 10.0,
        l.reading.width() - 56.0,
        98.0,
    );
    let mut buttons = [Rect::new(0.0, 0.0, 0.0, 0.0); 3];
    let mut x = card.x() + 16.0;
    for (i, w) in [104.0, 118.0, 104.0].iter().enumerate() {
        buttons[i] = Rect::new(x, card.bottom() - 42.0, *w, 32.0);
        x += w + 8.0;
    }
    Some((card, buttons))
}

/// Top of the thread strip / body, below actions + secondary
/// row + invite card when present.
/// OpenPGP assessment for a message, cached per message id +
/// body hash so decryption/verification runs once, not per
/// frame.
fn pgp_assessment(app: &App, msg: &Message) -> MessageSecurity {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in msg.body_text.bytes().chain(msg.subject.bytes()) {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    if let Some((id, cached_hash, result)) = app.pgp_cache.borrow().as_ref() {
        if id == &msg.id && *cached_hash == hash {
            return result.clone();
        }
    }
    let result = assess_message(msg, &app.keyring, None, now_unix().max(0) as u32);
    *app.pgp_cache.borrow_mut() = Some((msg.id.clone(), hash, result.clone()));
    result
}

/// Reading-pane OpenPGP banner geometry, shared by draw and
/// click. `None` when the selected message has no OpenPGP
/// content.
fn pgp_banner_rect(app: &App, l: &Layout) -> Option<Rect> {
    let msg = app.selected_message()?;
    if pgp_assessment(app, &msg).kind == MessageSecurityKind::None {
        return None;
    }
    let x = l.reading.x() + 28.0;
    let content_w = l.reading.width() - 56.0;
    let threads = app.store.threads_in_folder(&app.folder_id);
    let in_thread = threads
        .iter()
        .any(|th| th.message_ids.contains(&msg.id) && th.count() > 1);
    let mut body_top = if in_thread {
        reading_body_top(app, l) + 56.0
    } else {
        reading_body_top(app, l) + 6.0
    };
    if let Some(safety_h) = safety_banner_height(app, &msg) {
        body_top += safety_h + 14.0;
    }
    Some(Rect::new(x, body_top - 4.0, content_w, 54.0))
}

/// Message-safety assessment (Leap-23 banner), cached per
/// message id + body hash like the OpenPGP assessment.
/// Heuristic triage over metadata and visible text only:
/// not antivirus, links are never fetched.
fn safety_assessment(app: &App, msg: &Message) -> MessageSafety {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in msg
        .body_text
        .bytes()
        .chain(msg.subject.bytes())
        .chain(msg.from.email.bytes())
    {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    for att in &msg.attachments {
        for byte in att.filename.bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    if let Some((id, cached_hash, result)) = app.safety_cache.borrow().as_ref() {
        if id == &msg.id && *cached_hash == hash {
            return result.clone();
        }
    }
    let result = assess_message_safety(msg);
    *app.safety_cache.borrow_mut() = Some((msg.id.clone(), hash, result.clone()));
    result
}

/// Reason lines shown when the safety banner is expanded:
/// sender, then attachments, then links (worst first within
/// each group as assessed), capped for the pane.
fn safety_reason_lines(safety: &MessageSafety) -> Vec<String> {
    let mut lines = Vec::new();
    for reason in &safety.sender.reasons {
        lines.push(format!("Sender: {reason}"));
    }
    for item in &safety.attachments.items {
        if item.risk != RiskLevel::Safe {
            for reason in &item.reasons {
                lines.push(format!("Attachment {}: {reason}", item.filename));
            }
        }
    }
    for link in &safety.links {
        if link.risk != RiskLevel::Safe {
            for reason in &link.reasons {
                lines.push(format!(
                    "Link {}: {reason}",
                    link.host.as_deref().unwrap_or(&link.display)
                ));
            }
        }
    }
    lines.truncate(6);
    lines
}

fn safety_banner_height(app: &App, msg: &Message) -> Option<f32> {
    let safety = safety_assessment(app, msg);
    safety.banner_key()?;
    let expanded = app.safety_expanded.as_deref() == Some(msg.id.as_str());
    let reasons = if expanded {
        safety_reason_lines(&safety).len()
    } else {
        0
    };
    Some(76.0 + reasons as f32 * 16.0)
}

/// Reading-pane safety banner geometry, shared by draw and
/// click. Sits directly below the thread strip, above the
/// OpenPGP/auth banners. `None` for safe mail.
fn safety_banner_rect(app: &App, l: &Layout) -> Option<Rect> {
    let msg = app.selected_message()?;
    let height = safety_banner_height(app, &msg)?;
    let x = l.reading.x() + 28.0;
    let content_w = l.reading.width() - 56.0;
    let threads = app.store.threads_in_folder(&app.folder_id);
    let in_thread = threads
        .iter()
        .any(|th| th.message_ids.contains(&msg.id) && th.count() > 1);
    let body_top = if in_thread {
        reading_body_top(app, l) + 56.0
    } else {
        reading_body_top(app, l) + 6.0
    };
    Some(Rect::new(x, body_top - 4.0, content_w, height))
}

fn reading_body_top(app: &App, l: &Layout) -> f32 {
    match invite_rects(app, l) {
        Some((card, _)) => card.bottom() + 14.0,
        None => secondary_bottom(app, l) + 14.0,
    }
}

/// Account switcher panel geometry: card, one row per
/// account, then (add, edit, close) buttons.
fn accounts_card(app: &App, w: f32, h: f32) -> Rect {
    let rows = app.store.accounts.len().max(1) as f32;
    // Rows + quota strip (Leap-23) + footer.
    let ch = (150.0 + rows * 62.0 + 44.0 + 64.0).min(h - 64.0);
    Rect::new((w - 560.0) / 2.0, (h - ch) / 2.0, 560.0, ch)
}

/// Quota strip rect inside the accounts card, below the
/// account rows and above the footer buttons.
fn accounts_quota_rect(app: &App, card: Rect) -> Rect {
    let y = card.y() + 96.0 + app.store.accounts.len().max(1) as f32 * 62.0 + 4.0;
    Rect::new(card.x() + 28.0, y, card.width() - 56.0, 36.0)
}

fn account_row_rects(app: &App, card: Rect) -> Vec<(String, Rect)> {
    app.store
        .accounts
        .iter()
        .enumerate()
        .map(|(i, a)| {
            (
                a.id.clone(),
                Rect::new(
                    card.x() + 28.0,
                    card.y() + 96.0 + i as f32 * 62.0,
                    card.width() - 56.0,
                    54.0,
                ),
            )
        })
        .collect()
}

fn accounts_footer_rects(app: &App, card: Rect) -> [Rect; 4] {
    let y = accounts_quota_rect(app, card).bottom() + 8.0;
    let x = card.x() + 28.0;
    [
        Rect::new(x, y, 110.0, 38.0),
        Rect::new(x + 118.0, y, 158.0, 38.0),
        Rect::new(x + 284.0, y, 132.0, 38.0),
        Rect::new(card.right() - 28.0 - 76.0, y, 76.0, 38.0),
    ]
}

/// Leap-24 vacation dialog geometry: card, enable toggle,
/// (subject, body, from, until) fields, (save, close).
fn vacation_card(w: f32, h: f32, local: bool) -> Rect {
    let cw = 640.0f32.min(w - 64.0);
    // Local form carries the repeat-window/addresses row.
    let ch = (if local { 640.0f32 } else { 560.0f32 }).min(h - 80.0);
    let ch = (if local { 640.0f32 } else { 560.0 }).min(h - 80.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

fn vacation_rects(card: Rect, local: bool) -> (Rect, [Rect; 6], [Rect; 2]) {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let toggle = Rect::new(x, card.y() + 92.0, 220.0, 38.0);
    let subject = Rect::new(x, card.y() + 162.0, width, 38.0);
    let body = Rect::new(x, card.y() + 232.0, width, 128.0);
    let half = (width - 12.0) / 2.0;
    let from = Rect::new(x, card.y() + 392.0, half, 38.0);
    let until = Rect::new(x + half + 12.0, card.y() + 392.0, half, 38.0);
    let (days, addresses) = if local {
        (
            Rect::new(x, card.y() + 462.0, 180.0, 38.0),
            Rect::new(x + 192.0, card.y() + 462.0, width - 192.0, 38.0),
        )
    } else {
        (Rect::new(0.0, 0.0, 0.0, 0.0), Rect::new(0.0, 0.0, 0.0, 0.0))
    };
    let save = Rect::new(
        card.right() - 28.0 - 196.0,
        card.bottom() - 58.0,
        196.0,
        38.0,
    );
    let close = Rect::new(save.x() - 12.0 - 104.0, card.bottom() - 58.0, 104.0, 38.0);
    (
        toggle,
        [subject, body, from, until, days, addresses],
        [save, close],
    )
}

/// Smart-panel import/export geometry (left column, below the
/// smart folders): (path field, import button, export button).
fn smart_import_rects(card: Rect) -> (Rect, Rect, Rect) {
    let x = card.x() + 28.0;
    let y = card.y() + 126.0 + 7.0 * 44.0 + 24.0;
    (
        Rect::new(x, y, 330.0, 38.0),
        Rect::new(x, y + 48.0, 160.0, 38.0),
        Rect::new(x + 170.0, y + 48.0, 160.0, 38.0),
    )
}

fn rules_card_rect(app: &App, l: &Layout) -> Option<Rect> {
    let m = sidebar_metrics(app, l);
    let folders_bottom = folder_rows(app, l)
        .last()
        .map(|(_, r)| r.bottom())
        .unwrap_or(l.sidebar.y() + m.folders_top);
    let card = Rect::new(
        l.sidebar.x() + 14.0,
        folders_bottom + m.stack_gap + 4.0,
        l.sidebar.width() - 28.0,
        34.0 + app.store.rules.len() as f32 * 24.0,
    );
    // Shown only when the card plus the whole tool stack fits
    // above the summary band; at the default window height it
    // stays hidden (the summary line still reports rule state)
    // instead of pushing the stack over the folder rows (#991).
    (card.bottom() + m.stack_gap + m.tools_h() <= l.sidebar.bottom() - SIDEBAR_SUMMARY_H)
        .then_some(card)
}

fn smart_btn_rect(app: &App, l: &Layout) -> Rect {
    let m = sidebar_metrics(app, l);
    let after_folders = match rules_card_rect(app, l) {
        Some(card) => card.bottom() + m.stack_gap,
        None => {
            folder_rows(app, l)
                .last()
                .map(|(_, r)| r.bottom())
                .unwrap_or(l.sidebar.y() + m.folders_top)
                + m.stack_gap
        }
    };
    // Anchor the stack to the bottom (above the summary band)
    // when there is slack, but never above the last folder
    // row: the old bottom-only anchor overlapped Spam/Trash
    // at the default height (#991). The metrics guarantee
    // both constraints can hold at once.
    let bottom_anchored = l.sidebar.bottom() - SIDEBAR_SUMMARY_H - m.tools_h();
    let y = after_folders.max(bottom_anchored);
    Rect::new(l.sidebar.x() + 14.0, y, l.sidebar.width() - 28.0, m.tool_h)
}

/// Leap-16 key-management entry, below Smart folders.
fn keys_btn_rect(app: &App, l: &Layout) -> Rect {
    let m = sidebar_metrics(app, l);
    let smart = smart_btn_rect(app, l);
    Rect::new(
        smart.x(),
        smart.bottom() + m.tool_gap,
        smart.width(),
        m.tool_h,
    )
}

/// Leap-18 Scheduling replies entry, below OpenPGP keys:
/// the Calendar handoff inbox gets a first-class door
/// instead of hiding inside the key dialog.
fn handoff_btn_rect(app: &App, l: &Layout) -> Rect {
    let m = sidebar_metrics(app, l);
    let keys = keys_btn_rect(app, l);
    Rect::new(keys.x(), keys.bottom() + m.tool_gap, keys.width(), m.tool_h)
}

/// Leap-26 Contacts / Delivery doors, side by side below
/// the CardDAV contacts entry.
fn contacts_btn_rect(app: &App, l: &Layout) -> Rect {
    let m = sidebar_metrics(app, l);
    let carddav = carddav_btn_rect(app, l);
    Rect::new(
        carddav.x(),
        carddav.bottom() + m.door_gap,
        (carddav.width() - 16.0) / 3.0,
        m.door_h,
    )
}
fn delivery_btn_rect(app: &App, l: &Layout) -> Rect {
    let contacts = contacts_btn_rect(app, l);
    Rect::new(
        contacts.right() + 8.0,
        contacts.y(),
        contacts.width(),
        contacts.height(),
    )
}

/// CardDAV contacts entry, below Scheduling replies.
fn carddav_btn_rect(app: &App, l: &Layout) -> Rect {
    let m = sidebar_metrics(app, l);
    let handoff = handoff_btn_rect(app, l);
    Rect::new(
        handoff.x(),
        handoff.bottom() + m.carddav_gap,
        handoff.width(),
        m.carddav_h,
    )
}

fn attachment_rects(app: &App, l: &Layout) -> Vec<Rect> {
    let Some(msg) = app.selected_message() else {
        return Vec::new();
    };
    let x = l.reading.x() + 28.0;
    let content_w = l.reading.width() - 56.0;
    let mut ay = l.reading.bottom() - 20.0 - msg.attachments.len() as f32 * 58.0;
    msg.attachments
        .iter()
        .map(|_| {
            let r = Rect::new(x, ay, content_w.min(420.0), 50.0);
            ay += 58.0;
            r
        })
        .collect()
}

/// Leap-25 save-all button above the attachment cards
/// (only when there is more than one attachment).
fn save_all_rect(app: &App, l: &Layout) -> Option<Rect> {
    let msg = app.selected_message()?;
    if msg.attachments.len() < 2 {
        return None;
    }
    let first = attachment_rects(app, l).into_iter().next()?;
    Some(Rect::new(first.x(), first.y() - 42.0, 210.0, 34.0))
}

/// Undo-send banner: (card, undo button, send-now button).
fn undo_banner_rects(w: f32, h: f32) -> (Rect, Rect, Rect) {
    let card = Rect::new(w / 2.0 - 260.0, h - footer_h() - 68.0, 520.0, 54.0);
    let send = Rect::new(card.right() - 16.0 - 104.0, card.y() + 10.0, 104.0, 34.0);
    let undo = Rect::new(send.x() - 10.0 - 84.0, card.y() + 10.0, 84.0, 34.0);
    (card, undo, send)
}

fn compose_card(w: f32, h: f32) -> Rect {
    let cw = 740.0f32.min(w - 64.0);
    let ch = 580.0f32.min(h - 80.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// Compose fields: To, Cc, Bcc, Subject, Body, attach path.
/// Buttons: Discard, Save draft, Queue, Attach.
fn compose_rects(card: Rect, attachment_count: usize) -> ([Rect; 6], [Rect; 4]) {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    let row = |dy: f32| Rect::new(x, card.y() + dy, w, 38.0);
    let chips_h = if attachment_count > 0 { 36.0 } else { 0.0 };
    let body_y = card.y() + 322.0 + chips_h;
    let fields = [
        row(74.0),
        row(120.0),
        row(166.0),
        row(212.0),
        Rect::new(x, body_y, w, (card.bottom() - 118.0) - body_y),
        Rect::new(x, card.y() + 266.0, w - 116.0, 38.0),
    ];
    let queue = Rect::new(
        card.right() - 28.0 - 168.0,
        card.bottom() - 60.0,
        168.0,
        38.0,
    );
    let save = Rect::new(queue.x() - 12.0 - 118.0, card.bottom() - 60.0, 118.0, 38.0);
    let discard = Rect::new(x, card.bottom() - 60.0, 104.0, 38.0);
    let attach = Rect::new(x + w - 104.0, card.y() + 266.0, 104.0, 38.0);
    (fields, [discard, save, queue, attach])
}

/// OpenPGP sign/encrypt toggle rects on the compose footer,
/// right of Discard.
fn compose_pgp_rects(card: Rect) -> [Rect; 2] {
    let x = card.x() + 28.0;
    [
        Rect::new(x + 116.0, card.bottom() - 60.0, 104.0, 38.0),
        Rect::new(x + 228.0, card.bottom() - 60.0, 118.0, 38.0),
    ]
}

/// Delivery-option chips (DSN / Require TLS / Priority /
/// Hold / Deadline) on their own row above the compose
/// note, so the footer stays uncrowded.
fn compose_delivery_rects(card: Rect) -> [Rect; 5] {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    let chip_w = (w - 4.0 * 8.0) / 5.0;
    let y = card.bottom() - 112.0;
    let mut rects = [Rect::new(x, y, chip_w, 32.0); 5];
    for (i, rect) in rects.iter_mut().enumerate() {
        *rect = Rect::new(x + i as f32 * (chip_w + 8.0), y, chip_w, 32.0);
    }
    rects
}

/// Leap-16 PGP mode chip in the compose header (PGP/MIME
/// multipart vs inline armor), left of the autosave label.
fn compose_pgp_mode_rect(card: Rect) -> Rect {
    Rect::new(card.right() - 28.0 - 118.0, card.y() + 16.0, 118.0, 30.0)
}

fn compose_chip_rects(card: Rect, count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    let chip_w = if count == 0 {
        0.0
    } else {
        (w - (count as f32 - 1.0) * 8.0) / count as f32
    };
    (0..count)
        .map(|i| {
            Rect::new(
                x + i as f32 * (chip_w + 8.0),
                card.y() + 314.0,
                chip_w,
                30.0,
            )
        })
        .collect()
}

/// Smart panel geometry shared by draw + click.
fn smart_card(w: f32, h: f32) -> Rect {
    Rect::new((w - 760.0) / 2.0, (h - 640.0) / 2.0, 760.0, 640.0)
}
/// Builtins + user-saved searches (Leap-25).
fn all_saved_searches(app: &App) -> Vec<SavedSearch> {
    let mut out = SavedSearch::builtins();
    out.extend(app.store.saved_searches.iter().cloned());
    out
}
fn smart_folder_rects(card: Rect, count: usize) -> Vec<Rect> {
    (0..count)
        .map(|i| {
            Rect::new(
                card.x() + 28.0,
                card.y() + 126.0 + i as f32 * 44.0,
                330.0,
                38.0,
            )
        })
        .collect()
}
fn smart_save_search_rect(card: Rect) -> Rect {
    Rect::new(card.right() - 28.0 - 150.0, card.y() + 44.0, 150.0, 32.0)
}
fn snooze_rects(card: Rect) -> Vec<Rect> {
    (0..SnoozePreset::all().len())
        .map(|i| {
            Rect::new(
                card.x() + 392.0,
                card.y() + 126.0 + i as f32 * 50.0,
                340.0,
                42.0,
            )
        })
        .collect()
}
fn template_rects(card: Rect) -> Vec<Rect> {
    let tpl_y = card.y() + 126.0 + 3.0 * 50.0 + 26.0 + 14.0 + 58.0 + 26.0;
    (0..ReplyTemplate::builtins().len())
        .map(|i| Rect::new(card.x() + 392.0, tpl_y + 8.0 + i as f32 * 30.0, 340.0, 28.0))
        .collect()
}
fn smart_footer_rects(card: Rect) -> (Rect, Rect, Rect) {
    // (run rules, manage rules, wake snoozed)
    (
        Rect::new(card.x() + 28.0, card.bottom() - 64.0, 220.0, 38.0),
        Rect::new(card.x() + 260.0, card.bottom() - 64.0, 220.0, 38.0),
        Rect::new(card.x() + 492.0, card.bottom() - 64.0, 240.0, 38.0),
    )
}

// ---------- vector icons (drawn shapes, no emoji, no icon font) ----------
fn icon_envelope(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    let r = Rect::new(cx - 9.0, cy - 6.5, 18.0, 13.0);
    p.border(r, 2.5, 1.7, color);
    p.line(
        Point::new(r.x() + 1.0, r.y() + 2.0),
        Point::new(cx, cy + 1.5),
        1.7,
        color,
    );
    p.line(
        Point::new(r.right() - 1.0, r.y() + 2.0),
        Point::new(cx, cy + 1.5),
        1.7,
        color,
    );
}
fn icon_plane(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.polygon(
        &[
            Point::new(cx - 10.0, cy + 1.0),
            Point::new(cx + 10.0, cy - 8.0),
            Point::new(cx + 3.0, cy + 9.0),
            Point::new(cx - 1.0, cy + 3.0),
        ],
        color,
    );
}
fn icon_pencil(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.line(
        Point::new(cx - 7.0, cy + 7.0),
        Point::new(cx + 5.0, cy - 5.0),
        3.2,
        color,
    );
    p.polygon(
        &[
            Point::new(cx + 3.0, cy - 9.0),
            Point::new(cx + 9.0, cy - 3.0),
            Point::new(cx + 4.0, cy - 2.0),
        ],
        color,
    );
    p.line(
        Point::new(cx - 9.0, cy + 9.0),
        Point::new(cx - 2.0, cy + 9.0),
        1.8,
        color,
    );
}
fn icon_trash(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.line(
        Point::new(cx - 8.0, cy - 6.0),
        Point::new(cx + 8.0, cy - 6.0),
        2.0,
        color,
    );
    p.line(
        Point::new(cx - 3.0, cy - 9.0),
        Point::new(cx + 3.0, cy - 9.0),
        2.0,
        color,
    );
    let body = Rect::new(cx - 6.0, cy - 4.0, 12.0, 13.0);
    p.border(body, 2.0, 1.7, color);
    p.line(
        Point::new(cx - 2.5, cy - 1.0),
        Point::new(cx - 2.5, cy + 6.0),
        1.6,
        color,
    );
    p.line(
        Point::new(cx + 2.5, cy - 1.0),
        Point::new(cx + 2.5, cy + 6.0),
        1.6,
        color,
    );
}
fn icon_archive(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.border(Rect::new(cx - 9.0, cy - 8.0, 18.0, 6.0), 1.5, 1.7, color);
    p.border(Rect::new(cx - 7.0, cy - 2.0, 14.0, 11.0), 1.5, 1.7, color);
    p.line(
        Point::new(cx - 3.0, cy + 2.0),
        Point::new(cx + 3.0, cy + 2.0),
        1.8,
        color,
    );
}
fn icon_shield(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.polygon(
        &[
            Point::new(cx, cy - 10.0),
            Point::new(cx + 8.0, cy - 6.0),
            Point::new(cx + 8.0, cy + 2.0),
            Point::new(cx, cy + 10.0),
            Point::new(cx - 8.0, cy + 2.0),
            Point::new(cx - 8.0, cy - 6.0),
        ],
        color,
    );
}
fn icon_folder(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.polygon(
        &[
            Point::new(cx - 10.0, cy - 6.0),
            Point::new(cx - 3.0, cy - 6.0),
            Point::new(cx - 1.0, cy - 3.0),
            Point::new(cx + 10.0, cy - 3.0),
            Point::new(cx + 10.0, cy + 8.0),
            Point::new(cx - 10.0, cy + 8.0),
        ],
        color,
    );
}
fn icon_outbox(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    p.line(
        Point::new(cx, cy + 2.0),
        Point::new(cx, cy - 9.0),
        2.0,
        color,
    );
    p.polygon(
        &[
            Point::new(cx - 4.5, cy - 5.0),
            Point::new(cx + 4.5, cy - 5.0),
            Point::new(cx, cy - 11.0),
        ],
        color,
    );
    p.border(Rect::new(cx - 10.0, cy + 3.0, 20.0, 7.0), 2.0, 1.7, color);
}
fn icon_flag(p: &mut Painter, cx: f32, cy: f32, color: Color, filled: bool) {
    p.line(
        Point::new(cx - 5.0, cy - 9.0),
        Point::new(cx - 5.0, cy + 9.0),
        2.0,
        color,
    );
    if filled {
        p.polygon(
            &[
                Point::new(cx - 5.0, cy - 9.0),
                Point::new(cx + 8.0, cy - 5.0),
                Point::new(cx - 5.0, cy - 1.0),
            ],
            color,
        );
    } else {
        p.line(
            Point::new(cx - 5.0, cy - 9.0),
            Point::new(cx + 8.0, cy - 5.0),
            1.7,
            color,
        );
        p.line(
            Point::new(cx + 8.0, cy - 5.0),
            Point::new(cx - 5.0, cy - 1.0),
            1.7,
            color,
        );
    }
}
fn icon_clip(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    // Paperclip: outer rounded slot + inner slot.
    p.border(Rect::new(cx - 4.0, cy - 9.0, 8.0, 18.0), 4.0, 1.7, color);
    p.border(Rect::new(cx - 1.5, cy - 5.0, 3.0, 11.0), 1.5, 1.5, color);
}
fn icon_reply(p: &mut Painter, cx: f32, cy: f32, color: Color, forward: bool) {
    let dir = if forward { 1.0 } else { -1.0 };
    p.polygon(
        &[
            Point::new(cx + dir * 9.0, cy - 2.0),
            Point::new(cx + dir * 1.0, cy - 8.0),
            Point::new(cx + dir * 1.0, cy + 4.0),
        ],
        color,
    );
    p.line(
        Point::new(cx + dir * 1.0, cy - 1.0),
        Point::new(cx - dir * 6.0, cy - 1.0),
        2.2,
        color,
    );
    p.line(
        Point::new(cx - dir * 6.0, cy - 1.0),
        Point::new(cx - dir * 6.0, cy + 8.0),
        2.2,
        color,
    );
}
fn folder_icon(p: &mut Painter, kind: FolderKind, cx: f32, cy: f32, color: Color) {
    match kind {
        FolderKind::Inbox => icon_envelope(p, cx, cy, color),
        FolderKind::Outbox => icon_outbox(p, cx, cy, color),
        FolderKind::Sent => icon_plane(p, cx, cy, color),
        FolderKind::Drafts => icon_pencil(p, cx, cy, color),
        FolderKind::Trash => icon_trash(p, cx, cy, color),
        FolderKind::Spam => icon_shield(p, cx, cy, color),
        FolderKind::Archive => icon_archive(p, cx, cy, color),
        FolderKind::Custom => icon_folder(p, cx, cy, color),
    }
}

/// Crab mark: orange shell, two eye stalks, two claws.
fn crab_mark(p: &mut Painter, cx: f32, cy: f32, r: f32) {
    p.circle(Point::new(cx - r * 1.05, cy - r * 0.55), r * 0.42, BRAND);
    p.circle(Point::new(cx + r * 1.05, cy - r * 0.55), r * 0.42, BRAND);
    p.circle(Point::new(cx, cy), r, BRAND);
    p.circle(
        Point::new(cx - r * 0.38, cy - r * 0.32),
        r * 0.20,
        Color::WHITE,
    );
    p.circle(
        Point::new(cx + r * 0.38, cy - r * 0.32),
        r * 0.20,
        Color::WHITE,
    );
    p.circle(
        Point::new(cx - r * 0.38, cy - r * 0.32),
        r * 0.10,
        Color::rgb(0x1b, 0x1b, 0x1b),
    );
    p.circle(
        Point::new(cx + r * 0.38, cy - r * 0.32),
        r * 0.10,
        Color::rgb(0x1b, 0x1b, 0x1b),
    );
}

fn avatar_color(email: &str) -> Color {
    const PALETTE: [Color; 6] = [
        Color::rgb(0x1d, 0x4e, 0x89),
        Color::rgb(0x0f, 0x76, 0x6e),
        Color::rgb(0xb4, 0x53, 0x09),
        Color::rgb(0x6d, 0x28, 0xd9),
        Color::rgb(0xbe, 0x12, 0x3c),
        Color::rgb(0x16, 0x65, 0x2d),
    ];
    let hash = email
        .bytes()
        .fold(0usize, |a, b| a.wrapping_mul(31) + b as usize);
    PALETTE[hash % PALETTE.len()]
}

fn avatar(text: &Text, p: &mut Painter, addr: &Address, cx: f32, cy: f32, r: f32) {
    p.circle(Point::new(cx, cy), r, avatar_color(&addr.email));
    text.draw_center(
        p,
        &addr.initials(),
        cx,
        cy + r * 0.36,
        r * 0.92,
        Color::WHITE,
    );
}

fn pill(text: &Text, p: &mut Painter, label: &str, x: f32, cy: f32, bg: Color, fg: Color) -> f32 {
    let w = text.width(label, 11.5) + 16.0;
    let r = Rect::new(x, cy - 11.0, w, 22.0);
    p.rounded_rect(r, 11.0, bg);
    text.draw_center(p, label, r.center().x, cy + 4.0, 11.5, fg);
    w
}

fn button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: suite::Btn,
    hover: Point,
    kind: ThemeKind,
) {
    let pal = suite::palette(kind);
    let (ink, _) = suite::button_surface(
        p,
        r,
        style,
        &pal,
        suite::BtnState {
            hover: r.contains(hover),
            ..Default::default()
        },
    );
    text.draw_center(p, label, r.center().x, r.center().y + 5.0, 13.5, ink);
}

// ---------- drawing ----------
fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = &app.theme;
    let l = layout(w, h);
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    let now = now_unix();

    // Background: glass gets the deep-sea gradient; content panes
    // stay opaque in every theme (glass is chrome-only).
    if t.is_glass() {
        p.rounded_rect_gradient(
            Rect::new(0.0, 0.0, w, h),
            0.0,
            Color::rgb(0x1e, 0x3a, 0x5f),
            Color::rgb(0x10, 0x1e, 0x33),
        );
        p.circle(Point::new(w * 0.92, h * 0.06), 160.0, BRAND.with_alpha(28));
        p.circle(
            Point::new(w * 0.04, h * 0.96),
            130.0,
            Color::rgb(0x4c, 0xc2, 0xff).with_alpha(22),
        );
    } else {
        p.clear(t.background);
    }

    draw_header(app, text, &mut p, &l);
    draw_sidebar(app, text, &mut p, &l);
    draw_list(app, text, &mut p, &l, now);
    draw_reading(app, text, &mut p, &l, now);
    draw_footer(app, text, &mut p, &l);

    if !app.pending_sends.is_empty() && app.compose.is_none() {
        draw_undo_banner(app, text, &mut p, w, h);
    }
    if app.compose.is_some() {
        draw_compose(app, text, &mut p, w, h);
    }
    if app.setup.is_some() {
        draw_setup(app, text, &mut p, w, h);
    }
    if app.smart_open {
        draw_smart_panel(app, text, &mut p, w, h);
    }
    if app.accounts_open {
        draw_accounts_panel(app, text, &mut p, w, h);
    }
    if app.keys_open {
        draw_keys_dialog(app, text, &mut p, w, h);
    }
    if app.handoff_open {
        draw_handoff_dialog(app, text, &mut p, w, h);
    }
    if app.carddav_open {
        draw_carddav_dialog(app, text, &mut p, w, h);
    }
    if app.vacation.is_some() {
        draw_vacation_dialog(app, text, &mut p, w, h);
    }
    if app.rules.is_some() {
        draw_rules_dialog(app, text, &mut p, w, h);
    }
    if app.contacts.is_some() {
        draw_contacts_dialog(app, text, &mut p, w, h);
    }
    if app.delivery.is_some() {
        draw_delivery_dialog(app, text, &mut p, w, h);
    }
    if app.server_scripts.is_some() {
        draw_server_scripts_dialog(app, text, &mut p, w, h);
    }
    if app.duplicates.is_some() {
        draw_duplicates_dialog(app, text, &mut p, w, h);
    }
    if app.leap30.is_some() {
        draw_leap30_dialog(app, text, &mut p, w, h);
    }
    if app.leap31.is_some() {
        draw_leap31_dialog(app, text, &mut p, w, h);
    }
    if app.leap32.is_some() {
        draw_leap32_dialog(app, text, &mut p, w, h);
    }
    if app.leap33.is_some() {
        draw_leap33_dialog(app, text, &mut p, w, h);
    }
    if app.leap34.is_some() {
        draw_leap34_dialog(app, text, &mut p, w, h);
    }
    // Keyboard focus ring from the shared a11y wiring (only
    // visible for keyboard modality / always-visible setting).
    app.a11y.draw_focus_ring(&mut p, &suite::palette(t.kind));
}

fn draw_header(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    if t.is_glass() {
        p.glass_panel(
            l.header,
            0.0,
            Color::rgb(0x16, 0x2c, 0x47).with_alpha(190),
            6.0,
        );
    } else {
        p.fill_rect(l.header, NAVY);
    }
    crab_mark(p, 34.0, 30.0, 13.0);
    text.draw_bold(p, "Crabby Mail", 58.0, 37.0, 20.0, NAVY_TEXT);
    let demo = app
        .account()
        .map(|a| a.sync_state == SyncState::DemoLocal)
        .unwrap_or(false);
    if demo {
        let x = 58.0 + text.width("Crabby Mail", 20.0) + 16.0;
        pill(
            text,
            p,
            app.t("demo_data"),
            x,
            30.0,
            BRAND.with_alpha(235),
            Color::WHITE,
        );
    }

    // Search.
    let s = l.search;
    let search_bg = Color::WHITE.with_alpha(if app.search_focused { 255 } else { 28 });
    p.rounded_rect(s, 10.0, search_bg);
    if app.search_focused {
        p.border(s, 10.0, 1.6, BRAND);
    } else {
        p.border(s, 10.0, 1.0, Color::WHITE.with_alpha(48));
    }
    let icon_col = if app.search_focused {
        Color::rgb(0x5d, 0x5d, 0x5d)
    } else {
        NAVY_MUTED
    };
    p.circle_border(
        Point::new(s.x() + 19.0, s.center().y - 2.0),
        6.0,
        1.8,
        icon_col,
    );
    p.line(
        Point::new(s.x() + 23.5, s.center().y + 2.5),
        Point::new(s.x() + 28.0, s.center().y + 7.0),
        1.8,
        icon_col,
    );
    if app.query.is_empty() {
        text.draw(
            p,
            app.t("search_mail"),
            s.x() + 38.0,
            s.center().y + 5.0,
            14.0,
            icon_col,
        );
    } else {
        let col = if app.search_focused {
            Color::rgb(0x1b, 0x1b, 0x1b)
        } else {
            NAVY_TEXT
        };
        let shown = text.fit(&app.query, 14.0, s.width() - 54.0);
        text.draw(p, &shown, s.x() + 38.0, s.center().y + 5.0, 14.0, col);
        if app.search_focused {
            let cx = s.x() + 38.0 + text.width(&shown, 14.0) + 2.0;
            p.line(
                Point::new(cx, s.center().y - 8.0),
                Point::new(cx, s.center().y + 8.0),
                1.6,
                BRAND,
            );
        }
    }

    // Account setup + manual sync (IMAP + Outbox drain).
    for (r, label) in [
        (l.account_btn, app.t("accounts")),
        (
            l.sync_btn,
            if app.is_syncing() {
                app.t("syncing")
            } else {
                app.t("sync_now")
            },
        ),
    ] {
        let fill = if r.contains(app.hover) && !app.is_syncing() {
            Color::WHITE.with_alpha(44)
        } else {
            Color::WHITE.with_alpha(24)
        };
        p.rounded_rect(r, 10.0, fill);
        p.border(r, 10.0, 1.0, Color::WHITE.with_alpha(48));
        text.draw_center(p, label, r.center().x, r.center().y + 5.0, 13.5, NAVY_TEXT);
    }

    // New mail.
    let nm = l.new_mail;
    p.rounded_rect(nm, 10.0, BRAND);
    icon_pencil(p, nm.x() + 24.0, nm.center().y, Color::WHITE);
    text.draw(
        p,
        app.t("new_mail"),
        nm.x() + 42.0,
        nm.center().y + 5.0,
        14.0,
        Color::WHITE,
    );

    // Theme segmented control.
    let seg = Rect::new(l.theme_btns[0].x(), 12.0, 64.0 * 3.0, 36.0);
    p.rounded_rect(seg, 10.0, Color::WHITE.with_alpha(24));
    p.border(seg, 10.0, 1.0, Color::WHITE.with_alpha(48));
    for (i, (label, kind)) in [
        (app.t("light"), ThemeKind::Light),
        (app.t("dark"), ThemeKind::Dark),
        (app.t("glass"), ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        let r = l.theme_btns[i];
        if t.kind == *kind {
            p.rounded_rect(
                Rect::new(r.x() + 3.0, r.y() + 3.0, r.width() - 6.0, r.height() - 6.0),
                8.0,
                Color::WHITE,
            );
        }
        let col = if t.kind == *kind { NAVY } else { NAVY_MUTED };
        text.draw_center(p, label, r.center().x, r.center().y + 5.0, 13.0, col);
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    let t = &app.theme;
    if t.is_glass() {
        p.glass_panel(
            l.sidebar,
            0.0,
            Color::rgb(0x12, 0x22, 0x38).with_alpha(205),
            6.0,
        );
    } else {
        p.fill_rect(l.sidebar, NAVY);
    }

    // Account card (click opens account setup).
    let card = account_card_rect(app, l);
    p.rounded_rect(card, 12.0, Color::WHITE.with_alpha(16));
    p.border(card, 12.0, 1.0, Color::WHITE.with_alpha(36));
    if let Some(acc) = app.account() {
        // Compact cards (default window height, #991) scale
        // the inner offsets with the card so name, email and
        // status lines never collide.
        let k = (card.height() / 82.0).clamp(0.68, 1.0);
        let addr = Address::new(Some(&acc.display_name), &acc.email);
        avatar(
            text,
            p,
            &addr,
            card.x() + 32.0,
            card.y() + 30.0 * k,
            17.0 * k,
        );
        text.draw_bold(
            p,
            &text.fit(&acc.display_name, 14.5, card.width() - 70.0),
            card.x() + 58.0,
            card.y() + 27.0 * k,
            14.5,
            NAVY_TEXT,
        );
        text.draw(
            p,
            &text.fit(&acc.email, 12.5, card.width() - 70.0),
            card.x() + 58.0,
            card.y() + 46.0 * k,
            12.5,
            NAVY_MUTED,
        );
        // Honest connection state from the sync session: green
        // only after a completed cycle, red on failure, amber
        // otherwise. Demo data keeps its own label.
        let (dot, label) =
            if acc.sync_state == SyncState::DemoLocal && !account_is_configured(Some(acc)) {
                (
                    Color::rgb(0xf5, 0x9e, 0x0b),
                    acc.sync_state.label().to_string(),
                )
            } else {
                let dot = match app.session.phase {
                    SyncPhase::Connected => Color::rgb(0x22, 0xc5, 0x5e),
                    SyncPhase::Failed => Color::rgb(0xef, 0x44, 0x44),
                    _ => Color::rgb(0xf5, 0x9e, 0x0b),
                };
                (dot, app.session.phase.label().to_string())
            };
        p.circle(
            Point::new(card.x() + 20.0, card.bottom() - 15.0 * k),
            4.0,
            dot,
        );
        text.draw(
            p,
            &text.fit(&label, 12.0, card.width() - 48.0),
            card.x() + 31.0,
            card.bottom() - 11.0 * k,
            12.0,
            NAVY_MUTED,
        );
    }

    text.draw(
        p,
        app.t("folders"),
        l.sidebar.x() + 24.0,
        l.sidebar.y() + sidebar_metrics(app, l).folders_top - 4.0,
        11.0,
        NAVY_MUTED,
    );
    for (folder_id, r) in folder_rows(app, l) {
        let Some(folder) = app.store.folder(&folder_id) else {
            continue;
        };
        let selected = folder_id == app.folder_id;
        if selected {
            p.rounded_rect(r, 9.0, Color::WHITE.with_alpha(30));
            let inset = (r.height() * 0.2).min(7.0);
            p.rounded_rect(
                Rect::new(r.x(), r.y() + inset, 3.5, r.height() - inset * 2.0),
                1.75,
                BRAND,
            );
        } else if r.contains(app.hover) {
            p.rounded_rect(r, 9.0, Color::WHITE.with_alpha(14));
        }
        let icon_col = if selected { Color::WHITE } else { NAVY_MUTED };
        folder_icon(p, folder.kind, r.x() + 24.0, r.center().y, icon_col);
        let label_col = if selected { Color::WHITE } else { NAVY_TEXT };
        let folder_name = folder_label(app.locale, folder.kind, &folder.name);
        if selected {
            text.draw_bold(
                p,
                &folder_name,
                r.x() + 46.0,
                r.center().y + 5.0,
                14.0,
                label_col,
            );
        } else {
            text.draw(
                p,
                &folder_name,
                r.x() + 46.0,
                r.center().y + 5.0,
                14.0,
                label_col,
            );
        }
        // Badge: the server-reported unseen count when the last
        // sync carried LIST-STATUS counts (the local store may
        // hold only a synced subset), else the local unread
        // count. Likewise the plain total prefers the server's
        // message count when known.
        let server = folder.remote_status;
        let unread = server
            .and_then(|st| st.unseen)
            .map(|n| n as usize)
            .unwrap_or_else(|| app.store.unread_count_at(&folder_id, now_unix()));
        if unread > 0 {
            let label = unread.to_string();
            let w = text.width(&label, 11.5) + 14.0;
            pill(
                text,
                p,
                &label,
                r.right() - 12.0 - w,
                r.center().y,
                BRAND,
                Color::WHITE,
            );
        } else {
            let total = server
                .and_then(|st| st.messages)
                .map(|n| n as usize)
                .unwrap_or_else(|| {
                    app.store
                        .folder_messages(&folder_id)
                        .iter()
                        .filter(|m| !app.store.is_snoozed(&m.id, now_unix()))
                        .count()
                });
            if total > 0 {
                text.draw_right(
                    p,
                    &total.to_string(),
                    r.right() - 14.0,
                    r.center().y + 4.5,
                    12.0,
                    NAVY_MUTED,
                );
            }
        }
    }

    // Rules card under the folder list; rows toggle rules.
    if let Some(rules_card) = rules_card_rect(app, l) {
        p.rounded_rect(rules_card, 12.0, Color::WHITE.with_alpha(10));
        p.border(rules_card, 12.0, 1.0, Color::WHITE.with_alpha(28));
        text.draw(
            p,
            app.t("rules_toggle"),
            rules_card.x() + 14.0,
            rules_card.y() + 22.0,
            11.0,
            NAVY_MUTED,
        );
        for (i, rule) in app.store.rules.iter().enumerate() {
            let ry = rules_card.y() + 46.0 + i as f32 * 24.0;
            p.circle(
                Point::new(rules_card.x() + 18.0, ry - 4.0),
                3.5,
                if rule.enabled {
                    Color::rgb(0x22, 0xc5, 0x5e)
                } else {
                    NAVY_MUTED
                },
            );
            text.draw(
                p,
                &text.fit(&rule.name, 12.5, rules_card.width() - 44.0),
                rules_card.x() + 30.0,
                ry,
                12.5,
                NAVY_TEXT,
            );
        }
    }

    // Smart folders & snooze entry point (Ctrl+K).
    let smart_btn = smart_btn_rect(app, l);
    p.rounded_rect(
        smart_btn,
        11.0,
        if smart_btn.contains(app.hover) {
            Color::WHITE.with_alpha(30)
        } else {
            Color::WHITE.with_alpha(16)
        },
    );
    p.border(smart_btn, 11.0, 1.0, Color::WHITE.with_alpha(36));
    p.circle(
        Point::new(smart_btn.x() + 20.0, smart_btn.center().y),
        5.0,
        BRAND,
    );
    text.draw_bold(
        p,
        app.t("smart_folders"),
        smart_btn.x() + 34.0,
        smart_btn.center().y + 5.0,
        13.0,
        NAVY_TEXT,
    );
    if !app.store.snoozed.is_empty() {
        text.draw_right(
            p,
            &format!("{} snoozed", app.store.snoozed.len()),
            smart_btn.right() - 12.0,
            smart_btn.center().y + 4.5,
            11.5,
            NAVY_MUTED,
        );
    }

    // Leap-16: OpenPGP key management entry.
    let keys_btn = keys_btn_rect(app, l);
    p.rounded_rect(
        keys_btn,
        11.0,
        if keys_btn.contains(app.hover) {
            Color::WHITE.with_alpha(30)
        } else {
            Color::WHITE.with_alpha(16)
        },
    );
    p.border(keys_btn, 11.0, 1.0, Color::WHITE.with_alpha(36));
    // Key glyph: ring + stem, drawn vector (no emoji).
    p.circle_border(
        Point::new(keys_btn.x() + 18.0, keys_btn.center().y),
        6.0,
        1.8,
        BRAND,
    );
    p.line(
        Point::new(keys_btn.x() + 23.0, keys_btn.center().y + 4.0),
        Point::new(keys_btn.x() + 30.0, keys_btn.center().y + 9.0),
        1.8,
        BRAND,
    );
    text.draw_bold(
        p,
        "OpenPGP keys",
        keys_btn.x() + 38.0,
        keys_btn.center().y + 5.0,
        13.0,
        NAVY_TEXT,
    );
    text.draw_right(
        p,
        &format!("{} in keyring", app.keyring.keys.len()),
        keys_btn.right() - 12.0,
        keys_btn.center().y + 4.5,
        11.5,
        NAVY_MUTED,
    );

    // Leap-18: Scheduling replies (Calendar handoff inbox).
    let handoff_btn = handoff_btn_rect(app, l);
    p.rounded_rect(
        handoff_btn,
        11.0,
        if handoff_btn.contains(app.hover) {
            Color::WHITE.with_alpha(30)
        } else {
            Color::WHITE.with_alpha(16)
        },
    );
    p.border(handoff_btn, 11.0, 1.0, Color::WHITE.with_alpha(36));
    // Calendar glyph: page + rings, drawn vector.
    p.border(
        Rect::new(
            handoff_btn.x() + 13.0,
            handoff_btn.center().y - 8.0,
            16.0,
            16.0,
        ),
        3.0,
        1.8,
        BRAND,
    );
    p.line(
        Point::new(handoff_btn.x() + 13.0, handoff_btn.center().y - 3.0),
        Point::new(handoff_btn.x() + 29.0, handoff_btn.center().y - 3.0),
        1.8,
        BRAND,
    );
    text.draw_bold(
        p,
        "Scheduling replies",
        handoff_btn.x() + 38.0,
        handoff_btn.center().y + 5.0,
        13.0,
        NAVY_TEXT,
    );
    let (queueable, blocked, _) = handoff_counts(&app.handoff_entries);
    text.draw_right(
        p,
        &if queueable + blocked == 0 {
            "none".to_string()
        } else {
            format!("{}", queueable + blocked)
        },
        handoff_btn.right() - 12.0,
        handoff_btn.center().y + 4.5,
        11.5,
        NAVY_MUTED,
    );

    // CardDAV contacts sync entry.
    let carddav_btn = carddav_btn_rect(app, l);
    p.rounded_rect(
        carddav_btn,
        11.0,
        if carddav_btn.contains(app.hover) {
            Color::WHITE.with_alpha(30)
        } else {
            Color::WHITE.with_alpha(16)
        },
    );
    p.border(carddav_btn, 11.0, 1.0, Color::WHITE.with_alpha(36));
    // Address-book glyph: book + tab, drawn vector.
    p.border(
        Rect::new(
            carddav_btn.x() + 14.0,
            carddav_btn.center().y - 8.0,
            14.0,
            16.0,
        ),
        3.0,
        1.8,
        BRAND,
    );
    p.line(
        Point::new(carddav_btn.x() + 18.0, carddav_btn.center().y - 8.0),
        Point::new(carddav_btn.x() + 18.0, carddav_btn.center().y + 8.0),
        1.8,
        BRAND,
    );
    text.draw_bold(
        p,
        "Contacts (CardDAV)",
        carddav_btn.x() + 38.0,
        carddav_btn.center().y + 5.0,
        13.0,
        NAVY_TEXT,
    );
    text.draw_right(
        p,
        &format!("{}", app.address_book.contacts.len()),
        carddav_btn.right() - 12.0,
        carddav_btn.center().y + 4.5,
        11.5,
        NAVY_MUTED,
    );

    // Leap-26: Contacts + Delivery doors.
    for (btn, key, count) in [
        (
            contacts_btn_rect(app, l),
            "contacts",
            app.store.address_book.contacts.len(),
        ),
        (
            delivery_btn_rect(app, l),
            "delivery",
            app.delivery_reports().len(),
        ),
    ] {
        p.rounded_rect(
            btn,
            11.0,
            if btn.contains(app.hover) {
                Color::WHITE.with_alpha(30)
            } else {
                Color::WHITE.with_alpha(16)
            },
        );
        p.border(btn, 11.0, 1.0, Color::WHITE.with_alpha(36));
        text.draw_center(
            p,
            &text.fit(app.t(key), 11.5, btn.width() - 10.0),
            btn.center().x,
            btn.center().y - 2.0,
            11.5,
            NAVY_TEXT,
        );
        text.draw_center(
            p,
            &format!("{count}"),
            btn.center().x,
            btn.center().y + 10.0,
            10.5,
            NAVY_MUTED,
        );
    }

    // Leap-29: Server Scripts + Duplicates doors.
    draw_leap29_doors(app, text, p, l);
    // Leap-30: Mailing list + Compose crypto doors.
    draw_leap30_doors(app, text, p, l);
    // Leap-31: Certs + Templates + Reminders doors.
    draw_leap31_doors(app, text, p, l);
    // Leap-32: Contacts32 + Import/Export + Smart + Diagnostics doors.
    draw_leap32_doors(app, text, p, l);
    // Leap-33: Query + Retain + Source + Identity doors.
    draw_leap33_doors(app, text, p, l);
    // Leap-34: Focus + Waiting + Attach + Forecast doors.
    draw_leap34_doors(app, text, p, l);

    // Rules + queue summary in its reserved bottom band; the
    // tool stack above is laid out to end before this rect,
    // so the line can no longer cross the door rows (#991).
    let summary = sidebar_summary_rect(l);
    p.line(
        Point::new(summary.x(), summary.y() + 4.0),
        Point::new(summary.right(), summary.y() + 4.0),
        1.0,
        Color::WHITE.with_alpha(36),
    );
    let queue_label =
        QueueStatus::summarize(&app.store, &app.account_id, now_unix()).label(now_unix());
    text.draw(
        p,
        &text.fit(
            &format!(
                "{} rules active - {queue_label}",
                app.store.rules.iter().filter(|r| r.enabled).count()
            ),
            12.5,
            summary.width() - 8.0,
        ),
        summary.x() + 4.0,
        summary.y() + 19.0,
        12.5,
        NAVY_MUTED,
    );
}

fn draw_list(app: &App, text: &Text, p: &mut Painter, l: &Layout, now: i64) {
    let t = &app.theme;
    // Opaque paper pane in every theme.
    let bg = if t.is_glass() {
        Color::rgb(0x1c, 0x2f, 0x4a)
    } else {
        t.content
    };
    p.fill_rect(l.list, bg);
    p.line(
        Point::new(l.list.right(), l.list.y()),
        Point::new(l.list.right(), l.list.bottom()),
        1.0,
        t.border,
    );

    let folder_name = match &app.smart_filter {
        Some(search) => search.name.clone(),
        None => app
            .store
            .folder(&app.folder_id)
            .map(|f| folder_label(app.locale, f.kind, &f.name))
            .unwrap_or_default(),
    };
    let visible = app.visible_ids();
    let total = match &app.smart_filter {
        Some(_) => visible.len(),
        None => app
            .store
            .folder_messages(&app.folder_id)
            .iter()
            .filter(|m| !app.store.is_snoozed(&m.id, now))
            .count(),
    };
    let unread = match &app.smart_filter {
        Some(_) => visible
            .iter()
            .filter(|id| {
                app.store
                    .message(id)
                    .map(|m| m.is_unread())
                    .unwrap_or(false)
            })
            .count(),
        None => app.store.unread_count_at(&app.folder_id, now),
    };
    text.draw_bold(
        p,
        &folder_name,
        l.list.x() + 20.0,
        l.list.y() + 34.0,
        21.0,
        t.text,
    );
    let sub = if app.smart_filter.is_some() {
        format!("{total} messages across all folders - click a folder to clear")
    } else if unread > 0 {
        format!("{total} messages - {unread} unread")
    } else {
        format!("{total} messages")
    };
    text.draw(
        p,
        &sub,
        l.list.x() + 20.0,
        l.list.y() + 55.0,
        12.5,
        t.text_muted,
    );

    // Filter chips.
    for (filter, r) in chip_rects(l) {
        let (label, count) = match filter {
            Filter::All => (app.t("all"), total),
            Filter::Unread => (app.t("unread"), unread),
            Filter::Flagged => (
                app.t("flagged"),
                visible
                    .iter()
                    .filter(|id| {
                        app.store
                            .message(id)
                            .map(|m| m.flags.flagged)
                            .unwrap_or(false)
                    })
                    .count(),
            ),
        };
        let on = app.filter == filter;
        p.rounded_rect(r, 15.0, if on { NAVY } else { t.control });
        p.border(r, 15.0, 1.0, if on { NAVY } else { t.border });
        let label = format!("{label} {count}");
        text.draw_center(
            p,
            &label,
            r.center().x,
            r.center().y + 4.5,
            12.5,
            if on { Color::WHITE } else { t.text_muted },
        );
    }

    // Leap-29 conversation-view toggle chip.
    {
        let r = thread_toggle_rect(l);
        let on = app.store.conversation_view.enabled;
        p.rounded_rect(r, 15.0, if on { NAVY } else { t.control });
        p.border(r, 15.0, 1.0, if on { NAVY } else { t.border });
        text.draw_center(
            p,
            &text.fit(app.t("threads"), 12.5, r.width() - 8.0),
            r.center().x,
            r.center().y + 4.5,
            12.5,
            if on { Color::WHITE } else { t.text_muted },
        );
    }
    if app.store.conversation_view.enabled {
        draw_threaded_list(app, text, p, l, now);
        return;
    }

    // Thread sizes for badges.
    let threads = app.store.threads_in_folder(&app.folder_id);
    let mut thread_count: HashMap<String, usize> = HashMap::new();
    for thread in &threads {
        if thread.count() > 1 {
            for id in &thread.message_ids {
                thread_count.insert(id.clone(), thread.count());
            }
        }
    }

    let rows = message_rows(app, l);
    if rows.is_empty() {
        let cx = l.list.center().x;
        let cy = l.list.y() + 220.0;
        icon_envelope(p, cx, cy, t.text_faint);
        let (title, sub) = if app.smart_filter.is_some() {
            (app.t("empty_smart_title"), app.t("empty_smart_sub"))
        } else if !app.query.is_empty() {
            (app.t("empty_search_title"), app.t("empty_search_sub"))
        } else if app.filter != Filter::All {
            (app.t("empty_filter_title"), app.t("empty_filter_sub"))
        } else {
            (app.t("empty_folder_title"), app.t("empty_folder_sub"))
        };
        text.draw_center(p, title, cx, cy + 42.0, 15.0, t.text);
        text.draw_center(p, sub, cx, cy + 64.0, 12.5, t.text_muted);
        return;
    }

    p.push_clip(Rect::new(
        l.list.x(),
        l.list.y() + 104.0,
        l.list.width(),
        l.list.height() - 104.0,
    ));
    for (id, r) in &rows {
        let Some(msg) = app.store.message(id) else {
            continue;
        };
        let selected = app.selected.as_deref() == Some(id.as_str());
        suite::list_row(
            p,
            *r,
            &suite::palette(t.kind),
            r.contains(app.hover),
            selected,
        );
        avatar(text, p, &msg.from, r.x() + 36.0, r.y() + 26.0, 16.0);
        if msg.is_unread() {
            p.circle(Point::new(r.x() + 12.0, r.y() + 26.0), 4.0, BRAND);
        }
        let text_x = r.x() + 62.0;
        let date_label = format_date_label(msg.date_unix, now);
        let date_w = text.width(&date_label, 12.0);
        let name_max = r.right() - 14.0 - date_w - 10.0 - text_x;
        let name = text.fit(&msg.from.display(), 14.0, name_max);
        if msg.is_unread() {
            text.draw_bold(p, &name, text_x, r.y() + 24.0, 14.0, t.text);
        } else {
            text.draw(p, &name, text_x, r.y() + 24.0, 14.0, t.text);
        }
        text.draw_right(
            p,
            &date_label,
            r.right() - 14.0,
            r.y() + 24.0,
            12.0,
            if msg.is_unread() { BRAND } else { t.text_muted },
        );

        // Subject row, with flag / attachment / thread markers.
        let mut markers_w = 0.0;
        if msg.flags.flagged {
            markers_w += 20.0;
        }
        if msg.has_attachment() {
            markers_w += 18.0;
        }
        if thread_count.contains_key(id) {
            markers_w += 34.0;
        }
        let subject = text.fit(
            msg.subject_display(),
            13.5,
            r.right() - 14.0 - markers_w - text_x,
        );
        if msg.is_unread() {
            text.draw_bold(p, &subject, text_x, r.y() + 45.0, 13.5, t.text);
        } else {
            text.draw(p, &subject, text_x, r.y() + 45.0, 13.5, t.text_muted);
        }
        let mut mx = r.right() - 14.0;
        if let Some(count) = thread_count.get(id) {
            let label = count.to_string();
            let w = text.width(&label, 11.0) + 14.0;
            pill(
                text,
                p,
                &label,
                mx - w,
                r.y() + 41.0,
                t.control_hover,
                t.text_muted,
            );
            mx -= w + 6.0;
        }
        if msg.has_attachment() {
            icon_clip(p, mx - 6.0, r.y() + 41.0, t.text_faint);
            mx -= 18.0;
        }
        if msg.flags.flagged {
            icon_flag(p, mx - 7.0, r.y() + 41.0, BRAND, true);
        }

        let snippet = text.fit(&msg.snippet(90), 12.5, r.right() - 14.0 - text_x);
        text.draw(
            p,
            &snippet,
            text_x,
            r.y() + 64.0,
            12.5,
            if selected { t.text_muted } else { t.text_faint },
        );
    }
    p.pop_clip();
}

fn draw_reading(app: &App, text: &Text, p: &mut Painter, l: &Layout, _now: i64) {
    let t = &app.theme;
    // Reading pane is always opaque paper (glass = chrome only).
    let bg = if t.is_glass() {
        t.dialog_surface()
    } else if t.kind == ThemeKind::Dark {
        t.surface
    } else {
        t.content
    };
    p.fill_rect(l.reading, bg);

    let Some(msg) = app.selected_message().cloned() else {
        let cx = l.reading.center().x;
        let cy = l.reading.y() + 240.0;
        crab_mark(p, cx, cy, 22.0);
        text.draw_center(p, app.t("select_message"), cx, cy + 58.0, 16.0, t.text);
        text.draw_center(
            p,
            "Configure an account via Account, or keep using local demo data.",
            cx,
            cy + 80.0,
            13.0,
            t.text_muted,
        );
        return;
    };

    let x = l.reading.x() + 28.0;
    let content_w = l.reading.width() - 56.0;
    // Subject (up to two lines).
    let subject_lines = text.wrap(msg.subject_display(), 22.0, content_w);
    let mut y = l.reading.y() + 40.0;
    for line in subject_lines.iter().take(2) {
        text.draw_bold(p, line, x, y, 22.0, t.text);
        y += 28.0;
    }

    // Sender block.
    let meta_y = l.reading.y() + 92.0;
    avatar(text, p, &msg.from, x + 20.0, meta_y + 8.0, 20.0);
    text.draw_bold(
        p,
        &text.fit(&msg.from.display(), 15.0, content_w - 180.0),
        x + 52.0,
        meta_y + 4.0,
        15.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(&msg.from.email, 12.5, content_w - 180.0),
        x + 52.0,
        meta_y + 23.0,
        12.5,
        t.text_muted,
    );
    text.draw_right(
        p,
        &format_date_full(msg.date_unix),
        l.reading.right() - 28.0,
        meta_y + 4.0,
        12.5,
        t.text_muted,
    );
    let to_label = if msg.to.is_empty() {
        "To: (no recipients)".to_string()
    } else {
        format!(
            "To: {}",
            msg.to
                .iter()
                .map(|a| a.display())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    text.draw(
        p,
        &text.fit(&to_label, 12.5, content_w - 52.0),
        x + 52.0,
        meta_y + 42.0,
        12.5,
        t.text_muted,
    );
    // Labels (internal `imap:` sync labels are bookkeeping,
    // never shown as user labels).
    let mut lx = x + 52.0 + text.width(&text.fit(&to_label, 12.5, 300.0), 12.5) + 14.0;
    for label in msg.labels.iter().filter(|l| !l.starts_with("imap:")) {
        let w = pill(
            text,
            p,
            label,
            lx,
            meta_y + 38.0,
            t.control_hover,
            t.text_muted,
        );
        lx += w + 8.0;
        if lx > l.reading.right() - 80.0 {
            break;
        }
    }

    // Actions.
    let actions = action_rects(app, l);
    let labels = action_labels(app);
    for (i, r) in actions.iter().enumerate() {
        let danger = i == 4;
        let fill = if r.contains(app.hover) {
            t.control_hover
        } else {
            t.control
        };
        p.rounded_rect(*r, 9.0, fill);
        p.border(*r, 9.0, 1.0, t.border);
        let col = if danger { t.danger } else { t.text };
        let icon_cx = r.x() + 20.0;
        let icon_cy = r.center().y;
        match i {
            0 => icon_reply(p, icon_cx, icon_cy, col, false),
            1 => icon_reply(p, icon_cx, icon_cy, col, true),
            2 => icon_flag(
                p,
                icon_cx,
                icon_cy,
                if msg.flags.flagged { BRAND } else { col },
                msg.flags.flagged,
            ),
            3 => icon_archive(p, icon_cx, icon_cy, col),
            4 => icon_trash(p, icon_cx, icon_cy, col),
            _ => icon_envelope(p, icon_cx, icon_cy, col),
        }
        text.draw(p, labels[i], r.x() + 36.0, r.center().y + 5.0, 13.5, col);
    }

    // Secondary actions: export / unsubscribe / mbox.
    for (kind, r) in secondary_rects(app, l) {
        let label = match kind {
            SecondaryAction::ExportEml => app.t("export_eml"),
            SecondaryAction::Unsubscribe => app.t("unsubscribe"),
            SecondaryAction::ListActions => app.t("list_actions"),
            SecondaryAction::ExportMbox => app.t("export_mbox"),
        };
        let fill = if r.contains(app.hover) {
            t.control_hover
        } else {
            t.control
        };
        p.rounded_rect(r, 9.0, fill);
        p.border(r, 9.0, 1.0, t.border);
        text.draw_center(p, label, r.center().x, r.center().y + 4.5, 12.5, t.text);
    }

    // Calendar invite card with RSVP actions.
    if let (Some(invite), Some((card, buttons))) = (message_invite(&msg), invite_rects(app, l)) {
        p.rounded_rect(card, 11.0, t.control);
        p.border(card, 11.0, 1.0, BRAND);
        p.circle(Point::new(card.x() + 20.0, card.y() + 20.0), 5.0, BRAND);
        let title = if invite.is_cancel() {
            format!(
                "{} (cancelled): {}",
                app.t("calendar_invite"),
                invite.summary
            )
        } else {
            format!("{}: {}", app.t("calendar_invite"), invite.summary)
        };
        text.draw_bold(
            p,
            &text.fit(&title, 13.5, card.width() - 48.0),
            card.x() + 34.0,
            card.y() + 25.0,
            13.5,
            t.text,
        );
        let detail = format!(
            "{} - {}{}",
            invite.start_label(),
            invite.organizer,
            if invite.location.is_empty() {
                String::new()
            } else {
                format!(" - {}", invite.location)
            }
        );
        text.draw(
            p,
            &text.fit(&detail, 12.0, card.width() - 32.0),
            card.x() + 16.0,
            card.y() + 42.0,
            12.0,
            t.text_muted,
        );
        if invite.is_request() {
            for (r, key) in buttons.iter().zip(["accept", "tentative", "decline"]) {
                button(
                    text,
                    p,
                    *r,
                    app.t(key),
                    suite::Btn::Normal,
                    app.hover,
                    app.theme.kind,
                );
            }
        }
    }

    // Thread strip.
    let threads = app.store.threads_in_folder(&app.folder_id);
    let thread = threads
        .iter()
        .find(|th| th.message_ids.contains(&msg.id) && th.count() > 1);
    let mut body_top = reading_body_top(app, l) + 6.0;
    if let Some(thread) = thread {
        let strip = Rect::new(x, reading_body_top(app, l), content_w, 34.0);
        p.rounded_rect(strip, 9.0, t.control);
        p.border(strip, 9.0, 1.0, t.border);
        // Stacked-lines thread glyph.
        for i in 0..3 {
            let ly = strip.center().y - 6.0 + i as f32 * 6.0;
            p.line(
                Point::new(strip.x() + 14.0 + i as f32 * 3.0, ly),
                Point::new(strip.x() + 30.0 + i as f32 * 3.0, ly),
                2.0,
                BRAND,
            );
        }
        let label = format!(
            "Thread - {} messages - {}",
            thread.count(),
            thread.participants.join(", ")
        );
        text.draw(
            p,
            &text.fit(&label, 12.5, content_w - 56.0),
            strip.x() + 44.0,
            strip.center().y + 4.5,
            12.5,
            t.text_muted,
        );
        body_top = strip.bottom() + 22.0;
    }

    p.line(
        Point::new(x, body_top - 12.0),
        Point::new(l.reading.right() - 28.0, body_top - 12.0),
        1.0,
        t.border,
    );

    // Message-safety banner (Leap-23): attachment/link/
    // sender heuristic triage. Only caution/dangerous mail
    // banners; safe mail stays quiet. Click expands the
    // reason lines. Nothing is opened or fetched.
    let safety = safety_assessment(app, &msg);
    if let (Some(key), Some(note)) = (safety.banner_key(), safety_banner_rect(app, l)) {
        p.rounded_rect(note, 8.0, t.control);
        let edge = if safety.worst == RiskLevel::Dangerous {
            t.danger
        } else {
            BRAND
        };
        p.border(note, 8.0, 1.0, edge);
        // Warning glyph: triangle + stem + dot (drawn, no emoji).
        let gx = note.x() + 20.0;
        let gy = note.y() + 24.0;
        p.line(
            Point::new(gx, gy - 11.0),
            Point::new(gx - 10.0, gy + 8.0),
            2.0,
            edge,
        );
        p.line(
            Point::new(gx, gy - 11.0),
            Point::new(gx + 10.0, gy + 8.0),
            2.0,
            edge,
        );
        p.line(
            Point::new(gx - 10.0, gy + 8.0),
            Point::new(gx + 10.0, gy + 8.0),
            2.0,
            edge,
        );
        p.line(
            Point::new(gx, gy - 4.0),
            Point::new(gx, gy + 2.0),
            2.2,
            edge,
        );
        p.circle(Point::new(gx, gy + 5.5), 1.4, edge);
        let title = app.t(key);
        let mut ty = note.y() + 20.0;
        for line in text.wrap(title, 12.5, content_w - 60.0).iter().take(2) {
            text.draw_bold(p, line, note.x() + 42.0, ty, 12.5, t.text);
            ty += 16.0;
        }
        text.draw(
            p,
            &text.fit(&safety.summary, 11.5, content_w - 60.0),
            note.x() + 42.0,
            ty + 2.0,
            11.5,
            t.text_muted,
        );
        ty += 18.0;
        let expanded = app.safety_expanded.as_deref() == Some(msg.id.as_str());
        if expanded {
            for line in safety_reason_lines(&safety) {
                text.draw(
                    p,
                    &text.fit(&line, 11.5, content_w - 60.0),
                    note.x() + 42.0,
                    ty,
                    11.5,
                    t.text_muted,
                );
                ty += 16.0;
            }
        }
        text.draw(
            p,
            if expanded {
                app.t("safety_details_hide")
            } else {
                app.t("safety_details_show")
            },
            note.x() + 42.0,
            note.bottom() - 8.0,
            11.5,
            BRAND,
        );
        body_top = note.bottom() + 14.0;
    }

    // OpenPGP banner (Leap-15): signature verdict / encrypted
    // state, with click-to-reveal for decrypted text. The
    // recovered text is shown only after the click and is
    // never written back to the store.
    let pgp = pgp_assessment(app, &msg);
    if pgp.kind != MessageSecurityKind::None {
        if let Some(note) = pgp_banner_rect(app, l) {
            p.rounded_rect(note, 8.0, t.control);
            let valid = pgp.verdicts.iter().any(|v| v.is_valid());
            let invalid = pgp
                .verdicts
                .iter()
                .any(|v| v.kind == SigVerdictKind::Invalid);
            let edge = if invalid {
                t.danger
            } else if valid || pgp.recovered_text.is_some() {
                BRAND
            } else {
                t.border
            };
            p.border(note, 8.0, 1.0, edge);
            // Lock glyph: shackle + body.
            let lx = note.x() + 18.0;
            let ly = note.center().y;
            p.border(Rect::new(lx - 5.0, ly - 12.0, 10.0, 12.0), 5.0, 2.0, edge);
            p.rounded_rect(Rect::new(lx - 8.0, ly - 3.0, 16.0, 13.0), 3.0, edge);
            let lines = text.wrap(&pgp.banner, 12.5, content_w - 60.0);
            let mut ty = note.y() + 20.0;
            for line in lines.iter().take(2) {
                text.draw_bold(p, line, note.x() + 38.0, ty, 12.5, t.text);
                ty += 16.0;
            }
            if pgp.recovered_text.is_some() {
                let revealed = app.pgp_revealed.as_deref() == Some(msg.id.as_str());
                text.draw(
                    p,
                    if revealed {
                        app.t("pgp_hide")
                    } else {
                        app.t("pgp_reveal")
                    },
                    note.x() + 38.0,
                    note.bottom() - 8.0,
                    11.5,
                    BRAND,
                );
            }
            body_top = note.bottom() + 14.0;
        }
    }

    // Sender-authentication banner (Leap-8): only failed /
    // caution verdicts banner; verified and unknown mail
    // stays quiet. Detail line is the recorded SPF/DKIM/DMARC
    // summary (English status detail, like sync errors).
    let mut body_top = body_top;
    if let Some(auth) = msg
        .authentication
        .as_ref()
        .filter(|a| a.verdict.banner_key().is_some())
    {
        let banner = app.t(auth.verdict.banner_key().unwrap());
        let lines = text.wrap(banner, 12.5, content_w - 24.0);
        let shown = lines.len().min(2);
        let note = Rect::new(x, body_top - 4.0, content_w, 34.0 + shown as f32 * 16.0);
        p.rounded_rect(note, 8.0, t.control);
        let edge = if auth.verdict == AuthVerdict::Failed {
            t.danger
        } else {
            BRAND
        };
        p.border(note, 8.0, 1.0, edge);
        let mut ly = note.y() + 18.0;
        for line in lines.iter().take(2) {
            text.draw_bold(p, line, note.x() + 12.0, ly, 12.5, t.text);
            ly += 16.0;
        }
        text.draw(
            p,
            &text.fit(&auth.summary_line(), 11.5, content_w - 24.0),
            note.x() + 12.0,
            ly + 2.0,
            11.5,
            t.text_muted,
        );
        body_top = note.bottom() + 14.0;
    }

    // Leap-26 delivery report + ARC banners. Report mail
    // points at the Delivery center (matched follow-up
    // plan); ARC is structural only, never authentication.
    if msg.report_body.is_some() {
        let sent = crabby_mail::delivery::sent_addresses(&app.store, &app.account_id);
        let sent_refs: Vec<&str> = sent.iter().map(|s| s.as_str()).collect();
        if let Some(report) = crabby_mail::delivery::assess_report(&msg, &sent_refs) {
            let note = Rect::new(x, body_top - 4.0, content_w, 50.0);
            p.rounded_rect(note, 8.0, t.control);
            p.border(
                note,
                8.0,
                1.0,
                if report.hard_bounces > 0 {
                    BRAND
                } else {
                    t.border
                },
            );
            text.draw_bold(
                p,
                &text.fit(app.t("report_banner"), 12.5, content_w - 24.0),
                note.x() + 12.0,
                note.y() + 20.0,
                12.5,
                t.text,
            );
            text.draw(
                p,
                &text.fit(&report.summary, 11.5, content_w - 24.0),
                note.x() + 12.0,
                note.y() + 38.0,
                11.5,
                t.text_muted,
            );
            body_top = note.bottom() + 14.0;
        }
    }
    if let Some(arc) = crabby_mail::delivery::assess_arc(&msg) {
        let note = Rect::new(x, body_top - 4.0, content_w, 50.0);
        p.rounded_rect(note, 8.0, t.control);
        p.border(
            note,
            8.0,
            1.0,
            if arc.structurally_valid {
                t.border
            } else {
                BRAND
            },
        );
        text.draw_bold(
            p,
            &text.fit(app.t("arc_banner"), 12.5, content_w - 24.0),
            note.x() + 12.0,
            note.y() + 20.0,
            12.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(&arc.summary, 11.5, content_w - 24.0),
            note.x() + 12.0,
            note.y() + 38.0,
            11.5,
            t.text_muted,
        );
        body_top = note.bottom() + 14.0;
    }

    // Leap-28 TNEF + S/MIME banners: summaries recorded at
    // import. TNEF was expanded into real attachments/body;
    // S/MIME signature verification never claims chain trust.
    for (banner_key, summary) in [
        ("tnef_banner", &msg.tnef_summary),
        ("smime_banner", &msg.smime_summary),
    ] {
        if let Some(summary) = summary {
            let note = Rect::new(x, body_top - 4.0, content_w, 50.0);
            p.rounded_rect(note, 8.0, t.control);
            p.border(note, 8.0, 1.0, t.border);
            text.draw_bold(
                p,
                &text.fit(app.t(banner_key), 12.5, content_w - 24.0),
                note.x() + 12.0,
                note.y() + 20.0,
                12.5,
                t.text,
            );
            text.draw(
                p,
                &text.fit(summary, 11.5, content_w - 24.0),
                note.x() + 12.0,
                note.y() + 38.0,
                11.5,
                t.text_muted,
            );
            body_top = note.bottom() + 14.0;
        }
    }

    // Leap-30 mailing-list banner (List-Id/Post/Help/
    // Subscribe/Unsubscribe), when the message is list mail.
    draw_list_banner(app, text, p, x, content_w, &mut body_top, &msg);

    // HTML-only mail: safe extracted text, never rendered HTML.
    if msg.is_html_only() {
        let note = Rect::new(x, body_top - 4.0, content_w, 30.0);
        p.rounded_rect(note, 8.0, t.control);
        p.border(note, 8.0, 1.0, t.border);
        text.draw(
            p,
            "HTML mail shown as safe text - images and links are not loaded.",
            note.x() + 12.0,
            note.center().y + 4.5,
            12.0,
            t.text_muted,
        );
        body_top = note.bottom() + 14.0;
    }

    // Body. Revealed OpenPGP text replaces the armor only in
    // the pane, only after the user's click on the banner.
    let revealed_body = if app.pgp_revealed.as_deref() == Some(msg.id.as_str()) {
        pgp.recovered_text.clone()
    } else {
        None
    };
    let lines = text.wrap(
        revealed_body.as_deref().unwrap_or(&msg.display_body()),
        14.5,
        content_w,
    );
    let attachment_reserve = if msg.attachments.is_empty() {
        84.0
    } else {
        28.0 + msg.attachments.len() as f32 * 58.0
            + if msg.attachments.len() >= 2 {
                42.0
            } else {
                0.0
            }
    };
    let max_lines = ((l.reading.bottom() - body_top - attachment_reserve) / 21.0)
        .floor()
        .max(0.0) as usize;
    let mut ly = body_top + 8.0;
    for line in lines.iter().take(max_lines) {
        if !line.is_empty() {
            text.draw(p, line, x, ly, 14.5, t.text);
        }
        ly += 21.0;
    }

    // Attachments pinned above the pane bottom; click saves.
    if let Some(rect) = save_all_rect(app, l) {
        button(
            text,
            p,
            rect,
            &format!(
                "{} ({})",
                app.t("save_all_attachments"),
                msg.attachments.len()
            ),
            suite::Btn::Normal,
            app.hover,
            app.theme.kind,
        );
        let total: u64 = msg.attachments.iter().map(|a| a.size_bytes).sum();
        text.draw(
            p,
            &format!("Total {}", Attachment::metadata("", "", total).size_label()),
            rect.right() + 14.0,
            rect.center().y + 4.5,
            12.5,
            t.text_muted,
        );
    }
    if !msg.attachments.is_empty() {
        for (att, card) in msg.attachments.iter().zip(attachment_rects(app, l)) {
            p.rounded_rect(card, 10.0, t.control);
            p.border(card, 10.0, 1.0, t.border);
            // Document glyph.
            let doc = Rect::new(card.x() + 14.0, card.y() + 10.0, 22.0, 30.0);
            p.rounded_rect(doc, 3.0, BRAND.with_alpha(235));
            text.draw_center(
                p,
                att.filename
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase()
                    .chars()
                    .take(3)
                    .collect::<String>()
                    .as_str(),
                doc.center().x,
                doc.center().y + 4.0,
                9.5,
                Color::WHITE,
            );
            text.draw_bold(
                p,
                &text.fit(&att.filename, 13.5, card.width() - 70.0),
                card.x() + 48.0,
                card.y() + 22.0,
                13.5,
                t.text,
            );
            text.draw(
                p,
                &format!(
                    "{} - {} - {}",
                    att.content_type,
                    att.size_label(),
                    if att.has_data() {
                        "click to save"
                    } else if attachment_refetch_blocker(&app.store, &msg, att).is_none() {
                        "click to fetch from server"
                    } else if att.size_bytes > MAX_REFETCH_ATTACHMENT_BYTES as u64 {
                        "metadata only - too large to fetch"
                    } else {
                        "metadata only"
                    }
                ),
                card.x() + 48.0,
                card.y() + 40.0,
                12.0,
                t.text_muted,
            );
        }
    }
}

/// Leap-24 footer Cancel button while a sync cycle runs
/// (cancels JMAP initial-sync paging; the cycle itself
/// finishes the current page honestly).
fn sync_cancel_rect(l: &Layout) -> Rect {
    Rect::new(
        l.footer.right() - 20.0 - 118.0,
        l.footer.y() + 3.0,
        118.0,
        l.footer.height() - 6.0,
    )
}

fn draw_footer(app: &App, text: &Text, p: &mut Painter, l: &Layout) {
    p.fill_rect(l.footer, NAVY_DEEP);
    let now = now_unix();
    let left = if app.status.is_empty() {
        if account_is_configured(app.account()) || app.session.phase != SyncPhase::NotConfigured {
            app.session.status_line(now)
        } else {
            let queued = app.store.outbox_queue.len();
            if queued > 0 {
                format!(
                    "Demo mailbox - no account connected - {queued} queued in Outbox (Account to configure)"
                )
            } else {
                "Demo mailbox - no account connected - Account to configure IMAP/SMTP".to_string()
            }
        }
    } else {
        app.status.clone()
    };
    let left = if app.idle_label.is_empty() {
        left
    } else {
        format!("{left} - {}", app.idle_label)
    };
    let left_color = match app.session.phase {
        SyncPhase::Failed => Color::rgb(0xf8, 0x71, 0x71),
        SyncPhase::Offline => Color::rgb(0xfb, 0xbf, 0x24),
        SyncPhase::Connected => Color::rgb(0x86, 0xef, 0xac),
        _ => NAVY_MUTED,
    };
    text.draw(
        p,
        &text.fit(&left, 12.0, l.footer.width() - 340.0),
        20.0,
        l.footer.center().y + 4.0,
        12.0,
        left_color,
    );
    let unread: usize = app
        .display_folders()
        .iter()
        .map(|f| app.store.unread_count_at(&f.id, now))
        .sum();
    let right = format!(
        "{} messages - {} unread - {} drafts",
        app.store
            .messages
            .iter()
            .filter(|m| m.account_id == app.account_id)
            .count(),
        unread,
        app.store
            .drafts
            .iter()
            .filter(|d| d.account_id == app.account_id)
            .count()
    );
    if app.is_syncing() && app.sync_cancel.is_some() {
        let cancel = sync_cancel_rect(l);
        p.rounded_rect(cancel, 7.0, Color::WHITE.with_alpha(28));
        p.border(cancel, 7.0, 1.0, NAVY_MUTED.with_alpha(160));
        text.draw_center(
            p,
            app.t("cancel_sync"),
            cancel.center().x,
            cancel.center().y + 4.0,
            12.0,
            NAVY_TEXT,
        );
        text.draw_right(
            p,
            &right,
            cancel.x() - 14.0,
            l.footer.center().y + 4.0,
            12.0,
            NAVY_MUTED,
        );
    } else {
        text.draw_right(
            p,
            &right,
            l.footer.right() - 20.0,
            l.footer.center().y + 4.0,
            12.0,
            NAVY_MUTED,
        );
    }
}

fn draw_undo_banner(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let (card, undo, send) = undo_banner_rects(w, h);
    p.shadow(
        card,
        14.0,
        Point::new(0.0, 8.0),
        22.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 14.0, NAVY);
    p.border(card, 14.0, 1.0, Color::WHITE.with_alpha(48));
    let left = app
        .pending_sends
        .last()
        .and_then(|d| app.undo_queue.seconds_left(&d.id, now_unix()))
        .unwrap_or(0);
    text.draw_bold(
        p,
        &format!("Sending in {left}s"),
        card.x() + 20.0,
        card.center().y - 2.0,
        14.5,
        NAVY_TEXT,
    );
    text.draw(
        p,
        "Not queued yet - undo reopens the draft.",
        card.x() + 20.0,
        card.center().y + 16.0,
        12.0,
        NAVY_MUTED,
    );
    for (r, label, accent) in [
        (undo, app.t("undo"), false),
        (send, app.t("send_now"), true),
    ] {
        p.rounded_rect(
            r,
            9.0,
            if accent {
                BRAND
            } else {
                Color::WHITE.with_alpha(28)
            },
        );
        p.border(r, 9.0, 1.0, Color::WHITE.with_alpha(48));
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 5.0,
            13.0,
            Color::WHITE,
        );
    }
}

fn draw_compose(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.compose else { return };
    let draft = &state.draft;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = compose_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);

    crab_mark(p, card.x() + 36.0, card.y() + 34.0, 11.0);
    text.draw_bold(
        p,
        app.t("new_message"),
        card.x() + 58.0,
        card.y() + 40.0,
        18.0,
        t.text,
    );
    let autosave = draft.autosave_label();
    text.draw_right(
        p,
        &autosave,
        compose_pgp_mode_rect(card).x() - 14.0,
        card.y() + 40.0,
        12.5,
        if draft.dirty { BRAND } else { t.text_muted },
    );
    // Leap-16 PGP mode chip.
    let mode_rect = compose_pgp_mode_rect(card);
    let mode_on = state.pgp_sign || state.pgp_encrypt;
    p.rounded_rect(mode_rect, 9.0, if mode_on { BRAND } else { t.control });
    p.border(mode_rect, 9.0, 1.0, if mode_on { BRAND } else { t.border });
    text.draw_center(
        p,
        state.pgp_mode.label(),
        mode_rect.center().x,
        mode_rect.center().y + 4.5,
        12.5,
        if mode_on { Color::WHITE } else { t.text },
    );

    let (fields, buttons) = compose_rects(card, draft.attachments.len());
    let values = [
        draft.to.join(", "),
        draft.cc.join(", "),
        draft.bcc.join(", "),
        draft.subject.clone(),
        draft.body.clone(),
        state.attach_path.clone(),
    ];
    // To/Cc/Bcc are universal mail notation; the rest of the
    // compose chrome follows the UI locale.
    let labels = ["To", "Cc", "Bcc", app.t("subject"), "", app.t("attach")];
    let placeholders = [
        "name@example.com",
        app.t("optional"),
        app.t("hidden_recipients"),
        app.t("subject"),
        app.t("write_message"),
        app.t("attach_path"),
    ];
    for i in 0..6 {
        let r = fields[i];
        let focused = state.field == i;
        p.rounded_rect(r, 10.0, t.dialog_card());
        p.border(
            r,
            10.0,
            if focused { 1.6 } else { 1.0 },
            if focused { BRAND } else { t.border },
        );
        if i != 4 {
            text.draw(
                p,
                labels[i],
                r.x() + 14.0,
                r.center().y + 5.0,
                13.0,
                t.text_muted,
            );
            let vx = r.x() + 72.0;
            if values[i].is_empty() {
                text.draw(
                    p,
                    placeholders[i],
                    vx,
                    r.center().y + 5.0,
                    14.0,
                    t.text_faint,
                );
            } else {
                let shown = if text.width(&values[i], 14.0) > r.right() - 16.0 - vx {
                    let tail: String = values[i]
                        .chars()
                        .rev()
                        .take(64)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    format!("...{}", text.fit(&tail, 14.0, r.right() - 16.0 - vx - 24.0))
                } else {
                    values[i].clone()
                };
                text.draw(p, &shown, vx, r.center().y + 5.0, 14.0, t.text);
                if focused {
                    let cx = vx + text.width(&shown, 14.0) + 2.0;
                    p.line(
                        Point::new(cx, r.center().y - 8.0),
                        Point::new(cx, r.center().y + 8.0),
                        1.6,
                        BRAND,
                    );
                }
            }
        } else {
            p.push_clip(Rect::new(
                r.x() + 4.0,
                r.y() + 4.0,
                r.width() - 8.0,
                r.height() - 8.0,
            ));
            if values[i].trim().is_empty() {
                text.draw(
                    p,
                    placeholders[i],
                    r.x() + 14.0,
                    r.y() + 28.0,
                    14.0,
                    t.text_faint,
                );
            } else {
                let lines = text.wrap(&values[i], 14.0, r.width() - 28.0);
                let max = ((r.height() - 20.0) / 20.0).floor() as usize;
                let start = lines.len().saturating_sub(max.max(1));
                let mut ly = r.y() + 28.0;
                for line in lines.iter().skip(start) {
                    if !line.is_empty() {
                        text.draw(p, line, r.x() + 14.0, ly, 14.0, t.text);
                    }
                    ly += 20.0;
                }
            }
            p.pop_clip();
        }
    }

    for (att, chip) in draft
        .attachments
        .iter()
        .zip(compose_chip_rects(card, draft.attachments.len()))
    {
        p.rounded_rect(chip, 8.0, t.control);
        p.border(chip, 8.0, 1.0, t.border);
        icon_clip(p, chip.x() + 16.0, chip.center().y, BRAND);
        text.draw(
            p,
            &text.fit(
                &format!("{} ({})  x", att.filename, att.size_label()),
                12.5,
                chip.width() - 36.0,
            ),
            chip.x() + 30.0,
            chip.center().y + 4.5,
            12.5,
            t.text,
        );
    }

    let errors = draft.validate();
    let note = if !state.note.is_empty() {
        state.note.clone()
    } else if errors.is_empty() {
        format!("Queues after a {UNDO_SEND_WINDOW_SECS}s undo window, then sends via SMTP.")
    } else {
        format!("To queue: {}", errors.join("; "))
    };
    // OpenPGP toggles (Leap-15).
    for (rect, label, on) in [
        (
            compose_pgp_rects(card)[0],
            app.t("pgp_sign"),
            state.pgp_sign,
        ),
        (
            compose_pgp_rects(card)[1],
            app.t("pgp_encrypt"),
            state.pgp_encrypt,
        ),
    ] {
        p.rounded_rect(rect, 9.0, if on { BRAND } else { t.control });
        p.border(rect, 9.0, 1.0, if on { BRAND } else { t.border });
        text.draw_center(
            p,
            label,
            rect.center().x,
            rect.center().y + 4.5,
            12.5,
            if on { Color::WHITE } else { t.text },
        );
    }
    // Delivery-option chips: state lives on the draft, so a
    // restored draft shows exactly what will be queued.
    let (delivery_form, delivery_err) =
        DeliveryOptionsForm::from_draft_text(draft.send_options.as_deref());
    for (i, rect) in compose_delivery_rects(card).iter().enumerate() {
        let on = delivery_form.chip_on(i);
        p.rounded_rect(*rect, 9.0, if on { BRAND } else { t.control });
        p.border(*rect, 9.0, 1.0, if on { BRAND } else { t.border });
        text.draw_center(
            p,
            &text.fit(&delivery_form.chip_label(i), 12.0, rect.width() - 12.0),
            rect.center().x,
            rect.center().y + 4.5,
            12.0,
            if on { Color::WHITE } else { t.text },
        );
    }
    let note = match &delivery_err {
        Some(e) => format!("Stored delivery options are invalid: {e}"),
        None => note,
    };
    // Note sits in the gap above the footer buttons, full
    // card width (Leap-16: the old slot between Encrypt and
    // Save draft was ~20px and clipped to "Que...").
    text.draw(
        p,
        &text.fit(&note, 11.5, card.width() - 56.0),
        card.x() + 28.0,
        card.bottom() - 66.0,
        11.5,
        t.text_muted,
    );
    button(
        text,
        p,
        buttons[0],
        app.t("discard"),
        suite::Btn::Danger,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        buttons[1],
        app.t("save_draft"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        buttons[2],
        app.t("queue_send"),
        suite::Btn::Accent,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        buttons[3],
        app.t("attach"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
}

// ---------- account setup dialog ----------

fn setup_card(w: f32, h: f32) -> Rect {
    let cw = 780.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// Field rects in SetupState::field order, plus the two TLS
/// cycle buttons (IMAP, SMTP), footer buttons (Cancel, Save,
/// Save + Sync), the OAuth/remember row, the protocol
/// segmented control (IMAP/SMTP | JMAP, Leap-23) and the
/// JMAP auth-mode cycle button. Field indices are
/// mode-specific: IMAP 0..=8 (name, email, IMAP host/port/
/// user, SMTP host/port/user, password); JMAP 0..=4 (name,
/// email, session URL, username, token/app password).
fn setup_rects(
    card: Rect,
    protocol: AccountProtocol,
) -> (
    [Rect; 9],
    [Rect; 2],
    [Rect; 3],
    [Rect; 3],
    [Rect; 3],
    Rect,
    Rect,
) {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    let half = (w - 16.0) / 2.0;
    let host_w = w - 16.0 - 92.0 - 12.0 - 168.0;
    let row = |y: f32| card.y() + y;
    let hidden = Rect::new(card.x(), card.y(), 0.0, 0.0);
    let fields = match protocol {
        AccountProtocol::ImapSmtp => [
            Rect::new(x, row(104.0), half, 38.0), // display name
            Rect::new(x + half + 16.0, row(104.0), half, 38.0), // email
            Rect::new(x, row(176.0), host_w, 38.0), // IMAP host
            Rect::new(x + host_w + 12.0, row(176.0), 92.0, 38.0), // IMAP port
            Rect::new(x, row(238.0), w, 38.0),    // IMAP username
            Rect::new(x, row(310.0), host_w, 38.0), // SMTP host
            Rect::new(x + host_w + 12.0, row(310.0), 92.0, 38.0), // SMTP port
            Rect::new(x, row(372.0), w, 38.0),    // SMTP username
            Rect::new(x, row(434.0), w, 38.0),    // password
        ],
        AccountProtocol::Pop3Smtp => [
            Rect::new(x, row(104.0), half, 38.0), // display name
            Rect::new(x + half + 16.0, row(104.0), half, 38.0), // email
            Rect::new(x, row(176.0), host_w, 38.0), // POP3 host
            Rect::new(x + host_w + 12.0, row(176.0), 92.0, 38.0), // POP3 port
            // POP3 username shrunk: delete-after-download
            // toggle sits beside it (options rect below).
            Rect::new(x, row(238.0), w - 292.0, 38.0),
            Rect::new(x, row(310.0), host_w, 38.0), // SMTP host
            Rect::new(x + host_w + 12.0, row(310.0), 92.0, 38.0), // SMTP port
            Rect::new(x, row(372.0), w, 38.0),      // SMTP username
            Rect::new(x, row(434.0), w, 38.0),      // password
        ],
        AccountProtocol::Jmap => [
            Rect::new(x, row(104.0), half, 38.0), // display name
            Rect::new(x + half + 16.0, row(104.0), half, 38.0), // email
            Rect::new(x, row(176.0), w, 38.0),    // session URL
            Rect::new(x, row(238.0), w, 38.0),    // username
            Rect::new(x, row(434.0), w, 38.0),    // token / app password
            hidden,
            hidden,
            hidden,
            hidden,
        ],
    };
    let tls = [
        Rect::new(x + host_w + 12.0 + 92.0 + 12.0, row(176.0), 168.0, 38.0),
        Rect::new(x + host_w + 12.0 + 92.0 + 12.0, row(310.0), 168.0, 38.0),
    ];
    let sync = Rect::new(
        card.right() - 28.0 - 150.0,
        card.bottom() - 58.0,
        150.0,
        38.0,
    );
    let save = Rect::new(sync.x() - 12.0 - 104.0, card.bottom() - 58.0, 104.0, 38.0);
    let cancel = Rect::new(x, card.bottom() - 58.0, 104.0, 38.0);
    // OAuth sign-in row (Leap-21): mail-only and combined
    // mail + calendar grants side by side, then the
    // remember-in-keychain toggle. Between the password
    // field and the notes. In JMAP mode the OAuth buttons
    // are replaced by an honest note (the OAuth providers
    // here do not offer JMAP); remember stays.
    let oauth_w = (w - 24.0) * 0.36;
    let oauth_btn = Rect::new(x, row(486.0), oauth_w, 38.0);
    let combined_btn = Rect::new(x + oauth_w + 12.0, row(486.0), oauth_w, 38.0);
    let remember_btn = Rect::new(
        x + 2.0 * oauth_w + 24.0,
        row(486.0),
        w - 2.0 * oauth_w - 24.0,
        38.0,
    );
    // Protocol segmented control, top-right under the vault
    // label.
    let proto_w = 118.0;
    let protocol_btns = [
        Rect::new(
            card.right() - 28.0 - 3.0 * proto_w - 16.0,
            row(52.0),
            proto_w,
            30.0,
        ),
        Rect::new(
            card.right() - 28.0 - 2.0 * proto_w - 8.0,
            row(52.0),
            proto_w,
            30.0,
        ),
        Rect::new(card.right() - 28.0 - proto_w, row(52.0), proto_w, 30.0),
    ];
    // Options cycle button: JMAP auth mode (row between
    // username and the endpoint note), or for POP3 the
    // delete-after-download toggle in the footer middle.
    let jmap_auth_btn = if protocol == AccountProtocol::Pop3Smtp {
        Rect::new(x + w - 280.0, row(238.0), 280.0, 38.0)
    } else {
        Rect::new(x, row(310.0), 280.0, 38.0)
    };
    // Leap-25 autodiscovery: footer middle, between Cancel
    // and Save. Fills IMAP/SMTP from the provider document;
    // hidden in JMAP mode (well-known derivation covers it).
    let discover_btn = Rect::new(x + 116.0, card.bottom() - 58.0, 168.0, 38.0);
    (
        fields,
        tls,
        [cancel, save, sync],
        [oauth_btn, combined_btn, remember_btn],
        protocol_btns,
        jmap_auth_btn,
        discover_btn,
    )
}

fn setup_field_count(protocol: AccountProtocol) -> usize {
    match protocol {
        AccountProtocol::ImapSmtp | AccountProtocol::Pop3Smtp => 9,
        AccountProtocol::Jmap => 5,
    }
}

fn tls_label(tls: TlsMode) -> &'static str {
    match tls {
        TlsMode::ImplicitTls => "Implicit TLS",
        TlsMode::StartTls => "STARTTLS",
        TlsMode::None => "Plaintext (refused)",
    }
}

fn cycle_tls(tls: TlsMode) -> TlsMode {
    // Plaintext is never offered: credentials require TLS.
    match tls {
        TlsMode::ImplicitTls => TlsMode::StartTls,
        _ => TlsMode::ImplicitTls,
    }
}

fn setup_field_value<'a>(form: &'a AccountSetupForm, field: usize) -> &'a str {
    match form.protocol {
        AccountProtocol::Jmap => match field {
            0 => &form.display_name,
            1 => &form.email,
            2 => &form.jmap_session_url,
            3 => &form.jmap_username,
            _ => &form.password,
        },
        AccountProtocol::Pop3Smtp => match field {
            0 => &form.display_name,
            1 => &form.email,
            2 => &form.pop3_host,
            3 => &form.pop3_port,
            4 => &form.pop3_username,
            5 => &form.smtp_host,
            6 => &form.smtp_port,
            7 => &form.smtp_username,
            _ => &form.password,
        },
        AccountProtocol::ImapSmtp => match field {
            0 => &form.display_name,
            1 => &form.email,
            2 => &form.imap_host,
            3 => &form.imap_port,
            4 => &form.imap_username,
            5 => &form.smtp_host,
            6 => &form.smtp_port,
            7 => &form.smtp_username,
            _ => &form.password,
        },
    }
}

fn setup_field_mut<'a>(form: &'a mut AccountSetupForm, field: usize) -> &'a mut String {
    match form.protocol {
        AccountProtocol::Jmap => match field {
            0 => &mut form.display_name,
            1 => &mut form.email,
            2 => &mut form.jmap_session_url,
            3 => &mut form.jmap_username,
            _ => &mut form.password,
        },
        AccountProtocol::Pop3Smtp => match field {
            0 => &mut form.display_name,
            1 => &mut form.email,
            2 => &mut form.pop3_host,
            3 => &mut form.pop3_port,
            4 => &mut form.pop3_username,
            5 => &mut form.smtp_host,
            6 => &mut form.smtp_port,
            7 => &mut form.smtp_username,
            _ => &mut form.password,
        },
        AccountProtocol::ImapSmtp => match field {
            0 => &mut form.display_name,
            1 => &mut form.email,
            2 => &mut form.imap_host,
            3 => &mut form.imap_port,
            4 => &mut form.imap_username,
            5 => &mut form.smtp_host,
            6 => &mut form.smtp_port,
            7 => &mut form.smtp_username,
            _ => &mut form.password,
        },
    }
}

// ---------- OpenPGP key-management dialog (Leap-16/17) ----------

fn keys_card(w: f32, h: f32) -> Rect {
    let cw = 860.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (visible row rects for the current page, primary buttons:
/// Verify, Unverify, Export public, Lookup, Remove, Close;
/// secondary buttons: Generate, Import, Mutual toggle,
/// Prev page, Next page, form/iTIP action)
fn keys_rects(card: Rect, visible_rows: usize) -> (Vec<Rect>, [Rect; 6], [Rect; 6]) {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    let rows = (0..visible_rows.min(4))
        .map(|i| Rect::new(x, card.y() + 92.0 + i as f32 * 58.0, w, 50.0))
        .collect();
    let bw = (w - 5.0 * 10.0) / 6.0;
    let secondary = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 110.0, bw, 36.0)
    });
    let primary = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0)
    });
    (rows, primary, secondary)
}

/// Form field rects inside the panel below the key list.
fn keys_form_rects(card: Rect, field_count: usize) -> Vec<Rect> {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    (0..field_count)
        .map(|i| Rect::new(x, card.y() + 392.0 + i as f32 * 44.0, w, 36.0))
        .collect()
}

/// Lookup-source cycle button (lookup form only).
fn keys_source_rect(card: Rect) -> Rect {
    Rect::new(card.right() - 288.0, card.y() + 338.0, 260.0, 34.0)
}

fn keys_action_label(app: &App) -> &'static str {
    match app.key_manager.form.mode {
        KeyFormMode::List => "Scheduling replies",
        KeyFormMode::Generate => "Generate key",
        KeyFormMode::Import => "Import key",
        KeyFormMode::Lookup => {
            if app.lookup_rx.is_some() {
                "Fetching..."
            } else if app.key_manager.form.lookup_armed_url.is_some() {
                "Confirm fetch"
            } else {
                "Review lookup"
            }
        }
    }
}

fn draw_keys_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = keys_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        "OpenPGP keys",
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(
            "Harvested and fetched keys stay unverified until you check a fingerprint out of band.",
            12.5,
            card.width() - 56.0,
        ),
        card.x() + 28.0,
        card.y() + 70.0,
        12.5,
        t.text_muted,
    );
    text.draw_right(
        p,
        &format!(
            "{} key(s), {} Autocrypt peer(s)",
            app.keyring.keys.len(),
            app.autocrypt_peers.peers.len()
        ),
        card.right() - 28.0,
        card.y() + 42.0,
        12.5,
        t.text_muted,
    );

    let rows = key_rows_with_trust(
        &app.keyring,
        now_unix().max(0) as u32,
        &app.key_manager.trust_records,
    );
    let (start, end) = app.key_manager.pager.range(rows.len());
    let (row_rects, buttons, secondary) = keys_rects(card, end - start);
    if rows.is_empty() {
        text.draw(
            p,
            "Keyring is empty. Use Generate below to create your own key, or Import for a key file.",
            card.x() + 28.0,
            card.y() + 128.0,
            13.5,
            t.text_muted,
        );
        text.draw(
            p,
            "Peer keys also arrive (unverified) from Autocrypt headers, or via a confirmed WKD/keyserver lookup.",
            card.x() + 28.0,
            card.y() + 154.0,
            13.5,
            t.text_muted,
        );
    }
    for (offset, rect) in row_rects.iter().enumerate() {
        let i = start + offset;
        let row = &rows[i];
        let selected = i == app.key_manager.selected.min(rows.len().saturating_sub(1));
        p.rounded_rect(
            *rect,
            10.0,
            if selected { t.control } else { t.dialog_card() },
        );
        p.border(
            *rect,
            10.0,
            if selected { 1.6 } else { 1.0 },
            if selected { BRAND } else { t.border },
        );
        text.draw_bold(
            p,
            &text.fit(&row.user_id, 14.0, rect.width() - 220.0),
            rect.x() + 16.0,
            rect.y() + 21.0,
            14.0,
            t.text,
        );
        text.draw_right(
            p,
            row.trust_label,
            rect.right() - 16.0,
            rect.y() + 21.0,
            12.5,
            if row.trust == KeyTrust::Verified || row.has_secret {
                BRAND
            } else {
                t.text_muted
            },
        );
        text.draw(
            p,
            &text.fit(
                &format!(
                    "{}  {}",
                    row.fingerprint_grouped,
                    if row.status_label.is_empty() {
                        "no usable component".to_string()
                    } else {
                        row.status_label.clone()
                    }
                ),
                12.0,
                rect.width() - 32.0,
            ),
            rect.x() + 16.0,
            rect.y() + 40.0,
            12.0,
            t.text_muted,
        );
    }
    // Pager + preference status line under the list.
    text.draw(
        p,
        &format!(
            "{}   Autocrypt preference: {}",
            app.key_manager.pager.label(rows.len()),
            AutocryptPreference {
                prefer_encrypt: app.key_manager.own_prefer_encrypt
            }
            .label()
        ),
        card.x() + 28.0,
        card.y() + 92.0 + 4.0 * 58.0 + 6.0,
        12.0,
        t.text_muted,
    );

    let panel_y = card.y() + 92.0 + 4.0 * 58.0 + 22.0;
    if app.key_manager.form.mode == KeyFormMode::List {
        // Selected-key detail panel (exactly what Verify
        // would be trusting).
        if let Some(row) = rows.get(app.key_manager.selected.min(rows.len().saturating_sub(1))) {
            text.draw_bold(
                p,
                "Selected key",
                card.x() + 28.0,
                panel_y + 14.0,
                13.5,
                t.text,
            );
            let peer_note = row
                .emails
                .first()
                .and_then(|e| app.autocrypt_peers.peer(e))
                .map(|peer| {
                    format!(
                        "Autocrypt peer: prefer-encrypt={}, last seen {}, via {}",
                        if peer.prefer_encrypt {
                            "mutual"
                        } else {
                            "nopref"
                        },
                        format_date_full(peer.last_seen_unix),
                        if peer.via_gossip {
                            "gossip"
                        } else {
                            "direct header"
                        }
                    )
                })
                .unwrap_or_else(|| "Autocrypt peer: none recorded".into());
            let lines = [
                format!("Fingerprint: {}", row.fingerprint_grouped),
                format!("Key ID: {}   Trust: {}", row.key_id, row.trust_label),
                row.trust_detail.clone(),
                format!(
                    "Capabilities: {}{}",
                    if row.can_sign { "sign " } else { "" },
                    if row.can_encrypt { "encrypt" } else { "" }
                ),
                peer_note,
            ];
            for (i, line) in lines.iter().enumerate() {
                text.draw(
                    p,
                    &text.fit(line, 12.5, card.width() - 56.0),
                    card.x() + 28.0,
                    panel_y + 38.0 + i as f32 * 20.0,
                    12.5,
                    t.text_muted,
                );
            }
        }
    } else {
        // Generate / Import / Lookup form panel.
        let form = &app.key_manager.form;
        text.draw_bold(
            p,
            form.mode.label(),
            card.x() + 28.0,
            panel_y + 14.0,
            13.5,
            t.text,
        );
        if form.mode == KeyFormMode::Lookup {
            let rect = keys_source_rect(card);
            button(
                text,
                p,
                rect,
                &format!("Source: {}", form.lookup_source.label()),
                suite::Btn::Normal,
                app.hover,
                app.theme.kind,
            );
        }
        for (i, rect) in keys_form_rects(card, form.field_count()).iter().enumerate() {
            let focused = i == form.field;
            p.rounded_rect(*rect, 9.0, t.dialog_card());
            p.border(
                *rect,
                9.0,
                if focused { 1.6 } else { 1.0 },
                if focused { BRAND } else { t.border },
            );
            let label = form.field_label(i);
            let value = form.field_value(i);
            let shown = if value.is_empty() {
                label.to_string()
            } else {
                format!("{label}: {value}")
            };
            text.draw(
                p,
                &text.fit(&shown, 13.0, rect.width() - 24.0),
                rect.x() + 12.0,
                rect.y() + 23.0,
                13.0,
                if value.is_empty() {
                    t.text_muted
                } else {
                    t.text
                },
            );
        }
        let hint = match form.mode {
            KeyFormMode::Generate => {
                "Tab moves between fields. The secret key is stored passphrase-protected; the passphrase is never saved."
            }
            KeyFormMode::Import => {
                "Public keys import unverified. A secret-key file needs the passphrase field so it is stored protected."
            }
            KeyFormMode::Lookup => {
                "Review shows the exact URL first; only Confirm fetch makes an HTTPS request. Fetched keys import unverified."
            }
            KeyFormMode::List => "",
        };
        if app.key_manager.notice.is_empty() {
            text.draw(
                p,
                &text.fit(hint, 12.0, card.width() - 56.0),
                card.x() + 28.0,
                card.bottom() - 126.0,
                12.0,
                t.text_muted,
            );
        }
    }

    // Notice / exported armor above the buttons (list mode).
    if app.key_manager.form.mode == KeyFormMode::List {
        if let Some(armor) = &app.key_manager.exported_public_key {
            let mut ly = card.bottom() - 176.0;
            for line in armor.lines().take(1) {
                text.draw(
                    p,
                    &text.fit(line, 11.0, card.width() - 56.0),
                    card.x() + 28.0,
                    ly,
                    11.0,
                    t.text_muted,
                );
                ly += 15.0;
            }
        }
    }
    if !app.key_manager.notice.is_empty() {
        let (notice_y, max_lines) = if app.key_manager.form.mode == KeyFormMode::List {
            (card.bottom() - 158.0, 3)
        } else {
            (card.bottom() - 140.0, 2)
        };
        for (i, line) in text
            .wrap(&app.key_manager.notice, 12.5, card.width() - 56.0)
            .iter()
            .take(max_lines)
            .enumerate()
        {
            text.draw(
                p,
                line,
                card.x() + 28.0,
                notice_y + i as f32 * 17.0,
                12.5,
                t.text,
            );
        }
    }

    let secondary_labels = [
        "Generate",
        "Import",
        if app.key_manager.own_prefer_encrypt {
            "Mutual: on"
        } else {
            "Mutual: off"
        },
        "Prev page",
        "Next page",
        keys_action_label(app),
    ];
    for (i, (rect, label)) in secondary.iter().zip(secondary_labels).enumerate() {
        let active = (i == 0 && app.key_manager.form.mode == KeyFormMode::Generate)
            || (i == 1 && app.key_manager.form.mode == KeyFormMode::Import)
            || (i == 2 && app.key_manager.own_prefer_encrypt)
            || i == 5;
        button(
            text,
            p,
            *rect,
            label,
            if active {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
    let labels = [
        if app.key_manager.verify.is_some() {
            "Verifying..."
        } else {
            "Verify"
        },
        "Unverify",
        "Export public",
        "Lookup",
        if app.key_manager.confirm_remove {
            "Confirm remove"
        } else {
            "Remove"
        },
        "Close",
    ];
    for (i, (rect, label)) in buttons.iter().zip(labels).enumerate() {
        button(
            text,
            p,
            *rect,
            label,
            if i == 4 {
                suite::Btn::Danger
            } else if i == 5 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
    // Leap-18 ceremony overlays the list while open.
    draw_verify_ceremony(app, text, p, card);
}

/// Leap-18 verification ceremony geometry: (panel, typed
/// field, method button, acknowledgement toggle, confirm,
/// cancel). The panel overlays the key list so the whole
/// comparison is visible at once.
fn verify_rects(card: Rect) -> (Rect, Rect, Rect, Rect, Rect, Rect) {
    let panel = Rect::new(card.x() + 28.0, card.y() + 92.0, card.width() - 56.0, 372.0);
    let x = panel.x() + 24.0;
    let w = panel.width() - 48.0;
    let field = Rect::new(x, panel.y() + 118.0, w, 40.0);
    let method = Rect::new(x, panel.y() + 196.0, 300.0, 38.0);
    let ack = Rect::new(x, panel.y() + 246.0, w, 38.0);
    let confirm = Rect::new(
        panel.right() - 24.0 - 190.0,
        panel.bottom() - 58.0,
        190.0,
        40.0,
    );
    let cancel = Rect::new(x, panel.bottom() - 58.0, 120.0, 40.0);
    (panel, field, method, ack, confirm, cancel)
}

fn draw_verify_ceremony(app: &App, text: &Text, p: &mut Painter, card: Rect) {
    let Some(ceremony) = &app.key_manager.verify else {
        return;
    };
    let t = &app.theme;
    let (panel, field, method, ack, confirm, cancel) = verify_rects(card);
    p.shadow(
        panel,
        14.0,
        Point::new(0.0, 8.0),
        22.0,
        Color::BLACK.with_alpha(110),
    );
    p.rounded_rect(panel, 14.0, t.dialog_surface());
    p.border(panel, 14.0, 1.6, BRAND);
    let x = panel.x() + 24.0;
    text.draw_bold(
        p,
        &text.fit(
            &format!("Verify fingerprint - {}", ceremony.user_id),
            16.0,
            panel.width() - 48.0,
        ),
        x,
        panel.y() + 34.0,
        16.0,
        t.text,
    );
    text.draw(
        p,
        "Compare against the fingerprint from the out-of-band source (in person, a call,",
        x,
        panel.y() + 58.0,
        12.5,
        t.text_muted,
    );
    text.draw(
        p,
        "their official site). Type or paste that fingerprint; a key ID is not enough.",
        x,
        panel.y() + 76.0,
        12.5,
        t.text_muted,
    );
    text.draw_bold(
        p,
        &format!(
            "This key: {}",
            fingerprint_chunks(&ceremony.fingerprint).join(" ")
        ),
        x,
        panel.y() + 102.0,
        13.5,
        t.text,
    );
    p.rounded_rect(field, 9.0, t.dialog_card());
    p.border(field, 9.0, 1.6, BRAND);
    let shown = if ceremony.typed.is_empty() {
        "Fingerprint you checked out of band".to_string()
    } else {
        ceremony.typed.clone()
    };
    text.draw(
        p,
        &text.fit(&shown, 13.0, field.width() - 24.0),
        field.x() + 12.0,
        field.center().y + 4.5,
        13.0,
        if ceremony.typed.is_empty() {
            t.text_muted
        } else {
            t.text
        },
    );
    // Chunk-by-chunk comparison: matched groups in brand,
    // divergent groups in danger, untyped groups muted.
    let chunks = fingerprint_chunks(&ceremony.fingerprint);
    let states = ceremony.chunk_states();
    let mut cx = x;
    for (chunk, state) in chunks.iter().zip(states.iter()) {
        let color = match state {
            Some(true) => BRAND,
            Some(false) => t.danger,
            None => t.text_muted,
        };
        text.draw_bold(p, chunk, cx, panel.y() + 182.0, 13.5, color);
        cx += 52.0;
    }
    text.draw(
        p,
        &text.fit(&ceremony.guidance(), 12.0, panel.width() - 48.0 - 316.0),
        method.x() + 316.0,
        method.center().y + 4.0,
        12.0,
        t.text_muted,
    );
    button(
        text,
        p,
        method,
        &format!("Checked: {}", ceremony.method.label()),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    p.rounded_rect(ack, 9.0, t.dialog_card());
    p.border(
        ack,
        9.0,
        if ceremony.acknowledged { 1.6 } else { 1.0 },
        if ceremony.acknowledged {
            BRAND
        } else {
            t.border
        },
    );
    // Checkbox: square + tick, drawn vector.
    let box_rect = Rect::new(ack.x() + 12.0, ack.center().y - 9.0, 18.0, 18.0);
    p.border(
        box_rect,
        4.0,
        1.6,
        if ceremony.acknowledged {
            BRAND
        } else {
            t.border
        },
    );
    if ceremony.acknowledged {
        p.line(
            Point::new(box_rect.x() + 3.0, box_rect.center().y),
            Point::new(box_rect.x() + 7.0, box_rect.bottom() - 4.0),
            2.2,
            BRAND,
        );
        p.line(
            Point::new(box_rect.x() + 7.0, box_rect.bottom() - 4.0),
            Point::new(box_rect.right() - 3.0, box_rect.y() + 4.0),
            2.2,
            BRAND,
        );
    }
    text.draw(
        p,
        "I compared this fingerprint through the channel above, not from this key itself.",
        ack.x() + 42.0,
        ack.center().y + 4.5,
        12.5,
        t.text,
    );
    button(
        text,
        p,
        cancel,
        "Cancel",
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        confirm,
        "Verify this key",
        suite::Btn::Accent,
        app.hover,
        app.theme.kind,
    );
}

// ---------- Scheduling replies dialog (Leap-18) ----------

fn handoff_card(w: f32, h: f32) -> Rect {
    let cw = 860.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (visible row rects, buttons: Queue, Dismiss, Refresh,
/// Close). Four rows per page, window follows selection.
fn handoff_rects(card: Rect, visible_rows: usize) -> (Vec<Rect>, [Rect; 4]) {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    let rows = (0..visible_rows.min(4))
        .map(|i| Rect::new(x, card.y() + 92.0 + i as f32 * 58.0, w, 50.0))
        .collect();
    let bw = (w - 3.0 * 10.0) / 4.0;
    let buttons = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0)
    });
    (rows, buttons)
}

fn handoff_window(app: &App) -> (usize, usize) {
    let total = app.handoff_entries.len();
    let start = (app.handoff_selected / 4) * 4;
    (start, (start + 4).min(total))
}

fn carddav_card(w: f32, h: f32) -> Rect {
    let cw = 760.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (fields, visible result rows, buttons: deletes toggle,
/// Sync now, Close). Four rows per page.
fn carddav_rects(card: Rect, total_rows: usize) -> ([Rect; 3], Vec<Rect>, [Rect; 3]) {
    let x = card.x() + 28.0;
    let w = card.width() - 56.0;
    let fields = std::array::from_fn(|i| Rect::new(x, card.y() + 104.0 + i as f32 * 54.0, w, 40.0));
    let visible = total_rows.min(4);
    let rows = (0..visible)
        .map(|i| Rect::new(x, card.y() + 330.0 + i as f32 * 52.0, w, 44.0))
        .collect();
    let bw = (w - 20.0) / 3.0;
    let buttons = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0)
    });
    (fields, rows, buttons)
}

fn carddav_window(app: &App) -> (usize, usize) {
    let total = app.carddav.model.rows.len();
    let start = (app.carddav.model.selected / 4) * 4;
    (start, (start + 4).min(total))
}

fn draw_carddav_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = carddav_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        "Contacts (CardDAV)",
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(
            "Sync the local address book with a CardDAV server. Discovery runs automatically; conflicts are listed for review, never auto-resolved.",
            12.5,
            card.width() - 56.0,
        ),
        card.x() + 28.0,
        card.y() + 70.0,
        12.5,
        t.text_muted,
    );
    text.draw_right(
        p,
        &format!("{} local contact(s)", app.address_book.contacts.len()),
        card.right() - 28.0,
        card.y() + 42.0,
        12.5,
        t.text_muted,
    );
    let (fields, row_rects, buttons) = carddav_rects(card, app.carddav.model.rows.len());
    let labels = [
        "Server (https://...)",
        "Username",
        "Password (session only)",
    ];
    let values = [
        app.carddav.server.clone(),
        app.carddav.username.clone(),
        "\u{2022}".repeat(app.carddav.password.chars().count()),
    ];
    let placeholders = [
        "https://dav.example.com/",
        "you@example.com",
        "app password",
    ];
    for i in 0..3 {
        let fr = fields[i];
        text.draw(p, labels[i], fr.x(), fr.y() - 6.0, 12.0, t.text_muted);
        p.rounded_rect(fr, 9.0, t.dialog_card());
        p.border(
            fr,
            9.0,
            if app.carddav.field == i { 1.6 } else { 1.0 },
            if app.carddav.field == i {
                BRAND
            } else {
                t.border
            },
        );
        if values[i].is_empty() {
            text.draw(
                p,
                placeholders[i],
                fr.x() + 14.0,
                fr.center().y + 5.0,
                13.5,
                t.text_faint,
            );
        } else {
            text.draw(
                p,
                &text.fit(&values[i], 13.5, fr.width() - 28.0),
                fr.x() + 14.0,
                fr.center().y + 5.0,
                13.5,
                t.text,
            );
        }
    }
    text.draw_bold(
        p,
        &text.fit(&app.carddav.model.status, 13.0, card.width() - 56.0),
        card.x() + 28.0,
        card.y() + 306.0,
        13.0,
        t.text,
    );
    if app.carddav.model.rows.is_empty() {
        text.draw(
            p,
            "No conflicts, failures or skips to review.",
            card.x() + 28.0,
            card.y() + 356.0,
            13.0,
            t.text_muted,
        );
    }
    let (start, _end) = carddav_window(app);
    for (offset, rect) in row_rects.iter().enumerate() {
        let i = start + offset;
        let row = &app.carddav.model.rows[i];
        let selected = i == app.carddav.model.selected;
        p.rounded_rect(
            *rect,
            10.0,
            if selected { t.control } else { t.dialog_card() },
        );
        p.border(
            *rect,
            10.0,
            if selected { 1.6 } else { 1.0 },
            if selected { BRAND } else { t.border },
        );
        text.draw_bold(
            p,
            &row.label,
            rect.x() + 14.0,
            rect.y() + 19.0,
            13.0,
            if row.needs_review { t.danger } else { t.text },
        );
        text.draw(
            p,
            &text.fit(&row.detail, 12.0, rect.width() - 28.0),
            rect.x() + 14.0,
            rect.y() + 37.0,
            12.0,
            t.text_muted,
        );
    }
    if !app.carddav.notice.is_empty() {
        for (i, line) in text
            .wrap(&app.carddav.notice, 12.5, card.width() - 56.0)
            .iter()
            .take(2)
            .enumerate()
        {
            text.draw(
                p,
                line,
                card.x() + 28.0,
                card.bottom() - 96.0 + i as f32 * 17.0,
                12.5,
                t.text_muted,
            );
        }
    }
    let labels = [
        if app.carddav.allow_deletes {
            "Deletes: allowed"
        } else {
            "Deletes: off"
        },
        if app.carddav_rx.is_some() {
            "Syncing..."
        } else {
            "Sync now"
        },
        "Close",
    ];
    for (i, (rect, label)) in buttons.iter().zip(labels).enumerate() {
        button(
            text,
            p,
            *rect,
            label,
            if i == 1 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

fn draw_handoff_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = handoff_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        "Scheduling replies",
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(
            "Calendar hands invitations and RSVP replies to Mail here. Review each one; queueing is not sending.",
            12.5,
            card.width() - 56.0,
        ),
        card.x() + 28.0,
        card.y() + 70.0,
        12.5,
        t.text_muted,
    );
    let (queueable, blocked, queued) = handoff_counts(&app.handoff_entries);
    text.draw_right(
        p,
        &format!("{queueable} ready, {blocked} blocked, {queued} queued"),
        card.right() - 28.0,
        card.y() + 42.0,
        12.5,
        t.text_muted,
    );
    let (start, end) = handoff_window(app);
    let (row_rects, buttons) = handoff_rects(card, end - start);
    if app.handoff_entries.is_empty() {
        text.draw(
            p,
            "No scheduling replies are waiting.",
            card.x() + 28.0,
            card.y() + 128.0,
            13.5,
            t.text_muted,
        );
        text.draw(
            p,
            "Calendar writes one when an imported invitation owes a reply, or when you invite attendees from an event.",
            card.x() + 28.0,
            card.y() + 154.0,
            13.5,
            t.text_muted,
        );
    }
    for (offset, rect) in row_rects.iter().enumerate() {
        let i = start + offset;
        let entry = &app.handoff_entries[i];
        let selected = i == app.handoff_selected;
        p.rounded_rect(
            *rect,
            10.0,
            if selected { t.control } else { t.dialog_card() },
        );
        p.border(
            *rect,
            10.0,
            if selected { 1.6 } else { 1.0 },
            if selected { BRAND } else { t.border },
        );
        text.draw_bold(
            p,
            &text.fit(&entry.summary(), 13.5, rect.width() - 180.0),
            rect.x() + 16.0,
            rect.y() + 21.0,
            13.5,
            t.text,
        );
        let state = if entry.already_queued {
            "already queued"
        } else if entry.queueable() {
            if app.handoff_armed.as_deref() == Some(entry.file_name.as_str()) {
                "reviewed - confirm"
            } else {
                "ready to review"
            }
        } else {
            "blocked"
        };
        text.draw_right(
            p,
            state,
            rect.right() - 16.0,
            rect.y() + 21.0,
            12.5,
            if entry.queueable() {
                BRAND
            } else {
                t.text_muted
            },
        );
        text.draw(
            p,
            &text.fit(&entry.file_name, 12.0, rect.width() - 32.0),
            rect.x() + 16.0,
            rect.y() + 40.0,
            12.0,
            t.text_muted,
        );
    }
    // Review panel for the selected entry.
    let panel_y = card.y() + 92.0 + 4.0 * 58.0 + 22.0;
    if let Some(entry) = app.handoff_entries.get(app.handoff_selected) {
        text.draw_bold(p, "Review", card.x() + 28.0, panel_y + 14.0, 13.5, t.text);
        let mut ly = panel_y + 38.0;
        for line in entry.review_lines() {
            for wrapped in text.wrap(&line, 12.5, card.width() - 56.0).iter().take(2) {
                text.draw(p, wrapped, card.x() + 28.0, ly, 12.5, t.text_muted);
                ly += 19.0;
            }
        }
    }
    if !app.handoff_notice.is_empty() {
        for (i, line) in text
            .wrap(&app.handoff_notice, 12.5, card.width() - 56.0)
            .iter()
            .take(3)
            .enumerate()
        {
            text.draw(
                p,
                line,
                card.x() + 28.0,
                card.bottom() - 158.0 + i as f32 * 17.0,
                12.5,
                t.text,
            );
        }
    }
    let armed = app
        .handoff_entries
        .get(app.handoff_selected)
        .map(|e| app.handoff_armed.as_deref() == Some(e.file_name.as_str()))
        .unwrap_or(false);
    let labels = [
        if armed {
            "Confirm queue"
        } else {
            "Queue reply"
        },
        "Dismiss",
        "Refresh",
        "Close",
    ];
    for (i, (rect, label)) in buttons.iter().zip(labels).enumerate() {
        button(
            text,
            p,
            *rect,
            label,
            if i == 0 {
                suite::Btn::Accent
            } else if i == 1 {
                suite::Btn::Danger
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

fn draw_smart_panel(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = smart_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    p.push_clip(Rect::new(card.x(), card.y(), card.width(), 78.0));
    p.rounded_rect(
        Rect::new(card.x(), card.y(), card.width(), 96.0),
        16.0,
        NAVY,
    );
    p.pop_clip();
    p.fill_rect(
        Rect::new(card.x(), card.y() + 78.0, card.width(), 3.0),
        BRAND,
    );
    crab_mark(p, card.x() + 40.0, card.y() + 38.0, 14.0);
    text.draw_bold(
        p,
        app.t("smart_folders"),
        card.x() + 70.0,
        card.y() + 36.0,
        20.0,
        NAVY_TEXT,
    );
    text.draw(
        p,
        "Local rules over this mailbox - nothing is sent anywhere",
        card.x() + 70.0,
        card.y() + 58.0,
        12.5,
        NAVY_MUTED,
    );
    text.draw_right(
        p,
        "Esc to close",
        card.right() - 28.0,
        card.y() + 30.0,
        12.0,
        NAVY_MUTED,
    );
    button(
        text,
        p,
        smart_save_search_rect(card),
        app.t("save_search"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );

    let lx = card.x() + 28.0;
    text.draw(
        p,
        "SMART FOLDERS - CLICK TO OPEN",
        lx,
        card.y() + 112.0,
        11.0,
        BRAND,
    );
    for (search, row) in all_saved_searches(app)
        .iter()
        .zip(smart_folder_rects(card, all_saved_searches(app).len()))
    {
        let active = app
            .smart_filter
            .as_ref()
            .map(|f| f.name == search.name)
            .unwrap_or(false);
        p.rounded_rect(
            row,
            11.0,
            if row.contains(app.hover) || active {
                t.control_hover
            } else {
                t.dialog_card()
            },
        );
        p.border(
            row,
            11.0,
            if active { 1.6 } else { 1.0 },
            if active { BRAND } else { t.border },
        );
        p.circle(Point::new(row.x() + 24.0, row.center().y), 5.0, BRAND);
        text.draw_bold(
            p,
            &text.fit(&search.name, 13.5, 200.0),
            row.x() + 42.0,
            row.center().y - 1.0,
            13.5,
            t.text,
        );
        let desc = text.fit(&format!("Matches: {}", search.describe()), 11.5, 200.0);
        text.draw(
            p,
            &desc,
            row.x() + 42.0,
            row.center().y + 14.0,
            11.5,
            t.text_muted,
        );
        if app
            .store
            .saved_searches
            .iter()
            .any(|s| s.name == search.name)
        {
            text.draw_center(
                p,
                "x",
                row.right() - 72.0,
                row.center().y + 5.0,
                14.0,
                if app.saved_search_delete_armed.as_deref() == Some(search.name.as_str()) {
                    t.danger
                } else {
                    t.text_faint
                },
            );
        }
        let count = search.count_at(&app.store, now_unix()).to_string();
        let pill = Rect::new(row.right() - 56.0, row.center().y - 14.0, 40.0, 28.0);
        p.rounded_rect(pill, 14.0, NAVY);
        text.draw_center(
            p,
            &count,
            pill.center().x,
            pill.center().y + 5.0,
            13.0,
            NAVY_TEXT,
        );
    }
    // Import / export (local files only).
    let (import_field, import_btn, export_btn) = smart_import_rects(card);
    text.draw(
        p,
        "IMPORT / EXPORT - LOCAL FILES",
        lx,
        import_field.y() - 12.0,
        11.0,
        BRAND,
    );
    p.rounded_rect(import_field, 10.0, t.dialog_card());
    p.border(
        import_field,
        10.0,
        if app.import_focused { 1.6 } else { 1.0 },
        if app.import_focused { BRAND } else { t.border },
    );
    if app.import_path.is_empty() {
        text.draw(
            p,
            "Path to .eml or mbox file",
            import_field.x() + 14.0,
            import_field.center().y + 4.5,
            12.5,
            t.text_muted,
        );
    } else {
        text.draw(
            p,
            &text.fit(&app.import_path, 12.5, import_field.width() - 28.0),
            import_field.x() + 14.0,
            import_field.center().y + 4.5,
            12.5,
            t.text,
        );
    }
    button(
        text,
        p,
        import_btn,
        app.t("import_mail"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        export_btn,
        app.t("export_mbox"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    text.draw(
        p,
        "Duplicates by Message-ID are skipped.",
        lx,
        export_btn.bottom() + 22.0,
        12.0,
        t.text_muted,
    );

    let rx = card.x() + 392.0;
    let selected_label = app
        .selected_message()
        .map(|m| text.fit(m.subject_display(), 12.0, 300.0))
        .unwrap_or_else(|| "no message selected".into());
    text.draw(
        p,
        &format!("SNOOZE: {selected_label}"),
        rx,
        card.y() + 112.0,
        11.0,
        BRAND,
    );
    let now = now_unix();
    for (preset, row) in SnoozePreset::all().iter().zip(snooze_rects(card)) {
        p.rounded_rect(
            row,
            10.0,
            if row.contains(app.hover) {
                t.control_hover
            } else {
                t.dialog_card()
            },
        );
        p.border(row, 10.0, 1.0, t.border);
        text.draw_bold(
            p,
            preset.label(),
            row.x() + 16.0,
            row.center().y + 5.0,
            13.5,
            t.text,
        );
        let until = snooze_until(*preset, now, 0);
        text.draw_right(
            p,
            &format!("{} UTC", format_date_label(until, now)),
            row.right() - 16.0,
            row.center().y + 5.0,
            12.5,
            t.text_muted,
        );
    }
    let undo_y = card.y() + 126.0 + 3.0 * 50.0 + 26.0;
    text.draw(p, "UNDO SEND", rx, undo_y, 11.0, BRAND);
    let undo = Rect::new(rx, undo_y + 14.0, 340.0, 58.0);
    p.rounded_rect(undo, 11.0, NAVY);
    text.draw_bold(
        p,
        &format!("{UNDO_SEND_WINDOW_SECS} seconds to take it back"),
        undo.x() + 16.0,
        undo.y() + 24.0,
        13.5,
        NAVY_TEXT,
    );
    text.draw(
        p,
        "Then it joins the Outbox queue for real.",
        undo.x() + 16.0,
        undo.y() + 44.0,
        12.0,
        NAVY_MUTED,
    );
    let tpl_y = undo.bottom() + 26.0;
    text.draw(
        p,
        "REPLY TEMPLATES - CLICK TO REPLY",
        rx,
        tpl_y,
        11.0,
        BRAND,
    );
    for (tpl, row) in ReplyTemplate::builtins().iter().zip(template_rects(card)) {
        if row.contains(app.hover) {
            p.rounded_rect(row, 8.0, t.control_hover);
        }
        p.circle(Point::new(rx + 5.0, row.center().y), 3.5, BRAND);
        text.draw(p, &tpl.name, rx + 18.0, row.center().y + 4.5, 13.0, t.text);
    }

    let (run_rules, manage_rules, wake) = smart_footer_rects(card);
    button(
        text,
        p,
        run_rules,
        "Run rules on Inbox now",
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        manage_rules,
        app.t("rules_manager"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        wake,
        &format!("Wake snoozed ({})", app.store.snoozed.len()),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
}

// ---------- Leap-26 contacts + CardDAV dialog ----------

/// Contacts dialog state. The book itself lives in the
/// store (persisted as vCards); this is editor/search/
/// CardDAV form state. The CardDAV password is held only
/// here, only until sync, and never persisted or logged.
struct ContactsState {
    search: String,
    page: usize,
    selected_id: Option<String>,
    editing_id: Option<String>,
    name: String,
    email: String,
    organization: String,
    phone: String,
    groups: String,
    favorite: bool,
    /// Focused field: 0 search, 1 name, 2 email, 3 org,
    /// 4 phone, 5 groups, 6 import path, 7 CardDAV server,
    /// 8 CardDAV username, 9 CardDAV password.
    field: usize,
    confirm_delete: bool,
    allow_deletes: bool,
    import_path: String,
    carddav_server: String,
    carddav_user: String,
    carddav_password: String,
    notice: String,
    lines: Vec<String>,
}

impl ContactsState {
    fn blank(store: &MailStore) -> ContactsState {
        let (server, user) = store
            .carddav
            .as_ref()
            .map(|c| (c.server_url.clone(), c.username.clone()))
            .unwrap_or_default();
        ContactsState {
            search: String::new(),
            page: 0,
            selected_id: None,
            editing_id: None,
            name: String::new(),
            email: String::new(),
            organization: String::new(),
            phone: String::new(),
            groups: String::new(),
            favorite: false,
            field: 0,
            confirm_delete: false,
            allow_deletes: false,
            import_path: String::new(),
            carddav_server: server,
            carddav_user: user,
            carddav_password: String::new(),
            notice: String::new(),
            lines: Vec::new(),
        }
    }
    fn field_mut(&mut self) -> &mut String {
        match self.field {
            0 => &mut self.search,
            1 => &mut self.name,
            2 => &mut self.email,
            3 => &mut self.organization,
            4 => &mut self.phone,
            5 => &mut self.groups,
            6 => &mut self.import_path,
            7 => &mut self.carddav_server,
            8 => &mut self.carddav_user,
            _ => &mut self.carddav_password,
        }
    }
    fn load(&mut self, contact: &Contact) {
        self.selected_id = Some(contact.id.clone());
        self.editing_id = Some(contact.id.clone());
        self.name = contact.label();
        self.email = contact
            .preferred_email()
            .map(|e| e.address.clone())
            .unwrap_or_default();
        self.organization = contact.organization.clone();
        self.phone = contact
            .phones
            .first()
            .map(|p| p.number.clone())
            .unwrap_or_default();
        self.groups = contact.groups.join(", ");
        self.favorite = contact.favorite;
        self.confirm_delete = false;
        let extra = contact.emails.len().saturating_sub(1)
            + contact.phones.len().saturating_sub(1)
            + contact.extra_vcard_lines.len();
        self.notice = if extra > 0 {
            format!("Editing first e-mail/phone; {extra} extra field(s) are preserved.")
        } else {
            String::new()
        };
    }
}

/// Leap-26 delivery center dialog state.
struct DeliveryState {
    selected: usize,
    page: usize,
    confirm_draft: bool,
    notice: String,
}

impl App {
    fn open_contacts(&mut self) {
        let mut state = ContactsState::blank(&self.store);
        if let Some(contact) = self.store.address_book.search("").first().cloned() {
            state.load(&contact);
        }
        let dupes = self.store.address_book.duplicate_candidates();
        if !dupes.is_empty() {
            state.lines = dupes
                .iter()
                .take(3)
                .map(|(a, b, why)| format!("Possible duplicate: {a} / {b} ({why})"))
                .collect();
        }
        self.contacts = Some(state);
        self.delivery = None;
    }

    fn contacts_visible(&self) -> Vec<Contact> {
        let query = self
            .contacts
            .as_ref()
            .map(|s| s.search.clone())
            .unwrap_or_default();
        self.store
            .address_book
            .search(&query)
            .into_iter()
            .cloned()
            .collect()
    }

    fn contacts_select(&mut self, index: usize) {
        let visible = self.contacts_visible();
        if let Some(contact) = visible.get(index).cloned() {
            if let Some(state) = &mut self.contacts {
                state.page = index / 7;
                state.load(&contact);
            }
        }
    }

    fn contacts_new(&mut self) {
        if let Some(state) = &mut self.contacts {
            let (search, page, server, user) = (
                state.search.clone(),
                state.page,
                state.carddav_server.clone(),
                state.carddav_user.clone(),
            );
            *state = ContactsState::blank(&self.store);
            state.search = search;
            state.page = page;
            state.carddav_server = server;
            state.carddav_user = user;
            state.field = 1;
            state.notice = "New contact: name and e-mail, then save.".into();
        }
    }

    fn contacts_save(&mut self) {
        let Some(state) = &self.contacts else { return };
        let (editing_id, name, email, org, phone, groups, favorite) = (
            state.editing_id.clone(),
            state.name.trim().to_string(),
            state.email.trim().to_string(),
            state.organization.trim().to_string(),
            state.phone.trim().to_string(),
            state.groups.clone(),
            state.favorite,
        );
        if name.is_empty() && email.is_empty() {
            if let Some(state) = &mut self.contacts {
                state.notice = "Give the contact a name or an e-mail address.".into();
            }
            return;
        }
        let now = now_unix();
        let mut contact = editing_id
            .as_deref()
            .and_then(|id| self.store.address_book.contact(id).cloned())
            .unwrap_or_else(|| Contact::new("", &name));
        contact.display_name = name.clone();
        if email.is_empty() {
            contact.emails.clear();
        } else if let Some(first) = contact.emails.first_mut() {
            first.address = email.clone();
            first.preferred = true;
        } else {
            contact.emails.push(ContactEmail {
                address: email.clone(),
                kind: EmailKind::Home,
                preferred: true,
            });
        }
        contact.organization = org;
        if phone.is_empty() {
            contact.phones.clear();
        } else if let Some(first) = contact.phones.first_mut() {
            first.number = phone;
        } else {
            contact.phones.push(ContactPhone {
                number: phone,
                kind: EmailKind::Home,
            });
        }
        contact.groups = groups
            .split(',')
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .collect();
        contact.favorite = favorite;
        let result = if editing_id.is_some() {
            let id = contact.id.clone();
            self.store.address_book.update(contact, now).map(|()| id)
        } else {
            self.store.address_book.add(contact, now)
        };
        match result {
            Ok(id) => {
                self.status = format!("Contact \"{name}\" saved");
                self.save();
                if let Some(saved) = self.store.address_book.contact(&id).cloned() {
                    if let Some(state) = &mut self.contacts {
                        state.load(&saved);
                        state.notice = "Saved locally (vCard in the mailbox store).".into();
                    }
                }
            }
            Err(e) => {
                if let Some(state) = &mut self.contacts {
                    state.notice = format!("Not saved: {e}");
                }
            }
        }
    }

    fn contacts_delete(&mut self) {
        let Some(state) = &mut self.contacts else {
            return;
        };
        if !state.confirm_delete {
            state.confirm_delete = true;
            state.notice =
                "Delete this contact? Click Confirm delete. CardDAV deletes need the allow-deletes toggle at sync time.".into();
            return;
        }
        let Some(id) = state.editing_id.clone() else {
            state.notice = "Nothing to delete: this draft was never saved.".into();
            state.confirm_delete = false;
            return;
        };
        if self.store.address_book.remove(&id) {
            self.status = "Contact deleted".into();
            self.save();
            let mut fresh = ContactsState::blank(&self.store);
            if let Some(contact) = self.store.address_book.search("").first().cloned() {
                fresh.load(&contact);
            }
            fresh.notice = "Contact deleted.".into();
            self.contacts = Some(fresh);
        }
    }

    fn contacts_write(&mut self) {
        let Some(state) = &self.contacts else { return };
        let email = state.email.trim().to_string();
        let name = state.name.trim().to_string();
        if email.is_empty() {
            if let Some(state) = &mut self.contacts {
                state.notice = "This contact has no e-mail address to write to.".into();
            }
            return;
        }
        self.contacts = None;
        let mut draft = ComposeDraft::new(
            &format!("draft-{}", now_unix()),
            &self.account_id,
            now_unix(),
        );
        draft.to = vec![if name.is_empty() {
            email
        } else {
            format!("{name} <{email}>")
        }];
        draft.body = format!("\n\n{}", self.signature().apply(""));
        self.open_compose(draft, 3);
    }

    fn contacts_export(&mut self) {
        let text = write_vcards(&self.store.address_book.contacts);
        match Self::write_attachment_file("crabby-contacts.vcf", text.as_bytes()) {
            Ok(path) => {
                if let Some(state) = &mut self.contacts {
                    state.notice = format!(
                        "Exported {} contact(s) to {}",
                        self.store.address_book.contacts.len(),
                        path.display()
                    );
                }
            }
            Err(e) => {
                if let Some(state) = &mut self.contacts {
                    state.notice = format!("Export failed: {e}");
                }
            }
        }
    }

    fn contacts_import(&mut self) {
        let Some(state) = &self.contacts else { return };
        let path = state.import_path.trim().to_string();
        if path.is_empty() {
            if let Some(state) = &mut self.contacts {
                state.notice = "Type a .vcf or .csv path to import.".into();
            }
            return;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(text) if text.len() <= 32 * 1024 * 1024 => text,
            Ok(_) => {
                if let Some(state) = &mut self.contacts {
                    state.notice = "Import file exceeds the 32 MiB cap.".into();
                }
                return;
            }
            Err(e) => {
                if let Some(state) = &mut self.contacts {
                    state.notice = format!("Cannot read {path}: {e}");
                }
                return;
            }
        };
        let (contacts, report) = if path.to_ascii_lowercase().ends_with(".csv") {
            parse_contacts_csv(&text)
        } else {
            parse_vcards(&text)
        };
        let now = now_unix();
        let (mut added, mut skipped) = (0usize, 0usize);
        for contact in contacts {
            match self.store.address_book.add(contact, now) {
                Ok(_) => added += 1,
                Err(_) => skipped += 1,
            }
        }
        self.save();
        if let Some(state) = &mut self.contacts {
            state.notice = format!(
                "Imported {added} contact(s), skipped {skipped} (duplicate/invalid). {}",
                report.warnings.join("; ")
            );
            state.page = 0;
        }
    }

    fn contacts_suggest(&mut self) {
        let own: Vec<&str> = self
            .store
            .accounts
            .iter()
            .map(|a| a.email.as_str())
            .collect();
        let suggestions = suggest_contacts(&self.store.address_book, &self.store.messages, &own);
        if let Some(state) = &mut self.contacts {
            if suggestions.is_empty() {
                state.notice = "No suggestions: everyone you mail is already a contact.".into();
                state.lines.clear();
            } else {
                state.lines = suggestions
                    .iter()
                    .take(4)
                    .map(|s| {
                        format!(
                            "Suggest: {} <{}> ({} message(s)) - New contact, type it, save",
                            s.name, s.email, s.message_count
                        )
                    })
                    .collect();
                if let Some(first) = suggestions.first() {
                    state.name = first.name.clone();
                    state.email = first.email.clone();
                    state.editing_id = None;
                    state.selected_id = None;
                    state.notice =
                        "First suggestion loaded as a draft; review and save to add it.".into();
                }
            }
        }
    }

    /// CardDAV sync on a background thread (store + config
    /// travel like the vacation worker; the password moves
    /// into the worker and is dropped there).
    fn contacts_carddav_sync(&mut self) {
        if self.contacts_carddav_rx.is_some() {
            return;
        }
        let Some(state) = &mut self.contacts else {
            return;
        };
        let server = state.carddav_server.trim().to_string();
        let user = state.carddav_user.trim().to_string();
        let password = std::mem::take(&mut state.carddav_password);
        let allow_deletes = state.allow_deletes;
        if server.is_empty() || user.is_empty() || password.is_empty() {
            state.notice =
                "Enter the CardDAV server (https), username and password. The password is never stored.".into();
            return;
        }
        let mut config = self.store.carddav.clone().unwrap_or_default();
        if config.server_url != server || config.username != user {
            // New server/account: discovered collection and
            // base state belong to the old one.
            config = crabby_mail::carddav_sync::CardDavConfig::default();
        }
        config.server_url = server;
        config.username = user;
        state.notice = "Syncing contacts over HTTPS (host-pinned)...".into();
        let mut store = self.store.clone();
        let (tx, rx) = channel();
        self.contacts_carddav_rx = Some(rx);
        std::thread::spawn(move || {
            let result = crabby_mail::carddav_sync::sync_carddav(
                &crabby_mail::carddav_sync::HttpsDavTransport,
                &mut config,
                &mut store.address_book,
                &password,
                allow_deletes,
                now_unix(),
            );
            store.carddav = Some(config);
            let _ = tx.send((store, result));
        });
    }

    fn poll_contacts_carddav(&mut self) -> bool {
        let Some(rx) = &self.contacts_carddav_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok((store, result)) => {
                self.contacts_carddav_rx = None;
                self.store = store;
                self.save();
                if let Some(state) = &mut self.contacts {
                    match result {
                        Ok(report) => {
                            state.notice = format!(
                                "CardDAV {} ({}): {} uploaded, {} downloaded, {} deleted remote, {} deleted local.",
                                report.collection_name,
                                report.mode,
                                report.uploaded,
                                report.downloaded,
                                report.deleted_remote,
                                report.deleted_local
                            );
                            state.lines = report
                                .conflicts
                                .iter()
                                .map(|c| format!("Conflict (not auto-resolved): {c}"))
                                .chain(report.warnings.iter().cloned())
                                .take(4)
                                .collect();
                        }
                        Err(e) => state.notice = format!("CardDAV sync failed: {e}"),
                    }
                }
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.contacts_carddav_rx = None;
                if let Some(state) = &mut self.contacts {
                    state.notice = "CardDAV sync stopped unexpectedly.".into();
                }
                true
            }
        }
    }

    fn open_delivery(&mut self) {
        self.delivery = Some(DeliveryState {
            selected: 0,
            page: 0,
            confirm_draft: false,
            notice: String::new(),
        });
        self.contacts = None;
    }

    fn delivery_reports(&self) -> Vec<crabby_mail::delivery::DeliveryReport> {
        crabby_mail::delivery::delivery_reports(&self.store, &self.account_id)
    }

    fn delivery_open_message(&mut self) {
        let reports = self.delivery_reports();
        let Some(state) = &self.delivery else { return };
        let Some(report) = reports.get(state.selected) else {
            return;
        };
        if let Some(message) = self.store.message(&report.message_id).cloned() {
            self.folder_id = message.folder_id.clone();
            self.selected = Some(message.id.clone());
            self.delivery = None;
            self.status = "Opened the report message".into();
        }
    }

    fn delivery_draft(&mut self) {
        let reports = self.delivery_reports();
        let Some(state) = &mut self.delivery else {
            return;
        };
        let Some(report) = reports.get(state.selected).cloned() else {
            state.notice = "No report selected.".into();
            return;
        };
        let Some(address) = report.failed_addresses.first().cloned() else {
            state.notice =
                "No failed address to draft to (delivered, delayed, or unmatched report).".into();
            return;
        };
        if !state.confirm_draft {
            state.confirm_draft = true;
            state.notice = format!(
                "Draft a new message to {address}? Nothing is resent automatically; click again to open the draft."
            );
            return;
        }
        self.delivery = None;
        let mut draft = ComposeDraft::new(
            &format!("draft-{}", now_unix()),
            &self.account_id,
            now_unix(),
        );
        draft.to = vec![address];
        draft.subject = "Following up".into();
        draft.body = format!(
            "Hi,\n\nMy earlier message could not be delivered to this address, so I am writing again.\n\n{}",
            self.signature().apply("")
        );
        self.open_compose(draft, 4);
    }

    /// Screenshot-only contacts seed (Leap-26).
    fn seed_demo_contacts(&mut self) {
        let now = now_unix();
        for (id, name, email, org, groups, favorite) in [
            (
                "c-maya",
                "Maya Chen",
                "maya@example.com",
                "Crabby",
                "Team",
                true,
            ),
            (
                "c-alex",
                "Alex Rivera",
                "alex@example.com",
                "",
                "Team",
                false,
            ),
            (
                "c-priya",
                "Priya Nair",
                "priya@example.com",
                "Example Health",
                "Family",
                false,
            ),
            ("c-jonas", "Jonas Weber", "jonas@example.com", "", "", false),
            (
                "c-sam",
                "Sam Okafor",
                "sam@example.com",
                "Crabby",
                "Team",
                false,
            ),
            (
                "c-lena",
                "Lena Fischer",
                "lena@example.com",
                "",
                "Family",
                true,
            ),
            (
                "c-omar",
                "Omar Haddad",
                "omar@example.com",
                "Example Labs",
                "",
                false,
            ),
        ] {
            let mut contact = Contact::new(id, name);
            contact.emails.push(ContactEmail {
                address: email.into(),
                kind: EmailKind::Work,
                preferred: true,
            });
            contact.organization = org.into();
            contact.groups = groups
                .split(',')
                .map(|g| g.trim().to_string())
                .filter(|g| !g.is_empty())
                .collect();
            contact.favorite = favorite;
            let _ = self.store.address_book.add(contact, now);
        }
        self.open_contacts();
        if let Some(state) = &mut self.contacts {
            state.carddav_server = "https://dav.example.com".into();
            state.carddav_user = "demo@crabby.local".into();
            state.notice =
                "CardDAV incremental sync ready (sync token stored; screenshot demo, nothing is contacted)."
                    .into();
        }
        self.status = "Contacts (screenshot demo)".into();
    }

    /// Screenshot-only delivery seed (Leap-26): a sent
    /// message, its DSN bounce, an MDN, and ARC headers.
    fn seed_demo_delivery(&mut self) {
        let account_id = self.account_id.clone();
        let inbox = self
            .store
            .system_folder(&account_id, FolderKind::Inbox)
            .map(|f| f.id.clone())
            .unwrap_or_default();
        let sent = self
            .store
            .system_folder(&account_id, FolderKind::Sent)
            .map(|f| f.id.clone())
            .unwrap_or_default();
        let now = now_unix();
        let mut outgoing = demo_seed_message(
            &account_id,
            &sent,
            "demo@crabby.local",
            "gone@example.com",
            "Quarterly update",
            now - 7200,
        );
        outgoing.id = "demo-sent-gone".into();
        self.store.add_message(outgoing);
        let mut dsn = demo_seed_message(
            &account_id,
            &inbox,
            "mailer-daemon@example.com",
            "demo@crabby.local",
            "Delivery failure: Quarterly update",
            now - 3600,
        );
        dsn.id = "demo-dsn".into();
        dsn.report_body = Some(
            "Reporting-MTA: dns; mx.example.com\n\nFinal-Recipient: rfc822; gone@example.com\nAction: failed\nStatus: 5.1.1\nDiagnostic-Code: smtp; 550 user unknown\n\nFinal-Recipient: rfc822; stranger@example.com\nAction: failed\nStatus: 5.0.0\n"
                .into(),
        );
        dsn.arc_headers = vec![
            "ARC-Authentication-Results: i=1; mx.example.com; dmarc=pass header.from=example.com"
                .into(),
            "ARC-Message-Signature: i=1; a=rsa-sha256; d=example.com; s=arc; bh=abc; b=def".into(),
            "ARC-Seal: i=1; a=rsa-sha256; d=example.com; s=arc; cv=none; b=ghi".into(),
        ];
        self.store.add_message(dsn);
        let mut mdn = demo_seed_message(
            &account_id,
            &inbox,
            "maya@example.com",
            "demo@crabby.local",
            "Read: suite design review",
            now - 1800,
        );
        mdn.id = "demo-mdn".into();
        mdn.report_body = Some(
            "Reporting-UA: mail.example.com\nFinal-Recipient: rfc822; maya@example.com\nOriginal-Message-ID: <suite-review-1@example.com>\nDisposition: manual-action/MDN-sent-manually; displayed\n"
                .into(),
        );
        self.store.add_message(mdn);
        for (id, from, subject, offset, body) in [
            (
                "demo-dsn-delayed",
                "mailer-daemon@example.com",
                "Delivery delayed: Release notes",
                5400,
                "Reporting-MTA: dns; mx.example.com\n\nFinal-Recipient: rfc822; gone@example.com\nAction: delayed\nStatus: 4.2.0\n",
            ),
            (
                "demo-dsn-ok",
                "mailer-daemon@example.com",
                "Delivered: Welcome pack",
                9000,
                "Reporting-MTA: dns; mx.example.com\n\nFinal-Recipient: rfc822; gone@example.com\nAction: delivered\nStatus: 2.0.0\n",
            ),
            (
                "demo-mdn-2",
                "alex@example.com",
                "Read: Budget draft",
                12600,
                "Reporting-UA: mail.example.com\nFinal-Recipient: rfc822; alex@example.com\nDisposition: automatic-action/MDN-sent-automatically; displayed\n",
            ),
        ] {
            let mut report = demo_seed_message(
                &account_id,
                &inbox,
                from,
                "demo@crabby.local",
                subject,
                now - offset,
            );
            report.id = id.into();
            report.report_body = Some(body.into());
            self.store.add_message(report);
        }
        self.open_delivery();
        self.status = "Delivery reports (screenshot demo, nothing is contacted)".into();
    }

    /// Screenshot-only trust seed (Leap-28): a message whose
    /// winmail.dat was expanded and whose S/MIME part was
    /// assessed, so both banners render. Demo data only.
    fn seed_demo_trust(&mut self) {
        let account_id = self.account_id.clone();
        let inbox = self
            .store
            .system_folder(&account_id, FolderKind::Inbox)
            .map(|f| f.id.clone())
            .unwrap_or_default();
        let mut msg = demo_seed_message(
            &account_id,
            &inbox,
            "ada@example.com",
            "demo@crabby.local",
            "Quarterly plan (Outlook + S/MIME)",
            now_unix() - 900,
        );
        msg.id = "demo-trust".into();
        msg.body_text = "Hello team,\nsee the attached quarterly plan.\n\nAda".into();
        msg.attachments = vec![
            Attachment::with_data("Quarterly plan.txt", "text/plain", b"plan bytes".to_vec()),
            Attachment::metadata("smime.p7m", "application/pkcs7-mime", 4096),
        ];
        msg.tnef_summary =
            Some("Outlook TNEF (winmail.dat) decoded: 1 attachment(s), RTF body recovered".into());
        msg.smime_summary = Some(
            "S/MIME signed data: 1/1 signature(s) verify against embedded certificates (chain not validated, not trust)"
                .into(),
        );
        self.store.add_message(msg);
        self.selected = Some("demo-trust".into());
        self.status =
            "TNEF decoded + S/MIME assessed (screenshot demo, nothing is contacted)".into();
    }
}

fn demo_seed_message(
    account_id: &str,
    folder_id: &str,
    from: &str,
    to: &str,
    subject: &str,
    date_unix: i64,
) -> Message {
    Message {
        id: String::new(),
        account_id: account_id.to_string(),
        folder_id: folder_id.to_string(),
        message_id_header: None,
        in_reply_to: None,
        references: Vec::new(),
        from: Address::new(None, from),
        to: vec![Address::new(None, to)],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: subject.to_string(),
        date_unix,
        body_text: String::new(),
        body_html: None,
        flags: Flags::default(),
        attachments: Vec::new(),
        labels: Vec::new(),
        modseq: None,
        list_unsubscribe: None,
        list_unsubscribe_post: false,
        list_id: None,
        auto_submitted: None,
        authentication: None,
        autocrypt: None,
        autocrypt_gossip: Vec::new(),
        arc_headers: Vec::new(),
        report_body: None,
        tnef_summary: None,
        smime_summary: None,
        list_post: None,
        list_help: None,
        list_subscribe: None,
    }
}

fn contacts_card(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 700.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (rows, fields [search,name,email,org,phone,groups,
/// import,server,user,password], toggles [favorite,
/// allow-deletes], footer [new,suggest,import,export,
/// delete,write,sync,save,close])
fn contacts_rects(card: Rect, visible: usize) -> (Vec<Rect>, [Rect; 10], [Rect; 2], [Rect; 9]) {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let list_w = 300.0;
    let rows = (0..visible.min(7))
        .map(|i| Rect::new(x, card.y() + 138.0 + i as f32 * 42.0, list_w, 36.0))
        .collect();
    let ex = x + list_w + 20.0;
    let ew = width - list_w - 20.0;
    let half = (ew - 12.0) / 2.0;
    let fields = [
        Rect::new(x, card.y() + 96.0, list_w, 38.0),
        Rect::new(ex, card.y() + 96.0, ew, 38.0),
        Rect::new(ex, card.y() + 152.0, ew, 38.0),
        Rect::new(ex, card.y() + 208.0, half, 38.0),
        Rect::new(ex + half + 12.0, card.y() + 208.0, half, 38.0),
        Rect::new(ex, card.y() + 264.0, ew, 38.0),
        Rect::new(x, card.y() + 456.0, list_w, 38.0),
        Rect::new(ex, card.y() + 372.0, ew, 38.0),
        Rect::new(ex, card.y() + 428.0, half, 38.0),
        Rect::new(ex + half + 12.0, card.y() + 428.0, half, 38.0),
    ];
    let toggles = [
        Rect::new(ex, card.y() + 316.0, half, 36.0),
        Rect::new(ex + half + 12.0, card.y() + 316.0, half, 36.0),
    ];
    let bw = (width - 8.0 * 8.0) / 9.0;
    let footer = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 8.0), card.bottom() - 62.0, bw, 38.0)
    });
    (rows, fields, toggles, footer)
}

fn contacts_page_rects(card: Rect) -> [Rect; 2] {
    let x = card.x() + 28.0;
    [
        Rect::new(x, card.y() + 502.0, 144.0, 34.0),
        Rect::new(x + 156.0, card.y() + 502.0, 144.0, 34.0),
    ]
}

fn draw_contacts_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.contacts else { return };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = contacts_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        app.t("contacts_title"),
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(app.t("contacts_hint"), 12.5, card.width() - 56.0),
        card.x() + 28.0,
        card.y() + 68.0,
        12.5,
        t.text_muted,
    );
    text.draw_right(
        p,
        &format!("{} contact(s)", app.store.address_book.contacts.len()),
        card.right() - 28.0,
        card.y() + 42.0,
        12.5,
        t.text_muted,
    );
    let visible = app.contacts_visible();
    let (rows, fields, toggles, footer) = contacts_rects(card, visible.len());
    if visible.is_empty() {
        text.draw(
            p,
            "No contacts match. New contact, import a .vcf, or sync CardDAV.",
            card.x() + 28.0,
            card.y() + 164.0,
            13.0,
            t.text_muted,
        );
    }
    for (slot, row) in rows.iter().enumerate() {
        let i = state.page * 7 + slot;
        let Some(contact) = visible.get(i) else { break };
        let selected = state.selected_id.as_deref() == Some(contact.id.as_str());
        p.rounded_rect(
            *row,
            10.0,
            if selected { t.control } else { t.dialog_card() },
        );
        p.border(
            *row,
            10.0,
            if selected { 1.6 } else { 1.0 },
            if selected { BRAND } else { t.border },
        );
        text.draw_bold(
            p,
            &text.fit(&contact.label(), 13.5, row.width() - 70.0),
            row.x() + 14.0,
            row.y() + 17.0,
            13.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                contact
                    .preferred_email()
                    .map(|e| e.address.as_str())
                    .unwrap_or("no e-mail"),
                11.5,
                row.width() - 28.0,
            ),
            row.x() + 14.0,
            row.y() + 32.0,
            11.5,
            t.text_muted,
        );
        if contact.favorite {
            text.draw_right(p, "Fav", row.right() - 14.0, row.y() + 17.0, 12.0, BRAND);
        }
    }
    let page_rects = contacts_page_rects(card);
    let pages = visible.len().div_ceil(7).max(1);
    button(
        text,
        p,
        page_rects[0],
        &format!("Previous ({}/{pages})", state.page + 1),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        page_rects[1],
        "Next page",
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    let labels = [
        "Search contacts",
        "Name",
        "E-mail",
        "Organization",
        "Phone",
        "Groups (comma separated)",
        "Import .vcf/.csv path",
        "CardDAV server (https)",
        "CardDAV username",
        "CardDAV password (never stored)",
    ];
    let values: Vec<String> = vec![
        state.search.clone(),
        state.name.clone(),
        state.email.clone(),
        state.organization.clone(),
        state.phone.clone(),
        state.groups.clone(),
        state.import_path.clone(),
        state.carddav_server.clone(),
        state.carddav_user.clone(),
        "*".repeat(state.carddav_password.chars().count().min(24)),
    ];
    for (i, r) in fields.iter().enumerate() {
        text.draw(p, labels[i], r.x() + 2.0, r.y() - 8.0, 12.0, t.text_muted);
        p.rounded_rect(*r, 10.0, t.dialog_card());
        p.border(
            *r,
            10.0,
            if state.field == i { 1.6 } else { 1.0 },
            if state.field == i { BRAND } else { t.border },
        );
        let shown = if values[i].is_empty() {
            labels[i].to_string()
        } else {
            text.fit(&values[i], 13.5, r.width() - 28.0)
        };
        text.draw(
            p,
            &shown,
            r.x() + 14.0,
            r.center().y + 5.0,
            13.5,
            if values[i].is_empty() {
                t.text_faint
            } else {
                t.text
            },
        );
    }
    let toggle_labels = [
        if state.favorite {
            "Favorite: On".to_string()
        } else {
            "Favorite: Off".to_string()
        },
        if state.allow_deletes {
            "CardDAV deletes: Allowed".to_string()
        } else {
            "CardDAV deletes: Off".to_string()
        },
    ];
    for (r, label) in toggles.iter().zip(toggle_labels.iter()) {
        button(
            text,
            p,
            *r,
            &text.fit(label, 12.5, r.width() - 16.0),
            suite::Btn::Normal,
            app.hover,
            app.theme.kind,
        );
    }
    let mut ly = card.bottom() - 158.0;
    if !state.notice.is_empty() {
        for line in text
            .wrap(&state.notice, 12.5, card.width() - 56.0)
            .iter()
            .take(2)
        {
            text.draw(p, line, card.x() + 28.0, ly, 12.5, t.text_muted);
            ly += 18.0;
        }
    }
    for line in state.lines.iter().take(4) {
        text.draw(
            p,
            &text.fit(line, 12.5, card.width() - 56.0),
            card.x() + 28.0,
            ly,
            12.5,
            t.text,
        );
        ly += 18.0;
    }
    let footer_labels = [
        app.t("contacts_new").to_string(),
        app.t("contacts_suggest").to_string(),
        app.t("contacts_import").to_string(),
        app.t("contacts_export").to_string(),
        if state.confirm_delete {
            app.t("rules_confirm_delete").to_string()
        } else {
            app.t("contacts_delete").to_string()
        },
        app.t("contacts_write").to_string(),
        app.t("carddav_sync").to_string(),
        app.t("contacts_save").to_string(),
        app.t("close").to_string(),
    ];
    for (i, r) in footer.iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&footer_labels[i], 12.0, r.width() - 8.0),
            if i == 7 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

fn delivery_card(w: f32, h: f32) -> Rect {
    let cw = 920.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (rows, page [prev,next], footer [open, draft, close])
fn delivery_rects(card: Rect, visible: usize) -> (Vec<Rect>, [Rect; 2], [Rect; 3]) {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let rows = (0..visible.min(7))
        .map(|i| Rect::new(x, card.y() + 96.0 + i as f32 * 48.0, width, 42.0))
        .collect();
    let page = [
        Rect::new(x, card.y() + 442.0, 144.0, 34.0),
        Rect::new(x + 156.0, card.y() + 442.0, 144.0, 34.0),
    ];
    let bw = (width - 2.0 * 10.0) / 3.0;
    let footer = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0)
    });
    (rows, page, footer)
}

fn draw_delivery_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.delivery else { return };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = delivery_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        app.t("delivery_title"),
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(app.t("delivery_hint"), 12.5, card.width() - 56.0),
        card.x() + 28.0,
        card.y() + 68.0,
        12.5,
        t.text_muted,
    );
    let reports = app.delivery_reports();
    text.draw_right(
        p,
        &format!("{} report(s)", reports.len()),
        card.right() - 28.0,
        card.y() + 42.0,
        12.5,
        t.text_muted,
    );
    let (rows, page_rects, footer) = delivery_rects(card, reports.len());
    if reports.is_empty() {
        text.draw(
            p,
            "No delivery or receipt reports on this account yet.",
            card.x() + 28.0,
            card.y() + 120.0,
            13.0,
            t.text_muted,
        );
    }
    for (slot, row) in rows.iter().enumerate() {
        let i = state.page * 7 + slot;
        let Some(report) = reports.get(i) else { break };
        let selected = i == state.selected;
        p.rounded_rect(
            *row,
            10.0,
            if selected { t.control } else { t.dialog_card() },
        );
        p.border(
            *row,
            10.0,
            if selected { 1.6 } else { 1.0 },
            if selected { BRAND } else { t.border },
        );
        let kind = match report.kind {
            crabby_mail::delivery::ReportKind::DeliveryStatus => "Delivery",
            crabby_mail::delivery::ReportKind::Disposition => "Receipt",
        };
        text.draw_bold(
            p,
            &text.fit(
                &format!("{kind}: {}", report.subject),
                13.5,
                row.width() - 220.0,
            ),
            row.x() + 14.0,
            row.y() + 18.0,
            13.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &format!("{} - {}", report.from, report.summary),
                11.5,
                row.width() - 28.0,
            ),
            row.x() + 14.0,
            row.y() + 34.0,
            11.5,
            t.text_muted,
        );
        if report.hard_bounces > 0 {
            text.draw_right(
                p,
                &format!("{} failed", report.hard_bounces),
                row.right() - 14.0,
                row.y() + 18.0,
                12.0,
                BRAND,
            );
        }
        if report.unmatched > 0 {
            text.draw_right(
                p,
                &format!("{} unmatched", report.unmatched),
                row.right() - 14.0,
                row.y() + 34.0,
                12.0,
                t.text_faint,
            );
        }
    }
    let pages = reports.len().div_ceil(7).max(1);
    button(
        text,
        p,
        page_rects[0],
        &format!("Previous ({}/{pages})", state.page + 1),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        page_rects[1],
        "Next page",
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    // Selected report detail lines.
    let mut ly = card.y() + 492.0;
    if let Some(report) = reports.get(state.selected) {
        for line in report.lines.iter().take(4) {
            text.draw(
                p,
                &text.fit(line, 12.5, card.width() - 56.0),
                card.x() + 28.0,
                ly,
                12.5,
                t.text,
            );
            ly += 18.0;
        }
    }
    if !state.notice.is_empty() {
        for line in text
            .wrap(&state.notice, 12.5, card.width() - 56.0)
            .iter()
            .take(2)
        {
            text.draw(p, line, card.x() + 28.0, ly, 12.5, t.text_muted);
            ly += 18.0;
        }
    }
    let footer_labels = [
        app.t("delivery_open").to_string(),
        if state.confirm_draft {
            "Confirm draft?".to_string()
        } else {
            app.t("delivery_draft").to_string()
        },
        app.t("close").to_string(),
    ];
    for (i, r) in footer.iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&footer_labels[i], 12.5, r.width() - 10.0),
            if i == 1 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

// ---------- Leap-25 rules manager dialog ----------

fn rules_card(w: f32, h: f32) -> Rect {
    let cw = 860.0f32.min(w - 48.0);
    let ch = 660.0f32.min(h - 48.0);
    Rect::new((w - cw) / 2.0, (h - ch) / 2.0, cw, ch)
}

/// (rule rows, cycle buttons [mode, condition, action,
/// stop, enabled], text fields [name, value, target],
/// footer [new, dry-run, delete, up, down, save, close])
fn rules_rects(card: Rect, visible: usize) -> (Vec<Rect>, [Rect; 5], [Rect; 3], [Rect; 7]) {
    let x = card.x() + 28.0;
    let width = card.width() - 56.0;
    let list_w = 300.0;
    let rows = (0..visible.min(8))
        .map(|i| Rect::new(x, card.y() + 96.0 + i as f32 * 44.0, list_w, 38.0))
        .collect();
    let ex = x + list_w + 20.0;
    let ew = width - list_w - 20.0;
    let fields = [
        Rect::new(ex, card.y() + 96.0, ew, 38.0),
        Rect::new(ex, card.y() + 206.0, ew, 38.0),
        Rect::new(ex, card.y() + 314.0, ew, 38.0),
    ];
    let cycles = [
        Rect::new(ex, card.y() + 152.0, ew, 36.0),
        Rect::new(ex, card.y() + 262.0, ew, 36.0),
        Rect::new(ex, card.y() + 370.0, ew, 36.0),
        Rect::new(ex, card.y() + 414.0, (ew - 12.0) / 2.0, 36.0),
        Rect::new(
            ex + (ew - 12.0) / 2.0 + 12.0,
            card.y() + 414.0,
            (ew - 12.0) / 2.0,
            36.0,
        ),
    ];
    let bw = (width - 6.0 * 10.0) / 7.0;
    let footer = std::array::from_fn(|i| {
        Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0)
    });
    (rows, cycles, fields, footer)
}

fn rules_page_rects(card: Rect) -> [Rect; 2] {
    let x = card.x() + 28.0;
    [
        Rect::new(x, card.y() + 452.0, 144.0, 34.0),
        Rect::new(x + 156.0, card.y() + 452.0, 144.0, 34.0),
    ]
}

fn draw_rules_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.rules else { return };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = rules_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 36.0, 11.0);
    text.draw_bold(
        p,
        app.t("rules_title"),
        card.x() + 58.0,
        card.y() + 42.0,
        18.0,
        t.text,
    );
    text.draw(
        p,
        &text.fit(app.t("rules_hint"), 12.5, card.width() - 56.0),
        card.x() + 28.0,
        card.y() + 68.0,
        12.5,
        t.text_muted,
    );
    text.draw_right(
        p,
        &format!("{} rule(s), top runs first", app.store.rules.len()),
        card.right() - 28.0,
        card.y() + 42.0,
        12.5,
        t.text_muted,
    );
    let (rows, cycles, fields, footer) = rules_rects(card, app.store.rules.len());
    if app.store.rules.is_empty() {
        text.draw(
            p,
            "No rules yet. Name one on the right and save it.",
            card.x() + 28.0,
            card.y() + 120.0,
            13.0,
            t.text_muted,
        );
    }
    for (slot, row) in rows.iter().enumerate() {
        let i = state.page * 8 + slot;
        let Some(rule) = app.store.rules.get(i) else {
            break;
        };
        let selected = i == state.selected && state.editing_id.as_deref() == Some(rule.id.as_str());
        p.rounded_rect(
            *row,
            10.0,
            if selected { t.control } else { t.dialog_card() },
        );
        p.border(
            *row,
            10.0,
            if selected { 1.6 } else { 1.0 },
            if selected { BRAND } else { t.border },
        );
        text.draw_bold(
            p,
            &text.fit(&rule.name, 13.5, row.width() - 90.0),
            row.x() + 14.0,
            row.y() + 17.0,
            13.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(
                &format!(
                    "{} condition(s), {} action(s){}",
                    rule.conditions.len(),
                    rule.actions.len(),
                    if rule.stop_processing { ", stops" } else { "" }
                ),
                11.5,
                row.width() - 28.0,
            ),
            row.x() + 14.0,
            row.y() + 32.0,
            11.5,
            t.text_muted,
        );
        text.draw_right(
            p,
            if rule.enabled { "On" } else { "Off" },
            row.right() - 14.0,
            row.y() + 17.0,
            12.0,
            if rule.enabled { BRAND } else { t.text_faint },
        );
    }
    let page_rects = rules_page_rects(card);
    let pages = app.store.rules.len().div_ceil(8).max(1);
    button(
        text,
        p,
        page_rects[0],
        &text.fit(
            &format!("Previous ({}/{pages})", state.page + 1),
            12.5,
            page_rects[0].width() - 12.0,
        ),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        page_rects[1],
        "Next page",
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    let cycle_labels = [
        if state.mode_any {
            "Match: any condition".to_string()
        } else {
            "Match: all conditions".to_string()
        },
        format!("When: {}", RULE_COND_KINDS[state.cond_kind]),
        format!("Then: {}", RULE_ACTION_KINDS[state.action_kind]),
        if state.stop {
            "Stop after this rule: On".into()
        } else {
            "Stop after this rule: Off".into()
        },
        if state.enabled {
            "Enabled: On".into()
        } else {
            "Enabled: Off".into()
        },
    ];
    for (r, label) in cycles.iter().zip(cycle_labels.iter()) {
        button(
            text,
            p,
            *r,
            &text.fit(label, 12.5, r.width() - 16.0),
            suite::Btn::Normal,
            app.hover,
            app.theme.kind,
        );
    }
    let labels = ["Rule name", "Condition value", "Action target"];
    let values = [&state.name, &state.cond_value, &state.action_target];
    for (i, r) in fields.iter().enumerate() {
        text.draw(p, labels[i], r.x() + 2.0, r.y() - 8.0, 12.0, t.text_muted);
        p.rounded_rect(*r, 10.0, t.dialog_card());
        p.border(
            *r,
            10.0,
            if state.field == i { 1.6 } else { 1.0 },
            if state.field == i { BRAND } else { t.border },
        );
        let shown = if values[i].is_empty() {
            labels[i].to_string()
        } else {
            text.fit(values[i], 13.5, r.width() - 28.0)
        };
        text.draw(
            p,
            &shown,
            r.x() + 14.0,
            r.center().y + 5.0,
            13.5,
            if values[i].is_empty() {
                t.text_faint
            } else {
                t.text
            },
        );
    }
    // Notice + dry-run lines above the footer.
    let mut ly = card.bottom() - 158.0;
    if !state.notice.is_empty() {
        for line in text
            .wrap(&state.notice, 12.5, card.width() - 56.0)
            .iter()
            .take(2)
        {
            text.draw(p, line, card.x() + 28.0, ly, 12.5, t.text_muted);
            ly += 18.0;
        }
    }
    for line in state.dry_run.iter().take(5) {
        text.draw(
            p,
            &text.fit(line, 12.5, card.width() - 56.0),
            card.x() + 28.0,
            ly,
            12.5,
            t.text,
        );
        ly += 18.0;
    }
    let footer_labels = [
        app.t("rules_new").to_string(),
        app.t("rules_dry_run").to_string(),
        if state.confirm_delete {
            app.t("rules_confirm_delete").to_string()
        } else {
            app.t("rules_delete").to_string()
        },
        "Move up".to_string(),
        "Move down".to_string(),
        app.t("rules_save").to_string(),
        app.t("close").to_string(),
    ];
    for (i, r) in footer.iter().enumerate() {
        button(
            text,
            p,
            *r,
            &text.fit(&footer_labels[i], 12.5, r.width() - 10.0),
            if i == 5 {
                suite::Btn::Accent
            } else {
                suite::Btn::Normal
            },
            app.hover,
            app.theme.kind,
        );
    }
}

fn draw_accounts_panel(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = accounts_card(app, w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    p.push_clip(Rect::new(card.x(), card.y(), card.width(), 78.0));
    p.rounded_rect(
        Rect::new(card.x(), card.y(), card.width(), 96.0),
        16.0,
        NAVY,
    );
    p.pop_clip();
    p.fill_rect(
        Rect::new(card.x(), card.y() + 78.0, card.width(), 3.0),
        BRAND,
    );
    crab_mark(p, card.x() + 40.0, card.y() + 38.0, 14.0);
    text.draw_bold(
        p,
        app.t("accounts"),
        card.x() + 70.0,
        card.y() + 36.0,
        20.0,
        NAVY_TEXT,
    );
    text.draw(
        p,
        "Switch accounts - each keeps its own mail, queue and credential",
        card.x() + 70.0,
        card.y() + 58.0,
        12.5,
        NAVY_MUTED,
    );
    for (account_id, row) in account_row_rects(app, card) {
        let Some(acc) = app.store.account(&account_id) else {
            continue;
        };
        let current = account_id == app.account_id;
        p.rounded_rect(
            row,
            11.0,
            if row.contains(app.hover) || current {
                t.control_hover
            } else {
                t.dialog_card()
            },
        );
        p.border(
            row,
            11.0,
            if current { 1.6 } else { 1.0 },
            if current { BRAND } else { t.border },
        );
        let addr = Address::new(Some(&acc.display_name), &acc.email);
        avatar(text, p, &addr, row.x() + 30.0, row.center().y, 17.0);
        text.draw_bold(
            p,
            &text.fit(&acc.display_name, 14.5, row.width() - 190.0),
            row.x() + 58.0,
            row.center().y - 2.0,
            14.5,
            t.text,
        );
        text.draw(
            p,
            &text.fit(&acc.email, 12.5, row.width() - 190.0),
            row.x() + 58.0,
            row.center().y + 17.0,
            12.5,
            t.text_muted,
        );
        let badge = if current {
            app.t("current").to_string()
        } else if let Some(jmap) = &acc.jmap {
            format!("JMAP - {}", jmap.auth_mode.label())
        } else if acc.pop3.is_some() {
            format!("POP3 / SMTP - {}", acc.auth_method.label())
        } else if account_is_configured(Some(acc)) {
            acc.auth_method.label()
        } else {
            acc.sync_state.label().to_string()
        };
        text.draw_right(
            p,
            &badge,
            row.right() - 16.0,
            row.center().y + 4.5,
            12.0,
            t.text_muted,
        );
    }
    // Mailbox quota strip (Leap-23, JMAP fetch Leap-24):
    // server-reported quota for the current account (IMAP
    // RFC 2087 or JMAP RFC 9425, both fetched by sync),
    // with pressure bar and staleness; unknown is stated,
    // never shown as ok.
    {
        let strip = accounts_quota_rect(app, card);
        p.rounded_rect(strip, 10.0, t.dialog_card());
        p.border(strip, 10.0, 1.0, t.border);
        let snapshots = app.store.quota.for_account(&app.account_id);
        let (line, fraction, edge) = if let Some(snap) = snapshots.first() {
            let stale = if snap.is_stale(now_unix()) {
                format!(" - {}", app.t("quota_stale"))
            } else {
                String::new()
            };
            let fraction = snap
                .quota
                .resources
                .iter()
                .filter_map(|r| r.percent_tenths())
                .max()
                .map(|tenths| (tenths as f32 / 1000.0).clamp(0.0, 1.0));
            let edge = match snap.quota.pressure() {
                QuotaPressure::Critical | QuotaPressure::Over => t.danger,
                QuotaPressure::Warning => BRAND,
                QuotaPressure::Ok => t.border,
            };
            (
                format!(
                    "{}: {}{}",
                    app.t("mailbox_quota"),
                    snap.summary(now_unix()),
                    stale
                ),
                fraction,
                edge,
            )
        } else if app.account().is_some_and(|a| a.jmap.is_some()) {
            (
                format!(
                    "{}: {} (JMAP)",
                    app.t("mailbox_quota"),
                    app.t("quota_unknown")
                ),
                None,
                t.border,
            )
        } else {
            (
                format!("{}: {}", app.t("mailbox_quota"), app.t("quota_unknown")),
                None,
                t.border,
            )
        };
        text.draw(
            p,
            &text.fit(&line, 12.5, strip.width() - 24.0),
            strip.x() + 12.0,
            strip.y() + 16.0,
            12.5,
            t.text_muted,
        );
        let bar = Rect::new(
            strip.x() + 12.0,
            strip.bottom() - 10.0,
            strip.width() - 24.0,
            4.0,
        );
        p.rounded_rect(bar, 2.0, t.control);
        if let Some(fraction) = fraction {
            if fraction > 0.0 {
                p.rounded_rect(
                    Rect::new(bar.x(), bar.y(), bar.width() * fraction, bar.height()),
                    2.0,
                    edge,
                );
            }
        }
    }
    let [add, edit, vacation, close] = accounts_footer_rects(app, card);
    button(
        text,
        p,
        add,
        &text.fit(app.t("add_account"), 13.5, add.width() - 12.0),
        suite::Btn::Accent,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        edit,
        &text.fit(app.t("edit_account"), 13.5, edit.width() - 12.0),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        vacation,
        &text.fit(app.t("vacation_reply"), 13.5, vacation.width() - 12.0),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        close,
        app.t("close"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
}

/// Leap-24 vacation reply dialog (JMAP VacationResponse).
/// Opaque dialog surface in every theme, like the other
/// modals. The notice line always states where the shown
/// value came from (server cache, queued update, or named
/// refusal); saving queues, never fakes applied.
fn draw_vacation_dialog(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.vacation else { return };
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = vacation_card(w, h, state.local);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);
    crab_mark(p, card.x() + 36.0, card.y() + 34.0, 11.0);
    text.draw_bold(
        p,
        app.t("vacation_reply"),
        card.x() + 58.0,
        card.y() + 40.0,
        18.0,
        t.text,
    );
    let account_label = app.account().map(|a| a.email.clone()).unwrap_or_default();
    text.draw_right(
        p,
        &text.fit(&account_label, 12.5, 260.0),
        card.right() - 28.0,
        card.y() + 40.0,
        12.5,
        t.text_muted,
    );
    text.draw(
        p,
        &text.fit(
            app.t(if state.local {
                "vacation_local_note"
            } else {
                "vacation_note"
            }),
            12.5,
            card.width() - 56.0,
        ),
        card.x() + 28.0,
        card.y() + 66.0,
        12.5,
        t.text_muted,
    );

    let (toggle, fields, buttons) = vacation_rects(card, state.local);
    // Enable toggle.
    p.rounded_rect(
        toggle,
        10.0,
        if state.enabled {
            BRAND
        } else {
            t.dialog_card()
        },
    );
    p.border(
        toggle,
        10.0,
        1.0,
        if state.enabled { BRAND } else { t.border },
    );
    text.draw_center(
        p,
        if state.enabled {
            app.t("vacation_on")
        } else {
            app.t("vacation_off")
        },
        toggle.center().x,
        toggle.center().y + 5.0,
        13.5,
        if state.enabled { Color::WHITE } else { t.text },
    );

    let labels = [
        app.t("vacation_subject"),
        app.t("vacation_message"),
        app.t("vacation_from"),
        app.t("vacation_until"),
        app.t("vacation_days"),
        app.t("vacation_addresses"),
    ];
    let values = [
        state.subject.clone(),
        state.body.clone(),
        state.from_date.clone(),
        state.to_date.clone(),
        state.days.clone(),
        state.addresses.clone(),
    ];
    let placeholders = [
        app.t("vacation_subject"),
        app.t("vacation_message"),
        "YYYY-MM-DD",
        "YYYY-MM-DD",
        "7",
        "me@example.com",
    ];
    for i in 0..state.field_count() {
        let r = fields[i];
        text.draw(p, labels[i], r.x() + 2.0, r.y() - 8.0, 12.0, t.text_muted);
        let focused = state.field == i;
        p.rounded_rect(r, 10.0, t.dialog_card());
        p.border(
            r,
            10.0,
            if focused { 1.6 } else { 1.0 },
            if focused { BRAND } else { t.border },
        );
        if i == 1 {
            // Message body, wrapped and clipped.
            p.push_clip(Rect::new(
                r.x() + 4.0,
                r.y() + 4.0,
                r.width() - 8.0,
                r.height() - 8.0,
            ));
            if values[i].trim().is_empty() {
                text.draw(
                    p,
                    placeholders[i],
                    r.x() + 14.0,
                    r.y() + 24.0,
                    14.0,
                    t.text_faint,
                );
            } else {
                let mut y = r.y() + 24.0;
                for paragraph in values[i].lines() {
                    for line in text.wrap(paragraph, 14.0, r.width() - 28.0) {
                        text.draw(p, &line, r.x() + 14.0, y, 14.0, t.text);
                        y += 19.0;
                        if y > r.bottom() - 6.0 {
                            break;
                        }
                    }
                }
            }
            p.pop_clip();
        } else if values[i].is_empty() {
            text.draw(
                p,
                placeholders[i],
                r.x() + 14.0,
                r.center().y + 5.0,
                14.0,
                t.text_faint,
            );
        } else {
            let shown = text.fit(&values[i], 14.0, r.width() - 28.0);
            text.draw(p, &shown, r.x() + 14.0, r.center().y + 5.0, 14.0, t.text);
            if focused {
                let cx = r.x() + 14.0 + text.width(&shown, 14.0) + 2.0;
                p.line(
                    Point::new(cx, r.center().y - 8.0),
                    Point::new(cx, r.center().y + 8.0),
                    1.6,
                    BRAND,
                );
            }
        }
    }

    // Notice: provenance / queue state / refusal, wrapped
    // to two lines above the footer buttons.
    let mut y = card.bottom() - 96.0;
    for line in text
        .wrap(&state.notice, 12.5, card.width() - 56.0)
        .into_iter()
        .take(2)
    {
        text.draw(p, &line, card.x() + 28.0, y, 12.5, BRAND);
        y += 17.0;
    }

    button(
        text,
        p,
        buttons[0],
        &text.fit(
            app.t(if state.local {
                "vacation_local_save"
            } else {
                "vacation_save"
            }),
            13.5,
            buttons[0].width() - 12.0,
        ),
        suite::Btn::Accent,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        buttons[1],
        app.t("close"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
}

fn draw_setup(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32) {
    let t = &app.theme;
    let Some(state) = &app.setup else { return };
    let form = &state.form;
    let jmap = form.protocol == AccountProtocol::Jmap;
    let pop3 = form.protocol == AccountProtocol::Pop3Smtp;
    p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::BLACK.with_alpha(110));
    let card = setup_card(w, h);
    p.shadow(
        card,
        16.0,
        Point::new(0.0, 10.0),
        24.0,
        Color::BLACK.with_alpha(120),
    );
    p.rounded_rect(card, 16.0, t.dialog_surface());
    p.border(card, 16.0, 1.0, t.border);

    crab_mark(p, card.x() + 36.0, card.y() + 34.0, 11.0);
    text.draw_bold(
        p,
        "Mail account",
        card.x() + 58.0,
        card.y() + 40.0,
        18.0,
        t.text,
    );
    text.draw_right(
        p,
        app.vault.kind().label(),
        card.right() - 28.0,
        card.y() + 40.0,
        12.0,
        t.text_muted,
    );

    let (fields, tls_btns, buttons, auth_btns, protocol_btns, jmap_auth_btn, discover_btn) =
        setup_rects(card, form.protocol);
    // Protocol segmented control (Leap-23): the active type
    // is filled; switching clears the other type's config on
    // save, which the limits note states.
    for (i, r) in protocol_btns.iter().enumerate() {
        let active = form.protocol
            == [
                AccountProtocol::ImapSmtp,
                AccountProtocol::Pop3Smtp,
                AccountProtocol::Jmap,
            ][i];
        p.rounded_rect(*r, 9.0, if active { BRAND } else { t.control });
        p.border(*r, 9.0, 1.0, if active { BRAND } else { t.border });
        text.draw_center(
            p,
            ["IMAP / SMTP", "POP3 / SMTP", "JMAP"][i],
            r.center().x,
            r.center().y + 4.5,
            12.5,
            if active { Color::WHITE } else { t.text },
        );
    }

    let password_label = if jmap {
        match form.jmap_auth {
            JmapAuthMode::Bearer => app.t("jmap_token"),
            JmapAuthMode::Basic => app.t("jmap_app_password"),
        }
    } else {
        "Password / app password (never written to the mailbox file)"
    };
    let labels: Vec<&str> = if pop3 {
        vec![
            "Display name",
            "Email address",
            "POP3 server",
            "Port",
            "POP3 username (blank = email)",
            "SMTP server",
            "Port",
            "SMTP username (blank = email)",
            password_label,
        ]
    } else if jmap {
        vec![
            "Display name",
            "Email address",
            app.t("jmap_session_url"),
            app.t("jmap_username"),
            password_label,
        ]
    } else {
        vec![
            "Display name",
            "Email address",
            "IMAP server",
            "Port",
            "IMAP username (blank = email)",
            "SMTP server",
            "Port",
            "SMTP username (blank = email)",
            password_label,
        ]
    };
    let placeholders: Vec<&str> = if pop3 {
        vec![
            "Your name",
            "you@example.com",
            "pop.example.com",
            "995",
            "you@example.com",
            "smtp.example.com",
            "587",
            "you@example.com",
            if app.vault.has_credential() {
                "Leave blank to keep the current credential"
            } else {
                "Held in memory; OS keychain only if remembered below"
            },
        ]
    } else if jmap {
        vec![
            "Your name",
            "you@example.com",
            "https://example.com/.well-known/jmap",
            "you@example.com",
            if app.vault.has_credential() {
                "Leave blank to keep the current credential"
            } else {
                "Held in memory; OS keychain only if remembered below"
            },
        ]
    } else {
        vec![
            "Your name",
            "you@example.com",
            "imap.example.com",
            "993",
            "you@example.com",
            "smtp.example.com",
            "587",
            "you@example.com",
            if app.vault.has_credential() {
                "Leave blank to keep the current credential"
            } else {
                "Held in memory; OS keychain only if remembered below"
            },
        ]
    };
    let password_field = setup_field_count(form.protocol) - 1;
    for i in 0..setup_field_count(form.protocol) {
        let r = fields[i];
        text.draw(p, labels[i], r.x() + 2.0, r.y() - 8.0, 12.0, t.text_muted);
        let focused = state.field == i;
        p.rounded_rect(r, 10.0, t.dialog_card());
        p.border(
            r,
            10.0,
            if focused { 1.6 } else { 1.0 },
            if focused { BRAND } else { t.border },
        );
        let value = setup_field_value(form, i);
        if value.is_empty() {
            text.draw(
                p,
                placeholders[i],
                r.x() + 14.0,
                r.center().y + 5.0,
                13.5,
                t.text_faint,
            );
        } else {
            // Password/token renders masked; the value never
            // reaches the screen, a log, or the store.
            let shown = if i == password_field {
                "*".repeat(value.chars().count().min(32))
            } else {
                text.fit(value, 14.0, r.width() - 28.0)
            };
            text.draw(p, &shown, r.x() + 14.0, r.center().y + 5.0, 14.0, t.text);
            if focused {
                let cx = r.x() + 14.0 + text.width(&shown, 14.0) + 2.0;
                p.line(
                    Point::new(cx, r.center().y - 8.0),
                    Point::new(cx, r.center().y + 8.0),
                    1.6,
                    BRAND,
                );
            }
        }
    }
    if jmap {
        // Auth-mode cycle + endpoint honesty note.
        text.draw(
            p,
            app.t("jmap_auth"),
            jmap_auth_btn.x() + 2.0,
            jmap_auth_btn.y() - 8.0,
            12.0,
            t.text_muted,
        );
        button(
            text,
            p,
            jmap_auth_btn,
            match form.jmap_auth {
                JmapAuthMode::Bearer => app.t("jmap_bearer"),
                JmapAuthMode::Basic => app.t("jmap_basic"),
            },
            suite::Btn::Normal,
            app.hover,
            app.theme.kind,
        );
        let endpoint = if form.jmap_api_url.is_empty() {
            app.t("jmap_endpoint_note").to_string()
        } else {
            format!("API endpoint: {}", form.jmap_api_url)
        };
        text.draw(
            p,
            &text.fit(&endpoint, 12.5, card.width() - 56.0 - 296.0),
            jmap_auth_btn.right() + 16.0,
            jmap_auth_btn.center().y + 4.5,
            12.5,
            t.text_muted,
        );
        let resolved = form.resolved_jmap_session_url();
        if !resolved.is_empty() && form.jmap_session_url.trim().is_empty() {
            text.draw(
                p,
                &text.fit(
                    &format!("Session URL will be {resolved}"),
                    12.5,
                    card.width() - 56.0,
                ),
                card.x() + 28.0,
                card.y() + 380.0,
                12.5,
                t.text_muted,
            );
        }
    } else {
        for (i, r) in tls_btns.iter().enumerate() {
            let tls = if i == 0 {
                if pop3 {
                    form.pop3_tls
                } else {
                    form.imap_tls
                }
            } else {
                form.smtp_tls
            };
            button(
                text,
                p,
                *r,
                tls_label(tls),
                suite::Btn::Normal,
                app.hover,
                app.theme.kind,
            );
        }
        if pop3 {
            text.draw(
                p,
                "On the server after download",
                jmap_auth_btn.x() + 2.0,
                jmap_auth_btn.y() - 8.0,
                12.0,
                t.text_muted,
            );
            button(
                text,
                p,
                jmap_auth_btn,
                if form.pop3_delete_after_download {
                    "Delete after download: On"
                } else {
                    "Leave on server (default)"
                },
                suite::Btn::Normal,
                app.hover,
                app.theme.kind,
            );
        }
    }

    if jmap {
        // No OAuth buttons: the providers wired for OAuth
        // sign-in do not offer JMAP, and pretending otherwise
        // would be a fake surface. Remember stays.
        text.draw(
            p,
            &text.fit(
                "JMAP sign-in is a Bearer token or Basic app password over HTTPS.",
                12.5,
                auth_btns[1].right() - auth_btns[0].x(),
            ),
            auth_btns[0].x() + 2.0,
            auth_btns[0].center().y + 4.5,
            12.5,
            t.text_muted,
        );
    } else {
        // OAuth sign-in: mail-only and combined mail +
        // calendar buttons (Leap-21). Only completable with a
        // configured client id; labels say so when it is not,
        // and the combined label is honest per provider
        // (Graph for Microsoft, unsupported for Yahoo).
        let provider = oauth::provider_for_email(&form.email);
        let plan_label = |scope_set: oauth::ScopeSet, generic: &str| -> String {
            if app.oauth_rx.is_some() {
                return "Waiting for browser sign-in...".to_string();
            }
            match provider {
                Some(p) => match oauth::sign_in_plan(&p, scope_set) {
                    Ok(plan) if oauth::sign_in_available(&p) => plan.button_label,
                    Ok(plan) => format!("{} (client id needed)", plan.button_label),
                    Err(_) => "Calendar grant: unsupported".to_string(),
                },
                None => generic.to_string(),
            }
        };
        button(
            text,
            p,
            auth_btns[0],
            &plan_label(oauth::ScopeSet::Mail, "OAuth sign-in: mail only"),
            suite::Btn::Normal,
            app.hover,
            app.theme.kind,
        );
        button(
            text,
            p,
            auth_btns[1],
            &plan_label(oauth::ScopeSet::MailAndCalendar, "OAuth: mail + calendar"),
            suite::Btn::Normal,
            app.hover,
            app.theme.kind,
        );
    }
    button(
        text,
        p,
        auth_btns[2],
        if state.remember_keychain {
            "Remember in keychain: On"
        } else {
            "Remember in keychain: Off"
        },
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );

    // Errors first (red), then the honest-limits notice.
    let mut note_y = auth_btns[0].bottom() + 24.0;
    if !form.errors.is_empty() {
        for err in form.errors.iter().take(3) {
            text.draw(
                p,
                &text.fit(err, 12.5, card.width() - 56.0),
                card.x() + 28.0,
                note_y,
                12.5,
                t.danger,
            );
            note_y += 19.0;
        }
    } else if !form.notice.is_empty() {
        for line in text
            .wrap(&form.notice, 12.5, card.width() - 56.0)
            .iter()
            .take(3)
        {
            text.draw(p, line, card.x() + 28.0, note_y, 12.5, t.text_muted);
            note_y += 19.0;
        }
    }
    let limits = if pop3 {
        "POP3 downloads new mail into the local Inbox (seen mail is not re-downloaded); there are no server folders, so sent mail stays in local Sent. Saving as POP3 clears any IMAP/JMAP config. Credentials are never written to the mailbox file."
    } else if jmap {
        "Saving as JMAP clears any IMAP/SMTP servers on this account. Sync reads Mailbox/Email and sends via EmailSubmission when the server offers it; otherwise mail stays queued. Credentials are never written to the mailbox file."
    } else {
        "Password or OAuth auth over TLS. Mail + calendar grants one shared sign-in; Calendar mints from the OS keychain (Google CalDAV, Microsoft Graph; Yahoo unsupported). Credentials are never written to the mailbox file."
    };
    // The footer starts at card.bottom() - 58; a multi-line
    // discovery notice/errors use that space instead of the
    // standing limits text (never overlap the footer).
    if note_y <= card.bottom() - 92.0 {
        for line in text.wrap(limits, 12.0, card.width() - 56.0).iter().take(2) {
            text.draw(p, line, card.x() + 28.0, note_y, 12.0, t.text_faint);
            note_y += 17.0;
        }
    }

    button(
        text,
        p,
        buttons[0],
        app.t("cancel"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    if !jmap {
        button(
            text,
            p,
            discover_btn,
            if app.discovery_rx.is_some() {
                app.t("finding_settings")
            } else {
                app.t("find_settings")
            },
            suite::Btn::Normal,
            app.hover,
            app.theme.kind,
        );
    }
    button(
        text,
        p,
        buttons[1],
        app.t("save"),
        suite::Btn::Normal,
        app.hover,
        app.theme.kind,
    );
    button(
        text,
        p,
        buttons[2],
        app.t("save_sync"),
        suite::Btn::Accent,
        app.hover,
        app.theme.kind,
    );
}

// ---------- input ----------
/// Accessible hit registry mirroring every clickable control
/// in the current state, in Tab order. This is the single
/// source SuiteA11y turns into focus entries + a semantics
/// tree, so keyboard and assistive technology reach exactly
/// what the pointer reaches. Ids encode the click target;
/// activation clicks the rect centre, reusing `click`.
fn a11y_hits(app: &App, w: f32, h: f32) -> Hits {
    let mut hits = Hits::default();
    let l = layout(w, h);
    if app.is_syncing() && app.sync_cancel.is_some() {
        hits.push_semantic(
            sync_cancel_rect(&l),
            "sync-cancel".to_string(),
            HitMeta::button(app.t("cancel_sync").to_string()),
        );
    }
    let btn = |hits: &mut Hits, r: Rect, id: String, label: String| {
        hits.push_semantic(r, id, HitMeta::button(label));
    };
    if let Some(state) = &app.rules {
        let card = rules_card(w, h);
        let (rows, cycles, fields, footer) = rules_rects(card, app.store.rules.len());
        for (slot, r) in rows.iter().enumerate() {
            let i = state.page * 8 + slot;
            if let Some(rule) = app.store.rules.get(i) {
                btn(
                    &mut hits,
                    *r,
                    format!("rules-row-{i}"),
                    format!("Rule {}", rule.name),
                );
            }
        }
        let page_rects = rules_page_rects(card);
        btn(
            &mut hits,
            page_rects[0],
            "rules-page-prev".into(),
            "Previous rules page".into(),
        );
        btn(
            &mut hits,
            page_rects[1],
            "rules-page-next".into(),
            "Next rules page".into(),
        );
        for (i, label) in ["Rule name", "Condition value", "Action target"]
            .iter()
            .enumerate()
        {
            hits.push_semantic(
                fields[i],
                format!("rules-field-{i}"),
                HitMeta::button(label.to_string()).role(Role::TextField),
            );
        }
        for (i, label) in [
            "Match mode",
            "Condition kind",
            "Action kind",
            "Stop after this rule",
            "Enabled",
        ]
        .iter()
        .enumerate()
        {
            btn(
                &mut hits,
                cycles[i],
                format!("rules-cycle-{i}"),
                label.to_string(),
            );
        }
        for (i, label) in [
            app.t("rules_new"),
            app.t("rules_dry_run"),
            if state.confirm_delete {
                app.t("rules_confirm_delete")
            } else {
                app.t("rules_delete")
            },
            "Move up",
            "Move down",
            app.t("rules_save"),
            app.t("close"),
        ]
        .iter()
        .enumerate()
        {
            btn(
                &mut hits,
                footer[i],
                format!("rules-btn-{i}"),
                label.to_string(),
            );
        }
        return hits;
    }
    if let Some(state) = &app.setup {
        let card = setup_card(w, h);
        let protocol = state.form.protocol;
        let jmap = protocol == AccountProtocol::Jmap;
        let (fields, tls_btns, buttons, auth_btns, protocol_btns, jmap_auth_btn, discover_btn) =
            setup_rects(card, protocol);
        let pop3 = protocol == AccountProtocol::Pop3Smtp;
        let labels: Vec<&str> = if pop3 {
            vec![
                "Display name",
                "Email address",
                "POP3 server",
                "POP3 port",
                "POP3 username",
                "SMTP server",
                "SMTP port",
                "SMTP username",
                "Password",
            ]
        } else if jmap {
            vec![
                "Display name",
                "Email address",
                "JMAP session URL",
                "JMAP username",
                "JMAP token or app password",
            ]
        } else {
            vec![
                "Display name",
                "Email address",
                "IMAP server",
                "IMAP port",
                "IMAP username",
                "SMTP server",
                "SMTP port",
                "SMTP username",
                "Password",
            ]
        };
        for (i, r) in fields.iter().take(setup_field_count(protocol)).enumerate() {
            hits.push_semantic(
                *r,
                format!("setup-field-{i}"),
                HitMeta::button(labels[i]).role(Role::TextField),
            );
        }
        btn(
            &mut hits,
            protocol_btns[0],
            "setup-protocol-imap".into(),
            "Account type IMAP SMTP".into(),
        );
        btn(
            &mut hits,
            protocol_btns[1],
            "setup-protocol-pop3".into(),
            "Account type POP3 SMTP".into(),
        );
        btn(
            &mut hits,
            protocol_btns[2],
            "setup-protocol-jmap".into(),
            "Account type JMAP".into(),
        );
        if jmap {
            btn(
                &mut hits,
                jmap_auth_btn,
                "setup-jmap-auth".into(),
                "JMAP authentication mode".into(),
            );
        } else {
            btn(
                &mut hits,
                tls_btns[0],
                if pop3 {
                    "setup-pop3-tls".into()
                } else {
                    "setup-imap-tls".into()
                },
                if pop3 {
                    "POP3 TLS mode".into()
                } else {
                    "IMAP TLS mode".into()
                },
            );
            if pop3 {
                btn(
                    &mut hits,
                    jmap_auth_btn,
                    "setup-pop3-delete".into(),
                    "Delete POP3 mail on server after download".into(),
                );
            }
            btn(
                &mut hits,
                tls_btns[1],
                "setup-smtp-tls".into(),
                "SMTP TLS mode".into(),
            );
            btn(
                &mut hits,
                auth_btns[0],
                "setup-oauth".into(),
                "Sign in with OAuth, mail only".into(),
            );
            btn(
                &mut hits,
                auth_btns[1],
                "setup-oauth-combined".into(),
                "Sign in with OAuth, mail and calendar".into(),
            );
        }
        if !jmap {
            btn(
                &mut hits,
                discover_btn,
                "setup-discover".into(),
                format!(
                    "{}: {}",
                    app.t("find_settings"),
                    app.t("find_settings_hint")
                ),
            );
        }
        btn(
            &mut hits,
            auth_btns[2],
            "setup-remember".into(),
            "Remember in OS keychain".into(),
        );
        for (i, label) in [app.t("cancel"), app.t("save"), app.t("save_sync")]
            .iter()
            .enumerate()
        {
            btn(
                &mut hits,
                buttons[i],
                format!("setup-btn-{i}"),
                label.to_string(),
            );
        }
        return hits;
    }
    if app.carddav_open {
        let card = carddav_card(w, h);
        let (fields, rows, buttons) = carddav_rects(card, app.carddav.model.rows.len());
        for (i, label) in [
            format!("CardDAV server: {}", app.carddav.server),
            format!("CardDAV username: {}", app.carddav.username),
            // Never put the password itself in the tree.
            "CardDAV password (session only)".to_string(),
        ]
        .iter()
        .enumerate()
        {
            hits.push_semantic(
                fields[i],
                format!("carddav-field-{i}"),
                HitMeta::button(label.clone())
                    .role(Role::TextField)
                    .group("carddav fields"),
            );
        }
        let (start, _end) = carddav_window(app);
        for (offset, r) in rows.iter().enumerate() {
            let i = start + offset;
            hits.push_semantic(
                *r,
                format!("carddav-row-{i}"),
                HitMeta::button(app.carddav.model.rows[i].a11y_label.clone())
                    .role(Role::ListItem)
                    .selected(i == app.carddav.model.selected)
                    .group("carddav results"),
            );
        }
        for (i, label) in [
            if app.carddav.allow_deletes {
                "Allow deletes on"
            } else {
                "Allow deletes off"
            },
            "Sync contacts now",
            "Close CardDAV dialog",
        ]
        .iter()
        .enumerate()
        {
            btn(
                &mut hits,
                buttons[i],
                format!("carddav-btn-{i}"),
                label.to_string(),
            );
        }
        return hits;
    }
    if let Some(state) = &app.vacation {
        let card = vacation_card(w, h, state.local);
        let (toggle, fields, buttons) = vacation_rects(card, state.local);
        btn(
            &mut hits,
            toggle,
            "vacation-toggle".into(),
            if state.enabled {
                app.t("vacation_on").into()
            } else {
                app.t("vacation_off").into()
            },
        );
        for (i, label) in [
            app.t("vacation_subject"),
            app.t("vacation_message"),
            app.t("vacation_from"),
            app.t("vacation_until"),
            app.t("vacation_days"),
            app.t("vacation_addresses"),
        ]
        .iter()
        .enumerate()
        .take(state.field_count())
        {
            hits.push_semantic(
                fields[i],
                format!("vacation-field-{i}"),
                HitMeta::button(label.to_string()).role(Role::TextField),
            );
        }
        btn(
            &mut hits,
            buttons[0],
            "vacation-save".into(),
            app.t(if state.local {
                "vacation_local_save"
            } else {
                "vacation_save"
            })
            .into(),
        );
        btn(
            &mut hits,
            buttons[1],
            "vacation-close".into(),
            app.t("close").into(),
        );
        return hits;
    }
    if app.handoff_open {
        let card = handoff_card(w, h);
        let (start, end) = handoff_window(app);
        let (row_rects, buttons) = handoff_rects(card, end - start);
        for (offset, r) in row_rects.iter().enumerate() {
            let i = start + offset;
            hits.push_semantic(
                *r,
                format!("handoff-row-{i}"),
                HitMeta::button(app.handoff_entries[i].summary())
                    .role(Role::ListItem)
                    .selected(i == app.handoff_selected)
                    .group("scheduling replies"),
            );
        }
        for (i, label) in [
            "Queue scheduling reply",
            "Dismiss scheduling reply",
            "Refresh scheduling replies",
            "Close scheduling replies",
        ]
        .iter()
        .enumerate()
        {
            btn(
                &mut hits,
                buttons[i],
                format!("handoff-btn-{i}"),
                label.to_string(),
            );
        }
        return hits;
    }
    if app.keys_open {
        let card = keys_card(w, h);
        if app.key_manager.verify.is_some() {
            let (_panel, field, method, ack, confirm, cancel) = verify_rects(card);
            btn(
                &mut hits,
                field,
                "verify-field".into(),
                "Fingerprint checked out of band".into(),
            );
            btn(
                &mut hits,
                method,
                "verify-method".into(),
                "How the fingerprint was checked".into(),
            );
            hits.push_semantic(
                ack,
                "verify-ack",
                HitMeta::button("I compared this fingerprint out of band")
                    .role(Role::CheckBox)
                    .checked(
                        app.key_manager
                            .verify
                            .as_ref()
                            .map(|c| c.acknowledged)
                            .unwrap_or(false),
                    ),
            );
            btn(
                &mut hits,
                confirm,
                "verify-confirm".into(),
                "Verify this key".into(),
            );
            btn(
                &mut hits,
                cancel,
                "verify-cancel".into(),
                "Cancel verification".into(),
            );
            return hits;
        }
        let rows = key_rows_with_trust(
            &app.keyring,
            now_unix().max(0) as u32,
            &app.key_manager.trust_records,
        );
        let (start, end) = app.key_manager.pager.range(rows.len());
        let (row_rects, buttons, secondary) = keys_rects(card, end - start);
        for (offset, r) in row_rects.iter().enumerate() {
            let i = start + offset;
            hits.push_semantic(
                *r,
                format!("key-row-{i}"),
                HitMeta::button(format!(
                    "{} {} {}",
                    rows[i].user_id, rows[i].trust_label, rows[i].status_label
                ))
                .role(Role::ListItem)
                .selected(i == app.key_manager.selected)
                .group("keys"),
            );
        }
        if app.key_manager.form.mode != KeyFormMode::List {
            for (i, r) in keys_form_rects(card, app.key_manager.form.field_count())
                .iter()
                .enumerate()
            {
                btn(
                    &mut hits,
                    *r,
                    format!("keys-field-{i}"),
                    app.key_manager.form.field_label(i).to_string(),
                );
            }
            if app.key_manager.form.mode == KeyFormMode::Lookup {
                btn(
                    &mut hits,
                    keys_source_rect(card),
                    "keys-lookup-source".into(),
                    format!(
                        "Lookup source: {}",
                        app.key_manager.form.lookup_source.label()
                    ),
                );
            }
        }
        for (i, label) in [
            "Generate own key",
            "Import key file",
            if app.key_manager.own_prefer_encrypt {
                "Autocrypt mutual preference on"
            } else {
                "Autocrypt mutual preference off"
            },
            "Previous keys page",
            "Next keys page",
            keys_action_label(app),
        ]
        .iter()
        .enumerate()
        {
            btn(
                &mut hits,
                secondary[i],
                format!("keys-secondary-{i}"),
                label.to_string(),
            );
        }
        for (i, label) in [
            "Verify key",
            "Unverify key",
            "Export public key",
            "Look up key via WKD or keyserver",
            "Remove key",
            "Close key dialog",
        ]
        .iter()
        .enumerate()
        {
            btn(
                &mut hits,
                buttons[i],
                format!("keys-btn-{i}"),
                label.to_string(),
            );
        }
        return hits;
    }

    if app.accounts_open {
        let card = accounts_card(app, w, h);
        for (account_id, r) in account_row_rects(app, card) {
            let label = app
                .store
                .account(&account_id)
                .map(|a| {
                    format!(
                        "{} <{}>{}",
                        a.display_name,
                        a.email,
                        if account_id == app.account_id {
                            " (current)"
                        } else {
                            ""
                        }
                    )
                })
                .unwrap_or_default();
            hits.push_semantic(
                r,
                format!("account-{account_id}"),
                HitMeta::button(label)
                    .role(Role::ListItem)
                    .selected(account_id == app.account_id)
                    .group("accounts"),
            );
        }
        let [add, edit, vacation, close] = accounts_footer_rects(app, card);
        btn(
            &mut hits,
            add,
            "accounts-add".into(),
            app.t("add_account").into(),
        );
        btn(
            &mut hits,
            edit,
            "accounts-edit".into(),
            app.t("edit_account").into(),
        );
        btn(
            &mut hits,
            vacation,
            "accounts-vacation".into(),
            app.t("vacation_reply").into(),
        );
        btn(
            &mut hits,
            close,
            "accounts-close".into(),
            app.t("close").into(),
        );
        return hits;
    }
    if app.leap30.is_some() {
        // Modal Leap-30 dialog: footer actions are the
        // keyboard/AT surface; rows are pointer-selectable.
        let card = Rect::new(
            (w - 920.0f32.min(w - 48.0)) / 2.0,
            (h - 660.0f32.min(h - 48.0)) / 2.0,
            920.0f32.min(w - 48.0),
            660.0f32.min(h - 48.0),
        );
        let count = match &app.leap30 {
            Some(Leap30Dialog::Autocrypt(_)) => 3,
            _ => 4,
        };
        let x = card.x() + 28.0;
        let width = card.width() - 56.0;
        let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
        for i in 0..count {
            btn(
                &mut hits,
                Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0),
                format!("leap30-btn-{i}"),
                format!("Mailing list / crypto action {}", i + 1),
            );
        }
        return hits;
    }
    if app.leap34.is_some() {
        let card = Rect::new(
            (w - 920.0f32.min(w - 48.0)) / 2.0,
            (h - 660.0f32.min(h - 48.0)) / 2.0,
            920.0f32.min(w - 48.0),
            660.0f32.min(h - 48.0),
        );
        let count = match &app.leap34 {
            Some(Leap34Dialog::Focus(_)) => 5,
            Some(Leap34Dialog::Waiting(_)) => 3,
            _ => 2,
        };
        let x = card.x() + 28.0;
        let width = card.width() - 56.0;
        let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
        for i in 0..count {
            btn(
                &mut hits,
                Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0),
                format!("leap34-btn-{i}"),
                format!(
                    "Focus / waiting / attachment audit / forecast action {}",
                    i + 1
                ),
            );
        }
        return hits;
    }
    if app.leap33.is_some() {
        let card = Rect::new(
            (w - 920.0f32.min(w - 48.0)) / 2.0,
            (h - 660.0f32.min(h - 48.0)) / 2.0,
            920.0f32.min(w - 48.0),
            660.0f32.min(h - 48.0),
        );
        let count = match &app.leap33 {
            Some(Leap33Dialog::SmartEdit(_)) => 6,
            Some(Leap33Dialog::Retention(_)) => 5,
            _ => 4,
        };
        let x = card.x() + 28.0;
        let width = card.width() - 56.0;
        let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
        for i in 0..count {
            btn(
                &mut hits,
                Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0),
                format!("leap33-btn-{i}"),
                format!(
                    "Smart query / retention / source-print / identities action {}",
                    i + 1
                ),
            );
        }
        return hits;
    }
    if app.leap32.is_some() {
        let card = Rect::new(
            (w - 920.0f32.min(w - 48.0)) / 2.0,
            (h - 660.0f32.min(h - 48.0)) / 2.0,
            920.0f32.min(w - 48.0),
            660.0f32.min(h - 48.0),
        );
        let count = match &app.leap32 {
            Some(Leap32Dialog::Smart(_)) => 5,
            _ => 4,
        };
        let x = card.x() + 28.0;
        let width = card.width() - 56.0;
        let bw = (width - (count - 1) as f32 * 10.0) / count as f32;
        for i in 0..count {
            btn(
                &mut hits,
                Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0),
                format!("leap32-btn-{i}"),
                format!(
                    "Contacts / import-export / smart folders / diagnostics action {}",
                    i + 1
                ),
            );
        }
        return hits;
    }
    if app.leap31.is_some() {
        let card = Rect::new(
            (w - 920.0f32.min(w - 48.0)) / 2.0,
            (h - 660.0f32.min(h - 48.0)) / 2.0,
            920.0f32.min(w - 48.0),
            660.0f32.min(h - 48.0),
        );
        let x = card.x() + 28.0;
        let width = card.width() - 56.0;
        let bw = (width - 30.0) / 4.0;
        for i in 0..4 {
            btn(
                &mut hits,
                Rect::new(x + i as f32 * (bw + 10.0), card.bottom() - 62.0, bw, 38.0),
                format!("leap31-btn-{i}"),
                format!("Certificates / templates / reminders action {}", i + 1),
            );
        }
        return hits;
    }
    if app.server_scripts.is_some() {
        let card = scripts_card(w, h);
        let count = app
            .server_scripts
            .as_ref()
            .map(|state| state.inventory.scripts.len())
            .unwrap_or(0);
        let (rows, _editor, footer) = scripts_rects(card, count);
        for (i, r) in rows.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("script-{i}"),
                format!("Server script {}", i + 1),
            );
        }
        for (i, r) in footer.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("scripts-btn-{i}"),
                format!("Server scripts action {}", i + 1),
            );
        }
        return hits;
    }
    if app.duplicates.is_some() {
        let card = duplicates_card(w, h);
        let (groups, members) = app
            .duplicates
            .as_ref()
            .map(|state| {
                (
                    state.report.groups.len(),
                    state
                        .report
                        .groups
                        .get(state.selected_group)
                        .map(|g| g.members.len())
                        .unwrap_or(0),
                )
            })
            .unwrap_or((0, 0));
        let (group_rows, member_rows, footer) = duplicates_rects(card, groups, members);
        for (i, r) in group_rows.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("duplicate-group-{i}"),
                format!("Duplicate group {}", i + 1),
            );
        }
        for (i, r) in member_rows.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("duplicate-copy-{i}"),
                format!("Duplicate copy {}", i + 1),
            );
        }
        for (i, r) in footer.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("duplicates-btn-{i}"),
                format!("Duplicates action {}", i + 1),
            );
        }
        return hits;
    }
    if app.contacts.is_some() {
        let card = contacts_card(w, h);
        let visible = app.contacts_visible();
        let (rows, fields, toggles, footer) = contacts_rects(card, visible.len());
        let page = app.contacts.as_ref().map(|state| state.page).unwrap_or(0);
        for (slot, r) in rows.iter().enumerate() {
            if let Some(contact) = visible.get(page * 7 + slot) {
                hits.push_semantic(
                    *r,
                    format!("contact-{}", contact.id),
                    HitMeta::button(format!("Contact {}", contact.label()))
                        .role(Role::ListItem)
                        .group("contacts"),
                );
            }
        }
        for (i, r) in fields.iter().enumerate() {
            hits.push_semantic(
                *r,
                format!("contacts-field-{i}"),
                HitMeta::button(format!("Contacts field {}", i + 1)).role(Role::TextField),
            );
        }
        for (i, r) in toggles.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("contacts-toggle-{i}"),
                "Contacts toggle".into(),
            );
        }
        for (i, r) in footer.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("contacts-btn-{i}"),
                format!("Contacts action {}", i + 1),
            );
        }
        return hits;
    }
    if app.delivery.is_some() {
        let card = delivery_card(w, h);
        let reports = app.delivery_reports();
        let (rows, _page, footer) = delivery_rects(card, reports.len());
        let page = app.delivery.as_ref().map(|state| state.page).unwrap_or(0);
        for (slot, r) in rows.iter().enumerate() {
            if let Some(report) = reports.get(page * 7 + slot) {
                hits.push_semantic(
                    *r,
                    format!("report-{}", report.message_id),
                    HitMeta::button(format!("Report {}: {}", report.subject, report.summary))
                        .role(Role::ListItem)
                        .group("delivery"),
                );
            }
        }
        for (i, r) in footer.iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("delivery-btn-{i}"),
                format!("Delivery action {}", i + 1),
            );
        }
        return hits;
    }
    if app.smart_open {
        let card = smart_card(w, h);
        for (search, r) in all_saved_searches(app)
            .into_iter()
            .zip(smart_folder_rects(card, all_saved_searches(app).len()))
        {
            btn(
                &mut hits,
                r,
                format!("smart-{}", search.name),
                format!("Smart folder {}", search.name),
            );
        }
        for (preset, r) in SnoozePreset::all().iter().zip(snooze_rects(card)) {
            btn(
                &mut hits,
                r,
                format!("snooze-{}", preset.label()),
                format!("Snooze {}", preset.label()),
            );
        }
        for (tpl, r) in ReplyTemplate::builtins().iter().zip(template_rects(card)) {
            btn(
                &mut hits,
                r,
                format!("template-{}", tpl.name),
                format!("Reply template {}", tpl.name),
            );
        }
        let (import_field, import_btn, export_btn) = smart_import_rects(card);
        hits.push_semantic(
            import_field,
            "import-path",
            HitMeta::button("Import file path").role(Role::TextField),
        );
        btn(
            &mut hits,
            import_btn,
            "import-run".into(),
            app.t("import_mail").into(),
        );
        btn(
            &mut hits,
            export_btn,
            "export-mbox".into(),
            app.t("export_mbox").into(),
        );
        let (run_rules, manage_rules, wake) = smart_footer_rects(card);
        btn(
            &mut hits,
            run_rules,
            "run-rules".into(),
            "Run rules on Inbox now".into(),
        );
        btn(
            &mut hits,
            manage_rules,
            "manage-rules".into(),
            app.t("rules_manager").into(),
        );
        btn(
            &mut hits,
            wake,
            "wake-snoozed".into(),
            "Wake snoozed".into(),
        );
        return hits;
    }
    if app.compose.is_some() {
        let card = compose_card(w, h);
        let count = app
            .compose
            .as_ref()
            .map(|c| c.draft.attachments.len())
            .unwrap_or(0);
        let (fields, buttons) = compose_rects(card, count);
        for (i, label) in ["To", "Cc", "Bcc", "Subject", "Body", "Attach file path"]
            .iter()
            .enumerate()
        {
            hits.push_semantic(
                fields[i],
                format!("compose-field-{i}"),
                HitMeta::button(*label).role(Role::TextField),
            );
        }
        for (i, r) in compose_chip_rects(card, count).iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("compose-chip-{i}"),
                "Remove attachment".into(),
            );
        }
        let (delivery_form, _) = DeliveryOptionsForm::from_draft_text(
            app.compose
                .as_ref()
                .and_then(|c| c.draft.send_options.as_deref()),
        );
        for (i, r) in compose_delivery_rects(card).iter().enumerate() {
            btn(
                &mut hits,
                *r,
                format!("compose-delivery-{i}"),
                delivery_form.chip_a11y_label(i),
            );
        }
        for (i, key) in ["discard", "save_draft", "queue_send", "attach"]
            .iter()
            .enumerate()
        {
            btn(
                &mut hits,
                buttons[i],
                format!("compose-btn-{i}"),
                app.t(key).into(),
            );
        }
        return hits;
    }
    // Main three-pane state.
    hits.push_semantic(
        l.search,
        "search",
        HitMeta::button(app.t("search_mail")).role(Role::TextField),
    );
    btn(
        &mut hits,
        l.account_btn,
        "accounts".into(),
        app.t("accounts").into(),
    );
    btn(
        &mut hits,
        l.sync_btn,
        "sync".into(),
        app.t("sync_now").into(),
    );
    btn(
        &mut hits,
        l.new_mail,
        "new-mail".into(),
        app.t("new_mail").into(),
    );
    for (i, key) in ["light", "dark", "glass"].iter().enumerate() {
        hits.push_semantic(
            l.theme_btns[i],
            format!("theme-{key}"),
            HitMeta::button(app.t(key))
                .role(Role::Tab)
                .selected(
                    app.theme.kind == [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass][i],
                )
                .group("theme"),
        );
    }
    btn(
        &mut hits,
        account_card_rect(app, &l),
        "account-card".into(),
        app.account()
            .map(|a| format!("{} <{}> - {}", a.display_name, a.email, app.t("accounts")))
            .unwrap_or_else(|| app.t("accounts").into()),
    );
    for (folder_id, r) in folder_rows(app, &l) {
        let Some(folder) = app.store.folder(&folder_id) else {
            continue;
        };
        let unread = app.store.unread_count_at(&folder_id, now_unix());
        hits.push_semantic(
            r,
            format!("folder-{folder_id}"),
            HitMeta::button(format!(
                "{}{}",
                folder_label(app.locale, folder.kind, &folder.name),
                if unread > 0 {
                    format!(", {unread} unread")
                } else {
                    String::new()
                }
            ))
            .role(Role::ListItem)
            .selected(folder_id == app.folder_id)
            .group("folders"),
        );
    }
    btn(
        &mut hits,
        smart_btn_rect(app, &l),
        "smart".into(),
        app.t("smart_folders").into(),
    );
    btn(
        &mut hits,
        keys_btn_rect(app, &l),
        "keys".into(),
        "OpenPGP keys".into(),
    );
    btn(
        &mut hits,
        handoff_btn_rect(app, &l),
        "handoff".into(),
        "Scheduling replies".into(),
    );
    btn(
        &mut hits,
        carddav_btn_rect(app, &l),
        "carddav".into(),
        "Contacts CardDAV sync".into(),
    );
    btn(
        &mut hits,
        contacts_btn_rect(app, &l),
        "contacts".into(),
        app.t("contacts").into(),
    );
    btn(
        &mut hits,
        delivery_btn_rect(app, &l),
        "delivery".into(),
        app.t("delivery").into(),
    );
    btn(
        &mut hits,
        scripts_btn_rect(app, &l),
        "server-scripts".into(),
        app.t("server_scripts").into(),
    );
    btn(
        &mut hits,
        duplicates_btn_rect(app, &l),
        "duplicates".into(),
        app.t("duplicates_title").into(),
    );
    btn(
        &mut hits,
        list_btn_rect(app, &l),
        "list-actions".into(),
        app.t("list_actions").into(),
    );
    btn(
        &mut hits,
        crypto_btn_rect(app, &l),
        "compose-crypto".into(),
        app.t("compose_crypto_title").into(),
    );
    btn(
        &mut hits,
        certs_btn_rect(app, &l),
        "smime-certs".into(),
        app.t("certs_title").into(),
    );
    btn(
        &mut hits,
        templates_btn_rect(app, &l),
        "message-templates".into(),
        app.t("templates_title").into(),
    );
    btn(
        &mut hits,
        reminders_btn_rect(app, &l),
        "reminders".into(),
        app.t("reminders_title").into(),
    );
    hits.push_semantic(
        thread_toggle_rect(&l),
        "conversation-view",
        HitMeta::button(app.t("conversation_view"))
            .role(Role::Tab)
            .selected(app.store.conversation_view.enabled)
            .group("filters"),
    );
    if let Some(card) = rules_card_rect(app, &l) {
        for (i, rule) in app.store.rules.iter().enumerate() {
            let row = Rect::new(
                card.x() + 8.0,
                card.y() + 30.0 + i as f32 * 24.0,
                card.width() - 16.0,
                24.0,
            );
            hits.push_semantic(
                row,
                format!("rule-{i}"),
                HitMeta::button(format!("Rule {}", rule.name))
                    .role(Role::CheckBox)
                    .checked(rule.enabled),
            );
        }
    }
    for (filter, r) in chip_rects(&l) {
        let (id, key) = match filter {
            Filter::All => ("filter-all", "all"),
            Filter::Unread => ("filter-unread", "unread"),
            Filter::Flagged => ("filter-flagged", "flagged"),
        };
        hits.push_semantic(
            r,
            id,
            HitMeta::button(app.t(key))
                .role(Role::Tab)
                .selected(app.filter == filter)
                .group("filters"),
        );
    }
    for (id, r) in message_rows(app, &l) {
        let Some(msg) = app.store.message(&id) else {
            continue;
        };
        hits.push_semantic(
            r,
            format!("message-{id}"),
            HitMeta::button(format!(
                "{}{} - {} - {}",
                if msg.is_unread() { "Unread: " } else { "" },
                msg.from.display(),
                msg.subject_display(),
                format_date_label(msg.date_unix, now_unix())
            ))
            .role(Role::ListItem)
            .selected(app.selected.as_deref() == Some(id.as_str()))
            .group("messages"),
        );
    }
    if app.selected_message().is_some() {
        for (i, label) in action_labels(app).iter().enumerate() {
            btn(
                &mut hits,
                action_rects(app, &l)[i],
                format!("action-{i}"),
                label.to_string(),
            );
        }
        for (kind, r) in secondary_rects(app, &l) {
            let (id, key) = match kind {
                SecondaryAction::ExportEml => ("export-eml", "export_eml"),
                SecondaryAction::Unsubscribe => ("unsubscribe", "unsubscribe"),
                SecondaryAction::ListActions => ("list-actions", "list_actions"),
                SecondaryAction::ExportMbox => ("export-mbox", "export_mbox"),
            };
            btn(&mut hits, r, id.into(), app.t(key).into());
        }
        if let Some((_, buttons)) = invite_rects(app, &l) {
            for (i, key) in ["accept", "tentative", "decline"].iter().enumerate() {
                btn(
                    &mut hits,
                    buttons[i],
                    format!("rsvp-{key}"),
                    app.t(key).into(),
                );
            }
        }
        if let Some(rect) = save_all_rect(app, &l) {
            btn(
                &mut hits,
                rect,
                "save-all-attachments".into(),
                app.t("save_all_attachments").into(),
            );
        }
        if let Some(msg) = app.selected_message() {
            for (i, (att, r)) in msg
                .attachments
                .iter()
                .zip(attachment_rects(app, &l))
                .enumerate()
            {
                btn(
                    &mut hits,
                    r,
                    format!("attachment-{i}"),
                    format!("Attachment {} ({})", att.filename, att.size_label()),
                );
            }
        }
    }
    if let Some(rect) = safety_banner_rect(app, &l) {
        if let Some(msg) = app.selected_message() {
            btn(
                &mut hits,
                rect,
                "safety-banner".into(),
                format!(
                    "{} {}",
                    app.t(if app.safety_expanded.as_deref() == Some(msg.id.as_str()) {
                        "safety_details_hide"
                    } else {
                        "safety_details_show"
                    }),
                    safety_assessment(app, &msg).summary
                ),
            );
        }
    }
    if !app.pending_sends.is_empty() && app.compose.is_none() {
        let (_card, undo, send) = undo_banner_rects(w, h);
        btn(&mut hits, undo, "undo-send".into(), app.t("undo").into());
        btn(&mut hits, send, "send-now".into(), app.t("send_now").into());
    }
    hits
}

impl App {
    /// Sync the a11y registry for this frame and announce
    /// status changes to assistive technology.
    fn sync_a11y(&mut self, w: f32, h: f32) {
        let hits = a11y_hits(self, w, h);
        self.a11y.sync_hits(&hits);
        if self.status != self.announced_status && !self.status.is_empty() {
            let at_ms = (now_unix().max(0) as u64) * 1000;
            self.a11y
                .announce(self.status.clone(), LiveRegion::Polite, at_ms);
            self.announced_status = self.status.clone();
        }
    }

    /// Activate the a11y-focused control by clicking its
    /// centre, so keyboard/AT and pointer share one path.
    fn activate_a11y(&mut self, id: &str, w: f32, h: f32) {
        let hits = a11y_hits(self, w, h);
        let centre = hits
            .entries()
            .find(|(_, hit_id, _)| *hit_id == id)
            .map(|(r, _, _)| (r.center().x, r.center().y));
        if let Some((cx, cy)) = centre {
            click(self, cx, cy, w, h);
        }
    }
}

fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    let l = layout(w, h);

    if click_leap34(app, pt, w, h) {
        return;
    }
    if click_leap33(app, pt, w, h) {
        return;
    }
    if click_leap32(app, pt, w, h) {
        return;
    }
    if click_leap31(app, pt, w, h) {
        return;
    }
    if click_leap30(app, pt, w, h) {
        return;
    }
    if click_server_scripts(app, pt, w, h) {
        return;
    }
    if click_duplicates(app, pt, w, h) {
        return;
    }

    if app.contacts.is_some() {
        let card = contacts_card(w, h);
        let visible = app.contacts_visible();
        let (rows, fields, toggles, footer) = contacts_rects(card, visible.len());
        let page = app.contacts.as_ref().map(|state| state.page).unwrap_or(0);
        for (slot, r) in rows.iter().enumerate() {
            if r.contains(pt) {
                app.contacts_select(page * 7 + slot);
                return;
            }
        }
        let page_rects = contacts_page_rects(card);
        for (i, r) in page_rects.iter().enumerate() {
            if r.contains(pt) {
                let pages = visible.len().div_ceil(7).max(1);
                if let Some(state) = &mut app.contacts {
                    let next = (state.page as i32 + if i == 0 { -1 } else { 1 })
                        .clamp(0, pages as i32 - 1);
                    state.page = next as usize;
                }
                return;
            }
        }
        for (i, r) in fields.iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.contacts {
                    state.field = i;
                }
                return;
            }
        }
        for (i, r) in toggles.iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.contacts {
                    if i == 0 {
                        state.favorite = !state.favorite;
                    } else {
                        state.allow_deletes = !state.allow_deletes;
                        state.notice = if state.allow_deletes {
                            "CardDAV deletes allowed for the next sync (both directions).".into()
                        } else {
                            "CardDAV deletes off: sync only adds and updates.".into()
                        };
                    }
                }
                return;
            }
        }
        for (i, r) in footer.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 => app.contacts_new(),
                    1 => app.contacts_suggest(),
                    2 => app.contacts_import(),
                    3 => app.contacts_export(),
                    4 => app.contacts_delete(),
                    5 => app.contacts_write(),
                    6 => app.contacts_carddav_sync(),
                    7 => app.contacts_save(),
                    _ => app.contacts = None,
                }
                return;
            }
        }
        return;
    }
    if app.delivery.is_some() {
        let card = delivery_card(w, h);
        let reports = app.delivery_reports();
        let (rows, page_rects, footer) = delivery_rects(card, reports.len());
        let page = app.delivery.as_ref().map(|state| state.page).unwrap_or(0);
        for (slot, r) in rows.iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.delivery {
                    state.selected = page * 7 + slot;
                    state.confirm_draft = false;
                    state.notice.clear();
                }
                return;
            }
        }
        for (i, r) in page_rects.iter().enumerate() {
            if r.contains(pt) {
                let pages = reports.len().div_ceil(7).max(1);
                if let Some(state) = &mut app.delivery {
                    let next = (state.page as i32 + if i == 0 { -1 } else { 1 })
                        .clamp(0, pages as i32 - 1);
                    state.page = next as usize;
                }
                return;
            }
        }
        for (i, r) in footer.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 => app.delivery_open_message(),
                    1 => app.delivery_draft(),
                    _ => app.delivery = None,
                }
                return;
            }
        }
        return;
    }
    if app.rules.is_some() {
        let card = rules_card(w, h);
        let (rows, cycles, fields, footer) = rules_rects(card, app.store.rules.len());
        let page = app.rules.as_ref().map(|state| state.page).unwrap_or(0);
        for (slot, r) in rows.iter().enumerate() {
            if r.contains(pt) {
                app.rules_select(page * 8 + slot);
                return;
            }
        }
        let page_rects = rules_page_rects(card);
        for (i, r) in page_rects.iter().enumerate() {
            if r.contains(pt) {
                app.rules_page(if i == 0 { -1 } else { 1 });
                return;
            }
        }
        for (i, r) in fields.iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.rules {
                    state.field = i;
                }
                return;
            }
        }
        for (i, r) in cycles.iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.rules {
                    match i {
                        0 => state.mode_any = !state.mode_any,
                        1 => state.cond_kind = (state.cond_kind + 1) % RULE_COND_KINDS.len(),
                        2 => state.action_kind = (state.action_kind + 1) % RULE_ACTION_KINDS.len(),
                        3 => state.stop = !state.stop,
                        _ => state.enabled = !state.enabled,
                    }
                    state.confirm_delete = false;
                }
                return;
            }
        }
        for (i, r) in footer.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 => app.rules_new(),
                    1 => app.rules_dry_run(),
                    2 => app.rules_delete(),
                    3 => app.rules_move(-1),
                    4 => app.rules_move(1),
                    5 => app.rules_save(),
                    _ => app.rules = None,
                }
                return;
            }
        }
        return;
    }
    if app.setup.is_some() {
        let card = setup_card(w, h);
        let protocol = app.setup.as_ref().unwrap().form.protocol;
        let jmap = protocol == AccountProtocol::Jmap;
        let pop3 = protocol == AccountProtocol::Pop3Smtp;
        let (fields, tls_btns, buttons, auth_btns, protocol_btns, jmap_auth_btn, discover_btn) =
            setup_rects(card, protocol);
        for (i, r) in protocol_btns.iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.setup {
                    state.form.protocol = [
                        AccountProtocol::ImapSmtp,
                        AccountProtocol::Pop3Smtp,
                        AccountProtocol::Jmap,
                    ][i];
                    // Keep focus on a field that exists in
                    // the new mode.
                    state.field = state.field.min(setup_field_count(state.form.protocol) - 1);
                    state.form.errors.clear();
                }
                return;
            }
        }
        for (i, r) in fields.iter().take(setup_field_count(protocol)).enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.setup {
                    state.field = i;
                }
                return;
            }
        }
        if pop3 && jmap_auth_btn.contains(pt) {
            if let Some(state) = &mut app.setup {
                state.form.pop3_delete_after_download = !state.form.pop3_delete_after_download;
            }
            return;
        }
        if jmap && jmap_auth_btn.contains(pt) {
            if let Some(state) = &mut app.setup {
                state.form.jmap_auth = match state.form.jmap_auth {
                    JmapAuthMode::Bearer => JmapAuthMode::Basic,
                    JmapAuthMode::Basic => JmapAuthMode::Bearer,
                };
            }
            return;
        }
        for (i, r) in tls_btns.iter().enumerate() {
            if jmap {
                break;
            }
            if r.contains(pt) {
                if let Some(state) = &mut app.setup {
                    if i == 0 && pop3 {
                        state.form.pop3_tls = cycle_tls(state.form.pop3_tls);
                        if state.form.pop3_port == "995" && state.form.pop3_tls == TlsMode::StartTls
                        {
                            state.form.pop3_port = "110".into();
                        } else if state.form.pop3_port == "110"
                            && state.form.pop3_tls == TlsMode::ImplicitTls
                        {
                            state.form.pop3_port = "995".into();
                        }
                    } else if i == 0 {
                        state.form.imap_tls = cycle_tls(state.form.imap_tls);
                        // Keep the conventional port in step when
                        // it still holds the other mode's default.
                        if state.form.imap_port == "993" && state.form.imap_tls == TlsMode::StartTls
                        {
                            state.form.imap_port = "143".into();
                        } else if state.form.imap_port == "143"
                            && state.form.imap_tls == TlsMode::ImplicitTls
                        {
                            state.form.imap_port = "993".into();
                        }
                    } else {
                        state.form.smtp_tls = cycle_tls(state.form.smtp_tls);
                        if state.form.smtp_port == "587"
                            && state.form.smtp_tls == TlsMode::ImplicitTls
                        {
                            state.form.smtp_port = "465".into();
                        } else if state.form.smtp_port == "465"
                            && state.form.smtp_tls == TlsMode::StartTls
                        {
                            state.form.smtp_port = "587".into();
                        }
                    }
                }
                return;
            }
        }
        if !jmap && auth_btns[0].contains(pt) {
            app.start_oauth_sign_in(oauth::ScopeSet::Mail);
            return;
        }
        if !jmap && auth_btns[1].contains(pt) {
            app.start_oauth_sign_in(oauth::ScopeSet::MailAndCalendar);
            return;
        }
        if auth_btns[2].contains(pt) {
            if let Some(state) = &mut app.setup {
                state.remember_keychain = !state.remember_keychain;
            }
            return;
        }
        if !jmap && discover_btn.contains(pt) {
            app.start_discovery();
            return;
        }
        if buttons[0].contains(pt) {
            // Closing discards the typed password with the form.
            if let Some(cancel) = &app.oauth_cancel {
                cancel.store(true, Ordering::Relaxed);
            }
            app.setup = None;
            app.status = "Account setup cancelled".into();
        } else if buttons[1].contains(pt) {
            app.save_setup(false);
        } else if buttons[2].contains(pt) {
            app.save_setup(true);
        }
        return;
    }

    // While a sync cycle runs on the worker thread, only theme
    // switching is allowed, so the store swap on completion
    // cannot discard edits made mid-cycle.
    if app.is_syncing() {
        if app.sync_cancel.is_some() && sync_cancel_rect(&l).contains(pt) {
            if let Some(cancel) = &app.sync_cancel {
                cancel.store(true, Ordering::Relaxed);
            }
            app.status =
                "Cancelling initial sync after this page - older mail stays unfetched, sync again to continue..."
                    .into();
            return;
        }
        for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
            .iter()
            .enumerate()
        {
            if l.theme_btns[i].contains(pt) {
                app.theme = match kind {
                    ThemeKind::Light => suite::theme_for(ThemeKind::Light),
                    ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
                    ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
                };
                return;
            }
        }
        app.status = if app.refetch_rx.is_some() {
            "Fetching attachment from the server...".into()
        } else {
            "Syncing...".into()
        };
        return;
    }

    if app.carddav_open {
        let card = carddav_card(w, h);
        let (fields, rows, buttons) = carddav_rects(card, app.carddav.model.rows.len());
        for (i, r) in fields.iter().enumerate() {
            if r.contains(pt) {
                app.carddav.field = i;
                return;
            }
        }
        let (start, _end) = carddav_window(app);
        for (offset, r) in rows.iter().enumerate() {
            if r.contains(pt) {
                app.carddav.model.selected = start + offset;
                return;
            }
        }
        for (i, r) in buttons.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 => app.carddav.allow_deletes = !app.carddav.allow_deletes,
                    1 => app.start_carddav_sync(),
                    _ => app.carddav_open = false,
                }
                return;
            }
        }
        if !card.contains(pt) {
            app.carddav_open = false;
        }
        return;
    }
    if app.handoff_open {
        let card = handoff_card(w, h);
        let (start, end) = handoff_window(app);
        let (row_rects, buttons) = handoff_rects(card, end - start);
        for (offset, r) in row_rects.iter().enumerate() {
            if r.contains(pt) {
                app.handoff_selected = start + offset;
                app.handoff_armed = None;
                return;
            }
        }
        for (i, r) in buttons.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 => app.handoff_queue_action(),
                    1 => app.handoff_dismiss_action(),
                    2 => {
                        app.refresh_handoffs();
                        app.handoff_armed = None;
                        let (queueable, blocked, queued) = handoff_counts(&app.handoff_entries);
                        app.handoff_notice = format!(
                            "Refreshed: {queueable} ready, {blocked} blocked, {queued} already queued."
                        );
                        app.status = app.handoff_notice.clone();
                    }
                    _ => app.handoff_open = false,
                }
                return;
            }
        }
        if !card.contains(pt) {
            app.handoff_open = false;
        }
        return;
    }
    if app.keys_open {
        let card = keys_card(w, h);
        if app.key_manager.verify.is_some() {
            let (panel, _field, method, ack, confirm, cancel) = verify_rects(card);
            if method.contains(pt) {
                if let Some(ceremony) = &mut app.key_manager.verify {
                    ceremony.cycle_method();
                }
            } else if ack.contains(pt) {
                if let Some(ceremony) = &mut app.key_manager.verify {
                    ceremony.toggle_acknowledged();
                }
            } else if confirm.contains(pt) {
                if app
                    .key_manager
                    .confirm_verify(&mut app.keyring, now_unix().max(0) as u32)
                {
                    app.save_keyring_notice();
                }
                app.status = app.key_manager.notice.clone();
            } else if cancel.contains(pt) || !panel.contains(pt) {
                app.key_manager.cancel_verify();
                app.status = app.key_manager.notice.clone();
            }
            return;
        }
        let rows = key_rows_with_trust(
            &app.keyring,
            now_unix().max(0) as u32,
            &app.key_manager.trust_records,
        );
        let (start, end) = app.key_manager.pager.range(rows.len());
        let (row_rects, buttons, secondary) = keys_rects(card, end - start);
        for (offset, r) in row_rects.iter().enumerate() {
            if r.contains(pt) {
                app.key_manager.select(start + offset, rows.len());
                return;
            }
        }
        // Form fields + lookup source selector.
        if app.key_manager.form.mode != KeyFormMode::List {
            for (i, r) in keys_form_rects(card, app.key_manager.form.field_count())
                .iter()
                .enumerate()
            {
                if r.contains(pt) {
                    app.key_manager.form.field = i;
                    return;
                }
            }
            if app.key_manager.form.mode == KeyFormMode::Lookup
                && keys_source_rect(card).contains(pt)
            {
                app.key_manager.form.cycle_lookup_source();
                app.key_manager.notice = format!(
                    "Lookup source: {}. Review the lookup to see the exact URL before any fetch.",
                    app.key_manager.form.lookup_source.label()
                );
                app.status = app.key_manager.notice.clone();
                return;
            }
        }
        for (i, r) in secondary.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 | 1 => {
                        let mode = if i == 0 {
                            KeyFormMode::Generate
                        } else {
                            KeyFormMode::Import
                        };
                        if app.key_manager.form.mode == mode {
                            app.key_manager.form.close();
                        } else {
                            let prefill = app.from_address().email;
                            app.key_manager.form.open(mode, Some(&prefill));
                            app.key_manager.notice = match mode {
                                KeyFormMode::Generate => {
                                    "Generate your own OpenPGP key. The secret is stored passphrase-protected.".into()
                                }
                                _ => {
                                    "Import a key file. Peer keys stay unverified until you check a fingerprint out of band.".into()
                                }
                            };
                        }
                        app.status = app.key_manager.notice.clone();
                    }
                    2 => app.toggle_mutual_preference(),
                    3 => {
                        if app.key_manager.pager.prev_page(rows.len()) {
                            let (s, _) = app.key_manager.pager.range(rows.len());
                            app.key_manager.selected = s;
                        }
                    }
                    4 => {
                        if app.key_manager.pager.next_page(rows.len()) {
                            let (s, _) = app.key_manager.pager.range(rows.len());
                            app.key_manager.selected = s;
                        }
                    }
                    _ => app.keys_form_action(),
                }
                return;
            }
        }
        for (i, r) in buttons.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 | 1 | 2 | 4 => {
                        let action = [
                            KeyAction::Verify,
                            KeyAction::Unverify,
                            KeyAction::ExportPublic,
                            KeyAction::Verify,
                            KeyAction::Remove,
                        ][i];
                        let changed = app.key_manager.apply(
                            action,
                            &mut app.keyring,
                            now_unix().max(0) as u32,
                        );
                        if changed {
                            app.save_keyring_notice();
                            app.key_manager.pager.clamp(app.keyring.keys.len());
                        }
                        app.status = app.key_manager.notice.clone();
                    }
                    3 => {
                        // Open the lookup form (review first,
                        // confirmed HTTPS fetch second).
                        let email = rows
                            .get(app.key_manager.selected.min(rows.len().saturating_sub(1)))
                            .and_then(|r| r.emails.first().cloned());
                        app.key_manager
                            .form
                            .open(KeyFormMode::Lookup, email.as_deref());
                        app.key_manager.notice =
                            "Look up a key via WKD or a keyserver. Review shows the exact URL; only Confirm fetch makes an HTTPS request, and the key imports unverified."
                                .into();
                        app.status = app.key_manager.notice.clone();
                    }
                    _ => {
                        app.key_manager.form.close();
                        app.handoff_armed = None;
                        app.keys_open = false;
                    }
                }
                return;
            }
        }
        if !card.contains(pt) {
            app.key_manager.form.close();
            app.handoff_armed = None;
            app.keys_open = false;
        }
        return;
    }

    if app.vacation.is_some() {
        let local = app.vacation.as_ref().is_some_and(|v| v.local);
        let card = vacation_card(w, h, local);
        let (toggle, fields, buttons) = vacation_rects(card, local);
        if toggle.contains(pt) {
            if let Some(state) = &mut app.vacation {
                state.enabled = !state.enabled;
                state.dirty = true;
            }
        } else if buttons[0].contains(pt) {
            app.save_vacation();
        } else if buttons[1].contains(pt) || !card.contains(pt) {
            app.vacation = None;
        } else {
            let count = app.vacation.as_ref().map_or(4, |v| v.field_count());
            for (i, r) in fields.iter().enumerate().take(count) {
                if r.contains(pt) {
                    if let Some(state) = &mut app.vacation {
                        state.field = i;
                    }
                    break;
                }
            }
        }
        return;
    }

    if app.accounts_open {
        let card = accounts_card(app, w, h);
        for (account_id, r) in account_row_rects(app, card) {
            if r.contains(pt) {
                app.switch_account(&account_id);
                return;
            }
        }
        let [add, edit, vacation, close] = accounts_footer_rects(app, card);
        if add.contains(pt) {
            app.open_add_account();
        } else if edit.contains(pt) {
            app.open_setup();
        } else if vacation.contains(pt) {
            app.open_vacation();
        } else if close.contains(pt) || !card.contains(pt) {
            app.accounts_open = false;
        }
        return;
    }

    if app.smart_open {
        let card = smart_card(w, h);
        let (import_field, import_btn, export_btn) = smart_import_rects(card);
        if import_field.contains(pt) {
            app.import_focused = true;
            return;
        }
        if import_btn.contains(pt) {
            app.import_from_path();
            return;
        }
        if export_btn.contains(pt) {
            app.smart_open = false;
            app.export_folder_mbox();
            return;
        }
        app.import_focused = false;
        if smart_save_search_rect(card).contains(pt) {
            app.save_current_search();
            return;
        }
        for (search, r) in all_saved_searches(app)
            .into_iter()
            .zip(smart_folder_rects(card, all_saved_searches(app).len()))
        {
            if r.contains(pt) {
                let is_custom = app
                    .store
                    .saved_searches
                    .iter()
                    .any(|s| s.name == search.name);
                if is_custom && pt.x > r.right() - 88.0 && pt.x < r.right() - 56.0 {
                    app.delete_saved_search(&search.name.clone());
                    return;
                }
                app.saved_search_delete_armed = None;
                app.apply_smart_filter(search);
                return;
            }
        }
        for (preset, r) in SnoozePreset::all().iter().zip(snooze_rects(card)) {
            if r.contains(pt) {
                app.snooze_selected(*preset);
                return;
            }
        }
        for (tpl, r) in ReplyTemplate::builtins().iter().zip(template_rects(card)) {
            if r.contains(pt) {
                app.reply_with_template(tpl);
                return;
            }
        }
        let (run_rules, manage_rules, wake) = smart_footer_rects(card);
        if run_rules.contains(pt) {
            app.run_rules_now();
            return;
        }
        if manage_rules.contains(pt) {
            app.open_rules();
            return;
        }
        if wake.contains(pt) {
            app.wake_all_snoozed();
            return;
        }
        if !card.contains(pt) {
            app.smart_open = false;
        }
        return;
    }

    if !app.pending_sends.is_empty() && app.compose.is_none() {
        let (_card, undo, send) = undo_banner_rects(w, h);
        if undo.contains(pt) {
            app.undo_pending_send();
            return;
        }
        if send.contains(pt) {
            app.send_pending_now();
            return;
        }
    }

    if app.compose.is_some() {
        let card = compose_card(w, h);
        let count = app
            .compose
            .as_ref()
            .map(|c| c.draft.attachments.len())
            .unwrap_or(0);
        let (fields, buttons) = compose_rects(card, count);
        for (i, r) in compose_chip_rects(card, count).iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.compose {
                    if i < state.draft.attachments.len() {
                        let removed = state.draft.attachments.remove(i);
                        state.note = format!("Removed {}.", removed.filename);
                        state.draft.dirty = true;
                    }
                }
                return;
            }
        }
        for (i, r) in fields.iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.compose {
                    state.field = i;
                }
                return;
            }
        }
        if compose_pgp_mode_rect(card).contains(pt) {
            if let Some(state) = &mut app.compose {
                state.pgp_mode = state.pgp_mode.toggled();
                state.note = match state.pgp_mode {
                    ComposePgpMode::Mime => {
                        "PGP/MIME mode: RFC 3156 multipart; attachments are protected inside.".into()
                    }
                    ComposePgpMode::Inline => {
                        "Inline PGP mode: armor/clearsign in the body; attachments cannot be encrypted inline.".into()
                    }
                };
            }
            return;
        }
        let pgp_rects = compose_pgp_rects(card);
        if pgp_rects[0].contains(pt) {
            if let Some(state) = &mut app.compose {
                state.pgp_sign = !state.pgp_sign;
                state.note = if state.pgp_sign {
                    "OpenPGP signing on: signed at queue time (PGP/MIME multipart by default; chip in header switches to inline).".into()
                } else {
                    "OpenPGP signing off.".into()
                };
            }
            return;
        }
        if pgp_rects[1].contains(pt) {
            // Leap-17: surface the Autocrypt recommendation
            // (own mutual toggle + peer preference) when the
            // user turns encryption on. It recommends only;
            // encryption itself is this explicit toggle.
            let recipients: Vec<String> = app
                .compose
                .as_ref()
                .map(|state| {
                    state
                        .draft
                        .to
                        .iter()
                        .chain(state.draft.cc.iter())
                        .chain(state.draft.bcc.iter())
                        .flat_map(|t| parse_address_list(t))
                        .map(|a| a.email)
                        .collect()
                })
                .unwrap_or_default();
            let recommendation = encryption_recommendation(
                &recipients,
                app.key_manager.own_prefer_encrypt,
                &app.keyring,
                &app.autocrypt_peers,
                now_unix().max(0) as u32,
            );
            // Leap-18: name unverified recipient keys at
            // toggle time, not after queueing.
            let warnings = recipient_trust_warnings(
                &app.keyring,
                &recipients,
                &app.key_manager.trust_records,
                now_unix().max(0) as u32,
            );
            if let Some(state) = &mut app.compose {
                state.pgp_encrypt = !state.pgp_encrypt;
                state.note = if state.pgp_encrypt {
                    let mut note = format!(
                        "OpenPGP encryption on ({}): every recipient needs a key; attachments ride inside the PGP/MIME envelope.",
                        recommendation.label()
                    );
                    if !warnings.is_empty() {
                        note.push(' ');
                        note.push_str(&warnings.join(" "));
                    }
                    note
                } else {
                    "OpenPGP encryption off.".into()
                };
            }
            return;
        }
        for (i, r) in compose_delivery_rects(card).iter().enumerate() {
            if r.contains(pt) {
                if let Some(state) = &mut app.compose {
                    let (mut form, err) =
                        DeliveryOptionsForm::from_draft_text(state.draft.send_options.as_deref());
                    if let Some(e) = err {
                        state.note = format!(
                            "Stored delivery options are invalid ({e}); fix or discard this draft - they will not be silently dropped."
                        );
                    } else {
                        state.note = form.apply_chip(i);
                        state.draft.set_send_options(&form.options, now_unix());
                    }
                }
                return;
            }
        }
        if buttons[0].contains(pt) {
            app.compose = None;
            app.status = "Compose discarded".into();
        } else if buttons[1].contains(pt) {
            app.save_draft_and_close();
        } else if buttons[2].contains(pt) {
            app.queue_compose();
        } else if buttons[3].contains(pt) {
            app.attach_from_path();
        }
        return;
    }

    // Safety banner click toggles the reason details.
    if let Some(rect) = safety_banner_rect(app, &l) {
        if rect.contains(pt) {
            if let Some(msg) = app.selected_message().cloned() {
                app.safety_expanded = if app.safety_expanded.as_deref() == Some(msg.id.as_str()) {
                    None
                } else {
                    Some(msg.id.clone())
                };
                app.status = safety_assessment(app, &msg).summary.clone();
            }
            return;
        }
    }

    // OpenPGP banner click toggles decrypted-text reveal.
    if let Some(rect) = pgp_banner_rect(app, &l) {
        if rect.contains(pt) {
            if let Some(msg) = app.selected_message().cloned() {
                let assessed = pgp_assessment(app, &msg);
                if assessed.recovered_text.is_some() {
                    app.pgp_revealed = if app.pgp_revealed.as_deref() == Some(msg.id.as_str()) {
                        None
                    } else {
                        Some(msg.id.clone())
                    };
                    app.status = assessed.banner.clone();
                } else {
                    app.status = assessed.banner.clone();
                }
            }
            return;
        }
    }

    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if l.theme_btns[i].contains(pt) {
            app.theme = match kind {
                ThemeKind::Light => suite::theme_for(ThemeKind::Light),
                ThemeKind::Dark => suite::theme_for(ThemeKind::Dark),
                ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
            };
            return;
        }
    }
    if l.account_btn.contains(pt) || account_card_rect(app, &l).contains(pt) {
        app.accounts_open = true;
        return;
    }
    if l.sync_btn.contains(pt) {
        app.start_sync();
        return;
    }
    if l.new_mail.contains(pt) {
        app.new_mail();
        return;
    }
    if l.search.contains(pt) {
        app.search_focused = true;
        return;
    }
    app.search_focused = false;

    if smart_btn_rect(app, &l).contains(pt) {
        app.smart_open = true;
        return;
    }
    if keys_btn_rect(app, &l).contains(pt) {
        app.keys_open = true;
        app.key_manager.confirm_remove = false;
        app.key_manager.trust_records.prune_to_keyring(&app.keyring);
        return;
    }
    if handoff_btn_rect(app, &l).contains(pt) {
        app.open_handoff_dialog();
        return;
    }
    if carddav_btn_rect(app, &l).contains(pt) {
        app.open_carddav_dialog();
        return;
    }
    if contacts_btn_rect(app, &l).contains(pt) {
        app.open_contacts();
        return;
    }
    if delivery_btn_rect(app, &l).contains(pt) {
        app.open_delivery();
        return;
    }
    if scripts_btn_rect(app, &l).contains(pt) {
        app.open_server_scripts();
        return;
    }
    if duplicates_btn_rect(app, &l).contains(pt) {
        app.open_duplicates();
        return;
    }
    if list_btn_rect(app, &l).contains(pt) {
        app.open_list_actions();
        return;
    }
    if crypto_btn_rect(app, &l).contains(pt) {
        app.open_compose_crypto();
        return;
    }
    if certs_btn_rect(app, &l).contains(pt) {
        app.open_certs();
        return;
    }
    if templates_btn_rect(app, &l).contains(pt) {
        app.open_templates();
        return;
    }
    if reminders_btn_rect(app, &l).contains(pt) {
        app.open_reminders();
        return;
    }
    {
        let doors = leap32_door_rects(app, &l);
        if doors[0].contains(pt) {
            app.open_contacts32();
            return;
        }
        if doors[1].contains(pt) {
            app.open_importexport();
            return;
        }
        if doors[2].contains(pt) {
            app.open_smart32();
            return;
        }
        if doors[3].contains(pt) {
            app.open_diagnostics();
            return;
        }
    }
    {
        let doors = leap33_door_rects(app, &l);
        if doors[0].contains(pt) {
            app.open_smartedit();
            return;
        }
        if doors[1].contains(pt) {
            app.open_retention();
            return;
        }
        if doors[2].contains(pt) {
            app.open_sourceprint();
            return;
        }
        if doors[3].contains(pt) {
            app.open_identities();
            return;
        }
    }
    {
        let doors = leap34_door_rects(app, &l);
        if doors[0].contains(pt) {
            app.open_focus();
            return;
        }
        if doors[1].contains(pt) {
            app.open_waiting();
            return;
        }
        if doors[2].contains(pt) {
            app.open_attachaudit();
            return;
        }
        if doors[3].contains(pt) {
            app.open_forecast();
            return;
        }
    }
    if click_threaded(app, pt, &l) {
        return;
    }
    if let Some(card) = rules_card_rect(app, &l) {
        for i in 0..app.store.rules.len() {
            let row = Rect::new(
                card.x() + 8.0,
                card.y() + 30.0 + i as f32 * 24.0,
                card.width() - 16.0,
                24.0,
            );
            if row.contains(pt) {
                app.toggle_rule(i);
                return;
            }
        }
    }
    for (folder_id, r) in folder_rows(app, &l) {
        if r.contains(pt) {
            app.select_folder(&folder_id);
            return;
        }
    }
    for (filter, r) in chip_rects(&l) {
        if r.contains(pt) {
            app.filter = filter;
            app.selected = app.visible_ids().first().cloned();
            return;
        }
    }
    for (id, r) in message_rows(app, &l) {
        if r.contains(pt) {
            app.select_message(&id, true);
            return;
        }
    }
    if app.selected_message().is_some() {
        let actions = action_rects(app, &l);
        for (i, r) in actions.iter().enumerate() {
            if r.contains(pt) {
                match i {
                    0 => app.reply(false),
                    1 => app.reply(true),
                    2 => {
                        if let Some(id) = app.selected.clone() {
                            let now_flagged = app.store.toggle_flag(&id).unwrap_or(false);
                            app.status = if now_flagged {
                                "Flagged".into()
                            } else {
                                "Flag removed".into()
                            };
                            app.save();
                        }
                    }
                    3 => app.archive_selected(),
                    4 => app.trash_selected(),
                    _ => {
                        let in_drafts = app
                            .selected_message()
                            .map(|m| {
                                app.store.folder(&m.folder_id).map(|f| f.kind)
                                    == Some(FolderKind::Drafts)
                            })
                            .unwrap_or(false);
                        if in_drafts {
                            app.edit_selected_draft();
                        } else {
                            app.toggle_read_selected();
                        }
                    }
                }
                return;
            }
        }
        for (kind, r) in secondary_rects(app, &l) {
            if r.contains(pt) {
                match kind {
                    SecondaryAction::ExportEml => app.export_selected_eml(),
                    SecondaryAction::Unsubscribe => app.unsubscribe_selected(),
                    SecondaryAction::ListActions => app.open_list_actions(),
                    SecondaryAction::ExportMbox => app.export_folder_mbox(),
                }
                return;
            }
        }
        if let Some((_, buttons)) = invite_rects(app, &l) {
            let is_request = app
                .selected_message()
                .and_then(message_invite)
                .is_some_and(|i| i.is_request());
            if is_request {
                for (r, rsvp) in buttons
                    .iter()
                    .zip([Rsvp::Accept, Rsvp::Tentative, Rsvp::Decline])
                {
                    if r.contains(pt) {
                        app.rsvp_selected(rsvp);
                        return;
                    }
                }
            }
        }
        if let Some(rect) = save_all_rect(app, &l) {
            if rect.contains(pt) {
                app.save_all_attachments();
                return;
            }
        }
        for (i, r) in attachment_rects(app, &l).iter().enumerate() {
            if r.contains(pt) {
                app.save_attachment(i);
                return;
            }
        }
    }
}

fn compose_edit(app: &mut App, edit: impl FnOnce(&mut ComposeDraft)) {
    if let Some(state) = &mut app.compose {
        edit(&mut state.draft);
        // Any edit marks the draft dirty with a fresh timestamp.
        let now = now_unix();
        state.draft.updated_unix = now;
        state.draft.revision += 1;
        state.draft.dirty = true;
    }
}

fn handle_text(app: &mut App, s: &str) {
    if app.carddav_open {
        let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
        match app.carddav.field {
            0 => app.carddav.server.push_str(&filtered),
            1 => app.carddav.username.push_str(&filtered),
            _ => app.carddav.password.push_str(&filtered),
        }
    } else if matches!(app.leap33, Some(Leap33Dialog::SmartEdit(_))) {
        let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
        if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
            state.field_mut().push_str(&filtered);
            state.confirm = false;
        }
    } else if app.server_scripts.is_some() {
        let filtered: String = s
            .chars()
            .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
            .collect();
        if let Some(state) = &mut app.server_scripts {
            let mut editor = state.editor.clone();
            editor.push_str(&filtered);
            state.edit(editor);
        }
    } else if app.contacts.is_some() {
        let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
        if let Some(state) = &mut app.contacts {
            state.field_mut().push_str(&filtered);
            if state.field == 0 {
                state.page = 0;
            }
            state.confirm_delete = false;
        }
    } else if app.rules.is_some() {
        let filtered: String = s.chars().filter(|c| !c.is_control()).collect();
        if let Some(state) = &mut app.rules {
            state.field_mut().push_str(&filtered);
        }
    } else if app.vacation.is_some() {
        let field = app.vacation.as_ref().unwrap().field;
        let filtered: String = s
            .chars()
            .filter(|c| {
                if field == 1 {
                    !c.is_control() || *c == '\n'
                } else if field == 2 || field == 3 {
                    c.is_ascii_digit() || *c == '-'
                } else if field == 4 {
                    c.is_ascii_digit()
                } else {
                    !c.is_control()
                }
            })
            .collect();
        if let Some(state) = &mut app.vacation {
            state.field_mut().push_str(&filtered);
            state.dirty = true;
        }
    } else if app.keys_open && app.key_manager.verify.is_some() {
        if let Some(ceremony) = &mut app.key_manager.verify {
            ceremony.push_text(s);
        }
    } else if app.keys_open && app.key_manager.form.mode != KeyFormMode::List {
        app.key_manager.form.push_text(s);
    } else if app.smart_open && app.import_focused {
        app.import_path
            .push_str(&s.chars().filter(|c| !c.is_control()).collect::<String>());
    } else if app.setup.is_some() {
        let field = app.setup.as_ref().unwrap().field;
        // Ports accept digits only; other fields reject controls.
        let filtered: String = s
            .chars()
            .filter(|c| {
                if field == 3 || field == 6 {
                    c.is_ascii_digit()
                } else {
                    !c.is_control()
                }
            })
            .collect();
        if let Some(state) = &mut app.setup {
            setup_field_mut(&mut state.form, field).push_str(&filtered);
        }
    } else if app.compose.is_some() {
        let field = app.compose.as_ref().unwrap().field;
        if field == 5 {
            if let Some(state) = &mut app.compose {
                state.attach_path.push_str(s);
            }
            return;
        }
        compose_edit(app, |d| match field {
            0 => {
                let mut v = d.to.join(", ");
                v.push_str(s);
                d.to = vec![v];
            }
            1 => {
                let mut v = d.cc.join(", ");
                v.push_str(s);
                d.cc = vec![v];
            }
            2 => {
                let mut v = d.bcc.join(", ");
                v.push_str(s);
                d.bcc = vec![v];
            }
            3 => d.subject.push_str(s),
            _ => d.body.push_str(s),
        });
    } else {
        app.search_focused = true;
        app.query.push_str(s);
        app.selected = app.visible_ids().first().cloned();
    }
}

fn handle_backspace(app: &mut App) {
    if app.carddav_open {
        match app.carddav.field {
            0 => app.carddav.server.pop(),
            1 => app.carddav.username.pop(),
            _ => app.carddav.password.pop(),
        };
    } else if matches!(app.leap33, Some(Leap33Dialog::SmartEdit(_))) {
        if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
            state.field_mut().pop();
            state.confirm = false;
        }
    } else if app.server_scripts.is_some() {
        if let Some(state) = &mut app.server_scripts {
            let mut editor = state.editor.clone();
            editor.pop();
            state.edit(editor);
        }
    } else if app.contacts.is_some() {
        if let Some(state) = &mut app.contacts {
            state.field_mut().pop();
            if state.field == 0 {
                state.page = 0;
            }
        }
    } else if app.rules.is_some() {
        if let Some(state) = &mut app.rules {
            state.field_mut().pop();
        }
    } else if app.vacation.is_some() {
        if let Some(state) = &mut app.vacation {
            state.field_mut().pop();
            state.dirty = true;
        }
    } else if app.keys_open && app.key_manager.verify.is_some() {
        if let Some(ceremony) = &mut app.key_manager.verify {
            ceremony.backspace();
        }
    } else if app.keys_open && app.key_manager.form.mode != KeyFormMode::List {
        app.key_manager.form.backspace();
    } else if app.smart_open && app.import_focused {
        app.import_path.pop();
    } else if app.setup.is_some() {
        let field = app.setup.as_ref().unwrap().field;
        if let Some(state) = &mut app.setup {
            setup_field_mut(&mut state.form, field).pop();
        }
    } else if app.compose.is_some() {
        let field = app.compose.as_ref().unwrap().field;
        if field == 5 {
            if let Some(state) = &mut app.compose {
                state.attach_path.pop();
            }
            return;
        }
        compose_edit(app, |d| match field {
            0 => {
                let mut v = d.to.join(", ");
                v.pop();
                d.to = if v.is_empty() { Vec::new() } else { vec![v] };
            }
            1 => {
                let mut v = d.cc.join(", ");
                v.pop();
                d.cc = if v.is_empty() { Vec::new() } else { vec![v] };
            }
            2 => {
                let mut v = d.bcc.join(", ");
                v.pop();
                d.bcc = if v.is_empty() { Vec::new() } else { vec![v] };
            }
            3 => {
                d.subject.pop();
            }
            _ => {
                d.body.pop();
            }
        });
    } else if app.search_focused {
        app.query.pop();
        app.selected = app.visible_ids().first().cloned();
    }
}

fn theme_from(choice: ThemeChoice) -> Theme {
    match choice {
        ThemeChoice::Light => suite::theme_for(ThemeKind::Light),
        ThemeChoice::Dark => suite::theme_for(ThemeKind::Dark),
        ThemeChoice::Glass => suite::theme_for(ThemeKind::Glass),
    }
}

fn print_once() {
    let store = demo_mailbox(now_unix());
    let acc = &store.accounts[0];
    println!(
        "Crabby Mail - {} <{}> - {}",
        acc.display_name,
        acc.email,
        acc.sync_state.label()
    );
    for folder in store.account_folders(&acc.id) {
        println!(
            "  {:<10} {:>3} messages, {} unread",
            folder.name,
            store.folder_messages(&folder.id).len(),
            store.unread_count(&folder.id)
        );
    }
    println!(
        "  {} rules, {} drafts. IMAP implemented: {}; SMTP implemented: {}.",
        store.rules.len(),
        store.drafts.len(),
        IMAP_IMPLEMENTED,
        SMTP_IMPLEMENTED
    );
    println!(
        "  Account setup: Account dialog in the window (IMAP/SMTP over TLS, \
         OAuth when a client id is configured); credentials in the session \
         vault or OS keychain, never in the mailbox file."
    );
    println!(
        "  Local store: {}",
        store_path_in(&app_data_dir()).display()
    );
}

fn render_png(app: &mut App, text: &Text, path: &str) {
    let (w, h) = (1280u32, 800u32);
    app.sync_a11y(w as f32, h as f32);
    let mut fb = Framebuffer::new(w, h);
    draw(app, text, &mut fb, w as f32, h as f32, 1.0);
    let png = encode_png_argb(fb.pixels(), w, h);
    if let Some(dir) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(path, png).expect("write screenshot png");
    println!("rendered {path} ({w}x{h})");
}

/// Whether this loop iteration must paint and present a frame.
///
/// The first frame must paint unconditionally: on a fresh launch
/// (demo mailbox, no configured account) every background poll
/// returns false, nothing is syncing and no send is pending, so
/// gating paint on background changes alone left the native
/// window at its blank white default forever -- clicks, keys and
/// resizes did not paint either. Any window event must also
/// repaint, since handlers mutate hover/selection/dialog state
/// without reporting it through the background polls. Idle
/// iterations with no event and no background change skip the
/// repaint. Mirrors Crabby Calendar's `first_frame` loop.
fn should_paint(first_frame: bool, background_changed: bool, had_event: bool) -> bool {
    first_frame || background_changed || had_event
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = pgp_cli(&argv) {
        std::process::exit(code);
    }
    if let Some(code) = itip_cli(&argv) {
        std::process::exit(code);
    }
    platform::enable_dpi_awareness();
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-mail: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if args.version {
        println!("crabby-mail {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.once {
        print_once();
        return;
    }
    let choice = args
        .theme
        .or_else(|| {
            std::env::var("CRABBY_MAIL_THEME")
                .ok()
                .and_then(|v| parse_theme(&v))
        })
        .unwrap_or(ThemeChoice::Light);
    let text = Text::load();

    let render_path = args
        .render
        .clone()
        .or_else(|| std::env::var("CRABBY_MAIL_RENDER").ok());
    if let Some(path) = render_path {
        // Screenshots always use the fresh labeled demo mailbox so
        // they are deterministic and never show real user mail.
        let mut app = App::new(theme_from(choice), demo_mailbox(now_unix()), false);
        if let Some(locale) = args.locale {
            app.locale = locale;
        }
        if args.view == ViewChoice::Account {
            app.open_demo_setup();
            // Show a queued entry in the footer/sidebar surfaces.
            app.status = "Screenshot demo values - no real account is contacted.".into();
        }
        if args.view == ViewChoice::Smart {
            app.smart_open = true;
            app.status = "Smart folders and snooze - local only, demo mailbox.".into();
        }
        if args.view == ViewChoice::Attachment {
            // Render-only: the selected demo message carries an
            // oversized, metadata-only attachment with a recorded
            // server part, so the fetch-on-click card is visible.
            // No account is configured and nothing is contacted.
            if let Some(id) = app.selected.clone() {
                if let Some(msg) = app.store.message_mut(&id) {
                    msg.labels.push("imap:777:42".into());
                    msg.attachments = vec![Attachment::metadata(
                        "spacing-spec-full.pdf",
                        "application/pdf",
                        14 * 1024 * 1024 + 512 * 1024,
                    )
                    .with_remote_part("2", Some("base64"))];
                }
            }
            app.status =
                "Oversized attachment is metadata only locally - click to fetch it from the server (screenshot demo, nothing is contacted)."
                    .into();
        }
        if args.view == ViewChoice::FolderCounts {
            // Render-only: seed server-reported counts (as a
            // LIST-STATUS sync would record them) on folders
            // whose local contents differ, so the sidebar badges
            // show the server numbers. Nothing is contacted.
            let account_id = app.account_id.clone();
            let seed = |app: &mut App, kind: FolderKind, messages: u64, unseen: u64| {
                if let Some(folder) = app
                    .store
                    .folders
                    .iter_mut()
                    .find(|f| f.account_id == account_id && f.kind == kind)
                {
                    folder.remote_status = Some(FolderStatus {
                        messages: Some(messages),
                        unseen: Some(unseen),
                        ..FolderStatus::default()
                    });
                }
            };
            seed(&mut app, FolderKind::Inbox, 128, 9);
            seed(&mut app, FolderKind::Archive, 2048, 12);
            seed(&mut app, FolderKind::Spam, 37, 0);
            app.status =
                "Folder badges from server-reported counts (LIST-STATUS; screenshot demo, nothing is contacted)."
                    .into();
        }
        if args.view == ViewChoice::Accounts {
            // Render-only second demo account so the switcher
            // shows current + switchable rows. Nothing is
            // contacted and the demo store is not persisted.
            let second = app.store.add_account("Work demo", "work@example.com");
            if let Some(acc) = app.store.accounts.iter_mut().find(|a| a.id == second) {
                acc.sync_state = SyncState::DemoLocal;
            }
            // Demo quota snapshot so the strip renders
            // populated in screenshots (render mode only).
            app.store.quota.upsert(QuotaSnapshot {
                account_id: app.account_id.clone(),
                mailbox: "INBOX".into(),
                quota: MailboxQuota {
                    root: "INBOX".into(),
                    resources: vec![QuotaResource {
                        name: "STORAGE".into(),
                        usage: 850,
                        limit: 1000,
                    }],
                },
                fetched_at_unix: now_unix() - 60,
            });
            app.accounts_open = true;
            app.status = "Account switcher - screenshot demo, nothing is contacted.".into();
        }
        if args.view == ViewChoice::Jmap {
            app.open_demo_jmap_setup();
            app.status = "Screenshot demo: JMAP account, no server contacted".into();
        }
        if args.view == ViewChoice::Safety {
            app.seed_demo_safety();
        }
        if args.view == ViewChoice::Vacation {
            app.seed_demo_vacation();
        }
        if args.view == ViewChoice::Autodiscover {
            app.seed_demo_autodiscovery();
        }
        if args.view == ViewChoice::Rules {
            app.open_rules();
            app.rules_dry_run();
            app.status = "Screenshot demo: rules manager, no server contacted".into();
        }
        if args.view == ViewChoice::Contacts {
            app.seed_demo_contacts();
        }
        if args.view == ViewChoice::Delivery {
            app.seed_demo_delivery();
        }
        if args.view == ViewChoice::Trust {
            app.seed_demo_trust();
        }
        if args.view == ViewChoice::Scripts {
            app.seed_demo_server_scripts();
        }
        if args.view == ViewChoice::Duplicates {
            app.seed_demo_duplicates();
        }
        if args.view == ViewChoice::ListActions {
            app.seed_demo_list_actions();
        }
        if args.view == ViewChoice::Autocrypt {
            app.seed_demo_autocrypt();
        }
        if args.view == ViewChoice::ComposeCrypto {
            app.seed_demo_compose_crypto();
        }
        if args.view == ViewChoice::Certs {
            app.seed_demo_certs();
        }
        if args.view == ViewChoice::Templates {
            app.seed_demo_templates();
        }
        if args.view == ViewChoice::Reminders {
            app.seed_demo_reminders();
        }
        if args.view == ViewChoice::Contacts32 {
            app.seed_demo_contacts32();
        }
        if args.view == ViewChoice::ImportExport {
            app.seed_demo_importexport();
        }
        if args.view == ViewChoice::Smart32 {
            app.seed_demo_smart32();
        }
        if args.view == ViewChoice::Diagnostics {
            app.seed_demo_diagnostics();
        }
        if args.view == ViewChoice::SmartEdit {
            app.seed_demo_smartedit();
        }
        if args.view == ViewChoice::Retention {
            app.seed_demo_retention();
        }
        if args.view == ViewChoice::SourcePrint {
            app.seed_demo_sourceprint();
        }
        if args.view == ViewChoice::Identities {
            app.seed_demo_identities();
        }
        if args.view == ViewChoice::Focus {
            app.seed_demo_focus();
        }
        if args.view == ViewChoice::Waiting {
            app.seed_demo_waiting();
        }
        if args.view == ViewChoice::AttachAudit {
            app.seed_demo_attachaudit();
        }
        if args.view == ViewChoice::Forecast {
            app.seed_demo_forecast();
        }
        if args.view == ViewChoice::Threads {
            app.store.conversation_view.enabled = true;
            app.status = "Conversation view - threaded message list (screenshot demo)".into();
        }
        if args.view == ViewChoice::Invite {
            // Select the demo calendar invite so the RSVP card
            // is visible.
            if let Some(id) = app
                .store
                .messages
                .iter()
                .find(|m| message_invite(m).is_some())
                .map(|m| m.id.clone())
            {
                app.selected = Some(id);
            }
            app.status = "Calendar invite - RSVP opens a reply draft (screenshot demo).".into();
        }
        if args.view == ViewChoice::Pgp {
            // Render-only: generate a demo key in memory, sign
            // a message with it, and select it so the OpenPGP
            // verification banner is visible. Nothing is
            // contacted and no real key material exists.
            let now = now_unix().max(0) as u32;
            if let Ok(key) = generate_key("Demo Signer", "signer@example.com", now, 0) {
                let _ = app.keyring.import(export_public_key(&key).as_bytes());
                if let Ok(signed) = clearsign(
                    &key,
                    "This demo message is OpenPGP-signed.\nThe banner above verifies it against the demo key in the keyring.",
                    now,
                ) {
                    if let Some(id) = app.selected.clone() {
                        if let Some(msg) = app.store.message_mut(&id) {
                            msg.from = Address::new(Some("Demo Signer"), "signer@example.com");
                            msg.subject = "Signed demo message".into();
                            msg.body_text = signed;
                            msg.body_html = None;
                            msg.attachments = Vec::new();
                        }
                    }
                }
            }
            app.status =
                "OpenPGP signed message - verification banner (screenshot demo, demo key).".into();
        }
        if args.view == ViewChoice::Keys {
            // Render-only demo keyring: an own key plus a
            // harvested (unverified) peer key, generated in
            // memory. Nothing is contacted or persisted.
            let now = now_unix().max(0) as u32;
            if let Ok(own) = generate_key("Demo User", "demo@example.com", now, 0) {
                if let Ok(secret) = export_secret_key(&own, true) {
                    let _ = app.keyring.import(secret.as_bytes());
                }
            }
            if let Ok(peer) = generate_key("Maya Chen", "maya@example.com", now, 0) {
                let _ = app.keyring.import(export_public_key(&peer).as_bytes());
                app.autocrypt_peers.peers.push(AutocryptPeer {
                    addr: "maya@example.com".into(),
                    fingerprint: peer.fingerprint_hex(),
                    prefer_encrypt: true,
                    last_seen_unix: now_unix(),
                    via_gossip: false,
                });
            }
            // One peer already verified with provenance, so
            // the badge + detail line render in screenshots.
            if let Ok(peer) = generate_key("Aisha Rahman", "aisha@example.com", now, 0) {
                let _ = app.keyring.import(export_public_key(&peer).as_bytes());
                let fpr = peer.fingerprint_hex();
                if let Some(key) = app.keyring.by_fingerprint_mut(&fpr) {
                    key.trust = KeyTrust::Verified;
                }
                app.key_manager.trust_records.upsert(TrustRecord {
                    fingerprint: fpr,
                    verified_unix: now_unix(),
                    method: VerificationMethod::VideoCall,
                    user_id: "Aisha Rahman <aisha@example.com>".into(),
                    emails: vec!["aisha@example.com".into()],
                });
            }
            for (name, email) in [
                ("Jonas Weber", "jonas@example.com"),
                ("Priya Nair", "priya@example.com"),
                ("Sam Ortiz", "sam@example.com"),
                ("Lee Park", "lee@example.com"),
            ] {
                if let Ok(peer) = generate_key(name, email, now, 0) {
                    let _ = app.keyring.import(export_public_key(&peer).as_bytes());
                }
            }
            app.key_manager.own_prefer_encrypt = true;
            // Render-only form state for screenshot QA:
            // CRABBY_MAIL_KEYS_FORM=generate|import|lookup.
            match std::env::var("CRABBY_MAIL_KEYS_FORM").as_deref() {
                Ok("generate") => app
                    .key_manager
                    .form
                    .open(KeyFormMode::Generate, Some("demo@example.com")),
                Ok("import") => app.key_manager.form.open(KeyFormMode::Import, None),
                Ok("lookup") => app
                    .key_manager
                    .form
                    .open(KeyFormMode::Lookup, Some("maya@example.com")),
                Ok("verify") => {
                    // Ceremony on the unverified peer, exact
                    // grouped fingerprint typed + acknowledged
                    // (render-only; nothing is persisted).
                    let rows = key_rows(&app.keyring, now);
                    if let Some(i) = rows
                        .iter()
                        .position(|r| r.emails.iter().any(|e| e == "maya@example.com"))
                    {
                        app.key_manager.select(i, rows.len());
                        let _ = app
                            .key_manager
                            .apply(KeyAction::Verify, &mut app.keyring, now);
                        if let Some(ceremony) = &mut app.key_manager.verify {
                            ceremony.push_text(&rows[i].fingerprint_grouped);
                            ceremony.method = VerificationMethod::VoiceCall;
                            ceremony.acknowledged = true;
                        }
                    }
                }
                _ => {}
            }
            app.keys_open = true;
            app.key_manager.notice =
                "Demo keyring: own key, one verified peer, unverified peers, mutual preference on (screenshot demo)."
                    .into();
            app.status = "OpenPGP key management (screenshot demo, demo keys).".into();
        }
        if args.view == ViewChoice::Handoff {
            // Render-only pending handoffs (one RSVP reply,
            // one invitation, one blocked), seeded in memory
            // through the real scan/classify path. Nothing
            // is read from disk, queued, or contacted.
            let demo_req = |method: &str, uid: &str, to: &str, subject: &str| {
                let ics = format!(
                    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:{method}\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nSUMMARY:{subject}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
                );
                ItipQueueRequest {
                    state: ItipQueueState::Blocked,
                    method: method.into(),
                    uid: uid.into(),
                    to: to.into(),
                    subject: subject.into(),
                    imip_content_type:
                        "multipart/alternative; boundary=\"crabby-imip-demo\"".into(),
                    imip_body: format!(
                        "--crabby-imip-demo\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nScheduling message.\r\n--crabby-imip-demo\r\nContent-Type: text/calendar; method={method}; charset=utf-8\r\n\r\n{ics}--crabby-imip-demo--\r\n"
                    ),
                    ics,
                    gate: "Ready for review in Crabby Mail but NOT queued or sent.".into(),
                }
            };
            let files = vec![
                (
                    "a-itip-reply.handoff".into(),
                    serialize_itip_handoff(&demo_req(
                        "REPLY",
                        "design-review-42",
                        "organizer@example.com",
                        "Re: Design review",
                    )),
                ),
                (
                    "b-itip-invite.handoff".into(),
                    serialize_itip_handoff(&demo_req(
                        "REQUEST",
                        "planning-7",
                        "sam@example.com",
                        "Invitation: Planning session",
                    )),
                ),
                ("c-itip-broken.handoff".into(), "not a handoff".into()),
            ];
            app.handoff_entries = scan_handoff_inbox(files, &app.from_address().email, &[]);
            app.handoff_open = true;
            app.handoff_notice =
                "Demo scheduling replies from Calendar - review, then queue. Nothing is sent until the SMTP server accepts it (screenshot demo)."
                    .into();
            app.status = "Scheduling replies (screenshot demo, demo handoffs).".into();
        }
        if args.view == ViewChoice::Compose {
            let mut draft = ComposeDraft::new("demo-compose", &app.account_id, now_unix());
            draft.to = vec!["maya@example.com".into()];
            draft.subject = "Re: Crabby suite design review".into();
            draft.body = "Hi Maya,\n\nThe revised spacing spec works. The navy folder pane, paper message list and opaque reading pane give the suite a clear identity, and compose stays readable as an opaque card in Glass.\n\nI will lock these tokens for the remaining suite apps.\n\nThanks,\nDemo User".into();
            draft.mark_saved(now_unix());
            app.open_compose(draft, 4);
        }
        render_png(&mut app, &text, &path);
        return;
    }

    // Real run: load the persisted local store, seeding the demo
    // mailbox on first launch. A corrupt/unreadable mailbox is
    // preserved byte-identical before any fresh seed is saved
    // (load_or_seed); the note surfaces in the status line.
    let store_path = store_path_in(&app_data_dir());
    let (store, load_note) = load_or_seed(&store_path, || demo_mailbox(now_unix()));
    let mut app = App::new(theme_from(choice), store, true);
    if let Some(locale) = args.locale {
        app.locale = locale;
    }
    if let Some(note) = load_note {
        app.status = note;
    }
    app.refresh_session();
    app.refresh_handoffs();
    {
        let (queueable, blocked, _) = handoff_counts(&app.handoff_entries);
        if queueable + blocked > 0 && app.status.is_empty() {
            app.status = format!(
                "{} scheduling repl{} from Calendar waiting in Scheduling replies - review before queueing; nothing was sent.",
                queueable + blocked,
                if queueable + blocked == 1 { "y" } else { "ies" }
            );
        }
    }
    if args.view == ViewChoice::Keys {
        app.keys_open = true;
    }
    if args.view == ViewChoice::Handoff {
        app.open_handoff_dialog();
    }
    if args.view == ViewChoice::Compose {
        app.new_mail();
    }
    if args.view == ViewChoice::Account {
        app.open_setup();
    }
    if args.view == ViewChoice::Jmap {
        app.open_setup();
        if let Some(state) = &mut app.setup {
            state.form.protocol = AccountProtocol::Jmap;
            state.field = state
                .field
                .min(setup_field_count(AccountProtocol::Jmap) - 1);
        }
    }
    if args.view == ViewChoice::Smart {
        app.smart_open = true;
    }
    if args.view == ViewChoice::Accounts {
        app.accounts_open = true;
    }
    if args.view == ViewChoice::Keys {
        app.keys_open = true;
    }
    // An env or keychain credential is an explicit opt-in to
    // live sync at startup; a session password syncs when
    // entered instead.
    if app.setup.is_none()
        && account_is_configured(app.account())
        && matches!(
            app.vault.kind(),
            CredentialSourceKind::Environment
                | CredentialSourceKind::Keychain
                | CredentialSourceKind::OAuth
        )
    {
        app.start_sync();
    }

    let config = WindowConfig {
        title: "Crabby Mail".into(),
        width: 1240,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-mail: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut first_frame = true;
    loop {
        let background_changed = app.poll_lookup()
            || app.poll_sync()
            || app.poll_refetch()
            || app.poll_idle()
            || app.poll_oauth()
            || app.poll_vacation_refresh()
            || app.poll_discovery()
            || app.poll_carddav()
            || app.poll_contacts_carddav()
            || app.poll_productivity()
            || app.is_syncing()
            || !app.pending_sends.is_empty();
        let event = window.next_event(Duration::from_millis(250));
        let mut dirty = should_paint(first_frame, background_changed, event.is_some());
        first_frame = false;
        match event {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseMove { x, y, .. }) => app.hover = Point::new(x as f32, y as f32),
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.sync_a11y(w as f32, h as f32);
                let hits = a11y_hits(&app, w as f32, h as f32);
                if let Some((_, id, _)) = hits
                    .entries()
                    .find(|(r, _, _)| r.contains(Point::new(x as f32, y as f32)))
                {
                    let id = id.to_string();
                    app.a11y.pointer_focus(&id);
                }
                click(&mut app, x as f32, y as f32, w as f32, h as f32)
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.compose.is_none() {
                    app.move_selection(if delta_y > 0.0 { 1 } else { -1 });
                }
            }
            Some(Event::Text(s)) => handle_text(&mut app, &s),
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => match key {
                Key::Escape => {
                    if app.carddav_open {
                        app.carddav_open = false;
                    } else if app.leap34.is_some() {
                        app.leap34 = None;
                    } else if app.leap33.is_some() {
                        app.leap33 = None;
                    } else if app.leap32.is_some() {
                        app.leap32 = None;
                    } else if app.leap31.is_some() {
                        app.leap31 = None;
                    } else if app.leap30.is_some() {
                        app.leap30 = None;
                    } else if app.server_scripts.is_some() {
                        app.server_scripts = None;
                    } else if app.duplicates.is_some() {
                        app.duplicates = None;
                    } else if app.contacts.is_some() {
                        app.contacts = None;
                    } else if app.delivery.is_some() {
                        app.delivery = None;
                    } else if app.rules.is_some() {
                        app.rules = None;
                    } else if app.vacation.is_some() {
                        app.vacation = None;
                    } else if app.handoff_open {
                        app.handoff_open = false;
                    } else if app.keys_open && app.key_manager.verify.is_some() {
                        app.key_manager.cancel_verify();
                        app.status = app.key_manager.notice.clone();
                    } else if app.keys_open && app.key_manager.form.mode != KeyFormMode::List {
                        app.key_manager.form.close();
                    } else if app.keys_open {
                        app.handoff_armed = None;
                        app.keys_open = false;
                    } else if app.accounts_open {
                        app.accounts_open = false;
                    } else if app.smart_open {
                        app.smart_open = false;
                    } else if app.setup.is_some() {
                        app.setup = None;
                        app.status = "Account setup cancelled".into();
                    } else if app.compose.is_some() {
                        app.autosave_compose();
                        app.compose = None;
                        app.status = "Draft autosaved locally".into();
                    } else {
                        app.query.clear();
                        app.search_focused = false;
                        app.selected = app.visible_ids().first().cloned();
                    }
                }
                Key::Backspace => handle_backspace(&mut app),
                Key::Tab => {
                    if app.carddav_open {
                        app.carddav.field = (app.carddav.field + 1) % 3;
                    } else if let Some(Leap33Dialog::SmartEdit(state)) = &mut app.leap33 {
                        state.field = (state.field + 1) % 3;
                    } else if let Some(state) = &mut app.contacts {
                        state.field = (state.field + 1) % 10;
                    } else if let Some(state) = &mut app.rules {
                        state.field = (state.field + 1) % 3;
                    } else if let Some(state) = &mut app.vacation {
                        state.field = (state.field + 1) % state.field_count();
                    } else if app.keys_open && app.key_manager.form.mode != KeyFormMode::List {
                        app.key_manager.form.next_field();
                    } else if let Some(state) = &mut app.setup {
                        state.field = (state.field + 1) % setup_field_count(state.form.protocol);
                    } else if let Some(state) = &mut app.compose {
                        state.field = (state.field + 1) % 6;
                    } else {
                        app.sync_a11y(w as f32, h as f32);
                        let key = if modifiers.shift {
                            A11yKey::ShiftTab
                        } else {
                            A11yKey::Tab
                        };
                        let _ = app.a11y.handle_key(key);
                    }
                }
                Key::Enter => {
                    if app.carddav_open {
                        if app.carddav.field < 2 {
                            app.carddav.field += 1;
                        } else {
                            app.start_carddav_sync();
                        }
                    } else if app.server_scripts.is_some() {
                        handle_text(&mut app, "\n");
                    } else if app.duplicates.is_some() {
                        app.duplicates_apply();
                    } else if app.contacts.is_some() {
                        app.contacts_save();
                    } else if app.delivery.is_some() {
                        app.delivery_open_message();
                    } else if app.rules.is_some() {
                        app.rules_save();
                    } else if app.vacation.is_some() {
                        if app.vacation.as_ref().is_some_and(|v| v.field == 1) {
                            handle_text(&mut app, "\n");
                        } else {
                            app.save_vacation();
                        }
                    } else if app.handoff_open {
                        app.handoff_queue_action();
                    } else if app.keys_open && app.key_manager.verify.is_some() {
                        if app
                            .key_manager
                            .confirm_verify(&mut app.keyring, now_unix().max(0) as u32)
                        {
                            app.save_keyring_notice();
                        }
                        app.status = app.key_manager.notice.clone();
                    } else if app.keys_open && app.key_manager.form.mode != KeyFormMode::List {
                        app.keys_form_action();
                    } else if app.smart_open && app.import_focused {
                        app.import_from_path();
                    } else if app.setup.is_none()
                        && app.compose.is_none()
                        && app.a11y.focused_id().is_some()
                    {
                        app.sync_a11y(w as f32, h as f32);
                        if let A11yKeyOutcome::Activate(id) = app.a11y.handle_key(A11yKey::Enter) {
                            app.activate_a11y(&id, w as f32, h as f32);
                        }
                    } else if app.setup.is_some() {
                        app.save_setup(true);
                    } else if app.compose.is_some() {
                        let field = app.compose.as_ref().unwrap().field;
                        if field == 4 {
                            handle_text(&mut app, "\n");
                        } else if field == 5 {
                            app.attach_from_path();
                        } else if let Some(state) = &mut app.compose {
                            state.field = (state.field + 1) % 6;
                        }
                    }
                }
                Key::Down if app.carddav_open => app.carddav.model.move_selection(1),
                Key::Up if app.carddav_open => app.carddav.model.move_selection(-1),
                Key::Down if app.handoff_open => {
                    if app.handoff_selected + 1 < app.handoff_entries.len() {
                        app.handoff_selected += 1;
                        app.handoff_armed = None;
                    }
                }
                Key::Up if app.handoff_open => {
                    app.handoff_selected = app.handoff_selected.saturating_sub(1);
                    app.handoff_armed = None;
                }
                Key::Down if app.keys_open => {
                    let n = app.keyring.keys.len();
                    app.key_manager.move_selection(1, n);
                }
                Key::Up if app.keys_open => {
                    let n = app.keyring.keys.len();
                    app.key_manager.move_selection(-1, n);
                }
                Key::PageDown if app.keys_open => {
                    let n = app.keyring.keys.len();
                    if app.key_manager.pager.next_page(n) {
                        app.key_manager.selected = app.key_manager.pager.range(n).0;
                    }
                }
                Key::PageUp if app.keys_open => {
                    let n = app.keyring.keys.len();
                    if app.key_manager.pager.prev_page(n) {
                        app.key_manager.selected = app.key_manager.pager.range(n).0;
                    }
                }
                Key::Down if app.compose.is_none() => app.move_selection(1),
                Key::Up if app.compose.is_none() => app.move_selection(-1),
                Key::Delete if app.compose.is_none() => app.trash_selected(),
                Key::Char('s') if modifiers.primary() && app.compose.is_some() => {
                    app.save_draft_and_close()
                }
                Key::Char('n')
                    if modifiers.primary() && app.compose.is_none() && app.setup.is_none() =>
                {
                    app.new_mail()
                }
                Key::Char('r')
                    if modifiers.primary() && app.compose.is_none() && app.setup.is_none() =>
                {
                    app.start_sync();
                }
                Key::Char('k')
                    if modifiers.primary() && app.compose.is_none() && app.setup.is_none() =>
                {
                    app.smart_open = !app.smart_open;
                }
                Key::Char('u')
                    if modifiers.primary() && app.compose.is_none() && app.setup.is_none() =>
                {
                    app.toggle_read_selected();
                }
                Key::Char('e')
                    if modifiers.primary() && app.compose.is_none() && app.setup.is_none() =>
                {
                    app.export_selected_eml();
                }
                // Unhandled key: keep the paint decision as-is.
                // Clearing dirty here could cancel a first-frame
                // or background-change paint.
                _ => {}
            },
            _ => {}
        }
        if let Some(text) = app.pending_clipboard.take() {
            window.set_clipboard_text(text);
        }
        // Autosave after a short typing pause.
        let needs_autosave = app
            .compose
            .as_ref()
            .map(|s| s.draft.should_autosave(now_unix(), 2))
            .unwrap_or(false);
        if needs_autosave {
            app.autosave_compose();
            dirty = true;
        }
        if dirty {
            app.sync_a11y(w as f32, h as f32);
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&app, &text, &mut fb, w as f32, h as f32, scale);
            // Present the framebuffer's real size: a zero
            // width/height here is dropped by the platform layer,
            // leaving the retained frame (and window) blank.
            window.present(fb.pixels(), pw.max(1), ph.max(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_app() -> App {
        App::new(
            theme_from(ThemeChoice::Light),
            demo_mailbox(now_unix()),
            false,
        )
    }

    /// Every sidebar surface that must stay readable: account
    /// card, folder rows, rules card (when shown), the tool
    /// buttons and door rows, and the rules/outbox summary.
    fn sidebar_surfaces(app: &App, l: &Layout) -> Vec<(&'static str, Rect)> {
        let mut surfaces = vec![("account card", account_card_rect(app, l))];
        surfaces.extend(
            folder_rows(app, l)
                .into_iter()
                .map(|(_, r)| ("folder row", r)),
        );
        if let Some(card) = rules_card_rect(app, l) {
            surfaces.push(("rules card", card));
        }
        surfaces.extend([
            ("smart folders", smart_btn_rect(app, l)),
            ("OpenPGP keys", keys_btn_rect(app, l)),
            ("scheduling replies", handoff_btn_rect(app, l)),
            ("contacts CardDAV", carddav_btn_rect(app, l)),
            ("contacts door", contacts_btn_rect(app, l)),
            ("delivery door", delivery_btn_rect(app, l)),
            ("mailing list door", list_btn_rect(app, l)),
            ("server scripts door", scripts_btn_rect(app, l)),
            ("duplicates door", duplicates_btn_rect(app, l)),
            ("compose crypto door", crypto_btn_rect(app, l)),
            ("certs door", certs_btn_rect(app, l)),
            ("templates door", templates_btn_rect(app, l)),
            ("reminders door", reminders_btn_rect(app, l)),
        ]);
        surfaces.extend(leap32_door_rects(app, l).map(|r| ("leap32 door", r)));
        surfaces.extend(leap33_door_rects(app, l).map(|r| ("leap33 door", r)));
        surfaces.extend(leap34_door_rects(app, l).map(|r| ("leap34 door", r)));
        surfaces.push(("rules/outbox summary", sidebar_summary_rect(l)));
        surfaces
    }

    fn assert_sidebar_no_overlap(app: &App, w: f32, h: f32, scale: f32) {
        assert_sidebar_no_overlap_inner(app, w, h, scale, true);
    }

    fn assert_sidebar_no_overlap_inner(app: &App, w: f32, h: f32, scale: f32, all_folders: bool) {
        let l = layout(w, h);
        let surfaces = sidebar_surfaces(app, &l);
        for (name, r) in &surfaces {
            assert!(
                r.y() >= l.sidebar.y() - 0.5 && r.bottom() <= l.sidebar.bottom() + 0.5,
                "{name} {r:?} escapes sidebar {:?} at {w}x{h} scale {scale}",
                l.sidebar
            );
            assert!(
                r.height() >= 14.0,
                "{name} {r:?} too short to read at {w}x{h} scale {scale}"
            );
        }
        for (i, (name_a, a)) in surfaces.iter().enumerate() {
            for (name_b, b) in &surfaces[i + 1..] {
                let overlap_x = a.x() < b.right() - 0.5 && b.x() < a.right() - 0.5;
                let overlap_y = a.y() < b.bottom() - 0.5 && b.y() < a.bottom() - 0.5;
                assert!(
                    !(overlap_x && overlap_y),
                    "{name_a} {a:?} overlaps {name_b} {b:?} at {w}x{h} scale {scale}"
                );
            }
        }
        // All demo folders stay visible (Spam and Trash included).
        if all_folders {
            assert_eq!(
                folder_rows(app, &l).len(),
                app.display_folders().len(),
                "folder rows clipped at {w}x{h} scale {scale}"
            );
        }
    }

    #[test]
    fn sidebar_surfaces_never_overlap_at_default_size_any_scale() {
        // Regression #991: at the default 1240x780 logical size
        // the bottom-anchored tool stack overlapped the Spam /
        // Trash folder rows and the summary crossed the bottom
        // door row, in every theme at 125% / 150% scaling.
        // Display scaling multiplies physical pixels only; the
        // logical geometry is identical, so assert it at each
        // scale (physical size = logical * scale) and theme.
        for choice in [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::Glass] {
            let app = App::new(theme_from(choice), demo_mailbox(now_unix()), false);
            for scale in [1.0f32, 1.25, 1.5] {
                assert_sidebar_no_overlap(&app, 1240.0, 780.0, scale);
            }
            // Shorter windows (large UI density eats sidebar
            // height the same way) must compact, not overlap.
            for h in [720.0f32, 660.0] {
                assert_sidebar_no_overlap(&app, 1240.0, h, 1.0);
            }
            // A tall window keeps the roomy layout, rules card
            // included, still without overlap.
            assert_sidebar_no_overlap(&app, 1240.0, 1080.0, 1.0);
        }
    }

    #[test]
    fn sidebar_windows_folder_rows_instead_of_overlapping() {
        // Far more folders than fit: rows window around the
        // selected folder, the tool stack and summary stay
        // clear, and the selection remains visible/clickable.
        let mut app = demo_app();
        let account_id = app.account_id.clone();
        let mut last = String::new();
        for i in 0..24 {
            last = app
                .store
                .add_custom_folder(&account_id, &format!("Project {i}"), None)
                .expect("custom folder");
        }
        app.folder_id = last.clone();
        assert_sidebar_no_overlap_inner(&app, 1240.0, 780.0, 1.25, false);
        let l = layout(1240.0, 780.0);
        assert!(
            folder_rows(&app, &l).iter().any(|(id, _)| *id == last),
            "selected folder must stay visible"
        );
    }

    #[test]
    fn first_frame_paints_on_fresh_launch_with_no_background_change() {
        // Regression (v0.2.0 standalone on Windows): the window
        // opened blank white and never painted. A fresh launch
        // has no configured account, so every background poll is
        // false, nothing syncs and no send is pending; paint was
        // gated on exactly those, and window events never set
        // dirty either.
        let mut app = demo_app();
        let background_changed = app.poll_lookup()
            || app.poll_sync()
            || app.poll_refetch()
            || app.poll_idle()
            || app.poll_oauth()
            || app.poll_vacation_refresh()
            || app.poll_discovery()
            || app.poll_carddav()
            || app.poll_contacts_carddav()
            || app.poll_productivity()
            || app.is_syncing()
            || !app.pending_sends.is_empty();
        assert!(
            !background_changed,
            "fresh demo launch must have no background change"
        );
        // First frame paints even with no event and no change;
        // later events (click/key/resize/hover) repaint; a truly
        // idle iteration does not.
        assert!(should_paint(true, background_changed, false));
        assert!(should_paint(false, false, true));
        assert!(should_paint(false, true, false));
        assert!(!should_paint(false, false, false));
    }

    #[test]
    fn first_frame_scene_is_not_blank() {
        // The scene the first paint presents is real UI, not a
        // white frame: header/sidebar/list/reading/footer at the
        // launch window size, in every theme.
        for choice in [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::Glass] {
            let app = App::new(theme_from(choice), demo_mailbox(now_unix()), false);
            let text = Text::load();
            let (w, h) = (1240u32, 780u32);
            let mut fb = Framebuffer::new(w, h);
            draw(&app, &text, &mut fb, w as f32, h as f32, 1.0);
            let pixels = fb.pixels();
            assert_eq!(pixels.len(), (w * h) as usize);
            let white = pixels.iter().filter(|&&px| px == 0xffff_ffff).count();
            let mut colors: Vec<u32> = pixels.to_vec();
            colors.sort_unstable();
            colors.dedup();
            // Neutral OS design: Light content surface is white by
            // design, so a real frame is majority-white; a blank
            // frame is ~100% white with one color. Pin well below
            // blank while allowing the white content surface.
            assert!(
                white * 4 < pixels.len() * 3,
                "{choice:?}: first frame is mostly blank white ({white}/{})",
                pixels.len()
            );
            assert!(
                colors.len() > 32,
                "{choice:?}: first frame has only {} colors",
                colors.len()
            );
            // Header band (top rows) is the mica chrome, not white.
            let header_white = pixels[..(w * 8) as usize]
                .iter()
                .filter(|&&px| px == 0xffff_ffff)
                .count();
            assert_eq!(header_white, 0, "{choice:?}: header band is blank");
        }
    }

    #[test]
    fn carddav_dialog_opens_validates_and_never_persists_password() {
        let mut app = demo_app();
        app.open_carddav_dialog();
        assert!(app.carddav_open);
        // Empty server: validation notice, no worker started.
        app.start_carddav_sync();
        assert!(app.carddav_rx.is_none());
        assert!(
            app.carddav.notice.contains("CardDAV"),
            "{}",
            app.carddav.notice
        );
        // Plaintext non-loopback with credentials: refused.
        app.carddav.server = "http://dav.example.com/".into();
        app.carddav.username = "ada@example.com".into();
        app.carddav.password = "secret".into();
        app.start_carddav_sync();
        assert!(app.carddav_rx.is_none());
        assert!(
            app.carddav.notice.contains("plaintext"),
            "{}",
            app.carddav.notice
        );
        // Semantics tree carries fields/buttons, never the password.
        let hits = a11y_hits(&app, 1280.0, 800.0);
        let ids: Vec<&str> = hits.entries().map(|(_, id, _)| id).collect();
        for expected in ["carddav-field-0", "carddav-field-2", "carddav-btn-1"] {
            assert!(ids.contains(&expected), "{ids:?}");
        }
        for (_, _, meta) in hits.entries() {
            assert!(!format!("{meta:?}").contains("secret"));
        }
        // Typing goes to the focused field only.
        app.carddav.field = 0;
        app.carddav.server.clear();
        handle_text(&mut app, "https://dav.example.com/");
        assert_eq!(app.carddav.server, "https://dav.example.com/");
        handle_backspace(&mut app);
        assert_eq!(app.carddav.server, "https://dav.example.com");
        // Sidebar entry sits below Scheduling replies and
        // clear of the pinned rules/queue summary.
        let l = layout(1280.0, 800.0);
        let btn = carddav_btn_rect(&app, &l);
        assert!(btn.y() >= handoff_btn_rect(&app, &l).bottom());
        assert!(
            btn.bottom() <= l.sidebar.bottom() - 82.0,
            "{btn:?} vs sidebar {:?}",
            l.sidebar
        );
    }

    #[test]
    fn localized_chrome_geometry_never_overlaps_or_clips() {
        // Header buttons and reading-pane actions must fit
        // every locale's labels at the screenshot size: no
        // overlap with the theme switcher, no clipped action
        // row (long locales wrap instead).
        for locale in [Locale::En, Locale::Es, Locale::Fr, Locale::De] {
            let mut app = demo_app();
            app.locale = locale;
            let l = layout(1280.0, 800.0);
            assert!(
                l.new_mail.right() <= l.theme_btns[0].x(),
                "{locale:?} header"
            );
            assert!(l.sync_btn.right() <= l.new_mail.x(), "{locale:?} header");
            assert!(l.account_btn.right() <= l.sync_btn.x(), "{locale:?} header");
            assert!(l.search.right() <= l.account_btn.x(), "{locale:?} header");
            let rects: Vec<Rect> = action_rects(&app, &l)
                .into_iter()
                .chain(secondary_rects(&app, &l).into_iter().map(|(_, r)| r))
                .collect();
            for r in &rects {
                assert!(r.x() >= l.reading.x() + 28.0, "{locale:?} {r:?}");
                assert!(r.right() <= l.reading.right() - 28.0, "{locale:?} {r:?}");
            }
            for (i, a) in rects.iter().enumerate() {
                for b in &rects[i + 1..] {
                    let overlap = a.x() < b.right()
                        && b.x() < a.right()
                        && a.y() < b.bottom()
                        && b.y() < a.bottom();
                    assert!(!overlap, "{locale:?} {a:?} vs {b:?}");
                }
            }
            assert!(reading_body_top(&app, &l) > secondary_bottom(&app, &l));
        }
    }

    #[test]
    fn a11y_registry_covers_main_controls_and_publishes_clean() {
        let mut app = demo_app();
        app.sync_a11y(1280.0, 800.0);
        let hits = a11y_hits(&app, 1280.0, 800.0);
        let ids: Vec<&str> = hits.entries().map(|(_, id, _)| id).collect();
        for expected in [
            "search",
            "accounts",
            "sync",
            "new-mail",
            "smart",
            "filter-all",
            "action-0",
            "export-eml",
            "export-mbox",
        ] {
            assert!(ids.contains(&expected), "missing {expected}: {ids:?}");
        }
        assert!(ids.iter().any(|id| id.starts_with("folder-")));
        assert!(ids.iter().any(|id| id.starts_with("message-")));
        // Every control has a real label, not its id.
        for (_, id, meta) in hits.entries() {
            assert!(!meta.label.is_empty(), "{id}");
            assert_ne!(meta.label, id, "label is the id for {id}");
        }
        let (node, issues) = app
            .a11y
            .publish("Crabby Mail", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(node.is_some());
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn a11y_tab_and_activation_switch_folder() {
        let mut app = demo_app();
        app.sync_a11y(1280.0, 800.0);
        // Tab until a folder is focused, then activate it.
        let mut focused = None;
        for _ in 0..40 {
            if let A11yKeyOutcome::Focused(id) = app.a11y.handle_key(A11yKey::Tab) {
                if id.starts_with("folder-") {
                    focused = Some(id);
                    break;
                }
            }
        }
        let focused = focused.expect("a folder is Tab-reachable");
        app.activate_a11y(&focused, 1280.0, 800.0);
        assert_eq!(format!("folder-{}", app.folder_id), focused);
    }

    #[test]
    fn switch_account_resets_view_and_persists_active() {
        let mut app = demo_app();
        let first = app.account_id.clone();
        let second = app.store.add_account("Work", "work@example.com");
        app.switch_account(&second);
        assert_eq!(app.account_id, second);
        assert_eq!(
            app.store.active_account_id.as_deref(),
            Some(second.as_str())
        );
        assert_eq!(
            app.store.folder(&app.folder_id).map(|f| f.kind),
            Some(FolderKind::Inbox)
        );
        assert!(app.visible_ids().is_empty());
        app.switch_account(&first);
        assert_eq!(app.account_id, first);
        assert!(!app.visible_ids().is_empty());
    }

    #[test]
    fn invite_and_unsubscribe_surfaces_follow_selection() {
        let mut app = demo_app();
        let l = layout(1280.0, 800.0);
        let invite_id = app
            .store
            .messages
            .iter()
            .find(|m| message_invite(m).is_some())
            .map(|m| m.id.clone())
            .unwrap();
        app.selected = Some(invite_id);
        assert!(invite_rects(&app, &l).is_some());
        app.rsvp_selected(Rsvp::Accept);
        assert!(app.compose.is_some());
        assert!(app
            .compose
            .as_ref()
            .unwrap()
            .draft
            .attachments
            .iter()
            .any(|a| a.filename == "invite-reply.ics"));
        app.compose = None;
        let news_id = app
            .store
            .messages
            .iter()
            .find(|m| m.list_unsubscribe.is_some())
            .map(|m| m.id.clone())
            .unwrap();
        app.selected = Some(news_id);
        assert!(secondary_rects(&app, &l)
            .iter()
            .any(|(k, _)| *k == SecondaryAction::Unsubscribe));
        app.unsubscribe_selected();
        // mailto preferred: a prefilled draft, nothing fetched.
        assert!(app.compose.is_some());
        assert_eq!(
            app.compose.as_ref().unwrap().draft.to,
            vec!["leave@lists.example.com".to_string()]
        );
    }

    #[test]
    fn leap25_rules_saved_search_and_modal_a11y() {
        let mut app = demo_app();
        app.open_rules();
        let hits = a11y_hits(&app, 1280.0, 800.0);
        let ids: Vec<&str> = hits.entries().map(|(_, id, _)| id).collect();
        assert!(ids.iter().all(|id| id.starts_with("rules-")), "{ids:?}");
        assert!(ids.contains(&"rules-page-next"));

        // Date conditions round-trip through the editor rather
        // than being silently replaced.
        app.store.rules.push(Rule {
            id: "old-mail".into(),
            name: "Old mail".into(),
            enabled: true,
            mode: MatchMode::All,
            conditions: vec![Condition::DateBefore(1_700_000_000)],
            actions: vec![RuleAction::MoveToArchive],
            stop_processing: false,
        });
        let index = app.store.rules.len() - 1;
        app.rules_select(index);
        app.rules_save();
        assert_eq!(
            app.store.rules[index].conditions,
            vec![Condition::DateBefore(1_700_000_000)]
        );
        app.rules_dry_run();
        assert!(app.rules.as_ref().unwrap().dry_run[0].contains("Nothing was changed"));

        // Delete needs the confirming second click.
        app.rules_delete();
        assert!(app.store.rules.iter().any(|r| r.id == "old-mail"));
        app.rules_delete();
        assert!(!app.store.rules.iter().any(|r| r.id == "old-mail"));

        // Custom saved search keeps operator semantics and
        // deletes only after confirmation.
        app.query = "subject:invoice OR subject:receipt".into();
        app.save_current_search();
        assert_eq!(app.store.saved_searches.len(), 1);
        let saved = app.store.saved_searches[0].clone();
        app.apply_smart_filter(saved);
        assert!(!app.visible_ids().is_empty());
        let name = app.store.saved_searches[0].name.clone();
        app.delete_saved_search(&name);
        assert_eq!(app.store.saved_searches.len(), 1);
        app.delete_saved_search(&name);
        assert!(app.store.saved_searches.is_empty());
        assert!(app.smart_filter.is_none());
    }
}
